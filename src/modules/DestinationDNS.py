"""Tunnel-only DNS listeners, forwarding and background DNS-answer collection."""

import ctypes
import fcntl
import ipaddress
import logging
import os
import pwd
import queue
import selectors
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from shutil import which

import dns.exception
import dns.flags
import dns.message
import dns.opcode
import dns.query
import dns.rcode
import dns.rdataclass
import dns.rdatatype

from .DestinationDomains import DEFAULTS, DestinationDomains, domain_name
from .DestinationStore import address_allowed
from .SplitTunnelRouting import RoutingError
from .SplitTunnelRules import RuleError


LOGGER = logging.getLogger(__name__)
WORKERS = 24
MAX_PENDING = 1024
DNS_PORT = 53
QUERY_TIMEOUT = 2


def answered_names(request, response, protected):
    question = request.question[0]
    if (response.rcode() != dns.rcode.NOERROR or response.flags & dns.flags.TC
            or question.rdtype not in (dns.rdatatype.A, dns.rdatatype.AAAA, dns.rdatatype.CNAME)):
        return ()
    aliases, addresses = {}, {}
    for rrset in response.answer:
        if rrset.rdclass != dns.rdataclass.IN:
            continue
        if rrset.rdtype == dns.rdatatype.CNAME and len(rrset) == 1:
            aliases[rrset.name] = rrset[0].target
        if rrset.rdtype in (dns.rdatatype.A, dns.rdatatype.AAAA):
            addresses.setdefault(rrset.name, []).extend(record.address for record in rrset)
    names = []
    current = question.name
    while current not in names and len(names) < 16:
        names.append(current)
        if current not in aliases:
            break
        current = aliases[current]
    result = set()
    for owner in names:
        for host in addresses.get(owner, ()):
            address = ipaddress.ip_address(host)
            if address_allowed(address, protected):
                for name in names[:names.index(owner) + 1]:
                    canonical = domain_name(name.to_text())
                    if canonical:
                        result.add((str(address), canonical))
                    if len(result) >= 64:
                        return result
    return result


def read_exact(connection, length, deadline):
    data = bytearray()
    while len(data) < length:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("DNS read timed out")
        connection.settimeout(remaining)
        chunk = connection.recv(length - len(data))
        if not chunk:
            raise OSError("DNS connection closed")
        data.extend(chunk)
    return bytes(data)


def launch(port):
    """Install a parent-death signal after Popen drops privileges, then exec dnsmasq."""
    parent = os.getppid()
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGTERM, 0, 0, 0) != 0 or parent != int(sys.argv[3]) or os.getppid() != parent:
        raise SystemExit(1)
    executable = which("dnsmasq")
    os.execv(executable, [executable, "--keep-in-foreground", "--conf-file=/dev/null", "--pid-file=",
                         "--listen-address=127.0.0.1", "--bind-interfaces", "--no-hosts",
                         "--cache-size=512", f"--port={port}"])


class DestinationDNS:
    def __init__(self, split, client_store):
        self.split = split
        self.client_store = client_store
        self.domains = DestinationDomains(split.engine)
        self.pending = queue.Queue(MAX_PENDING)
        self.listeners = {}
        self.pool = ThreadPoolExecutor(max_workers=WORKERS, thread_name_prefix="wgd-dns")
        self.slots = threading.BoundedSemaphore(WORKERS)
        self.process = None
        self.port = None
        self.runtime = {"listeners": {}, "error": None}

    def status(self):
        settings = self.domains.settings()
        configs = sorted(name for name, config in self.split.configurations.copy().items()
                         if getattr(config, "Protocol", None) in ("wg", "awg") or Path(getattr(config, "configPath", "")).is_file())
        return {"settings": {key: settings[key] for key in DEFAULTS},
                "interfaces": sorted(set(configs) | set(settings["interfaces"])), **self.runtime}

    def configure(self, options):
        self.domains.configure(options, {(p["ingress"], p["peer"]) for p in self.client_store.clients()},
                               self.split.configurations.copy())

    def start(self):
        threading.Thread(target=self.background, name="wgd-dns", daemon=True).start()

    def ensure_backend(self):
        if self.process is not None and self.process.poll() is None:
            return
        if not which("dnsmasq"):
            raise OSError("dnsmasq is unavailable. Install it or use the updated Docker image.")
        with socket.socket() as reserve:
            reserve.bind(("127.0.0.1", 0))
            self.port = reserve.getsockname()[1]
        credentials = {}
        if os.geteuid() == 0:
            nobody = pwd.getpwnam("nobody")
            credentials = {"user": nobody.pw_uid, "group": nobody.pw_gid, "extra_groups": []}
        self.process = subprocess.Popen(
            [sys.executable, "-m", "modules.DestinationDNS", "--resolver", str(self.port), str(os.getpid())],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, **credentials)
        # Process creation is rare. Wait briefly for the local TCP socket.
        for _ in range(20):
            if self.process.poll() is not None:
                break
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=0.1):
                    return
            except OSError:
                time.sleep(0.05)
        self.stop_backend()
        raise OSError("Could not start the internal dnsmasq resolver.")

    def stop_backend(self):
        if self.process is not None and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        self.process = None
        self.port = None

    def close_unused(self, wanted):
        for key in self.listeners.keys() - wanted:
            for connection in self.listeners.pop(key):
                self.selector.unregister(connection)
                connection.close()

    def bind(self, key):
        ingress, address, _ = key
        family = socket.AF_INET6 if ipaddress.ip_address(address).version == 6 else socket.AF_INET
        listeners = []
        try:
            for transport in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
                connection = socket.socket(family, transport)
                listeners.append(connection)
                connection.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, ingress.encode() + b"\0")
                if family == socket.AF_INET6:
                    connection.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                if transport == socket.SOCK_STREAM:
                    connection.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                connection.bind((address, DNS_PORT))
                connection.setblocking(False)
                if transport == socket.SOCK_STREAM:
                    connection.listen(WORKERS)
            for connection in listeners:
                self.selector.register(connection, selectors.EVENT_READ, ingress)
        except OSError:
            for connection in listeners:
                connection.close()
            raise
        self.listeners[key] = listeners

    def inventory(self, settings):
        if not settings["resolver"]:
            self.close_unused(set())
            self.stop_backend()
            self.runtime = {"listeners": {}, "error": None}
            return {}, {}
        errors = []
        try:
            interfaces, _, protected = self.split.network_state((), protect=settings["enabled"])
        except (RoutingError, RuleError):
            if not settings["enabled"]:
                raise
            interfaces, _, protected = self.split.network_state((), protect=False)
            errors.append("Domain logging is paused because protected IPs could not be determined.")
        sources, wanted = {}, set()
        for ingress in settings["interfaces"]:
            info = interfaces.get(ingress, {})
            if not (info.get("managed") and info.get("up")):
                continue
            index = socket.if_nametoindex(ingress)
            wanted.update((ingress, address, index) for address in info["local_addresses"])
            pairs = [(address, peer) for peer, data in info["peers"].items() for address in set(data["addresses"])]
            counts = Counter(address for address, _ in pairs)
            sources[ingress] = {address: peer for address, peer in pairs if counts[address] == 1}
        self.close_unused(wanted)
        if wanted:
            self.ensure_backend()
        else:
            self.stop_backend()
        if not wanted:
            errors.append("No selected client interface has a usable tunnel DNS address.")
        for key in sorted(wanted - self.listeners.keys()):
            try:
                self.bind(key)
            except OSError as error:
                errors.append(f"{key[0]} {key[1]}: {error.strerror or error}")
        active = {}
        for ingress, address, _ in sorted(self.listeners):
            active.setdefault(ingress, []).append(address)
        self.runtime = {"listeners": active, "error": ". ".join(errors) or None}
        return sources, protected

    def background(self):
        try:
            os.setpriority(os.PRIO_PROCESS, threading.get_native_id(), 10)
            state = Path("db/wgddns")
            state.mkdir(exist_ok=True, mode=0o700)
            with (state / "lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                with selectors.DefaultSelector() as selector:
                    self.selector = selector
                    try:
                        self.run()
                    finally:
                        self.close_unused(set())
                        self.stop_backend()
        except Exception:
            LOGGER.exception("Could not start the tunnel DNS worker")
            self.runtime = {"listeners": {}, "error": "Could not start the tunnel DNS worker. See panel logs."}

    def run(self):
        next_sync = next_flush = next_cleanup = 0
        settings, sources, protected = {}, {}, {}
        batch = []
        while True:
            now = time.monotonic()
            if now >= next_sync:
                next_sync = now + 5
                try:
                    settings = self.domains.settings()
                    sources, protected = self.inventory(settings)
                except Exception as error:
                    self.close_unused(set())
                    self.stop_backend()
                    warning = f"DNS listener unavailable: {error}" if isinstance(error, OSError) else "DNS worker error. See panel logs."
                    if self.runtime["error"] != warning:
                        LOGGER.exception("Could not update tunnel DNS listeners")
                    self.runtime = {"listeners": {}, "error": warning}
            if now >= next_flush:
                next_flush = now + 5
                while len(batch) < MAX_PENDING:
                    try:
                        batch.append(self.pending.get_nowait())
                    except queue.Empty:
                        break
                try:
                    self.domains.flush(batch, cleanup=now >= next_cleanup)
                except Exception:
                    LOGGER.exception("Could not store DNS answer aggregates")
                else:
                    batch.clear()
                    if now >= next_cleanup:
                        next_cleanup = now + 60
            excluded = {tuple(item) for item in settings.get("excluded", [])}
            for event, _ in self.selector.select(timeout=0.2):
                try:
                    self.dispatch(event.fileobj, event.data, sources, settings, excluded, protected)
                except OSError:
                    continue

    def dispatch(self, listener, ingress, sources, settings, excluded, protected):
        tcp = listener.type == socket.SOCK_STREAM
        if tcp:
            connection, remote = listener.accept()
            wire = None
        else:
            connection = listener
            wire, remote = listener.recvfrom(65535)
        peer = sources.get(ingress, {}).get(remote[0])
        if not peer or not self.slots.acquire(blocking=False):
            if tcp:
                connection.close()
            return
        capture = protected is not None and settings["enabled"] and (ingress, peer) not in excluded
        generation = settings["generation"] if capture else None
        self.pool.submit(self.answer, connection, remote, wire, tcp, self.port, generation, ingress, peer, protected)

    def answer(self, connection, remote, wire, tcp, port, generation, ingress, peer, protected):
        try:
            if tcp:
                deadline = time.monotonic() + QUERY_TIMEOUT
                size = struct.unpack("!H", read_exact(connection, 2, deadline))[0]
                wire = read_exact(connection, size, deadline)
            request = dns.message.from_wire(wire)
            if (request.flags & dns.flags.QR or request.opcode() != dns.opcode.QUERY or len(request.question) != 1
                    or request.question[0].rdtype in (dns.rdatatype.AXFR, dns.rdatatype.IXFR)):
                return
            try:
                forward = dns.query.tcp if tcp else dns.query.udp
                response = forward(request, "127.0.0.1", port=port, timeout=QUERY_TIMEOUT)
            except (OSError, dns.exception.DNSException):
                response = dns.message.make_response(request)
                response.set_rcode(dns.rcode.SERVFAIL)
            limit = 65535 if tcp else min(max(request.payload, 512), 4096)
            reply = response.to_wire(max_size=limit, prefer_truncation=not tcp)
            if tcp:
                connection.sendall(struct.pack("!H", len(reply)) + reply)
            else:
                connection.sendto(reply, remote)
            if generation and not (struct.unpack_from("!H", reply, 2)[0] & dns.flags.TC):
                answers = answered_names(request, response, protected)
                if answers:
                    self.pending.put_nowait((generation, ingress, peer, answers, int(time.time())))
        except (OSError, dns.exception.DNSException, queue.Full, ValueError):
            pass
        finally:
            if tcp:
                connection.close()
            self.slots.release()


if __name__ == "__main__":
    if len(sys.argv) != 4 or sys.argv[1] != "--resolver":
        raise SystemExit(2)
    launch(int(sys.argv[2]))
