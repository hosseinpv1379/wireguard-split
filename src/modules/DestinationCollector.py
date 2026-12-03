"""Low-priority conntrack event subscriber and ingress attribution."""

import errno
import fcntl
import hashlib
import ipaddress
import logging
import os
import queue
import re
import socket
import subprocess
import sys
import threading
import time
import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from shutil import which

import sqlalchemy as db

from .DestinationStore import BATCH_SIZE, COUNTERS, DestinationStore, address_allowed, row_key
from .GamingSessions import GamingSessions, now_ms
from .SplitTunnelRouting import MARK_PREFIX, MARK_PREFIX_MASK, MASK, RoutingError, SplitTunnelRouting, mark, nft_objects, run


LABEL_START = 96
NETFILTER_SYSCTL = Path("/proc/sys/net/netfilter")
ACCT_DROPIN = Path("/etc/sysctl.d/90-wgdashboard-conntrack.conf")
ACCT_CONFIG = "# Managed by the WGDashboard destination collector\nnet.netfilter.nf_conntrack_acct = 1\n"
PROTOCOL_NAMES = {6: "tcp", 17: "udp", 1: "icmp", 58: "icmp"}
NEW_TYPE, DESTROY_TYPE = 0x100, 0x102
NEW_AND_DESTROY = 0b101
MAX_ACTIVE = 32768
LOGGER = logging.getLogger(__name__)


@dataclass
class ActiveFlow:
    row: dict
    general: bool
    capture_id: str | None
    counted: bool = True
    totals: dict = field(default_factory=dict)
    sample: int = 0


def lower_priority():
    os.setpriority(os.PRIO_PROCESS, threading.get_native_id(), 10)


def label_bits(value):
    return "(" + " | ".join(str(bit + LABEL_START) for bit in range(32) if value & (1 << bit)) + ")"


class CollectorFirewall(SplitTunnelRouting):
    table = "wgdcollect"
    owner = "wgd_collector_v1"

    def update(self, sets, chains):
        batch = self.firewall_batch(sets, chains)
        if batch:
            script = "\n".join(batch) + "\n"
            run("nft", "-c", "-f", "-", input=script)
            self.commit_firewall(script, sets, chains)

    def sync(self, generation, clients, targets, protected):
        if not clients:
            self.update({}, {})
            return {}
        sets, chains, contexts = {}, {}, {}
        reserved = label_bits(0xffffffff)
        rules = ["ct direction reply return", "ct status dnat return",
                 "meta l4proto != { tcp, udp, icmp, ipv6-icmp } return",
                 f"ct label & {reserved} != (0 & 1) return"]
        for family in (4, 6):
            protocol = "ip" if family == 4 else "ip6"
            values = tuple(map(str, protected[family]))
            sets[f"protected_{family}"] = (family, True, values)
            rules.append(f"ct original {protocol} daddr @protected_{family} return")

        for index, (ingress, peers) in enumerate(sorted(clients.items())):
            # Tying the label to the active peer/IP mapping prevents attribution
            # to a new peer if a tunnel IP is reassigned before DESTROY.
            base = repr((generation, ingress, sorted(peers.items()))).encode()
            slots = targets.get(ingress, {})
            paths = [*sorted(slots), None]
            path_rules = []
            for path in paths:
                value = int.from_bytes(hashlib.blake2s(base + b":" + (path or "").encode(), digest_size=4).digest(), "big")
                if not value or value in contexts:
                    raise RoutingError("Collector attribution label collision. Toggle collection to regenerate labels.")
                contexts[value] = (ingress, peers, path or "main")
                if path is None:
                    match = f"meta mark & {MARK_PREFIX_MASK:#x} != {MARK_PREFIX:#x} "
                else:
                    match = f'oifname "{path}" meta mark & {MASK:#x} == {mark(slots[path]):#x} '
                path_rules.append(f"{match}ct label set ct label | {label_bits(value)} return")
            for family in (4, 6):
                values = tuple(sorted(address for address in peers if ipaddress.ip_address(address).version == family))
                if values:
                    name = f"clients_{index}_{family}"
                    sets[name] = (family, False, values)
                    protocol = "ip" if family == 4 else "ip6"
                    rules.append(f'iifname "{ingress}" ct original {protocol} saddr @{name} goto ingress_{index}')
            chains[f"ingress_{index}"] = ("", path_rules)
        chains["postrouting"] = ("{ type filter hook postrouting priority 110; policy accept; }", rules)
        self.update(sets, chains)
        return contexts


class DestinationEnrichment:
    def __init__(self):
        self.requests = queue.Queue(64)
        self.cache = {}
        self.pending = set()
        self.lock = threading.Lock()
        self.generation = 0

    def annotate(self, rows, ptr=True, geo=True):
        with self.lock:
            for row in rows:
                address = row["destination"]
                if "/" in address or not address or row.get("domain"):
                    continue
                kinds = []
                if ptr and not row.get("domainKnown"):
                    kinds.append("ptr")
                if geo:
                    kinds.append("geo")
                for kind in kinds:
                    key = (address, kind)
                    expires, info = self.cache.get(key, (0, {}))
                    if expires > time.monotonic():
                        row.update(info)
                    elif key not in self.pending:
                        try:
                            self.requests.put_nowait((self.generation, key))
                        except queue.Full:
                            return
                        self.pending.add(key)

    def hostnames(self):
        now = time.monotonic()
        with self.lock:
            return {address: info["hostname"] for (address, kind), (expires, info) in self.cache.items()
                    if kind == "ptr" and expires > now and info.get("hostname")}

    @staticmethod
    def resolve(address, kind):
        if kind == "ptr":
            import dns.resolver
            from .DestinationDomains import domain_name

            resolver = dns.resolver.Resolver()
            answers = resolver.resolve_address(address, lifetime=2)
            name = domain_name(answers[0].target.to_text())
            return {"hostname": name} if name else {}

        result = {}
        helper = which("mmdblookup")
        if helper:
            for path, key, fields in (
                ("/usr/share/GeoIP/GeoLite2-Country.mmdb", "country", ["country", "iso_code"]),
                ("/usr/share/GeoIP/GeoLite2-ASN.mmdb", "asn", ["autonomous_system_number"]),
            ):
                if Path(path).is_file():
                    response = subprocess.run([helper, "--file", path, "--ip", address, *fields],
                                              capture_output=True, text=True, timeout=2)
                    value = re.search(r'"([A-Z]{2})" <utf8_string>|(\d+) <uint32>', response.stdout)
                    if value:
                        result[key] = value[1] or "AS" + value[2]
        return result

    def background(self):
        import dns.exception
        lower_priority()
        next_ptr = 0
        while True:
            generation, key = self.requests.get()
            if key[1] == "ptr":
                time.sleep(max(0, next_ptr - time.monotonic()))
                next_ptr = time.monotonic() + 0.5
            with self.lock:
                if generation != self.generation:
                    continue
            try:
                info = self.resolve(*key)
            except (OSError, ValueError, dns.exception.DNSException, subprocess.SubprocessError):
                info = {}
            with self.lock:
                if generation != self.generation:
                    continue
                if len(self.cache) >= 4096:
                    self.cache.pop(next(iter(self.cache)))
                self.cache[key] = (time.monotonic() + (3600 if info else 300), info)
                self.pending.remove(key)

    def clear(self):
        with self.lock:
            self.generation += 1
            self.cache.clear()
            self.pending.clear()
            while True:
                try:
                    self.requests.get_nowait()
                except queue.Empty:
                    break


class DestinationCollector:
    def __init__(self, split):
        self.store = DestinationStore(split)
        self.gaming = GamingSessions(self.store)
        self.split = split
        self.firewall = CollectorFirewall(Path("db/wgdcollect"))
        self.enrichment = DestinationEnrichment()
        from .DestinationDNS import DestinationDNS
        self.dns = DestinationDNS(split, self.store)
        from .DestinationExplorer import DestinationExplorer
        self.explorer = self.store.explorer = DestinationExplorer(
            self.store, self.gaming, self.dns.domains, enrichment=self.enrichment)
        from .GameAnalytics import GameAnalytics
        self.analytics = self.store.analytics = GameAnalytics(self.store, self.explorer)
        self.runtime = {"running": False, "lastFlush": None, "accounting": False, "error": None,
                        "warning": None, "lostEvents": 0, "expiredAttribution": 0, "gamingReady": None}
        self.batch = {}
        self.history_batch = []
        self.batch_id = None
        self.session_batch = []
        self.session_batch_id = None
        self.active = {}
        self.sample_number = 0
        self.resume_sampling = False
        self.generation = None
        self.last_loss_log = None
        self.kernel_drops = None
        self.drop_notice_until = 0

    def status(self):
        settings = self.store.settings()
        settings.pop("_lastBatch", None)
        clients = self.store.clients()
        known = {(client["ingress"], client["peer"]) for client in clients}
        clients.extend({"ingress": ingress, "peer": peer, "name": f"Unavailable peer ({peer})"}
                       for ingress, peer in settings["excluded"] if (ingress, peer) not in known)
        return {"settings": settings, "clients": clients, "dns": self.dns.status(),
                **self.runtime, **self.store.info()}

    def start(self):
        threading.Thread(target=self.background, name="destination-collector", daemon=True).start()
        threading.Thread(target=self.enrichment.background, name="destination-enrichment", daemon=True).start()
        self.dns.start()

    def analytics_worker(self):
        while True:
            try:
                self.analytics.maintain()
            except Exception:
                LOGGER.exception("Game analytics maintenance failed")
            time.sleep(30)

    def background(self):
        try:
            lower_priority()
            self.firewall.state_path.mkdir(mode=0o700, exist_ok=True)
            with (self.firewall.state_path / "lock").open("a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                threading.Thread(target=self.analytics_worker, name="game-analytics", daemon=True).start()
                self.supervise()
        except Exception as error:
            LOGGER.exception("Could not start destination collector")
            self.runtime.update(running=False, error=str(error))

    def supervise(self):
        while True:
            try:
                self.collect()
            except Exception as error:
                changed = self.runtime["error"] != str(error)
                if changed:
                    LOGGER.exception("Destination collector will retry")
                self.runtime.update(running=False, error=str(error), gamingReady=None)
                try:
                    self.firewall.update({}, {})
                except Exception:
                    if changed:
                        LOGGER.exception("Could not remove collector firewall table")
                time.sleep(5)

    @staticmethod
    def subscription():
        from pyroute2.netlink import NETLINK_NETFILTER
        from pyroute2.netlink.marshal import Marshal
        from pyroute2.netlink.nfnetlink.nfctsocket import nfct_msg

        decoder = Marshal()
        decoder.msg_map = {NEW_TYPE: nfct_msg, DESTROY_TYPE: nfct_msg}
        stream = None
        try:
            stream = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_NETFILTER)
            stream.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1024 * 1024)
            stream.settimeout(0.5)
            stream.bind((0, NEW_AND_DESTROY))
        except OSError as error:
            if stream is not None:
                stream.close()
            raise RoutingError(f"Conntrack subscription failed. Check nf_conntrack_netlink and CAP_NET_ADMIN: {error}") from error
        return stream, decoder

    @staticmethod
    def accounting():
        path = NETFILTER_SYSCTL / "nf_conntrack_acct"
        warnings = []
        try:
            if path.read_text().strip() != "1":
                path.write_text("1\n")
                if not Path("/.dockerenv").exists() and not Path("/run/.containerenv").exists():
                    try:
                        with ACCT_DROPIN.open("x") as handle:
                            handle.write(ACCT_CONFIG)
                    except FileExistsError:
                        if ACCT_DROPIN.read_text() != ACCT_CONFIG:
                            warnings.append("An existing sysctl drop-in needs to persist conntrack accounting.")
                    except OSError:
                        warnings.append("Conntrack accounting is enabled at runtime. Persist it in sysctl.d.")
            if path.read_text().strip() != "1":
                raise OSError("accounting remains disabled")
        except OSError:
            return False, ("Conntrack accounting is unavailable. Connection counts are still collected. "
                           "Enable net.netfilter.nf_conntrack_acct=1 in this network namespace; "
                           "only new connections get byte and packet counters.")
        return True, " ".join(warnings)

    def sample(self, labels, protected, general, capture):
        from pyroute2.netlink.nfnetlink.nfctsocket import NFCTSocket

        if not labels:
            return
        self.sample_number += 1
        with NFCTSocket(nfgen_family=socket.AF_UNSPEC) as socket_dump:
            for entry in socket_dump.dump():
                self.record(entry, labels, protected, general, capture, sampled=True)
                if max(len(self.history_batch), len(self.session_batch)) >= BATCH_SIZE:
                    self.flush(cleanup=False)
        self.resume_sampling = False
        # A DESTROY can be queued while the dump is in progress. Give it a full
        # interval to arrive before reclaiming attribution for a missing entry.
        for flow, attribution in list(self.active.items()):
            if attribution.sample < self.sample_number - 1:
                del self.active[flow]

    def table_warning(self):
        messages = []
        now = time.monotonic()
        try:
            count = int((NETFILTER_SYSCTL / "nf_conntrack_count").read_text())
            maximum = int((NETFILTER_SYSCTL / "nf_conntrack_max").read_text())
            if maximum and count >= maximum * 0.9:
                messages.append(f"Conntrack table is near capacity ({count}/{maximum}).")
        except (OSError, ValueError):
            pass
        if which("conntrack"):
            try:
                counters = run("conntrack", "-S")
                drops = sum(int(value) for value in re.findall(r"\b(?:drop|early_drop)=(\d+)", counters))
                if self.kernel_drops is not None and drops > self.kernel_drops:
                    self.drop_notice_until = now + 300
                self.kernel_drops = drops
            except RoutingError:
                pass
        if self.drop_notice_until > now:
            messages.append("The kernel reported conntrack drops. Traffic totals may be incomplete.")
        return " ".join(messages)

    def inventory(self, settings, capture=None):
        with self.split.engine.connect() as connection:
            slots = {name: slot for slot, name in connection.execute(self.split.targets.select())}
            paths = defaultdict(dict)
            table = self.split.rules
            query = db.select(table.c.ingress, table.c.target).where(table.c.enabled.is_(True)).distinct()
            for ingress, target in connection.execute(query):
                if target in slots:
                    paths[ingress][target] = slots[target]
        interfaces, _, protected = self.split.network_state(())
        excluded = {tuple(item) for item in settings["excluded"]}
        clients = defaultdict(dict)
        for ingress, info in interfaces.items():
            if info["managed"] and info["up"]:
                for peer, data in info["peers"].items():
                    in_capture = capture and (ingress, peer) == (capture["ingress"], capture["peer"])
                    if (ingress, peer) not in excluded and (settings["enabled"] or in_capture):
                        for address in data["addresses"]:
                            clients[ingress][address] = peer
        try:
            labels = self.firewall.sync(settings["generation"], clients, paths, protected)
        except RoutingError as error:
            raise RoutingError(f"Collector tagging requires nftables and kernel conntrack labels: {error}") from error
        return labels, protected

    def collect(self):
        from pyroute2.netlink.exceptions import NetlinkError

        stream = None
        next_config = next_inventory = next_sample = next_flush = next_cleanup = 0
        labels, protected = {}, {}
        accounting_notice = sample_warning = ""
        interval = 0
        capture = None
        try:
            while True:
                now = time.monotonic()
                if now >= next_config:
                    next_config = now + 2
                    settings = self.store.settings()
                    new_capture = self.gaming.active()
                    if new_capture != capture:
                        self.flush(cleanup=False)
                        capture = new_capture
                        self.runtime["gamingReady"] = None
                        next_inventory = 0
                    if interval != settings["flushSeconds"]:
                        interval = settings["flushSeconds"]
                        next_flush = now + interval
                    if settings["generation"] != self.generation:
                        self.resume_sampling = False
                        if self.generation is None and (settings["enabled"] or capture) and which("nft"):
                            tables = nft_objects(run("nft", "-j", "list", "tables"), "table")
                            self.resume_sampling = any(item["family"] == "inet" and item["name"] == self.firewall.table
                                                       for item in tables)
                        self.batch.clear()
                        self.history_batch.clear()
                        self.batch_id = None
                        self.active.clear()
                        self.generation = settings["generation"]
                        if stream is not None:
                            stream.close()
                            stream = None
                        labels = {}
                        self.runtime["gamingReady"] = None
                        next_inventory = 0
                    if settings["enabled"] and settings["expires"] and settings["expires"] <= time.time():
                        self.flush(cleanup=True, expired=True)
                        self.store.expire(self.generation)
                        next_config = 0
                        continue
                    if not settings["enabled"] and not capture:
                        if stream is not None:
                            stream.close()
                            stream = None
                        if now >= next_inventory:
                            if which("nft"):
                                self.firewall.update({}, {})
                            next_inventory = now + 10
                        self.runtime.update(running=False, accounting=False, error=None, warning=None, gamingReady=None)
                    elif stream is None:
                        if self.batch_id is not None or self.session_batch_id is not None:
                            self.flush(cleanup=True)
                        events = NETFILTER_SYSCTL / "nf_conntrack_events"
                        if events.is_file() and events.read_text().strip() == "0":
                            raise RoutingError("Conntrack events are disabled in this network namespace.")
                        stream, decoder = self.subscription()
                        accounting, accounting_notice = self.accounting()
                        self.runtime["accounting"] = accounting
                        sample_warning = ""
                        next_sample = 0
                        next_flush = now + settings["flushSeconds"]

                if stream is None:
                    if now >= next_cleanup:
                        self.flush(cleanup=True)
                        next_cleanup = now + 60
                    time.sleep(1)
                    continue

                if now >= next_inventory:
                    labels, protected = self.inventory(settings, capture) if capture else self.inventory(settings)
                    ready = capture and any(
                        ingress == capture["ingress"] and capture["peer"] in peers.values()
                        for ingress, peers, _ in labels.values())
                    warning = " ".join(filter(None, (accounting_notice, sample_warning, self.table_warning(),
                        "" if labels else "Waiting for active WireGuard peers with individual tunnel IPs.")))
                    self.runtime.update(running=True, error=None, warning=warning or None,
                                        gamingReady=capture["id"] if ready else None)
                    next_inventory = now + 5

                if labels and (now >= next_sample or now >= next_flush):
                    general = settings["enabled"] and (not settings["expires"] or time.time() < settings["expires"])
                    try:
                        self.sample(labels, protected, general, capture)
                    except (NetlinkError, OSError, RuntimeError) as error:
                        message = f"Could not read live conntrack counters: {error}"
                        if sample_warning != message:
                            LOGGER.warning(message)
                        sample_warning = message
                    else:
                        sample_warning = ""
                    next_sample = now + min(interval, 15)
                if now >= next_flush or max(len(self.history_batch), len(self.session_batch)) >= BATCH_SIZE:
                    self.flush(cleanup=True)
                    next_flush = now + settings["flushSeconds"]

                try:
                    data, _, flags, sender = stream.recvmsg(262144)
                    if flags & socket.MSG_TRUNC:
                        self.report_loss()
                    elif sender[0] == 0:
                        for event in decoder.parse(data):
                            if max(len(self.history_batch), len(self.session_batch)) >= BATCH_SIZE:
                                self.flush(cleanup=True)
                            general = settings["enabled"] and (
                                not settings["expires"] or time.time() < settings["expires"])
                            self.record(event, labels, protected, general=general, capture=capture)
                except socket.timeout:
                    pass
                except OSError as error:
                    if error.errno != errno.ENOBUFS:
                        raise
                    self.report_loss()
        finally:
            if stream is not None:
                stream.close()

    def report_loss(self):
        self.runtime["lostEvents"] += 1
        now = time.monotonic()
        if self.last_loss_log is None or now - self.last_loss_log >= 60:
            LOGGER.warning("Conntrack event buffer overflow, destination totals may be incomplete")
            self.last_loss_log = now

    def record(self, event, labels, protected, general=True, capture=None, sampled=False):
        event_type = event["header"]["type"]
        context = None
        if sampled or event_type == NEW_TYPE:
            label = event.get_attr("CTA_LABELS")
            context = labels.get(label >> LABEL_START) if isinstance(label, int) else None
            if context is None:
                return
        elif event_type != DESTROY_TYPE or not self.active:
            return
        original = event.get_attr("CTA_TUPLE_ORIG")
        if original is None:
            return
        ips, transport = original.get_attr("CTA_TUPLE_IP"), original.get_attr("CTA_TUPLE_PROTO")
        if ips is None or transport is None:
            return
        source = ips.get_attr("CTA_IP_V4_SRC") or ips.get_attr("CTA_IP_V6_SRC")
        address = ips.get_attr("CTA_IP_V4_DST") or ips.get_attr("CTA_IP_V6_DST")
        proto_number = transport.get_attr("CTA_PROTO_NUM")
        protocol = PROTOCOL_NAMES.get(proto_number)
        if not protocol or not source or not address:
            return
        port = transport.get_attr("CTA_PROTO_DST_PORT") if protocol != "icmp" else 0
        if port is None:
            return
        source_port = (transport.get_attr("CTA_PROTO_SRC_PORT") if protocol != "icmp" else
                       transport.get_attr("CTA_PROTO_ICMP_ID" if proto_number == 1 else "CTA_PROTO_ICMPV6_ID"))
        flow = (event.get_attr("CTA_ID"), event.get_attr("CTA_ZONE") or 0, source, address,
                proto_number, source_port, port)
        seen_ms = now_ms()
        now = seen_ms // 1000
        counters = dict.fromkeys(COUNTERS, 0)
        attribution = self.active.get(flow)
        baseline = sampled and attribution is None
        if sampled or event_type == NEW_TYPE:
            ingress, peers, path = context
            peer = peers.get(source)
            if not peer or not address_allowed(ipaddress.ip_address(address), protected):
                return
            capture_id = None
            if (not sampled and capture and (ingress, peer) == (capture["ingress"], capture["peer"])
                    and capture["started_at"] <= seen_ms < capture["deadline"]):
                capture_id = capture["id"]
            if attribution is None:
                if not general and not capture_id:
                    return
                if len(self.active) >= MAX_ACTIVE:
                    self.runtime["expiredAttribution"] += 1
                    return
                values = {"key": row_key(ingress, peer, address, protocol, port), "ingress": ingress, "peer": peer,
                          "source": source, "destination": address, "protocol": protocol, "port": port,
                          "first_seen": now, "path": path}
                count = not sampled or not self.resume_sampling
                attribution = self.active[flow] = ActiveFlow(values, general, capture_id, count,
                                                              sample=self.sample_number)
                counters["connections"] = int(count)
            elif not sampled:
                if attribution.counted:
                    return
                attribution.counted = True
                attribution.capture_id = capture_id
                counters["connections"] = 1
        else:
            if attribution is None:
                return
            del self.active[flow]
            if not address_allowed(ipaddress.ip_address(address), protected):
                return
        if sampled:
            attribution.sample = self.sample_number
        if sampled or event_type == DESTROY_TYPE:
            for direction, label in (("up", "ORIG"), ("down", "REPLY")):
                values = event.get_attr(f"CTA_COUNTERS_{label}")
                if values is not None:
                    for unit in ("bytes", "packets"):
                        name = f"{unit}_{direction}"
                        total = values.get_attr(f"CTA_COUNTERS_{unit.upper()}") or 0
                        # The first snapshot of a pre-existing flow is a baseline.
                        previous = attribution.totals.get(name, total if baseline else 0)
                        counters[name] = max(0, total - previous)
                        attribution.totals[name] = max(previous, total)
        if not any(counters.values()):
            return
        values = {**attribution.row, "last_seen": now}
        if capture and attribution.capture_id == capture["id"]:
            capture_id = attribution.capture_id
            self.session_batch.append((capture_id, seen_ms, {**values, **counters}))
        if general and attribution.general:
            self.history_batch.append((now, {**values, **counters}))
            row = self.batch.setdefault(values["key"], {**values, **dict.fromkeys(COUNTERS, 0)})
            row.update(source=source, path=values["path"], last_seen=now)
            row["first_seen"] = min(row["first_seen"], values["first_seen"])
            for name in COUNTERS:
                row[name] += counters[name]

    def flush(self, cleanup, expired=False):
        if self.batch and self.batch_id is None:
            self.batch_id = str(uuid.uuid4())
        if self.store.flush(self.generation, list(self.batch.values()), cleanup,
                            expired=expired, batch_id=self.batch_id, history=self.history_batch):
            self.runtime["lastFlush"] = int(time.time())
        self.batch.clear()
        self.history_batch.clear()
        self.batch_id = None
        if self.session_batch and self.session_batch_id is None:
            self.session_batch_id = str(uuid.uuid4())
        self.gaming.flush(self.session_batch, self.session_batch_id, cleanup)
        self.session_batch.clear()
        self.session_batch_id = None


def migrate_down():
    """Remove only collector-owned state. Run with the panel stopped."""
    from types import SimpleNamespace
    from .DatabaseConnection import ConnectionString

    engine = db.create_engine(ConnectionString("wgdashboard"))
    store = DestinationStore(SimpleNamespace(engine=engine), migrate=False)
    store.metadata.drop_all(engine)


if __name__ == "__main__":
    if sys.argv[1:] != ["--down"]:
        raise SystemExit("Usage: python -m modules.DestinationCollector --down")
    migrate_down()
