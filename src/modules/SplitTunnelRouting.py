"""Linux routing and firewall state owned by WGDashboard split tunneling."""

import ipaddress
import json
import os
import re
import subprocess
import tempfile
import time
from pathlib import Path
from shutil import which


TABLE = "wgdsplit"
OWNER = "wgd_owner_v1"
SLOTS = 256
TABLE_BASE = 42000
PRIORITY_BASE = 12000
PROTOCOL = 242
MASK = 0xffffff00
MARK_PREFIX = 0x57400000
MARK_PREFIX_MASK = 0xfffe0000
ROUTE_METRIC = 10
THROW_METRIC = 42760


class RoutingError(RuntimeError):
    pass


def mark(slot):
    return MARK_PREFIX | ((slot + 1) << 8)


def run(*args, **kwargs):
    try:
        return subprocess.run(
            args, check=True, capture_output=True, text=True, timeout=10,
            env={**os.environ, "LC_ALL": "C"}, **kwargs
        ).stdout
    except subprocess.CalledProcessError as error:
        raise RoutingError(f"{args[0]}: {error.stderr.strip()[:500]}") from error
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RoutingError(str(error)) from error


def ip_json(*args):
    return json.loads(run("ip", "-N", "-j", *args))


def number(value):
    try:
        return int(str(value), 0)
    except ValueError:
        return None


def nft_objects(result, name):
    return [entry[name] for entry in json.loads(result)["nftables"] if name in entry]


def collapse(networks):
    return tuple(str(net) for net in ipaddress.collapse_addresses(networks))


class SplitTunnelRouting:
    table = TABLE
    owner = OWNER

    def __init__(self, state_path):
        self.state_path = state_path
        self.sets = {}
        self.chains = {}
        self.table_handle = None

    def snapshot(self, first_name="before-first-change.json"):
        data = {
            "nftables": run("nft", "list", "ruleset"),
            "ip4_rules": run("ip", "-4", "rule", "show"),
            "ip6_rules": run("ip", "-6", "rule", "show"),
            "ip4_routes": run("ip", "-4", "route", "show", "table", "all"),
            "ip6_routes": run("ip", "-6", "route", "show", "table", "all"),
        }
        for command in ("iptables-save", "ip6tables-save"):
            # A host using nftables exclusively might not install the legacy tools.
            if which(command):
                data[command] = run(command)
        with tempfile.NamedTemporaryFile(mode="w", dir=self.state_path, delete=False) as handle:
            path = Path(handle.name)
            try:
                json.dump(data, handle, indent=2)
                handle.flush()
                os.fsync(handle.fileno())
                first = self.state_path / first_name
                if not first.exists():
                    os.link(path, first)
                path.replace(self.state_path / "before-last-change.json")
            finally:
                path.unlink(missing_ok=True)

    @staticmethod
    def policy_args(slot):
        return ("priority", str(PRIORITY_BASE + slot), "fwmark", f"{mark(slot):#x}/{MASK:#x}",
                "lookup", str(TABLE_BASE + slot), "protocol", str(PROTOCOL))

    @staticmethod
    def own_policy(policy, slot):
        return (number(policy.get("priority")) == PRIORITY_BASE + slot
                and number(policy.get("table")) == TABLE_BASE + slot
                and number(policy.get("fwmark")) == mark(slot)
                and number(policy.get("fwmask")) == MASK
                and number(policy.get("protocol")) == PROTOCOL
                and policy.get("src", "all") == "all"
                and policy.keys() <= {"priority", "table", "fwmark", "fwmask", "protocol", "src"})

    @staticmethod
    def route_args(route, table):
        kind, device = route
        if kind == "throw":
            entry = ("throw", "default", "metric", str(THROW_METRIC))
        else:
            entry = ("default", "dev", device, "metric", str(ROUTE_METRIC))
        return (*entry, "table", str(table), "proto", str(PROTOCOL))

    def routing_changes(self, slots, active):
        before, after = [], []
        for family in (4, 6):
            ip = ("ip", f"-{family}")
            policies = ip_json(f"-{family}", "rule", "show")
            routes = ip_json(f"-{family}", "route", "show", "table", "all")
            for name, slot in slots.items():
                if name == "@direct":
                    continue
                table = TABLE_BASE + slot
                enabled = (name, family) in active
                own = [entry for entry in policies if self.own_policy(entry, slot)]
                occupied = [entry for entry in policies if entry not in own and (
                    number(entry.get("priority")) == PRIORITY_BASE + slot
                    or number(entry.get("table")) == table
                    or (number(entry.get("fwmark")) == mark(slot) and number(entry.get("fwmask")) == MASK)
                )]
                current = set()
                for route in routes:
                    if number(route.get("table")) != table:
                        continue
                    kind = route.get("type", "unicast")
                    if (number(route.get("protocol")) == PROTOCOL and route["dst"] == "default"
                            and kind in ("throw", "9", 9) and route.get("metric") == THROW_METRIC):
                        current.add(("throw", None))
                    elif (number(route.get("protocol")) == PROTOCOL and route["dst"] == "default"
                          and kind in ("unicast", "1", 1) and route.get("metric") == ROUTE_METRIC
                          and route.get("dev") == name and not route.get("gateway")):
                        current.add(("unicast", name))
                    else:
                        occupied.append(route)

                if enabled and occupied:
                    raise RoutingError(f"Routing table {table} or priority {PRIORITY_BASE + slot} is already in use.")
                desired = {("throw", None), ("unicast", name)} if enabled else set()
                for route in sorted(desired - current):
                    before.append((*ip, "route", "add", *self.route_args(route, table)))
                if enabled and not own:
                    before.append((*ip, "rule", "add", *self.policy_args(slot)))
                for _ in range(len(own) - int(enabled and bool(own))):
                    after.append((*ip, "rule", "del", *self.policy_args(slot)))
                for route in sorted(current - desired, reverse=True):
                    after.append((*ip, "route", "del", *self.route_args(route, table)))
        return before, after

    def firewall_batch(self, sets, chains):
        existing = nft_objects(run("nft", "-a", "-j", "list", "tables"), "table")
        table = next((entry for entry in existing if entry["family"] == "inet" and entry["name"] == self.table), None)
        handle = table["handle"] if table else None
        if not chains and not table:
            return []
        live = None
        if table and handle != self.table_handle:
            live = run("nft", "-j", "-t", "list", "table", "inet", self.table)
            if not any(entry["name"] == self.owner for entry in nft_objects(live, "chain")):
                raise RoutingError(f"nftables table {self.table} is already in use.")
        if not chains:
            return [f"delete table inet {self.table}"]

        prefix = f"inet {self.table}"
        batch = []
        old_sets, old_chains = self.sets, self.chains
        if not table:
            batch.extend((f"add table {prefix}", f"add chain {prefix} {self.owner}"))
            old_sets, old_chains = {}, {}
        elif live:
            live_sets = nft_objects(live, "set")
            kept = {entry["name"]: sets[entry["name"]] for entry in live_sets
                    if entry["name"] in sets and sets[entry["name"]][0] in ("fallback4", "fallback6")
                    and "timeout" in entry.get("flags", [])}
            if kept:
                # A panel restart may find live fail-open tuples that outlived conntrack.
                # Rebuild the static rules without discarding these temporary entries.
                names = [entry["name"] for entry in nft_objects(live, "chain") if entry["name"] != self.owner]
                if any(not re.fullmatch(r"[a-zA-Z0-9_]+", name)
                       for name in [*names, *(entry["name"] for entry in live_sets)]):
                    raise RoutingError(f"Unexpected object name in owned table {self.table}.")
                batch.extend(f"flush chain {prefix} {name}" for name in names)
                batch.extend(f"delete chain {prefix} {name}" for name in names)
                batch.extend(f"delete set {prefix} {entry['name']}" for entry in live_sets
                             if entry["name"] not in kept)
            else:
                batch.extend((f"delete table {prefix}", f"add table {prefix}", f"add chain {prefix} {self.owner}"))
            old_sets, old_chains = kept, {}

        for name, (family, interval, values) in sets.items():
            if name in old_sets and old_sets[name] == sets[name]:
                continue
            if name in old_sets:
                batch.append(f"flush set {prefix} {name}")
            else:
                flags = " flags interval;" if interval else ""
                if family == "trial":
                    datatype, flags = "nf_proto", " flags timeout;"
                elif family in ("fallback4", "fallback6"):
                    address = f"ipv{family[-1]}_addr"
                    datatype = f"iface_index . {address} . {address} . inet_proto . inet_service . inet_service"
                    flags = " flags dynamic,timeout; timeout 180s; size 65536;"
                else:
                    datatype = {"port": "inet_service", "nf_proto": "nf_proto"}.get(family, f"ipv{family}_addr")
                batch.append(f"add set {prefix} {name} {{ type {datatype};{flags} }}")
            if family == "trial":
                remaining = values[0] - int(time.time())
                values = tuple(f"ipv{version} timeout {remaining}s" for version in (4, 6)) if remaining > 0 else ()
            for offset in range(0, len(values), 512):
                elements = ", ".join(values[offset:offset + 512])
                batch.append(f"add element {prefix} {name} {{ {elements} }}")

        # Flush changed chains before deleting any chain/set they reference.
        for name in old_chains:
            if old_chains[name] != chains.get(name):
                batch.append(f"flush chain {prefix} {name}")
        for name in old_chains.keys() - chains.keys():
            batch.append(f"delete chain {prefix} {name}")
        for name in old_sets.keys() - sets.keys():
            batch.append(f"delete set {prefix} {name}")

        for name, (hook, rules) in chains.items():
            if name not in old_chains:
                batch.append(f"add chain {prefix} {name} {hook}")
        for name, (_, rules) in chains.items():
            if old_chains.get(name) != chains[name]:
                batch.extend(f"add rule {prefix} {name} {rule}" for rule in rules)
        return batch

    def apply(self, slots, active, sets, chains):
        before, after = self.routing_changes(slots, active)
        batch = self.firewall_batch(sets, chains)
        if not (before or after or batch):
            return
        script = "\n".join(batch) + "\n"
        if batch:
            run("nft", "-c", "-f", "-", input=script)
        self.snapshot()
        for command in before:
            run(*command)
        if batch:
            self.commit_firewall(script, sets, chains)
        for command in after:
            run(*command)

    def commit_firewall(self, script, sets, chains):
        self.table_handle = None
        run("nft", "-f", "-", input=script)
        tables = nft_objects(run("nft", "-a", "-j", "list", "tables"), "table")
        self.table_handle = next((entry["handle"] for entry in tables
                                  if entry["family"] == "inet" and entry["name"] == self.table), None)
        self.sets, self.chains = sets, chains
