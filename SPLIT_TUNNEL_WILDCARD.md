# Wildcard Split Tunnel

Use `*`, `0.0.0.0/0` or `::/0` in the IP-only destination field to create one dual-family wildcard. Select a different WireGuard or AmneziaWG interface and an explicit client scope. Start with one disposable test client. Use **Dry run** to review the projected owned nftables rules and iproute2 commands. The preview assumes the target has passed health checks and shows any unresolved endpoint or forwarding warnings.

## Routing and safety

For a new flow, protected exceptions win, then **Direct (main route)**, IP and ports, IP/CIDR, ports only, wildcard, and finally the main route. A specific winner whose target is unavailable normally falls back to main. An active wildcard IPv6 forwarding guard still blocks unprotected, unmatched IPv6 traffic if the wildcard target has no complete IPv6 route. Direct rules may carve out public IPs, ports or tagged groups. Wildcards can belong to tags, and disabling their tag disables them. Enable each wildcard individually so each peer scope is explicitly acknowledged and tested.

The wildcard classifier uses the WireGuard ingress and its source network set. There is no wildcard destination set. The target's IPv4 peer must have an endpoint and a complete AllowedIPs default route. A healthy target with a complete IPv6 route and usable MTU also carries IPv6. Otherwise a forward-only guard drops that scope's public IPv6 unless an exception or an actually routed specific rule applies. A wildcard in fail-open allows ordinary routing for both address families. Local services retain the kernel's local route, and the IPv6 guard operates only on forwarded packets.

The feature reuses the target's existing fwmark, policy table, default device route and throw fallback. It also reuses scoped masquerading and TCP MSS clamping. The panel warns on strict reverse-path filtering and disabled forwarding. Its protection includes local addresses and local routes, private and multicast ranges, client tunnel subnets, management ports, and configured and live tunnel endpoints. Hostname resolution is refreshed in the background. An unresolved configured tunnel endpoint takes wildcards out of service and appears in health status. For management ports outside the panel's namespace, populate `WGD_SPLIT_PROTECTED_PORTS`.

New eligible tracked flows receive the target mark and a wildcard conntrack label. Established connections on the main path remain there until reconnect. Established wildcard flows keep their route while the match and target stay eligible. Changing the egress can invalidate the kernel's NAT binding. Use **Disconnect scoped flows** for an immediate cutover. It deletes conntrack entries only for unambiguous individual client source addresses, and may interrupt those clients. Routed prefixes, shared addresses and server addresses are excluded. Explicit Direct exceptions take priority before restoring a wildcard mark. Scoped forwarded traffic needs normal conntrack processing for wildcard NAT. Audit any pre-existing `NOTRACK` rules as well as uses of the same fwmark bit range or conntrack label bit 95.

The watchdog polls the live network about every two seconds. The handshake default is 180 seconds, with checks every 10 seconds, two failures to fail open, and two successes to recover. A down or missing interface fails open on the next reconciliation. A quiet peer may need `PersistentKeepalive` for healthy recovery. Configure optional per-target probes with a JSON map, for example `WGD_WILDCARD_PROBES={"wireguard-free":"10.88.0.2"}`. The probe is ICMP and is bound to the target interface. Choose an address reachable on that interface even when the policy table is withdrawn. A handshake or a probe to the tunnel peer alone does not establish that it has internet egress.

Panel environment settings are `WGD_WILDCARD_INTERVAL`, `WGD_WILDCARD_HANDSHAKE_AGE`, `WGD_WILDCARD_FAILURES` and `WGD_WILDCARD_RECOVERIES`. Starting a wildcard opens a 60-second persisted trial with a kernel timeout gate. Confirm after the rule reports healthy and the test succeeds. On expiry the kernel gate stops marking and blocking even if the panel is unavailable. Reconciliation then disables the rule in the database. After confirmation, remote health monitoring requires the panel process to be running. The first wildcard backup is displayed in the panel under the data directory as `db/wgdsplit/before-first-wildcard.json`.

## Verify in an isolated VM

1. Keep a second SSH session open to the server through its normal management path. Confirm that the panel is reachable and note the current WireGuard endpoint and public IPs.
2. On two peers, verify the baseline with `curl -4 https://api.ipify.org` and, where IPv6 is available, `curl -6 https://api64.ipify.org`. Test DNS with `dig @10.0.0.1 example.com` if that is the panel's WireGuard DNS address.
3. Start a wildcard trial for only one peer. Check management access, the latest WireGuard handshake and DNS. Run the public-IP checks again. The selected peer should use the target's public IPv4. For an IPv4-only target, its public IPv6 probe should fail while the wildcard is healthy. The unselected peer should keep its usual routes.
4. Add a specific IP/port rule pointing to a different target and a Direct exception. Use **Effective routing** and generate each test on a fresh connection. Leave one safety trial unconfirmed, check that it expires, and confirm a separate successful trial.
5. In the VM, stop the remote peer while leaving the local target interface up. Verify fail-open after the configured threshold. Restore the remote peer and check recovery. Verify interface-down fallback separately. Repeat reconcile, restart the panel and repeat after a VM reboot. Compare the owned policies and routes for duplicates.

Run the following on the server or in the panel's network namespace. Substitute the actual mark, table, ingress and client address from the panel.

```sh
wg show all endpoints
wg show wireguard-free latest-handshakes
ip -4 rule show protocol 242
ip -6 rule show protocol 242
ip -4 route show table 42000
ip -6 route show table 42000
ip -4 route get 1.1.1.1 from 10.0.0.2 iif wg0 mark 0x57400100
nft list table inet wgdsplit
iptables -t mangle -S
conntrack -L -f ipv4 --orig-src 10.0.0.2 -o extended
sysctl net.ipv4.ip_forward net.ipv4.conf.all.rp_filter net.ipv6.conf.all.forwarding
PYTHONPATH=src python -m unittest discover -s tests -p test_split_tunnel_wildcard.py
```

The feature uses nftables sets. Inspect legacy ipset separately with `ipset list` where installed.

## Emergency and rollback

Use **Disable all wildcard rules** in the panel or run from the panel's installed `src` directory:

```sh
sudo ./venv/bin/python -m modules.SplitTunnelWildcard --disable-all
```

In Docker, run the command in the WGDashboard network namespace and its database working directory. The emergency operation disables wildcard entries and immediately disarms the owned wildcard gate. The running panel then reconciles the unused wildcard routing objects. Ordinary split rules and tags remain usable.

Remove or explicitly convert all wildcard and Direct rules before downgrade, then stop the panel, take a database backup and run:

```sh
./venv/bin/python -m modules.SplitTunnelWildcard --down
```

The migration removes only the safety trial table and refuses to downgrade while a wildcard or Direct rule is still present.
