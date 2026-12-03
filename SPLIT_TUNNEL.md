# Split Tunnel Rules

For full-tunnel client scopes and emergency disable, see [Wildcard Split Tunnel](SPLIT_TUNNEL_WILDCARD.md).

For protocol and destination-port matches, see [Port-based Split Tunnel](SPLIT_TUNNEL_PORTS.md).

In the WGDashboard admin panel, open **Split Tunnel Rules**. Choose the client-facing WireGuard interface, an outbound WireGuard interface, and a destination IP or CIDR. A CIDR must start at its network address. Choose **All clients** or select specific peers on the client interface. Peer source matching uses the live, individual tunnel addresses assigned as `/32` or `/128` on the server. A peer that has only routed subnets needs a separate host entry for its own tunnel address.

Bulk import applies the same interface, scope, note, and enabled status to up to 10,000 IP/CIDR lines in one operation. Export downloads either the destination list for bulk import or JSON with all rule settings. If rules overlap for the same peer and destination, the first target interface in name order wins. If that target cannot carry the packet, it uses normal routing. Disable conflicting rules if a different target should take precedence.

## Server setup

- Install `iproute2` and `nftables` on Linux. The Docker image built from this repository includes both. WGDashboard needs network administration privileges in the namespace that contains the client and outbound interfaces. Enable forwarding for the address families you use and allow that forwarded traffic in your existing firewall. Keep the existing default route and default-egress NAT.
- If IPv4 replies entering the outbound tunnel are rejected by strict reverse-path filtering, set `rp_filter` to loose mode (`2`) on that interface. Strict mode can reject these replies when the reverse lookup points to the normal egress.
- Bring up each outbound tunnel using your existing service or startup process. Assign it a tunnel address for each family it forwards and configure an outbound peer with an endpoint and `AllowedIPs` covering the intended destinations. Set `Table = off` on outbound `wg-quick` configurations when their automatic routes would change the host's default path or install routes for these same destinations. With `Table = off`, the feature supplies its own routes.
- Keep admin authentication enabled for panel use. Locally assigned addresses, WireGuard runtime endpoints, the configured dashboard WireGuard endpoint, TCP port 22, and private/local address ranges are protected. If you have public NAT aliases, reverse-proxy addresses, SSH or dashboard service addresses outside the panel's namespace, or additional endpoint addresses, put their IPs/CIDRs in the panel process environment. For example, set `WGD_SPLIT_PROTECTED=203.0.113.5,2001:db8:20::5` before starting WGDashboard. Use the actual addresses for your site.
- Tables `42000–42255`, rule priorities `12000–12255`, protocol tag `242`, and the feature marks with mask `0xffffff00` should be reserved for this feature. Existing policy and firewall rules must permit the intended paths. The panel refuses to apply a rule whose routing slot conflicts with another policy.

## How routing works

WGDashboard creates the `SplitTunnelRules` and `SplitTunnelTargets` tables on startup using its existing SQLAlchemy migration pattern. It re-applies rules at panel startup and checks live peer addresses, routes, and interface status about every two seconds. An admin edit applies synchronously. Changes use the feature's own nftables table `inet wgdsplit`. Source addresses are exact-match sets and destination CIDRs are interval sets. Grouping bulk imports keeps the packet path from walking every imported entry. nftables also lets the panel update changed sets and chains in one atomic transaction.

One masked mark maps to one target's policy table per address family. Marking happens in PREROUTING for forwarded traffic that matches the client interface and both sets. The target route is eligible only if the outbound WireGuard configuration can carry the destination. A `throw default` makes a missing target route continue through the existing policy routing rules, normally to `main`. If the kernel selects a different output device, the forwarding chain clears the feature bits before normal filtering and NAT. MASQUERADE is limited to marked traffic leaving that device. TCP MSS is capped from the target interface's MTU on that path.

Link and route availability are checked locally. A reachable-looking WireGuard interface can still have an unreachable remote server. The panel applies edits directly to the live routing and firewall tables while WireGuard serves clients. An existing application connection whose egress or NAT address changes may need to reconnect. New connections take the selected path or the fallback path.

## Admin API

The endpoints use the panel's configured URL prefix and require an administrator session or an enabled administrator API key.

- `GET /api/splitTunnelRules` returns the rules, their live status and warnings, and interface and peer options.
- `POST /api/splitTunnelRules/save` takes `destination`, `ingress`, `target`, `scope` (`all` or `selected`), `peers` (public key IDs), `note`, and `enabled`. Include `id` to edit.
- `POST /api/splitTunnelRules/import` takes the same rule settings with newline-separated `destinations` in place of `destination`.
- `POST /api/splitTunnelRules/toggle` takes `id` and the desired Boolean `enabled` value. `POST /api/splitTunnelRules/delete` takes `id`.
- `GET /api/splitTunnelRules/export` returns the rule records and a newline-separated destination list.

## Verify

This example uses client tunnel IP `10.77.0.2`, client interface `wg0`, target `wireguard-free`, and destination `1.1.1.1`. Replace the IPs and interfaces with values from your host. Turn on a selected-client rule for that destination, then run these on the server. `MARK` and `TABLE` below are the first allocated slot. Use the actual values shown by the first command.

```sh
sudo ip -4 rule show protocol 242
sudo ip -6 rule show protocol 242
MARK=0x57400100
TABLE=42000
sudo ip -4 route show table "$TABLE"
sudo ip -4 route get 1.1.1.1 from 10.77.0.2 iif wg0
sudo ip -4 route get 1.1.1.1 from 10.77.0.2 iif wg0 mark "$MARK"
sudo nft -a list table inet wgdsplit
sudo nft list sets inet
sudo iptables-save -t mangle
sudo iptables-save -t nat
```

The unmarked lookup shows the normal route. The marked lookup simulates the packet mark and should show `dev wireguard-free`. A lookup via `ip route get` skips PREROUTING. Check the actual nftables counters while generating client traffic. `ipset list` shows any independent legacy sets on the system. The feature's sets appear in the nftables output above.

Run these from both a selected client and a client outside the rule:

```sh
traceroute -n 1.1.1.1
traceroute -n 8.8.8.8
```

On the server, repeat `sudo nft -a list table inet wgdsplit`. The destination match and MASQUERADE counters should increase for new traffic to `1.1.1.1` from the selected client. The other destination and the unselected client should continue using the normal path. If your tunnels suppress traceroute responses, confirm the egress with `sudo tcpdump -ni wireguard-free host 1.1.1.1`. Edit the rule to select the second client and repeat the test.

To verify fail-open, do the following with a disposable outbound tunnel or during an approved maintenance window. The examples deliberately affect the outbound tunnel only.

```sh
sudo ip link set dev wireguard-free down
sudo ip -4 route get 1.1.1.1 from 10.77.0.2 iif wg0 mark "$MARK"
```

The marked lookup must now show the normal egress even before the next panel refresh. The panel should display **Target is down or missing** while the target is down. Bring the interface back up with `sudo ip link set dev wireguard-free up`, verify its addresses, and repeat the marked lookup. You can also test the missing-route condition while the target remains up. Delete only the feature's unicast route and run the lookup immediately, before the next reconciliation restores it.

```sh
sudo sh -c 'ip -4 route del default dev wireguard-free table "$1" metric 10 proto 242 &&
  ip -4 route get 1.1.1.1 from 10.77.0.2 iif wg0 mark "$2"' sh "$TABLE" "$MARK"
```

Expect normal egress while the table contains only its `throw` route. For IPv6, use `ip -6`, an IPv6 destination and client address, and `traceroute -6`. Restart only the panel and repeat the checks to verify restoration from the database.

## Rollback

Export the rules for reference, then disable or delete them in the panel. Disabling the last enabled rule removes the feature's active routes and nftables table. The first and most recent pre-change snapshots are in `src/db/wgdsplit/before-first-change.json` and `src/db/wgdsplit/before-last-change.json`. In the standard Docker deployment these are under `/data/db/wgdsplit`. They contain nftables and available legacy iptables rules, routing rules and routes. Use them as a reference for surgical recovery.

If the panel is unavailable, stop its reconciliation process first while leaving WireGuard running. Check for the table owner chain `wgd_owner_v1`, then remove the table:

```sh
sudo nft list chain inet wgdsplit wgd_owner_v1 &&
  sudo nft delete table inet wgdsplit
```

For each feature entry shown by `sudo ip -4 rule show protocol 242` or its IPv6 equivalent, use its exact mark, priority, table, and device. The example below removes the first IPv4 slot. Repeat with `-6` for relevant IPv6 entries and skip kernel objects that are already absent.

```sh
sudo ip -4 rule del priority 12000 fwmark 0x57400100/0xffffff00 lookup 42000 protocol 242
sudo ip -4 route del default dev wireguard-free table 42000 metric 10 proto 242
sudo ip -4 route del throw default table 42000 metric 42760 proto 242
```

Disable saved rules before returning a feature-enabled panel to service if you want the rollback to remain in effect. Existing NAT entries expire normally.
