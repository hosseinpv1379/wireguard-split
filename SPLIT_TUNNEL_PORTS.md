# Port-based Split Tunnel

In **Split Tunnel Rules**, choose **IP / CIDR only**, **IP / CIDR and ports**, or **Ports only**. Specify destination ports with up to 32 entries, for example `3074,27000-27050`. Select TCP, UDP, or both. Ports can be combined with any existing scope or tag. Bulk IP import accepts a shared protocol and port expression. JSON export preserves the complete match and tag. TXT export contains IP-only rules so importing a text file preserves the original routing scope.

A port-only match can capture unrelated traffic sharing the same port. Use the confirmation to include ports 53, 80 or 443. Port 22, discoverable SSH service ports, the configured panel port, and live and configured WireGuard listen ports are always blocked for port-based rules. To cover custom SSH or externally mapped management ports that the panel cannot discover, add them to the panel environment as `WGD_SPLIT_PROTECTED_PORTS` using the same port syntax. The existing destination protections also apply to any-destination rules.

Select Collector rows and choose **Add IP + port**. To match only a shared port, select rows with the same destination port and choose **Add shared port only**. The rule dialog uses the observed protocol or both if the selection includes TCP and UDP. The Gaming Guide can prefill one documented protocol at a time. Review the intended destination scope and use selected clients for a test.

## Priority and live behavior

1. **IP + port** wins over IP-only and port-only. Longer prefixes win within IP + port.
2. **IP-only** retains its existing target and scope sort order.
3. **Port-only** is evaluated last.

Within the port-based types, after the prefix comparison, rules with fewer selected clients come before broader scope. Then matches covering fewer ports and a single protocol come first. The target interface name and the remaining match fields break ties deterministically. The rules table identifies overlapping enabled routes to different targets. A winning rule with a missing target route uses normal routing. Lower-priority split rules do not take over that packet.

nftables matches an ingress and source set, an optional destination interval set, and an `inet_service` interval set. New conntrack flows record the target's existing fwmark. Original-direction packets restore it before routing while that target still has an applicable match. Replies restore the mark in the forward hook after route lookup, so the reply does not turn back into the outbound tunnel. The feature reserves the same upper mark bits in conntrack and preserves the low bits. Avoid assigning the same upper bits to other conntrack policies.

When a pinned target loses its route, the original direction uses normal routing and pins that retained flow to main. It stays there when the target returns. A bounded nftables tuple set remembers fallback traffic for up to 180 seconds of inactivity even when Linux discards its masqueraded conntrack entry during the change. The kernel can discard the first packet of an egress change and the remote endpoint may require a reconnect. A reconnect uses the current rules. Reconciliation checks interfaces every two seconds plus command execution time. Port-mark reservations prevent a stale conntrack mark from selecting a different target in the same boot.

The target's current MTU is shown in the rule editor. WGDashboard clamps TCP MSS based on that MTU. For UDP fragmentation or lag, measure the path MTU and review the target interface's MTU separately.

## Verify

Run in the WGDashboard network namespace. The rule row identifies its mark and routing table. Use the actual interface, client and destination for your rule.

```sh
ip -4 rule show protocol 242
ip -6 rule show protocol 242
ip -4 route get "${TEST_IP}" from "${CLIENT_TUNNEL_IP}" iif wg0 mark 0x57400100
nft list table inet wgdsplit
nft list sets inet
conntrack -L -p udp --dport 27015 -o extended
```

This feature uses nftables sets. On hosts that also use ipset or iptables, `ipset list` and `iptables -t mangle -S` show their separate configuration.

On a test destination you control, run `iperf3 -s`. For a selected WireGuard client, create a UDP rule for port 5201, then run `iperf3 -c "$TEST_IP" -u -p 5201 -b 1M -t 20`. iperf3 also uses a TCP control connection. Compare the UDP conntrack mark and nftables counters with the same test from an unselected peer or on a different port. Try a more-specific rule during an ongoing UDP flow, then start a second flow. To check fallback, bring only an isolated test target down and confirm new matching packets and the marked route lookup use the normal path.

## Roll back

Delete the port-based rules in the panel, or explicitly convert the desired rules to IP-only. This lets the normal apply logic reconcile the owned kernel state before downgrade. Stop the panel, back up the database, and run from its `src` directory:

```sh
./venv/bin/python -m modules.SplitTunnelPorts --down
```

The migration removes only port-match metadata and mark reservations. It refuses to run while any port-based rule remains. Legacy IP rules and tags remain in their original tables.
