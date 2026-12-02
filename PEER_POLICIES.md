# Peer traffic quota and expiry

In **Add Peers** or **Peer Settings**, enter a traffic limit in MB, GB or TB. The units use powers of 1024. An empty field or zero clears the quota. The date picker uses the browser's local time. The quick buttons extend the later of the current time and the existing expiry. Clear the date to remove expiry. Use **Select Peers → Set quota/expiry** to apply either setting to multiple peers.

Quota usage is the sum of received and sent WireGuard bytes. The evaluator stores deltas and raw counter baselines in `WgdPeerPolicies`. Existing dashboard totals seed the first policy. The evaluator runs every 60 seconds by default. Set `WGD_PEER_POLICY_INTERVAL` in the panel process or Compose service environment to an integer from 5 to 3600, then restart the panel process to load it.

The evaluator removes the affected peer from the live interface and the saved interface configuration. It retains the peer's database record and server-side settings for restoration. Reset quota usage or extend expiry in **Peer Settings** to restore a policy-disabled peer once both checks pass. Manually restricted peers still require manual approval. The managed quota reset affects the quota meter. The dashboard's historical traffic views retain their existing counters.

## Verify

On a test peer, set expiry to a past date and check for **Disabled by expiry** and absence from the live peer list. Extend expiry and verify the peer returns. Set a small quota, transfer traffic in both directions, wait one check interval, and check for **Disabled by quota**. Reset quota usage and verify access returns.

```sh
wg show wg0 peers
wg show wg0 transfer
ip link show dev wg0
```

With a dashboard API key enabled, use the same authenticated API as the panel. Set `PANEL_URL`, `WGD_API_KEY` and `PEER_PUBLIC_KEY` first. Quotas use integer bytes. Expiry uses UTC Unix seconds. Omit a field to retain its current value.

```sh
curl -fsS -H "wg-dashboard-apikey: ${WGD_API_KEY}" "${PANEL_URL}/api/peerPolicies/wg0"

curl -fsS -X POST -H "wg-dashboard-apikey: ${WGD_API_KEY}" -H 'Content-Type: application/json' \
  --data "{\"peers\":[\"${PEER_PUBLIC_KEY}\"],\"quota_bytes\":104857600,\"expires_at\":null}" \
  "${PANEL_URL}/api/peerPolicies/wg0"

curl -fsS -X POST -H "wg-dashboard-apikey: ${WGD_API_KEY}" -H 'Content-Type: application/json' \
  --data "{\"id\":\"${PEER_PUBLIC_KEY}\",\"type\":\"total\"}" \
  "${PANEL_URL}/api/resetPeerData/wg0"
```

The existing `/api/addPeers/wg0` and `/api/updatePeerSettings/wg0` accept an optional `peer_policy` object with the same fields. An edit body containing only `id` and `peer_policy` also works for restricted peers.

Traffic may pass during the check interval. An external interface restart or unclean shutdown can discard kernel traffic counters accumulated since the last successful sample. Persist the panel database and mount the WireGuard configuration directory with write access for the panel.

## Roll back

1. Clear limits and expiry for managed peers. Verify every peer restricted by the policy has been restored or intentionally deleted. Back up the database and interface configuration.
2. Stop the panel. From its `src` working directory, run `./venv/bin/python -m modules.PeerPolicies --down`. In a container use the equivalent Python environment and the same database configuration and volume.
3. Start the previous panel version. Starting the newer version recreates the table.
