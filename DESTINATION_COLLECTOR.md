# Collected Destinations

Open **Collected Destinations** in the admin panel and choose **Collector settings**. Collection starts disabled. Enable it when you want to observe traffic, optionally specify a number of hours, and select any peers to exclude. A previously collected aggregate stays available until its retention date or a manual clear. The time limit and exclusions persist across panel restarts.

The collector processes TCP, UDP, ICMP and ICMPv6 connection events in the network namespace of WGDashboard. It attributes original forwarded connections to the panel's peers using their live individual WireGuard source addresses (`/32` or `/128`). Any peer with only a routed subnet needs an individual tunnel IP entry for attribution. Public destinations are checked against the same protected IPs and ranges as Split Tunnel. The collector skips DNAT connections and protected destinations. Set `WGD_SPLIT_PROTECTED` for public addresses owned by your deployment outside the panel's network namespace.

A low-priority worker subscribes to conntrack events via pyroute2 and retries after a failure. It uses its own `inet wgdcollect` nftables table. The highest 32 conntrack label bits are reserved for ingress identity and the path when first tagged. The collector ignores labels it cannot attribute to its current run, including old labels after a settings change that resets collection. Reconnect those flows to collect them under the new settings. The collector preserves packet and connection marks. A split path requires both the existing split mark and the corresponding output interface. `main` represents the normal routing path.

New TCP, UDP and ICMP connections become visible after the next flush. The worker samples live conntrack counters at most 15 seconds apart under normal load and adds the difference from the previous sample. The final event adds any remainder. Traffic from reused connections, including UDP/443 (QUIC), can appear while the connection is still open. An already-open connection that the collector newly recognizes uses its first sample as the baseline. After a worker restart, the first sample of surviving tagged connections also serves as a baseline, so counts and bytes already submitted to the database are not added again. Unflushed bytes may be lost at restart. The worker holds attribution for up to 32,768 active flows and warns on capacity or event loss. Each row accumulates counters over its lifetime. Date filters use an aggregate's **last seen** timestamp.

The default flush is every 30 seconds, with earlier flushes once the in-memory batch reaches 2,048 aggregate keys. The default retention is seven days. The default cap is 20,000 aggregate rows, adjustable up to 250,000. Eviction removes oldest rows first, with lower traffic preferred when timestamps match. Disk pages can be reused after deletion. The displayed SQLite size is the table and index footprint when `dbstat` is available. Other backends show an estimate.

Select destination rows or IPv4 CIDR groups and choose **Add to Split Tunnel**. An existing rule acts as a template for additional destination rules with the same scope and target. New settings let you choose the client interface, outbound interface and scope. Split Tunnel validates the entire import, including whether a grouped CIDR overlaps a protected address. TXT export works with the Split Tunnel bulk importer. Optional PTR enrichment uses the system resolver with bounded, asynchronous requests. GeoIP and ASN are read from local GeoLite2 databases when `mmdblookup` and the corresponding files in `/usr/share/GeoIP` are available.

For views, filters, baselines, suggestions and rule previews, see [Explore Collected Destinations](COLLECTED_DESTINATIONS_EXPLORER.md).

For client-resolved names, see [Domains in Collected Destinations](DESTINATION_DOMAINS.md). For single-client game captures, see [Gaming Guide](GAMING_GUIDE.md).

## Setup and accounting

The native panel worker requires Linux, `CAP_NET_ADMIN`, nftables with conntrack labels, and kernel conntrack netlink support. The Docker image built from this repository includes pyroute2, nftables and the `conntrack` diagnostic tool. With the standard Compose setup, both WireGuard interfaces and the collector operate in the WGDashboard container's network namespace.

To test a local build, run `docker build -f docker/Dockerfile -t wireguard-split:collector .` from the repository root and set the Compose service's `image` to `wireguard-split:collector`.

If accounting is available but disabled, the native worker enables it when collection starts. If it made the change on a writable native host, it persists the setting in `/etc/sysctl.d/90-wgdashboard-conntrack.conf`. A pre-existing file at that path is preserved. Accounting is a namespace-wide kernel setting and adds packet and byte counters to new connections.

The supplied Compose file uses bridge networking and enables accounting in the container's network namespace. For an existing bridge deployment, add the setting below and recreate the container. A container recreation interrupts the services in that container. If Docker reports the sysctl is missing, make sure the host has the `nf_conntrack` module loaded before startup.

```yaml
sysctls:
  net.ipv4.ip_forward: "1"
  net.netfilter.nf_conntrack_acct: "1"
```

If the container uses `network_mode: host` on Linux, keep `NET_ADMIN` and omit both `ports` and `sysctls` from the service. This lets WGDashboard access WireGuard interfaces in the host network namespace. Enable accounting directly on the Linux host:

```sh
sudo sysctl -w net.netfilter.nf_conntrack_acct=1
sudoedit /etc/sysctl.d/90-wgdashboard-conntrack.conf
```

In that file, set `net.netfilter.nf_conntrack_acct = 1` to persist it. The runtime command takes effect with the container running. Reopen the client application to use new conntrack entries with counters. If the key is missing, load `nf_conntrack` on the host first. Check `net.ipv4.ip_forward` on the host separately if it is not already enabled for WireGuard.

Connection counts remain available when accounting is unavailable. The page shows an accounting warning and zero byte or packet totals where counters are unavailable.

## Verify

On a native server, enable collection in the panel, then run:

```sh
sudo sysctl net.netfilter.nf_conntrack_acct net.netfilter.nf_conntrack_events
sudo conntrack -L -o extended | head
sudo conntrack -S
sudo nft list table inet wgdcollect
sudo systemctl status wg-dashboard.service --no-pager
```

For Docker, run the checks in the WGDashboard network namespace:

```sh
docker compose ps wgdashboard
docker compose exec wgdashboard sysctl net.netfilter.nf_conntrack_acct net.netfilter.nf_conntrack_events
docker compose exec wgdashboard sh -c 'conntrack -L -o extended | head'
docker compose exec wgdashboard nft list table inet wgdcollect
docker compose logs --tail=80 wgdashboard
```

From a connected client, generate a fresh connection, for example:

```sh
curl -4 --connect-timeout 5 https://1.1.1.1/
ping -c 3 1.1.1.1
```

Keep a video or other long-lived connection active while checking the table. After a sample and flush, filter for the client and protocol. If accounting has just been enabled, reconnect the client application to create an entry with counters. Compare with an excluded peer and try a destination covered by an enabled split rule. Expect `main` for normal egress and an interface name for observed split egress. With temporary collection enabled, the panel stops collecting at the stored deadline. Test **Delete all collected data** with a disposable dataset before using it on a live installation.

## Disable or roll back

1. Turn collection off in **Collector settings** and save. This stops event collection and removes the collector table. Export the data if needed. Use **Delete all collected data** to remove stored aggregates and invalidate pending events. If collection is still enabled after a clear, new connections can populate the table again.
2. To reverse the SQL migration, stop the panel, make a database backup, and run the following from the installed `src` directory. The operation drops the destination collector tables and their indexes. An installation containing the feature recreates them on its next startup.

   ```sh
   ./venv/bin/python -m modules.DestinationCollector --down
   ```

3. If the panel stopped before it could remove its table, verify ownership and remove the table in the same network namespace:

   ```sh
   sudo nft list chain inet wgdcollect wgd_collector_v1 &&
     sudo nft delete table inet wgdcollect
   ```

4. If a sysctl drop-in was added for accounting on the host, remove it when rolling back accounting. Restore the previous value only after checking whether another service uses accounting. In bridge mode, remove the Compose sysctl override before the next planned recreation.
