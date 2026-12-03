# Collected Destinations

Open **Collected Destinations** in the admin panel and choose **Collector settings**. Collection starts disabled. Enable it when you want to observe traffic, optionally specify a number of hours, and select any peers to exclude. A previously collected aggregate stays available until its retention date or a manual clear. The time limit and exclusions persist across panel restarts.

The collector processes TCP, UDP, ICMP and ICMPv6 connection events in the network namespace of WGDashboard. It attributes original forwarded connections to the panel's peers using their live individual WireGuard source addresses (`/32` or `/128`). Any peer with only a routed subnet needs an individual tunnel IP entry for attribution. Public destinations are checked against the same protected IPs and ranges as Split Tunnel. The collector skips DNAT connections and protected destinations. Set `WGD_SPLIT_PROTECTED` for public addresses owned by your deployment outside the panel's network namespace.

A low-priority worker subscribes to conntrack events via pyroute2 and retries after a failure. It uses its own `inet wgdcollect` nftables table. The highest 32 conntrack label bits are reserved for ingress identity and the path at connection start. Flows with those bits already occupied are skipped. The collector preserves packet and connection marks. A split path requires both the existing split mark and the corresponding output interface. `main` represents the normal routing path.

Connection counts become visible after the next flush. The kernel supplies bytes and packets at connection expiry when conntrack accounting is available. The traffic column can lag for active or long-lived flows. A short capture may end before those counters arrive. The worker holds attribution for up to 32,768 active flows in memory while waiting for final counters. A restart can lose the in-memory batch and final counters for existing flows. The panel warns on buffer overflows, capacity pressure, and active-flow limit hits. Each row accumulates counters over its lifetime. Date filters use an aggregate's **last seen** timestamp.

The default flush is every 30 seconds, with earlier flushes once the in-memory batch reaches 2,048 aggregate keys. The default retention is seven days. The default cap is 20,000 aggregate rows, adjustable up to 250,000. Eviction removes oldest rows first, with lower traffic preferred when timestamps match. Disk pages can be reused after deletion. The displayed SQLite size is the table and index footprint when `dbstat` is available. Other backends show an estimate.

Select destination rows or IPv4 CIDR groups and choose **Add to Split Tunnel**. An existing rule acts as a template for additional destination rules with the same scope and target. New settings let you choose the client interface, outbound interface and scope. Split Tunnel validates the entire import, including whether a grouped CIDR overlaps a protected address. TXT export works with the Split Tunnel bulk importer. Optional PTR enrichment uses the system resolver with bounded, asynchronous requests. GeoIP and ASN are read from local GeoLite2 databases when `mmdblookup` and the corresponding files in `/usr/share/GeoIP` are available.

For views, filters, baselines, suggestions and rule previews, see [Explore Collected Destinations](COLLECTED_DESTINATIONS_EXPLORER.md).

For client-resolved names, see [Domains in Collected Destinations](DESTINATION_DOMAINS.md). For single-client game captures, see [Gaming Guide](GAMING_GUIDE.md).

## Setup and accounting

The native panel worker requires Linux, `CAP_NET_ADMIN`, nftables with conntrack labels, and kernel conntrack netlink support. The Docker image built from this repository includes pyroute2, nftables and the `conntrack` diagnostic tool. With the standard Compose setup, both WireGuard interfaces and the collector operate in the WGDashboard container's network namespace.

To test a local build, run `docker build -f docker/Dockerfile -t wireguard-split:collector .` from the repository root and set the Compose service's `image` to `wireguard-split:collector`.

If accounting is available but disabled, the native worker enables it when collection starts. If it made the change on a writable native host, it persists the setting in `/etc/sysctl.d/90-wgdashboard-conntrack.conf`. A pre-existing file at that path is preserved. Accounting is a namespace-wide kernel setting and adds packet and byte counters to new connections.

In Docker, the process may receive a read-only sysctl. Enable the commented Compose setting below when the host supports it, then recreate the container. This persists the value in Compose. A container recreation interrupts the services in that container.

```yaml
sysctls:
  net.ipv4.ip_forward: "1"
  net.netfilter.nf_conntrack_acct: "1"
```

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

After the flush interval, use **Refresh results** and filter for the client and protocol. Compare with an excluded peer and try a destination covered by an enabled split rule. Expect `main` for normal egress and an interface name for observed split egress. Wait for the conntrack entry to expire to see its final byte and packet counters. With temporary collection enabled, the panel stops collecting at the stored deadline. Test **Delete all collected data** with a disposable dataset before using it on a live installation.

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

4. If the collector created the native sysctl drop-in, remove that file when rolling back accounting. Restore the previous value only after checking whether another service uses accounting. For Docker, remove the Compose sysctl override before the next planned recreation.
