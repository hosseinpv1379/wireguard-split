# Domains in Collected Destinations

1. Open **Collected Destinations → Collector settings → Tunnel DNS and domain logging**.
2. Select the WireGuard or AmneziaWG interfaces used by clients and enable the tunnel resolver. Enable domain logging when appropriate. Both switches default to off. Logging can be disabled while the resolver stays on.
3. Copy the displayed tunnel DNS address into the client's DNS settings and make sure the client's AllowedIPs route that address through the tunnel. The panel leaves existing client configurations as they are. Publish only the WireGuard and panel ports as usual. Keep DNS port 53 inside the tunnel. Native installs need `dnsmasq` on PATH and the packages in `src/requirements.txt`. The updated Docker image includes both.

The resolver is available over UDP and TCP on port 53 at the selected tunnel addresses. The panel binds to the WireGuard device and admits sources with a unique live peer /32 or /128. Client subnets without an individual peer tunnel address need one to use this resolver. Existing firewalls must allow DNS to the server through the selected tunnel; if another service already binds the address/port, the panel shows the conflict. Internal dnsmasq listens only on loopback, uses the server's existing upstream resolvers, and caches replies in memory. Configure usable upstream servers in the host or container DNS configuration. Use upstream addresses distinct from the tunnel DNS addresses. To build a local Docker image, run `docker build -f docker/Dockerfile -t wireguard-split:destination-dns .` from the repository root.

## What is stored

When logging is enabled, the worker stores public A and AAAA answers and their CNAME chain for the requesting peer. Each peer, domain and IP combination records its first and last seen timestamps and query count. The panel skips protected server/endpoint addresses and private or local answers. It batches writes every five seconds, removes entries after the configured retention period (7 days by default), and limits the database to 50,000 mappings and up to 64 names per client and IP. Capture is best-effort under load. Logging can reveal which services individuals use. An opt-out stops new domain records for that peer while allowing DNS to continue. Historical records expire normally or can be removed with **Delete all domain data**. This deletion preserves collected traffic.

DoH, DoT, other resolvers and answers satisfied from a client's local cache do not produce records. For IPs without an observed DNS record, the results page can queue a rate-limited background PTR lookup. A PTR is shown separately and is cached in memory. It does not show what a client queried. The optional destination enrichment setting can also enable that fallback.

The **Domains** column shows names ranked by query count. Apply **Domain** to search and **Group by → Resolved domain** to see traffic associated with each name. A shared IP can contribute to multiple domain rows. Totals from those rows can overlap. CSV includes names, PTR and, for domain groups, matching IPs. TXT still contains one IP or CIDR per line.

Use **Add all IPs to Split Tunnel** to import the current retained public answers for a domain through the normal rule and tag dialog. The import validates the IPs again against current protections. CDN destinations can change or be shared across services. To add newly observed IPs later, run the same action and select the existing rule and its tag. Existing matching rules are reused. Older entries can be reviewed and removed manually.

## Verify

From a connected client, use the displayed tunnel address in place of `10.0.0.1`. Connect to a destination returned by DNS so it appears in the traffic collector.

```sh
dig @10.0.0.1 www.example.com A
dig +tcp @10.0.0.1 www.example.com AAAA
curl --connect-timeout 5 https://www.example.com/
```

With the DNS logging and traffic collector enabled, wait for their flushes, refresh results and filter by `example.com`. Test with an excluded peer to confirm DNS still answers without adding new domain records. On Docker, inspect listeners and logs within the container:

```sh
docker compose exec wgdashboard ss -lntu
docker compose logs --tail=80 wgdashboard
```

## Disable or roll back

1. Turn off domain logging in **Collector settings**. To also turn off the resolver, first point clients still using it at their preferred DNS server. Existing split rules and tags can be managed from **Split Tunnel Rules**.
2. Export data if needed. Use **Delete all domain data** to remove existing mappings and clear pending capture. With logging still enabled, new DNS answers can populate the table again.
3. To reverse the DNS-only migration, stop the panel, back up the database, and run from the panel's installed `src` directory. This drops `WgdDestinationDnsSettings` and `WgdDestinationDomains`. The current panel recreates the tables on startup.

   ```sh
   ./venv/bin/python -m modules.DestinationDomains --down
   ```
