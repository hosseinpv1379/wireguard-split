# Explore Collected Destinations

The page sends one request per page and shows the database query time and total result count in the footer. Each response contains up to 50 rows. Auto-refresh starts off. If enabled, it refreshes the current page and open groups without clearing selections or filters. Collector health refreshes independently. The Collector row limit can be set up to 250,000 in its settings.

In an isolated SQLite Docker test with 120,007 synthetic observations, the measured first-page query times were 364 ms (flat), 74 ms (domain), 248 ms (port), 240 ms (subnet), and 266 ms (client). The flat response contained 50 of 120,006 grouped results. The timed test covers the API and database, excluding browser rendering and network latency.

## Views and filters

- **Flat** groups by destination IP, protocol and port. Coverage badges link to enabled rule definitions that match observed client traffic. The path column shows observed egress.
- **By domain** groups by a retained DNS answer for the client and IP. Expanding a domain displays its matching IP, port and protocol rows. Shared IPs can contribute to multiple domain totals.
- **By port** groups connections and distinct IPs by protocol and destination port.
- **By subnet** groups IPv4 by /24 or /16. IPv6 remains grouped by address.
- **By client** summarizes each WireGuard peer and opens the destination view filtered for that peer.

Open any group to page through its members. Group selection is resolved on the server when previewing an action. The ignore list belongs to the current admin and hides addresses in this page. Restore entries from **Ignore list**. Save named filter presets or copy the browser URL to share filters with another authorized admin. Column order, visibility and widths are remembered in the browser.

The quick search checks IPs, retained domain names, cached PTR names when enrichment is enabled, and notes of matching Split Tunnel rules. The coverage filters describe configured rule matches. A rule can cover a destination even when the observed route is main due to fail-open. CSV and TXT exports use the current filters and group. TXT lists IPs or CIDRs one per line.

## Test a session and create a rule

1. Enable the Destination Collector to gather a baseline, ideally before the test application starts. From a connected test peer generate a few normal connections, for example:

   ```sh
   curl -4 --connect-timeout 5 https://example.com/
   ping -c 3 1.1.1.1
   ```

2. Open **Collected Destinations → Start session**, name the game or app, select the test client and wait for **Capture is ready**. Start the app and join a match or repeat the network activity. Close the app, wait for connection accounting, and stop the session. Use the same session picker to revisit prior sessions.
3. Set a baseline duration to hide IP, protocol and port combinations also observed for the same peer beforehand. Choose another session to show only combinations absent there. The baseline uses retained general-Collector history. It can be empty if general collection was off. Session capture still uses the existing peer exclusion and session timeout.
4. Sort by traffic or connection count. Use **Find suggestions**. Suggestions identify subnets and ports shared by at least three IPs. Consecutive candidate ports with the same protocol can be offered as a range. Open **Show matching rows** to inspect the group, or read the rejection reason for protected destinations and ports.
5. Select rows or groups, choose an action from the sticky bar, and select the target, scope and tag in the dialog. **Preview changes** shows which matches are accepted, duplicates skipped and rejection reasons. Review and choose **Confirm and apply**. An existing rule acts as a template for matching routing settings. The apply request revalidates the preview through the existing Split Tunnel service.

Traffic charts and time presets use new minute buckets. Old all-time aggregates remain queryable. Previously collected traffic has no reconstructed minute history. The history table follows Collector retention and is capped at 500,000 rows. Bytes become available as conntrack accounting reports them, which can lag while a flow is open. The detail drawer displays recent available samples for the IP and recorded paths.

## API and rollback

The admin-only endpoints are under `/api/collectedDestinations/explore/`: `list`, `detail`, `prefs`, `savePreset`, `deletePreset`, `ignore`, `unignore`, `suggest`, `preview`, `apply` and `export`. For example:

```sh
curl -fsS -X POST -H "wg-dashboard-apikey: ${WGD_API_KEY}" -H 'Content-Type: application/json' \
  --data '{"view":"port","page":1,"filters":{"protocol":"udp","portFrom":27000,"portTo":27050}}' \
  "${PANEL_URL}/api/collectedDestinations/explore/list"
```

**Delete all collected data** clears the aggregate and session data as well as chart history and the ignore list. Each preset and ignore entry can also be deleted separately. Domain mappings have their own existing deletion control.

To reverse this migration, stop the panel, back up the database, and run from its `src` directory:

```sh
./venv/bin/python -m modules.DestinationExplorer --down
```

Then start the earlier panel version. This removes the explorer tables and its indexes. Existing destination aggregates, sessions, DNS mappings, rules and tags remain in their original tables.
