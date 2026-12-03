# Gaming Guide

Open **Gaming Guide** in the admin sidebar. The page and the seeded notes support English and Persian.

## Capture a match

1. Choose **Capture session for a game**. Select a test client and enter the game name or choose one from the suggestions.
2. Start the capture and wait for **Capture is ready**. The client must be connected and have an individual tunnel IP. Peers excluded from the Destination Collector cannot be captured.
3. Launch the game, join a match and play. Close the game and allow the relevant connections to finish before stopping. The collector gets byte accounting when those connections expire. Counts can still identify destinations when bytes are unavailable.
4. Choose **Stop capture**, then **View destinations**. Refresh the results if the last batch is still being written. The results are sorted by traffic. Use the protocol, destination port and Domains columns together to identify likely game servers. The existing filters, CSV/TXT exports and destination-based Split Tunnel form apply to the session.

A named capture uses the Destination Collector for one peer. It can run with the general collection switch off. It leaves the general collection setting as configured. Captures contain new public connections observed in the session window, including any background applications on that device. Connections already established before the capture and counters that arrive after it ends are outside the snapshot. DNS names are associations previously observed for the peer. Shared CDN addresses and relays can appear across games.

One session can be active at a time. It stops automatically after one hour. Completed sessions follow the Collector's retention setting and are capped at 30 sessions and 2,000 destination rows per session. **Delete all collected data** also clears gaming sessions. Changes to Split Tunnel rules still go through their normal validation and apply path.

## Edit the catalog

Edit `src/data/gaming-guide.json` and refresh the page. A game has an `id`, a display `name`, a `confidence` value, optional `source`, bilingual `notes` and a list of `protocols`. For each protocol, use `tcp` or `udp`, and write ports as strings such as `"3074"` or `"27031-27036"`. An empty port list indicates that the catalog has no confirmed range for that protocol. Use `verified` only with applicable publisher documentation. Include platform and launcher differences in the notes. **Create split rule from this** opens a port-only rule draft for one documented protocol. Review the match and select the intended clients before saving.

## Verify the API

With `PANEL_URL`, `WGD_API_KEY` and `PEER_PUBLIC_KEY` set, start a session. The response includes its ID and start time.

```sh
curl -fsS -H "wg-dashboard-apikey: ${WGD_API_KEY}" "${PANEL_URL}/api/gamingGuide"

curl -fsS -X POST -H "wg-dashboard-apikey: ${WGD_API_KEY}" -H 'Content-Type: application/json' \
  --data "{\"game\":\"War Thunder\",\"client\":[\"wg0\",\"${PEER_PUBLIC_KEY}\"]}" \
  "${PANEL_URL}/api/gamingGuide/session/start"
```

Generate test traffic from two different clients during the session. Set `WGD_GAME_SESSION_ID` to the returned ID. Stop and fetch only the selected peer's session rows.

```sh
curl -fsS -X POST -H "wg-dashboard-apikey: ${WGD_API_KEY}" -H 'Content-Type: application/json' \
  --data "{\"id\":\"${WGD_GAME_SESSION_ID}\"}" "${PANEL_URL}/api/gamingGuide/session/stop"

curl -fsS -X POST -H "wg-dashboard-apikey: ${WGD_API_KEY}" -H 'Content-Type: application/json' \
  --data "{\"session\":\"${WGD_GAME_SESSION_ID}\",\"filters\":{}}" \
  "${PANEL_URL}/api/collectedDestinations/list"
```

## Roll back

Stop the active capture and the panel, and back up the panel database. From the installed `src` directory, run `./venv/bin/python -m modules.GamingSessions --down` to drop the two gaming tables, then start the earlier panel version. Regular Collector and DNS data use their original tables. The current version recreates the gaming tables on startup.
