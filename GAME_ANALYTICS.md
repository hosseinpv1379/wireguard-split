# Destination and game analytics

Open **Collected Destinations → Destination and game analytics** as an administrator. The collector supplies traffic counters. Game identification and per-client game views each default to off. DNS evidence requires the collector's local DNS observation feature. The bundled Steam Store signature identifies a service. Locally approved signatures can identify individual games.

## Measurement

- Traffic is the sum of upload and download byte deltas. Connections come from the existing collector. Time filters use UTC minute buckets and an exclusive end time. The browser displays local times.
- Estimated activity counts distinct observed minutes per interface and peer within each group. An overlapping minute on two destinations counts once for their game. This measures observations, which can include background traffic. Sessions without reported counters can have sparse coverage.
- Complete hours use hourly aggregates. The two boundary fragments use independently retained minute aggregates. Both follow rollup retention (90 days by default). A migration imports retained general minute history. Lifetime counters with unknown timestamps cannot be reconstructed.
- Domain groups require a single retained name for the peer and address. Shared or expired associations appear under Unattributed. IPv4 subnet groups use /24. IPv6 uses individual addresses. Rule and tag filters use current coverage.
- Trending compares absolute positive growth against the immediately preceding window of equal length. An empty previous window contributes zero. Comparisons extending beyond retention can overstate growth.
- Classification uses the largest weight within each evidence type. Default maximum weights are domain 60, public IP/CIDR 35, local ASN 15, and transport/port 10. The sum is multiplied by 1.25 for two types, 1.5 for three, and 1.75 for four, then rounded and capped at 100. Medium starts at 35 and high at 75. Scores are heuristic and do not represent probabilities.
- Competing signatures or three distinct two-label domain suffixes on one IP produce Ambiguous. A competing score is capped at 34. Wildcards match subdomains. The suffix heuristic can miss shared infrastructure under multi-label public suffixes. Debug includes matched items, observations, weights and multiplier.
- Signatures are local administrative records. Import merges by name, replaces the supplied game's evidence, and marks new evidence imported. Existing matching evidence retains its original provenance. Rollup/classification erasure preserves reviewed signatures. Export signatures before dropping the schema.
- The worker considers 100 endpoints every 30 seconds. A signature edit changes the version and queues reclassification across the set. While waiting, endpoints display Pending. Results default to 30 days of retention. Larger installations should measure classifier backlog, database growth, and ranking latency using their actual endpoint cardinality. Exact minute counts are more expensive than byte sums.

## Acceptance test on a Linux test panel

1. Build the admin UI with `npm ci --prefix src/static/app` and `npm run build --prefix src/static/app`. Start the panel using the normal installation workflow. Migration is automatic.
2. Enable Destination Collector for a test peer. Enable local DNS collection for the interface if testing domain evidence. Enable identification under Privacy and retention. Leave per-client game views off initially.
3. Generate baseline traffic on the test peer before capture. Start a named Gaming Guide session, wait for capture readiness, then open a game and play using the tunnel. Stop the session. Allow a collector flush.
4. Open the recorded session in Collected Destinations, expand analytics and choose Learn signatures from this session. Choose a baseline that covers step 3. Inspect collisions and counts. Approve only evidence you recognise. Check the learned source and session ID in the signature export.
5. Refresh after a worker cycle. Compare global, client, rule and tag rankings. Select an endpoint for its hourly traffic and explanation. Group by game, select a game, then select destinations and open the rule or tag preview. Cancel the preview to leave the system as it was.
6. Confirm the per-client game query is denied until the dedicated setting is enabled. Exclude the test peer in Collector settings and refresh. Check that its analytics disappear. On a disposable panel, confirm Delete all analytics data and verify the empty ranking.
7. Run the automated suite from the repository root with `cd src && python -m unittest discover -s tests -v`.

## Rollback

Stop the panel and its collector workers. Back up the database if aggregate history or signatures must be restored. From the deployed `src` directory, using the panel's Python environment, run:

```sh
python -m modules.GameAnalytics --down
```

This drops the five analytics tables and their indexes. Restore the earlier application and admin frontend before restarting. Running the new code again creates the schema and backfills whatever general minute history is still retained. Deleted historical rollups and reviewed signatures require a backup to recover.
