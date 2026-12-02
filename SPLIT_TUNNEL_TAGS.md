# Split Tunnel Tags

Each split tunnel rule can belong to one optional tag. Tags have a unique case-insensitive name, an optional six-digit hex color and an optional note. The panel stores names in lowercase. Existing rules appear under **Untagged**.

In **Split Tunnel Rules**, choose **New tag** or create a tag directly from the rule editor, bulk import or the **Collected Destinations** dialog. The tag filter works together with search. Each tag shows its rule count, enabled count, and the live status of its target interfaces. **Export IP/CIDRs** uses the selected tag. **Export all rules** includes each rule's tag name.

A tag groups rules for bulk actions. Each rule still stores its own enabled state, target and scope. For a selected-clients scope across more than one client interface, choose at least one peer on each interface. Deleting a tag offers a choice to keep its rules as Untagged or delete them. **Delete all rules** leaves the tag available for later use.

Use **Select tags** to delete several tags at once. Choose whether to keep their rules as Untagged or delete the rules too, then confirm **Delete selected**.

Tag creation and bulk import are committed in the same transaction. The existing split tunnel compiler groups rules by their routing properties, and real routing changes use the existing incremental reconciliation. Renaming, recoloring, moving rules between tags, and deleting a tag while keeping its rules affect group membership only. A matching enabled rule in another tag or in Untagged can still route traffic through a tunnel after a tag is disabled. A routing change that changes a connection's egress or NAT address can require the application to reconnect.

## API and verification

Use an administrator session or an enabled WGDashboard API key. Replace the server address and include your configured API prefix if applicable.

```sh
WGD_URL=http://127.0.0.1:10086
curl -fsS -H "wg-dashboard-apikey: $WGD_API_KEY" "$WGD_URL/api/splitTunnelRules"

curl -fsS -H "wg-dashboard-apikey: $WGD_API_KEY" -H 'Content-Type: application/json' \
  --data '{"name":"warthunder","color":"#5865f2","note":"Example group"}' \
  "$WGD_URL/api/splitTunnelTags/save"
```

The response contains the tag ID. Use it in the tag-filtered export and bulk enable or disable requests:

```sh
TAG_ID=00000000-0000-0000-0000-000000000000
curl -fsS -H "wg-dashboard-apikey: $WGD_API_KEY" \
  "$WGD_URL/api/splitTunnelRules/export?tag_id=$TAG_ID"
curl -fsS -H "wg-dashboard-apikey: $WGD_API_KEY" -H 'Content-Type: application/json' \
  --data "{\"id\":\"$TAG_ID\",\"operation\":\"enable\",\"enabled\":false}" \
  "$WGD_URL/api/splitTunnelTags/bulk"
```

For rule save and import, send optional `tag_id` or `new_tag` alongside the existing fields. Use `tag_id: null` for Untagged. The collector inherits the selected existing rule's tag unless the request picks a tag explicitly. The bulk operations are `enable`, `target`, `scope`, `move`, and `delete_rules`. For `scope`, send `scope` and `peers_by_ingress`, with an empty map for `all`. Use `POST /api/splitTunnelTags/delete` with an `id` for one tag or an `ids` array for several tags. Pass Boolean `delete_rules` to decide whether to delete their rules.

Create a tagged rule for a test destination, then compare the classifier and policy rules with the tag enabled and disabled. On Docker, run the commands inside the WGDashboard network namespace.

```sh
sudo ip -4 rule show protocol 242
sudo ip -6 rule show protocol 242
sudo nft list table inet wgdsplit
```

The existing Split Tunnel implementation uses nftables sets. `ipset list` shows only independent legacy sets, if present. See [the split tunnel verification guide](./SPLIT_TUNNEL.md) for marked route lookups and live traffic tests.

## Rollback

To remove grouping in the panel, delete the tag and choose **Keep rules as Untagged**. For a schema rollback, export all rules with their tag names, back up the database, and stop the panel. Run this command from the installed `src` directory:

```sh
./venv/bin/python -m modules.SplitTunnelTagMigration --down
```

The reverse migration drops `SplitTunnelTagMembers` and `SplitTunnelTags`. Rules and their routing settings remain in `SplitTunnelRules`. The current panel version recreates empty tag tables on its next startup.
