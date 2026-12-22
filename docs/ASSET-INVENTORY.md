# Asset Inventory

Mini SOC Center maintains descriptive asset records for a small, single-site IT/OT environment. Inventory is entered by an analyst or administrator; no active discovery, port scanning or PLC interaction is performed.

## Record fields

- Identity: server-generated asset UUID, name, asset type, hostname and IP addresses.
- Classification: IT, OT, hybrid or other; low, medium, high or critical business criticality.
- Site context: site, owner, OT zone and network segment/VLAN.
- Device metadata: manufacturer, model and explicitly supplied protocol names.
- Tags: analyst-managed labels.

The system does not infer manufacturer, protocol, zone or criticality from an IP address. Populate these fields from approved asset records or passive observations and preserve the source evidence separately.

## Lifecycle

- Create: POST /api/v1/assets; the API generates the asset ID, timestamps and version.
- Read: GET /api/v1/assets and GET /api/v1/assets/{asset_id}.
- Update: PATCH /api/v1/assets/{asset_id} with expected_version. Stale updates return HTTP 409.
- Updates and creation are recorded in the hash-chained audit log.

Asset records can be linked to incidents. Event and alert records may reference assets by asset_id.

## Safety boundary

OT records are metadata only. No PLC writes, active OT probing, configuration changes or response automation are implemented. A future passive network sensor may enrich records only after separate validation.
