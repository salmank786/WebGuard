# WebGuard Advanced 4.6.1

## Sentinel Intelligence export and refresh fixes

- Preserve the selected incident-reconstruction story (source IP + site) across manual and 15-second automatic refreshes when that story remains present in the refreshed data.
- Preserve the selected graph entity across refreshes when the entity remains present.
- Keep graph search and entity-type filters applied to the displayed graph and to the graph section of JSON exports.
- Apply the active event search, severity filter and selected story filter to both CSV exports and the timeline section of JSON exports.
- Include an `export_scope` record in JSON exports with the active filters, selected story and export timestamp.
- Keep original in-memory source records unchanged; exports contain a filtered view and explicitly describe their scope.

## Evidence integrity

- No sample attacks, fabricated indicators, or synthetic telemetry have been added.
- Empty or unavailable telemetry continues to use the existing NO DATA behaviour.
