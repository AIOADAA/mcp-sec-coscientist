# Future AGI TrajectDB Replay Report

- Run ID: `99b845c97fd04667b26483623eb60d23` | Traces: `30` | Spans: `90` | DB reconciled: `True` (5/5 checks passed)
- Agreement: `22/30` | Static F1: `0.7333` | FN: `4` | FP: `4`

## ATQL Queries

### `span_totals` — `1` rows returned
```sql
SELECT count(*) AS total_spans FROM spans WHERE agent_name = 'mcp-sec-coscientist-99b845c97fd04667b26483623eb60d23'
```
### `static_mismatches` — `8` rows returned
```sql
SELECT trace_id, name, status FROM spans WHERE agent_name = 'mcp-sec-coscientist-99b845c97fd04667b26483623eb60d23' AND name = 'mcp.static_check' AND status = 'ERROR' ORDER BY trace_id, start_ns
```
### `error_spans` — `24` rows returned
```sql
SELECT trace_id, name, status FROM spans WHERE agent_name = 'mcp-sec-coscientist-99b845c97fd04667b26483623eb60d23' AND status = 'ERROR' ORDER BY trace_id, start_ns
```
### `stage_counts` — `6` rows returned
```sql
SELECT name, status, count(*) AS cnt FROM spans WHERE agent_name = 'mcp-sec-coscientist-99b845c97fd04667b26483623eb60d23' GROUP BY name, status ORDER BY name, status
```
### `trajectory_inventory` — `90` rows returned
```sql
SELECT trace_id, name, status FROM spans WHERE agent_name = 'mcp-sec-coscientist-99b845c97fd04667b26483623eb60d23' ORDER BY trace_id, start_ns
```
