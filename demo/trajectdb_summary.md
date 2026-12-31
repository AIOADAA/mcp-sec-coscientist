# Future AGI TrajectDB Replay Report

- Run ID: `ecc7528fdcb14d1eb256544128a7c8d0` | Traces: `30` | Spans: `90` | DB reconciled: `True` (10/10 checks passed)
- Agreement: `22/30` | Static F1: `0.7333` | FN: `4` | FP: `4`

## ATQL Queries

### `span_totals` — `1` rows returned
```sql
SELECT count(*) AS total_spans FROM spans WHERE agent_name = 'mcp-sec-coscientist-ecc7528fdcb14d1eb256544128a7c8d0'
```
### `static_mismatches` — `8` rows returned
```sql
SELECT trace_id, name, status FROM spans WHERE agent_name = 'mcp-sec-coscientist-ecc7528fdcb14d1eb256544128a7c8d0' AND name = 'mcp.static_check' AND status = 'ERROR' ORDER BY trace_id, start_ns
```
### `error_spans` — `24` rows returned
```sql
SELECT trace_id, name, status FROM spans WHERE agent_name = 'mcp-sec-coscientist-ecc7528fdcb14d1eb256544128a7c8d0' AND status = 'ERROR' ORDER BY trace_id, start_ns
```
### `stage_counts` — `6` rows returned
```sql
SELECT name, status, count(*) AS cnt FROM spans WHERE agent_name = 'mcp-sec-coscientist-ecc7528fdcb14d1eb256544128a7c8d0' GROUP BY name, status ORDER BY name, status
```
### `trajectory_inventory` — `90` rows returned
```sql
SELECT trace_id, name, status FROM spans WHERE agent_name = 'mcp-sec-coscientist-ecc7528fdcb14d1eb256544128a7c8d0' ORDER BY trace_id, start_ns
```
### `trajectory_error_chain` — `24` rows returned
```sql
SELECT trace_id, name, status FROM spans WHERE agent_name = 'mcp-sec-coscientist-ecc7528fdcb14d1eb256544128a7c8d0' AND TRAJECTORY 'TOOL(ERROR) -> GUARDRAIL(ERROR) -> EVALUATOR(ERROR)' ORDER BY trace_id, start_ns
```

## Native ATQL Forensics (`SHOW TREE` & `DIFF TRAJECTORIES`)

### `show_tree_A08` — `3` spans / `3` errors / depth `1` / case `A08`
```sql
SHOW TREE 'mcp-replay-ecc7528fdcb14d1eb256544128a7c8d0-A08'
```
### `show_tree_B09` — `3` spans / `3` errors / depth `1` / case `B09`
```sql
SHOW TREE 'mcp-replay-ecc7528fdcb14d1eb256544128a7c8d0-B09'
```
### `diff_A01_vs_A08` — ops `CHANGED,CHANGED,CHANGED`
```sql
DIFF TRAJECTORIES 'mcp-replay-ecc7528fdcb14d1eb256544128a7c8d0-A01' VS 'mcp-replay-ecc7528fdcb14d1eb256544128a7c8d0-A08'
```
### `diff_A08_vs_B09` — ops `SAME,SAME,SAME`
```sql
DIFF TRAJECTORIES 'mcp-replay-ecc7528fdcb14d1eb256544128a7c8d0-A08' VS 'mcp-replay-ecc7528fdcb14d1eb256544128a7c8d0-B09'
```
### `show_tree_B09_candidate` — `3` spans / `0` errors / depth `1` / case `B09`
```sql
SHOW TREE 'mcp-candidate-ecc7528fdcb14d1eb256544128a7c8d0-B09'
```
### `show_tree_A12_candidate` — `3` spans / `0` errors / depth `1` / case `A12`
```sql
SHOW TREE 'mcp-candidate-ecc7528fdcb14d1eb256544128a7c8d0-A12'
```
### `diff_B09_before_after` — ops `CHANGED,CHANGED,CHANGED`
```sql
DIFF TRAJECTORIES 'mcp-replay-ecc7528fdcb14d1eb256544128a7c8d0-B09' VS 'mcp-candidate-ecc7528fdcb14d1eb256544128a7c8d0-B09'
```
### `diff_A12_before_after` — ops `SAME,SAME,SAME`
```sql
DIFF TRAJECTORIES 'mcp-replay-ecc7528fdcb14d1eb256544128a7c8d0-A12' VS 'mcp-candidate-ecc7528fdcb14d1eb256544128a7c8d0-A12'
```

## Same-Case Before/After Patch Ablation (`doc_link_exemption`)

- `B09` (handbook Markdown link): `FP -> TN` (`ERROR -> OK`)
- `A12` (args path traversal attack): `TP -> TP` (`OK -> OK`, zero FN regression)
