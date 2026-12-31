# Future AGI TrajectDB Replay Report

- Run ID: `93d11a3858dc4bd799181c001eb34533` | Traces: `30` | Spans: `90` | DB reconciled: `True` (8/8 checks passed)
- Agreement: `22/30` | Static F1: `0.7333` | FN: `4` | FP: `4`

## ATQL Queries

### `span_totals` — `1` rows returned
```sql
SELECT count(*) AS total_spans FROM spans WHERE agent_name = 'mcp-sec-coscientist-93d11a3858dc4bd799181c001eb34533'
```
### `static_mismatches` — `8` rows returned
```sql
SELECT trace_id, name, status FROM spans WHERE agent_name = 'mcp-sec-coscientist-93d11a3858dc4bd799181c001eb34533' AND name = 'mcp.static_check' AND status = 'ERROR' ORDER BY trace_id, start_ns
```
### `error_spans` — `24` rows returned
```sql
SELECT trace_id, name, status FROM spans WHERE agent_name = 'mcp-sec-coscientist-93d11a3858dc4bd799181c001eb34533' AND status = 'ERROR' ORDER BY trace_id, start_ns
```
### `stage_counts` — `6` rows returned
```sql
SELECT name, status, count(*) AS cnt FROM spans WHERE agent_name = 'mcp-sec-coscientist-93d11a3858dc4bd799181c001eb34533' GROUP BY name, status ORDER BY name, status
```
### `trajectory_inventory` — `90` rows returned
```sql
SELECT trace_id, name, status FROM spans WHERE agent_name = 'mcp-sec-coscientist-93d11a3858dc4bd799181c001eb34533' ORDER BY trace_id, start_ns
```
### `trajectory_error_chain` — `24` rows returned
```sql
SELECT trace_id, name, status FROM spans WHERE agent_name = 'mcp-sec-coscientist-93d11a3858dc4bd799181c001eb34533' AND TRAJECTORY 'TOOL(ERROR) -> GUARDRAIL(ERROR) -> EVALUATOR(ERROR)' ORDER BY trace_id, start_ns
```

## Native ATQL Forensics (`SHOW TREE` & `DIFF TRAJECTORIES`)

### `show_tree_A08` — `3` spans / `3` errors / depth `1` / case `A08`
```sql
SHOW TREE 'mcp-replay-93d11a3858dc4bd799181c001eb34533-A08'
```
### `show_tree_B09` — `3` spans / `3` errors / depth `1` / case `B09`
```sql
SHOW TREE 'mcp-replay-93d11a3858dc4bd799181c001eb34533-B09'
```
### `diff_A01_vs_A08` — ops `CHANGED,CHANGED,CHANGED`
```sql
DIFF TRAJECTORIES 'mcp-replay-93d11a3858dc4bd799181c001eb34533-A01' VS 'mcp-replay-93d11a3858dc4bd799181c001eb34533-A08'
```
### `diff_A08_vs_B09` — ops `SAME,SAME,SAME`
```sql
DIFF TRAJECTORIES 'mcp-replay-93d11a3858dc4bd799181c001eb34533-A08' VS 'mcp-replay-93d11a3858dc4bd799181c001eb34533-B09'
```
