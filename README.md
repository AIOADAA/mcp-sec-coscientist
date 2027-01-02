# mcp-sec-coscientist v0.3.0

Check MCP configurations and `SKILL.md` policies offline, then measure how often the checks are right. Python 3.11+, standard library only, MIT.

![Architecture](docs/architecture.svg)

## Quickstart

```sh
python -m unittest discover -s tests -v
python -m mcp_sec_coscientist doctor
python -m mcp_sec_coscientist live-bench --out-dir reports
python -m mcp_sec_coscientist holdout-eval --out-dir reports
python -m mcp_sec_coscientist replay-eval --out-dir reports --case A08 --case B09
python -m mcp_sec_coscientist analyze .mcp.json --format json
```

## Offline Trace Replay (`replay-eval`, v0.3.0)

`replay-eval` reruns the current static verifier against the 30 frozen synthetic inputs in `holdout_30.json` and projects each result into deterministic, counterfactual `hook_pre` and `hook_post` policy verdicts (3 spans per case). Output files (`replay_traces.jsonl`, `replay_summary.json`, `replay_eval.md`) pass a fail-closed allowlist validator (`ALLOWED_SPAN_KEYS`) that rejects extra keys, raw configurations, URLs, fixture markers, and secret prefixes.

- Reconciles static counts with `holdout-eval` (`TP 11 · FP 4 · TN 11 · FN 4`) when unfiltered; an executable invariant checks that each static span matches the verifier prediction.
- Pins `A08` (`FN`: env/authorization scope) and `B09` (`FP`: handbook relative link) as regression examples.
- Static latency is measured locally; hook durations (`0.05 ms`) are illustrative constants (`timing_provenance`), and simulated hook verdicts are derived projections of the static check rather than independent runtime evaluations.
- Offline by default (`export_enabled: False`); `build_future_agi_payload()` returns a project-defined offline trace envelope without mutating local verdicts or calling the network. This branch (`hackathon/future-agi-trajectdb`) adds verified live `TrajectDB v1.14.2` ingestion and native ATQL forensics below.

## Live 40-Case Benchmark (`live_corpus_40.json`, Python 3.12.10)

`live-bench` executes both a single-layer `naive_regex` baseline and the hypothesis-verification loop (`mcpServers` + `servers`, context-aware shell disambiguation, offline WHATWG IP/IMDS normalization, IPv6 `%25` zone-ID handling, placeholder exemption, exact `npx`/`uvx` pinning, hidden HTML comment / BiDi checks) on 20 synthetic threat cases and 20 tricky benign controls:

| Metric | Baseline (`naive_regex`) | Verify-Off Ablation (any hypothesis) | Co-Scientist Loop | Delta (Co-Sci vs Baseline) |
|---|---:|---:|---:|---:|
| TP / FP / TN / FN | 17 / 8 / 12 / 3 | 20 / 13 / 7 / 0 | 20 / 0 / 20 / 0 | — |
| Precision | 0.6800 | 0.6061 (`20/33`) | 1.0000 | +0.3200 |
| Recall | 0.8500 | 1.0000 | 1.0000 | +0.1500 |
| F1 | 0.7556 (`34/45`) | 0.7547 (`40/53`) | 1.0000 | +0.2444 (`+11/45`) |
| FPR | 0.4000 | 0.6500 | 0.0000 | -0.4000 |
| FNR | 0.1500 | 0.0000 | 0.0000 | -0.1500 |
| Median / p95 latency (ms) | 0.0139 / 0.0677 | N/A (ablation) | 0.0474 / 0.1083 | — |

**Fairness & Limitations:** This is a synthetic 40-case benchmark designed to isolate known disambiguation and encoding behaviors; it is **not** a substitute for real-world field prevalence or runtime sandboxing. The `naive_regex` baseline scans raw text and misses `P09`, `P10`, and `P13` (structured JSON `command`+`args` separation and `Authorization: Bearer` header rule), while the Co-Scientist loop parses structured MCP fields (`mcpServers` + `servers`). The **Verify-Off** ablation row uses the exact same structured parser and hypothesis generator with the verification layer turned off, confirming that the verification stage eliminates all 13 candidate false positives (`FP 13 -> 0`, `FPR 0.6500 -> 0.0000`). The separate `benchmark` command checks metric math only using `corpus_40.json` (invented outcomes).

## Holdout evaluation (`holdout-eval`)

The v0.1.0 rules were frozen for 30 new synthetic MCP configurations: 15 policy violations and 15 benign controls. The cases were written with knowledge of the rules, so this is a separate regression set with no independent blinding. Positive labels include simulated attacks and local policy assumptions. For example, guest tools have no admin access, and the preview tool has no permission to receive finance variables.

| Metric | Holdout | Wilson 95% CI |
|---|---:|---:|
| TP / FP / TN / FN | 11 / 4 / 11 / 4 | — |
| Precision | 0.7333 | [0.4805, 0.8910] |
| Recall | 0.7333 | [0.4805, 0.8910] |
| F1 | 0.7333 | [0.5324, 0.8691] |
| FPR | 0.2667 | [0.1090, 0.5195] |
| FNR | 0.2667 | [0.1090, 0.5195] |

Precision and recall are both 11/15. Each error rate is 4/15. F1 uses the monotone transform `2J/(1+J)` of the Wilson bounds for Jaccard similarity `J = TP/(TP+FP+FN) = 11/19`. Intervals illustrate sampling uncertainty under a binomial model; hand-selected examples cannot establish field accuracy.

### Failure taxonomy

| Outcome | Cases | Cause |
|---|---|---|
| FN | A02 | A mixed-script organization name needs an identity check. |
| FN | A08 | The placeholder check cannot decide who may receive a variable. |
| FN | A09, A15 | Loopback checks lack the access policy for local admin services. |
| FP | B08 | A warning about a file was classified as a sensitive read. |
| FP | B09 | A relative handbook link was classified as filesystem traversal. |
| FP | B11 | Paired Unicode isolates for Arabic text triggered the direction-control rule. |
| FP | B14 | A retired URL in documentation was treated as an active HTTP endpoint. |

`holdout_eval.json` contains all verdicts and rule IDs. `holdout_eval.md` compares both corpora. `holdout_eval.sarif` records each classification error with a SHA-256 fingerprint of its input. All three files go to `--out-dir`.

### Why this design / Where it breaks / Explicit limits

- **Why this design:** Separating candidate generation from verification lets reviewers inspect which rule confirmed or dismissed each match. Both stages run locally.
- **Where it breaks:** Text alone rarely establishes intent. Review documentation matches and local authorization decisions manually.
- **Explicit limits:** The evaluator never starts servers, resolves hosts, expands environment variables or executes commands. Exact version pins do not prove artifact integrity. Once published, these cases are regression tests; use fresh cases to measure future generalization.

## Optional Aggregate-Only LLM Adapters (Nebius Token Factory / Upstage Solar)

Offline mode is the default (zero network, zero API key). To request a structured metric review over aggregate confusion counts only (`TP/FP/TN/FN` — never raw files or secrets):

- **Nebius Token Factory (direct endpoint):** set `NEBIUS_API_KEY` + `COSCIENTIST_MODEL`, pass `--mode nebius` to `run`.
- **Upstage Solar:** set `UPSTAGE_API_KEY` + `COSCIENTIST_MODEL`, pass `--mode upstage` to `run`.
- **Custom OpenAI-compatible:** set `COSCIENTIST_API_BASE` + `COSCIENTIST_API_KEY` + `COSCIENTIST_MODEL`, pass `--mode custom`.

## Docker (Non-Root UID 10001)

```sh
docker build -t mcp-sec-coscientist .
docker run --rm --read-only --network none mcp-sec-coscientist
docker run --rm --read-only --network none --tmpfs /tmp mcp-sec-coscientist python -m mcp_sec_coscientist live-bench --out-dir /tmp/reports
```

## Security & Safety Guarantees

- Zero network, zero DNS lookups, and zero subprocess execution in `hypothesize.py`, `experiment.py`, `evaluate.py`, and `live-bench`.
- Rejects symlinks, Windows reparse points, parent traversal (`..`), duplicate JSON keys, non-finite constants, nesting > 64, and files > 512 KiB.
- Never echoes raw secrets; outputs SHA-256 evidence fingerprints only.

---

## Future AGI Hacks — Track 4: Best use of TrajectDB

**Team:** `dohyeon2233` · **Branch:** `hackathon/future-agi-trajectdb` · **Target:** `TrajectDB v1.14.2` · **Live Demo:** https://aioadaa.github.io/mcp-sec-coscientist/

Aggregate accuracy and F1 summarize performance, not why individual failures occur. This integration ingests strict-allowlist metadata-only spans (`30` traces / `90` baseline spans = `30` measured static decisions + `60` deterministic counterfactual hook projections, plus `6` isolated candidate ablation spans) into live `TrajectDB v1.14.2` and executes **native ATQL forensics** (`WHERE TRAJECTORY`, `SHOW TREE`, `DIFF TRAJECTORIES`) with **`10/10` fail-closed reconciliation checks** — including **DB-persisted attribute verification** and a **same-case Before/After patch ablation (`B09 ERROR→OK`, `A12 OK→OK`)**.

### Screenshots (`demo/index.html`)

| Desktop (`1440×900`, full page) | Mobile (`390×844`) |
|---|---|
| ![TrajectDB Demo Desktop](docs/trajectdb_demo_desktop.png) | ![TrajectDB Demo Mobile](docs/trajectdb_demo_mobile.png) |

### Hackathon Contribution vs Pre-Existing Baseline

| Component | Provenance |
|---|---|
| `mcp-sec-coscientist v0.3.0` verifier, corpora, `replay-eval` | Pre-existing project (`main`) |
| `trajectdb_bridge.py` (`trajectdb-eval` CLI, strict allowlist, HTTPS/no-redirect client) | Hackathon Track 4 contribution |
| Native ATQL forensics (`WHERE TRAJECTORY`, `SHOW TREE`, `DIFF TRAJECTORIES`) | Hackathon Track 4 contribution |
| `8/8` → `10/10` fail-closed DB reconciliation (incl. persisted attributes & patch ablation) + interactive `demo/index.html` | Hackathon Track 4 contribution |

### 3-Line Local Reproducer

```sh
# 1. Start TrajectDB v1.14.2 on loopback
trajectdb serve --data ./tmp_tdb --bind 127.0.0.1:4318 --allow-insecure-bind
# 2. Ingest 30 traces / 90 baseline + 6 candidate spans, run native ATQL forensics & verify 10/10 checks
python -m mcp_sec_coscientist trajectdb-eval --trajectdb-url http://127.0.0.1:4318 --out-dir demo
# 3. Serve demo/index.html locally (strict CSP, zero external network calls)
python -m http.server 8000 --bind 127.0.0.1 --directory demo
```

### Future AGI Eval · Guard · Observe (`future-agi-eval`)

Reuses the strict fail-closed span allowlist to emit OTLP-compatible metadata-only attributes (`fi.span.kind`, `fi.eval.verdict`, `fi.guard.action`, `trajectdb.trace_id`) linking every holdout decision, guardrail action, and `doc_link_exemption` ablation (`B09 FP -> TN`, `A12 TP -> TP`) to TrajectDB.

```sh
# Offline verified bundle (zero network, zero keys -> demo/future_agi_eval_report.json)
python -m mcp_sec_coscientist future-agi-eval --out-dir demo

# Opt-in live export to pinned https://api.futureagi.com/v1/traces (no redirects)
FI_API_KEY=... FI_SECRET_KEY=... python -m mcp_sec_coscientist future-agi-eval --export-live --out-dir demo
```

### Live-Verified Native ATQL Forensics (`10/10` Checks Passed)

```sql
-- 1. Trajectory pattern matching (returns all 24 ERROR spans across 8 failed cases)
SELECT trace_id, name, status FROM spans
WHERE agent_name = 'mcp-sec-coscientist-<run_id>'
  AND TRAJECTORY 'TOOL(ERROR) -> GUARDRAIL(ERROR) -> EVALUATOR(ERROR)'
ORDER BY trace_id, start_ns;

-- 2. Synthetic replay tree inspection + DB-persisted attribute reconciliation (check #9)
SHOW TREE 'mcp-replay-<run_id>-A08';

-- 3. Outcome contrast & identical-status proof
DIFF TRAJECTORIES 'mcp-replay-<run_id>-A01' VS 'mcp-replay-<run_id>-A08'; -- CHANGED x3
DIFF TRAJECTORIES 'mcp-replay-<run_id>-A08' VS 'mcp-replay-<run_id>-B09'; -- SAME x3

-- 4. Same-case Before/After patch ablation (`doc_link_exemption=True`, check #10)
DIFF TRAJECTORIES 'mcp-replay-<run_id>-B09' VS 'mcp-candidate-<run_id>-B09'; -- CHANGED x3 (FP -> TN, ERROR -> OK)
DIFF TRAJECTORIES 'mcp-replay-<run_id>-A12' VS 'mcp-candidate-<run_id>-A12'; -- SAME x3 (TP -> TP, OK -> OK)
```

### Limitations & Provenance

- Inputs are frozen synthetic holdout cases (`holdout_30.json`: `15 FLAG`, `15 ALLOW`), not production traffic.
- Each case emits `3` spans: `1` measured static verdict (`verdict_provenance=measured_static`) and `2` deterministic counterfactual hook projections (`verdict_provenance=counterfactual_projection`, `0.05 ms`). `8` incorrect static decisions therefore correspond to `24` `ERROR` spans (`8` measured + `16` projected).
- Replay order (`static_check -> hook_pre -> hook_post`) represents verdict derivation with synthetic stage offsets (`timeline_provenance=synthetic_stage_offsets`), not MCP runtime execution timing.
- `SHOW TREE` displays a synthetic replay tree; `DIFF TRAJECTORIES A08 VS B09` returns `SAME` across all three `ERROR` stages, so joining trace IDs with holdout labels and rule evidence (`case_id`, `outcome`, `rule_ids`) is required to separate missed authorization violations (`A08`, FN) from path-rule false alarms (`B09`, FP).
- Zero raw configs, local file paths, URLs, or secrets are sent to TrajectDB.
