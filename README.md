# biweekly-cti-upgrade

Caching + delta-layer upgrade for the **Nokia CTI Bi-Weekly Threat Intel Report**
(`/opt/weekly-opencti-test/report.py` on `threatfeeder01`).

The base script already produces a strong PDF — this upgrade makes it
**5–10× faster on repeat runs** and adds an **insight layer** that compares
each run to the previous cycle.

---

## What it adds

| # | Capability | TTL | File |
|---|---|---|---|
| 1 | **LLM response cache** (sha256 of `model + prompt + max_tokens`) | 14 d | `cache/llm/<hash>.json` |
| 2 | **CISA KEV catalog cache** with stale-fallback | 6 h | `cache/kev_catalog.json` |
| 3 | **MITRE ATLAS dataset cache** | 7 d | `cache/atlas.json` |
| 4 | **Cycle-to-cycle delta tracking** (snapshots OpenCTI counts each run) | ∞ | `cache/snapshots/snap_*.json` |
| 5 | **DELTA vs PRIOR CYCLE** PDF section (after EXECUTIVE SUMMARY) | — | inline in `report.py` |

---

## Why caching is the right fix

The base `report.py` makes **up to 22 sequential Ollama LLM calls** per run
(actor profiles × 10, actor TTPs × 10, plus exec/strategic/compliance/risk/
mitigations/AI narrative/etc.). On a CPU-only `mistral:7b-instruct-q4_0`
that's **5–8 minutes wall-clock**.

Most actors **recur cycle-to-cycle**. With a sha256 cache keyed by
`model + prompt + max_tokens`:

| Stage | First run | Subsequent runs |
|---|---|---|
| LLM narratives | 5–8 min (CPU) | 5–30 sec (cache hits) |
| KEV fetch | 2–5 sec | <0.1 sec |
| ATLAS fetch | 3–8 sec | <0.1 sec |
| **Total** | **~6–9 min** | **~30–90 sec** |

Time-sensitive prompts (`exec_summary`, `strategic_text`, `compliance_text`)
embed current counts/CVEs in the prompt, so they cache-miss naturally
whenever the data has changed — no special-casing required.

---

## Install (one command)

```bash
git clone https://github.com/ehansih/biweekly-cti-upgrade /tmp/upg && \
  bash /tmp/upg/deploy.sh
```

**Default target:** `/opt/weekly-opencti-test/` (sandbox).
**To deploy to prod:** `WORKDIR=/opt/weekly-opencti bash /tmp/upg/deploy.sh`.

The deploy script:
1. Copies `cache_helpers.py` next to `report.py`
2. Runs `patch_report.py` to apply 5 idempotent edits to `report.py`
   (with a timestamped backup)
3. Creates the `cache/` directory tree
4. Syntax-checks both Python files

---

## What gets edited in `report.py`

| Edit | Where | What |
|---|---|---|
| A | imports | `import cache_helpers` |
| B | `def llm()` body | Delegate to `cache_helpers.llm_cached()` |
| C | KEV fetch block | Replace inline fetch with `cache_helpers.cached_kev()` |
| D | After `kev_vlns = …` | Snapshot current cycle, load prior, compute deltas |
| E | After `EXECUTIVE SUMMARY` | New `DELTA vs PRIOR CYCLE` PDF section |

All edits are **idempotent** — re-running `patch_report.py` on an already-patched
file is a no-op.

A `.bak.preinsight.<timestamp>` backup is written before the first edit.

---

## Verify the install

```bash
cd /opt/weekly-opencti-test
set -a; . .env; set +a

# First run — populates cache
time ./venv/bin/python report.py

# Second run — cache hits
time ./venv/bin/python report.py
```

Expect the second run to drop from minutes to seconds.

---

## Rollback

```bash
cd /opt/weekly-opencti-test
ls -t report.py.bak.preinsight.* | head -1 | xargs -I{} cp {} report.py
rm cache_helpers.py
rm -rf cache/
```

---

## Files

- `cache_helpers.py` — caching + snapshot utilities
- `patch_report.py`  — idempotent in-place patcher for `report.py`
- `deploy.sh`        — orchestrator
- `README.md`        — this file

---

## Versioning

- **v1.0.0** — initial release: LLM/KEV/ATLAS caching + delta tracking + PDF delta section

Bump `cache_helpers.__doc__` and `README.md` on each release. Keep prior backups
under `*.bak.preinsight.*` for rollback.
