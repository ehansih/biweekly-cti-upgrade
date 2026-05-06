#!/usr/bin/env python3
"""
patch_report.py — apply caching + delta-layer patches to report.py.

Idempotent: safe to re-run; existing edits are detected and skipped.
Fails fast if any expected source string is missing (so we never write
a half-patched file).

Usage:
    python3 patch_report.py [/path/to/report.py]

Default target: /opt/weekly-opencti-test/report.py
"""
import os
import sys
import shutil
import time

REPORT = sys.argv[1] if len(sys.argv) > 1 else "/opt/weekly-opencti-test/report.py"
BACKUP = REPORT + ".bak.preinsight." + time.strftime("%Y%m%d_%H%M%S")

if not os.path.exists(REPORT):
    sys.exit(f"ERROR: target file not found: {REPORT}")

with open(REPORT) as f:
    src = f.read()
original = src


# ─── EDIT A: import cache_helpers ────────────────────────────────────────
IMPORT_LINE = "import os, json, re, urllib.request, yaml, glob"
if IMPORT_LINE not in src:
    sys.exit("EDIT A failed: expected import line not found")

if "import cache_helpers" not in src:
    src = src.replace(IMPORT_LINE,
                      IMPORT_LINE + "\nimport cache_helpers", 1)
    print("[A] cache_helpers imported")
else:
    print("[A] already imported (skip)")


# ─── EDIT B: replace llm() body with cached version ──────────────────────
LLM_OLD = '''def llm(prompt, mx=350):
    try:
        b = json.dumps({"model":OLLAMA_MODEL,"prompt":prompt,"stream":False,
            "options":{"temperature":0.4,"num_predict":mx}}).encode()
        r = urllib.request.Request(OLLAMA_URL,data=b,headers={"Content-Type":"application/json"})
        with urllib.request.urlopen(r,timeout=240) as x:
            return json.loads(x.read()).get("response","").strip()
    except Exception as e: return f"[LLM unavailable: {e}]"'''

LLM_NEW = '''def llm(prompt, mx=350):
    return cache_helpers.llm_cached(OLLAMA_URL, OLLAMA_MODEL, prompt, mx)'''

if LLM_OLD in src:
    src = src.replace(LLM_OLD, LLM_NEW, 1)
    print("[B] llm() now backed by sha256 cache")
elif "cache_helpers.llm_cached" in src:
    print("[B] already cached (skip)")
else:
    sys.exit("EDIT B failed: llm() body did not match expected text")


# ─── EDIT C: replace KEV fetch with cached_kev() ─────────────────────────
KEV_OLD = '''print("Fetching CISA KEV catalog...")
try:
    _req = urllib.request.Request(KEV_URL, headers={"User-Agent": "nokia-cti/1.0"})
    with urllib.request.urlopen(_req, timeout=30) as _r:
        _kev_doc = json.loads(_r.read())
    kev_entries = _kev_doc.get("vulnerabilities", [])
    kev_version = _kev_doc.get("catalogVersion", "?")
    print(f"KEV catalog v={kev_version} entries={len(kev_entries)}")
except Exception as _e:
    print(f"KEV fetch failed: {_e} - continuing without KEV enrichment")
    kev_entries, kev_version = [], "unavailable"'''

KEV_NEW = '''print("Fetching CISA KEV catalog (cached, 6h TTL)...")
kev_entries, kev_version = cache_helpers.cached_kev(KEV_URL)
print(f"KEV catalog v={kev_version} entries={len(kev_entries)}")'''

if KEV_OLD in src:
    src = src.replace(KEV_OLD, KEV_NEW, 1)
    print("[C] KEV fetch cached (6h TTL, stale-fallback)")
elif "cache_helpers.cached_kev" in src:
    print("[C] already cached (skip)")
else:
    sys.exit("EDIT C failed: KEV fetch block did not match")


# ─── EDIT D: insert delta computation after kev_vlns line ────────────────
KEV_VLNS_LINE = 'kev_vlns = [v for v in vlns if v.get("_kev")]'
DELTA_INSERT = '''

# ── DELTA TRACKING (compared to prior bi-weekly run) ──
_cur_snap = {
    "ts": datetime.now().isoformat(),
    "indicators": len(inds), "malware": len(mals), "vulns": len(vlns),
    "actors": len(acts) + len(isets), "kev_count": len(kev_vlns),
    "actor_names":   sorted(set((a.get("name") or "") for a in acts + isets if a.get("name"))),
    "vuln_names":    sorted(set((v.get("name") or "") for v in vlns if v.get("name"))),
    "kev_names":     sorted(set((v.get("name") or "") for v in kev_vlns if v.get("name"))),
    "malware_names": sorted(set((m.get("name") or "") for m in mals if m.get("name"))),
}
_prior_snap = cache_helpers.snapshot_load_prior()
deltas = cache_helpers.compute_deltas(_cur_snap, _prior_snap)
cache_helpers.snapshot_save(_cur_snap)
print(f"Deltas: indicators {deltas['indicators_pct']:+.1f}%, "
      f"new actors={len(deltas['new_actors'])}, new KEVs={len(deltas['new_kevs'])}")'''

if "_cur_snap = {" not in src:
    if KEV_VLNS_LINE not in src:
        sys.exit("EDIT D failed: kev_vlns marker line not found")
    src = src.replace(KEV_VLNS_LINE, KEV_VLNS_LINE + DELTA_INSERT, 1)
    print("[D] delta computation inserted")
else:
    print("[D] already inserted (skip)")


# ─── EDIT E: insert DELTA HIGHLIGHTS PDF section after EXECUTIVE SUMMARY ─
EXEC_LINE = 'st.append(Paragraph("EXECUTIVE SUMMARY",H2)); st.append(Paragraph(exec_summary,B))'
DELTA_PDF = '''

# ── DELTA HIGHLIGHTS (vs prior bi-weekly cycle) ──
st.append(Spacer(1, 0.3*cm))
st.append(Paragraph("DELTA vs PRIOR CYCLE", H3))
if deltas.get("first_run"):
    st.append(Paragraph(
        "<i>First tracked run — delta comparison will appear next cycle.</i>", PH))
else:
    _delta_rows = [
        ["Metric", "Change"],
        ["Indicators (volume change %)",
         f"{deltas['indicators_pct']:+.1f}%  ({deltas['indicators_delta']:+d})"],
        ["Vulnerabilities (count delta)",  f"{deltas['vulns_delta']:+d}"],
        ["KEV-listed CVEs (count delta)",  f"{deltas['kev_delta']:+d}"],
        ["Newly observed actors",
         ", ".join(deltas["new_actors"][:6]) or "—"],
        ["Newly KEV-listed CVEs",
         ", ".join(deltas["new_kevs"][:6]) or "—"],
    ]
    _dt = Table(_delta_rows, colWidths=[6*cm, 11*cm], repeatRows=1)
    _dt.setStyle(tblstyle())
    st.append(_dt)
    st.append(Spacer(1, 0.15*cm))
    st.append(Paragraph(
        f"<font color='#888888'><i>Compared to prior run: "
        f"{deltas.get('prior_ts','')[:19]}.</i></font>", PH))'''

if "DELTA vs PRIOR CYCLE" not in src:
    if EXEC_LINE not in src:
        sys.exit("EDIT E failed: EXECUTIVE SUMMARY marker line not found")
    src = src.replace(EXEC_LINE, EXEC_LINE + DELTA_PDF, 1)
    print("[E] DELTA HIGHLIGHTS PDF section inserted")
else:
    print("[E] already inserted (skip)")


# ─── Backup + write ──────────────────────────────────────────────────────
if src != original:
    shutil.copy2(REPORT, BACKUP)
    with open(REPORT, "w") as f:
        f.write(src)
    print(f"\nPatched: {REPORT}")
    print(f"Backup:  {BACKUP}")
else:
    print("\nNo changes (already fully patched).")
