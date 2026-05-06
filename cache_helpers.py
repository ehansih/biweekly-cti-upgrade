#!/usr/bin/env python3
"""
cache_helpers.py — speed + insight layer for Nokia CTI Bi-Weekly report.

Drop-in companion module for /opt/weekly-opencti-test/report.py.

Provides:
  - llm_cached(): drop-in replacement for llm() with sha256 prompt caching
  - cached_kev(): KEV catalog fetch with 6h disk TTL (stale-fallback)
  - cached_atlas(): MITRE ATLAS fetch with 7d disk TTL
  - snapshot_save() / snapshot_load_prior(): cycle-to-cycle delta tracking
  - compute_deltas(): produces delta dict (new actors, new KEVs, velocity %)

Cache lives under $NOKIA_CTI_CACHE (default: /opt/weekly-opencti-test/cache/).

v1.0.0 - 2026-05-06
"""
import os
import json
import hashlib
import time
import urllib.request
from datetime import datetime

CACHE_DIR = os.environ.get("NOKIA_CTI_CACHE", "/opt/weekly-opencti-test/cache")
SNAP_DIR  = os.path.join(CACHE_DIR, "snapshots")
LLM_CACHE = os.path.join(CACHE_DIR, "llm")

os.makedirs(LLM_CACHE, exist_ok=True)
os.makedirs(SNAP_DIR,  exist_ok=True)


# ────────────────────────────────────────────────────────────────────────
# LLM CACHE
# ────────────────────────────────────────────────────────────────────────
def _hash_key(model, prompt, mx):
    h = hashlib.sha256()
    h.update(model.encode("utf-8"))
    h.update(b"|")
    h.update(prompt.encode("utf-8"))
    h.update(b"|")
    h.update(str(mx).encode("utf-8"))
    return h.hexdigest()


def llm_cached(ollama_url, model, prompt, mx=350, ttl_days=14):
    """
    Cached Ollama call. Returns string. Errors fall back to a fresh call.

    TTL default 14 days — long enough that recurring actors / repeat threats
    hit cache cycle-to-cycle, short enough that stale model outputs don't
    persist forever after a model upgrade.
    """
    key = _hash_key(model, prompt, mx)
    fp  = os.path.join(LLM_CACHE, f"{key}.json")

    # Cache hit?
    if os.path.exists(fp):
        try:
            age_s = time.time() - os.path.getmtime(fp)
            if age_s < ttl_days * 86400:
                with open(fp) as f:
                    return json.load(f)["response"]
        except Exception:
            pass

    # Cache miss → call Ollama
    try:
        body = json.dumps({
            "model": model, "prompt": prompt, "stream": False,
            "options": {"temperature": 0.4, "num_predict": mx}
        }).encode()
        req = urllib.request.Request(
            ollama_url, data=body,
            headers={"Content-Type": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=240) as x:
            resp = json.loads(x.read()).get("response", "").strip()
    except Exception as e:
        return f"[LLM unavailable: {e}]"

    # Save (best-effort)
    try:
        with open(fp, "w") as f:
            json.dump({"response": resp, "ts": time.time(),
                       "model": model, "mx": mx}, f)
    except Exception:
        pass
    return resp


# ────────────────────────────────────────────────────────────────────────
# KEV CACHE (6h TTL, stale-fallback)
# ────────────────────────────────────────────────────────────────────────
def cached_kev(kev_url, ttl_seconds=6 * 3600):
    """
    Returns (vulnerabilities_list, catalogVersion).
    On fetch failure, returns the most recent stale cache if present.
    """
    fp = os.path.join(CACHE_DIR, "kev_catalog.json")

    # Fresh cache hit
    if os.path.exists(fp):
        try:
            age = time.time() - os.path.getmtime(fp)
            if age < ttl_seconds:
                with open(fp) as f:
                    doc = json.load(f)
                return doc.get("vulnerabilities", []), doc.get("catalogVersion", "?")
        except Exception:
            pass

    # Fetch fresh
    try:
        req = urllib.request.Request(kev_url,
                                     headers={"User-Agent": "nokia-cti/1.0"})
        with urllib.request.urlopen(req, timeout=30) as r:
            doc = json.loads(r.read())
        with open(fp, "w") as f:
            json.dump(doc, f)
        return doc.get("vulnerabilities", []), doc.get("catalogVersion", "?")
    except Exception as e:
        # Stale fallback
        if os.path.exists(fp):
            try:
                with open(fp) as f:
                    doc = json.load(f)
                return (doc.get("vulnerabilities", []),
                        f"{doc.get('catalogVersion', '?')} (stale)")
            except Exception:
                pass
        return [], f"unavailable ({e})"


# ────────────────────────────────────────────────────────────────────────
# ATLAS CACHE (7d TTL, stale-fallback)
# ────────────────────────────────────────────────────────────────────────
def cached_atlas(meta_url, ttl_seconds=7 * 86400):
    """Returns parsed ATLAS dict, or None on hard failure."""
    fp = os.path.join(CACHE_DIR, "atlas.json")

    if os.path.exists(fp):
        try:
            age = time.time() - os.path.getmtime(fp)
            if age < ttl_seconds:
                with open(fp) as f:
                    return json.load(f)
        except Exception:
            pass

    try:
        import yaml
        req = urllib.request.Request(meta_url,
                                     headers={"User-Agent": "nokia-cti/1.0"})
        with urllib.request.urlopen(req, timeout=20) as r:
            meta = json.load(r)
        download_url = meta["download_url"]
        with urllib.request.urlopen(
                urllib.request.Request(download_url,
                                       headers={"User-Agent": "nokia-cti/1.0"}),
                timeout=60) as r:
            atlas = yaml.safe_load(r.read().decode("utf-8"))
        with open(fp, "w") as f:
            json.dump(atlas, f)
        return atlas
    except Exception:
        if os.path.exists(fp):
            try:
                with open(fp) as f:
                    return json.load(f)
            except Exception:
                pass
        return None


# ────────────────────────────────────────────────────────────────────────
# SNAPSHOT (delta tracking)
# ────────────────────────────────────────────────────────────────────────
def snapshot_save(snap):
    """Persist current-cycle snapshot to disk. Returns path."""
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    fp = os.path.join(SNAP_DIR, f"snap_{ts}.json")
    with open(fp, "w") as f:
        json.dump(snap, f, indent=2)
    return fp


def snapshot_load_prior():
    """
    Load the most recent snapshot from a prior run (older than 60s — so
    the current run's snapshot doesn't accidentally compare against itself).
    Returns dict or None.
    """
    import glob
    files = sorted(
        glob.glob(os.path.join(SNAP_DIR, "snap_*.json")),
        key=os.path.getmtime, reverse=True
    )
    for fp in files:
        if time.time() - os.path.getmtime(fp) > 60:
            try:
                with open(fp) as f:
                    return json.load(f)
            except Exception:
                continue
    return None


def compute_deltas(cur, prior):
    """
    Return a delta dict comparing cur vs prior snapshot.

    Keys:
      first_run, prior_ts, indicators_delta, indicators_pct,
      vulns_delta, kev_delta, new_actors, retired_actors,
      new_kevs, new_vulns
    """
    if not prior:
        return {
            "first_run": True,
            "prior_ts": "",
            "indicators_delta": 0,
            "indicators_pct": 0.0,
            "vulns_delta": 0,
            "kev_delta": 0,
            "new_actors": [],
            "retired_actors": [],
            "new_kevs": [],
            "new_vulns": [],
        }

    def _set(d, k):
        return set(d.get(k, []) or [])

    new_actors     = sorted(_set(cur, "actor_names")  - _set(prior, "actor_names"))
    retired_actors = sorted(_set(prior, "actor_names") - _set(cur, "actor_names"))
    new_kevs       = sorted(_set(cur, "kev_names")    - _set(prior, "kev_names"))
    new_vulns      = sorted(_set(cur, "vuln_names")   - _set(prior, "vuln_names"))

    inds_d = cur.get("indicators", 0) - prior.get("indicators", 0)
    inds_p = (inds_d / max(prior.get("indicators", 1), 1)) * 100

    return {
        "first_run":         False,
        "prior_ts":          prior.get("ts", ""),
        "indicators_delta":  inds_d,
        "indicators_pct":    round(inds_p, 1),
        "vulns_delta":       cur.get("vulns", 0)     - prior.get("vulns", 0),
        "kev_delta":         cur.get("kev_count", 0) - prior.get("kev_count", 0),
        "new_actors":        new_actors[:8],
        "retired_actors":    retired_actors[:8],
        "new_kevs":          new_kevs[:8],
        "new_vulns":         new_vulns[:10],
    }
