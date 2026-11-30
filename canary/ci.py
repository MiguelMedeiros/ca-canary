#!/usr/bin/env python3
"""Run the CA canary (watch.py) against state kept in the repo and export JSON for the site.

    python3 canary/ci.py              daily run + export
    python3 canary/ci.py --export     export only (no network)

Repo layout:
    data/state/seen.json.gz        every CA cert ever seen (owner, name, dates, key/sig algorithm)
    data/state/algo_cache.json.gz  fingerprint -> parsed algorithm (so PEMs are never re-downloaded)
    data/state/status.json         failure counter, cooldowns, PEM misses
    data/snapshots/YYYY-MM-DD.json daily snapshot written by watch.py (last 120 kept)
    data/latest.json               everything the site shows
    data/history.json              one compact row per day (never pruned)
    data/alerts.json               every alert ever fired
Stdlib only. watch.py is used unchanged.
"""
import collections
import datetime as dt
import gzip
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import watch  # noqa: E402

ROOT = os.path.dirname(HERE)
DATA = os.path.join(ROOT, "data")
STATE = os.path.join(DATA, "state")
SNAPS = os.path.join(DATA, "snapshots")
GZ = ("seen.json", "algo_cache.json")

RULE_TITLES = {
    "a": "New CA certificate with an algorithm outside RSA/ECC",
    "b": "Many CA owners switched key family",
    "c": "RSA/ECC share of new CA certificates jumped",
    "d": "Data source failing",
}


def _read(path, default):
    try:
        if path.endswith(".gz"):
            with gzip.open(path, "rt") as f:
                return json.load(f)
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _write(path, obj, pretty=False):
    """Write JSON (gzip if .gz, deterministic); only touch the file if bytes change."""
    raw = json.dumps(obj, ensure_ascii=False, sort_keys=True,
                     indent=1 if pretty else None, separators=None if pretty else (",", ":")).encode()
    if path.endswith(".gz"):
        buf = gzip.compress(raw, compresslevel=9, mtime=0)
    else:
        buf = raw + b"\n"
    try:
        with open(path, "rb") as f:
            if f.read() == buf:
                return False
    except OSError:
        pass
    with open(path + ".tmp", "wb") as f:
        f.write(buf)
    os.replace(path + ".tmp", path)
    return True


def unpack(tmp):
    os.makedirs(os.path.join(tmp, "snapshots"), exist_ok=True)
    for name in GZ:
        obj = _read(os.path.join(STATE, name + ".gz"), None)
        if obj is not None:
            with open(os.path.join(tmp, name), "w") as f:
                json.dump(obj, f)
    if os.path.exists(os.path.join(STATE, "status.json")):
        shutil.copy(os.path.join(STATE, "status.json"), tmp)
    for f in os.listdir(SNAPS) if os.path.isdir(SNAPS) else []:
        if f.endswith(".json"):
            shutil.copy(os.path.join(SNAPS, f), os.path.join(tmp, "snapshots", f))


def pack(tmp):
    os.makedirs(STATE, exist_ok=True)
    os.makedirs(SNAPS, exist_ok=True)
    for name in GZ:
        obj = _read(os.path.join(tmp, name), None)
        if obj is not None:
            _write(os.path.join(STATE, name + ".gz"), obj)
    st = _read(os.path.join(tmp, "status.json"), None)
    if st is not None:
        _write(os.path.join(STATE, "status.json"), st)
    keep = set()
    for f in os.listdir(os.path.join(tmp, "snapshots")):
        keep.add(f)
        _write(os.path.join(SNAPS, f), _read(os.path.join(tmp, "snapshots", f), {}))
    for f in os.listdir(SNAPS):
        if f not in keep:
            os.remove(os.path.join(SNAPS, f))


def parse_alerts(lines, today):
    """watch.py prints pt-BR lines; group them per rule."""
    out, cur = [], None
    for l in lines:
        s = l.strip()
        rule = None
        if s[:3] in ("(a)", "(b)", "(c)"):
            rule = s[1]
        elif "falhou" in s and "fonte" in s:
            rule = "d"
        if rule:
            cur = {"date": today, "rule": rule, "title": RULE_TITLES[rule], "text": s, "details": []}
            out.append(cur)
        elif cur and s.startswith("-"):
            cur["details"].append(s[1:].strip())
    return out


def pct(c, k):
    t = sum(c.values())
    return round(100.0 * c.get(k, 0) / t, 1) if t else None


def export(tmp, new_alerts):
    snaps = sorted(f for f in os.listdir(os.path.join(tmp, "snapshots")) if f.endswith(".json"))
    if not snaps:
        print("no snapshot yet", file=sys.stderr)
        return
    snap = _read(os.path.join(tmp, "snapshots", snaps[-1]), {})
    seen = _read(os.path.join(tmp, "seen.json"), {})
    status = _read(os.path.join(tmp, "status.json"), {})
    today = snap["date"]

    # alerts log
    p_alerts = os.path.join(DATA, "alerts.json")
    alerts = _read(p_alerts, [])
    alerts.extend(new_alerts)
    _write(p_alerts, alerts, pretty=True)

    # per-year new CA certs by key family (notBefore)
    per = collections.defaultdict(collections.Counter)
    for c in seen.values():
        y = (c.get("nb") or "")[:4]
        if y.isdigit() and 1995 <= int(y) <= int(today[:4]):
            per[y][c.get("kf", "?")] += 1
    years = [{"year": int(y), "RSA": per[y].get("RSA", 0), "EC": per[y].get("EC", 0),
              "other": sum(v for k, v in per[y].items() if k not in ("RSA", "EC", "?"))} for y in sorted(per)]

    # live rule metrics
    win, base, wl = watch.window_stats(seen, today)
    sw = watch.owner_switches(seen, today, wl)
    shifts = watch.share_shifts(win, base, wl)
    exotic = collections.Counter("%s / %s" % (x["kd"], x["sd"]) for x in seen.values()
                                 if not x.get("gone") and x.get("kf") != "?"
                                 and (x["kf"] not in watch.CLASSIC or x["sf"] not in ("RSA", "ECDSA")))
    pq = sum(1 for x in seen.values() if not x.get("gone") and (x.get("kf") == "PQ" or x.get("sf") == "PQ"))
    sig_f = collections.Counter(x["sf"] for x in seen.values() if not x.get("gone"))
    t = dt.date.fromisoformat(today)
    owners90 = collections.defaultdict(collections.Counter)
    for x in seen.values():
        if (t - dt.date.fromisoformat(x["ad"])).days < 90:
            owners90[x["o"]][x["kf"]] += 1
    top90 = sorted(owners90.items(), key=lambda kv: -sum(kv[1].values()))[:8]

    recent = [a for a in alerts if (t - dt.date.fromisoformat(a["date"])).days < watch.WINDOW_DAYS]
    leaf = snap.get("leaf")
    latest = {
        "date": today,
        "status": "alert" if recent else "quiet",
        "recent_alerts": recent,
        "total": snap["total"], "roots": snap["roots"], "intermediates": snap["total"] - snap["roots"],
        "by_key": snap["by_key"], "active_by_key": snap["active_by_key"],
        "by_key_detail": dict(collections.Counter(snap["by_key_detail"]).most_common(10)),
        "by_sig_family": dict(sig_f),
        "by_sig": dict(collections.Counter(snap["by_sig"]).most_common(10)),
        "post_quantum": pq, "exotic": dict(exotic.most_common(10)),
        "added_since_last_run": len(snap.get("added", [])), "removed_since_last_run": len(snap.get("removed", [])),
        "leaf": leaf,
        "years": years,
        "window": {
            "days": watch.WINDOW_DAYS, "baseline_days": watch.BASELINE_DAYS,
            "new": dict(win), "baseline": dict(base),
            "new_ec_pct": pct(win, "EC"), "baseline_ec_pct": pct(base, "EC"),
            "owner_switches": [{"owner": o, "from": a, "to": b, "n": n} for o, a, b, n in sw],
            "share_shifts": [{"family": f, "window_pct": round(pw, 1), "baseline_pct": round(pb, 1), "z": round(z, 1),
                              "owners": no} for f, pw, pb, nw, nb, z, no in shifts],
        },
        "top_owners_90d": [{"owner": o, "keys": dict(c)} for o, c in top90],
        "source": {"ccadb_ok": status.get("fail_count", 0) == 0, "fail_count": status.get("fail_count", 0),
                   "last_ok": status.get("last_ok"), "crtsh_ok": bool(leaf),
                   "no_pem": snap.get("source_stats", {}).get("no_pem")},
        "thresholds": {
            "owner_switch_n": watch.OWNER_SWITCH_N, "window_days": watch.WINDOW_DAYS,
            "baseline_days": watch.BASELINE_DAYS, "share_shift_pp": watch.SHARE_SHIFT_PP,
            "min_window_certs": watch.MIN_WINDOW_CERTS, "min_baseline_certs": watch.MIN_BASELINE_CERTS,
            "min_shift_z": watch.MIN_SHIFT_Z, "min_shift_owners": watch.MIN_SHIFT_OWNERS,
            "min_owner_history": watch.MIN_OWNER_HISTORY, "dominant_lookback_days": watch.DOMINANT_LOOKBACK_DAYS,
            "fail_alert_after": watch.FAIL_ALERT_AFTER, "cooldown_days": watch.COOLDOWN_DAYS,
            "leaf_sample_size": watch.LEAF_SAMPLE_SIZE,
        },
    }
    _write(os.path.join(DATA, "latest.json"), latest, pretty=True)

    # history: one row per day, merged with previous history (snapshots are pruned, history is not)
    p_hist = os.path.join(DATA, "history.json")
    hist = {h["date"]: h for h in _read(p_hist, [])}
    for f in snaps:
        s = _read(os.path.join(tmp, "snapshots", f), {})
        lf = (s.get("leaf") or {}).get("key", {})
        bk, ak = s.get("by_key", {}), s.get("active_by_key", {})
        hist[s["date"]] = {
            "date": s["date"], "total": s["total"], "roots": s["roots"],
            "RSA": bk.get("RSA", 0), "EC": bk.get("EC", 0), "other": sum(v for k, v in bk.items() if k not in ("RSA", "EC")),
            "active_RSA": ak.get("RSA", 0), "active_EC": ak.get("EC", 0),
            "leaf_RSA": lf.get("RSA"), "leaf_EC": lf.get("EC"),
            "added": len(s.get("added", [])), "removed": len(s.get("removed", [])),
            "alerts": sum(1 for a in alerts if a["date"] == s["date"]),
        }
    hist[today].update(win_n=sum(win.values()), win_ec_pct=pct(win, "EC"), base_ec_pct=pct(base, "EC"), switches=len(sw))
    _write(p_hist, [hist[d] for d in sorted(hist)], pretty=True)


def main():
    tmp = tempfile.mkdtemp(prefix="ca-canary-")
    try:
        unpack(tmp)
        new_alerts = []
        if "--export" not in sys.argv:
            today = dt.datetime.now(dt.timezone.utc).date().isoformat()
            lines = watch.run(tmp, today)
            if lines:
                print("\n".join(lines))
            new_alerts = parse_alerts(lines, today)
            pack(tmp)
            log = os.path.join(tmp, "log.txt")
            if os.path.exists(log):
                print(open(log).read().strip().splitlines()[-1])
        export(tmp, new_alerts)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
