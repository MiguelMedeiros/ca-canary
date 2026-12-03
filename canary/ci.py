#!/usr/bin/env python3
"""Run the CA canary (watch.py) against state kept in the repo and export JSON for the site.

    python3 canary/ci.py              live run + export (every 10 minutes)
    python3 canary/ci.py --export     export only (no network)

Repo layout:
    data/state/seen.json.gz        every CA cert ever seen (owner, name, dates, key/sig algorithm)
    data/state/algo_cache.json.gz  fingerprint -> parsed algorithm (so PEMs are never re-downloaded)
    data/state/status.json         failure counter, cooldowns, PEM misses
    data/snapshots/YYYY-MM-DD.json daily snapshot written by watch.py (last 120 kept)
    data/latest.json               everything the site shows (with live checked_at + TLS PQ radar)
    data/history.json              one compact row per UTC day (never pruned)
    data/alerts.json               every alert ever fired
Stdlib only.
"""
import collections
import concurrent.futures
import datetime as dt
import gzip
import json
import os
import shutil
import socket
import ssl
import struct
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
CADENCE_MINUTES = 10

RULE_TITLES = {
    "a": "New CA certificate with an algorithm outside RSA/ECC",
    "b": "Many CA owners switched key family",
    "c": "RSA/ECC share of new CA certificates jumped",
    "d": "Data source failing",
}

RADAR_ENDPOINTS = [
    ("Cloudflare", "cloudflare.com"),
    ("Google", "www.google.com"),
    ("Apple", "www.apple.com"),
    ("Microsoft", "www.microsoft.com"),
    ("Amazon AWS", "aws.amazon.com"),
    ("OpenAI", "api.openai.com"),
    ("Anthropic", "api.anthropic.com"),
    ("Oracle", "www.oracle.com"),
    ("Fastly", "www.fastly.com"),
    ("GitHub", "github.com"),
    ("Signal", "signal.org"),
    ("Let's Encrypt", "letsencrypt.org"),
    ("DigiCert", "www.digicert.com"),
    ("Sectigo", "www.sectigo.com"),
    ("NIST", "www.nist.gov"),
    ("CISA", "www.cisa.gov"),
]

TLS_GROUPS = {
    0x11EC: ("PQ", "X25519MLKEM768"),
    0x11EB: ("PQ", "SecP256r1MLKEM768"),
    0x11ED: ("PQ", "X448MLKEM1024"),
    0x6399: ("PQ", "X25519Kyber768"),
    0x0200: ("PQ", "MLKEM512"),
    0x0201: ("PQ", "MLKEM768"),
    0x0202: ("PQ", "MLKEM1024"),
    0x001D: ("EC", "X25519"),
    0x0017: ("EC", "P-256"),
    0x0018: ("EC", "P-384"),
    0x0019: ("EC", "P-521"),
    0x001E: ("EC", "X448"),
}


def _tls_ext(etype, body):
    return struct.pack("!HH", etype, len(body)) + body


def _build_client_hello(host):
    hn = host.encode("idna")
    sni = _tls_ext(0x0000, struct.pack("!H", len(hn) + 3) + b"\x00" + struct.pack("!H", len(hn)) + hn)
    vers = _tls_ext(0x002B, b"\x02\x03\x04")
    psk_modes = _tls_ext(0x002D, b"\x01\x01")
    sigs = _tls_ext(0x000D, struct.pack("!H", 14) + b"\x04\x03\x05\x03\x08\x04\x08\x05\x08\x07\x09\x05\x09\x06")
    gl = [0x11EC, 0x11EB, 0x0201, 0x001D, 0x0017, 0x0018]
    grps = _tls_ext(0x000A, struct.pack("!H" + "H" * len(gl), 2 * len(gl), *gl))
    x_pub = b"\x09" + b"\x00" * 31
    ks_b = struct.pack("!HH", 0x11EC, 1216) + (b"\x00" * 1184) + x_pub + struct.pack("!HH", 0x001D, 32) + x_pub
    ks = _tls_ext(0x0033, struct.pack("!H", len(ks_b)) + ks_b)
    exts = sni + vers + psk_modes + sigs + grps + ks
    ciph = b"\x13\x01\x13\x02\x13\x03"
    body = (
        b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32)
        + struct.pack("!H", len(ciph)) + ciph + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _parse_server_group(buf):
    i = 0
    while i + 5 <= len(buf):
        rt, _, rl = struct.unpack("!BHH", buf[i:i + 5])
        if i + 5 + rl > len(buf):
            break
        rec = buf[i + 5:i + 5 + rl]
        i += 5 + rl
        if rt == 0x16 and len(rec) >= 40 and rec[0] == 0x02:
            p = 38
            p += 1 + rec[p] + 3
            if p + 2 > len(rec):
                return None
            end = p + 2 + struct.unpack("!H", rec[p:p + 2])[0]
            p += 2
            while p + 4 <= end and p + 4 <= len(rec):
                et, el = struct.unpack("!HH", rec[p:p + 4])
                eb = rec[p + 4:p + 4 + el]
                p += 4 + el
                if et == 0x0033 and len(eb) >= 2:
                    gid = struct.unpack("!H", eb[:2])[0]
                    return TLS_GROUPS.get(gid, ("OTHER", "0x%04x" % gid))
    return None


def _parse_issuer_org(der):
    try:
        _, cs, ce = watch._tlv(der, 0)
        tbs = watch._children(der, cs, ce)[0]
        tk = watch._children(der, tbs[1], tbs[2])
        if tk[0][0] == 0xA0:
            tk = tk[1:]
        issuer = tk[2]
        cn = None
        for _, rs, re_ in watch._children(der, issuer[1], issuer[2]):
            for _, as_, ae in watch._children(der, rs, re_):
                ak = watch._children(der, as_, ae)
                if len(ak) >= 2 and ak[0][0] == 0x06:
                    oid = watch._oid(der[ak[0][1]:ak[0][2]])
                    val = der[ak[1][1]:ak[1][2]].decode("utf-8", "replace")
                    if oid == "2.5.4.10":
                        return val
                    if oid == "2.5.4.3":
                        cn = val
        return cn or "?"
    except Exception:
        return "?"


def _probe_endpoint(item):
    label, host = item
    kex_fam, kex = None, None
    try:
        with socket.create_connection((host, 443), timeout=6) as s:
            s.settimeout(5)
            s.sendall(_build_client_hello(host))
            buf = b""
            while len(buf) < 8192:
                chunk = s.recv(4096)
                if not chunk:
                    break
                buf += chunk
                g = _parse_server_group(buf)
                if g:
                    kex_fam, kex = g
                    break
    except Exception:
        pass
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=6) as raw:
            raw.settimeout(5)
            with ctx.wrap_socket(raw, server_hostname=host) as ss:
                der = ss.getpeercert(binary_form=True)
        cert = watch.parse_cert(der)
        return {
            "name": label,
            "host": host,
            "ok": True,
            "kex_family": kex_fam or "?",
            "kex": kex or "?",
            "cert_kf": cert["kf"],
            "cert_key": cert["kd"],
            "cert_sig": cert["sd"],
            "issuer": _parse_issuer_org(der),
        }
    except Exception:
        return {"name": label, "host": host, "ok": False}


def probe_tls_radar(checked_at):
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        items = list(ex.map(_probe_endpoint, RADAR_ENDPOINTS))
    ok_items = [x for x in items if x.get("ok")]
    kex_by_group = collections.Counter(x["kex"] for x in ok_items if x.get("kex") != "?")
    cert_by_key = collections.Counter(x["cert_kf"] for x in ok_items)
    return {
        "checked_at": checked_at,
        "total": len(items),
        "ok": len(ok_items),
        "kex_pq": sum(1 for x in ok_items if x.get("kex_family") == "PQ"),
        "cert_pq": sum(1 for x in ok_items if x.get("cert_kf") == "PQ"),
        "kex_by_group": dict(kex_by_group),
        "cert_by_key": dict(cert_by_key),
        "endpoints": items,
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


def export(tmp, new_alerts, checked_at=None, radar=None):
    snaps = sorted(f for f in os.listdir(os.path.join(tmp, "snapshots")) if f.endswith(".json"))
    if not snaps:
        print("no snapshot yet", file=sys.stderr)
        return
    snap = _read(os.path.join(tmp, "snapshots", snaps[-1]), {})
    seen = _read(os.path.join(tmp, "seen.json"), {})
    status = _read(os.path.join(tmp, "status.json"), {})
    prev_latest = _read(os.path.join(DATA, "latest.json"), {})
    today = snap["date"]
    effective_checked_at = checked_at or prev_latest.get("checked_at")
    effective_radar = radar if radar is not None else prev_latest.get("tls_radar")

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
    src_stats = snap.get("source_stats", {})
    latest = {
        "date": today,
        "checked_at": effective_checked_at,
        "cadence_minutes": CADENCE_MINUTES,
        "status": "alert" if recent else "quiet",
        "recent_alerts": recent,
        "total": snap["total"], "roots": snap["roots"], "intermediates": snap["total"] - snap["roots"],
        "by_key": snap["by_key"], "active_by_key": snap["active_by_key"],
        "by_key_detail": dict(collections.Counter(snap["by_key_detail"]).most_common(10)),
        "by_sig_family": dict(sig_f),
        "by_sig": dict(collections.Counter(snap["by_sig"]).most_common(10)),
        "post_quantum": pq, "exotic": dict(exotic.most_common(10)),
        "added_since_last_run": len(snap.get("added", [])),
        "removed_since_last_run": len(snap.get("removed", [])),
        "added_last_run": len(snap.get("added_run", snap.get("added", []))),
        "removed_last_run": len(snap.get("removed_run", snap.get("removed", []))),
        "leaf": leaf,
        "tls_radar": effective_radar,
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
        "source": {
            "ccadb_ok": status.get("fail_count", 0) == 0,
            "fail_count": status.get("fail_count", 0),
            "last_ok": status.get("last_ok"),
            "crtsh_ok": bool(leaf),
            "crtsh_cached": bool(src_stats.get("leaf_cached")),
            "no_pem": src_stats.get("no_pem"),
        },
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

    # history: strictly one row per UTC day, merged in-place (preserving past window fields)
    p_hist = os.path.join(DATA, "history.json")
    hist = {h["date"]: h for h in _read(p_hist, [])}
    for f in snaps:
        s = _read(os.path.join(tmp, "snapshots", f), {})
        d = s["date"]
        prev = hist.get(d, {})
        lf = (s.get("leaf") or {}).get("key", {})
        bk, ak = s.get("by_key", {}), s.get("active_by_key", {})
        row = dict(prev)
        row.update({
            "date": d, "total": s["total"], "roots": s["roots"],
            "RSA": bk.get("RSA", 0), "EC": bk.get("EC", 0),
            "other": sum(v for k, v in bk.items() if k not in ("RSA", "EC")),
            "active_RSA": ak.get("RSA", 0), "active_EC": ak.get("EC", 0),
            "leaf_RSA": lf.get("RSA", prev.get("leaf_RSA")),
            "leaf_EC": lf.get("EC", prev.get("leaf_EC")),
            "added": len(s.get("added", [])), "removed": len(s.get("removed", [])),
            "alerts": sum(1 for a in alerts if a["date"] == d),
        })
        hist[d] = row
    hist[today].update(win_n=sum(win.values()), win_ec_pct=pct(win, "EC"), base_ec_pct=pct(base, "EC"), switches=len(sw))
    if effective_radar and effective_radar.get("ok"):
        hist[today].update(tls_kex_pq=effective_radar["kex_pq"], tls_cert_pq=effective_radar["cert_pq"],
                           tls_total=effective_radar["ok"])
    _write(p_hist, [hist[d] for d in sorted(hist)], pretty=True)


def main():
    tmp = tempfile.mkdtemp(prefix="ca-canary-")
    try:
        unpack(tmp)
        new_alerts = []
        checked_at = None
        radar = None
        if "--export" not in sys.argv:
            now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
            today = now.date().isoformat()
            checked_at = now.isoformat().replace("+00:00", "Z")
            lines = watch.run(tmp, today)
            if lines:
                print("\n".join(lines))
            new_alerts = parse_alerts(lines, today)
            radar = probe_tls_radar(checked_at)
            pack(tmp)
            log = os.path.join(tmp, "log.txt")
            if os.path.exists(log):
                print(open(log).read().strip().splitlines()[-1])
        export(tmp, new_alerts, checked_at=checked_at, radar=radar)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
