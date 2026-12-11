#!/usr/bin/env python3
"""CA algorithm canary ("o gato subiu no telhado").

Watches the public-key / signature algorithms of every CA certificate (roots +
intermediates) disclosed in Mozilla/Microsoft/Google/Apple's CCADB and prints a
short English alert ONLY when something notable happens. Silence = nothing to say.

Sources (public, no auth):
  * CCADB AllCertificateRecordsCSVFormatV5   (owner, name, fingerprint, dates)
  * CCADB AllCertificatePEMsCSVFormat?NotBeforeYear=Y / NotBeforeDecade=D
    (PEMs; algorithms parsed here from SubjectPublicKeyInfo + signatureAlgorithm;
     fetched only for fingerprints we have not parsed yet -> usually 0-1 small
     download per day after the first run)
  * optional: crt.sh public Postgres (guest@crt.sh/certwatch) - one query over
    the 5000 most recent CT entries, informational + PQ-leaf detection only.

Usage:
  watch.py              daily run (stdout = alert text, or nothing)
  watch.py --report     manual summary (pt-BR)
  watch.py --selftest   offline synthetic test of every alert rule
  watch.py --backtest N replay rules (b)/(c) over the last N days of notBefore history
Stdlib only, python >= 3.9.
"""
import base64
import collections
import csv
import datetime as dt
import gzip
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

# ----------------------------------------------------------------- tunables
OWNER_SWITCH_N = 5            # rule (b): distinct owners switching key family in window
WINDOW_DAYS = 7               # rules (b)/(c) recent window
BASELINE_DAYS = 90            # rule (c) trailing baseline (before the window)
SHARE_SHIFT_PP = 20.0         # rule (c): percentage-point move that alerts
MIN_WINDOW_CERTS = 10         # rule (c): ignore windows with fewer added certs
MIN_BASELINE_CERTS = 30       # rule (c): ignore thin baselines
MIN_SHIFT_Z = 3.0             # rule (c): binomial z-score gate (weekly n is ~10-20 certs, very noisy)
MIN_SHIFT_OWNERS = 4          # rule (c): growing family must come from >= this many distinct owners
# backtest 2024-12..2026-11 (notBefore as added date): plain 20pp rule fired on 94 of 730 days;
# with the z + owners gates: 8 days (~3 episodes). Rule (b) with N=5: 0 days.
MIN_OWNER_HISTORY = 3         # rule (b): owner needs >= this many prior certs
DOMINANT_LOOKBACK_DAYS = 1095 # rule (b): "previous dominant" = last 3 years before window
FAIL_ALERT_AFTER = 6          # rule (d): consecutive source failures (~1h at 10m cadence)
COOLDOWN_DAYS = 7             # re-alert suppression for (b)/(c) unless it gets worse (never twice on one UTC day)
LEAF_SAMPLE = True            # crt.sh leaf sample (needs psql; failures are silent)
LEAF_SAMPLE_SIZE = 3000
PEM_MAX_TRIES = 3            # give up on certs whose PEM CCADB doesn't publish
HTTP_TIMEOUT = 180
SNAPSHOTS_KEEP = 120

STATE_DIR = os.path.expanduser(os.environ.get("CA_ALGO_WATCH_STATE", "~/.local/state/ca-algo-watch"))
CCADB = "https://ccadb.my.salesforce-sites.com/ccadb/"
URL_RECORDS = CCADB + "AllCertificateRecordsCSVFormatV5"
URL_PEM = CCADB + "AllCertificatePEMsCSVFormat?"
UA = "ca-algo-watch/1.1 (+https://miguelmedeiros.github.io/ca-canary/)"
CLASSIC = ("RSA", "EC")

# ----------------------------------------------------------------- OIDs
KEY_OIDS = {
    "1.2.840.113549.1.1.1": ("RSA", "RSA"),
    "1.2.840.113549.1.1.10": ("RSA", "RSA-PSS"),
    "1.2.840.10045.2.1": ("EC", "EC"),
    "1.2.156.10197.1.301": ("EC", "SM2"),
    "1.3.101.110": ("EdDSA", "X25519"), "1.3.101.111": ("EdDSA", "X448"),
    "1.3.101.112": ("EdDSA", "Ed25519"), "1.3.101.113": ("EdDSA", "Ed448"),
    "1.2.840.10040.4.1": ("DSA", "DSA"),
    "1.2.643.2.2.19": ("GOST", "GOST-2001"),
    "1.2.643.7.1.1.1.1": ("GOST", "GOST-2012-256"), "1.2.643.7.1.1.1.2": ("GOST", "GOST-2012-512"),
}
SIG_OIDS = {
    "1.2.840.113549.1.1.2": ("RSA", "md2RSA"), "1.2.840.113549.1.1.4": ("RSA", "md5RSA"),
    "1.2.840.113549.1.1.5": ("RSA", "sha1RSA"), "1.2.840.113549.1.1.14": ("RSA", "sha224RSA"),
    "1.2.840.113549.1.1.11": ("RSA", "sha256RSA"), "1.2.840.113549.1.1.12": ("RSA", "sha384RSA"),
    "1.2.840.113549.1.1.13": ("RSA", "sha512RSA"), "1.2.840.113549.1.1.10": ("RSA", "RSA-PSS"),
    "1.2.840.10045.4.1": ("ECDSA", "ecdsa-SHA1"), "1.2.840.10045.4.3.1": ("ECDSA", "ecdsa-SHA224"),
    "1.2.840.10045.4.3.2": ("ECDSA", "ecdsa-SHA256"), "1.2.840.10045.4.3.3": ("ECDSA", "ecdsa-SHA384"),
    "1.2.840.10045.4.3.4": ("ECDSA", "ecdsa-SHA512"),
    "1.2.156.10197.1.501": ("ECDSA", "SM2-SM3"),
    "1.3.101.112": ("EdDSA", "Ed25519"), "1.3.101.113": ("EdDSA", "Ed448"),
    "1.2.840.10040.4.3": ("DSA", "dsa-SHA1"), "2.16.840.1.101.3.4.3.2": ("DSA", "dsa-SHA256"),
    "1.2.643.2.2.3": ("GOST", "GOST-2001"), "1.2.643.7.1.1.3.2": ("GOST", "GOST-2012-256"),
    "1.2.643.7.1.1.3.3": ("GOST", "GOST-2012-512"),
}
CURVES = {
    "1.2.840.10045.3.1.7": "P256", "1.3.132.0.34": "P384", "1.3.132.0.35": "P521",
    "1.3.132.0.10": "secp256k1", "1.2.156.10197.1.301": "SM2",
    "1.3.36.3.3.2.8.1.1.7": "bp256r1", "1.3.36.3.3.2.8.1.1.11": "bp384r1", "1.3.36.3.3.2.8.1.1.13": "bp512r1",
}
NIST_SIG = "2.16.840.1.101.3.4.3."
PQ_NAMES = {17: "ML-DSA-44", 18: "ML-DSA-65", 19: "ML-DSA-87"}
for _i, _n in enumerate(["SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
                         "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f"]):
    PQ_NAMES[20 + _i] = "SLH-DSA-" + _n


def classify_oid(oid, table):
    """-> (family, name). PQ detection by arc, unknown -> OUTRO."""
    if oid in table:
        return table[oid]
    if oid.startswith(NIST_SIG):
        try:
            n = int(oid[len(NIST_SIG):])
        except ValueError:
            n = -1
        if n in PQ_NAMES:
            return ("PQ", PQ_NAMES[n])
        if 32 <= n <= 47:
            return ("PQ", "HashML/SLH-DSA(" + oid + ")")
        if n >= 48:
            return ("PQ", "FN-DSA/NIST-PQ(" + oid + ")")
    if oid.startswith("2.16.840.1.101.3.4.4."):
        return ("PQ", "ML-KEM(" + oid + ")")
    if oid in ("1.3.6.1.4.1.44363.47.0", "1.3.6.1.4.1.44363.47.5"):
        return ("PQ", "MTC-proof")
    if oid.startswith("1.3.6.1.4.1.44363.47."):
        return ("PQ", "MTC(" + oid + ")")
    if oid.startswith("1.3.6.1.5.5.7.6.") and oid.count(".") == 8:
        try:
            arc_n = int(oid.rsplit(".", 1)[1])
            if 37 <= arc_n <= 70:
                return ("PQ", "composite-ML-DSA(" + oid + ")")
            if arc_n >= 71:
                return ("PQ", "PKIX-PQ/MTC(" + oid + ")")
        except ValueError:
            pass
    for pfx, nm in (("2.16.840.1.114027.80.", "composite-draft"), ("1.3.6.1.4.1.2.267.", "Dilithium-draft"),
                    ("1.3.9999.", "OQS-PQ-draft"), ("1.3.6.1.4.1.22554.", "OQS-PQ-draft")):
        if oid.startswith(pfx):
            return ("PQ", nm + "(" + oid + ")")
    return ("OUTRO", "OID " + oid)


# ----------------------------------------------------------------- DER
def _tlv(b, i):
    tag = b[i]
    ln = b[i + 1]
    i += 2
    if ln & 0x80:
        n = ln & 0x7F
        ln = int.from_bytes(b[i:i + n], "big")
        i += n
    return tag, i, i + ln


def _children(b, s, e):
    out = []
    while s < e:
        t, cs, ce = _tlv(b, s)
        out.append((t, cs, ce))
        s = ce
    return out


def _oid(b):
    parts, v = [], 0
    for x in b:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            parts.append(v)
            v = 0
    a = parts[0]
    first = [0, a] if a < 40 else ([1, a - 40] if a < 80 else [2, a - 80])
    return ".".join(str(p) for p in first + parts[1:])


def parse_cert(der):
    """-> dict(kf, kd, sf, sd) key family/detail, sig family/detail."""
    _, cs, ce = _tlv(der, 0)
    kids = _children(der, cs, ce)
    tbs, sigalg = kids[0], kids[1]
    tk = _children(der, tbs[1], tbs[2])
    if tk[0][0] == 0xA0:
        tk = tk[1:]
    spki = tk[5]
    alg, bits = _children(der, spki[1], spki[2])[:2]
    ak = _children(der, alg[1], alg[2])
    koid = _oid(der[ak[0][1]:ak[0][2]])
    kf, kd = classify_oid(koid, KEY_OIDS)
    if kf == "RSA":
        try:
            _, rs, re_ = _tlv(der, bits[1] + 1)
            n = _children(der, rs, re_)[0]
            nb = der[n[1]:n[2]].lstrip(b"\x00")
            kd = "%s-%d" % (kd, len(nb) * 8 - (8 - nb[0].bit_length()))
        except Exception:
            pass
    elif kf == "EC" and kd == "EC" and len(ak) > 1 and ak[1][0] == 0x06:
        coid = _oid(der[ak[1][1]:ak[1][2]])
        kd = "EC-" + CURVES.get(coid, coid)
    so = _children(der, sigalg[1], sigalg[2])[0]
    sf, sd = classify_oid(_oid(der[so[1]:so[2]]), SIG_OIDS)
    if b"\x06\x0a\x2b\x06\x01\x04\x01\x82\xda\x4b\x2f\x02" in der[tbs[1]:tbs[2]] and sf != "PQ":
        sf, sd = "PQ", "MTC-CA/" + sd
    return {"kf": kf, "kd": kd, "sf": sf, "sd": sd}


def pem_to_der(pem):
    body = "".join(l for l in pem.strip().splitlines() if l and not l.startswith("-----"))
    return base64.b64decode(body)


# ----------------------------------------------------------------- fetch
def http_get(url, timeout=HTTP_TIMEOUT, tries=2):
    last = None
    for k in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept-Encoding": "gzip"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = data = r.read()
                if r.headers.get("Content-Encoding", "").lower() == "gzip":
                    data = gzip.decompress(raw)
                if r.status != 200:
                    raise IOError("HTTP %s" % r.status)
                http_get.wire += len(raw)
                return data.decode("utf-8-sig")
        except Exception as e:  # noqa
            last = e
            if k + 1 < tries:
                time.sleep(20)
    raise IOError("%s: %s" % (url, last))


http_get.wire = 0


def _date(s):
    s = (s or "").strip().replace(".", "-")
    try:
        return dt.date.fromisoformat(s[:10]).isoformat()
    except ValueError:
        return ""


def fetch_records():
    """CCADB records -> list of row dicts; raises on failure."""
    t0 = time.time()
    text = http_get(URL_RECORDS)
    csv.field_size_limit(1 << 30)
    rows, dup = [], set()
    for r in csv.DictReader(io.StringIO(text)):
        fp = (r.get("SHA-256 Fingerprint") or "").strip().upper()
        if len(fp) != 64 or fp in dup:
            continue
        dup.add(fp)
        owner = (r.get("Subordinate CA Owner") or "").strip() or (r.get("CA Owner") or "").strip() or "?"
        rows.append({
            "fp": fp, "o": owner, "n": (r.get("Certificate Name") or "").strip()[:80],
            "t": "R" if (r.get("Certificate Record Type") or "").startswith("Root") else "I",
            "nb": _date(r.get("Valid From (GMT)")), "na": _date(r.get("Valid To (GMT)")),
            "rv": (r.get("Revocation Status") or "").strip(),
        })
    if len(rows) < 5000:
        raise IOError("CCADB records: only %d rows (expected ~10k)" % len(rows))
    fetch_records.stats = {"bytes": len(text), "secs": round(time.time() - t0, 1)}
    return rows


fetch_records.stats = {}


def fetch_pems(query):
    """CCADB PEM CSV (query like 'NotBeforeYear=2026') -> {fp: pem}"""
    text = http_get(URL_PEM + query)
    csv.field_size_limit(1 << 30)
    out = {}
    rd = csv.reader(io.StringIO(text))
    next(rd, None)
    for row in rd:
        if len(row) >= 2 and "BEGIN CERTIFICATE" in row[1]:
            out[row[0].strip().upper()] = row[1]
    fetch_pems.bytes += len(text)
    return out


fetch_pems.bytes = 0


def fetch_leaf_sample():
    """crt.sh: key/sig algorithm of the most recent CT entries, grouped by issuer org."""
    if not shutil.which("psql"):
        raise IOError("psql not installed")
    q = ("SELECT coalesce(substring(ca.name from 'O=\"?([^,\"]+)'), ca.name), x509_keyAlgorithm(c.certificate), "
         "x509_signatureKeyAlgorithm(c.certificate), count(*) FROM (SELECT certificate, issuer_ca_id FROM certificate "
         "ORDER BY id DESC LIMIT %d) c JOIN ca ON ca.id=c.issuer_ca_id GROUP BY 1,2,3" % LEAF_SAMPLE_SIZE)
    env = dict(os.environ, PGCONNECT_TIMEOUT="20")
    p = subprocess.run(["psql", "-h", "crt.sh", "-p", "5432", "-U", "guest", "-d", "certwatch", "-At", "-F", "\t",
                        "-c", "SET statement_timeout=90000;", "-c", q],
                       capture_output=True, text=True, timeout=150, env=env)
    if p.returncode != 0:
        raise IOError("crt.sh: " + p.stderr.strip()[:200])
    by_key, by_sig, by_org = collections.Counter(), collections.Counter(), collections.defaultdict(collections.Counter)
    for line in p.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 4 or not parts[3].isdigit():
            continue
        org, ka, sa, n = parts[0].strip(), parts[1] or "?", parts[2] or "?", int(parts[3])
        by_key[ka] += n
        by_sig[sa] += n
        by_org[org][ka] += n
    if sum(by_key.values()) < 100:
        raise IOError("crt.sh sample too small")
    top = sorted(by_org.items(), key=lambda kv: -sum(kv[1].values()))[:8]
    return {"n": sum(by_key.values()), "key": dict(by_key), "sig": dict(by_sig), "orgs": {k: dict(v) for k, v in top}}


# ----------------------------------------------------------------- state
def _load(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _save(path, obj):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(obj, f, separators=(",", ":"), ensure_ascii=False)
    os.replace(tmp, path)


def _log(state, msg):
    with open(os.path.join(state, "log.txt"), "a") as f:
        f.write("%s %s\n" % (dt.datetime.now().strftime("%Y-%m-%d %H:%M"), msg))


def _pct(c, k):
    tot = sum(c.values())
    return 100.0 * c.get(k, 0) / tot if tot else 0.0


def _d(s):
    return dt.date.fromisoformat(s)


# ----------------------------------------------------------------- core
def ensure_algos(rows, cache, pem_fetch, today, misses):
    """Parse algorithms for fingerprints not in cache. Fetch by year if few years, else by decade."""
    missing = [r for r in rows if r["fp"] not in cache and misses.get(r["fp"], 0) < PEM_MAX_TRIES]
    if not missing:
        return 0
    years = sorted({(r["nb"] or "0000")[:4] for r in missing})
    if len(years) <= 3:
        queries = ["NotBeforeYear=" + y for y in years if y != "0000"]
    else:
        queries = sorted({"NotBeforeDecade=%s0" % y[:3] for y in years if y != "0000"})
    pems, failed = {}, False
    for q in queries:
        try:
            pems.update(pem_fetch(q))
        except Exception as e:
            failed = True
            _log(STATE_DIR_RUNTIME[0], "pem fetch failed %s: %s" % (q, e))
    parsed = 0
    for r in missing:
        pem = pems.get(r["fp"])
        if not pem:
            if failed:
                continue  # network problem, not a real miss
            # a decade CSV is complete for that decade -> give up at once; per-year retries a few days
            fq = "NotBeforeDecade" in "".join(queries)
            misses[r["fp"]] = PEM_MAX_TRIES if fq else misses.get(r["fp"], 0) + 1
            continue
        try:
            cache[r["fp"]] = parse_cert(pem_to_der(pem))
            parsed += 1
        except Exception as e:
            cache[r["fp"]] = {"kf": "?", "kd": "parse-error", "sf": "?", "sd": str(e)[:40]}
    return parsed


STATE_DIR_RUNTIME = [STATE_DIR]


def window_stats(seen, today):
    """Return (win_counter, base_counter, win_certs) by key family using 'ad' (added date)."""
    t = _d(today)
    w0 = t - dt.timedelta(days=WINDOW_DAYS)
    b0 = w0 - dt.timedelta(days=BASELINE_DAYS)
    win, base, wl = collections.Counter(), collections.Counter(), []
    for fp, s in seen.items():
        if s.get("kf") in (None, "?"):
            continue
        a = _d(s["ad"])
        if w0 < a <= t:
            win[s["kf"]] += 1
            wl.append((fp, s))
        elif b0 < a <= w0:
            base[s["kf"]] += 1
    return win, base, wl


def owner_switches(seen, today, win_list):
    t = _d(today)
    w0 = t - dt.timedelta(days=WINDOW_DAYS)
    l0 = w0 - dt.timedelta(days=DOMINANT_LOOKBACK_DAYS)
    hist = collections.defaultdict(collections.Counter)
    for s in seen.values():
        if s.get("kf") in (None, "?"):
            continue
        a = _d(s["ad"])
        if l0 < a <= w0:
            hist[s["o"]][s["kf"]] += 1
    new_by_owner = collections.defaultdict(collections.Counter)
    for _, s in win_list:
        new_by_owner[s["o"]][s["kf"]] += 1
    out = []
    for o, c in new_by_owner.items():
        h = hist.get(o)
        if not h or sum(h.values()) < MIN_OWNER_HISTORY:
            continue
        dom = h.most_common(1)[0][0]
        top, cnt = c.most_common(1)[0]
        if top != dom and cnt * 2 > sum(c.values()):   # majority of the owner's new certs in another family
            out.append((o, dom, top, cnt))
    return sorted(out)


def share_shifts(win, base, wl):
    """Rule (c) core: [(fam, pw, pb, nw, nb, z, n_owners)] for RSA/EC moves passing all gates."""
    nw, nb = sum(win.values()), sum(base.values())
    out = []
    if nw < MIN_WINDOW_CERTS or nb < MIN_BASELINE_CERTS:
        return out
    owners = collections.defaultdict(set)
    for _, s in wl:
        owners[s["kf"]].add(s["o"])
    for fam in CLASSIC:
        pw, pb = _pct(win, fam), _pct(base, fam)
        if abs(pw - pb) <= SHARE_SHIFT_PP:
            continue
        p = pb / 100.0
        z = abs(pw - pb) / 100.0 / ((max(p * (1 - p), 0.01) / nw) ** 0.5)
        grow = fam if pw > pb else ("EC" if fam == "RSA" else "RSA")
        if z >= MIN_SHIFT_Z and len(owners[grow]) >= MIN_SHIFT_OWNERS:
            out.append((fam, pw, pb, nw, nb, z, len(owners[grow])))
    return out


def check_rules(seen, new_fps, today, status):
    alerts = []
    # (a) exotic (non RSA / non EC) key or signature, first appearance
    exo = [(fp, seen[fp]) for fp in new_fps
           if seen[fp].get("kf") not in CLASSIC + ("?",) or seen[fp].get("sf") not in ("RSA", "ECDSA", "?")]
    if exo:
        pq = any(s["kf"] == "PQ" or s["sf"] == "PQ" for _, s in exo)
        alerts.append("(a) %d new CA cert(s) with a %s algorithm:" % (len(exo), "POST-QUANTUM" if pq else "non-RSA/ECC"))
        for _, s in exo[:3]:
            alerts.append("  - %s | %s | key %s, sig. %s" % (s["o"][:40], s["n"][:45], s["kd"], s["sd"]))
        if len(exo) > 3:
            alerts.append("  - +%d more" % (len(exo) - 3))
    win, base, wl = window_stats(seen, today)
    cd = status.setdefault("cooldown", {})
    t = _d(today)

    def cooled(rule, metric):
        prev = cd.get(rule)
        if prev:
            age = (t - _d(prev["date"])).days
            # runs are 10 minutes apart: a worsening move re-alerts on a later day, never twice on the same day
            if age < 1 or (age < COOLDOWN_DAYS and metric <= prev["metric"]):
                return False
        cd[rule] = {"date": today, "metric": metric}
        return True

    # (b) many owners switching key family
    sw = owner_switches(seen, today, wl)
    if len(sw) >= OWNER_SWITCH_N and cooled("b", len(sw)):
        names = ", ".join("%s %s->%s" % (o[:22], d_, n_) for o, d_, n_, _ in sw[:5])
        alerts.append("(b) %d CA owners switched key algorithm in %dd (threshold %d): %s%s"
                      % (len(sw), WINDOW_DAYS, OWNER_SWITCH_N, names, " ..." if len(sw) > 5 else ""))
    # (c) RSA / EC share shift
    shifts = share_shifts(win, base, wl)
    if shifts:
        _, _, _, nw, nb, z, no = shifts[0]
        if cooled("c", round(max(abs(s[1] - s[2]) for s in shifts))):
            alerts.append("(c) key mix of new CA certs: RSA %.0f%% / ECC %.0f%% in the last %dd (n=%d, %d owners)"
                          " vs RSA %.0f%% / ECC %.0f%% in the previous %dd (n=%d); threshold %.0fpp"
                          % (_pct(win, "RSA"), _pct(win, "EC"), WINDOW_DAYS, nw, no,
                             _pct(base, "RSA"), _pct(base, "EC"), BASELINE_DAYS, nb, SHARE_SHIFT_PP))
    return alerts


def build_snapshot(rows, cache, today, new_fps, removed, leaf):
    by_key, by_kd, by_sig = collections.Counter(), collections.Counter(), collections.Counter()
    act_key = collections.Counter()
    by_owner = collections.defaultdict(collections.Counter)
    for r in rows:
        a = cache.get(r["fp"])
        if not a:
            continue
        by_key[a["kf"]] += 1
        by_kd[a["kd"]] += 1
        by_sig[a["sd"]] += 1
        by_owner[r["o"]][a["kf"]] += 1
        if r["rv"] in ("Not Revoked", "") and (r["na"] or "9999") >= today:
            act_key[a["kf"]] += 1
    return {"date": today, "total": len(rows), "roots": sum(1 for r in rows if r["t"] == "R"),
            "by_key": dict(by_key), "by_key_detail": dict(by_kd), "by_sig": dict(by_sig),
            "active_by_key": dict(act_key), "by_owner": {o: dict(c) for o, c in by_owner.items()},
            "added": sorted(new_fps), "removed": sorted(removed), "leaf": leaf}


def run(state, today, rec_fetch=fetch_records, pem_fetch=fetch_pems, leaf_fetch=fetch_leaf_sample):
    """Daily run. Returns list of output lines (empty = silence)."""
    STATE_DIR_RUNTIME[0] = state
    os.makedirs(os.path.join(state, "snapshots"), exist_ok=True)
    p_seen, p_cache, p_status = (os.path.join(state, x) for x in ("seen.json", "algo_cache.json", "status.json"))
    status = _load(p_status, {"fail_count": 0})
    seen = _load(p_seen, None)
    baseline = seen is None
    seen = seen or {}
    cache = _load(p_cache, {})
    try:
        rows = rec_fetch()
    except Exception as e:
        status["fail_count"] = status.get("fail_count", 0) + 1
        _save(p_status, status)
        _log(state, "FAIL #%d %s" % (status["fail_count"], str(e)[:200]))
        n = status["fail_count"]
        if n == FAIL_ALERT_AFTER or (n > FAIL_ALERT_AFTER and (n - FAIL_ALERT_AFTER) % 36 == 0):
            return ["CA canary: the CCADB source failed %d runs in a row (last error: %s) - watching blind."
                    % (n, str(e)[:90])]
        return []
    status["fail_count"] = 0
    ensure_algos(rows, cache, pem_fetch, today, status.setdefault("pem_miss", {}))
    _save(p_cache, cache)

    current = {r["fp"]: r for r in rows}
    new_fps = []
    for fp, r in current.items():
        a = cache.get(fp)
        if fp in seen or not a:
            continue  # no algorithm yet -> retry next run, stays "new"
        ad = today
        if baseline and r["nb"] and r["nb"] <= today:
            ad = r["nb"]
        seen[fp] = {"o": r["o"], "n": r["n"], "t": r["t"], "nb": r["nb"], "fs": today, "ad": ad,
                    "kf": a["kf"], "kd": a["kd"], "sf": a["sf"], "sd": a["sd"]}
        new_fps.append(fp)
    removed = [fp for fp, s in seen.items() if fp not in current and not s.get("gone")]
    for fp in removed:
        seen[fp]["gone"] = today
    for fp, s in seen.items():   # reappeared
        if s.get("gone") and fp in current:
            s.pop("gone")
    no_algo = sum(1 for fp in current if fp not in cache)

    fresh_leaf = None
    if LEAF_SAMPLE and leaf_fetch:
        try:
            fresh_leaf = leaf_fetch()
        except Exception as e:
            _log(state, "leaf sample skipped: %s" % str(e)[:160])

    prev_snap = _load(os.path.join(state, "snapshots", today + ".json"), {})
    leaf = fresh_leaf or prev_snap.get("leaf")

    out = []
    if baseline:
        _log(state, "BASELINE %s: %d certs CA (%d sem PEM), chave %s, assin. %s"
             % (today, len(rows), no_algo, dict(collections.Counter(s["kf"] for s in seen.values())),
                dict(collections.Counter(s["sf"] for s in seen.values()))))
        status["leaf_algs"] = sorted((leaf or {}).get("key", {}).keys())
    else:
        out = check_rules(seen, new_fps, today, status)
        if fresh_leaf:
            known = set(status.get("leaf_algs", []))
            odd = [k for k in fresh_leaf["key"] if k not in ("RSA", "EC") and k not in known]
            if odd:
                out.append("(a) CT leaf sample (crt.sh, %d certs) has a new key type: %s"
                           % (fresh_leaf["n"], ", ".join("%s=%d" % (k, fresh_leaf["key"][k]) for k in odd)))
            status["leaf_algs"] = sorted(known | set(fresh_leaf["key"]))
        _log(state, "run %s: %d certs, +%d novos, -%d removidos, %d sem PEM, alertas=%d"
             % (today, len(rows), len(new_fps), len(removed), no_algo, len(out)))
    day_added = [] if baseline else sorted((set(prev_snap.get("added", [])) | set(new_fps)) - set(removed))
    day_removed = sorted((set(prev_snap.get("removed", [])) | set(removed)) - set(current))
    snap = build_snapshot(rows, cache, today, day_added, day_removed, leaf)
    snap["added_run"] = [] if baseline else sorted(new_fps)
    snap["removed_run"] = sorted(removed)
    snap["source_stats"] = dict(fetch_records.stats, pem_bytes=fetch_pems.bytes, wire_bytes=http_get.wire,
                                no_pem=no_algo, leaf_ok=bool(fresh_leaf), leaf_cached=bool(not fresh_leaf and leaf))
    _save(os.path.join(state, "snapshots", today + ".json"), snap)
    snaps = sorted(os.listdir(os.path.join(state, "snapshots")))
    for old in snaps[:-SNAPSHOTS_KEEP]:
        os.remove(os.path.join(state, "snapshots", old))
    _save(p_seen, seen)
    status["last_ok"] = today
    _save(p_status, status)
    if out:
        out.insert(0, "CA canary (cat on the roof?) %s - changes in CA certificate algorithms:" % today)
        out.append("Source: CCADB (ccadb.org, public roots+intermediates)%s." % (" + crt.sh" if any("crt.sh" in l for l in out) else ""))
    return out


# ----------------------------------------------------------------- report
def report(state):
    snaps = sorted(f for f in os.listdir(os.path.join(state, "snapshots")) if f.endswith(".json"))
    if not snaps:
        return "Sem snapshot ainda - rode sem argumentos primeiro."
    s = _load(os.path.join(state, "snapshots", snaps[-1]), {})
    seen = _load(os.path.join(state, "seen.json"), {})
    st = _load(os.path.join(state, "status.json"), {})
    today = s["date"]

    def fam(c):
        tot = sum(c.values()) or 1
        return " | ".join("%s %d (%.1f%%)" % (k, v, 100.0 * v / tot) for k, v in sorted(c.items(), key=lambda kv: -kv[1]))

    sig_f = collections.Counter(x["sf"] for x in seen.values() if not x.get("gone"))
    win, base, wl = window_stats(seen, today)
    t = _d(today)
    owners90 = collections.defaultdict(collections.Counter)
    for x in seen.values():
        if (t - _d(x["ad"])).days < 90:
            owners90[x["o"]][x["kf"]] += 1
    top = sorted(owners90.items(), key=lambda kv: -sum(kv[1].values()))[:5]
    exo = collections.Counter("%s/%s" % (x["kd"], x["sd"]) for x in seen.values()
                              if x["kf"] not in CLASSIC or x["sf"] not in ("RSA", "ECDSA"))
    sw = owner_switches(seen, today, wl)
    lines = [
        "Canario CA - relatorio %s (CCADB; %d certs de CA: %d raizes, %d intermediarios)" % (today, s["total"], s["roots"], s["total"] - s["roots"]),
        "Chave, todos: " + fam(collections.Counter(s["by_key"])),
        "Chave, ativos (nao expirados/revogados): " + fam(collections.Counter(s["active_by_key"])),
        "Assinatura (familia): " + fam(sig_f),
        "Top detalhes de chave: " + ", ".join("%s %d" % kv for kv in collections.Counter(s["by_key_detail"]).most_common(6)),
        "Adicionados ultimos %dd: %d (RSA %.0f%%, ECC %.0f%%) vs %dd anteriores: %d (RSA %.0f%%, ECC %.0f%%); donos trocando de familia: %d (limiar %d)"
        % (WINDOW_DAYS, sum(win.values()), _pct(win, "RSA"), _pct(win, "EC"), BASELINE_DAYS, sum(base.values()),
           _pct(base, "RSA"), _pct(base, "EC"), len(sw), OWNER_SWITCH_N),
        "Donos que mais adicionaram (90d): " + "; ".join("%s (%s)" % (o[:28], "/".join("%s %d" % kv for kv in c.most_common())) for o, c in top),
        "Fora de RSA/ECC ja presentes: " + (", ".join("%s x%d" % kv for kv in exo.most_common(6)) or "nenhum") + "; pos-quanticos: %d" % sum(v for k, v in exo.items() if "DSA-" in k or "PQ" in k or "composite" in k),
        "Desde a execucao anterior: +%d novos, -%d removidos; falhas seguidas da fonte: %d" % (len(s.get("added", [])), len(s.get("removed", [])), st.get("fail_count", 0)),
    ]
    lf = s.get("leaf")
    if lf:
        orgs = "; ".join("%s %s" % (o[:20], "/".join("%s %d" % kv for kv in sorted(c.items(), key=lambda kv: -kv[1])))
                         for o, c in list(lf["orgs"].items())[:4])
        lines.append("Folhas CT (crt.sh, %d mais recentes): chave %s; %s" % (lf["n"], fam(collections.Counter(lf["key"])), orgs))
    else:
        lines.append("Folhas CT (crt.sh): amostra indisponivel nesta execucao.")
    return "\n".join(lines)


# ----------------------------------------------------------------- backtest
def backtest(state, days):
    """Replay (b)/(c) on historic data using notBefore as 'added' date (no state written)."""
    seen = _load(os.path.join(state, "seen.json"), {})
    hist = {fp: dict(s, ad=s["nb"]) for fp, s in seen.items() if s.get("nb")}
    t_end = dt.date.today()
    fires_b, fires_c = [], []
    for k in range(days, -1, -1):
        day = (t_end - dt.timedelta(days=k)).isoformat()
        sub = {fp: s for fp, s in hist.items() if s["ad"] <= day}
        win, base, wl = window_stats(sub, day)
        sw = owner_switches(sub, day, wl)
        if len(sw) >= OWNER_SWITCH_N:
            fires_b.append((day, len(sw)))
        for f, pw, pb, nw, nb, z, no in share_shifts(win, base, wl):
            fires_c.append((day, f, nw, round(pw), round(pb), round(z, 1), no))
    print("dias:", days, "| (b) dias disparando:", len(fires_b), fires_b[-8:])
    print("(c) dias disparando:", len({d for d, *_ in fires_c}), fires_c[-8:])


# ----------------------------------------------------------------- selftest
def _der(tag, content):
    n = len(content)
    if n < 128:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + content


def _oid_der(oid):
    p = [int(x) for x in oid.split(".")]
    out = bytes([40 * p[0] + p[1]])
    for v in p[2:]:
        enc = [v & 0x7F]
        v >>= 7
        while v:
            enc.append(0x80 | (v & 0x7F))
            v >>= 7
        out += bytes(reversed(enc))
    return _der(0x06, out)


def fake_pem(kind, serial):
    """Build a structurally valid (unsigned) certificate DER with the given key/sig algorithms."""
    if kind == "RSA":
        alg = _der(0x30, _oid_der("1.2.840.113549.1.1.1") + b"\x05\x00")
        key = _der(0x30, _der(0x02, b"\x00\xc1" + b"\x11" * 255) + _der(0x02, b"\x01\x00\x01"))
        sig = _der(0x30, _oid_der("1.2.840.113549.1.1.11") + b"\x05\x00")
    elif kind == "EC":
        alg = _der(0x30, _oid_der("1.2.840.10045.2.1") + _oid_der("1.3.132.0.34"))
        key = b"\x04" + b"\x22" * 96
        sig = _der(0x30, _oid_der("1.2.840.10045.4.3.3"))
    elif kind == "MTC":
        alg = _der(0x30, _oid_der("2.16.840.1.101.3.4.3.17"))
        key = b"\x55" * 1312
        sig = _der(0x30, _oid_der("1.3.6.1.4.1.44363.47.0"))
    else:  # ML-DSA-65
        alg = _der(0x30, _oid_der("2.16.840.1.101.3.4.3.18"))
        key = b"\x33" * 1952
        sig = alg
    spki = _der(0x30, alg + _der(0x03, b"\x00" + key))
    name = _der(0x30, _der(0x31, _der(0x30, _oid_der("2.5.4.3") + _der(0x0C, b"Test CA"))))
    val = _der(0x30, _der(0x17, b"260101000000Z") + _der(0x17, b"360101000000Z"))
    tbs = _der(0x30, _der(0xA0, _der(0x02, b"\x02")) + _der(0x02, serial.to_bytes(4, "big")) + sig + name + val + name + spki)
    der = _der(0x30, tbs + sig + _der(0x03, b"\x00" + b"\x44" * 64))
    b64 = base64.b64encode(der).decode()
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64)) + "\n-----END CERTIFICATE-----"


def selftest():
    global LEAF_SAMPLE
    LEAF_SAMPLE = False
    base_day = dt.date(2026, 6, 1)
    results = []
    counter = [0]

    def mk(owner, kind, nb):
        counter[0] += 1
        fp = ("%064X" % (counter[0] * 7919))
        return {"fp": fp, "o": owner, "n": "%s %s CA %d" % (owner, kind, counter[0]), "t": "I",
                "nb": nb.isoformat(), "na": "2036-01-01", "rv": "Not Revoked", "_k": kind}

    # baseline: 25 RSA-dominant owners + 5 EC-dominant owners, certs spread over 2 years
    rows = []
    for i in range(30):
        own = "Owner%02d" % i
        main = "RSA" if i < 25 else "EC"
        for j in range(12):
            rows.append(mk(own, main if j % 4 else ("EC" if main == "RSA" else "RSA"), base_day - dt.timedelta(days=10 + j * 60 + i)))
    # baseline 90d mix: mostly RSA
    for j in range(40):
        rows.append(mk("Owner%02d" % (j % 25), "RSA", base_day - dt.timedelta(days=10 + j * 2)))

    def scenario(label, extra, days_after=1, fail_runs=0, expect=None):
        d = tempfile.mkdtemp(prefix="caw-selftest-", dir=os.environ.get("TMPDIR"))
        allrows = list(rows)
        pemdb = {r["fp"]: fake_pem(r["_k"], i + 1) for i, r in enumerate(allrows + extra)}
        pf = lambda q: pemdb  # noqa: E731
        out0 = run(d, base_day.isoformat(), rec_fetch=lambda: allrows, pem_fetch=pf, leaf_fetch=None)
        day = (base_day + dt.timedelta(days=days_after)).isoformat()
        out = []

        def boom():
            raise IOError("HTTP 503 (simulado)")
        for _ in range(fail_runs):
            out += run(d, day, rec_fetch=boom, pem_fetch=pf, leaf_fetch=None)
        if not fail_runs:
            out = run(d, day, rec_fetch=lambda: allrows + extra, pem_fetch=pf, leaf_fetch=None)
        text = "\n".join(out)
        ok = (not out0) and ((expect is None and not out) or (expect is not None and all(e in text for e in expect)))
        logline = open(os.path.join(d, "log.txt")).readline().strip()
        results.append(("OK  " if ok else "FAIL") + " " + label + (" -> silencio" if not out else " -> " + str(len(out)) + " linhas"))
        if out:
            results.extend("      " + l for l in out)
        if label.startswith("quiet"):
            results.append("      log baseline: " + logline[:150])
        shutil.rmtree(d, ignore_errors=True)
        return ok

    nd = base_day + dt.timedelta(days=1)
    oks = [
        scenario("quiet (2 RSA novos de donos RSA)", [mk("Owner01", "RSA", nd), mk("Owner02", "RSA", nd)]),
        scenario("quiet (1 dono solta lote de 15 ECC: (c) barrado pelo gate de donos)",
                 [mk("Owner26", "EC", nd) for _ in range(15)] + [mk("Owner01", "RSA", nd)]),
        scenario("(a) cert ML-DSA-65 novo", [mk("Owner03", "MLDSA", nd)] + [mk("Owner04", "RSA", nd)], expect=["(a)", "ML-DSA-65", "POST-QUANTUM"]),
        scenario("(b) 5 donos RSA passam a emitir ECC", [mk("Owner%02d" % i, "EC", nd) for i in range(5, 10)]
                 + [mk("Owner%02d" % (10 + i % 10), "RSA", nd) for i in range(25)], expect=["(b) 5 CA owners"]),
        scenario("(c) salto de ECC sem troca de dono", [mk("Owner%02d" % (25 + i % 5), "EC", nd) for i in range(15)]
                 + [mk("Owner01", "RSA", nd)], expect=["(c) key mix", "ECC 94%"]),
        scenario("(d) %d falhas seguidas da fonte" % FAIL_ALERT_AFTER, [], fail_runs=FAIL_ALERT_AFTER,
                 expect=["failed %d runs" % FAIL_ALERT_AFTER]),
    ]
    # same-day repeated runs preserve cumulative added certs without re-alerting
    d_intra = tempfile.mkdtemp(prefix="caw-intraday-", dir=os.environ.get("TMPDIR"))
    extra_intra = [mk("Owner03", "MLDSA", nd)]
    pem_intra = {r["fp"]: fake_pem(r["_k"], i + 1) for i, r in enumerate(rows + extra_intra)}
    run(d_intra, base_day.isoformat(), rec_fetch=lambda: rows, pem_fetch=lambda q: pem_intra, leaf_fetch=None)
    out_r1 = run(d_intra, nd.isoformat(), rec_fetch=lambda: rows + extra_intra, pem_fetch=lambda q: pem_intra, leaf_fetch=None)
    out_r2 = run(d_intra, nd.isoformat(), rec_fetch=lambda: rows + extra_intra, pem_fetch=lambda q: pem_intra, leaf_fetch=None)
    snap_r2 = _load(os.path.join(d_intra, "snapshots", nd.isoformat() + ".json"), {})
    ok_intra = bool(out_r1) and not out_r2 and len(snap_r2.get("added", [])) == 1 and snap_r2.get("added_run") == []
    oks.append(ok_intra)
    results.append(("OK  " if ok_intra else "FAIL") + " intraday rerun preserves daily added count without duplicate alert")
    shutil.rmtree(d_intra, ignore_errors=True)
    # rule (c) getting worse: silent on the same UTC day, re-alerts on the next day
    d_c = tempfile.mkdtemp(prefix="caw-sameday-", dir=os.environ.get("TMPDIR"))
    c1 = [mk("Owner%02d" % (25 + i % 5), "EC", nd) for i in range(11)] + [mk("Owner%02d" % i, "RSA", nd) for i in range(1, 4)]
    c2 = c1 + [mk("Owner26", "EC", nd) for _ in range(4)]
    c3 = c2 + [mk("Owner27", "EC", nd) for _ in range(6)]
    pem_c = {r["fp"]: fake_pem(r["_k"], i + 1) for i, r in enumerate(rows + c3)}
    run_c = lambda day, extra: run(d_c, day.isoformat(), rec_fetch=lambda: rows + extra, pem_fetch=lambda q: pem_c, leaf_fetch=None)  # noqa: E731
    run_c(base_day, [])
    out_c1, out_c2 = run_c(nd, c1), run_c(nd, c2)
    out_c3 = run_c(nd + dt.timedelta(days=1), c3)
    ok_c = any("(c) key mix" in l for l in out_c1) and not out_c2 and any("(c) key mix" in l for l in out_c3)
    oks.append(ok_c)
    results.append(("OK  " if ok_c else "FAIL") + " rule (c) getting worse: once per UTC day, again the next day")
    shutil.rmtree(d_c, ignore_errors=True)
    # parser sanity on the synthetic DERs
    for k, want in (("RSA", ("RSA", "RSA-2048", "RSA", "sha256RSA")), ("EC", ("EC", "EC-P384", "ECDSA", "ecdsa-SHA384")),
                    ("MLDSA", ("PQ", "ML-DSA-65", "PQ", "ML-DSA-65")), ("MTC", ("PQ", "ML-DSA-44", "PQ", "MTC-proof"))):
        got = parse_cert(pem_to_der(fake_pem(k, 1)))
        ok = tuple(got[x] for x in ("kf", "kd", "sf", "sd")) == want
        oks.append(ok)
        results.append(("OK  " if ok else "FAIL") + " parser DER %s -> %s/%s" % (k, got["kd"], got["sd"]))
    print("\n".join(results))
    print("SELFTEST: %s (%d/%d)" % ("PASSOU" if all(oks) else "FALHOU", sum(oks), len(oks)))
    return 0 if all(oks) else 1


def main():
    args = sys.argv[1:]
    if "--selftest" in args:
        sys.exit(selftest())
    os.makedirs(STATE_DIR, exist_ok=True)
    if "--report" in args:
        print(report(STATE_DIR))
        return
    if "--backtest" in args:
        backtest(STATE_DIR, int(args[args.index("--backtest") + 1]))
        return
    out = run(STATE_DIR, dt.date.today().isoformat())
    if out:
        print("\n".join(out))


if __name__ == "__main__":
    main()
