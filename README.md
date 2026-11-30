# CA canary 🐤

**Is the cat on the roof?** A daily watch of the key algorithms used by every public Certificate Authority certificate, and an alert if many CAs suddenly move away from RSA or ECC.

Live site: **https://miguelmedeiros.github.io/ca-canary/**

## Why

Every HTTPS connection trusts a chain of CA certificates, and practically all of them use RSA or elliptic-curve (ECC) keys. CAs change algorithms slowly, over years. If many unrelated CAs switch in the same week, someone may know (or fear) that an algorithm is broken before it is public. The same watch also flags the first post-quantum CA certificates (ML-DSA, SLH-DSA, composite keys) as that migration starts.

> "If many CAs suddenly change algorithm, the cat climbed on the roof."
> Idea by **Narcélio** (narcelio_filho on Discord).

## What it watches

- **[CCADB](https://www.ccadb.org/resources)** (the Common CA Database used by Mozilla, Microsoft, Google and Apple): every disclosed root and intermediate CA certificate. The key and signature algorithm of each one is parsed from its DER (SubjectPublicKeyInfo and signatureAlgorithm OIDs: RSA, RSA-PSS, ECDSA curves, Ed25519/Ed448, ML-DSA, SLH-DSA, ML-KEM, composite, GOST, SM2…). PEMs are only downloaded for fingerprints not parsed before.
- **[crt.sh](https://crt.sh/)** (Certificate Transparency): a sample of the 3,000 most recent logged certificates via its public Postgres, to see what is being issued right now. Optional: if it is down, nothing fails.

## Alert rules

| | Rule | Threshold |
|---|---|---|
| a | A new CA certificate with a key or signature that is not RSA/ECDSA (post-quantum or anything else), or a new key type in the CT sample | the first one |
| b | Many CA owners switch key family: the majority of an owner's new CA certs in the window use a different family than its dominant one over the previous 3 years (owner needs ≥3 prior certs) | ≥5 owners in 7 days |
| c | RSA/ECC share of CA certs added in the last 7 days moves vs the previous 90 days | >20 pp **and** binomial z ≥ 3 **and** ≥4 distinct owners behind the growing family (≥10 certs in window, ≥30 in baseline; 7-day cooldown unless it gets worse) |
| d | CCADB fails | 3 runs in a row (then every 7) |

Thresholds are at the top of [`canary/watch.py`](canary/watch.py). A backtest over two years of history (`--backtest 730`) fired rule (c) on 8 days (about 3 episodes) and rule (b) on none.

## How it runs

The [`CA canary`](.github/workflows/canary.yml) workflow runs every day at 13:00 UTC (and on demand):

1. `canary/watch.py --selftest` checks every rule against synthetic data.
2. `canary/ci.py` restores state from `data/state/`, runs the watcher, and exports the JSON the site reads.
3. If anything in `data/` changed, it is committed.
4. The static site in `site/` plus the JSON is deployed to GitHub Pages.

The page reloads `data/latest.json` on load and every 5 minutes.

### Data files

| File | Content |
|---|---|
| `data/latest.json` | current numbers, rule metrics, per-year series, CT sample |
| `data/history.json` | one row per daily check (never pruned) |
| `data/alerts.json` | every alert that fired |
| `data/snapshots/` | full daily snapshots (last 120) |
| `data/state/` | watcher state: every CA cert seen with its algorithm (gzipped) |

## Run locally

Python 3.9+, standard library only. `psql` is optional (for the crt.sh sample).

```sh
python3 canary/watch.py --selftest   # offline test of all rules
python3 canary/ci.py                 # real run, updates data/
python3 canary/ci.py --export        # rebuild the JSON from existing state, no network
python3 -m http.server -d . 8000     # then open http://localhost:8000/site/ (see below)
```

To preview the site with the data, copy it next to the page: `mkdir -p site/data && cp data/*.json site/data/` (that folder is not committed; delete it after).

`CA_ALGO_WATCH_STATE=/some/dir python3 canary/watch.py --report` prints a summary for a standalone state directory.

## Credit

Idea: Narcélio (narcelio_filho). Built by [Miguel Medeiros](https://github.com/MiguelMedeiros). Data: CCADB and crt.sh.

## License

MIT
