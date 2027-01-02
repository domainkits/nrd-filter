<div align="center">

# NRD Lookup Table

**Check whether any domain was newly registered — fast, offline, and free.**<br>
17.5M newly registered domains across nearly 1,400 TLDs in a single **21 MB** filter file, updated every **60 minutes** — no API key, zero telemetry.

[![Updated Every 60 Min](https://img.shields.io/badge/updated-every%2060%20min-2ea44f)](#direct-download--manifest)
[![TLD Coverage](https://img.shields.io/badge/TLDs-~1%2C400-0969da)](#data-source)
[![30d Filter Size](https://img.shields.io/badge/30d%20filter-21%20MB-6f42c1)](#choose-a-window)
[![Check Latency](https://img.shields.io/badge/check-0.08%20ms-0a7ea4)](#benchmarks--accuracy)
[![License: CC BY 4.0](https://img.shields.io/badge/license-CC%20BY%204.0-lightgrey)](LICENSE.md)

[Quick Start: Check Domains](#quick-start-check-domains) · [Applications](#applications) · [Choose a Window](#choose-a-window) · [Benchmarks](#benchmarks--accuracy) · [Download Files](#direct-download--manifest)

</div>

---

## Why NRD Lookup Table?

Scam storefronts, phishing pages, and disposable malware infrastructure overwhelmingly rely on freshly registered domains. Checking domain age normally means hitting slow, rate-limited WHOIS/RDAP servers or loading hundreds of megabytes of plain-text NRD lists that eat gigabytes of RAM.

**NRD Lookup Table** distills global NRD data into a compact, read-only lookup table that answers **"was this domain just registered?"** 100% locally — leaving you free to **warn, score, tag, audit, or block** based on the result:

- **21 MB for 30 days (17.5M domains)** — runs comfortably inside **128 MB RAM** on laptops, servers, containers, and Raspberry Pis.
- **0.08 ms median check · about 49,000 checks/sec** on a single CPU core.
- **Zero false positives on established domains** — tested against 954,155 established domains with **0** flagged.
- **Nearly 1,400 TLDs covered** — broad gTLD and ccTLD coverage published by [DomainKits](https://domainkits.com).
- **100% offline & private** — no account, no API key, no outbound queries, no WHOIS/RDAP rate limits, no telemetry.
- **Updated every 60 minutes** — automated hourly refreshes with SHA-256 verification and zero-downtime hot-swap.

---

## Quick Start: Check Domains

Python 3 standard library is all you need — zero external packages, zero setup:

```bash
curl -O https://raw.githubusercontent.com/domainkits/nrd-lookup-table/main/tests/nrd_check.py
python3 nrd_check.py example.com shop.example.co.uk
```

Check a whole list (one domain per line) or pipe through standard input to output only newly registered domains:

```bash
# Check a file against the default 30-day filter
python3 nrd_check.py -f domains.txt

# Choose a 7-day or 60-day registration window
python3 nrd_check.py --days 7 -f domains.txt
python3 nrd_check.py --days 60 example.com

# Stream from stdin in a pipeline
cat domains.txt | python3 nrd_check.py -f -
```

Example run over 20 popular domains and 20 newly registered domains (masked):

```text
filter: 30 days, built 2026-12-29 19:28 UTC, 17,501,205 domains
NEW  hai•••••••.com
NEW  cor••••••.com
NEW  olg•••••••••.com
...
40 checked, 20 newly registered, 0.00 s
```

<p align="center">
<a href="https://www.youtube.com/watch?v=3SahMts6z24"><img src="https://img.youtube.com/vi/3SahMts6z24/maxresdefault.jpg" alt="Video: Check newly registered domains on your own computer with the NRD Lookup Table" width="640"></a><br>
<a href="https://www.youtube.com/watch?v=3SahMts6z24">▶ Watch on YouTube: Check Newly Registered Domains on Your Own Computer</a> (1 min)
</p>

Want to embed NRD checks directly in your own tool or service? The filter reader is small, self-contained, and zero-dependency — see the reference readers in Python ([`tests/nrd_check.py`](tests/nrd_check.py)) and Go ([`pihole/internal/twolayer/twolayer.go`](pihole/internal/twolayer/twolayer.go)).

---

## Applications

Because NRD Lookup Table is a pure, fast local check, you decide what action to take when a domain is new:

### Risk Scoring, Triage & Enrichment
- **Link & phishing triage** — check URLs or browser domains offline before trusting them.
- **Email & anti-fraud pipelines** — score sender domains, signups, payment links, or webhooks in sub-millisecond time without WHOIS/RDAP limits.
- **SOC & SIEM enrichment** — tag newly registered domains across millions of DNS, proxy, or firewall log lines locally with zero query leakage.

### Network-Wide DNS Blocking & Auditing (Pi-hole v6)
One ready-to-run application mode included in this repository is **[`pihole/`](pihole/README.md)** — a lightweight DNS companion for Pi-hole v6 that checks every DNS lookup against the same filter and lets you run in **block mode** (`NRDS_MODE=block`, reporting hits natively in the Pi-hole v6 query log via RFC 8914 `EDE 15`) or **audit-only mode** (`NRDS_MODE=audit`, log without blocking):

```text
Devices ──▶ Pi-hole v6 (adlists & dashboard) ──▶ NRD Lookup Table (local NRD check) ──▶ 1.1.1.1 / Unbound
```

```bash
git clone https://github.com/domainkits/nrd-lookup-table
cd nrd-lookup-table/pihole
docker compose up -d
```

See **[`pihole/README.md`](pihole/README.md)** for full setup, standalone Docker usage, allowlisting, and audit mode.

Running [blocky](https://github.com/0xERR0R/blocky)? See **[`blocky/README.md`](blocky/README.md)** for the same setup with blocky.

---

## Choose a Window

Select how far back to check (`--days` in the CLI, or `NRDS_WINDOW_DAYS` in the DNS companion):

| Window | Domains *(29 Dec 2026)* | File Size | Peak RAM *(ARM64)* | Filter File |
|---|---:|---:|---:|---|
| **7 days** | 4.0 million | 5 MB | 50 MB | `NRDS-7d.bin` |
| **30 days** *(default)* | 17.5 million | 21 MB | 86 MB | `NRDS-30d.bin` |
| **60 days** | 30.8 million | 38 MB | 118 MB | `NRDS-60d.bin` |

---

## Benchmarks & Accuracy

All benchmarks below were measured on real published filter files under a **1 CPU / 128 MB RAM** container limit. Full details and reproduction steps are in **[`tests/README.md`](tests/README.md)**.

### Accuracy (1,000,000 Real Domains · 30-Day Filter)

| Test Set | Domains Checked | Flagged as `NEW` | Result |
|---|---:|---:|---|
| Newly registered domains (within 30d) | 45,845 | 45,845 | **100% detected** |
| Established domains | 954,155 | 0 | **0 false positives** |

### Speed & Stability (30-Day Filter · 1 CPU / 128 MB RAM)

| Concurrency | Throughput | Median Latency | p99 Latency | Unanswered |
|---:|---:|---:|---:|---:|
| 1 | — | **0.08 ms** | 0.17 ms | 0 |
| 8 | 35,000 checks/s | 0.10 ms | 0.38 ms | 0 |
| 32 | **49,000 checks/s** | 0.26 ms | 1.20 ms | 0 |

- **Live update stability**: **80,949 / 80,949** lookups answered with zero drops during a live 60-day filter swap inside a 128 MB container.
- **Cross-language parity**: Python (`tests/nrd_check.py`) and Go (`pihole/`) readers matched on every single one of **300,132** tested names.

---

## Direct Download & Manifest

Both the CLI script and the Pi-hole companion download and verify filters automatically. Filter files are rebuilt every **60 minutes**; to fetch the latest files directly (or browse the [download page](https://domainkits.com/download/nrd-lookup-table)):

```bash
# Latest filter binaries
curl -o NRDS-7d.bin  https://domainkits.com/nrd-lookup-table/NRDS-7d.bin
curl -o NRDS-30d.bin https://domainkits.com/nrd-lookup-table/NRDS-30d.bin
curl -o NRDS-60d.bin https://domainkits.com/nrd-lookup-table/NRDS-60d.bin

# Matching manifests (version, date, window_days, bytes, sha256, url)
curl https://domainkits.com/nrd-lookup-table/NRDS-30d.json
```

Each `.bin` file contains a compact, read-only two-table lookup structure (a fingerprint table recognizing every new domain in the window, paired with a correction table clearing established domains). When automating refreshes, check the `.json` manifest first and download the `.bin` only when `sha256` changes.

> **Fair use**: Each IP address can download `.bin` files up to **30 times per day**.

---

## Data Source

NRD Lookup Table is built and updated every **60 minutes** by **[DomainKits](https://domainkits.com)**, covering newly registered domains across nearly **1,400 gTLDs and ccTLDs**.

The `.bin` files answer membership checks (`yes` / `no`) locally without storing raw domain lists. If you need the plain-text daily newly registered domain lists themselves, see the **[DomainKits Daily NRD List](https://domainkits.com/download/nrds)**.

---

## Contributing

Issues, language bindings, and platform integrations (such as browser helpers, mail filters, AdGuard Home, Unbound, or routers) are welcome — see **[`CONTRIBUTING.md`](CONTRIBUTING.md)**.

## License

Licensed under **[CC BY 4.0](LICENSE.md)**.

Attribution required: credit `NRD Lookup Table by [DomainKits](https://domainkits.com)` in your README, documentation, or about page.
