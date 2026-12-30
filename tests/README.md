# Test results

Measured on 2026-12-29 with the filters published that day, in an ARM64 container (emulated) limited to 1 CPU and 128 MB of memory, downloading the filter from the default address.

| Window | Filter ready after start | Peak memory at first load | 1,000 new domains and 100 `www.` names | 300 established domains blocked |
|---|---|---|---|---|
| 7 days | 2 s | 50 MB | all blocked | 0 |
| 30 days | 3 s | 86 MB | all blocked | 0 |
| 60 days | 6 s | 118 MB | all blocked | 0 |

- **Updating while serving** (60-day filter, 128 MB limit): 80,949 queries during the swap, all answered.
- **Pi-hole v6** with `pihole/docker-compose.yml`: 100 new domains queried through Pi-hole, all blocked and listed in the query log as upstream EDE 15. 10 well-known sites resolved normally.
- **1,000,000 domains** checked against the 30-day filter: all 45,845 new ones recognised, none of the other 954,155 flagged.

## Speed

Measured on 2026-12-30 with the 30-day filter on an x86_64 desktop (Intel i3-12100F), server limited to 1 CPU and 128 MB of memory, client on the same machine, blocked lookups.

| Queries at once | Answers per second | Median | 99th percentile |
|---|---|---|---|
| 1 | | 0.08 ms | 0.17 ms |
| 8 | 35,000 | 0.10 ms | 0.38 ms |
| 32 | 49,000 | 0.26 ms | 1.2 ms |

No query went unanswered. Peak memory was 70 MB.

## Check domains yourself

```bash
python3 nrd_check.py example.com shop.example.co.uk
python3 nrd_check.py -f domains.txt
python3 nrd_check.py --days 7 example.com
```

`nrd_check.py` reads the same filter files as the DNS program. On 2026-12-30, with the 30-day filter, both gave the same result for each of 300,132 names:

| Names | Flagged as new |
|---|---|
| 40 names registered on 2026-12-23, with and without a subdomain | 40 |
| 80 popular names, with and without `www.` | 0 |
| 300,000 random names that are not registered | 556 (0.185%) |

Unit tests:

```bash
cd pihole
go test ./...
```
