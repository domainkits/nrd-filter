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

Unit tests:

```bash
cd pihole
go test ./...
```
