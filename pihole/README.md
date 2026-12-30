# NRD Lookup Table for Pi-hole

NRD Lookup Table runs as the upstream DNS of Pi-hole: Pi-hole keeps your adlists and dashboard, NRD Lookup Table stops the newly registered domains, and everything else goes on to your resolver. Blocked lookups appear in the Pi-hole v6 query log.

```text
Devices -> Pi-hole (adlists and dashboard) -> NRD Lookup Table (new domains) -> 1.1.1.1 or Unbound
```

## Run it with Pi-hole

```bash
git clone https://github.com/domainkits/nrd-lookup-table
cd nrd-lookup-table/pihole
docker compose up -d
```

The Pi-hole dashboard is at `http://<this machine>:8081/admin`. Its first password is printed in `docker logs pihole`.

NRD Lookup Table is set as Pi-hole's only upstream. Keep it that way and put backup resolvers in `NRDS_UPSTREAM`.

## What you see

A few seconds after start the filter is loaded (`docker logs nrd-filter`):

```text
syncer: loaded filter (2026-12-29): window=30d count=17501205 size=21.4MB source=https://domainkits.com/nrd-lookup-table/NRDS-30d.bin
```

A newly registered domain now resolves to `0.0.0.0` and shows as blocked in the Pi-hole query log. Everything else resolves as before. Ask the running filter what it holds:

```bash
docker exec nrd-filter wget -qO- http://127.0.0.1:8080/healthz
```

```json
{"age_days":0,"built":"2026-12-29 19:28 UTC","count":17501205,"date":"2026-12-29","status":"ok","window_days":30}
```

## Run it on its own

```bash
cd nrd-lookup-table/pihole
docker build -t nrd-filter .
docker run -d --name nrd-filter --restart unless-stopped -p 5454:5353/udp -p 5454:5353/tcp -v nrd-data:/data nrd-filter
```

Then, in Pi-hole under Settings, DNS:

1. Add NRD Lookup Table as a custom upstream: `127.0.0.1#5454` if Pi-hole is installed directly on this machine, otherwise this machine's address, for example `192.0.2.10#5454`.
2. Untick every other upstream server, so NRD Lookup Table is the only one. Put backup resolvers in `NRDS_UPSTREAM`.
3. Set Pi-hole's `dns.cache.upstreamBlockedTTL` to `60`, so an allowed domain takes effect in about a minute. The compose file does this for you.

## Allow a domain or pause

Allow and pause newly registered domains in NRD Lookup Table. Pi-hole's Allow button, Disable blocking and group settings apply to Pi-hole's own lists.

Allow a domain:

```bash
docker exec nrd-filter sh -c 'echo example.com >> /data/allowlist.txt'
```

You can also set `NRDS_ALLOW=example.com,example.org`.

To pause, set `NRDS_MODE` to `audit` in `docker-compose.yml` and run `docker compose up -d` again. Set it back to `block` to resume.

## Automatic updates

The upstream filter is rebuilt every 60 minutes. NRD Lookup Table checks for updates every hour by default (`NRDS_REFRESH_INTERVAL`), verifies each new file, and swaps it in while DNS keeps answering.

You can also bring your own copy from the [download page](https://domainkits.com/download/nrd-lookup-table):

```bash
docker cp NRDS-30d.bin nrd-filter:/data/
docker restart nrd-filter
```

## Settings

| Variable | Default | What it does |
|---|---|---|
| `NRDS_WINDOW_DAYS` | `30` | Registration window: `7`, `30` or `60` |
| `NRDS_MODE` | `block` | `block`, or `audit` to log and let through |
| `NRDS_BLOCK_ACTION` | `null` | `null` (`0.0.0.0` / `::`) or `nxdomain` |
| `NRDS_BLOCK_TTL` | `60` | TTL of blocked answers, in seconds |
| `NRDS_UPSTREAM` | `1.1.1.1:53,9.9.9.9:53` | Resolvers for everything else |
| `NRDS_LISTEN` | `:5353` | DNS listen address, UDP and TCP |
| `NRDS_ALLOW` | | Allowed domains, comma separated |
| `NRDS_ALLOWLIST_FILE` | `/data/allowlist.txt` | Allowlist file |
| `NRDS_REFRESH_INTERVAL` | `1h` | How often to check for an updated filter |
| `NRDS_FILTER_FILE` | `/data/NRDS-30d.bin` | Filter file, named after the window (`NRDS-7d.bin`, `NRDS-60d.bin`) |
| `NRDS_LOG_BLOCKED` | `false` (`true` in audit) | Log blocked lookups |
| `NRDS_HEALTH_LISTEN` | `127.0.0.1:8080` | Health check at `/healthz` |
