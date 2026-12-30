# NRD Filter: block newly registered domains in Pi-hole

NRD Filter blocks newly registered domains for your whole network. It runs as the upstream DNS of Pi-hole: Pi-hole keeps your adlists and dashboard, NRD Filter stops the new domains, and everything else goes on to your resolver.

```text
Devices -> Pi-hole (adlists and dashboard) -> NRD Filter (new domains) -> 1.1.1.1 or Unbound
```

- **Checked on your own machine.** The filter lives locally, so lookups are answered without calling a service.
- **7, 30 or 60 days.** Choose how recent a registration has to be to get blocked.
- **Updates itself.** A new filter is downloaded, verified and swapped in while DNS keeps answering.
- **Subdomains included.** Blocking a new domain blocks every name under it.
- **Visible in Pi-hole v6.** Blocked lookups appear in the query log.
- **Easy to try.** Audit mode logs what would be blocked, and the allowlist reloads as you edit it.

## In this repository

| Folder | What's inside |
|---|---|
| [`pihole/`](pihole/) | The program, its Dockerfile and a Pi-hole compose file |
| [`tests/`](tests/) | Test results |

## Run it with Pi-hole

```bash
git clone https://github.com/domainkits/nrd-filter
cd nrd-filter/pihole
docker compose up -d
```

The Pi-hole dashboard is at `http://<this machine>:8081/admin`. Its first password is printed in `docker logs pihole`.

NRD Filter is set as Pi-hole's only upstream. Keep it that way and put backup resolvers in `NRDS_UPSTREAM`.

## Run it on its own

```bash
cd nrd-filter/pihole
docker build -t nrd-filter .
docker run -d --name nrd-filter --restart unless-stopped -p 5454:5353/udp -p 5454:5353/tcp -v nrd-data:/data nrd-filter
```

Then, in Pi-hole under Settings, DNS:

1. Add NRD Filter as a custom upstream: `127.0.0.1#5454` if Pi-hole is installed directly on this machine, otherwise this machine's address, for example `192.0.2.10#5454`.
2. Untick every other upstream server, so NRD Filter is the only one. Put backup resolvers in `NRDS_UPSTREAM`.
3. Set Pi-hole's `dns.cache.upstreamBlockedTTL` to `60`, so an allowed domain takes effect in about a minute. The compose file does this for you.

## Allow a domain or pause

Allow and pause newly registered domains in NRD Filter. Pi-hole's Allow button, Disable blocking and group settings apply to Pi-hole's own lists.

Allow a domain (use `nrd-filter` instead of `nrds-dns` if you started it with `docker run`):

```bash
docker exec nrds-dns sh -c 'echo example.com >> /data/allowlist.txt'
```

You can also set `NRDS_ALLOW=example.com,example.org`.

To pause, set `NRDS_MODE` to `audit` in `pihole/docker-compose.yml` and run `docker compose up -d` again. Set it back to `block` to resume.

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
| `NRDS_REFRESH_INTERVAL` | `1h` | How often to look for a new filter |
| `NRDS_LOG_BLOCKED` | `false` (`true` in audit) | Log blocked lookups |
| `NRDS_HEALTH_LISTEN` | `127.0.0.1:8080` | Health check at `/healthz` |

## Contributing

Issues and pull requests are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md). NRD Filter is made by [DomainKits](https://domainkits.com).

## License

[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
Attribution required: credit "NRD Filter by [DomainKits](https://domainkits.com)"
in your README, documentation or about page.
