# NRD Filter: block newly registered domains

**Block phishing and scam sites while their domains are still new.** Phishing, scam and malware campaigns live on freshly registered domains, and threat lists add them after someone reports them. NRD Filter blocks a domain for being new, right in your DNS, without waiting for a report.

- **Small.** Runs in 128 MB of RAM on one CPU core.
- **Fast.** A blocked lookup is answered in 0.08 ms, and one core handles more than 45,000 a second.
- **Updated every day.** One download a day brings the new filter, swapped in while DNS keeps answering.
- **17.5 million domains.** Every domain registered in the last 30 days, gTLDs and ccTLDs.
- **Private.** Lookups are checked on your own machine.
- **Free.** No account, no API key.

```text
Devices -> your DNS server or router -> NRD Filter (new domains) -> your resolver
```

## Try it with Pi-hole

```bash
git clone https://github.com/domainkits/nrd-filter
cd nrd-filter/pihole
docker compose up -d
```

The full setup guide is in [`pihole/`](pihole/).

## What you see

A few seconds after start the filter is loaded:

```text
syncer: loaded filter (2026-12-29): window=30d count=17501205 size=21.4MB source=https://domainkits.com/nrd-filter/NRDS-30d.bin
```

A newly registered domain now resolves to `0.0.0.0` and shows as blocked in the Pi-hole query log. Everything else resolves as before. Ask the running filter what it holds:

```bash
docker exec nrd-filter wget -qO- http://127.0.0.1:8080/healthz
```

```json
{"age_days":0,"built":"2026-12-29 19:28 UTC","count":17501205,"date":"2026-12-29","status":"ok","window_days":30}
```

## Pick your window

| Window | Domains on 29 Dec 2026 | Filter file | Peak memory | Ready after start |
|---|---|---|---|---|
| 7 days | 4.0 million | 5 MB | 50 MB | 2 s |
| 30 days (default) | 17.5 million | 21 MB | 86 MB | 3 s |
| 60 days | 30.8 million | 38 MB | 118 MB | 6 s |

## Test results

- 1,000 new domains and 100 `www.` names: all blocked.
- 300 established domains: none blocked.
- 1,000,000 domains against the 30-day filter: all 45,845 new ones recognised, none of the other 954,155 flagged.
- 80,949 queries while a new filter was being swapped in: all answered.

Test conditions and speed figures are in [`tests/`](tests/).

## Where the data comes from

[DomainKits](https://domainkits.com) builds the filter from its newly registered domain data, covering gTLDs and ccTLDs. A new filter is published every day. The files are also on the [NRD Filter download page](https://domainkits.com/download/nrd-filter).

## Get the filter files

NRD Filter downloads its filter by itself. To fetch a file yourself, use curl. Each `.bin` file holds two tables: one recognises every new domain in the window, the other clears older domains that match by chance.

```bash
curl -o NRDS-7d.bin https://domainkits.com/nrd-filter/NRDS-7d.bin
curl -o NRDS-30d.bin https://domainkits.com/nrd-filter/NRDS-30d.bin
curl -o NRDS-60d.bin https://domainkits.com/nrd-filter/NRDS-60d.bin
```

Each file has a matching `.json` with its date, size and sha256:

```bash
curl https://domainkits.com/nrd-filter/NRDS-30d.json
```

One download a day is enough: check the `.json` and fetch the `.bin` when its `sha256` changes. Each IP address can download `.bin` files up to 10 times a day.

## Platforms

Each platform has its own folder, with its setup guide.

| Platform | Folder |
|---|---|
| Pi-hole v6 | [`pihole/`](pihole/) |

## Contributing

Issues and pull requests are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md). NRD Filter is made by [DomainKits](https://domainkits.com).

## License

[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
Attribution required: credit "NRD Filter by [DomainKits](https://domainkits.com)"
in your README, documentation or about page.
