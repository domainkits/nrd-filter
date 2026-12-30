# NRD Filter: check newly registered domains

**NRD Filter tells you whether a domain was registered in the last 30 days.** Give it `google.com` and it says not new. Give it a domain registered last week and it says `NEW`.

Phishing and scam sites often run on brand-new domains, so this is worth knowing before you trust a link, an email sender or a website. You can use it in two ways:

- **Check** one domain or a whole list with one script. [See how](#check-domains).
- **Block** new domains for every device on your network. [See how](#block-new-domains).

It is easy to run:

- **Small.** The 30-day file is 21 MB and covers 17.5 million domains. The DNS blocker runs in 128 MB of RAM.
- **Fast.** A blocked lookup is answered in 0.08 ms, and one CPU core handles more than 45,000 a second.
- **Updated every day.** One download a day brings the new file.
- **Private.** Checks run on your own machine.
- **Free.** No account, no API key.

## Check domains

Python 3 is all you need:

```bash
curl -O https://raw.githubusercontent.com/domainkits/nrd-filter/main/tests/nrd_check.py
python3 nrd_check.py example.com
```

Give it a list, one domain per line, and it prints the new ones:

```bash
python3 nrd_check.py -f domains.txt
```

This is a run over 20 popular domains and 20 registered on 23 December, with the new names masked here:

```text
filter: 30 days, built 2026-12-29 19:28 UTC, 17,501,205 domains
NEW  hai•••••••.com
NEW  cor••••••.com
NEW  olg•••••••••.com
...
40 checked, 20 newly registered, 0.00 s
```

## Block new domains

NRD Filter also runs as a DNS server. New domains are blocked, and everything else goes on to your resolver:

```text
Devices -> your DNS server or router -> NRD Filter (new domains) -> your resolver
```

It switches to each new file without stopping.

| Platform | Setup guide |
|---|---|
| Pi-hole v6 | [`pihole/`](pihole/README.md) |

## How far back: 7, 30 or 60 days

| Window | Domains on 29 Dec 2026 | File |
|---|---|---|
| 7 days | 4.0 million | 5 MB |
| 30 days (default) | 17.5 million | 21 MB |
| 60 days | 30.8 million | 38 MB |

Choose with `--days` in the script, or `NRDS_WINDOW_DAYS` for the DNS server.

## How accurate it is

Checked against the 30-day file:

| Names checked | Answered `NEW` |
|---|---|
| 45,845 newly registered domains | all of them |
| 954,155 older domains | none |
| 300,000 made-up names that nobody has registered | 556 (0.19%) |

Test details are in [`tests/`](tests/).

## Where the data comes from

The domains come from [DomainKits](https://domainkits.com), which collects newly registered domains across gTLDs and ccTLDs and publishes a new file every day. The file answers yes or no and lists no names. For the names themselves, see the [daily NRD list](https://domainkits.com/download/nrds).

## Get the file

The script and the DNS server download it for you. To fetch it yourself:

```bash
curl -o NRDS-7d.bin https://domainkits.com/nrd-filter/NRDS-7d.bin
curl -o NRDS-30d.bin https://domainkits.com/nrd-filter/NRDS-30d.bin
curl -o NRDS-60d.bin https://domainkits.com/nrd-filter/NRDS-60d.bin
```

Each `.bin` file holds two tables: one recognises every new domain in the window, the other clears older domains that match by chance. Each file has a matching `.json` with its date, size and sha256:

```bash
curl https://domainkits.com/nrd-filter/NRDS-30d.json
```

One download a day is enough: check the `.json` and fetch the `.bin` when its `sha256` changes. Each IP address can download `.bin` files up to 10 times a day.

## Contributing

Issues and pull requests are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md). NRD Filter is made by [DomainKits](https://domainkits.com).

## License

[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
Attribution required: credit "NRD Filter by [DomainKits](https://domainkits.com)"
in your README, documentation or about page.
