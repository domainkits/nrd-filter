# NRD Filter: block newly registered domains

NRD Filter blocks newly registered domains for your whole network. It sits in your DNS path, stops the new domains, and passes everything else on to your resolver.

```text
Devices -> your DNS server or router -> NRD Filter (new domains) -> your resolver
```

- **Checked on your own machine.** The filter lives locally, so lookups are answered without calling a service.
- **7, 30 or 60 days.** Choose how recent a registration has to be to get blocked.
- **Updates itself.** A new filter is downloaded, verified and swapped in while DNS keeps answering.
- **Subdomains included.** Blocking a new domain blocks every name under it.
- **Easy to try.** Audit mode logs what would be blocked, and the allowlist reloads as you edit it.

## Platforms

Each platform has its own folder, with its setup guide.

| Platform | Folder |
|---|---|
| Pi-hole v6 | [`pihole/`](pihole/) |

Test results are in [`tests/`](tests/).

## Contributing

Issues and pull requests are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md). NRD Filter is made by [DomainKits](https://domainkits.com).

## License

[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
Attribution required: credit "NRD Filter by [DomainKits](https://domainkits.com)"
in your README, documentation or about page.
