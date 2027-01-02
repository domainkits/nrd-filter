# NRD Lookup Table for blocky

NRD Lookup Table runs as the upstream DNS of [blocky](https://github.com/0xERR0R/blocky): blocky keeps your denylists, NRD Lookup Table stops the newly registered domains, and everything else goes on to your resolver.

```text
Devices -> blocky (denylists) -> NRD Lookup Table (new domains) -> 1.1.1.1 or Unbound
```

## Run it with blocky

```bash
git clone https://github.com/domainkits/nrd-lookup-table
cd nrd-lookup-table/blocky
docker compose up -d
```

A newly registered domain now resolves to `0.0.0.0`. Everything else resolves as before.

## Use it with the blocky you already have

[Run it on its own](../pihole/README.md#run-it-on-its-own), then make it the only upstream in your blocky `config.yml`:

```yaml
upstreams:
  groups:
    default:
      - 192.0.2.10:5454
```

Replace `192.0.2.10` with the address of the machine that runs NRD Lookup Table, and put your resolvers in `NRDS_UPSTREAM`.

The settings, allowlist and updates are the same as for Pi-hole, see [pihole/README.md](../pihole/README.md#settings).
