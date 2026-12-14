# cert-sentinel-lite 🔒

**SSL/TLS certificate expiry monitor — zero-dependency, cron-ready, free.**

Your certificate expires. Browsers show a warning. Customers leave. Nobody noticed
because "checking the cert" is nobody's job.

`cert-sentinel-lite` makes it a cron line:

```cron
0 9 * * * /usr/bin/python3 /opt/cert-sentinel-lite/cert_sentinel_lite.py \
    --domains /opt/cert-sentinel-lite/domains.txt || your-alert.sh
```

## Features

- **Zero dependencies** — Python 3.8+ stdlib only. `pip install nothing`.
- **Cron-ready exit codes** — `0` all OK, `1` at least one alert (WARN/CRIT/EXPIRED/ERROR),
  `2` usage error. Pipe into any alerting you already have.
- **Multi-domain** — pass a domains file (`--domains`, one per line, `host:port` allowed,
  `#` comments) and/or repeatable `--domain` flags.
- **Private by design** — checks run locally over TLS; nothing is uploaded anywhere.

## Quick start

```bash
python3 cert_sentinel_lite.py --domain example.com
python3 cert_sentinel_lite.py --domain example.com --domain api.example.com:8443
echo "example.com" >> domains.txt && python3 cert_sentinel_lite.py --domains domains.txt
```

Sample output:

```
cert-sentinel-lite — 2026-09-14 00:00 UTC (WARN<=30d CRIT<=14d)
----------------------------------------------------------------------
example.com:443         OK         212.4d  Sep 13 12:00:00 2027 GMT  [Let's Encrypt]
----------------------------------------------------------------------
summary: 1 checked, 0 alert(s)
```

## Lite vs Pro

| | lite (free) | [Pro ($19)](https://qiliang.gumroad.com/l/scndto) |
|---|---|---|
| Fixed thresholds (WARN 30d / CRIT 14d) | ✅ | ✅ custom `--warn` / `--crit` |
| Text report | ✅ | ✅ |
| JSON output (`--json`) | — | ✅ machine-readable for dashboards |
| Markdown report file (`--out`) | — | ✅ for status pages / email |
| Per-domain ports in one run | — | ✅ mixed targets |
| Buyer-tested, versioned releases | — | ✅ |

Complete the site-health stack: [Dead Link Checker ($19)](https://qiliang.gumroad.com/l/dfyify) · [More tools](https://qiliang.gumroad.com)

## License

MIT — use it, fork it, ship it.
