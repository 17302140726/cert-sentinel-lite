#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
cert-sentinel-lite — SSL/TLS certificate expiry monitor (free lite version).

Zero-dependency (Python stdlib only, 3.8+). Cron-ready exit codes:
  0 = all certificates OK
  1 = at least one WARN / CRIT / EXPIRED / ERROR
  2 = usage / configuration error

Typical cron line (daily 09:00, alert on trouble):
  0 9 * * * /usr/bin/python3 /opt/cert-sentinel-lite/cert_sentinel_lite.py \
      --domains /opt/cert-sentinel-lite/domains.txt || your-alert.sh

Lite version: fixed thresholds (WARN <= 30 days, CRIT <= 14 days), text report.
The Pro edition adds custom thresholds, JSON + Markdown reports and per-domain
ports in one file — see https://agentechip.com

Nothing leaves your machine: checks run locally, no data uploaded.
"""
import argparse
import os
import socket
import ssl
import sys
import tempfile
from datetime import datetime, timezone

MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

WARN_DAYS = 30   # lite: fixed thresholds
CRIT_DAYS = 14
ALERT_STATUSES = ("WARN", "CRIT", "EXPIRED", "ERROR")


def parse_gmt_date(s):
    """Parse a certificate date string like 'Sep 13 12:00:00 2027 GMT' -> aware UTC datetime."""
    parts = str(s).strip().split()
    if len(parts) != 5:
        raise ValueError("unexpected date format: %r" % s)
    mon = MONTHS.get(parts[0])
    if mon is None:
        raise ValueError("unknown month in %r" % s)
    day = int(parts[1])
    hh, mm, ss = (int(x) for x in parts[2].split(":"))
    return datetime(int(parts[3]), mon, day, hh, mm, ss, tzinfo=timezone.utc)


def days_left(notafter, now=None):
    """Days (float, 2dp) from now until notAfter. Negative = already expired."""
    now = now or datetime.now(timezone.utc)
    delta = parse_gmt_date(notafter) - now
    return round(delta.total_seconds() / 86400.0, 2)


def classify(dl):
    """Map days-left to a status. Boundaries inclusive: dl <= 14 -> CRIT, dl <= 30 -> WARN."""
    if dl < 0:
        return "EXPIRED"
    if dl <= CRIT_DAYS:
        return "CRIT"
    if dl <= WARN_DAYS:
        return "WARN"
    return "OK"


def load_domains(path):
    """One domain per line; 'host:port' allowed; '#' comments and blank lines ignored."""
    out = []
    with open(path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            host, sep, port = line.rpartition(":")
            if sep and port.isdigit():
                out.append((host, int(port)))
            else:
                out.append((line, 443))
    return out


def check_domain(host, port=443, timeout=10):
    """Connect via TLS, fetch and decode the leaf certificate. Never raises."""
    result = {"host": host, "port": port, "status": "OK", "days_left": None,
              "not_after": None, "issuer": "", "error": ""}
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                der = tls.getpeercert(binary_form=True)
        if not der:
            raise ValueError("no peer certificate presented")
        tmp = tempfile.NamedTemporaryFile(suffix=".pem", delete=False)
        try:
            tmp.write(ssl.DER_cert_to_PEM_cert(der).encode("ascii"))
            tmp.close()
            info = ssl._ssl._test_decode_cert(tmp.name)
        finally:
            os.unlink(tmp.name)

        dl = days_left(info["notAfter"])
        try:
            result["issuer"] = ", ".join("=".join((k, v)) for rdn in info.get("issuer", ())
                                         for k, v in rdn if k in ("organizationName", "commonName"))
        except Exception:
            pass
        result.update({"not_after": info["notAfter"], "days_left": dl, "status": classify(dl)})
    except Exception as exc:  # connection refused, DNS failure, handshake, bad cert...
        result["status"] = "ERROR"
        result["error"] = "%s: %s" % (type(exc).__name__, str(exc)[:160])
    return result


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="SSL/TLS certificate expiry monitor — free lite edition "
                    "(fixed thresholds: WARN<=%dd, CRIT<=%dd)" % (WARN_DAYS, CRIT_DAYS))
    ap.add_argument("--domains", help="file with one domain per line (host:port allowed, # comments)")
    ap.add_argument("--domain", action="append", default=[],
                    help="single domain to check (repeatable, host:port allowed)")
    ap.add_argument("--timeout", type=float, default=10, help="connect/handshake timeout seconds (default 10)")
    args = ap.parse_args(argv)

    targets = []
    if args.domains:
        if not os.path.isfile(args.domains):
            print("error: domains file not found: %s" % args.domains, file=sys.stderr)
            return 2
        targets.extend(load_domains(args.domains))
    for d in args.domain:
        host, sep, port = d.rpartition(":")
        if sep and port.isdigit():
            targets.append((host, int(port)))
        else:
            targets.append((d, 443))
    if not targets:
        print("error: nothing to check — pass --domains FILE and/or --domain HOST", file=sys.stderr)
        return 2

    print("cert-sentinel-lite — %s (WARN<=%dd CRIT<=%dd)"
          % (datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), WARN_DAYS, CRIT_DAYS))
    print("-" * 70)
    n_alert = 0
    for host, port in targets:
        r = check_domain(host, port=port, timeout=args.timeout)
        if r["status"] == "ERROR":
            print("%-38s %-8s %s" % (host + ":" + str(port), r["status"], r["error"]))
        else:
            print("%-38s %-8s %8.1fd  %s  [%s]"
                  % (host + ":" + str(port), r["status"], r["days_left"],
                     r["not_after"], r["issuer"] or "?"))
        if r["status"] in ALERT_STATUSES:
            n_alert += 1
    print("-" * 70)
    print("summary: %d checked, %d alert(s)" % (len(targets), n_alert))
    return 1 if n_alert else 0


if __name__ == "__main__":
    sys.exit(main())
