# Comparing two saved DNS views

Use approved internal observations only. This command reads one normalized CSV on stdin, writes one `passive-dns/v1` JSON report on stdout and never looks up names, accesses TraceDNS state, registers targets or raises alerts. Keep the output private: it contains names, addresses and times from your logs.

```sh
python -m tracedns.passive_dns office lab < observations.csv
```

```csv
fqdn,rrtype,view,observed_at,status,address
app.example.test,A,office,1790000000,ok,192.0.2.10
app.example.test,A,office,1790000000,ok,192.0.2.11
app.example.test,A,lab,1790000090,nodata,
```

- Choose two distinct, case-sensitive view labels: 1–32 ASCII letters, digits, `_` or `-`, starting with a letter or digit. Supply only those views. A missing side stays null.
- Use UTC Unix seconds (positive, 1–12 digits, no leading zero), one complete answer set per name/type/view/second. For `ok`, give one address per row of type `A` or `AAAA`; use an empty address for `nodata`, `nxdomain` or `error`. Multiple rows in a set are deduplicated. Contradictory statuses at the same instant are rejected, even for older rows. Preselect a narrower log slice when independent answers share a timestamp.
- Supply the exact ASCII FQDN, not a wildcard, URL or apex inferred from a subdomain. One terminal dot and ASCII case are normalized. The latest supplied set per side wins, including errors; an error or missing side gives `not_compared`. No answer for an apex says nothing about its subdomains.
- `same`/`different` compare status and addresses, not activity or cause. Always check `same_time` and both timestamps. Differences can be temporal rather than geographic or resolver-specific. `input_sha256` identifies the input bytes; it does not authenticate them.
- Limits: 2 MiB, 5,000 data rows, 1,024 printable ASCII characters per line, optional UTF-8 BOM, LF or CRLF, the exact header above. Invalid input returns 2 without emitting partial data or echoing input. Discard free text and credentials before export. This report is separate from the research evidence viewer and cannot be imported into monitoring.
