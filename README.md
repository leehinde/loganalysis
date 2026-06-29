# Nginx Log Analysis Tool

This is a dependency-free Go command for summarizing `access.log` without needing to load the whole file into memory.

## Build

```sh
go build -o logscan .
```

## Run

```sh
./logscan -log access.log -top 30
```

Useful options:

```sh
./logscan -log access.log -max-lines 500 -top 20
./logscan -log access.log -top 30 -out auto
./logscan -log access.log -top 30 -out reports
./logscan -log access.log -json > report.json
./logscan -log access.log -json -out auto
./logscan -log access.log -keep-query
```

`-out auto` writes a timestamped file such as `logscan-report-20260629-141530.txt` in the current directory. If `-out` points to an existing directory, the timestamped file is written there. If `-out` points to a regular filename, that exact filename is used.

## What It Reports

- Threat source IPs ranked by a simple score.
- First and last log dates covered by the analyzed input.
- Suspicious URLs, including common WordPress, PHP, `.env`, `.git`, traversal, SQL injection, and scanner probes.
- Real-user URL rankings, excluding bots, monitors, HEAD requests, static assets, and suspicious probes.
- Browser tallies for all traffic and real-user traffic.
- Browser major-version, exact-version, oldest-known-version, and per-version detail for deciding how far back browser support needs to go.
- Per-version detail includes request count, unique IP count, first/last seen, top OS/devices, URLs, IPs, and status codes.
- OS/device tallies for all traffic and real-user traffic, including mobile vs desktop categories.
- Combined browser + OS tallies, such as `Safari on iOS mobile` or `Chrome on Windows desktop`.
- Major area rankings such as `/cart/`, `/ce/`, `/login/`, and `/home/`.
- Browser + OS breakdown by major area.

The threat score is intentionally heuristic. Treat it as a triage ranking, not proof that an IP is malicious.
