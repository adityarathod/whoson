# who's on

Home network dashboard for the ASUS RT-AX1800S. Shows all connected devices and lets you block or unblock internet access per device. Comes as a web dashboard (`whoson-server`) and a CLI (`whoson-cli`).

![example](example.png)

I built this because I was paranoid about some IoT devices on my network having persistent network egress.
One day I'll figure out real (non-cloud) networking and implement some VPC-like stuff to manage this.

## Requirements

- Go 1.25+
- ASUS RT-AX1800S (or compatible ASUS router running the same firmware API)

## Build

```sh
just
```

Binaries are written to `bin/`. You can also build individually:

```sh
just whoson-cli
just whoson-server
```

Or with `go build` directly:

```sh
go build -o bin/whoson-cli ./cmd/whoson-cli
go build -o bin/whoson-server ./cmd/whoson-server
```

## Configuration

Create a `.env` file or export the following environment variables:

```
R_USER=admin
R_PASSWORD=yourpassword
OUI_DB=./testdata/ouiDB.json   # optional, improves vendor lookup
```

The server also respects `ROUTER_URL` (default `http://192.168.50.1`), `LISTEN_ADDR` (default `:8080`), and `OUI_DB`.

### Domain tracking configuration (opt-in)

Per-device domain tracking is **off by default** for every client and can be toggled per device in the dashboard. When enabled on a device, `whoson-server` polls in the background even while the dashboard is closed, persists only bounded aggregate counts keyed by device MAC, and clears stored results immediately when disabled.

| Variable | Default | Description |
| -------- | ------- | ----------- |
| `DOMAIN_TRACK_STORE` | `whoson-domains.json` | Local JSON file for bounded aggregate counts across restarts |
| `DOMAIN_TRACK_WINDOW` | `24h` | Sliding time window for ranked domain counts |
| `DOMAIN_TRACK_POLL_INTERVAL` | `10s` | Background poll interval while at least one device is opted in |
| `DOMAIN_TRACK_LIMIT` | `10` | Default top-N limit (adjustable per device in the UI, max `100`) |
| `DOMAIN_TRACK_MAX_DOMAINS` | `100` | Maximum unique domains retained per device before evicting lowest counts |
| `DOMAIN_TRACK_DNS_SOURCE` | `auto` | DNS attribution source: `auto`, `adguard`, `dnsmasq-log`, `router-log`, or `none` |
| `DOMAIN_TRACK_DNS_TTL` | `5m` | Fallback DNS record lifetime when the source omits TTLs (e.g. `dnsmasq` logs) |
| `DOMAIN_TRACK_PTR` | `true` | Resolve reverse DNS (PTR) server hostnames separately from domain rankings |
| `ADGUARD_URL` | *(unset)* | AdGuard Home base URL (used via `/control/querylog` with optional `ADGUARD_USER` / `ADGUARD_PASSWORD`) |
| `DNSMASQ_LOG_PATH` | *(unset)* | Path to a local `dnsmasq` query log file (`log-queries` or `log-queries=extra`) |

## Container

Pre-built images are published to GHCR on every push to `main` and on version tags:

```sh
docker run -p 8080:8080 \
  -e R_USER=admin \
  -e R_PASSWORD=yourpassword \
  ghcr.io/adityarathod/whoson/whoson-server:main
```

Use a version tag to pin to a release:

```sh
ghcr.io/adityarathod/whoson/whoson-server:1.2.3
```

To cut a new release, push a `v`-prefixed tag:

```sh
git tag v1.2.3
git push origin v1.2.3
```

This triggers the publish workflow and produces `1.2.3` and `1.2` image tags automatically.

To build and run locally instead:

```sh
just image
just image-run
```

## whoson-server

A web dashboard at `http://localhost:8080`. Shows all devices as cards with live status, connectivity, and signal strength. Supports filtering, search, and a display mode that redacts identifying information for screen sharing.

```sh
./bin/whoson-server
```

## whoson-cli

Lists devices and supports block/unblock from the command line.

```sh
# List all devices as JSON (default)
./bin/whoson-cli

# List as an ASCII table
./bin/whoson-cli --output-format table

# Block / unblock a device
./bin/whoson-cli --block AA:BB:CC:DD:EE:FF
./bin/whoson-cli --unblock AA:BB:CC:DD:EE:FF
```

### Output fields

| Field          | Description                                          |
| -------------- | ---------------------------------------------------- |
| `mac`          | Device MAC address                                   |
| `name`         | Device name (NickName preferred over Name)           |
| `ip`           | Current DHCP-assigned IP                             |
| `vendor`       | Hardware vendor (OUI DB, falls back to router value) |
| `rssi`         | Signal strength in dBm; empty for wired              |
| `online`       | Whether the device is currently connected            |
| `blocked`      | Whether internet access is blocked                   |
| `connectivity` | `wlan-24`, `wlan-5`, or `wired`                      |

## How it works

### Authentication

Login is a form POST to `/login.cgi`. Credentials are encoded as `base64(username:password)` in the `login_authorization` field — the same scheme as HTTP Basic Auth but sent as a form, not a header. On success the router sets an `asus_token` session cookie. All subsequent requests carry this cookie and require a `Referer: http://192.168.50.1/index.asp` header.

The router uses JavaScript redirects instead of HTTP 3xx — unauthenticated requests to any page return HTTP 200 with an inline JS redirect to `/Main_Login.asp`. Only one session is active at a time; logging in from a new IP requires the previous session to be terminated first.

### Device discovery

Device data is fetched from `/update_clients.asp`, which returns a JS file containing a `fromNetworkmapd` variable — a JSON array of `{MAC: ClientObject}` maps. Each object includes name, IP, RSSI, connectivity type (`isWL`: `0` = wired, `1` = 2.4 GHz, `2` = 5 GHz), and internet mode (`"allow"` or `"block"`).

### Block / unblock

Internet access is controlled through the router's Parental Controls (MULTIFILTER) system. The current ruleset is scraped from `/ParentalControl.asp`, which embeds the MULTIFILTER nvram state as JavaScript (`MULTIFILTER_MAC`, `MULTIFILTER_ENABLE`, `MULTIFILTER_DEVICENAME`). To block, a device's enable flag is set to `2`; to unblock, it's set to `0`. The updated state is POSTed to `/start_apply.htm` with `action_script=restart_firewall`.

### Opt-in domain tracking & attribution

Active outbound connections are read from the router's NAT connection table (`/Main_ConnStatus_Content.asp`) and deduplicated in memory across repeated polls so each distinct outbound connection is counted once. Background requests count, and short connections that open and close between polls may be missed.

Because `/Main_ConnStatus_Content.asp` exposes destination addresses rather than domain names, `whoson-server` correlates each opted-in client's recent DNS answers with its subsequent outbound connections while respecting record lifetimes (a DNS lookup alone never increments a count):

- **AdGuard Home** (`ADGUARD_URL`): supplies per-client queried domains, resolved A/AAAA IPs, and exact record TTLs via `/control/querylog`.
- **dnsmasq query log** (`DNSMASQ_LOG_PATH` or router `/Main_LogStatus_Content.asp` on firmware such as Asuswrt-Merlin with `log-queries` / `log-queries=extra`): supplies per-client queries and replies including CNAME chains.
- **Stock ASUSWRT without DNS query logging**: only IP addresses are visible, so connections are transparently reported as unknown coverage. Reverse DNS (`PTR`) hostnames, when enabled, are shown in a separate **Inferred server hosts (PTR)** section and never mixed into the domain ranking.

Tracked domain lists are hidden in Display Mode and excluded from `/api/devices`, SSR HTML, and server logs.

## OUI database

Vendor names are resolved using the ASUS OUI database — a JSON map of 6-character hex OUI prefix to vendor name:

```
https://nw-dlcdnet.asus.com/plugin/js/ouiDB.json
```

Download it and point `OUI_DB` at the file. If unset, the router's own vendor string is used as a fallback.
