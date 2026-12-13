# Home Network Scanner

A Python-based cybersecurity tool to scan and monitor the devices connected to your home network: which hosts are online, who they are, what they expose, and what changed since the last scan. It ships with a dark web dashboard and a command-line interface.

> Only scan networks you own or have explicit permission to test.

## Features

- **Fast discovery** with an ARP sweep (scapy) and an ICMP ping fallback that needs no extra packages.
- **Device identification**: MAC address, vendor (offline OUI table), hostname via NetBIOS and reverse DNS.
- **Port scan** of common home-network services (SSH, HTTP, SMB, RDP, printers, Apple/Android services, ...).
- **Detailed port profiles**: every open port gets a service name, risk level, a plain-language reason for that rating and a suggested action.
- **Device details panel**: click **View** on any device to see all facts, the overall exposure summary and a per-port explanation table.
- **Fingerprinting hints** from TTL, vendor and open ports (Windows, Linux, Apple, printer, IoT).
- **Exposure, not compromise**: open ports flag potential exposure, and the tool never labels a device as compromised from open ports alone.
- **Risk highlighting**: open ports such as Telnet, SMB, RDP, VNC, Redis and MongoDB are flagged as high exposure, with an explanation for each.
- **Dark dashboard** with scan progress, error banners, per-device exposure badges and port chips.
- **Downloadable CSV reports** with device details, risk levels, per-port reasons and the compromise assessment.
- **Inventory in SQLite** with first/last seen timestamps and online status.
- **Change detection**: new devices, devices that went offline, IP changes and opened/closed ports.
- **Monitoring mode** that rescans on an interval and prints alerts.
- **CSV/JSON export** and persistent settings.
- **Windows, macOS and Linux**, Python 3.9+, standard library plus Flask.

## Requirements

- Python 3.9 or newer.
- Flask 3.x (`pip install -r requirements.txt`).
- Optional: [`scapy`](https://scapy.net/) for the ARP sweep. It makes discovery much faster and finds hosts that block ICMP. On Windows scapy needs [Npcap](https://npcap.com/).

Without scapy the tool pings every host and reads the operating system ARP table, which still works on a typical home LAN but is slower and can miss hosts that ignore ping.

ARP scanning needs raw sockets: run as Administrator on Windows, or with `sudo` / `CAP_NET_RAW` on Linux and macOS. Without elevated rights the ARP sweep fails gracefully and discovery falls back to ping.

## Install (Windows)

```powershell
git clone https://github.com/Kafran387-pro/Home-Network-Scanner.git
cd Home-Network-Scanner
py -m pip install -r requirements.txt
```

`py` is the Windows Python launcher. If you only have `python` on `PATH`, use that instead. To get the `hns` command on your `PATH`, install the package itself:

```powershell
py -m pip install -e .
```

The dashboard and the CLI work without installing the package, using `py app.py` and `py -m hns ...`.

## Web dashboard

```powershell
py app.py
```

Then open <http://127.0.0.1:5000>.

| Element | What it does |
| --- | --- |
| Target subnet | Blank means auto-detect (`/24` from the primary interface). Only private, link-local and loopback ranges are accepted. |
| Ports | Blank means the safe default set. Supports `22,80,8000-8010`; maximum 256 ports per scan. |
| Start / Stop | Runs the scan in a background thread and streams progress. Stop cancels the running scan. |
| Stat cards | Device count, elevated exposure, total open ports and high-exposure ports. |
| Device table | IP, hostname, MAC, vendor, OS guess, overall exposure and open ports with per-port risk. |
| Details | Opens a panel with every device fact, the exposure summary, and each open port's service, risk, reason and suggested action. |
| Download CSV | Exports the current results as an Excel-friendly CSV, including per-port reasons and the compromise assessment. |

Server options:

```powershell
py app.py --port 8080          # different port
py app.py --debug              # Flask debug mode
py app.py --host 0.0.0.0       # expose on the LAN (prints a warning)
```

The dashboard binds to `127.0.0.1` by default and sets no-store caching, a strict Content-Security-Policy and other security headers. Binding it to `0.0.0.0` lets anyone who can reach the port start scans, so only do that on a network you control.

### How to read the results

- **High / Medium / Low / No known exposure** describes potential exposure from open TCP ports. It is not a malware, patch or vulnerability verdict.
- Each port row explains *why* it received its rating, for example SMB on 445 is flagged because it is a ransomware and lateral-movement target.
- Service names are inferred from the standard port assignment. If a service runs on a non-standard port, the name can be wrong.
- A high rating can be normal: SMB (445) and RDP (3389) on a trusted Windows LAN are common. Use the reason and suggested action to decide whether the exposure is expected.
- The scanner **never labels a device as compromised**. It does not check for malware, missing patches, weak passwords or breached accounts.
- "No known exposure" only means no scanned port matched a bundled risk profile. It does not mean the device is secure.

### Safe defaults

- Private IPv4 ranges only (RFC 1918, link-local, loopback); public addresses are rejected with an error.
- Maximum 1024 hosts and 256 ports per scan.
- Ping timeout limited to 0.1–5 seconds.
- TCP connect scanning only: no exploitation, no payloads, no authentication attempts.
- Per-port risk notes are informational, not a vulnerability verdict, and never imply that a device is compromised.

## CLI usage

```text
hns scan                              scan the auto-detected subnet once
hns scan --subnet 192.168.1.0/24      scan an explicit subnet
hns scan --json                       machine-readable output
hns scan --csv scan.csv               also write this scan to CSV
hns monitor --interval 120            rescan every two minutes and report changes
hns monitor -n 5                      five scans, then stop
hns devices                           full inventory from the database
hns devices --online                  only devices seen in the last scan
hns events -n 50                      recent change history
hns export -f json -o devices.json    export the inventory
hns oui --update                      download the full IEEE vendor registry
hns config --set interval=300         change a persistent default
```

Global options go before the command: `hns --db .\lab.db devices`, `hns -v scan`. Without installing the package, use `py -m hns` in place of `hns`.

### Example

```text
$ hns scan
Scanning 192.168.1.0/24 ...
IP               MAC                HOSTNAME      VENDOR                     OS GUESS                PORTS
---------------  -----------------  ------------  -------------------------  ----------------------  ------------------
192.168.1.1      44:d9:e7:12:34:56  router.lan    TP-Link Technologies Co.   Linux / Unix / embe~   80/http 443/https
192.168.1.23     b8:27:eb:aa:bb:cc  pihole        Raspberry Pi Foundation    Linux (Raspberry Pi)   22/ssh 53/dns
192.168.1.42     3c:22:fb:11:22:33  iPhone        Apple, Inc.                Apple device           62078/ios-lockdown

3 device(s) online in 192.168.1.0/24 (6.4s)
  [+] new      192.168.1.42    iPhone
```

When monitoring, changes are prefixed with a marker:

```text
[21:04:11] 12 device(s) online, 2 change(s) (5.9s)
  [+] new      192.168.1.57    ESP_1A2B3C
  [-] offline  192.168.1.31    printer
  [*] ports    192.168.1.23    opened 8080
```

## How it works

1. **Discovery**: an ARP sweep answers "who is on this L2 segment?" without relying on ICMP. If scapy is unavailable, every address is pinged in parallel and MAC addresses are read from `arp -a` / `ip neigh`.
2. **Naming**: a NetBIOS node-status query (UDP 137) gets Windows names; reverse DNS fills in the rest.
3. **Vendor**: the first three octets of the MAC are matched against a bundled OUI table. Randomized (locally administered) MACs are labeled `Randomized MAC`.
4. **Ports**: a TCP connect scan of a short list of home-network ports. `--ports` accepts lists and ranges, e.g. `22,80,8000-8010`.
5. **Fingerprint**: TTL plus open ports plus vendor produce a best-effort OS hint. This is a hint, not a security assessment.
6. **Storage**: results are upserted into SQLite, keyed by MAC (falling back to IP). Each scan is diffed against the previous state.

## Data and settings

Everything lives in `~/.home-network-scanner/`:

| File          | Purpose                                        |
| ------------- | ---------------------------------------------- |
| `scanner.db`  | SQLite inventory, scan history and events      |
| `config.json` | Persistent defaults                            |
| `oui.csv`     | Optional full IEEE vendor registry download    |

Settings (`hns config`):

| Key             | Default        | Meaning                                    |
| --------------- | -------------- | ------------------------------------------ |
| `subnet`        | auto-detected  | Default target in CIDR notation            |
| `timeout`       | `1.0`          | Per-host ping timeout in seconds           |
| `workers`       | `64`           | Parallel ping workers                      |
| `interval`      | `60`           | Monitor interval in seconds                |
| `port_scan`     | `true`         | Enable the TCP port scan                   |
| `use_arp`       | `true`         | Enable the scapy ARP sweep                 |
| `resolve_names` | `true`         | Enable NetBIOS / reverse DNS lookups       |
| `iface`         | `null`         | Interface name for the ARP sweep           |
| `ports`         | common ports   | Ports scanned by default                   |

The web dashboard keeps its results in memory; use the CLI or the CSV download for durable history.

## Limitations

- The default target is a `/24` guessed from the primary interface. Use `--subnet` for anything else; networks larger than 4096 hosts are rejected on purpose.
- Hosts that block ICMP and do not answer ARP (for example across routed VLANs) can be missed.
- The port scan is a plain TCP connect scan; host firewalls may hide services.
- Each CLI scan is treated as a complete snapshot of the target subnet, so scanning a different subnet than last time will mark the old devices offline.
- Vendor names from the bundled table are a convenience, not authoritative. Run `hns oui --update` for the official IEEE list.
- The risk list is a teaching aid based on common exposure, not a substitute for a real vulnerability assessment.

## Legal

Only scan networks you own or have explicit permission to test. Unauthorized scanning may violate laws and network policies. This tool does not exploit devices or attempt to log in to them.

## Project layout

```text
app.py            Flask application and dashboard server
scanner.py        scanning service, port exposure profiles, CSV reports
hns/
  cli.py          command line interface
  netinfo.py      ping, ARP tables, NetBIOS, subnet detection
  discovery.py    discovery pipeline
  portscan.py     TCP connect scanning
  device.py       device model and OS hints
  vendor.py       OUI lookup and IEEE download
  storage.py      SQLite inventory and change detection
  monitor.py      periodic scanning
  render.py       console tables and diffs
  config.py       settings file
templates/
  index.html      dashboard markup
static/
  style.css       dark cybersecurity theme
  script.js       dashboard logic (polling, rendering, CSV download)
  favicon.svg     shield icon
tests/            unittest suite (no extra dependencies)
requirements.txt  Flask + optional scapy
pyproject.toml    packaging, `hns` console script
```

The CLI engine is packaged as `hns` so that the top-level `scanner.py` module name stays available for the dashboard service.

## Tests

```powershell
py -m unittest discover -s tests -v
```

The suite covers MAC normalization, ARP output parsing, storage migration and change detection, CLI parsing, web API validation, port profiles and risk explanations, CSV escaping and the Flask routes.
