# Home Network Scanner

A Python-based cybersecurity tool to scan and monitor devices connected to your home network: which hosts are online, who they are, what they expose, and what changed since the last scan.

## Features

- **Fast discovery** with an ARP sweep (scapy) and an ICMP ping fallback that needs no extra packages.
- **Device identification**: MAC address, vendor (offline OUI table), hostname via NetBIOS and reverse DNS.
- **Port scan** of common home-network services (SSH, HTTP, SMB, RDP, printers, Apple/Android services, ...).
- **Fingerprinting hints** from TTL, vendor and open ports (Windows, Linux, Apple, printer, IoT).
- **Inventory in SQLite** with first/last seen timestamps and online status.
- **Change detection**: new devices, devices that went offline, IP changes and opened/closed ports.
- **Monitoring mode** that rescans on an interval and prints alerts.
- **CSV/JSON export** and persistent settings.
- **Windows, macOS and Linux**, Python 3.9+, no mandatory third-party dependencies.

## Requirements

- Python 3.9 or newer.
- Optional: [`scapy`](https://scapy.net/) for the ARP sweep. It makes discovery much faster and finds hosts that block ICMP. On Windows scapy needs [Npcap](https://npcap.com/).

Without scapy the tool pings every host and reads the operating system ARP table, which still works on a typical home LAN but is slower and can miss hosts that ignore ping.

ARP scanning needs raw sockets: run as Administrator on Windows, or with `sudo` / `CAP_NET_RAW` on Linux and macOS. Without elevated rights the ARP sweep fails gracefully and discovery falls back to ping.

## Install

```powershell
git clone https://github.com/Kafran387-pro/Home-Network-Scanner.git
cd Home-Network-Scanner
py -m pip install -e .
py -m pip install scapy   # optional, recommended
```

You can also run it without installing:

```powershell
py -m scanner scan
```

## Usage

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

Global options go before the command: `hns --db .\lab.db devices`, `hns -v scan`.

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

## Limitations

- The default target is a `/24` guessed from the primary interface. Use `--subnet` for anything else; networks larger than 4096 hosts are rejected on purpose.
- Hosts that block ICMP and do not answer ARP (for example across routed VLANs) can be missed.
- The port scan is a plain TCP connect scan; host firewalls may hide services.
- Each scan is treated as a complete snapshot of the target subnet, so scanning a different subnet than last time will mark the old devices offline.
- Vendor names from the bundled table are a convenience, not authoritative. Run `hns oui --update` for the official IEEE list.

## Legal

Only scan networks you own or have explicit permission to test. Unauthorized scanning may violate laws and network policies.

## Project layout

```text
scanner/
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
tests/            unittest suite (no extra dependencies)
```

## Tests

```powershell
py -m unittest discover -s tests -v
```
