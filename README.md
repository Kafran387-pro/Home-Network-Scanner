# HOME NETWORK SECURITY SCANNER

A static, mobile-friendly network security scanner dashboard for GitHub Pages. All scan results are simulated sample data, clearly labelled as **Demo Data**. No real network scanning occurs.

> Important: This dashboard does not scan your actual home Wi-Fi devices. All results are simulated for demonstration purposes only.

## Demo Mode (only mode)

The dashboard runs entirely in Demo Mode:

- **Demo Mode** - simulated device discovery, risk assessment, and reports. All results are clearly labelled `DEMO`. Works with no agent and no install.
- No real network scanning, ARP sweeps, or raw packet discovery occurs in the browser.
- The two-mode Live/Demo switch has been removed; Demo Mode is the only available mode.

### Start the dashboard

Open `index.html` directly in your browser, or serve it locally:

```powershell
py -m http.server 8080
# Then open http://127.0.0.1:8080/
```

Or visit the deployed GitHub Pages site:
<https://kafran387-pro.github.io/Home-Network-Scanner/>

## Features

- **Simulated device discovery** - sample devices with realistic IP addresses, MAC addresses, hostnames, vendors, open ports, and risk levels
- **Online/offline status** - simulated devices are randomly online or offline
- **Network topology visualization** - visual layout of simulated devices connected to a central router (Overview page)
- **Security risk assessment** - open ports show potential exposure, not proof of compromise
- **Risk levels** - High, Medium, Low with colour-coded badges and plain-language reasons
- **Scan history** - last five scans stored locally in your browser
- **CSV export** - download scan results as CSV (all labelled DEMO)
- **Responsive design** - works on mobile phones, tablets, and desktop
- **Dark theme** - easy on the eyes, mobile-first layout

## What the dashboard shows

| Column | Meaning |
| --- | --- |
| IP Address | simulated address (Demo Data only) |
| MAC Address | simulated hardware address (Demo Data only) |
| Hostname | simulated device name |
| Vendor | simulated OUI lookup |
| Status | Online or Offline (simulated) |
| Risk | exposure from open TCP ports, not proof of compromise |
| Open Ports | simulated open TCP ports with service names and reasons |

## Data handling

- Demo Mode is sample data only. No real IP addresses, MAC addresses, or device data from your network are collected or displayed.
- Scan history is kept in this browser's local storage.
- CSV exports are generated on your device and never uploaded.
- All exports are labelled DEMO in the file name and the Scan Mode column.

## Security information

- Open ports shown in demo results represent potential exposure in the simulated scenario, not proof of compromise on any real device.
- Only private/local ranges are used in the simulation. Public addresses are never included.
- This does not scan your actual home Wi-Fi devices.

## Legal

This tool simulates network scanning for demonstration purposes. It does not exploit devices or attempt to log in to them. No real network traffic is generated.

## Project layout

```text
index.html            static dashboard markup
css/style.css         responsive stylesheet
js/script.js          demo mode logic, rendering, export
images/favicon.svg    site icon
docs/screenshots/     preview screenshots
.github/workflows/    GitHub Pages deployment
tests/                unittest suite (backend tests)
agent.py              local Python agent (kept for reference, not used by frontend)
```

## Tests

```powershell
py -m pytest -q
```

The backend test suite covers the Python agent and related modules.

## Deploying to GitHub Pages

`.github/workflows/deploy-pages.yml` uses the official GitHub Pages actions:

1. `actions/checkout` reads the repo.
2. `actions/configure-pages` prepares the Pages metadata.
3. A build step copies `index.html`, `css/`, `js/` (and the favicon) into `_site/`.
4. `actions/upload-pages-artifact` packages `_site/`.
5. `actions/deploy-pages` publishes the artifact.

One repository setting must be active (one-time, GitHub UI):
- **Settings → Pages → Source**: **GitHub Actions** (not "Deploy from a branch").

## Limitations

- All scan results are simulated Demo Data. No real devices on your network are discovered.
- This is a frontend-only static site; no backend agent is required or used.
- Browser storage (localStorage) is used for scan history; clearing browser data clears history.
