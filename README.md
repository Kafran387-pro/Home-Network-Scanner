# Home Network Scanner

A professional cybersecurity dashboard for discovering and monitoring devices on your home network. 

**Live Demo:** https://kafran387-pro.github.io/Home-Network-Scanner/

> **Important:** This website runs entirely in your browser. No Python backend or installation required.

## Browser Network Scanning Notice

⚠️ **Real network scanning from browser JavaScript is restricted:**

- Browser JavaScript cannot perform ARP scans or raw packet sniffing
- Network discovery requires raw sockets and Administrator privileges (Windows) or root/CAP_NET_RAW (Linux/macOS)
- This scanner uses **demo data** to demonstrate the interface and features
- No devices are actually scanned or tracked - this is a client-side demonstration

## Features

- **Device Discovery** - View sample devices with IP, MAC, hostname, and vendor information
- **Open Ports Dashboard** - Display common network ports with risk levels
- **Security Risk Assessment** - Categorize devices by risk level (High/Medium/Low)
- **CSV Report Export** - Download scan results as CSV file
- **Responsive Design** - Works on mobile and desktop devices
- **Dark Cybersecurity Theme** - Professional visual design
- **Demo Mode** - Full functionality without requiring local network access
- **No Backend Required** - Runs entirely in your browser

## How to Use

1. **Visit the live site:** https://kafran387-pro.github.io/Home-Network-Scanner/
2. **Click "Scan Network"** - The scanner will load demo data
3. **Review discovered devices** - See IP, MAC, hostname, vendor, and risk level
4. **Click "Export CSV"** - Download a CSV report of the scan results
5. **Scan again** - Each scan generates different demo data to demonstrate capabilities

## Limitations

- Browser JavaScript cannot perform real ARP sweeps or network discovery
- This scanner uses carefully crafted demo data to showcase the interface
- For actual network scanning, use dedicated tools with proper privileges
- Only scan networks you own or have explicit permission to test

## Technical Details

- **HTML5** - Semantic markup with accessibility focus
- **CSS3** - Dark theme with CSS variables for easy theming
- **Vanilla JavaScript** - No frameworks or dependencies
- **LocalStorage** - Scan history persistence
- **Responsive Design** - Mobile-first approach, works on all screen sizes

## Project Structure

```
Home-Network-Scanner/
├── index.html          # Main page (required for GitHub Pages)
├── css/style.css       # Dark cybersecurity theme stylesheet
├── js/script.js        # Interactive functionality
├── images/             # Icons and images (optional)
├── .gitignore          # Git ignore rules
└── README.md           # This file
```

## GitHub Pages Deployment

This site is configured for GitHub Pages deployment. The `index.html` is placed in the repository root for automatic deployment to:

`https://kafran387-pro.github.io/Home-Network-Scanner/`

The GitHub Actions workflow handles the build and deployment process.

## Security

- Only scan networks you own or have explicit permission to test
- This tool does not exploit devices or assess compromise
- Open ports show potential exposure, not proof of compromise
- Demo data uses example addresses only