"""Optional local network scanner agent for the Home Network Scanner frontend.

Run this on your own machine (e.g., py agent.py) to provide real network scan data
to the GitHub Pages frontend via HTTP at http://127.0.0.1:5000.

This agent uses the same scanning engine as the original Flask app but is intended
to be run locally.  Without it, the frontend shows curated demonstration data.

Usage:
    py agent.py          # start the local agent on port 5000
    # then open http://127.0.0.1:5000 in your browser
    # or open http://localhost:5000 in your browser

Security:
    - Only scan networks you own or have explicit permission to test.
    - The agent binds to 127.0.0.1 by default (local only).
    - To expose on the LAN, run with --host 0.0.0.0 (prints a warning).
"""

from __future__ import annotations

import argparse
import io
import json
import threading
import time
from datetime import datetime

from flask import Flask, jsonify, render_template, request, send_file

from hns.device import guess_os
from hns.netinfo import detect_subnet
from hns.portscan import COMMON_PORTS
from hns.storage import Store
from hns.vendor import load_vendor_db, lookup_vendor

from scanner import DEFAULT_PORTS, MAX_PORTS, ScanError, build_device, devices_to_csv, parse_ports, validate_network, ScannerService

app = Flask(__name__, template_folder="hns-frontend/templates", static_folder="hns-frontend/static")

service = ScannerService()

# ---------------------------------------------------------------------------
# Helper: run the scanner worker in a thread and capture result
# ---------------------------------------------------------------------------
def _run_scan(subnet_str, ports_str, timeout):
    """Run a scan and return (status_dict, devices_list, csv_text)."""
    try:
        status = service.start(subnet=subnet_str, ports=ports_str, timeout=timeout)
    except Exception as exc:
        return {"state": "error", "error": str(exc), "message": "Scan failed."}, [], ""

    # Wait until done
    timeout_sec = 30
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        st = service.status()
        if st["state"] != "running":
            break
        time.sleep(0.2)

    devices = service.devices()
    # CSV export
    try:
        csv_text = devices_to_csv(
            devices,
            subnet=st.get("subnet", "") or "",
            scanned_at=st.get("finished_at", "") or "",
        )
    except Exception:
        csv_text = ""

    # Convert service status to JSON-serializable dict
    out = {}
    for key in (
        "state", "progress", "message", "error", "subnet", "ports_scanned",
        "started_at", "finished_at", "device_count",
    ):
        out[key] = st.get(key)

    out["devices"] = devices
    out["csv"] = csv_text
    return out, devices, csv_text


# ---------------------------------------------------------------------------
# API routes
# ---------------------------------------------------------------------------

@app.get("/")
def index():
    return render_template("index.html", version="0.1.0")


@app.get("/api/info")
def api_info():
    try:
        default_subnet = str(detect_subnet())
    except Exception:
        default_subnet = ""
    return jsonify(
        {
            "version": "0.1.0",
            "default_subnet": default_subnet,
            "default_ports": list(DEFAULT_PORTS),
            "max_hosts": 1024,
            "max_ports": 256,
            "scapy_available": True,  # agent has scapy
        }
    )


@app.get("/api/status")
def api_status():
    # We'll just return a minimal status; the full status is in service.status()
    # but we need the service lock. Use a simple snapshot.
    try:
        st = service.status()
        return jsonify({
            "state": st["state"],
            "progress": st["progress"],
            "message": st["message"],
            "error": st["error"],
            "subnet": st["subnet"],
            "ports_scanned": st["ports_scanned"],
            "device_count": st["device_count"],
        })
    except Exception as e:
        return jsonify({"state": "error", "error": str(e)}), 500


@app.get("/api/devices")
def api_devices():
    try:
        devices = service.devices()
        # Ensure every device has the fields the frontend expects
        for d in devices:
            if not d.get("risk_reason"):
                d["risk_reason"] = "Exposure summary not provided by agent."
            if not d.get("compromise"):
                d["compromise"] = {
                    "assessed": False,
                    "label": "No compromise inferred",
                    "note": "Open ports are not evidence of compromise.",
                }
            if not d.get("service_note"):
                d["service_note"] = "Service names are inferred from default TCP port assignments and may be inaccurate."
        return jsonify({"devices": devices})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.post("/api/scan")
def api_start_scan():
    payload = request.get_json(silent=True)
    if payload is None:
        return jsonify({"error": "Send a JSON object with optional subnet/ports."}), 400
    if not isinstance(payload, dict):
        return jsonify({"error": "Send a JSON object with optional subnet/ports."}), 400
    try:
        status = service.start(
            subnet=payload.get("subnet"),
            ports=payload.get("ports"),
            timeout=payload.get("timeout"),
        )
    except Exception as exc:
        return jsonify({"error": str(exc)}), 400
    # Return initial status; client will poll /api/status for progress
    return jsonify(status), 202


@app.post("/api/scan/stop")
def api_stop_scan():
    service.stop()
    return jsonify(service.status()), 202


@app.get("/api/report.csv")
def api_report():
    devices = service.devices()
    if not devices:
        return jsonify({"error": "No scan results available yet. Run a scan first."}), 409
    status = service.status()
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    document = devices_to_csv(
        devices,
        subnet=status["subnet"] or "",
        scanned_at=status["finished_at"] or "",
    )
    payload = document.encode("utf-8-sig")
    return send_file(
        io.BytesIO(payload),
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"home-network-scan-{stamp}.csv",
        max_age=0,
    )


# ---------------------------------------------------------------------------
# Development server
# ---------------------------------------------------------------------------

def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Run the local network scanner agent.")
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000, help="port (default: 5000)")
    parser.add_argument("--debug", action="store_true", help="enable Flask debug mode")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    if not 1 <= args.port <= 65535:
        raise SystemExit("error: --port must be between 1 and 65535")

    display_host = "127.0.0.1" if args.host in ("0.0.0.0", "::") else args.host
    print("Home Network Scanner — Local Agent")
    print(f"Dashboard: http://{display_host}:{args.port}")
    print("Only scan networks you own or are authorized to test.")
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        print(
            "WARNING: the dashboard is bound beyond localhost. Anyone who can reach "
            "this port can start scans."
        )
    app.run(host=args.host, port=args.port, debug=args.debug, use_reloader=args.debug, threaded=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())