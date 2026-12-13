"""Flask dashboard for the Home Network Scanner.

Run with::

    py app.py

The server binds to 127.0.0.1 by default so the dashboard is not exposed to
the local network.  Only scan networks you own or have permission to test.
"""

from __future__ import annotations

import argparse
import io
from datetime import datetime

from flask import Flask, jsonify, render_template, request, send_file

from hns import __version__
from hns.netinfo import detect_subnet
from scanner import (
    DEFAULT_PORTS,
    MAX_HOSTS,
    MAX_PORTS,
    SCAPY_AVAILABLE,
    ScanBusy,
    ScanError,
    ScannerService,
    devices_to_csv,
)

app = Flask(__name__)
app.config.update(MAX_CONTENT_LENGTH=32 * 1024)

service = ScannerService()


# ---------------------------------------------------------------------------
# Security headers
# ---------------------------------------------------------------------------

@app.after_request
def apply_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
    )
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; style-src 'self'; "
        "script-src 'self'; connect-src 'self'; frame-ancestors 'none'; "
        "base-uri 'none'; form-action 'self'",
    )
    if request.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------

@app.get("/")
def index():
    return render_template("index.html", version=__version__)


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------

@app.get("/api/info")
def api_info():
    try:
        default_subnet = str(detect_subnet())
    except Exception:  # pragma: no cover - defensive
        default_subnet = ""
    return jsonify(
        {
            "version": __version__,
            "default_subnet": default_subnet,
            "default_ports": list(DEFAULT_PORTS),
            "max_hosts": MAX_HOSTS,
            "max_ports": MAX_PORTS,
            "scapy_available": SCAPY_AVAILABLE,
        }
    )


@app.get("/api/status")
def api_status():
    return jsonify(service.status())


@app.get("/api/devices")
def api_devices():
    status = service.status()
    return jsonify(
        {
            "devices": service.devices(),
            "state": status["state"],
            "subnet": status["subnet"],
            "scanned_at": status["finished_at"],
            "ports_scanned": status["ports_scanned"],
        }
    )


@app.post("/api/scan")
def api_start_scan():
    payload = request.get_json(silent=True)
    if payload is None:
        payload = {}
    if not isinstance(payload, dict):
        return jsonify({"error": "Send a JSON object with optional subnet/ports."}), 400

    try:
        status = service.start(
            subnet=payload.get("subnet"),
            ports=payload.get("ports"),
            timeout=payload.get("timeout"),
        )
    except ScanBusy as exc:
        return jsonify({"error": str(exc)}), 409
    except ScanError as exc:
        return jsonify({"error": str(exc)}), 400
    return jsonify(status), 202


@app.post("/api/scan/stop")
def api_stop_scan():
    return jsonify(service.stop()), 202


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
# Errors
# ---------------------------------------------------------------------------

@app.errorhandler(404)
def handle_not_found(_error):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Endpoint not found."}), 404
    return "Not found", 404


@app.errorhandler(405)
def handle_method_not_allowed(_error):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Method not allowed."}), 405
    return "Method not allowed", 405


@app.errorhandler(413)
def handle_too_large(_error):
    return jsonify({"error": "Request body is too large."}), 413


@app.errorhandler(500)
def handle_server_error(_error):
    if request.path.startswith("/api/"):
        return jsonify({"error": "Unexpected server error. Check the console."}), 500
    return "Internal server error", 500


# ---------------------------------------------------------------------------
# Development server
# ---------------------------------------------------------------------------

def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="Run the Home Network Scanner dashboard.")
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5000, help="port (default: 5000)")
    parser.add_argument("--debug", action="store_true", help="enable Flask debug mode")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    if not 1 <= args.port <= 65535:
        raise SystemExit("error: --port must be between 1 and 65535")

    display_host = "127.0.0.1" if args.host in ("0.0.0.0", "::") else args.host
    print("Home Network Scanner")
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
