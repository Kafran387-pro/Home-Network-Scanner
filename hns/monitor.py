"""Periodic scanning with change alerts."""

from __future__ import annotations

import ipaddress
import time
from datetime import datetime

from .discovery import scan_network
from .render import diff_lines, render_table
from .storage import Store


def run_monitor(
    store: Store,
    network: ipaddress.IPv4Network,
    *,
    interval: float = 60.0,
    count: int | None = None,
    timeout: float = 1.0,
    workers: int = 64,
    use_arp: bool = True,
    resolve_names: bool = True,
    port_scan: bool = True,
    ports: list[int] | None = None,
    iface: str | None = None,
    verbose: bool = False,
    out=print,
) -> int:
    """Scan in a loop, printing a summary plus any device changes."""
    run = 0
    try:
        while count is None or run < count:
            started = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            clock = time.monotonic()
            try:
                devices = scan_network(
                    network,
                    timeout=timeout,
                    workers=workers,
                    use_arp=use_arp,
                    resolve_names=resolve_names,
                    port_scan=port_scan,
                    ports=ports,
                    iface=iface,
                    progress=(out if verbose else None),
                )
                diff = store.record_scan(devices, str(network), started=started)
            except Exception as exc:  # keep monitoring even if one scan fails
                out(f"[!] scan failed: {exc}")
                devices, diff = [], None

            elapsed = time.monotonic() - clock
            if diff is not None:
                changes = (
                    len(diff.new) + len(diff.offline) + len(diff.moved) + len(diff.port_changes)
                )
                stamp = datetime.now().strftime("%H:%M:%S")
                out(
                    f"[{stamp}] {len(devices)} device(s) online, "
                    f"{changes} change(s) ({elapsed:.1f}s)"
                )
                for line in diff_lines(diff):
                    out("  " + line)
                if verbose:
                    out(render_table(devices))

            run += 1
            if count is not None and run >= count:
                break
            time.sleep(interval)
    except KeyboardInterrupt:
        out("\nMonitoring stopped.")
    return 0
