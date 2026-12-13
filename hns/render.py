"""Console table and change rendering."""

from __future__ import annotations

from .device import Device
from .portscan import describe_ports
from .storage import ScanDiff


def clip(text: str | None, width: int) -> str:
    text = text or "-"
    if len(text) <= width:
        return text
    return text[: max(1, width - 1)] + "~"


def render_table(devices: list[Device], include_status: bool = False) -> str:
    if not devices:
        return "No devices."

    headers = ["IP", "MAC", "HOSTNAME", "VENDOR", "OS GUESS", "PORTS"]
    if include_status:
        headers.append("STATUS")

    rows: list[list[str]] = []
    for device in devices:
        row = [
            device.ip,
            device.mac or "-",
            device.hostname or "-",
            device.vendor or "-",
            device.os_guess or "-",
            describe_ports(device.open_ports) or "-",
        ]
        if include_status:
            row.append("online" if device.online else "offline")
        rows.append(row)

    widths = [max([len(headers[column])] + [len(row[column]) for row in rows]) for column in range(len(headers))]
    widths = [min(width, 30) for width in widths]

    lines = ["  ".join(clip(headers[i], widths[i]).ljust(widths[i]) for i in range(len(headers)))]
    lines.append("  ".join("-" * width for width in widths))
    for row in rows:
        lines.append("  ".join(clip(row[i], widths[i]).ljust(widths[i]) for i in range(len(headers))))
    return "\n".join(lines)


def diff_lines(diff: ScanDiff) -> list[str]:
    lines: list[str] = []
    for device in diff.new:
        lines.append(f"[+] new      {device.ip:<15} {device.label or device.mac or '-'}")
    for device, old_ip in diff.moved:
        lines.append(f"[~] moved    {device.ip:<15} {device.label or device.mac or '-'} (was {old_ip})")
    for device, removed, added in diff.port_changes:
        parts = []
        if added:
            parts.append("opened " + ",".join(map(str, added)))
        if removed:
            parts.append("closed " + ",".join(map(str, removed)))
        lines.append(f"[*] ports    {device.ip:<15} {'; '.join(parts)}")
    for device in diff.offline:
        lines.append(f"[-] offline  {device.ip:<15} {device.label or device.mac or '-'}")
    return lines
