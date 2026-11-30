"""Windows USB Device Detection and Security Monitoring System.

Uses built-in PowerShell/CIM queries to discover USB storage devices, stores
device and event history in SQLite, and exposes a callback-based polling API.
"""

from __future__ import annotations

import hashlib
import json
import platform
import sqlite3
import subprocess
import threading
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable


@dataclass(frozen=True)
class USBDevice:
    key: str
    name: str
    manufacturer: str = "Unknown"
    serial_number: str = "Unavailable"
    pnp_device_id: str = "Unavailable"
    drive_letters: str = ""

    @classmethod
    def from_details(cls, details: dict) -> "USBDevice":
        name = str(details.get("Name") or details.get("Model") or "USB Storage Device").strip()
        manufacturer = str(details.get("Manufacturer") or "Unknown").strip()
        serial = str(details.get("SerialNumber") or "Unavailable").strip()
        pnp_id = str(details.get("PNPDeviceID") or "Unavailable").strip()
        letters = details.get("DriveLetters") or []
        if isinstance(letters, str):
            letters = [letters]
        drive_letters = ", ".join(sorted(str(x) for x in letters if x))
        identity = pnp_id if pnp_id != "Unavailable" else f"{serial}|{name}"
        key = hashlib.sha256(identity.encode("utf-8", errors="replace")).hexdigest()[:24]
        return cls(key, name, manufacturer, serial, pnp_id, drive_letters)


class USBEnumerator:
    """Discover USB storage devices through Windows PowerShell and CIM."""

    POWERSHELL_QUERY = r"""
$ErrorActionPreference = 'Stop'
$results = @()
Get-CimInstance Win32_DiskDrive | Where-Object {
    $_.InterfaceType -eq 'USB' -or $_.PNPDeviceID -like 'USBSTOR*'
} | ForEach-Object {
    $disk = $_
    $letters = @()
    Get-CimAssociatedInstance -InputObject $disk -Association Win32_DiskDriveToDiskPartition |
        ForEach-Object {
            Get-CimAssociatedInstance -InputObject $_ -Association Win32_LogicalDiskToPartition |
                ForEach-Object { if ($_.DeviceID) { $letters += $_.DeviceID } }
        }
    $results += [PSCustomObject]@{
        Name          = $disk.Model
        Manufacturer  = $disk.Manufacturer
        SerialNumber  = $disk.SerialNumber
        PNPDeviceID   = $disk.PNPDeviceID
        DriveLetters  = $letters
    }
}
@($results) | ConvertTo-Json -Depth 4 -Compress
"""

    def list_devices(self) -> list[USBDevice]:
        if platform.system() != "Windows":
            return []
        completed = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", self.POWERSHELL_QUERY],
            capture_output=True,
            text=True,
            timeout=20,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        if completed.returncode != 0:
            raise RuntimeError(completed.stderr.strip() or "PowerShell USB query failed")
        raw = completed.stdout.strip()
        if not raw:
            return []
        data = json.loads(raw)
        if isinstance(data, dict):
            data = [data]
        return [USBDevice.from_details(item) for item in data]


class SimulatedEnumerator:
    """Controllable enumerator used by the dashboard's safe demo mode."""

    def __init__(self) -> None:
        self._devices: dict[str, USBDevice] = {}
        self._counter = 0
        self._lock = threading.Lock()

    def list_devices(self) -> list[USBDevice]:
        with self._lock:
            return list(self._devices.values())

    def connect_demo_device(self, approved: bool = False) -> USBDevice:
        with self._lock:
            self._counter += 1
            tag = "APPROVED" if approved else f"NEW-{self._counter:03d}"
            device = USBDevice.from_details({
                "Name": "Demo USB Flash Drive",
                "Manufacturer": "CIS4365 Lab",
                "SerialNumber": tag,
                "PNPDeviceID": f"USBSTOR\\DISK&VEN_DEMO&PROD_FLASH\\{tag}",
                "DriveLetters": ["E:"],
            })
            self._devices[device.key] = device
            return device

    def disconnect_all(self) -> None:
        with self._lock:
            self._devices.clear()


class SecurityDatabase:
    def __init__(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._lock = threading.Lock()
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        return connection

    def _initialize(self) -> None:
        with self._connect() as db:
            db.executescript("""
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS devices (
                    device_key TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    manufacturer TEXT,
                    serial_number TEXT,
                    pnp_device_id TEXT,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    approved INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    device_key TEXT NOT NULL,
                    name TEXT NOT NULL,
                    details TEXT,
                    FOREIGN KEY(device_key) REFERENCES devices(device_key)
                );
            """)

    def observe(self, device: USBDevice, event_type: str) -> tuple[bool, str]:
        now = datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
        with self._lock, self._connect() as db:
            row = db.execute(
                "SELECT approved FROM devices WHERE device_key = ?", (device.key,)
            ).fetchone()
            is_new = row is None
            approved = bool(row["approved"]) if row else False
            if is_new:
                db.execute("""
                    INSERT INTO devices VALUES (?, ?, ?, ?, ?, ?, ?, 0)
                """, (device.key, device.name, device.manufacturer,
                      device.serial_number, device.pnp_device_id, now, now))
            else:
                db.execute("""
                    UPDATE devices SET name=?, manufacturer=?, serial_number=?,
                        pnp_device_id=?, last_seen=? WHERE device_key=?
                """, (device.name, device.manufacturer, device.serial_number,
                      device.pnp_device_id, now, device.key))
            severity = "WARNING" if event_type == "CONNECTED" and not approved else "INFO"
            status = "unknown device" if not approved else "approved device"
            details = f"{status}; drive={device.drive_letters or 'not assigned'}"
            db.execute("""
                INSERT INTO events(timestamp,event_type,severity,device_key,name,details)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (now, event_type, severity, device.key, device.name, details))
        return is_new, severity

    def set_approved(self, device_key: str, approved: bool) -> None:
        with self._lock, self._connect() as db:
            db.execute("UPDATE devices SET approved=? WHERE device_key=?", (int(approved), device_key))

    def is_approved(self, device_key: str) -> bool:
        with self._connect() as db:
            row = db.execute("SELECT approved FROM devices WHERE device_key=?", (device_key,)).fetchone()
            return bool(row and row["approved"])

    def devices(self) -> list[dict]:
        with self._connect() as db:
            rows = db.execute("SELECT * FROM devices ORDER BY last_seen DESC").fetchall()
            return [dict(r) for r in rows]

    def events(self, limit: int = 250) -> list[dict]:
        with self._connect() as db:
            rows = db.execute("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            return [dict(r) for r in rows]

    def export_events_csv(self, target: Path) -> None:
        import csv
        rows = self.events(limit=1000000)
        with target.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=[
                "id", "timestamp", "event_type", "severity", "device_key", "name", "details"
            ])
            writer.writeheader()
            writer.writerows(rows)


EventCallback = Callable[[str, USBDevice, str], None]


class USBMonitor:
    def __init__(self, enumerator, database: SecurityDatabase, callback: EventCallback,
                 interval: float = 3.0) -> None:
        self.enumerator = enumerator
        self.database = database
        self.callback = callback
        self.interval = interval
        self.current: dict[str, USBDevice] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def scan_once(self) -> None:
        found = {d.key: d for d in self.enumerator.list_devices()}
        for key in found.keys() - self.current.keys():
            device = found[key]
            _, severity = self.database.observe(device, "CONNECTED")
            self.callback("CONNECTED", device, severity)
        for key in self.current.keys() - found.keys():
            device = self.current[key]
            _, severity = self.database.observe(device, "REMOVED")
            self.callback("REMOVED", device, severity)
        self.current = found

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name="USBMonitor")
        self._thread.start()

    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.scan_once()
            except Exception as exc:
                placeholder = USBDevice("system-error", "Monitoring error")
                self.callback("ERROR", placeholder, str(exc))
            self._stop.wait(self.interval)

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=self.interval + 1)

    def connected_devices(self) -> Iterable[USBDevice]:
        return self.current.values()
