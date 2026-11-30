"""Tkinter dashboard for the USB Device Security Monitoring System."""

from __future__ import annotations

import argparse
import queue
import sys
from pathlib import Path

from usb_monitor import SecurityDatabase, SimulatedEnumerator, USBDevice, USBEnumerator, USBMonitor


APP_DIR = Path(__file__).resolve().parent
DATA_DIR = APP_DIR / "data"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Monitor USB storage device activity on Windows")
    parser.add_argument("--simulate", action="store_true", help="run a safe hardware-free demonstration")
    parser.add_argument("--once", action="store_true", help="scan once, print detected devices, and exit")
    parser.add_argument("--database", type=Path, default=DATA_DIR / "usb_security.db")
    return parser.parse_args()


def run_once(args: argparse.Namespace) -> int:
    enumerator = SimulatedEnumerator() if args.simulate else USBEnumerator()
    if args.simulate:
        enumerator.connect_demo_device()
    devices = enumerator.list_devices()
    if not devices:
        print("No USB storage devices detected.")
    for device in devices:
        print(f"{device.name} | {device.serial_number} | {device.drive_letters or 'no drive letter'}")
    return 0


class Dashboard:
    def __init__(self, root, args: argparse.Namespace) -> None:
        import tkinter as tk
        from tkinter import ttk

        self.tk = tk
        self.ttk = ttk
        self.root = root
        self.args = args
        self.database = SecurityDatabase(args.database)
        self.enumerator = SimulatedEnumerator() if args.simulate else USBEnumerator()
        self.messages: queue.Queue = queue.Queue()
        self.monitor = USBMonitor(self.enumerator, self.database, self.on_monitor_event)

        root.title("USB Device Security Monitor")
        root.geometry("1020x650")
        root.minsize(860, 520)
        root.protocol("WM_DELETE_WINDOW", self.close)

        style = ttk.Style()
        if "vista" in style.theme_names():
            style.theme_use("vista")
        style.configure("Title.TLabel", font=("Segoe UI", 18, "bold"))
        style.configure("Status.TLabel", font=("Segoe UI", 10))

        header = ttk.Frame(root, padding=(16, 14, 16, 8))
        header.pack(fill="x")
        ttk.Label(header, text="USB Device Security Monitor", style="Title.TLabel").pack(side="left")
        mode = "DEMO MODE" if args.simulate else "LIVE WINDOWS MONITORING"
        self.status = ttk.Label(header, text=mode, style="Status.TLabel")
        self.status.pack(side="right")

        toolbar = ttk.Frame(root, padding=(16, 0, 16, 8))
        toolbar.pack(fill="x")
        ttk.Button(toolbar, text="Refresh", command=self.refresh_all).pack(side="left", padx=(0, 6))
        ttk.Button(toolbar, text="Export Events CSV", command=self.export_csv).pack(side="left")
        if args.simulate:
            ttk.Button(toolbar, text="Connect Unknown USB", command=self.sim_connect_unknown).pack(side="right")
            ttk.Button(toolbar, text="Connect Approved USB", command=self.sim_connect_approved).pack(side="right", padx=6)
            ttk.Button(toolbar, text="Disconnect All", command=self.enumerator.disconnect_all).pack(side="right")

        notebook = ttk.Notebook(root)
        notebook.pack(fill="both", expand=True, padx=16, pady=(0, 16))
        self.connected_tab = ttk.Frame(notebook, padding=8)
        self.events_tab = ttk.Frame(notebook, padding=8)
        self.known_tab = ttk.Frame(notebook, padding=8)
        notebook.add(self.connected_tab, text="Connected Devices")
        notebook.add(self.events_tab, text="Security Events")
        notebook.add(self.known_tab, text="Known Devices")

        self.connected_tree = self.make_tree(
            self.connected_tab,
            [("name", "Device", 260), ("manufacturer", "Manufacturer", 150),
             ("serial", "Serial", 170), ("drive", "Drive", 80), ("status", "Authorization", 120)],
        )
        self.events_tree = self.make_tree(
            self.events_tab,
            [("time", "Timestamp", 185), ("type", "Event", 90), ("severity", "Severity", 90),
             ("name", "Device", 250), ("details", "Details", 300)],
        )
        self.known_tree = self.make_tree(
            self.known_tab,
            [("name", "Device", 245), ("serial", "Serial", 180), ("first", "First Seen", 185),
             ("last", "Last Seen", 185), ("approved", "Approved", 80)],
        )
        actions = ttk.Frame(self.known_tab, padding=(0, 8, 0, 0))
        actions.pack(fill="x")
        ttk.Button(actions, text="Approve Selected", command=lambda: self.set_selected_approval(True)).pack(side="left")
        ttk.Button(actions, text="Revoke Approval", command=lambda: self.set_selected_approval(False)).pack(side="left", padx=6)

        self.refresh_all()
        self.monitor.start()
        root.after(250, self.process_messages)

    def make_tree(self, parent, columns):
        tree = self.ttk.Treeview(parent, columns=[c[0] for c in columns], show="headings", selectmode="browse")
        scroll = self.ttk.Scrollbar(parent, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        for key, label, width in columns:
            tree.heading(key, text=label)
            tree.column(key, width=width, minwidth=60)
        tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        return tree

    def on_monitor_event(self, event_type: str, device: USBDevice, detail: str) -> None:
        self.messages.put((event_type, device, detail))

    def process_messages(self) -> None:
        from tkinter import messagebox
        try:
            while True:
                event_type, device, detail = self.messages.get_nowait()
                if event_type == "ERROR":
                    self.status.configure(text=f"MONITORING ERROR: {detail}")
                elif event_type == "CONNECTED" and detail == "WARNING":
                    messagebox.showwarning(
                        "Unknown USB Device Detected",
                        f"An unapproved USB storage device was connected.\n\n"
                        f"Device: {device.name}\nSerial: {device.serial_number}\n"
                        f"Drive: {device.drive_letters or 'not assigned'}",
                    )
                self.refresh_all()
        except queue.Empty:
            pass
        self.root.after(250, self.process_messages)

    def refresh_all(self) -> None:
        for tree in (self.connected_tree, self.events_tree, self.known_tree):
            tree.delete(*tree.get_children())
        for d in self.monitor.connected_devices() if hasattr(self, "monitor") else []:
            approved = "Approved" if self.database.is_approved(d.key) else "Unknown"
            self.connected_tree.insert("", "end", iid=d.key, values=(
                d.name, d.manufacturer, d.serial_number, d.drive_letters or "—", approved
            ))
        for row in self.database.events():
            self.events_tree.insert("", "end", values=(
                row["timestamp"], row["event_type"], row["severity"], row["name"], row["details"]
            ))
        for row in self.database.devices():
            self.known_tree.insert("", "end", iid=row["device_key"], values=(
                row["name"], row["serial_number"], row["first_seen"], row["last_seen"],
                "Yes" if row["approved"] else "No",
            ))

    def set_selected_approval(self, approved: bool) -> None:
        selection = self.known_tree.selection()
        if selection:
            self.database.set_approved(selection[0], approved)
            self.refresh_all()

    def sim_connect_unknown(self) -> None:
        self.enumerator.connect_demo_device(False)

    def sim_connect_approved(self) -> None:
        device = self.enumerator.connect_demo_device(True)
        # Pre-register and approve this demonstration device before the next scan.
        self.database.observe(device, "REGISTERED")
        self.database.set_approved(device.key, True)

    def export_csv(self) -> None:
        from tkinter import filedialog, messagebox
        target = filedialog.asksaveasfilename(
            title="Export USB security events", defaultextension=".csv",
            filetypes=[("CSV files", "*.csv")], initialfile="usb_security_events.csv",
        )
        if target:
            self.database.export_events_csv(Path(target))
            messagebox.showinfo("Export Complete", f"Events saved to:\n{target}")

    def close(self) -> None:
        self.monitor.stop()
        self.root.destroy()


def main() -> int:
    args = parse_args()
    if args.once:
        return run_once(args)
    try:
        import tkinter as tk
        root = tk.Tk()
    except Exception as exc:
        print(f"Could not start the dashboard: {exc}", file=sys.stderr)
        return 1
    Dashboard(root, args)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
