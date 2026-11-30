# USB Device Detection and Security Monitoring System

I created this application for my CIS4365 project which monitors USB storage devices on Windows, records connection
and removal activity in SQLite, identifies unapproved devices, displays alerts,
and provides a dashboard for reviewing events and approving known devices.

## Requirements

- Windows 10 or Windows 11
- Python 3.10 or later with Tkinter (included with the standard Windows installer)
- Windows PowerShell 5.1 or later

No third-party Python packages are required. Normal user access is usually
sufficient; if Windows restricts CIM device queries, run the application as an
administrator.

## Start the application

1. Extract the project folder to the Windows computer.
2. Extract __pycache__.rar and data.rar before running the program.
3. Double-click `run_monitor.bat`.
4. Connect or remove a USB flash drive and allow up to three seconds for the
   dashboard to update.
5. Open **Known Devices**, select the device, and choose **Approve Selected**.
6. Use **Export Events CSV** to save a report.

From Command Prompt, the equivalent command is:

```text
py -3 app.py
```

## Demonstration mode

Double-click `run_demo.bat` to test the entire workflow without physical USB
hardware. Use the buttons to connect an unknown device, connect an approved
device, and disconnect all devices. Unknown devices produce a warning alert.

## Command-line checks

Scan once and print currently connected USB storage devices:

```text
py -3 app.py --once
```

Run a one-time simulated scan:

```text
py -3 app.py --simulate --once
```

## Stored evidence

The application creates `data\usb_security.db`. It contains:

- device identity and first/last-seen timestamps;
- approval status for known devices; and
- connection, removal, registration, severity, and event details.

The system stores device identifiers as reported by Windows. Some inexpensive
USB devices do not expose a serial number, so the PNP device ID is used as the
primary identity when available.

## Suggested final demonstration

1. Start the live monitor and show the connected-device list.
2. Insert an approved USB device and show the connection event.
3. Insert an unregistered USB device and show the warning.
4. Remove the device and show the removal event.
5. Open the event history and export it to CSV.

Use demonstration mode as a backup if USB passthrough is unavailable in the VM.
