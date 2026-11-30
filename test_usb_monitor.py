import tempfile
import unittest
from pathlib import Path

from usb_monitor import SecurityDatabase, SimulatedEnumerator, USBMonitor


class MonitorTests(unittest.TestCase):
    def test_connect_approve_remove_workflow(self):
        with tempfile.TemporaryDirectory() as directory:
            db = SecurityDatabase(Path(directory) / "test.db")
            source = SimulatedEnumerator()
            received = []
            monitor = USBMonitor(source, db, lambda *event: received.append(event))

            device = source.connect_demo_device()
            monitor.scan_once()
            self.assertEqual(received[-1][0], "CONNECTED")
            self.assertEqual(received[-1][2], "WARNING")
            self.assertFalse(db.is_approved(device.key))

            db.set_approved(device.key, True)
            source.disconnect_all()
            monitor.scan_once()
            self.assertEqual(received[-1][0], "REMOVED")
            self.assertEqual(received[-1][2], "INFO")
            self.assertEqual(len(db.events()), 2)


if __name__ == "__main__":
    unittest.main()
