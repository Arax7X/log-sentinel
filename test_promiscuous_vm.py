import tempfile
import unittest
from pathlib import Path

import log_sentinel


def kinds(message):
    with tempfile.TemporaryDirectory() as folder:
        log = Path(folder) / "kern.log"
        log.write_text("Jan  1 10:00:00 host kernel: [1.0] " + message + "\n", encoding="utf-8")
        return [item["type"] for item in log_sentinel.summarize(log)["findings"]]


class VirtualMachinePortTest(unittest.TestCase):
    def test_starting_a_virtual_machine_is_not_sniffing(self):
        for name in ("vnet0", "tap100i0", "fwpr100p0", "fwln100i0"):
            self.assertEqual(kinds(f"device {name} entered promiscuous mode"), [], name)
            self.assertEqual(kinds(f"vmbr0: port 2({name}) {name}: entered promiscuous mode"), [], name)

    def test_a_real_card_is_still_found(self):
        self.assertEqual(kinds("device eth0 entered promiscuous mode"), ["promiscuous-interface"])


if __name__ == "__main__":
    unittest.main()
