import tempfile
import unittest
from pathlib import Path

import log_sentinel


def count(message):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "kern.log"
        path.write_text("Jan  2 10:00:00 h kernel: " + message + "\n")
        return sum(f["type"] == "promiscuous-interface" for f in log_sentinel.summarize(path)["findings"])


class NewerKernelTests(unittest.TestCase):
    def test_the_newer_message_is_reported(self):
        for message in ("[ 12.3] virtio_net virtio0 eth0: entered promiscuous mode", "enp3s0: entered promiscuous mode"):
            self.assertEqual(count(message), 1, message)

    def test_containers_and_leaving_are_not(self):
        for message in ("[ 12.3] veth1a2b: entered promiscuous mode", "docker0: entered promiscuous mode",
                        "eth0: left promiscuous mode"):
            self.assertEqual(count(message), 0, message)


if __name__ == "__main__":
    unittest.main()
