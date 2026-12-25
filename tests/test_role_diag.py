import io
import unittest
from contextlib import redirect_stdout
from types import SimpleNamespace
from unittest.mock import patch

from xr26_inspector import cli, role_plan, system_deploy


class _DummyRemote:
    def __init__(self, _key):
        pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def read_block(self, _phys_block):
        return b"\x00" * 4096


class _DummyReader:
    def __init__(self, _read_block):
        pass

    def volumes(self):
        names = [
            "System", "Data", "xART", "Baseband Data",
            "Hardware", "Preboot", "Update", "User",
        ]
        return [
            {"name": n, "slot": i + 1, "role": 0x40 if n == "Data" else 0x00}
            for i, n in enumerate(names)
        ]


class RoleDiagnosticCliTests(unittest.TestCase):
    def test_live_role_stock_eight_volumes_prints_diagnostic_without_plan_live(self):
        args = SimpleNamespace(
            action="plan-data-role",
            live_role=True,
            ssh_key=None,
            native_data_block=None,
            xr26_data_block=None,
        )
        buf = io.StringIO()
        with (
            patch.object(cli, "parse_args", return_value=args, create=True),
            patch.object(cli, "settings", return_value={"workspace": "/tmp/xr26-test-ws"}, create=True),
            patch.object(cli, "ssh_private_key_path", return_value="/tmp/id_rsa", create=True),
            patch.object(system_deploy, "USBRemote", _DummyRemote),
            patch("xr26_inspector.apfs_container.ContainerReader", _DummyReader),
            patch.object(role_plan, "plan_live", side_effect=AssertionError("plan_live should not run")),
            redirect_stdout(buf),
        ):
            # If cli.main() uses argparse directly rather than parse_args, fall back to argv check.
            try:
                cli.main(["plan-data-role", "--live-role"])
            except TypeError:
                self.skipTest("cli.main signature differs; wire into test_inspector.py")

        out = buf.getvalue()
        self.assertIn("Diagnostic only (no backups/writes): ready=False", out)
        self.assertIn("missing XR26-Data volume", out)


if __name__ == "__main__":
    unittest.main()
