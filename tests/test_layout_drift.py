import unittest

from xr26_inspector import activation_records, layout


class LayoutDriftTests(unittest.TestCase):
    def test_activation_records_uses_layout_constants(self):
        self.assertEqual(activation_records.NATIVE_SYSTEM_MOUNT, layout.NATIVE_SYSTEM_MOUNT)
        self.assertEqual(activation_records.NATIVE_DATA_MOUNT, layout.NATIVE_DATA_MOUNT)
        self.assertEqual(activation_records.TARGET_DATA_MOUNT, layout.XR26_MOUNTS["XR26-SysOS"])

    def test_find_mount_collisions_detects_mismatches_and_ignores_scratch(self):
        collisions = layout.find_mount_collisions({
            layout.NATIVE_SYSTEM_MOUNT: "/dev/disk1s9",
            layout.IMAGE_SCRATCH_MOUNT: "/dev/disk2s1",
            "/mnt9": layout.XR26_EXPECTED_DEVICES["XR26-System"],
        })
        self.assertEqual(collisions, [(layout.NATIVE_SYSTEM_MOUNT, "/dev/disk1s9")])



    def test_data_modules_use_layout_mounts(self):
        from xr26_inspector import data_migration, data_prepare, service_state

        self.assertEqual(service_state.DATA_MOUNT, layout.XR26_MOUNTS["XR26-SysOS"])
        self.assertEqual(data_migration.DATA_MOUNT, layout.XR26_MOUNTS["XR26-SysOS"])
        self.assertEqual(data_prepare.DATA_MOUNT, layout.XR26_MOUNTS["XR26-SysOS"])
        self.assertEqual(data_prepare.SYSTEM_MOUNT, layout.XR26_MOUNTS["XR26-System"])


if __name__ == "__main__":
    unittest.main()
