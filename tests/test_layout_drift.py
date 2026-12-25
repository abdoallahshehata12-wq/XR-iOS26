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



    def test_preboot_and_audio_modules_use_layout_mounts(self):
        from xr26_inspector import audio_tunings, preboot_prepare

        self.assertEqual(preboot_prepare.PREBOOT_DEVICE, layout.PREBOOT_DEVICE)
        self.assertEqual(preboot_prepare.PREBOOT_MOUNT, layout.XR26_MOUNTS["XR26-AppOS"])
        self.assertEqual(preboot_prepare.SYSTEM_MOUNT, layout.XR26_MOUNTS["XR26-System"])
        self.assertEqual(preboot_prepare.SYSOS_MOUNT, layout.XR26_MOUNTS["XR26-SysOS"])
        self.assertEqual(preboot_prepare.APPOS_MOUNT, layout.NATIVE_SYSTEM_MOUNT)

        self.assertTrue(audio_tunings.NATIVE_LIBRARY.startswith(layout.NATIVE_SYSTEM_MOUNT + "/"))
        self.assertTrue(audio_tunings.SYSTEM_LIBRARY.startswith(layout.XR26_MOUNTS["XR26-System"] + "/"))
        self.assertTrue(audio_tunings.DONOR_LIBRARY.startswith(layout.XR26_MOUNTS["XR26-System"] + "/"))
        self.assertTrue(audio_tunings.AUDIO_PREFERENCE.startswith(layout.XR26_MOUNTS["XR26-SysOS"] + "/"))



    def test_system_deploy_helpers_use_layout_constants(self):
        from xr26_inspector import (
            init_data_protection_deploy,
            keybagd_deploy,
            mount_bootstrap_deploy,
        )

        for mod in (mount_bootstrap_deploy, init_data_protection_deploy, keybagd_deploy):
            self.assertEqual(mod.DEVICE, layout.XR26_EXPECTED_DEVICES["XR26-System"])
            self.assertEqual(mod.MOUNT, layout.XR26_MOUNTS["XR26-System"])


if __name__ == "__main__":
    unittest.main()
