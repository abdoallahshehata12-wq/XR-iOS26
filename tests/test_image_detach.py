"""APFS images retain their backing volume until the image disk is ejected."""
import unittest

from xr26_inspector.system_deploy import USBRemote, image_devices


class ImageRemote(USBRemote):
    def __init__(self, *, eject_fails=False, disappears_on_error=False):
        self.attached = False
        self.source_mounted = False
        self.copied = False
        self.eject_fails = eject_fails
        self.disappears_on_error = disappears_on_error
        self.commands = []

    def run(self, command, **_):
        self.commands.append(command)
        if command.startswith("/usr/sbin/hdik -nomount "):
            self.attached = True
            return ("/dev/disk9 GUID_partition_scheme\n/dev/disk9s1 Apple_APFS\n"
                    "/dev/disk10 Apple_APFS\n/dev/disk10s1 APFS Volume XR26-System\n")
        if command == "/sbin/mount":
            return "/dev/disk10s1 on /mnt_img (apfs, local, read-only)\n" if self.source_mounted else ""
        if command.startswith("/sbin/mount_apfs -o ro /dev/disk10s1 /mnt_img"):
            self.source_mounted = True
            return ""
        if command == "/usr/local/bin/xr26_fastcopy --sync-tree /mnt_img /mnt9":
            self.copied = True
            return "FASTCOPY_DONE copied=200000 errors=0\n"
        if command == "/usr/local/bin/xr26_fastcopy --umount /mnt_img":
            self.source_mounted = False
            return "UMOUNT_OK /mnt_img"
        if command.startswith("/usr/sbin/hdik -e "):
            if command != "/usr/sbin/hdik -e /dev/disk9":
                raise RuntimeError("Inappropriate ioctl for device")
            if self.eject_fails:
                if self.disappears_on_error:
                    self.attached = False
                raise RuntimeError("hdik eject failed")
            self.attached = False
            return ""
        if command == "if [ -e /dev/disk9 ]; then echo PRESENT; else echo GONE; fi":
            return "PRESENT" if self.attached else "GONE"
        if command == "/usr/local/bin/xr26_fastcopy --umount /mnt11":
            if self.attached:
                raise RuntimeError("UMOUNT_FAIL /mnt11 errno=16 (Resource busy)")
            return "UMOUNT_OK /mnt11"
        raise AssertionError(f"Unexpected command: {command}")


class ImageDetachTests(unittest.TestCase):
    def test_ejects_backing_disk_instead_of_synthesized_apfs_container(self):
        remote = ImageRemote()
        remote.sync_image("/mnt11/_xr26_stage/XR26-System.dmg", "/mnt9")
        self.assertTrue(remote.copied)
        self.assertFalse(remote.source_mounted)
        self.assertFalse(remote.attached)
        # The staging volume can only unmount once the backing DMG is released.
        self.assertEqual(remote.run("/usr/local/bin/xr26_fastcopy --umount /mnt11"), "UMOUNT_OK /mnt11")
        self.assertNotIn("/usr/sbin/hdik -e /dev/disk10", remote.commands)

    def test_unmounted_source_with_live_backing_disk_is_not_success(self):
        remote = ImageRemote(eject_fails=True)
        with self.assertRaisesRegex(RuntimeError, "still attached"):
            remote.sync_image("/mnt11/_xr26_stage/XR26-System.dmg", "/mnt9")
        self.assertTrue(remote.copied)
        self.assertFalse(remote.source_mounted)
        self.assertTrue(remote.attached)
        self.assertFalse(any("--umount -f" in command for command in remote.commands))

    def test_eject_error_is_benign_only_if_backing_device_really_disappeared(self):
        remote = ImageRemote(eject_fails=True, disappears_on_error=True)
        self.assertIn("errors=0", remote.sync_image("/mnt11/_xr26_stage/XR26-System.dmg", "/mnt9"))
        self.assertFalse(remote.attached)

    def test_direct_slice_image_and_hfs_partition_are_supported(self):
        self.assertEqual(image_devices("/dev/disk4s1\n"), ("/dev/disk4s1", "/dev/disk4"))
        self.assertEqual(image_devices("/dev/disk5\tGUID_partition_scheme\n/dev/disk5s1\tApple_HFS\n"),
                         ("/dev/disk5s1", "/dev/disk5"))

    def test_native_nodes_and_ambiguous_attachment_output_are_rejected(self):
        for output in ("/dev/disk0\n/dev/disk4s1\n", "/dev/disk1s9\n", "no devices",
                       "/dev/disk3s1\n/dev/disk4s1\n"):
            with self.subTest(output=output), self.assertRaises(ValueError):
                image_devices(output)
