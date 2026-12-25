import unittest

from xr26_inspector.system_deploy import USBRemote, ensure_mounted, parse_mounts


class MountRemote:
    def __init__(self, mounts="", *, race=False):
        self.mounts = mounts
        self.commands = []
        self.race = race

    def run(self, command, **_):
        self.commands.append(command)
        if command == "/sbin/mount":
            return self.mounts
        self.mounts += "/dev/disk1s9 on /mnt9 (apfs, local, journaled)\n"
        if self.race:
            raise RuntimeError("Resource busy")
        return ""


class MountResumeTests(unittest.TestCase):
    def test_exact_live_mnt9_is_reused_without_mount_command(self):
        remote = MountRemote("/dev/md0 on / (apfs, local, read-only)\n"
                             "/dev/disk1s9 on /mnt9 (apfs, local, nosuid, journaled, noatime)\n")
        ensure_mounted(remote, "/dev/disk1s9", "/mnt9")
        self.assertEqual(remote.commands, ["/sbin/mount"])

    def test_same_device_mounted_twice_is_not_remounted(self):
        remote = MountRemote()
        ensure_mounted(remote, "/dev/disk1s9", "/mnt9")
        ensure_mounted(remote, "/dev/disk1s9", "/mnt9")
        self.assertEqual(remote.commands.count("/sbin/mount_apfs /dev/disk1s9 /mnt9"), 1)

    def test_other_device_at_target_stops_before_mount(self):
        remote = MountRemote("/dev/disk1s12 on /mnt9 (apfs, local)\n")
        with self.assertRaisesRegex(ValueError, "occupied by another device"):
            ensure_mounted(remote, "/dev/disk1s9", "/mnt9")
        self.assertEqual(remote.commands, ["/sbin/mount"])

    def test_expected_device_elsewhere_reports_actual_mountpoint(self):
        remote = MountRemote("/dev/disk1s9 on /mnt10 (apfs, local)\n")
        with self.assertRaisesRegex(ValueError, "already mounted at /mnt10"):
            ensure_mounted(remote, "/dev/disk1s9", "/mnt9")
        self.assertEqual(remote.commands, ["/sbin/mount"])

    def test_read_only_target_cannot_be_used_for_writes(self):
        remote = MountRemote("/dev/disk1s9 on /mnt9 (apfs, local, read-only)\n")
        with self.assertRaisesRegex(ValueError, "expected writable"):
            ensure_mounted(remote, "/dev/disk1s9", "/mnt9")
        self.assertEqual(remote.commands, ["/sbin/mount"])

    def test_mount_race_is_accepted_only_for_exact_device(self):
        remote = MountRemote(race=True)
        ensure_mounted(remote, "/dev/disk1s9", "/mnt9")
        self.assertEqual(remote.commands, ["/sbin/mount", "/sbin/mount_apfs /dev/disk1s9 /mnt9", "/sbin/mount"])

    def test_mount_table_does_not_confuse_mnt9_and_mnt90(self):
        entries = parse_mounts("/dev/disk1s9 on /mnt90 (apfs, local)\n")
        self.assertEqual(entries, [("/dev/disk1s9", "/mnt90", {"apfs", "local"})])

    def test_image_sync_does_not_unmount_another_device_or_mask_conflict(self):
        remote = object.__new__(USBRemote)
        commands = []
        def run(command, **_):
            commands.append(command)
            if command.startswith("/usr/sbin/hdik -nomount"):
                return "/dev/disk4s1\n"
            if command == "/sbin/mount":
                return "/dev/disk5s1 on /mnt1 (apfs, local, read-only)\n"
            if command.startswith("/sbin/mount_apfs -o ro "):
                raise RuntimeError("mount failed")
            if command.startswith("/usr/sbin/hdik -e"):
                raise RuntimeError("eject failed")
            if command.startswith("if [ -e /dev/disk4 ];"):
                return "PRESENT\n"
            raise AssertionError(f"Unexpected write command: {command}")
        remote.run = run
        with self.assertRaises(RuntimeError):
            remote.sync_image("/mnt9/_xr26_stage/XR26-SysOS.dmg", "/mnt10")
        self.assertFalse(any("--umount" in cmd or "--sync-tree" in cmd for cmd in commands))

    def test_mount_race_is_accepted_only_for_exact_device(self):
        remote = MountRemote(race=True)
        ensure_mounted(remote, "/dev/disk1s9", "/mnt9")
        self.assertEqual(remote.commands, ["/sbin/mount", "/sbin/mount_apfs /dev/disk1s9 /mnt9", "/sbin/mount"])

    def test_mount_table_does_not_confuse_mnt9_and_mnt90(self):
        entries = parse_mounts("/dev/disk1s9 on /mnt90 (apfs, local)\n")
        self.assertEqual(entries, [("/dev/disk1s9", "/mnt90", {"apfs", "local"})])

