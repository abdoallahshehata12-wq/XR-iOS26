"""Stage signed early-boot wrappers and XR wireless firmware on the new system volume."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from . import disk_ssh
from .role_apply import verify_identity
from .system_deploy import EXPECTED_DEVICES, _layout

from .layout import NATIVE_SYSTEM_DEVICE, XR26_MOUNTS

TARGETS = {
    "mount": f"{XR26_MOUNTS['XR26-System']}/sbin/mount",
    "usermanagerd": f"{XR26_MOUNTS['XR26-System']}/usr/libexec/usermanagerd",
}
WIFI_BASE = "System/Library/DriverExtensions/com.apple.DriverKit-AppleBCMWLAN.dext"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _copy_tree(remote, source: str, target: str) -> None:
    result = remote.run(f"/usr/local/bin/xr26_fastcopy --sync-tree {source} {target}", timeout=7200)
    if not re.search(r"\berrors=0\b", result):
        raise ValueError(f"XR 固件复制未报告零错误: {target}")


def stage(remote, expected_ecid: int, binaries: dict[str, Path], *, execute: bool = False,
          disk_ssh_payloads: dict[str, Path] | None = None, ssh_key: Path | None = None,
          trustcache_bin: Path | None = None, disk_receiver: Path | None = None) -> dict:
    verify_identity(remote, expected_ecid)
    volumes, _ = _layout(remote)
    if volumes.get("System") != NATIVE_SYSTEM_DEVICE or volumes.get("XR26-System") != EXPECTED_DEVICES["XR26-System"]:
        raise ValueError("原生和 XR26 System 卷位置不符")
    if set(binaries) != set(TARGETS) or any(not path.is_file() for path in binaries.values()):
        raise ValueError("缺少 mount 或 usermanagerd 构建产物")
    if disk_receiver is not None and disk_ssh_payloads is None:
        raise ValueError("Disk receiver staging requires disk SSH payloads")
    expected = {name: _sha256(path.read_bytes()) for name, path in binaries.items()}
    if disk_ssh_payloads is not None:
        if ssh_key is None or trustcache_bin is None:
            raise ValueError("Disk SSH staging requires an SSH key and disk TrustCache")
        disk_ssh._validated_payloads(disk_ssh_payloads, trustcache_bin)
        if disk_receiver is not None:
            disk_ssh._validated_receiver(disk_receiver, trustcache_bin)
        disk_ssh.rsa_authorized_key(ssh_key)
    result = {"device_ecid_verified": True, "binaries_sha256": expected,
              "device_write_performed": False}
    if not execute:
        return result
    if re.search(r"/dev/disk1s\d+", remote.run("/sbin/mount")):
        raise ValueError("内部 APFS 卷仍已挂载")
    mounted = []
    try:
        remote.run("/sbin/mount_apfs -o ro /dev/disk1s1 /mnt1", timeout=120)
        mounted.append("/mnt1")
        for rel in (WIFI_BASE + "/Firmware/C-4357__s-B1", WIFI_BASE + "/PlatformConfig/iOS"):
            remote.run(f"[ -d /mnt1/{rel} ]")
        remote.run("/sbin/mount_apfs /dev/disk1s9 /mnt9", timeout=120)
        mounted.append("/mnt9")
        for name, target in TARGETS.items():
            backup = target + ".orig"
            remote.run(f"if [ ! -e {backup} ] && [ -e {target} ]; then /bin/mv {target} {backup}; fi")
            data = binaries[name].read_bytes()
            remote.run(f"/bin/cat > {target}", data)
            parent = str(Path(target).parent)
            fname = Path(target).name
            spec = f". type=dir\n  {fname} type=file uid=0 gid=0 mode=0755 size={len(data)}\n..\n".encode()
            remote.run(f"/usr/sbin/mtree -U -e -p {parent} >/dev/null", spec)
            if _sha256(remote.run_bytes(f"/bin/cat {target}")) != expected[name]:
                raise ValueError(f"早期启动组件回读不符: {name}")
        for rel in (WIFI_BASE + "/Firmware/C-4357__s-B1", WIFI_BASE + "/PlatformConfig/iOS"):
            _copy_tree(remote, "/mnt1/" + rel, "/mnt9/" + rel)
        bluetooth = "usr/share/firmware/bluetooth"
        if remote.run(f"[ -d /mnt1/{bluetooth} ] && echo YES || echo NO").strip() == "YES":
            _copy_tree(remote, "/mnt1/" + bluetooth, "/mnt9/" + bluetooth)
        if disk_ssh_payloads is not None:
            result["disk_ssh"] = disk_ssh.stage(remote, expected_ecid, ssh_key,
                                                 disk_ssh_payloads, trustcache_bin,
                                                 receiver=disk_receiver)
        result.update(device_write_performed=True, wifi_from_native_system=True)
    finally:
        for mount in reversed(mounted):
            remote.run(f"/usr/local/bin/xr26_fastcopy --umount {mount}", timeout=120)
    remote.run("/sbin/fsck_apfs -q -y /dev/disk1s9", timeout=1200)
    return result
