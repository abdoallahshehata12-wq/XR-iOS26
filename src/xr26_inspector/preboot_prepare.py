"""Experimental Preboot cryptex preparation from verified XR26 volumes."""
from __future__ import annotations

import json
import re

from .role_apply import verify_identity
from .system_deploy import EXPECTED_DEVICES, _layout, parse_mounts

from .layout import (
    NATIVE_SYSTEM_MOUNT,
    PREBOOT_DEVICE,
    XR26_MOUNTS,
)

PREBOOT_MOUNT = XR26_MOUNTS["XR26-AppOS"]
SYSTEM_MOUNT = XR26_MOUNTS["XR26-System"]
SYSOS_MOUNT = XR26_MOUNTS["XR26-SysOS"]
APPOS_MOUNT = NATIVE_SYSTEM_MOUNT  # legacy native-mount alias; verify before changing
PREBOOT_LAYOUT_VERSION = 2
CACHE_DIRECTORY = PREBOOT_MOUNT + "/Cryptexes/OS/System/Library/Caches"


def _marker(remote, mount: str, volume: str) -> dict:
    text = remote.run(f"/bin/cat {mount}/.xr26-install-state.json 2>/dev/null || true").strip()
    try:
        value = json.loads(text)
    except json.JSONDecodeError as error:
        raise ValueError(f"{volume} 缺少本工具的安装标记") from error
    if value.get("volume") != volume or value.get("state") != "complete" or not isinstance(value.get("sha384"), str):
        raise ValueError(f"{volume} 安装标记未完成")
    return value


def _copy_sysos(remote) -> None:
    # Early dyld/launchd startup must find real cache files before mount-phase-1
    # can overlay the SysOS volume. Copy Caches along with the rest of SysOS.
    output = remote.run("/usr/local/bin/xr26_fastcopy --sync-tree /mnt10 /mnt11/Cryptexes/OS", timeout=7200)
    if not re.search(r"\berrors=0\b", output):
        raise ValueError("SystemOS 复制未完成")


def _physical_cache_check(remote, caches: str) -> None:
    dyld = caches + "/com.apple.dyld"
    payload = dyld + "/dyld_shared_cache_arm64e"
    remote.run(f"[ -d {caches} ] && [ ! -L {caches} ] && "
               f"[ -d {dyld} ] && [ ! -L {dyld} ] && "
               f"[ -s {payload} ] && [ ! -L {payload} ]")


def _migrate_legacy_cache_link(remote) -> None:
    backup = CACHE_DIRECTORY + ".before-xr26-cache-link"
    # Only called for a matching legacy marker. Preserve the old link when
    # possible; on a repeated interrupted upgrade remove only the symlink.
    remote.run(f"if [ -L {CACHE_DIRECTORY} ]; then "
               f"if [ ! -e {backup} ] && [ ! -L {backup} ]; then "
               f"/bin/mv {CACHE_DIRECTORY} {backup}; "
               f"else /bin/rm {CACHE_DIRECTORY}; fi; fi")


def prepare(remote, expected_ecid: int, *, execute: bool = False) -> dict:
    verify_identity(remote, expected_ecid)
    volumes, _ = _layout(remote)
    if volumes.get("Preboot") != PREBOOT_DEVICE or any(
            volumes.get(name) != device for name, device in EXPECTED_DEVICES.items()):
        raise ValueError("原生 Preboot 或 XR26 源卷布局不符合预期")
    result = {"preboot_device": PREBOOT_DEVICE, "source_devices": dict(EXPECTED_DEVICES),
              "device_ecid_verified": True, "device_write_performed": False}
    if not execute:
        return result
    current_mounts = remote.run("/sbin/mount")
    if re.search(r"/dev/disk1s\d+", current_mounts):
        raise ValueError("内部 APFS 卷仍已挂载")
    targets = {APPOS_MOUNT, SYSTEM_MOUNT, SYSOS_MOUNT, PREBOOT_MOUNT}
    for source, target, _ in parse_mounts(current_mounts):
        if target in targets:
            raise ValueError(f"Maintenance mountpoint {target} is occupied by {source}")
    # The ramdisk root is read-only. Reuse a pre-existing mount directory.
    remote.run(f"[ -d {APPOS_MOUNT} ]")
    mounts = []
    try:
        for device, mount, readonly in (
                (EXPECTED_DEVICES["XR26-System"], SYSTEM_MOUNT, False),
                (EXPECTED_DEVICES["XR26-SysOS"], SYSOS_MOUNT, True),
                (EXPECTED_DEVICES["XR26-AppOS"], APPOS_MOUNT, True),
                (PREBOOT_DEVICE, PREBOOT_MOUNT, False)):
            remote.run(f"/sbin/mount_apfs {'-o ro ' if readonly else ''}{device} {mount}", timeout=120)
            mounts.append(mount)
        system = _marker(remote, SYSTEM_MOUNT, "XR26-System")
        sysos = _marker(remote, SYSOS_MOUNT, "XR26-SysOS")
        appos = _marker(remote, APPOS_MOUNT, "XR26-AppOS")
        desired = {"system_sha384": system["sha384"], "sysos_sha384": sysos["sha384"],
                   "appos_sha384": appos["sha384"], "state": "complete",
                   "layout_version": PREBOOT_LAYOUT_VERSION}
        legacy_desired = {key: value for key, value in desired.items() if key != "layout_version"}
        marker = PREBOOT_MOUNT + "/.xr26-preboot-state.json"
        existing = remote.run(f"/bin/cat {marker} 2>/dev/null || true").strip()
        skip_copy = False
        legacy_layout = False
        if existing:
            observed = json.loads(existing)
            if observed == desired:
                result.update(preboot_ready=True, reused=True)
                skip_copy = True
            elif observed in (legacy_desired, {**legacy_desired, "state": "in_progress"}):
                legacy_layout = True
                print("Upgrading Preboot layout: copying the physical shared cache before early userspace startup", flush=True)
            elif observed != {**desired, "state": "in_progress"}:
                raise ValueError("Preboot 存在不匹配的断点标记")
        if not skip_copy:
            _physical_cache_check(remote, SYSOS_MOUNT + "/System/Library/Caches")
            if not existing:
                remote.run("for p in /mnt11/Cryptexes/OS /mnt11/Cryptexes/App; do "
                           "if [ -e \"$p\" ]; then "
                           "[ ! -e \"$p.before-xr26\" ] || exit 1; "
                           "/bin/mv \"$p\" \"$p.before-xr26\" || exit 1; "
                           "fi; done")
            if legacy_layout:
                # Migrate before saving a v2 in-progress marker, so interruption
                # can never strand the legacy symlink behind a new marker.
                _migrate_legacy_cache_link(remote)
            remote.run(f"[ ! -L {CACHE_DIRECTORY} ]")
            remote.run(f"/bin/cat > {marker}", (json.dumps({**desired, "state": "in_progress"}) + "\n").encode())
            remote.run("if [ -e /mnt11/cryptex1/current ]; then "
                       "[ ! -e /mnt11/cryptex1/current.18712 ] && "
                       "/bin/mv /mnt11/cryptex1/current /mnt11/cryptex1/current.18712; fi")
            remote.run("/bin/mkdir -p /mnt11/Cryptexes/OS/System/Library /mnt11/Cryptexes/App")
            _copy_sysos(remote)
            copied = remote.run(f"/usr/local/bin/xr26_fastcopy --sync-tree {APPOS_MOUNT} "
                                "/mnt11/Cryptexes/App", timeout=7200)
            if not re.search(r"\berrors=0\b", copied):
                raise ValueError("AppOS 复制未报告零错误")
        _physical_cache_check(remote, CACHE_DIRECTORY)
        remote.run("[ -d /mnt11/Cryptexes/OS/System/Library/PrivateFrameworks ] && "
                   "[ -d /mnt11/Cryptexes/OS/System/DriverKit ] && "
                   "[ -d /mnt11/Cryptexes/App ]")
        cache = "/mnt9/System/Library/Caches/com.apple.dyld"
        backup = cache + ".xr26-original"
        remote.run(f"if [ -e {cache} ] && [ ! -L {cache} ] && [ ! -e {backup} ]; "
                   f"then /bin/mv {cache} {backup}; fi")
        remote.run(f"[ -L {cache} ] || /bin/ln -s "
                   f"/private/preboot/Cryptexes/OS/System/Library/Caches/com.apple.dyld {cache}")
        if not skip_copy:
            remote.run(f"/bin/cat > {marker}", (json.dumps(desired) + "\n").encode())
            result.update(device_write_performed=True, preboot_ready=True, reused=False)
    finally:
        for mount in reversed(mounts):
            remote.run(f"/usr/local/bin/xr26_fastcopy --umount {mount}", timeout=120)
    remote.run(f"/sbin/fsck_apfs -q -y {PREBOOT_DEVICE}", timeout=1200)
    remote.run(f"/sbin/fsck_apfs -q -y {EXPECTED_DEVICES['XR26-System']}", timeout=1200)
    return result
