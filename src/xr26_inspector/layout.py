"""Canonical APFS volume and ramdisk mountpoint definitions."""
from __future__ import annotations

NATIVE_SYSTEM_DEVICE = "/dev/disk1s1"
NATIVE_DATA_DEVICE = "/dev/disk1s2"
PREBOOT_DEVICE = "/dev/disk1s6"

NATIVE_SYSTEM_MOUNT = "/mnt1"
NATIVE_DATA_MOUNT = "/mnt2"
PREBOOT_MOUNT = "/mnt11"
IMAGE_SCRATCH_MOUNT = "/mnt_img"

XR26_MOUNTS = {
    "XR26-System": "/mnt9",
    "XR26-SysOS": "/mnt10",
    "XR26-AppOS": "/mnt11",
}

XR26_DATA_DEVICE = "/dev/disk1s12"

XR26_EXPECTED_DEVICES = {
    "XR26-System": "/dev/disk1s9",
    "XR26-SysOS": "/dev/disk1s10",
    "XR26-AppOS": "/dev/disk1s11",
}

RESERVED_MOUNTS = {
    NATIVE_SYSTEM_MOUNT,
    NATIVE_DATA_MOUNT,
    PREBOOT_MOUNT,
    IMAGE_SCRATCH_MOUNT,
    *XR26_MOUNTS.values(),
}


def find_mount_collisions(mounts: dict[str, str]) -> list[tuple[str, str]]:
    """Return (mountpoint, device) pairs where a reserved mount holds an unexpected device."""
    expected_by_mount = {
        NATIVE_SYSTEM_MOUNT: NATIVE_SYSTEM_DEVICE,
        NATIVE_DATA_MOUNT: NATIVE_DATA_DEVICE,
        PREBOOT_MOUNT: PREBOOT_DEVICE,
        **{mount: XR26_EXPECTED_DEVICES[name] for name, mount in XR26_MOUNTS.items()},
    }
    collisions: list[tuple[str, str]] = []
    for mount, device in mounts.items():
        if mount == IMAGE_SCRATCH_MOUNT:
            continue
        expected = expected_by_mount.get(mount)
        if expected is not None and device != expected:
            collisions.append((mount, device))
    return collisions
