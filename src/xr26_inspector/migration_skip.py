"""Historical SpringBoard migration marker trial, not exposed as a CLI step.

The existing reviewed V50 DataMigrator marker must be byte-exact. This stage
adds only the generic SpringBoard version marker observed after the historical
V51 migration skip. A live trial wrote and read back the marker, but the next
boot still showed the migration progress bar. It does not edit activation
records or user sessions.
"""
from __future__ import annotations

import hashlib
import plistlib
import re

from . import data_migration
from .role_apply import verify_identity
from .system_deploy import _layout, parse_mounts
from .layout import XR26_MOUNTS

DATA_DEVICE = data_migration.DATA_DEVICE
DATA_MOUNT = data_migration.DATA_MOUNT
PREFERENCES = data_migration.PREFERENCES
V50_MARKER = data_migration.MARKER
SPRINGBOARD_MARKER = PREFERENCES + "/com.apple.springboard.datamigrator.plist"
STAGING = SPRINGBOARD_MARKER + ".xr26-staging"
SPRINGBOARD_SHA256 = "9ad472d02d2bb5d5407cfba4b541f64469054b9c51e13b7fa3c4a74b8bcd1d04"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def marker_bytes() -> bytes:
    """Recreate the reviewed generic V51 SpringBoard marker exactly."""
    payload = plistlib.dumps(
        {"lastBuildVersion": data_migration.PRODUCT_BUILD},
        fmt=plistlib.FMT_BINARY, sort_keys=True,
    )
    if _sha256(payload) != SPRINGBOARD_SHA256:
        raise ValueError("SpringBoard migration marker differs from the reviewed V51 bytes")
    return payload


def _status(remote, path: str) -> str:
    result = remote.run(
        f"if [ -L {path} ]; then echo LINK; "
        f"elif [ -f {path} ]; then echo FILE; "
        "else echo ABSENT; fi"
    ).strip()
    if result not in {"LINK", "FILE", "ABSENT"}:
        raise ValueError(f"Cannot inspect migration marker path: {path}")
    if result == "LINK":
        raise ValueError(f"Migration marker path is a symlink: {path}")
    return result


def _spec(name: str, size: int) -> bytes:
    return (". type=dir\n"
            f"  {name} type=file uid=501 gid=501 mode=0600 size={size}\n"
            "..\n").encode()


def _metadata(remote, name: str, size: int, *, repair: bool) -> bool:
    spec = _spec(name, size)
    command = f'/usr/sbin/mtree -e -p {PREFERENCES} || [ "$?" -eq 2 ]'
    different = bool(remote.run(command, spec).strip())
    if different and repair:
        remote.run(f"/usr/sbin/mtree -U -e -p {PREFERENCES} >/dev/null", spec)
        if remote.run(command, spec).strip():
            raise ValueError(f"Migration marker metadata differs after repair: {name}")
    return different


def stage(remote, expected_ecid: int, *, execute: bool = False,
          known_record: dict | None = None) -> dict:
    """Add the marker only when the reviewed V50 marker is already installed.

    The marker merely records the selected build version. The live trial did
    not avoid the migration screen. This function asserts only file state.
    """
    payload = marker_bytes()
    verify_identity(remote, expected_ecid)
    volumes, _ = _layout(remote)
    if volumes.get("Data") != "/dev/disk1s2" or volumes.get("XR26-Data") != DATA_DEVICE:
        raise ValueError("XR26-Data is not at the reviewed disk1s12 node")
    role, role_source = data_migration._data_role(remote, known_record)
    if (role.get("slot"), role.get("name"), role.get("role"),
            role.get("unencrypted")) != (12, "XR26-Data", 0x40, True):
        raise ValueError("XR26-Data is not the sole unencrypted Data-role volume")
    result = {
        "target_ecid": f"{expected_ecid:016X}",
        "target_device": DATA_DEVICE,
        "apfs_role_verified": True,
        "apfs_role_source": role_source,
        "v50_marker_sha256": data_migration.REVIEWED_SHA256,
        "path": "/mobile/Library/Preferences/com.apple.springboard.datamigrator.plist",
        "bytes": len(payload),
        "sha256": SPRINGBOARD_SHA256,
        "device_write_performed": False,
        "reused": False,
        "dry_run": not execute,
        "desktop_verified": False,
    }
    if not execute:
        return result

    mounts = parse_mounts(remote.run("/sbin/mount"))
    if any(source.startswith("/dev/disk1s") or target == DATA_MOUNT
           for source, target, _ in mounts):
        raise ValueError(f"An internal APFS volume or {XR26_MOUNTS['XR26-SysOS']} is already mounted")
    remote.run(f"[ -d {DATA_MOUNT} ] && [ ! -L {DATA_MOUNT} ]")
    remote.run(f"/sbin/mount_apfs {DATA_DEVICE} {DATA_MOUNT}", timeout=120)
    try:
        for parent in (DATA_MOUNT + "/mobile", DATA_MOUNT + "/mobile/Library",
                       PREFERENCES):
            remote.run(f"[ -d {parent} ] && [ ! -L {parent} ]")
        if _status(remote, V50_MARKER) != "FILE":
            raise ValueError("Reviewed V50 migration marker is missing")
        v50 = remote.run_bytes(f"/bin/cat {V50_MARKER}", timeout=120)
        if _sha256(v50) != data_migration.REVIEWED_SHA256:
            raise ValueError("Existing V50 migration marker differs; preserved")
        if _metadata(remote, "com.apple.migration.plist", len(v50), repair=False):
            raise ValueError("Existing V50 migration marker metadata differs; preserved")

        current = _status(remote, SPRINGBOARD_MARKER)
        staged = _status(remote, STAGING)
        if current == "FILE":
            if _sha256(remote.run_bytes(f"/bin/cat {SPRINGBOARD_MARKER}")) != SPRINGBOARD_SHA256:
                raise ValueError("Existing SpringBoard migration marker differs; preserved")
            if staged != "ABSENT":
                raise ValueError("Unexpected SpringBoard marker staging file preserved")
            result["reused"] = True
        else:
            if staged == "FILE":
                if _sha256(remote.run_bytes(f"/bin/cat {STAGING}")) != SPRINGBOARD_SHA256:
                    raise ValueError("Unknown SpringBoard marker staging file preserved")
            else:
                remote.run(f"/bin/cat > {STAGING}", payload, timeout=120)
            if _sha256(remote.run_bytes(f"/bin/cat {STAGING}")) != SPRINGBOARD_SHA256:
                raise ValueError("Staged SpringBoard marker readback differs")
            _metadata(remote, "com.apple.springboard.datamigrator.plist.xr26-staging",
                      len(payload), repair=True)
            if _status(remote, SPRINGBOARD_MARKER) != "ABSENT":
                raise ValueError("SpringBoard marker appeared before rename")
            remote.run(f"/bin/mv {STAGING} {SPRINGBOARD_MARKER}")
            result["device_write_performed"] = True

        if _sha256(remote.run_bytes(f"/bin/cat {SPRINGBOARD_MARKER}")) != SPRINGBOARD_SHA256:
            raise ValueError("SpringBoard migration marker readback differs")
        if _metadata(remote, "com.apple.springboard.datamigrator.plist",
                     len(payload), repair=True):
            result["device_write_performed"] = True
        result["readback_verified"] = True
        result["metadata_verified"] = True
    finally:
        remote.run(f"/usr/local/bin/xr26_fastcopy --umount {DATA_MOUNT}", timeout=120)
        remote.run(f"/sbin/fsck_apfs -q -y {DATA_DEVICE}", timeout=1200)
    return result
