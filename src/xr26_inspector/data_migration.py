"""Install the generic 23A355 DataMigrator marker on an existing XR26-Data volume.

The marker is generated from public plist fields. No ticket, activation state,
hardware identifier, or device-derived file is bundled with this module.
"""
from __future__ import annotations

import hashlib
import plistlib
import re

from .apfs_container import ContainerReader
from .apfs_role import inspect_block
from .role_apply import verify_identity
from .system_deploy import _layout, parse_mounts

from .layout import XR26_MOUNTS

DATA_DEVICE = "/dev/disk1s12"
DATA_MOUNT = XR26_MOUNTS["XR26-SysOS"]
PREFERENCES = DATA_MOUNT + "/mobile/Library/Preferences"
MARKER = PREFERENCES + "/com.apple.migration.plist"
PRODUCT_BUILD = "23A355"
REVIEWED_SHA256 = "3b9d9b2720d49a6dde95c33e2378557c2bc59d0d38a1d3a73f575612eec22080"


def marker_bytes() -> bytes:
    """Recreate the reviewed V19 asset exactly using the Python standard library."""
    value = {"DMUserDataDisposition": {"EraseIsRapidReturnToService": False,
                                       "SyntheticDidUpgrade": False,
                                       "buildVersion": PRODUCT_BUILD},
             "LastSystemVersion": PRODUCT_BUILD}
    data = plistlib.dumps(value, fmt=plistlib.FMT_BINARY, sort_keys=True)
    if hashlib.sha256(data).hexdigest() != REVIEWED_SHA256:
        raise ValueError("The generated iOS 26 migration marker differs from the reviewed bytes")
    return data


def _data_role(remote, known_record: dict | None) -> tuple[dict, str]:
    """Reread both saved Data superblocks, or use fresh APFS discovery."""
    if isinstance(known_record, dict) and set(known_record) >= {"Data", "XR26-Data"}:
        prior = (known_record["Data"], known_record["XR26-Data"])
        if all(isinstance(item, dict) and item.get("slot") == slot and item.get("name") == name
               and isinstance(item.get("physical_block"), int) and item["physical_block"] >= 0
               and isinstance(item.get("sha256"), str)
               and re.fullmatch(r"[0-9a-f]{64}", item["sha256"])
               for item, slot, name in zip(prior, (2, 12), ("Data", "XR26-Data"))):
            try:
                current = [inspect_block(remote.read_block(item["physical_block"])) for item in prior]
                if all(now["sha256"] == item["sha256"] for now, item in zip(current, prior)):
                    native, xr26 = current
                    if ((native["name"], native["role"], native["unencrypted"]) == ("Data", 0, False)
                            and (xr26["name"], xr26["role"], xr26["unencrypted"]) ==
                            ("XR26-Data", 0x40, True)):
                        return {**prior[1], **xr26}, "saved_two_block_readback"
            except (OSError, RuntimeError, ValueError):
                # APFS may relocate a superblock after subsequent writes.
                pass
    records = ContainerReader(remote.read_block).volumes()
    named = {record.get("name"): record for record in records}
    if (len(named) != len(records) or not {"Data", "XR26-Data"}.issubset(named)
            or (named["Data"].get("slot"), named["Data"].get("role"),
                named["Data"].get("unencrypted")) != (2, 0, False)
            or [record.get("name") for record in records if record.get("role") == 0x40] != ["XR26-Data"]):
        raise ValueError("APFS Data roles are not in the verified post-swap state")
    return named["XR26-Data"], "live_apfs_scan"


def _spec(size: int) -> bytes:
    return (". type=dir uid=501 gid=501 mode=0755\n"
            f"  com.apple.migration.plist type=file uid=501 gid=501 mode=0600 size={size}\n"
            "..\n").encode()


def stage(remote, expected_ecid: int, *, execute: bool = False,
          known_record: dict | None = None) -> dict:
    """Check target identity/role, then write only when the marker is absent.

    ``known_record`` should be the ``blocks`` mapping from a prior verified
    ``live-role-plan/data-role-live-plan.json``. It saves a full APFS scan when
    both physical superblocks are still current; otherwise the scan is fresh.
    """
    payload = marker_bytes()
    verify_identity(remote, expected_ecid)
    volumes, _ = _layout(remote)
    if volumes.get("Data") != "/dev/disk1s2" or volumes.get("XR26-Data") != DATA_DEVICE:
        raise ValueError("XR26-Data is not at the expected disk1s12 slot")
    role, role_source = _data_role(remote, known_record)
    if (role.get("slot"), role.get("name"), role.get("role"), role.get("unencrypted")) != (
            12, "XR26-Data", 0x40, True):
        raise ValueError("XR26-Data is not the sole expected unencrypted Data-role volume")
    expected_hash = hashlib.sha256(payload).hexdigest()
    result = {"device_ecid_verified": True, "target_device": DATA_DEVICE,
              "apfs_role_verified": True, "apfs_role_source": role_source,
              "path": "/mobile/Library/Preferences/com.apple.migration.plist",
              "bytes": len(payload), "sha256": expected_hash,
              "device_write_performed": False, "reused": False, "dry_run": not execute}
    if not execute:
        return result

    mounts = parse_mounts(remote.run("/sbin/mount"))
    if any(source.startswith("/dev/disk1s") or target == DATA_MOUNT for source, target, _ in mounts):
        raise ValueError("An internal APFS volume or /mnt10 is already mounted")
    remote.run(f"[ -d {DATA_MOUNT} ]")
    remote.run(f"/sbin/mount_apfs {DATA_DEVICE} {DATA_MOUNT}", timeout=120)
    try:
        # A user-controlled symlink along this path must not redirect a root
        # write to another location on the mounted Data volume.
        for part in (DATA_MOUNT + "/mobile", DATA_MOUNT + "/mobile/Library", PREFERENCES):
            if remote.run(f"[ -L {part} ] && echo LINK || echo CLEAR").strip() != "CLEAR":
                raise ValueError(f"Migration marker parent is a symlink: {part}")
        status = remote.run(f"if [ -L {MARKER} ]; then echo LINK; "
                            f"elif [ -f {MARKER} ]; then echo PRESENT; else echo ABSENT; fi").strip()
        if status == "LINK":
            raise ValueError("Existing migration marker is a symlink")
        if status not in ("PRESENT", "ABSENT"):
            raise ValueError(f"Cannot inspect the migration marker: {status}")
        if status == "PRESENT":
            existing = remote.run_bytes(f"/bin/cat {MARKER}")
            if hashlib.sha256(existing).hexdigest() != expected_hash:
                raise ValueError("Existing migration marker differs from the reviewed 23A355 value; preserved")
            result["reused"] = True
        else:
            remote.run(f"/bin/mkdir -p {PREFERENCES}")
            remote.run(f"/bin/cat > {MARKER}", payload)
            result["device_write_performed"] = True

        spec = _spec(len(payload))
        # mtree exits 2 for ordinary metadata differences. Preserve that diff
        # output while rejecting other failures, then let -U repair it.
        check = f'/usr/sbin/mtree -e -p {PREFERENCES} || [ "$?" -eq 2 ]'
        before = remote.run(check, spec).strip()
        if before:
            remote.run(f"/usr/sbin/mtree -U -e -p {PREFERENCES} >/dev/null", spec)
            result["device_write_performed"] = True
        if remote.run(check, spec).strip():
            raise ValueError("Migration marker ownership, mode or size does not match")
        readback = remote.run_bytes(f"/bin/cat {MARKER}")
        if hashlib.sha256(readback).hexdigest() != expected_hash:
            raise ValueError("Migration marker readback SHA-256 mismatch")
        result["readback_verified"] = True
        result["metadata_verified"] = True
    finally:
        remote.run(f"/usr/local/bin/xr26_fastcopy --umount {DATA_MOUNT}", timeout=120)
        remote.run(f"/sbin/fsck_apfs -q -y {DATA_DEVICE}", timeout=1200)
    return result
