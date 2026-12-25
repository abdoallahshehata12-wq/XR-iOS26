"""Reconcile the two launchd disable lists for the reviewed camera-on profile.

Only the V56 Face ID/PassKit service decisions and three camera decisions are
managed here. Other launchd settings are retained from the live XR26-Data.
"""
from __future__ import annotations

import hashlib
import json
import os
import plistlib
from pathlib import Path

from .role_apply import verify_identity
from .system_deploy import _layout, parse_mounts

from .layout import XR26_MOUNTS

DATA_DEVICE = "/dev/disk1s12"
DATA_MOUNT = XR26_MOUNTS["XR26-SysOS"]
DIRECTORY = DATA_MOUNT + "/db/com.apple.xpc.launchd"
FILES = ("disabled.plist", "disabled.501.plist")
CAMERA_SERVICES = ("com.apple.applecamerad", "com.apple.cameracaptured",
                   "com.apple.dietapplecamerad")
DISABLED_SERVICES = ("com.apple.biometrickitd.pearl", "com.apple.passd")


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _status(remote, path: str) -> str:
    result = remote.run(f"if [ -L {path} ]; then echo LINK; "
                        f"elif [ -f {path} ]; then echo PRESENT; else echo ABSENT; fi").strip()
    if result not in {"LINK", "PRESENT", "ABSENT"}:
        raise ValueError(f"Cannot determine launchd state file status: {path}")
    if result == "LINK":
        raise ValueError(f"Launchd state file is a symlink: {path}")
    return result


def _planned(raw: bytes | None) -> tuple[dict, bytes, list[str]]:
    if raw is None:
        original = {}
        format = plistlib.FMT_XML
    else:
        original = plistlib.loads(raw)
        if not isinstance(original, dict) or any(not isinstance(key, str) for key in original):
            raise ValueError("Launchd disabled.plist is not a string-keyed dictionary")
        format = plistlib.FMT_BINARY if raw.startswith(b"bplist00") else plistlib.FMT_XML
    updated = dict(original)
    changed = []
    for service in CAMERA_SERVICES:
        if service in updated:
            updated.pop(service)
            changed.append(service + " removed")
    for service in DISABLED_SERVICES:
        if updated.get(service) is not True:
            updated[service] = True
            changed.append(service + " disabled")
    data = plistlib.dumps(updated, fmt=format, sort_keys=True)
    return updated, data, changed


def _save_backup(path: Path, before: bytes | None, after: bytes) -> None:
    """Retain the first observed state and allow an interrupted repair to resume."""
    if path.exists() and path.is_symlink():
        raise ValueError(f"Launchd backup is a symlink: {path}")
    missing = path.with_name(path.name + ".absent")
    if missing.exists() and missing.is_symlink():
        raise ValueError(f"Launchd absence record is a symlink: {missing}")
    if before is None:
        if path.exists():
            raise ValueError(f"An existing launchd backup conflicts with an absent source: {path}")
        if not missing.exists():
            with missing.open("xb") as stream:
                stream.flush()
                os.fsync(stream.fileno())
            missing.chmod(0o600)
        return
    if missing.exists():
        if before != after:
            raise ValueError(f"Previously absent launchd file changed unexpectedly: {path}")
        return
    if path.exists():
        old = path.read_bytes()
        if old != before and before != after:
            raise ValueError(f"Launchd source changed since its private backup: {path}")
        return
    with path.open("xb") as stream:
        stream.write(before)
        stream.flush()
        os.fsync(stream.fileno())
    path.chmod(0o600)


def _spec(name: str, size: int | None = None) -> bytes:
    suffix = f" size={size}" if size is not None else ""
    return (". type=dir\n"
            f"  {name} type=file uid=0 gid=0 mode=0644 flags=none{suffix}\n"
            "..\n").encode()


def reconcile(remote, expected_ecid: int, backup_dir: Path, *, execute: bool = False) -> dict:
    """Safely apply the reviewed V56 service choices to an already mounted Data.

    The caller owns the writable /mnt10 mount and its cleanup. Both originals
    are read and backed up before the first device file is changed.
    """
    verify_identity(remote, expected_ecid)
    volumes, _ = _layout(remote)
    if volumes.get("XR26-Data") != DATA_DEVICE:
        raise ValueError("XR26-Data is not at the expected disk1s12 node")
    mounts = [(source, flags) for source, mount, flags in parse_mounts(remote.run("/sbin/mount"))
              if mount == DATA_MOUNT]
    if len(mounts) != 1 or mounts[0][0] != DATA_DEVICE or (execute and {"ro", "read-only"} & mounts[0][1]):
        raise ValueError("XR26-Data must be mounted at /mnt10, writable for changes")
    remote.run(f"[ -d {DIRECTORY} ] && [ ! -L {DIRECTORY} ]")

    originals: dict[str, bytes | None] = {}
    plans = {}
    for name in FILES:
        target = DIRECTORY + "/" + name
        raw = remote.run_bytes(f"/bin/cat {target}") if _status(remote, target) == "PRESENT" else None
        updated, encoded, changes = _planned(raw)
        originals[name] = raw
        plans[name] = {"path": target, "new_bytes": encoded, "desired": updated,
                       "changes": changes, "changed": bool(changes) or raw is None,
                       "before_sha256": _sha(raw) if raw is not None else None,
                       "after_sha256": _sha(encoded)}

    result = {"target_ecid": f"{expected_ecid:016X}", "target_device": DATA_DEVICE,
              "device_write_performed": False, "dry_run": not execute,
              "files": {name: {key: value for key, value in plan.items()
                               if key not in {"new_bytes", "desired"}}
                        for name, plan in plans.items()}}
    if not execute or not any(plan["changed"] for plan in plans.values()):
        return result

    if backup_dir.exists() and backup_dir.is_symlink():
        raise ValueError(f"Private launchd backup directory is a symlink: {backup_dir}")
    backup_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    backup_dir.chmod(0o700)
    for name, plan in plans.items():
        if plan["changed"]:
            _save_backup(backup_dir / (name + ".before"), originals[name], plan["new_bytes"])

    for name, plan in plans.items():
        if not plan["changed"]:
            continue
        target = plan["path"]
        original = originals[name]
        if original is not None:
            # Clear uchg only for this file. The V56 scripts use mtree -U for
            # this exact metadata transition before replacing the plist bytes.
            remote.run(f"/usr/sbin/mtree -U -e -p {DIRECTORY} >/dev/null", _spec(name))
        remote.run(f"/bin/cat > {target}", plan["new_bytes"])
        remote.run(f"/usr/sbin/mtree -U -e -p {DIRECTORY} >/dev/null",
                   _spec(name, len(plan["new_bytes"])))
        readback = remote.run_bytes(f"/bin/cat {target}")
        if _sha(readback) != plan["after_sha256"] or plistlib.loads(readback) != plan["desired"]:
            raise ValueError(f"Launchd disable-list readback differs: {name}")
        result["device_write_performed"] = True
    return result
