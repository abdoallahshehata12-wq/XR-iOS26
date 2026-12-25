"""Temporarily stage a signed first-boot mount wrapper on XR26-System.

The caller mounts the volume.  This module replaces only the already-installed
XR26 mount wrapper, retaining a byte-verified copy for restoration.  It does
not mount volumes, change APFS roles, obtain tickets, or reboot the device.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path

from .role_apply import verify_identity
from .system_deploy import _layout, parse_mounts
from .trustcache import missing_cdhashes

from .layout import XR26_EXPECTED_DEVICES, XR26_MOUNTS

DEVICE = XR26_EXPECTED_DEVICES["XR26-System"]
MOUNT = XR26_MOUNTS["XR26-System"]
PARENT = MOUNT + "/sbin"
TARGET = PARENT + "/mount"
BACKUP = TARGET + ".xr26-normal"
STOCK = TARGET + ".orig"
BACKUP_STAGE = BACKUP + ".xr26-staging"
TARGET_STAGE = TARGET + ".xr26-staging"
RESTORE_STAGE = TARGET + ".xr26-restore-staging"
IDENTIFIER = "com.apple.mount"


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _signed(path: Path) -> tuple[bytes, str]:
    if not path.is_file() or path.is_symlink():
        raise FileNotFoundError(f"Signed mount executable is missing: {path}")
    subprocess.run(["codesign", "--verify", "--strict", str(path)],
                   check=True, capture_output=True)
    details = subprocess.run(["codesign", "-d", "--verbose=4", str(path)],
                             check=True, capture_output=True)
    identifier = re.search(rb"(?m)^Identifier=([^\r\n]+)$", details.stderr)
    if not identifier or identifier[1].decode() != IDENTIFIER:
        raise ValueError(f"Mount executable has the wrong signing identifier: {path}")
    data = path.read_bytes()
    return data, _digest(data)


def _sources(bootstrap_mount: Path, normal_mount: Path,
             tc_bin: Path, expected_normal_sha256: str) -> tuple[bytes, str, bytes, str]:
    if not tc_bin.is_file() or tc_bin.is_symlink():
        raise FileNotFoundError(f"Disk TrustCache is missing: {tc_bin}")
    bootstrap, bootstrap_hash = _signed(bootstrap_mount)
    normal, normal_hash = _signed(normal_mount)
    if normal_hash != expected_normal_sha256:
        raise ValueError("Local normal mount wrapper differs from the reviewed build record")
    if bootstrap_hash == normal_hash:
        raise ValueError("First-boot and normal mount wrappers are identical")
    missing = missing_cdhashes(tc_bin, {"mount_bootstrap": bootstrap_mount,
                                   "mount_normal": normal_mount})
    if missing:
        raise ValueError(f"Disk TrustCache lacks signed mount wrappers: {missing}")
    return bootstrap, bootstrap_hash, normal, normal_hash


def _live_system(remote, expected_ecid: int) -> None:
    verify_identity(remote, expected_ecid)
    volumes, _ = _layout(remote)
    if volumes.get("XR26-System") != DEVICE:
        raise ValueError("XR26-System is not at the expected disk1s9 node")
    internal = [(source, target, flags) for source, target, flags in
                parse_mounts(remote.run("/sbin/mount")) if source.startswith("/dev/disk1s")]
    if (len(internal) != 1 or internal[0][:2] != (DEVICE, MOUNT)
            or {"ro", "read-only"} & internal[0][2]):
        raise ValueError("XR26-System must be the sole internal volume, mounted writable at /mnt9")
    remote.run(f"for p in {PARENT} {TARGET} {BACKUP} {STOCK} "
               f"{BACKUP_STAGE} {TARGET_STAGE} {RESTORE_STAGE}; do "
               '[ ! -L "$p" ] || exit 1; done')
    remote.run(f"[ -d {PARENT} ] && [ -f {STOCK} ]")


def _present(remote, path: str) -> bool:
    value = remote.run(f"[ -f {path} ] && echo YES || echo NO").strip()
    if value not in ("YES", "NO"):
        raise ValueError(f"Cannot inspect on-device mount executable: {path}")
    return value == "YES"


def _read(remote, path: str) -> bytes:
    return remote.run_bytes(f"/bin/cat {path}", timeout=120)


def _metadata(remote, path: str, size: int) -> bool:
    name = Path(path).name
    spec = (". type=dir\n"
            f"  {name} type=file uid=0 gid=0 mode=0755 size={size}\n"
            "..\n").encode()
    check = f'/usr/sbin/mtree -e -p {PARENT} || [ "$?" -eq 2 ]'
    changed = bool(remote.run(check, spec).strip())
    if changed:
        remote.run(f"/usr/sbin/mtree -U -e -p {PARENT} >/dev/null", spec)
    if remote.run(check, spec).strip():
        raise ValueError(f"On-device mount metadata differs: {path}")
    return changed


def _atomic_replace(remote, path: str, stage_path: str,
                    payload: bytes, expected_hash: str,
                    *, expected_before: str | None) -> None:
    if _present(remote, stage_path):
        if _digest(_read(remote, stage_path)) != expected_hash:
            raise ValueError(f"Unknown interrupted mount staging file preserved: {stage_path}")
    else:
        remote.run(f"/bin/cat > {stage_path}", payload, timeout=120)
    if _digest(_read(remote, stage_path)) != expected_hash:
        raise ValueError(f"Mount staging readback differs: {stage_path}")
    _metadata(remote, stage_path, len(payload))
    remote.run(f"[ ! -L {path} ]")
    if expected_before is None:
        if _present(remote, path):
            raise ValueError(f"Mount target appeared before rename; preserved: {path}")
    elif not _present(remote, path) or _digest(_read(remote, path)) != expected_before:
        raise ValueError(f"Mount target changed before rename; preserved: {path}")
    remote.run(f"/bin/mv {stage_path} {path}")
    if _digest(_read(remote, path)) != expected_hash:
        raise ValueError(f"Mount readback differs after rename: {path}")
    _metadata(remote, path, len(payload))


def stage(remote, expected_ecid: int, bootstrap_mount: Path,
          normal_mount: Path, tc_bin: Path,
          *, expected_normal_sha256: str) -> dict:
    """Install the signed first-boot wrapper after preserving the normal one."""
    bootstrap, bootstrap_hash, normal, normal_hash = _sources(
        bootstrap_mount, normal_mount, tc_bin, expected_normal_sha256)
    _live_system(remote, expected_ecid)
    if not _present(remote, TARGET):
        raise FileNotFoundError(f"Installed XR26 mount wrapper is missing: {TARGET}")
    current_hash = _digest(_read(remote, TARGET))
    if current_hash not in (normal_hash, bootstrap_hash):
        raise ValueError("Installed XR26 mount wrapper differs from both reviewed binaries; preserved")
    has_backup = _present(remote, BACKUP)
    if has_backup:
        if _digest(_read(remote, BACKUP)) != normal_hash:
            raise ValueError("Existing normal mount backup differs from the reviewed binary; preserved")
    elif current_hash == bootstrap_hash:
        raise ValueError("First-boot mount wrapper is installed without a verified normal backup")

    writes: list[str] = []
    metadata_fixed = False
    if not has_backup:
        _atomic_replace(remote, BACKUP, BACKUP_STAGE, normal, normal_hash,
                        expected_before=None)
        writes.append("sbin/mount.xr26-normal")
    else:
        metadata_fixed |= _metadata(remote, BACKUP, len(normal))
    if current_hash == normal_hash:
        _atomic_replace(remote, TARGET, TARGET_STAGE, bootstrap, bootstrap_hash,
                        expected_before=normal_hash)
        writes.append("sbin/mount")
    else:
        metadata_fixed |= _metadata(remote, TARGET, len(bootstrap))
    return {"ready": True, "target_ecid": f"{expected_ecid:016X}",
            "normal_sha256": normal_hash, "bootstrap_sha256": bootstrap_hash,
            "backup_verified": True, "files_written": writes,
            "device_write_performed": bool(writes) or metadata_fixed}


def restore_normal(remote, expected_ecid: int, normal_mount: Path,
                   bootstrap_sha256: str, *, expected_normal_sha256: str) -> dict:
    """Restore the verified normal wrapper, retaining its backup for audit."""
    if (not isinstance(bootstrap_sha256, str)
            or not re.fullmatch(r"[0-9a-f]{64}", bootstrap_sha256)):
        raise ValueError("First-boot mount SHA-256 is invalid")
    normal, normal_hash = _signed(normal_mount)
    if normal_hash != expected_normal_sha256:
        raise ValueError("Local normal mount wrapper differs from the reviewed build record")
    if bootstrap_sha256 == normal_hash:
        raise ValueError("First-boot mount hash equals the normal wrapper")
    _live_system(remote, expected_ecid)
    if not _present(remote, TARGET) or not _present(remote, BACKUP):
        raise FileNotFoundError("Mount wrapper or verified normal backup is missing")
    if _digest(_read(remote, BACKUP)) != normal_hash:
        raise ValueError("Normal mount backup differs from the reviewed source; preserved")
    current_hash = _digest(_read(remote, TARGET))
    if current_hash not in (bootstrap_sha256, normal_hash):
        raise ValueError("Installed mount wrapper is unknown; preserved")
    changed = False
    if current_hash == bootstrap_sha256:
        _atomic_replace(remote, TARGET, RESTORE_STAGE, normal, normal_hash,
                        expected_before=bootstrap_sha256)
        changed = True
    metadata_fixed = _metadata(remote, BACKUP, len(normal))
    metadata_fixed |= _metadata(remote, TARGET, len(normal))
    return {"ready": True, "target_ecid": f"{expected_ecid:016X}",
            "normal_sha256": normal_hash, "normal_restored": True,
            "device_write_performed": changed or metadata_fixed}
