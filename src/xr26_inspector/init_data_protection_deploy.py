"""Temporarily replace the stock ``init_data_protection -> seputil`` link.

The caller mounts XR26-System. We verify that the original is precisely a
relative link to the reviewed stock ``seputil``, keep a verified link backup,
then atomically rename a signed stub over the link. Restoration recreates the
same relative link. This module never changes APFS roles or boots the device.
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
PARENT = MOUNT + "/usr/libexec"
TARGET = PARENT + "/init_data_protection"
BACKUP = TARGET + ".orig"
SEPUTIL = PARENT + "/seputil"
STAGING = TARGET + ".xr26-staging"
LINK_STAGING = TARGET + ".xr26-link-staging"
STOCK_SHA256 = "384fb6c2e49f1a9a793c17aa96026572b084859971091769419afc537cc88683"
IDENTIFIER = "com.apple.seputil"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _source(stub: Path, tc_bin: Path) -> tuple[bytes, str]:
    if not stub.is_file() or stub.is_symlink():
        raise FileNotFoundError(f"Signed data-protection stub is missing: {stub}")
    if not tc_bin.is_file() or tc_bin.is_symlink():
        raise FileNotFoundError(f"Disk TrustCache is missing: {tc_bin}")
    subprocess.run(["codesign", "--verify", "--strict", str(stub)],
                   check=True, capture_output=True)
    details = subprocess.run(["codesign", "-d", "--verbose=4", str(stub)],
                             check=True, capture_output=True)
    if f"Identifier={IDENTIFIER}".encode() not in details.stderr:
        raise ValueError("Signed data-protection stub has the wrong identifier")
    if missing_cdhashes(tc_bin, {"init_data_protection": stub}):
        raise ValueError("Disk TrustCache lacks the signed data-protection stub")
    data = stub.read_bytes()
    digest = _sha256(data)
    if digest == STOCK_SHA256:
        raise ValueError("The supplied data-protection stub equals the stock executable")
    return data, digest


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
    remote.run(f"for p in {MOUNT}/usr {PARENT} {SEPUTIL} {STAGING}; do "
               '[ ! -L "$p" ] || exit 1; done')
    remote.run(f"[ -d {PARENT} ]")


def _kind(remote, target: str) -> str:
    observed = remote.run(f"if [ -L {target} ]; then echo LINK; "
                          f"elif [ -f {target} ]; then echo FILE; else echo ABSENT; fi").strip()
    if observed not in ("LINK", "FILE", "ABSENT"):
        raise ValueError(f"Cannot inspect on-device data-protection path: {target}")
    return observed


def _bytes(remote, target: str) -> bytes:
    return remote.run_bytes(f"/bin/cat {target}", timeout=120)


def _link_verified(remote, target: str) -> None:
    if _kind(remote, target) != "LINK":
        raise ValueError(f"Expected a stock seputil symlink: {target}")
    name = Path(target).name
    spec = (". type=dir\n"
            f"  {name} type=link link=seputil\n"
            "..\n").encode()
    check = f'/usr/sbin/mtree -e -p {PARENT} || [ "$?" -eq 2 ]'
    if remote.run(check, spec).strip():
        raise ValueError(f"Stock data-protection link does not point exactly to seputil: {target}")


def _regular_metadata(remote, target: str, size: int) -> bool:
    name = Path(target).name
    spec = (". type=dir\n"
            f"  {name} type=file uid=0 gid=0 mode=0755 size={size}\n"
            "..\n").encode()
    check = f'/usr/sbin/mtree -e -p {PARENT} || [ "$?" -eq 2 ]'
    changed = bool(remote.run(check, spec).strip())
    if changed:
        remote.run(f"/usr/sbin/mtree -U -e -p {PARENT} >/dev/null", spec)
    if remote.run(check, spec).strip():
        raise ValueError(f"On-device data-protection metadata differs: {target}")
    return changed


def _stage_stub(remote, data: bytes, expected_hash: str) -> None:
    """Write and check a regular staging file, then replace the verified link."""
    if _kind(remote, STAGING) == "FILE":
        if _sha256(_bytes(remote, STAGING)) != expected_hash:
            raise ValueError(f"Unknown interrupted staging file preserved: {STAGING}")
    elif _kind(remote, STAGING) != "ABSENT":
        raise ValueError(f"Unexpected staging file type: {STAGING}")
    else:
        remote.run(f"/bin/cat > {STAGING}", data, timeout=120)
    if _sha256(_bytes(remote, STAGING)) != expected_hash:
        raise ValueError(f"Staged data-protection readback differs: {STAGING}")
    _regular_metadata(remote, STAGING, len(data))
    _link_verified(remote, TARGET)
    remote.run(f"/bin/mv {STAGING} {TARGET}")
    if _kind(remote, TARGET) != "FILE" or _sha256(_bytes(remote, TARGET)) != expected_hash:
        raise ValueError(f"Data-protection stub readback differs after rename: {TARGET}")
    _regular_metadata(remote, TARGET, len(data))


def _stock_seputil(remote) -> None:
    if _kind(remote, SEPUTIL) != "FILE" or _sha256(_bytes(remote, SEPUTIL)) != STOCK_SHA256:
        raise ValueError("Installed seputil is not the reviewed regular stock executable")


def _backup_link(remote) -> bool:
    state = _kind(remote, BACKUP)
    if state == "ABSENT":
        _link_verified(remote, TARGET)
        remote.run(f"/bin/ln -s seputil {BACKUP}")
        _link_verified(remote, BACKUP)
        return True
    _link_verified(remote, BACKUP)
    return False


def stage(remote, expected_ecid: int, stub: Path, tc_bin: Path) -> dict:
    """Stage the signed stub, preserving unknown or inconsistent device state."""
    stub_bytes, stub_hash = _source(stub, tc_bin)
    _live_system(remote, expected_ecid)
    _stock_seputil(remote)
    target_kind = _kind(remote, TARGET)
    if target_kind == "LINK":
        _link_verified(remote, TARGET)
        if _sha256(_bytes(remote, TARGET)) != STOCK_SHA256:
            raise ValueError("Stock data-protection link resolves to unexpected bytes")
    elif target_kind == "FILE":
        if _sha256(_bytes(remote, TARGET)) != stub_hash:
            raise ValueError("Installed data-protection executable is unknown; preserved")
        if _kind(remote, BACKUP) != "LINK":
            raise ValueError("Installed stub has no verified stock link backup")
    else:
        raise FileNotFoundError(f"Installed data-protection link is missing: {TARGET}")
    if _kind(remote, BACKUP) != "ABSENT":
        _link_verified(remote, BACKUP)
        if _sha256(_bytes(remote, BACKUP)) != STOCK_SHA256:
            raise ValueError("Existing stock link backup resolves to unexpected bytes")
    writes = []
    if _backup_link(remote):
        writes.append("usr/libexec/init_data_protection.orig")
    metadata_fixed = False
    if target_kind == "LINK":
        _stage_stub(remote, stub_bytes, stub_hash)
        writes.append("usr/libexec/init_data_protection")
    else:
        metadata_fixed |= _regular_metadata(remote, TARGET, len(stub_bytes))
    return {"ready": True, "target_ecid": f"{expected_ecid:016X}",
            "stock_sha256": STOCK_SHA256, "stub_sha256": stub_hash,
            "backup_verified": True, "files_written": writes,
            "device_write_performed": bool(writes) or metadata_fixed}


def restore_stock(remote, expected_ecid: int, stub_sha256: str) -> dict:
    """Restore only the reviewed stock executable from its verified backup."""
    if not isinstance(stub_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", stub_sha256) or stub_sha256 == STOCK_SHA256:
        raise ValueError("Expected stub SHA-256 is invalid")
    _live_system(remote, expected_ecid)
    _stock_seputil(remote)
    _link_verified(remote, BACKUP)
    if _sha256(_bytes(remote, BACKUP)) != STOCK_SHA256:
        raise ValueError("Existing stock link backup resolves to unexpected bytes")
    target_kind = _kind(remote, TARGET)
    if target_kind == "LINK":
        _link_verified(remote, TARGET)
    elif target_kind == "FILE":
        if _sha256(_bytes(remote, TARGET)) != stub_sha256:
            raise ValueError("Installed data-protection executable is unknown; preserved")
    else:
        raise FileNotFoundError(f"Installed data-protection target is missing: {TARGET}")
    changed = False
    if target_kind == "FILE":
        if _kind(remote, LINK_STAGING) == "ABSENT":
            remote.run(f"/bin/ln -s seputil {LINK_STAGING}")
        _link_verified(remote, LINK_STAGING)
        remote.run(f"/bin/mv {LINK_STAGING} {TARGET}")
        _link_verified(remote, TARGET)
        if _sha256(_bytes(remote, TARGET)) != STOCK_SHA256:
            raise ValueError("Restored data-protection link resolves to unexpected bytes")
        changed = True
    return {"ready": True, "target_ecid": f"{expected_ecid:016X}",
            "stock_sha256": STOCK_SHA256, "stock_restored": True,
            "device_write_performed": changed}
