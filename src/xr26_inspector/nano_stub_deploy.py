"""Stage the source-built V53 Nano framework shims in physical Preboot.

The caller mounts Preboot at /mnt11. This module verifies a matching XR,
the expected mount, signed arm64e sources and their disk TrustCache entries.
It never boots a device, mounts a volume or changes a system image.
"""
from __future__ import annotations

import hashlib
import re
import subprocess
from pathlib import Path

from .role_apply import verify_identity
from .system_deploy import _layout, parse_mounts
from .trustcache import missing_cdhashes

from .layout import PREBOOT_DEVICE, XR26_EXPECTED_DEVICES, XR26_MOUNTS

PREBOOT_MOUNT = XR26_MOUNTS["XR26-AppOS"]
BASE = PREBOOT_MOUNT + "/Cryptexes/OS/System/Library/PrivateFrameworks"
NAMES = ("BridgeReporting", "NanoBackup")
# Exact files produced by the older source builder with -Wl,-no_uuid. dyld
# sees these files but refuses to load them, blocking NanoRegistry at launch.
LEGACY_NO_UUID_SHA256 = {
    "BridgeReporting": "3567ee11deffa5f79f253df255edafc0af274abdf894f0da10c99b80396f7273",
    "NanoBackup": "98aa3c7d950ef7c4685ec99acae086e8fc0e48b330e56c162f4ac029e347a6c5",
}


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sources(stubs: dict[str, Path], tc_bin: Path) -> dict[str, tuple[bytes, str]]:
    if set(stubs) != set(NAMES):
        raise ValueError(f"Expected exactly the two reviewed Nano stubs: {NAMES}")
    if not tc_bin.is_file() or tc_bin.is_symlink():
        raise FileNotFoundError(f"Disk TrustCache is missing: {tc_bin}")
    result = {}
    for name in NAMES:
        path = Path(stubs[name])
        if not path.is_file() or path.is_symlink() or path.name != name:
            raise FileNotFoundError(f"Signed Nano stub is missing: {path}")
        subprocess.run(["codesign", "--verify", "--strict", str(path)],
                       check=True, capture_output=True)
        details = subprocess.check_output(
            ["codesign", "-dvvv", str(path)], stderr=subprocess.STDOUT, text=True)
        identifier = re.search(r"(?m)^Identifier=([^\r\n]+)$", details)
        if not identifier or identifier.group(1) != f"org.xr26.compat.{name}":
            raise ValueError(f"Nano stub signing identifier differs: {path}")
        arch = subprocess.check_output(["lipo", "-archs", str(path)], text=True).split()
        if arch != ["arm64e"]:
            raise ValueError(f"Nano stub is not arm64e: {path}")
        install_name = f"/System/Library/PrivateFrameworks/{name}.framework/{name}"
        reported = subprocess.check_output(["otool", "-D", str(path)], text=True).splitlines()
        if len(reported) < 2 or reported[1].strip() != install_name:
            raise ValueError(f"Nano stub install name differs: {path}")
        load_commands = subprocess.check_output(["otool", "-l", str(path)], text=True)
        if len(re.findall(r"(?m)^\s*cmd LC_UUID\s*$", load_commands)) != 1:
            raise ValueError(f"Nano stub is missing its required LC_UUID: {path}")
        data = path.read_bytes()
        result[name] = data, _sha256(data)
    absent = missing_cdhashes(tc_bin, stubs)
    if absent:
        raise ValueError(f"Disk TrustCache lacks Nano stub CDHashes: {absent}")
    return result


def _live_preboot(remote, expected_ecid: int) -> None:
    verify_identity(remote, expected_ecid)
    volumes, _ = _layout(remote)
    if volumes.get("Preboot") != PREBOOT_DEVICE or volumes.get("XR26-System") != XR26_EXPECTED_DEVICES["XR26-System"]:
        raise ValueError("Native Preboot or XR26-System is not at the reviewed device node")
    internal = [(source, target, flags) for source, target, flags in
                parse_mounts(remote.run("/sbin/mount")) if source.startswith("/dev/disk1s")]
    if (len(internal) != 1 or internal[0][:2] != (PREBOOT_DEVICE, PREBOOT_MOUNT)
            or {"ro", "read-only"} & internal[0][2]):
        raise ValueError("Preboot must be the sole internal volume, mounted writable at /mnt11")
    remote.run(
        "for p in /mnt11 /mnt11/Cryptexes /mnt11/Cryptexes/OS "
        "/mnt11/Cryptexes/OS/System /mnt11/Cryptexes/OS/System/Library "
        f"{BASE}; do [ -d \"$p\" ] && [ ! -L \"$p\" ] || exit 1; done")


def _kind(remote, path: str) -> str:
    result = remote.run(
        f"if [ -L {path} ]; then echo LINK; "
        f"elif [ -f {path} ]; then echo FILE; "
        f"elif [ -d {path} ]; then echo DIR; else echo ABSENT; fi").strip()
    if result not in {"LINK", "FILE", "DIR", "ABSENT"}:
        raise ValueError(f"Cannot inspect device path: {path}")
    return result


def _read(remote, path: str) -> bytes:
    return remote.run_bytes(f"/bin/cat {path}", timeout=120)


def _metadata(remote, parent: str, name: str, kind: str, *,
              size: int | None = None, execute: bool) -> bool:
    size_field = f" size={size}" if size is not None else ""
    spec = (". type=dir\n"
            f"  {name} type={kind} uid=0 gid=0 mode=0755{size_field}\n"
            "..\n").encode()
    command = f'/usr/sbin/mtree -e -p {parent} || [ "$?" -eq 2 ]'
    changed = bool(remote.run(command, spec).strip())
    if changed and execute:
        remote.run(f"/usr/sbin/mtree -U -e -p {parent} >/dev/null", spec)
        if remote.run(command, spec).strip():
            raise ValueError(f"Nano framework metadata differs after repair: {parent}/{name}")
    return changed


def stage(remote, expected_ecid: int, stubs: dict[str, Path],
          tc_bin: Path, *, execute: bool = False) -> dict:
    """Stage only the two reviewed executables; reuse matching installed bytes.

    An interrupted upload can resume from its exact staging file. Unknown
    existing framework bytes are preserved and stop the operation.
    """
    sources = _sources(stubs, tc_bin)
    _live_preboot(remote, expected_ecid)
    planned = []
    for name in NAMES:
        framework = f"{BASE}/{name}.framework"
        target = framework + "/" + name
        staging = target + ".xr26-staging"
        backup = target + ".xr26-no-uuid"
        directory_kind = _kind(remote, framework)
        if directory_kind not in {"ABSENT", "DIR"}:
            raise ValueError(f"Nano framework path is not a directory: {framework}")
        target_kind = _kind(remote, target)
        staging_kind = _kind(remote, staging)
        backup_kind = _kind(remote, backup)
        if (target_kind not in {"ABSENT", "FILE"} or staging_kind not in {"ABSENT", "FILE"}
                or backup_kind not in {"ABSENT", "FILE"}):
            raise ValueError(f"Nano framework path is symlinked or has unexpected type: {target}")
        data, expected = sources[name]
        target_hash = _sha256(_read(remote, target)) if target_kind == "FILE" else None
        if target_hash not in (None, expected, LEGACY_NO_UUID_SHA256[name]):
            raise ValueError(f"Existing Nano framework differs; preserved: {target}")
        if backup_kind == "FILE" and _sha256(_read(remote, backup)) != LEGACY_NO_UUID_SHA256[name]:
            raise ValueError(f"Existing Nano framework backup differs; preserved: {backup}")
        if staging_kind == "FILE" and _sha256(_read(remote, staging)) != expected:
            raise ValueError(f"Unknown Nano framework staging file preserved: {staging}")
        planned.append((name, framework, target, staging, data, expected, directory_kind,
                        target_kind, staging_kind, target_hash, backup, backup_kind))
    result = {"target_ecid": f"{expected_ecid:016X}", "target_device": PREBOOT_DEVICE,
              "files_written": [], "files_reused": [], "metadata_repaired": [],
              "device_write_performed": False, "dry_run": not execute}
    if not execute:
        result["files_missing"] = [item[0] for item in planned if item[7] == "ABSENT"]
        return result
    for (name, framework, target, staging, data, expected, _, target_kind,
         staging_kind, target_hash, backup, backup_kind) in planned:
        if _kind(remote, framework) == "ABSENT":
            remote.run(f"/bin/mkdir -p {framework}")
        if _kind(remote, framework) != "DIR":
            raise ValueError(f"Nano framework directory changed: {framework}")
        if _metadata(remote, BASE, name + ".framework", "dir", execute=True):
            result["metadata_repaired"].append(name + ".framework")
            result["device_write_performed"] = True
        if target_hash == expected:
            result["files_reused"].append(name)
        else:
            if staging_kind == "ABSENT":
                remote.run(f"/bin/cat > {staging}", data, timeout=120)
            if _sha256(_read(remote, staging)) != expected:
                raise ValueError(f"Nano stub staging readback differs: {staging}")
            _metadata(remote, framework, name + ".xr26-staging", "file",
                      size=len(data), execute=True)
            if target_hash == LEGACY_NO_UUID_SHA256[name] and backup_kind == "ABSENT":
                if _sha256(_read(remote, target)) != target_hash:
                    raise ValueError(f"Legacy Nano framework changed before backup: {target}")
                remote.run(f"/bin/mv {target} {backup}")
                result["files_written"].append(name + ".xr26-no-uuid")
            if _kind(remote, target) != "ABSENT":
                raise ValueError(f"Nano framework target appeared before rename: {target}")
            remote.run(f"/bin/mv {staging} {target}")
            result["files_written"].append(name)
            result["device_write_performed"] = True
        if _kind(remote, target) != "FILE" or _sha256(_read(remote, target)) != expected:
            raise ValueError(f"Nano framework readback differs: {target}")
        if _metadata(remote, framework, name, "file", size=len(data), execute=True):
            result["metadata_repaired"].append(name)
            result["device_write_performed"] = True
    return result
