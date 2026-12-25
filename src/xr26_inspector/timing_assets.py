"""Stage the reviewed XR touch timing data from the official 23A355 phone OS."""
from __future__ import annotations

import hashlib
import json
import plistlib
from pathlib import Path

from .image_provenance import verify_mounted_phone_os
from .role_apply import verify_identity
from .system_deploy import _layout, parse_mounts
from .layout import XR26_EXPECTED_DEVICES, XR26_MOUNTS

PREFIX = "System/Library/EventTimingProfiles"
SOURCES = {
    "N841.Touch.plist": ("N104.Touch.plist", 165,
        "b331a01f14d77b8254f67dd10faeb839ea4769f52ff4a7ec3da2a1e893c5329b"),
    "N841.Default.plist": ("N104.Default.plist", 42,
        "9261ecceda608ef174256e5fdc774c1e6e3dcf533409c1bc393d490d01c713f1"),
}


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def stage_source(phone_root: Path, phone_ipsw: Path, output_dir: Path,
                 *, provenance: dict | None = None) -> dict:
    """Copy only two plist data files; all paths/hashes are fixed to 23A355."""
    root = phone_root.resolve(strict=True)
    ipsw = phone_ipsw.resolve(strict=True)
    if provenance is None:
        provenance = verify_mounted_phone_os(root, ipsw)
    elif (provenance.get("manifest_sha384_verified") is not True
          or provenance.get("mount_root") != str(root)
          or provenance.get("ipsw") != str(ipsw)
          or provenance.get("component") != "OS"):
        raise ValueError("Mounted phone OS provenance does not match the selected IPSW")

    records = []
    for target, (source_name, expected_size, expected_hash) in SOURCES.items():
        source = root / PREFIX / source_name
        if not source.is_file() or source.is_symlink():
            raise FileNotFoundError(f"Official phone timing data is missing: {source}")
        data = source.read_bytes()
        if len(data) != expected_size or _sha(data) != expected_hash or not data.startswith(b"bplist00"):
            raise ValueError(f"Official 23A355 timing data differs from the reviewed source: {source}")
        if not isinstance(plistlib.loads(data), dict):
            raise ValueError(f"Timing profile is not a plist dictionary: {source}")
        destination = output_dir / PREFIX / target
        destination.parent.mkdir(parents=True, exist_ok=True)
        if destination.is_symlink():
            raise ValueError(f"Staged timing destination is a symlink: {destination}")
        if not destination.is_file() or _sha(destination.read_bytes()) != expected_hash:
            temporary = destination.with_name(destination.name + ".building")
            try:
                temporary.write_bytes(data)
                temporary.replace(destination)
            finally:
                temporary.unlink(missing_ok=True)
        destination.chmod(0o644)
        records.append([f"{PREFIX}/{target}", expected_size, expected_hash])
    manifest = {"files": records, "image_provenance": provenance,
                "source_model": "N104", "target_model": "N841", "pure_data_only": True}
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return {"count": len(records), "bytes": sum(record[1] for record in records),
            "output_dir": str(output_dir), "manifest": manifest}


def _payloads(stage_dir: Path) -> dict[str, bytes]:
    manifest = json.loads((stage_dir / "manifest.json").read_text())
    expected = {f"{PREFIX}/{name}": (size, sha) for name, (_, size, sha) in SOURCES.items()}
    records = manifest.get("files")
    if (manifest.get("pure_data_only") is not True or not isinstance(records, list)
            or len(records) != len(expected) or any(not isinstance(item, list) or len(item) != 3
                                                     for item in records)
            or {item[0]: (item[1], item[2]) for item in records} != expected):
        raise ValueError("Timing profile manifest is incomplete or changed")
    result = {}
    for rel, (size, sha) in expected.items():
        path = stage_dir / rel
        if not path.is_file() or path.is_symlink():
            raise FileNotFoundError(path)
        data = path.read_bytes()
        if len(data) != size or _sha(data) != sha:
            raise ValueError(f"Staged timing profile differs: {path}")
        result[rel] = data
    return result


def deploy(remote, expected_ecid: int, stage_dir: Path) -> dict:
    """Write the two profiles to an already mounted writable XR26-System."""
    payloads = _payloads(stage_dir)
    verify_identity(remote, expected_ecid)
    volumes, _ = _layout(remote)
    if volumes.get("XR26-System") != XR26_EXPECTED_DEVICES["XR26-System"]:
        raise ValueError(f"XR26-System is not at {XR26_EXPECTED_DEVICES['XR26-System']}")
    mounted = [(source, flags) for source, target, flags in parse_mounts(remote.run("/sbin/mount"))
               if target == XR26_MOUNTS["XR26-System"]]
    if len(mounted) != 1 or mounted[0][0] != XR26_EXPECTED_DEVICES["XR26-System"] or {"read-only", "ro"} & mounted[0][1]:
        raise ValueError(f"XR26-System must be mounted writable at {XR26_MOUNTS['XR26-System']}")
    base = XR26_MOUNTS["XR26-System"] + "/" + PREFIX
    sys_mnt = XR26_MOUNTS["XR26-System"]
    remote.run(f"for p in {sys_mnt}/System {sys_mnt}/System/Library " + base + "; do "
               "[ -d \"$p\" ] && [ ! -L \"$p\" ] || exit 1; done")
    writes = []
    for rel, data in payloads.items():
        target = XR26_MOUNTS["XR26-System"] + "/" + rel
        remote.run(f"[ ! -L {target} ]")
        status = remote.run(f"[ -f {target} ] && echo PRESENT || echo ABSENT").strip()
        if status not in {"PRESENT", "ABSENT"}:
            raise ValueError(f"Cannot inspect timing profile: {target}")
        if status == "PRESENT":
            if _sha(remote.run_bytes(f"/bin/cat {target}")) != _sha(data):
                raise ValueError(f"Existing N841 timing profile differs; preserved: {target}")
        else:
            remote.run(f"/bin/cat > {target}", data)
            writes.append(rel)
        spec = (". type=dir\n"
                f"  {Path(target).name} type=file uid=0 gid=0 mode=0644 size={len(data)}\n"
                "..\n").encode()
        remote.run(f"/usr/sbin/mtree -U -e -p {base} >/dev/null", spec)
        if remote.run(f"/usr/sbin/mtree -e -p {base}", spec).strip():
            raise ValueError(f"Timing profile metadata differs: {target}")
        if _sha(remote.run_bytes(f"/bin/cat {target}")) != _sha(data):
            raise ValueError(f"Timing profile readback differs: {target}")
    return {"device_ecid_verified": True, "files_written": writes,
            "files_verified": sorted(payloads), "pure_data_only": True}
