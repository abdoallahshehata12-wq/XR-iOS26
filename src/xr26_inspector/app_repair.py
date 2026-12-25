"""Restore official staged iPhone apps on an installed XR26 system.

This module never distributes app binaries. The host reads the selected,
mounted phone OS image and generates an mtree SHA-256 specification. The
maintenance ramdisk copies its matching Data staging tree to XR26-System.
Registration is a separate step after normal boot.
"""
from __future__ import annotations

import hashlib
import os
import plistlib
import re
import subprocess
from pathlib import Path

from .image_provenance import verify_mounted_phone_os
from .role_apply import verify_identity
from .system_deploy import _layout, parse_mounts
from .trustcache import missing_cdhashes
from .layout import XR26_DATA_DEVICE, XR26_EXPECTED_DEVICES, XR26_MOUNTS

STAGED = Path("private/var/staged_system_apps")
SOURCE = f"{XR26_MOUNTS['XR26-SysOS']}/staged_system_apps"
TARGET = f"{XR26_MOUNTS['XR26-System']}/Applications"
UICACHE_FILES = {
    "uicache": (f"{XR26_MOUNTS['XR26-SysOS']}/jb/usr/bin/uicache", "0755"),
    "libiosexec.1.dylib": (f"{XR26_MOUNTS['XR26-SysOS']}/jb/usr/lib/libiosexec.1.dylib", "0644"),
    "libintl.8.dylib": (f"{XR26_MOUNTS['XR26-SysOS']}/jb/usr/lib/libintl.8.dylib", "0644"),
}
REGISTRATION_SCRIPT = Path(__file__).with_name("device") / "xr26_appregister.sh"
REGISTRATION_TARGET = f"{XR26_MOUNTS['XR26-SysOS']}/private/var/root/xr26-appregister.sh"


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _provenance(root: Path, ipsw: Path, prior: dict | None) -> dict:
    if prior is None:
        return verify_mounted_phone_os(root, ipsw)
    if (prior.get("manifest_sha384_verified") is not True
            or prior.get("component") != "OS"
            or prior.get("mount_root") != str(root)
            or prior.get("ipsw") != str(ipsw)
            or not re.fullmatch(r"[0-9a-f]{96}", prior.get("image_sha384", ""))):
        raise ValueError("Saved phone OS provenance differs")
    image = Path(prior.get("image", "/nonexistent")).resolve(strict=True)
    mounted = plistlib.loads(subprocess.check_output(["hdiutil", "info", "-plist"]))
    matches = [Path(item["image-path"]).resolve(strict=True)
               for item in mounted.get("images", [])
               for volume in item.get("system-entities", [])
               if volume.get("mount-point") and Path(volume["mount-point"]).resolve() == root]
    if matches != [image] or not image.is_file():
        raise ValueError("Mounted phone OS image differs from verified source")
    return prior


def prepare_source(mounted_phone_os: Path, phone_ipsw: Path, *,
                   provenance: dict | None = None, app_count: int = 42) -> dict:
    """Build a verified app plan; this only reads the mounted official image."""
    root = Path(mounted_phone_os).resolve(strict=True)
    ipsw = Path(phone_ipsw).resolve(strict=True)
    verified = _provenance(root, ipsw, provenance)
    source = root / STAGED
    if not source.is_dir() or source.is_symlink():
        raise FileNotFoundError(source)
    names = sorted(path.name for path in source.iterdir() if path.name.endswith(".app"))
    if len(names) != app_count or len(set(names)) != len(names):
        raise ValueError(f"Official staged app count differs: {len(names)}")
    files = 0
    size = 0
    for name in names:
        app = source / name
        if not app.is_dir() or app.is_symlink() or not (app / "Info.plist").is_file():
            raise ValueError(f"Official staged app is incomplete: {app}")
        for directory, dirs, entries in os.walk(app, followlinks=False):
            for entry in dirs + entries:
                path = Path(directory) / entry
                if path.is_symlink():
                    raise ValueError(f"Official staged app contains a symlink: {path}")
                if path.is_file():
                    files += 1
                    size += path.stat().st_size
    generated = subprocess.check_output([
        "/usr/sbin/mtree", "-c", "-p", str(source),
        "-k", "type,mode,sha256digest,link"])
    spec = b"/set uid=0 gid=0\n" + generated
    if spec.count(b"sha256digest=") != files:
        raise ValueError("App mtree file count differs from official source")
    return {"source": str(source), "app_names": tuple(names), "app_count": len(names),
            "file_count": files, "bytes": size, "mtree": spec,
            "mtree_sha256": _digest(spec), "provenance": verified}


def _mount(remote, point: str, device: str) -> None:
    found = [(source, flags) for source, target, flags in
             parse_mounts(remote.run("/sbin/mount")) if target == point]
    if len(found) != 1 or found[0][0] != device or {"ro", "read-only"} & found[0][1]:
        raise ValueError(f"Expected writable {device} at {point}")


def _diff(remote, path: str, spec: bytes) -> str:
    return remote.run(f'/usr/sbin/mtree -e -p {path} || [ "$?" -eq 2 ]',
                      spec, timeout=3600)


def _safe_differences(text: str, *, allow_missing: bool) -> bool:
    """Permit missing files and metadata drift, never different bytes/types."""
    for line in text.splitlines():
        row = line.strip()
        if not row:
            continue
        if (row.endswith(" changed")
                or row.startswith(("user expected", "gid expected",
                                   "permissions expected", "vwalk failed:",
                                   "rval returned a non-zero rval:"))):
            continue
        if allow_missing and row.endswith(" missing"):
            continue
        return False
    return True


def stage_apps(remote, ecid: int, plan: dict, *, execute: bool = False) -> dict:
    """Copy official staged apps between two already mounted XR26 volumes."""
    spec = plan.get("mtree")
    names = plan.get("app_names")
    if (not isinstance(spec, bytes) or _digest(spec) != plan.get("mtree_sha256")
            or not isinstance(names, tuple) or len(names) != plan.get("app_count")
            or any(not re.fullmatch(r"[A-Za-z0-9_.-]+\.app", name) for name in names)):
        raise ValueError("Official staged app plan is incomplete or changed")
    verify_identity(remote, ecid)
    volumes, _ = _layout(remote)
    if volumes.get("XR26-System") != XR26_EXPECTED_DEVICES["XR26-System"] or volumes.get("XR26-Data") != XR26_DATA_DEVICE:
        raise ValueError("XR26 app repair volume layout differs")
    _mount(remote, XR26_MOUNTS["XR26-System"], XR26_EXPECTED_DEVICES["XR26-System"])
    _mount(remote, XR26_MOUNTS["XR26-SysOS"], XR26_DATA_DEVICE)
    remote.run(f"[ -d {SOURCE} ] && [ ! -L {SOURCE} ] && "
               f"[ -d {TARGET} ] && [ ! -L {TARGET} ]")
    source_diff = _diff(remote, SOURCE, spec)
    if not _safe_differences(source_diff, allow_missing=False):
        raise ValueError("Device staged apps differ from the official phone OS")
    target_diff = _diff(remote, TARGET, spec)
    if not _safe_differences(target_diff, allow_missing=True):
        raise ValueError("Existing target app content conflicts with the official phone OS")
    result = {"ecid_verified": True, "app_count": len(names),
              "file_count": plan["file_count"], "bytes": plan["bytes"],
              "dry_run": not execute, "device_write_performed": False}
    if not execute or not target_diff:
        return {**result, "reused": not bool(target_diff)}
    copied = remote.run(f"/usr/local/bin/xr26_fastcopy --sync-tree {SOURCE} {TARGET}",
                        timeout=7200)
    if not re.search(r"\berrors=0\b", copied):
        raise ValueError("XR26 app copy did not report zero errors")
    remote.run(f"/usr/sbin/mtree -U -e -p {TARGET} >/dev/null", spec, timeout=3600)
    if _diff(remote, TARGET, spec).strip():
        raise ValueError("Installed apps differ from official phone OS after repair")
    return {**result, "copy_result": copied.strip()[-240:],
            "device_write_performed": True, "reused": False}


def stage_uicache(remote, ecid: int, binaries: dict[str, Path], tc_bin: Path,
                  *, execute: bool = False) -> dict:
    """Stage only user-supplied generic registration tools already in disk TC."""
    if set(binaries) != set(UICACHE_FILES) or not tc_bin.is_file() or tc_bin.is_symlink():
        raise ValueError("Supply signed uicache, libiosexec, libintl and disk TrustCache")
    for name, path in binaries.items():
        if not path.is_file() or path.is_symlink() or path.name != name:
            raise FileNotFoundError(path)
        subprocess.run(["codesign", "--verify", "--strict", str(path)],
                       check=True, capture_output=True)
    absent = missing_cdhashes(tc_bin, binaries)
    if absent:
        raise ValueError(f"Disk TrustCache lacks registration tools: {absent}")
    verify_identity(remote, ecid)
    volumes, _ = _layout(remote)
    if volumes.get("XR26-Data") != XR26_DATA_DEVICE:
        raise ValueError("XR26-Data layout differs from the app repair plan")
    _mount(remote, XR26_MOUNTS["XR26-SysOS"], XR26_DATA_DEVICE)
    checked = []
    for name, path in binaries.items():
        target, mode = UICACHE_FILES[name]
        prefixes = ["/" + "/".join(Path(target).parts[1:index])
                    for index in range(3, len(Path(target).parts) + 1)]
        remote.run("for p in " + " ".join(prefixes) +
                   '; do [ ! -L "$p" ] || exit 1; done')
        kind = remote.run(f"if [ -L {target} ]; then echo LINK; "
                          f"elif [ -f {target} ]; then echo FILE; else echo ABSENT; fi").strip()
        if kind not in {"FILE", "ABSENT"}:
            raise ValueError(f"Registration tool path is unsafe: {target}")
        data = path.read_bytes()
        if kind == "FILE" and remote.run_bytes(f"/bin/cat {target}") != data:
            raise ValueError(f"Existing registration tool differs; preserved: {target}")
        checked.append((name, target, mode, data, kind))
    if not execute:
        return {"ecid_verified": True, "files_missing": [n for n, _, _, _, k in checked
                if k == "ABSENT"], "device_write_performed": False, "dry_run": True}
    written = []
    for name, target, mode, data, kind in checked:
        parent = str(Path(target).parent)
        remote.run(f"/bin/mkdir -p {parent}")
        remote.run(f"[ -d {parent} ] && [ ! -L {parent} ]")
        if kind == "ABSENT":
            remote.run(f"/bin/cat > {target}", data, timeout=120)
            written.append(name)
        spec = (". type=dir uid=0 gid=0 mode=0755\n"
                f"  {name} type=file uid=0 gid=0 mode={mode} size={len(data)}\n"
                "..\n").encode()
        remote.run(f"/usr/sbin/mtree -U -e -p {parent} >/dev/null", spec)
        if _diff(remote, parent, spec).strip() or remote.run_bytes(f"/bin/cat {target}") != data:
            raise ValueError(f"Registration tool readback differs: {target}")
    return {"ecid_verified": True, "files_written": written,
            "device_write_performed": bool(written), "dry_run": False}


def stage_registration_script(remote, ecid: int, *, execute: bool = False) -> dict:
    """Install the launchd-context wrapper used for app registration.

    The wrapper is interpreted by the stock `/bin/sh`, so it needs no extra
    TrustCache entry.  It is kept on Data and writes a short result log for
    post-boot diagnosis.
    """
    if not REGISTRATION_SCRIPT.is_file() or REGISTRATION_SCRIPT.is_symlink():
        raise FileNotFoundError(REGISTRATION_SCRIPT)
    data = REGISTRATION_SCRIPT.read_bytes()
    if not data.startswith(b"#!/bin/sh\n"):
        raise ValueError("Registration wrapper must use the stock /bin/sh")
    verify_identity(remote, ecid)
    volumes, _ = _layout(remote)
    if volumes.get("XR26-Data") != XR26_DATA_DEVICE:
        raise ValueError("XR26-Data layout differs from the app repair plan")
    _mount(remote, XR26_MOUNTS["XR26-SysOS"], XR26_DATA_DEVICE)
    parent = str(Path(REGISTRATION_TARGET).parent)
    remote.run(f"[ -d {parent} ] && [ ! -L {parent} ]")
    kind = remote.run(f"if [ -L {REGISTRATION_TARGET} ]; then echo LINK; "
                      f"elif [ -f {REGISTRATION_TARGET} ]; then echo FILE; else echo ABSENT; fi").strip()
    if kind == "LINK":
        raise ValueError("Registration wrapper target is a symlink")
    if kind == "FILE" and remote.run_bytes(f"/bin/cat {REGISTRATION_TARGET}") != data:
        raise ValueError("Existing registration wrapper differs; preserved")
    if not execute:
        return {"ecid_verified": True, "missing": kind == "ABSENT",
                "device_write_performed": False, "dry_run": True}
    if kind == "ABSENT":
        remote.run(f"/bin/cat > {REGISTRATION_TARGET}", data, timeout=120)
    spec = (". type=dir uid=0 gid=0 mode=0755\n"
            f"xr26-appregister.sh type=file uid=0 gid=0 mode=0644 size={len(data)}\n"
            "..\n").encode()
    remote.run(f"/usr/sbin/mtree -U -e -p {parent} >/dev/null", spec)
    if _diff(remote, parent, spec).strip() or remote.run_bytes(f"/bin/cat {REGISTRATION_TARGET}") != data:
        raise ValueError("Registration wrapper readback differs")
    return {"ecid_verified": True, "missing": kind == "ABSENT",
            "device_write_performed": kind == "ABSENT", "dry_run": False}
