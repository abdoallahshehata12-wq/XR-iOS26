"""Back up and restore the same XR's activation-related Data files.

The source files are read from the native iOS 18 Data volume before XR26
volume population. A local, ECID-bound private backup is retained and restored
to XR26-Data before the first iOS 26 boot. No activation material is bundled.
"""
from __future__ import annotations

import hashlib
import json
import os
import plistlib
import re
import shlex
import shutil
import tempfile
from pathlib import Path

from .config import TARGETS
from . import system_deploy
from .role_apply import verify_identity

from .layout import (
    NATIVE_DATA_DEVICE,
    NATIVE_DATA_MOUNT,
    NATIVE_SYSTEM_DEVICE,
    NATIVE_SYSTEM_MOUNT,
    XR26_MOUNTS,
)

FORMAT_VERSION = 1
TARGET_DATA_MOUNT = XR26_MOUNTS["XR26-SysOS"]  # currently /mnt10; verify before s12 use
TARGET_DATA_DEVICE = "/dev/disk1s12"
SYSTEM_VERSION_PATH = NATIVE_SYSTEM_MOUNT + "/System/Library/CoreServices/SystemVersion.plist"
SYSTEM_DIR_SUFFIX = "/Library/internal"
FILE_NAMES = (
    "activation_record.plist",
    "mobileactivationd_data_ark.plist",
    "com.apple.commcenter.device_specific_nobackup.plist",
    "com.apple.purplebuddy.plist",
    "IC-Info.sisv",
)
FIXED_RELATIVE_PATHS = {
    "com.apple.commcenter.device_specific_nobackup.plist":
        "wireless/Library/Preferences/com.apple.commcenter.device_specific_nobackup.plist",
    "com.apple.purplebuddy.plist":
        "mobile/Library/Preferences/com.apple.purplebuddy.plist",
    "IC-Info.sisv": "mobile/Library/FairPlay/iTunes_Control/iTunes/IC-Info.sisv",
}
MAX_FILE_BYTES = 64 * 1024 * 1024


def _q(value: str | Path) -> str:
    return shlex.quote(str(value))


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def backup_directory(work_root: Path, ecid: int) -> Path:
    if not isinstance(ecid, int) or not 0 < ecid < 2**64:
        raise ValueError("Activation backup requires a valid XR ECID")
    return Path(work_root) / "private" / "activation-records" / f"{ecid:016X}"


def _mkdir_private(path: Path) -> None:
    path = Path(path)
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        if current.is_symlink():
            raise ValueError(f"Private activation backup path contains a symlink: {current}")
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if not path.is_dir() or path.is_symlink():
        raise ValueError(f"Private activation backup path is unsafe: {path}")
    path.chmod(0o700)


def _write_private(path: Path, data: bytes) -> None:
    path = Path(path)
    if path.exists() and path.is_symlink():
        raise ValueError(f"Private activation backup file is a symlink: {path}")
    fd, temporary = tempfile.mkstemp(prefix="." + path.name + ".", dir=path.parent)
    temp_path = Path(temporary)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temp_path, path)
        path.chmod(0o600)
    finally:
        temp_path.unlink(missing_ok=True)


def _kind(remote, path: str) -> str:
    result = remote.run(
        f"if [ -L {_q(path)} ]; then echo LINK; "
        f"elif [ -f {_q(path)} ]; then echo FILE; else echo ABSENT; fi"
    ).strip()
    if result not in {"LINK", "FILE", "ABSENT"}:
        raise ValueError(f"Cannot inspect activation path: {path}")
    return result


def _assert_no_symlink_chain(remote, mount: str, path: str) -> None:
    if not path.startswith(mount.rstrip("/") + "/"):
        raise ValueError(f"Activation path escapes its mounted Data volume: {path}")
    relative = path[len(mount.rstrip("/")) + 1:]
    current = mount.rstrip("/")
    for part in relative.split("/"):
        current += "/" + part
        result = remote.run(
            f"if [ -L {_q(current)} ]; then echo LINK; else echo SAFE; fi"
        ).strip()
        if result != "SAFE":
            raise ValueError(f"Activation path contains a symlink: {current}")


def _system_uuid(remote, mount: str) -> str:
    command = (
        "set -- " + _q(mount + "/containers/Data/System") +
        "/*/Library/internal; "
        "[ \"$#\" -eq 1 ] && [ -d \"$1\" ] && [ ! -L \"$1\" ] || exit 71; "
        "printf '%s\\n' \"$1\""
    )
    try:
        output = remote.run(command).strip()
    except RuntimeError as exc:
        raise ValueError(f"Could not identify exactly one active Data System UUID under {mount}") from exc
    prefix = mount.rstrip("/") + "/containers/Data/System/"
    if not output.startswith(prefix) or not output.endswith(SYSTEM_DIR_SUFFIX):
        raise ValueError(f"Could not identify the active Data System UUID under {mount}")
    uuid = output[len(prefix):-len(SYSTEM_DIR_SUFFIX)]
    if not re.fullmatch(r"[0-9A-Fa-f-]{36}", uuid):
        raise ValueError(f"Invalid Data System UUID: {uuid}")
    return uuid


def _mtree_entry(remote, path: str) -> dict:
    parent = str(Path(path).parent)
    name = Path(path).name
    output = remote.run(
        f"/usr/sbin/mtree -c -k type,uid,gid,mode,size,flags -p {_q(parent)}"
    )
    found = []
    for line in output.splitlines():
        fields = line.strip().split()
        if not fields:
            continue
        entry_name = fields[0]
        if entry_name.startswith("./"):
            entry_name = entry_name[2:]
        if entry_name != name:
            continue
        attrs = {key: value for token in fields[1:] if "=" in token
                 for key, value in (token.split("=", 1),)}
        found.append(attrs)
    if len(found) != 1:
        raise ValueError(f"Could not read unique mtree metadata for {path}")
    attrs = found[0]
    if attrs.get("type") != "file":
        raise ValueError(f"Activation path is not a regular file: {path}")
    try:
        uid = int(attrs["uid"])
        gid = int(attrs["gid"])
        size = int(attrs["size"])
    except (KeyError, ValueError) as exc:
        raise ValueError(f"Activation file metadata is incomplete: {path}") from exc
    mode = attrs.get("mode", "")
    if uid < 0 or gid < 0 or size < 0 or not re.fullmatch(r"[0-7]{3,4}", mode):
        raise ValueError(f"Activation file metadata is invalid: {path}")
    return {"uid": uid, "gid": gid, "mode": mode,
            "size": size, "source_flags": attrs.get("flags", "none")}


def _source_paths(remote, uuid: str) -> dict[str, str]:
    active = f"{NATIVE_DATA_MOUNT}/containers/Data/System/{uuid}"
    result = {
        "activation_record.plist": active + "/Library/activation_records/activation_record.plist",
        "mobileactivationd_data_ark.plist": active + "/Library/internal/data_ark.plist",
        **{name: NATIVE_DATA_MOUNT + "/" + relative
           for name, relative in FIXED_RELATIVE_PATHS.items()},
    }
    for name, path in result.items():
        _assert_no_symlink_chain(remote, NATIVE_DATA_MOUNT, path)
        if _kind(remote, path) != "FILE":
            raise FileNotFoundError(f"Required same-device iOS 18 activation file is absent: {path}")
    return result


def _validate_file(name: str, data: bytes) -> None:
    if not data or len(data) > MAX_FILE_BYTES:
        raise ValueError(f"Activation file has an invalid size: {name} ({len(data)} bytes)")
    if name.endswith(".plist"):
        try:
            value = plistlib.loads(data)
        except Exception as exc:
            raise ValueError(f"Activation plist is unreadable: {name}") from exc
        if not isinstance(value, dict):
            raise ValueError(f"Activation plist root is not a dictionary: {name}")


def _validate_backup(directory: Path, expected_ecid: int, source_ipsw_sha256: str) -> dict:
    if not re.fullmatch(r"[0-9a-f]{64}", source_ipsw_sha256):
        raise ValueError("The selected iOS 18 IPSW hash is missing")
    directory = Path(directory)
    for parent in (directory.parent, directory.parent.parent):
        if parent.is_symlink() or not parent.is_dir() or parent.stat().st_mode & 0o077:
            raise ValueError(f"Activation backup parent directory is not private: {parent}")
    if (directory.is_symlink() or not directory.is_dir()
            or directory.stat().st_mode & 0o077):
        raise ValueError(f"Private same-device activation backup is missing: {directory}")
    manifest_path = directory / "manifest.json"
    if (manifest_path.is_symlink() or not manifest_path.is_file()
            or manifest_path.stat().st_mode & 0o077):
        raise ValueError("Activation backup manifest is absent or unsafe")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError("Activation backup manifest cannot be read") from exc
    if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
        raise ValueError("Activation backup manifest has an invalid structure")
    if (manifest.get("format_version") != FORMAT_VERSION
            or manifest.get("target_ecid") != f"{expected_ecid:016X}"
            or manifest.get("source_build") != TARGETS["xr"][2]
            or manifest.get("source_ipsw_sha256") != source_ipsw_sha256
            or set(manifest.get("files", {})) != set(FILE_NAMES)):
        raise ValueError("Activation backup belongs to a different device or source firmware")
    for name in FILE_NAMES:
        path = directory / name
        record = manifest["files"][name]
        if not isinstance(record, dict):
            raise ValueError(f"Activation backup metadata is invalid: {name}")
        if path.is_symlink() or not path.is_file() or path.stat().st_mode & 0o077:
            raise ValueError(f"Activation backup file is absent or not private: {path}")
        data = path.read_bytes()
        if len(data) != record.get("size") or _sha(data) != record.get("sha256"):
            raise ValueError(f"Activation backup file changed: {name}")
        if not isinstance(record.get("metadata"), dict):
            raise ValueError(f"Activation backup metadata is invalid: {name}")
        _validate_file(name, data)
    return manifest


def _mount(remote, device: str, mountpoint: str, *, readonly: bool) -> bool:
    entries = system_deploy.parse_mounts(remote.run("/sbin/mount"))
    at_mount = [(source, flags) for source, target, flags in entries if target == mountpoint]
    elsewhere = [target for source, target, _ in entries if source == device and target != mountpoint]
    if elsewhere:
        raise ValueError(f"{device} is already mounted at {', '.join(elsewhere)}")
    if at_mount:
        if len(at_mount) != 1 or at_mount[0][0] != device:
            raise ValueError(f"Mountpoint {mountpoint} is occupied by another volume")
        existing_readonly = bool({"ro", "read-only"} & at_mount[0][1])
        if existing_readonly != readonly:
            raise ValueError(f"{device} has the wrong mount mode at {mountpoint}")
        return False
    system_deploy.ensure_mounted(remote, device, mountpoint, readonly=readonly)
    return True


def _unmount(remote, mountpoint: str) -> None:
    remote.run(f"/usr/local/bin/xr26_fastcopy --umount {_q(mountpoint)}", timeout=120)


def capture(remote, expected_ecid: int, work_root: Path, source_ipsw_sha256: str) -> dict:
    """Capture exact records from native 18.7.12 before any XR26 volume write."""
    if not re.fullmatch(r"[0-9a-f]{64}", source_ipsw_sha256):
        raise ValueError("The selected iOS 18 IPSW hash is missing")
    verify_identity(remote, expected_ecid)
    destination = backup_directory(work_root, expected_ecid)
    if destination.is_symlink():
        raise ValueError(f"Activation backup destination is a symlink: {destination}")
    if destination.exists():
        manifest = _validate_backup(destination, expected_ecid, source_ipsw_sha256)
        return {"target_ecid": manifest["target_ecid"], "backup_directory": str(destination),
                "files": {name: {"size": record["size"], "sha256": record["sha256"]}
                          for name, record in manifest["files"].items()}, "reused": True}

    volumes, _ = system_deploy._layout(remote)
    system_device, data_device = volumes.get("System"), volumes.get("Data")
    if (system_device != NATIVE_SYSTEM_DEVICE or data_device != NATIVE_DATA_DEVICE
            or data_device == TARGET_DATA_DEVICE):
        raise ValueError("Native iOS 18 System/Data volumes do not match the XR layout")
    mounted_system = mounted_data = False
    try:
        mounted_system = _mount(remote, system_device, NATIVE_SYSTEM_MOUNT, readonly=True)
        mounted_data = _mount(remote, data_device, NATIVE_DATA_MOUNT, readonly=True)
        system_version = plistlib.loads(remote.run_bytes(f"/bin/cat {_q(SYSTEM_VERSION_PATH)}"))
        expected_version, expected_build = TARGETS["xr"][1:3]
        if (system_version.get("ProductVersion") != expected_version
                or system_version.get("ProductBuildVersion") != expected_build):
            raise ValueError("Mounted native System is not the selected iOS 18.7.12 (22H390)")
        uuid = _system_uuid(remote, NATIVE_DATA_MOUNT)
        paths = _source_paths(remote, uuid)
        content: dict[str, bytes] = {}
        records: dict[str, dict] = {}
        for name in FILE_NAMES:
            path = paths[name]
            metadata = _mtree_entry(remote, path)
            if metadata["size"] > MAX_FILE_BYTES:
                raise ValueError(f"Activation source exceeds the size limit: {name}")
            data = remote.run_bytes(f"/bin/cat {_q(path)}", timeout=120)
            if len(data) != metadata["size"]:
                raise ValueError(f"Activation source changed during extraction: {name}")
            _validate_file(name, data)
            content[name] = data
            records[name] = {"source_path": path, "size": len(data),
                             "sha256": _sha(data), "metadata": metadata}
    finally:
        unmount_errors = []
        for mounted, mountpoint in ((mounted_data, NATIVE_DATA_MOUNT),
                                    (mounted_system, NATIVE_SYSTEM_MOUNT)):
            if mounted:
                try:
                    _unmount(remote, mountpoint)
                except Exception as exc:
                    unmount_errors.append(f"{mountpoint}: {exc}")
        if unmount_errors:
            raise RuntimeError("Could not safely unmount native activation source volumes: "
                               + "; ".join(unmount_errors))

    parent = destination.parent
    _mkdir_private(parent)
    if destination.exists():
        manifest = _validate_backup(destination, expected_ecid, source_ipsw_sha256)
        return {"target_ecid": manifest["target_ecid"], "backup_directory": str(destination),
                "files": {name: {"size": record["size"], "sha256": record["sha256"]}
                          for name, record in manifest["files"].items()}, "reused": True}
    temporary = Path(tempfile.mkdtemp(prefix=".activation-", dir=parent))
    temporary.chmod(0o700)
    try:
        for name in FILE_NAMES:
            _write_private(temporary / name, content[name])
        manifest = {"format_version": FORMAT_VERSION,
                    "target_ecid": f"{expected_ecid:016X}",
                    "source_build": TARGETS["xr"][2],
                    "source_product_version": TARGETS["xr"][1],
                    "source_ipsw_sha256": source_ipsw_sha256,
                    "source_data_device": data_device,
                    "source_system_uuid": uuid,
                    "files": records}
        _write_private(temporary / "manifest.json",
                       (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode())
        os.rename(temporary, destination)
    except BaseException:
        shutil.rmtree(temporary, ignore_errors=True)
        raise
    return {"target_ecid": f"{expected_ecid:016X}", "backup_directory": str(destination),
            "files": {name: {"size": record["size"], "sha256": record["sha256"]}
                      for name, record in records.items()}, "reused": False}


def _target_paths(uuid: str) -> dict[str, str]:
    active = f"{TARGET_DATA_MOUNT}/containers/Data/System/{uuid}"
    return {
        "activation_record.plist": active + "/Library/activation_records/activation_record.plist",
        "mobileactivationd_data_ark.plist": active + "/Library/internal/data_ark.plist",
        **{name: TARGET_DATA_MOUNT + "/" + relative
           for name, relative in FIXED_RELATIVE_PATHS.items()},
    }


def _spec(name: str, metadata: dict, *, flags: str) -> bytes:
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", name):
        raise ValueError(f"Unsupported activation filename: {name}")
    uid, gid = metadata.get("uid"), metadata.get("gid")
    mode, size = metadata.get("mode"), metadata.get("size")
    if (not isinstance(uid, int) or not isinstance(gid, int) or uid < 0 or gid < 0
            or not isinstance(size, int) or size < 0
            or not isinstance(mode, str) or not re.fullmatch(r"[0-7]{3,4}", mode)
            or flags not in {"none", "uchg"}):
        raise ValueError(f"Invalid activation file metadata for {name}")
    return ("/set flags=none\n"
            ". type=dir flags=none\n"
            f"  {name} type=file uid={uid} gid={gid} mode={mode} flags={flags} size={size}\n"
            "..\n").encode()


def _apply_metadata(remote, path: str, metadata: dict, *, flags: str) -> None:
    parent, name = str(Path(path).parent), Path(path).name
    remote.run(f"/usr/sbin/mtree -U -e -p {_q(parent)} >/dev/null",
               _spec(name, metadata, flags=flags))
    diff = remote.run(
        f"/usr/sbin/mtree -e -p {_q(parent)} || [ \"$?\" -eq 2 ]",
        _spec(name, metadata, flags=flags))
    if diff.strip():
        raise ValueError(f"Activation file metadata readback differs: {path}\n{diff}")


def _clear_file_flags(remote, path: str) -> None:
    parent, name = str(Path(path).parent), Path(path).name
    spec = ("/set flags=none\n"
            ". type=dir flags=none\n"
            f"  {name} type=file flags=none\n"
            "..\n").encode()
    remote.run(f"/usr/sbin/mtree -U -e -p {_q(parent)} >/dev/null", spec)


def _target_before_backup(backup: Path, uuid: str, remote, targets: dict[str, str]) -> None:
    parent = backup / "restore-before"
    _mkdir_private(parent)
    directory = parent / uuid
    manifest_path = directory / "manifest.json"
    if directory.exists():
        if (directory.is_symlink() or directory.stat().st_mode & 0o077
                or manifest_path.is_symlink() or not manifest_path.is_file()
                or manifest_path.stat().st_mode & 0o077):
            raise ValueError("Existing XR26 activation rollback backup is incomplete or unsafe")
        saved = json.loads(manifest_path.read_text(encoding="utf8"))
        if saved.get("target_uuid") != uuid or set(saved.get("files", {})) != set(FILE_NAMES):
            raise ValueError("Existing XR26 activation rollback backup belongs to another Data UUID")
        for name, record in saved["files"].items():
            file_path = directory / name
            if record["present"]:
                if (file_path.is_symlink() or not file_path.is_file()
                        or file_path.stat().st_mode & 0o077
                        or _sha(file_path.read_bytes()) != record["sha256"]):
                    raise ValueError(f"XR26 activation rollback file changed: {name}")
        return
    temporary = Path(tempfile.mkdtemp(prefix=".before-", dir=parent))
    temporary.chmod(0o700)
    records = {}
    try:
        for name in FILE_NAMES:
            path = targets[name]
            _assert_no_symlink_chain(remote, TARGET_DATA_MOUNT, path)
            kind = _kind(remote, path)
            if kind == "LINK":
                raise ValueError(f"XR26 activation destination is a symlink: {path}")
            if kind == "ABSENT":
                records[name] = {"present": False}
                continue
            size_output = remote.run(
                f"/usr/sbin/mtree -c -k type,size -p {_q(str(Path(path).parent))}"
            )
            size_match = re.search(
                rf"(?:^|\n)\s*(?:\./)?{re.escape(Path(path).name)}\s+[^\n]*\bsize=(\d+)\b",
                size_output)
            if not size_match or int(size_match.group(1)) > MAX_FILE_BYTES:
                raise ValueError(f"XR26 activation rollback source has invalid size: {name}")
            data = remote.run_bytes(f"/bin/cat {_q(path)}", timeout=120)
            if len(data) != int(size_match.group(1)):
                raise ValueError(f"XR26 activation rollback file changed while reading: {name}")
            _write_private(temporary / name, data)
            records[name] = {"present": True, "size": len(data), "sha256": _sha(data)}
        _write_private(temporary / "manifest.json",
                       (json.dumps({"target_uuid": uuid, "files": records}, indent=2,
                                   sort_keys=True) + "\n").encode())
        os.rename(temporary, directory)
    except BaseException:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def restore(remote, expected_ecid: int, work_root: Path, source_ipsw_sha256: str) -> dict:
    """Restore five captured records into XR26-Data before its first boot."""
    verify_identity(remote, expected_ecid)
    backup = backup_directory(work_root, expected_ecid)
    manifest = _validate_backup(backup, expected_ecid, source_ipsw_sha256)
    volumes, _ = system_deploy._layout(remote)
    if volumes.get("XR26-Data") != TARGET_DATA_DEVICE:
        raise ValueError("XR26-Data is not at the expected device node")
    mounted_here = _mount(remote, TARGET_DATA_DEVICE, TARGET_DATA_MOUNT, readonly=False)
    try:
        uuid = _system_uuid(remote, TARGET_DATA_MOUNT)
        targets = _target_paths(uuid)
        for path in targets.values():
            _assert_no_symlink_chain(remote, TARGET_DATA_MOUNT, path)
        _target_before_backup(backup, uuid, remote, targets)
        stage_root = f"{TARGET_DATA_MOUNT}/.xr26-activation-restore/{expected_ecid:016X}"
        _assert_no_symlink_chain(remote, TARGET_DATA_MOUNT, stage_root + "/pending")
        remote.run(f"/bin/mkdir -p {_q(stage_root)}")
        remote.run(f"[ -d {_q(stage_root)} ] && [ ! -L {_q(stage_root)} ]")
        written, reused, metadata_fixed = [], [], []
        for name in FILE_NAMES:
            source_path = backup / name
            data = source_path.read_bytes()
            record = manifest["files"][name]
            target = targets[name]
            parent = str(Path(target).parent)
            remote.run(f"/bin/mkdir -p {_q(parent)}")
            _assert_no_symlink_chain(remote, TARGET_DATA_MOUNT, target)
            kind = _kind(remote, target)
            if kind == "LINK":
                raise ValueError(f"XR26 activation destination is a symlink: {target}")
            current = (remote.run_bytes(f"/bin/cat {_q(target)}", timeout=120)
                       if kind == "FILE" else None)
            metadata = record["metadata"]
            if current == data:
                current_metadata = _mtree_entry(remote, target)
                wanted_metadata = {"uid": metadata["uid"], "gid": metadata["gid"],
                                   "mode": metadata["mode"], "size": len(data),
                                   "source_flags": "uchg"}
                if current_metadata != wanted_metadata:
                    _clear_file_flags(remote, target)
                    _apply_metadata(remote, target, dict(metadata, size=len(data)), flags="uchg")
                    metadata_fixed.append(name)
                if remote.run_bytes(f"/bin/cat {_q(target)}", timeout=120) != data:
                    raise ValueError(f"Activation file readback differs after metadata repair: {name}")
                reused.append(name)
                continue

            staged = f"{stage_root}/{name}"
            remote.run(f"/bin/cat > {_q(staged)}", data, timeout=120)
            staged_metadata = dict(metadata, size=len(data))
            _apply_metadata(remote, staged, staged_metadata, flags="none")
            if kind == "FILE":
                _clear_file_flags(remote, target)
            remote.run(f"/bin/mv {_q(staged)} {_q(target)}")
            _apply_metadata(remote, target, staged_metadata, flags="uchg")
            if _sha(remote.run_bytes(f"/bin/cat {_q(target)}", timeout=120)) != record["sha256"]:
                raise ValueError(f"Activation file SHA-256 readback differs: {name}")
            written.append(name)
        remote.run(f"/bin/rm -f {_q(stage_root)}/*; /bin/rmdir {_q(stage_root)} 2>/dev/null || true; /bin/sync")
    finally:
        if mounted_here:
            _unmount(remote, TARGET_DATA_MOUNT)
    remote.run(f"/sbin/fsck_apfs -q -y {TARGET_DATA_DEVICE}", timeout=1200)
    result = {"target_ecid": f"{expected_ecid:016X}", "target_data_uuid": uuid,
              "backup_directory": str(backup), "source_build": manifest["source_build"],
              "files_written": written, "files_reused": reused,
              "file_metadata_fixed": metadata_fixed,
              "files_locked_uchg": list(FILE_NAMES), "directories_flags_none": True,
              "device_write_performed": bool(written or metadata_fixed)}
    _write_private(backup / f"restore-{uuid}.json",
                   (json.dumps(result, indent=2, sort_keys=True) + "\n").encode())
    return result
