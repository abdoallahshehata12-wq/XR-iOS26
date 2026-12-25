"""Stage the repository's signed, generic SSH tools on the XR26 system volume.

The archive's bundled host private key is deliberately never installed on the
disk system. A fresh host key is created by dropbearkey on the target instead.
"""
from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path

from .boot import validate_bundle
from .config import load, save
from .ramdisk_build import SSH_TAR_SHA256
from .trustcache import get_cdhash, missing_cdhashes

BINARIES = ("bin/sh", "usr/local/bin/dropbear", "usr/local/bin/dropbearkey")
RECEIVER = "usr/local/bin/xr26_receive"
from .layout import XR26_MOUNTS

HOST_KEY = f"{XR26_MOUNTS['XR26-System']}/private/etc/dropbear/dropbear_rsa_host_key"
AUTHORIZED_KEYS = f"{XR26_MOUNTS['XR26-System']}/private/etc/xr26_authorized_keys"


def default_payload() -> Path:
    packaged = Path(__file__).resolve().parent / "vendor/ssh-minimal.tar.gz"
    checkout = Path(__file__).resolve().parents[2] / "vendor/ssh-minimal.tar.gz"
    return packaged if packaged.is_file() else checkout


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _validated_payloads(payloads: dict[str, Path], tc_bin: Path) -> None:
    if set(payloads) != set(BINARIES):
        raise ValueError(f"Disk SSH binaries are incomplete: {sorted(set(BINARIES) - set(payloads))}")
    if not tc_bin.is_file():
        raise FileNotFoundError(tc_bin)
    for name, path in payloads.items():
        if not path.is_file() or path.is_symlink():
            raise FileNotFoundError(f"Disk SSH binary is missing: {name}: {path}")
        get_cdhash(path)
    missing = missing_cdhashes(tc_bin, payloads)
    if missing:
        raise ValueError(f"Disk TrustCache lacks SSH binaries: {missing}")


def _validated_receiver(receiver: Path, tc_bin: Path) -> None:
    if not receiver.is_file() or receiver.is_symlink():
        raise FileNotFoundError(f"Missing source-built disk receiver: {receiver}")
    subprocess.run(["codesign", "--verify", "--strict", str(receiver)], check=True,
                   capture_output=True)
    if missing_cdhashes(tc_bin, {RECEIVER: receiver}):
        raise ValueError("Disk TrustCache lacks source-built disk receiver")


def extract_payload(archive: Path, output: Path) -> dict[str, Path]:
    """Extract only signed executables from the pinned generic archive."""
    if not archive.is_file() or _sha(archive.read_bytes()) != SSH_TAR_SHA256:
        raise ValueError("Pinned generic SSH archive is missing or changed")
    blobs: dict[str, bytes] = {}
    with tarfile.open(archive, "r:gz") as members:
        for name in BINARIES:
            member = members.getmember(name)
            if not member.isfile() or member.issym() or member.islnk() or member.size <= 0:
                raise ValueError(f"Invalid generic SSH archive member: {name}")
            stream = members.extractfile(member)
            if stream is None:
                raise ValueError(f"Cannot extract generic SSH archive member: {name}")
            with stream:
                data = stream.read()
            if len(data) != member.size:
                raise ValueError(f"Truncated generic SSH archive member: {name}")
            blobs[name] = data
    result: dict[str, Path] = {}
    for name, data in blobs.items():
        destination = output / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        if not destination.is_file() or _sha(destination.read_bytes()) != _sha(data):
            temporary = destination.with_name(destination.name + ".building")
            try:
                temporary.write_bytes(data)
                temporary.chmod(0o755)
                temporary.replace(destination)
            finally:
                temporary.unlink(missing_ok=True)
        destination.chmod(0o755)
        get_cdhash(destination)
        result[name] = destination
    return result


def rsa_authorized_key(private_key: Path) -> bytes:
    if not private_key.is_file():
        raise FileNotFoundError(private_key)
    key = subprocess.check_output(["ssh-keygen", "-y", "-P", "", "-f", str(private_key)],
                                  text=True, timeout=15).strip()
    fields = key.split()
    if len(fields) < 2 or fields[0] != "ssh-rsa" or not re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", fields[1]):
        raise ValueError("The selected SSH key must be an RSA private key")
    return (" ".join(fields[:2]) + "\n").encode()


def _mtree_file(remote, parent: str, filename: str, size: int, mode: str) -> None:
    spec = (f". type=dir\n  {filename} type=file uid=0 gid=0 mode={mode} size={size}\n..\n").encode()
    remote.run(f"/usr/sbin/mtree -U -e -p {parent} >/dev/null", spec)
    if remote.run(f"/usr/sbin/mtree -e -p {parent}", spec).strip():
        raise ValueError(f"Disk SSH metadata mismatch: {parent}/{filename}")


def _write_verified(remote, destination: str, data: bytes, mode: str) -> bool:
    remote.run(f"[ ! -L {destination} ]")
    found = remote.run(f"[ -f {destination} ] && echo YES || echo NO").strip()
    if found not in {"YES", "NO"}:
        raise ValueError(f"Cannot check disk SSH target: {destination}")
    same = found == "YES" and _sha(remote.run_bytes(f"/bin/cat {destination}")) == _sha(data)
    if not same:
        remote.run(f"/bin/cat > {destination}", data)
    parent = str(Path(destination).parent)
    _mtree_file(remote, parent, Path(destination).name, len(data), mode)
    if _sha(remote.run_bytes(f"/bin/cat {destination}")) != _sha(data):
        raise ValueError(f"Disk SSH file readback differs: {destination}")
    return not same


def stage(remote, expected_ecid: int, ssh_key: Path, payloads: dict[str, Path], tc_bin: Path,
          *, receiver: Path | None = None) -> dict:
    """Write SSH files to an already mounted /mnt9, preserving any host key."""
    from .role_apply import verify_identity
    from .system_deploy import parse_mounts

    _validated_payloads(payloads, tc_bin)
    if receiver is not None:
        _validated_receiver(receiver, tc_bin)
    authorized = rsa_authorized_key(ssh_key)
    verify_identity(remote, expected_ecid)
    mounts = [(source, options) for source, mount, options in parse_mounts(remote.run("/sbin/mount"))
              if mount == "/mnt9"]
    if len(mounts) != 1 or mounts[0][0] != "/dev/disk1s9" or {"ro", "read-only"} & mounts[0][1]:
        raise ValueError("XR26-System must be mounted writable at /mnt9 before disk SSH staging")
    remote.run("for p in /mnt9/bin /mnt9/bin/sh /mnt9/usr /mnt9/usr/local /mnt9/usr/local/bin "
               "/mnt9/usr/local/bin/dropbear /mnt9/usr/local/bin/dropbearkey "
               "/mnt9/usr/local/bin/xr26_receive /mnt9/private "
               "/mnt9/private/etc /mnt9/private/etc/dropbear /mnt9/private/etc/dropbear/dropbear_rsa_host_key "
               "/mnt9/private/etc/xr26_authorized_keys /mnt9/private/etc/shells; do "
               "[ ! -L \"$p\" ] || exit 1; done")
    remote.run("/bin/mkdir -p /mnt9/bin /mnt9/usr/local/bin /mnt9/private/etc/dropbear")
    remote.run("for p in /mnt9/bin /mnt9/usr /mnt9/usr/local /mnt9/usr/local/bin "
               "/mnt9/private /mnt9/private/etc /mnt9/private/etc/dropbear; do "
               "[ -d \"$p\" ] && [ ! -L \"$p\" ] || exit 1; done")
    writes = []
    for name in BINARIES:
        data = payloads[name].read_bytes()
        target = "/mnt9/" + name
        if _write_verified(remote, target, data, "0755"):
            writes.append(name)
    if receiver is not None and _write_verified(remote, "/mnt9/" + RECEIVER,
                                                receiver.read_bytes(), "0755"):
        writes.append(RECEIVER)
    if _write_verified(remote, AUTHORIZED_KEYS, authorized, "0600"):
        writes.append("private/etc/xr26_authorized_keys")
    shells = "/mnt9/private/etc/shells"
    remote.run(f"[ ! -L {shells} ]")
    shells_present = remote.run(f"[ -f {shells} ] && echo YES || echo NO").strip()
    if shells_present not in {"YES", "NO"}:
        raise ValueError("Cannot check disk SSH allowed shells")
    old_shells = remote.run_bytes(f"/bin/cat {shells}") if shells_present == "YES" else b""
    if b"/bin/sh" not in old_shells.splitlines():
        new_shells = old_shells.rstrip(b"\n") + b"\n/bin/sh\n"
        if _write_verified(remote, shells, new_shells, "0644"):
            writes.append("private/etc/shells")
    elif shells_present == "YES":
        _mtree_file(remote, "/mnt9/private/etc", "shells", len(old_shells), "0644")
    remote.run(f"[ ! -L {HOST_KEY} ]")
    present = remote.run(f"[ -f {HOST_KEY} ] && echo YES || echo NO").strip()
    if present == "NO":
        remote.run(f"/usr/local/bin/dropbearkey -t rsa -s 2048 -f {HOST_KEY} >/dev/null", timeout=120)
        writes.append("private/etc/dropbear/dropbear_rsa_host_key")
    elif present != "YES":
        raise ValueError("Cannot check disk SSH host key")
    remote.run(f"/usr/local/bin/dropbearkey -y -f {HOST_KEY} >/dev/null", timeout=30)
    # A host key is device-specific and never sent back to the Mac.
    spec = (". type=dir uid=0 gid=0 mode=0700\n"
            "  dropbear_rsa_host_key type=file uid=0 gid=0 mode=0600\n"
            "..\n").encode()
    remote.run("/usr/sbin/mtree -U -e -p /mnt9/private/etc/dropbear >/dev/null", spec)
    if remote.run("/usr/sbin/mtree -e -p /mnt9/private/etc/dropbear", spec).strip():
        raise ValueError("Disk SSH host key metadata mismatch")
    return {"ready": True, "files_written": writes, "host_key_created": present == "NO",
            "authorized_key_sha256": _sha(authorized), "host_key_secret_exported": False}


def refresh_existing_disk_candidate(root: Path, ipsw_tool: Path, img4_tool: Path,
                                    *, archive: Path | None = None,
                                    additional_binaries: dict[str, Path] | None = None) -> dict:
    """Refresh only the disk TC and raw bundle; a fresh ticket is then required."""
    from . import bootchain_build, workflow

    source = root / "source-disk-bundle"
    backup = root / ".source-disk-bundle-before-ssh-refresh"
    if backup.exists() and not source.exists():
        # A prior process may have stopped between the two directory renames.
        backup.rename(source)
    validate_bundle(source)
    old = load(source / "readback.json")
    if old.get("boot_mode") != "disk" or old.get("input_ipsw_sha256") is None:
        raise ValueError("Existing source bundle is not a recorded XR disk source")
    binaries = extract_payload(archive or default_payload(), root / "source-disk-ssh")
    extras = additional_binaries or {}
    for name, path in extras.items():
        if not path.is_file() or path.is_symlink():
            raise FileNotFoundError(f"Additional signed disk binary is missing: {name}: {path}")
        subprocess.run(["codesign", "--verify", "--strict", str(path)], check=True,
                       capture_output=True)
    trusted = {**binaries, **extras}
    if not missing_cdhashes(source / "RestoreTrustCache.bin", trusted):
        for name in ("RestoreTrustCache.bin", "RestoreTrustCache.im4p"):
            destination = root / "source-disk-tc" / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            if not destination.is_file() or _sha(destination.read_bytes()) != _sha((source / name).read_bytes()):
                shutil.copyfile(source / name, destination)
        if backup.exists():
            shutil.rmtree(backup)
        return {"source_bundle": str(source), "disk_ssh_binaries": {name: str(path) for name, path in binaries.items()},
                "ticket_refresh_required": True, "firmware_images_unchanged": True, "reused": True}
    if backup.exists():
        raise ValueError(f"A previous source-bundle backup needs review before refresh: {backup}")
    # Include the existing verified TC so any prior local additions survive.
    tc_inputs = (source / "RestoreTrustCache.bin",
                 root / "stock-boot-inputs/phone/StaticTrustCache.raw",
                 root / "stock-boot-inputs/ipad/Cryptex1_SystemTrustCache.raw",
                 root / "stock-boot-inputs/phone/Cryptex1_AppTrustCache.raw")
    for path in (*tc_inputs, ipsw_tool, img4_tool):
        if not path.is_file():
            raise FileNotFoundError(path)
    signed = {**workflow.overlay_inputs(root), **workflow.built_inputs(root), **trusted}
    with tempfile.TemporaryDirectory(dir=root) as directory:
        temporary = Path(directory) / "RestoreTrustCache.bin"
        details = bootchain_build._merge_v2(tc_inputs, signed, temporary, ipsw_tool, img4_tool)
        if missing_cdhashes(temporary, trusted):
            raise ValueError("Refreshed disk TrustCache lacks signed disk binaries")
        replacement = Path(directory) / "replacement"
        replacement.mkdir()
        for name in old["files"]:
            shutil.copyfile(source / name, replacement / name)
        shutil.copyfile(temporary, replacement / "RestoreTrustCache.bin")
        shutil.copyfile(temporary.with_suffix(".im4p"), replacement / "RestoreTrustCache.im4p")
        bootchain_build._write_bundle(replacement, old.get("label", "xr26-source-disk"),
            {name: old[name] for name in ("boot_mode", "input_ipsw_sha256", "candidate_type") if name in old})
        candidate = load(replacement / "candidate.json")
        candidate["source_bundle"] = str(source.resolve())
        save(replacement / "candidate.json", candidate)
        validate_bundle(replacement)
        source.rename(backup)
        try:
            replacement.rename(source)
        except BaseException:
            backup.rename(source)
            raise
        validate_bundle(source)
        destination = root / "source-disk-tc"
        destination.mkdir(parents=True, exist_ok=True)
        for name in ("RestoreTrustCache.bin", "RestoreTrustCache.im4p"):
            shutil.copyfile(source / name, destination / name)
        shutil.rmtree(backup)
        return {"source_bundle": str(source), "trustcache": details,
                "disk_ssh_binaries": {name: str(path) for name, path in binaries.items()},
                "ticket_refresh_required": True, "firmware_images_unchanged": True, "reused": False}
