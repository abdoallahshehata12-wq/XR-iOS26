"""Stage a signed keybagd repair on the already mounted XR26 system volume.

The stock executable is retained once as ``keybagd.orig``. This module never
mounts a volume, changes APFS roles, obtains a ticket or reboots the device.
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
TARGET = PARENT + "/keybagd"
BACKUP = TARGET + ".orig"


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _source(patched: Path, stock_sha256: str, tc_bin: Path) -> tuple[bytes, str]:
    if not isinstance(stock_sha256, str) or not re.fullmatch(r"[0-9a-f]{64}", stock_sha256):
        raise ValueError("The reviewed stock keybagd SHA-256 is invalid")
    if not patched.is_file() or patched.is_symlink():
        raise FileNotFoundError(f"Signed keybagd repair is missing: {patched}")
    if not tc_bin.is_file() or tc_bin.is_symlink():
        raise FileNotFoundError(f"Disk TrustCache is missing: {tc_bin}")
    subprocess.run(["codesign", "--verify", "--strict", str(patched)],
                   check=True, capture_output=True)
    missing = missing_cdhashes(tc_bin, {"keybagd": patched})
    if missing:
        raise ValueError("Disk TrustCache lacks the signed keybagd repair")
    data = patched.read_bytes()
    digest = _digest(data)
    if digest == stock_sha256:
        raise ValueError("The supplied keybagd is the stock executable, not a repair")
    return data, digest


def _present(remote, target: str) -> bool:
    observed = remote.run(f"[ -f {target} ] && echo YES || echo NO").strip()
    if observed not in ("YES", "NO"):
        raise ValueError(f"Cannot inspect on-device keybagd path: {target}")
    return observed == "YES"


def _metadata(remote, target: str, size: int) -> None:
    name = Path(target).name
    spec = (". type=dir\n"
            f"  {name} type=file uid=0 gid=0 mode=0755 size={size}\n"
            "..\n").encode()
    remote.run(f"/usr/sbin/mtree -U -e -p {PARENT} >/dev/null", spec)
    check = f'/usr/sbin/mtree -e -p {PARENT} || [ "$?" -eq 2 ]'
    if remote.run(check, spec).strip():
        raise ValueError(f"On-device keybagd metadata differs: {target}")


def stage(remote, expected_ecid: int, patched: Path, stock_sha256: str,
          tc_bin: Path) -> dict:
    """Write only the reviewed patched keybagd and a verified stock backup.

    Re-running with the same patched executable checks both files and returns
    without rewriting either. Unknown existing bytes are left untouched.
    """
    patched_bytes, patched_hash = _source(patched, stock_sha256, tc_bin)
    verify_identity(remote, expected_ecid)
    volumes, _ = _layout(remote)
    if volumes.get("XR26-System") != DEVICE:
        raise ValueError("XR26-System is not at the expected disk1s9 node")
    mounts = [(source, flags) for source, target, flags in parse_mounts(remote.run("/sbin/mount"))
              if target == MOUNT]
    if len(mounts) != 1 or mounts[0][0] != DEVICE or {"ro", "read-only"} & mounts[0][1]:
        raise ValueError("XR26-System must be mounted writable at /mnt9")
    remote.run(f"for p in {MOUNT}/usr {PARENT} {TARGET} {BACKUP}; do "
               '[ ! -L "$p" ] || exit 1; done')
    remote.run(f"[ -d {PARENT} ]")

    if not _present(remote, TARGET):
        raise FileNotFoundError(f"Stock keybagd is missing on the installed system: {TARGET}")
    current = remote.run_bytes(f"/bin/cat {TARGET}", timeout=120)
    current_hash = _digest(current)
    if current_hash not in (stock_sha256, patched_hash):
        raise ValueError("Installed keybagd differs from both reviewed stock and signed repair; preserved")

    has_backup = _present(remote, BACKUP)
    if has_backup:
        saved = remote.run_bytes(f"/bin/cat {BACKUP}", timeout=120)
        if _digest(saved) != stock_sha256:
            raise ValueError("Existing keybagd.orig does not match the reviewed stock binary; preserved")
    elif current_hash == patched_hash:
        raise ValueError("Installed keybagd is already patched but has no verified stock backup")

    writes = []
    if not has_backup:
        remote.run(f"/bin/cat > {BACKUP}", current, timeout=120)
        if _digest(remote.run_bytes(f"/bin/cat {BACKUP}", timeout=120)) != stock_sha256:
            raise ValueError("Stock keybagd backup readback SHA-256 differs")
        _metadata(remote, BACKUP, len(current))
        writes.append("usr/libexec/keybagd.orig")
    else:
        _metadata(remote, BACKUP, len(saved))

    if current_hash == stock_sha256:
        remote.run(f"/bin/cat > {TARGET}", patched_bytes, timeout=120)
        writes.append("usr/libexec/keybagd")
    _metadata(remote, TARGET, len(patched_bytes))
    if _digest(remote.run_bytes(f"/bin/cat {TARGET}", timeout=120)) != patched_hash:
        raise ValueError("Patched keybagd readback SHA-256 differs")
    return {"ready": True, "target_ecid": f"{expected_ecid:016X}",
            "patched_sha256": patched_hash, "stock_sha256": stock_sha256,
            "files_written": writes, "backup_verified": True,
            "device_write_performed": bool(writes)}
