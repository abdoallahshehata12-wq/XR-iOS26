"""Maintenance SSH Ramdisk boot & verified disk deployment (mtree + ControlMaster)."""
from __future__ import annotations

import json
import hashlib
import re
import shutil
import subprocess
import time
from pathlib import Path

from .trustcache import missing_cdhashes
from .layout import NATIVE_SYSTEM_DEVICE, NATIVE_SYSTEM_MOUNT, PREBOOT_DEVICE, XR26_EXPECTED_DEVICES, XR26_MOUNTS

DEFAULT_RAMDISK_BOOT = Path("maintenance-candidate-v12o/boot.sh")
DEFAULT_SSH_KEY = Path("ssh_key")
DEFAULT_TCCD_DIR = Path("xr26-inspector")
CTL_PATH = "/tmp/ssh_xr26_tool_%r@%h:%p"


def select_usbmux_device(timeout: int = 90) -> str:
    """Select the sole USB-connected device after the maintenance RAM boot."""
    tool = shutil.which("idevice_id") or "/opt/local/bin/idevice_id"
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = subprocess.run([tool, "-l"], capture_output=True, text=True, timeout=8)
        if result.returncode == 0:
            devices = [line.strip() for line in result.stdout.splitlines() if line.strip()]
            if len(devices) > 1:
                raise ValueError(f"Multiple USB devices are connected: {devices}")
            if len(devices) == 1:
                return devices[0]
        time.sleep(2)
    raise TimeoutError("No USB mux device appeared after maintenance boot; check ramdisk UART output")


def build_ssh_opts(key: Path, port: int = 2223) -> list[str]:
    return [
        "-F", "/dev/null", "-T",
        "-c", "aes128-ctr", "-o", "Compression=no",
        "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
        "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
        "-o", "ConnectTimeout=10",
        "-o", "HostKeyAlgorithms=+ssh-rsa", "-o", "PubkeyAcceptedAlgorithms=+ssh-rsa",
        "-o", f"ControlPath={CTL_PATH}",
        "-i", str(key), "-p", str(port), "root@127.0.0.1",
    ]


def boot_ssh_ramdisk(
    boot_sh: Path = DEFAULT_RAMDISK_BOOT,
    serial: str | None = None,
    observe_seconds: int = 45,
    execute: bool = False,
) -> int:
    """Boot the v12k maintenance SSH ramdisk (dry-run unless execute=True)."""
    if not boot_sh.is_file():
        raise FileNotFoundError(f"Ramdisk boot script not found: {boot_sh}")
    cmd = [str(boot_sh)]
    if execute:
        cmd.append("--execute")
        if serial:
            cmd.extend(["--serial", serial, "--observe-seconds", str(observe_seconds)])
    return subprocess.run(cmd).returncode


def build_mtree_spec(entries: list[tuple[str, int, str]]) -> bytes:
    """Generate an mtree spec for exact file sizes and modes relative to /mnt9."""
    tree: dict = {}
    for rel, sz, mode in entries:
        parts = rel.split("/")
        cur = tree
        for d in parts[:-1]:
            cur = cur.setdefault(d, {})
        cur[parts[-1]] = (sz, mode)

    lines = [
        "/set type=file uid=0 gid=0 mode=0644",
        ". type=dir uid=0 gid=0 mode=0755",
    ]

    def emit(node: dict, depth: int) -> None:
        indent = "  " * depth
        for name, val in sorted(node.items()):
            if isinstance(val, dict):
                lines.append(f"{indent}{name} type=dir uid=0 gid=0 mode=0755")
                emit(val, depth + 1)
                lines.append(f"{indent}..")
            else:
                sz, mode = val
                lines.append(f"{indent}{name} size={sz} mode={mode}")

    emit(tree, 1)
    lines.append("..")
    return ("\n".join(lines) + "\n").encode("utf-8")


def deploy_fixes(
    tccd_dir: Path = DEFAULT_TCCD_DIR,
    ssh_key: Path = DEFAULT_SSH_KEY,
    port: int = 2223,
    include_h11_stages: tuple[str, ...] = ("h11_stage", "h11_stage_v59"),
    dry_run: bool = True,
    trustcache_bin: Path | None = None,
    binary_overrides: dict[str, Path] | None = None,
    stage_dirs: tuple[Path, ...] | None = None,
    verify_asset_hashes: bool = True,
) -> dict:
    """Push patched daemons, runtime dylibs, and staged A12 H11/g11p assets onto disk1s9 via v12k SSH."""
    binaries: list[tuple[Path, str, str]] = [
        (tccd_dir / "l8keychain.dylib", "usr/lib/l8keychain.dylib", "0755"),
        (tccd_dir / "securityd.patched", "usr/libexec/securityd", "0755"),
        (tccd_dir / "xra1n_coreauth.dylib", "usr/lib/xra1n_coreauth.dylib", "0755"),
        (tccd_dir / "coreauthd.patched", "System/Library/Frameworks/LocalAuthentication.framework/Support/coreauthd", "0755"),
        (tccd_dir / "xra1n_poster.dylib", "usr/lib/xra1n_poster.dylib", "0755"),
        (tccd_dir / "PosterBoard.patched", "Applications/PosterBoard.app/PosterBoard", "0755"),
        (tccd_dir / "xrcam.dylib", "usr/lib/xrcam.dylib", "0755"),
        (tccd_dir / "cameracaptured.patched", "usr/libexec/cameracaptured", "0755"),
    ]
    if binary_overrides is not None:
        expected = {source.name for source, _, _ in binaries}
        if set(binary_overrides) != expected:
            raise ValueError(f"构建产物列表不完整: {sorted(expected - set(binary_overrides))}")
        binaries = [(binary_overrides[source.name], rel, mode) for source, rel, mode in binaries]
    present_bins = [(src, rel, mode) for src, rel, mode in binaries if src.is_file()]
    missing = [str(src) for src, _, _ in binaries if not src.is_file()]
    problems: list[str] = []
    if trustcache_bin is not None:
        if not trustcache_bin.is_file():
            missing.append(str(trustcache_bin))
        elif present_bins:
            absent = missing_cdhashes(trustcache_bin, {rel: src for src, rel, _ in present_bins})
            problems.extend(f"Boot TrustCache lacks CDHash: {rel}" for rel in absent)
    elif not dry_run:
        problems.append("Device deployment requires a boot TrustCache")

    stage_files: list[tuple[Path, str, str]] = []
    selected_stages = stage_dirs if stage_dirs is not None else tuple(tccd_dir / name for name in include_h11_stages)
    for stage_dir in selected_stages:
        manifest_p = stage_dir / "manifest.json"
        if not manifest_p.is_file():
            missing.append(str(manifest_p))
            continue
        m = json.loads(manifest_p.read_text(encoding="utf8"))
        records = m.get("files")
        if not isinstance(records, list) or not records:
            problems.append(f"Asset manifest is empty or invalid: {manifest_p}")
            continue
        for record in records:
            if not isinstance(record, list) or len(record) != 3:
                problems.append(f"Invalid asset manifest entry: {manifest_p}")
                continue
            rel, expected_size, metadata = record
            if not isinstance(rel, str) or not isinstance(expected_size, int) or expected_size < 0 or not isinstance(metadata, str):
                problems.append(f"Invalid asset manifest record: {record!r}")
                continue
            is_hash = len(metadata) == 64 and all(c in "0123456789abcdef" for c in metadata.lower())
            if metadata not in ("0644", "0755") and not is_hash:
                problems.append(f"Invalid asset verification field: {record!r}")
                continue
            mode = "0644" if is_hash else metadata
            path = Path(rel)
            if path.is_absolute() or ".." in path.parts or not path.parts or path.parts[0] == ".":
                problems.append(f"Asset path escapes its root: {rel}")
                continue
            if not re.fullmatch(r"[A-Za-z0-9_./+,-]+", rel):
                problems.append(f"Asset path contains unsupported characters: {rel}")
                continue
            fp = stage_dir / path
            if not fp.is_file():
                missing.append(str(fp))
                continue
            if fp.stat().st_size != expected_size:
                problems.append(f"Asset size mismatch: {fp}")
                continue
            if is_hash and verify_asset_hashes:
                digest = hashlib.sha256()
                with fp.open("rb") as stream:
                    for chunk in iter(lambda: stream.read(8 * 1024**2), b""):
                        digest.update(chunk)
                if digest.hexdigest().lower() != metadata.lower():
                    problems.append(f"Asset SHA-256 mismatch: {fp}")
                    continue
            stage_files.append((fp, rel, mode))

    all_items = present_bins + stage_files
    targets = [rel for _, rel, _ in all_items]
    if len(set(targets)) != len(targets):
        problems.append("多个文件指向同一设备路径")
    if dry_run:
        return {
            "dry_run": True,
            "binaries_ready": len(present_bins),
            "stage_assets_ready": len(stage_files),
            "total_files": len(all_items),
            "complete": not missing and not problems,
            "missing": missing,
            "problems": problems,
        }

    if missing or problems:
        raise ValueError("Deployment inputs incomplete: " + "; ".join(missing + problems))

    ssh_opts = build_ssh_opts(ssh_key, port)

    def ssh(cmd: str, stdin_bytes: bytes | None = None, check: bool = True) -> str:
        res = subprocess.run(["ssh"] + ssh_opts + [cmd], input=stdin_bytes, capture_output=True)
        if check and res.returncode != 0:
            raise RuntimeError(f"SSH failed ({res.returncode}): {cmd}\n{res.stderr.decode(errors='ignore')}")
        return res.stdout.decode("utf-8", errors="replace")

    udid = select_usbmux_device()
    iproxy = subprocess.Popen(["iproxy", "-u", udid, f"{port}:22"],
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    master_started = False
    try:
        for _ in range(30):
            if subprocess.run(["ssh", "-M", "-N", "-f", "-o", "ControlPersist=120"] + ssh_opts,
                              capture_output=True).returncode == 0:
                master_started = True
                break
            time.sleep(1)
        if not master_started:
            raise RuntimeError(f"Timed out waiting for v12k SSH on port {port}")

        from .volume_check import IDENTITY_COMMAND, VOLUME_COMMAND, assess, parse_volumes
        layout = assess(parse_volumes(ssh(VOLUME_COMMAND)), ssh(IDENTITY_COMMAND))
        if not layout["layout_valid"] or layout["target_volumes"]["XR26-System"] != XR26_EXPECTED_DEVICES["XR26-System"]:
            raise ValueError(f"设备卷布局不符合 {XR26_EXPECTED_DEVICES['XR26-System']} 安装要求: " + "; ".join(layout["issues"]))

        ssh(
            f"/bin/mkdir -p {NATIVE_SYSTEM_MOUNT} {XR26_MOUNTS['XR26-System']} {XR26_MOUNTS['XR26-AppOS']} 2>/dev/null || true; "
            'M=$(/sbin/mount); '
            f'case "$M" in *" on {NATIVE_SYSTEM_MOUNT} "*) ;; *) /sbin/mount_apfs -o ro {NATIVE_SYSTEM_DEVICE} {NATIVE_SYSTEM_MOUNT} ;; esac && '
            f'case "$M" in *" on {XR26_MOUNTS['XR26-System']} "*) ;; *) /sbin/mount_apfs {XR26_EXPECTED_DEVICES['XR26-System']} {XR26_MOUNTS['XR26-System']} ;; esac && '
            f'case "$M" in *" on {XR26_MOUNTS['XR26-AppOS']} "*) ;; *) /sbin/mount_apfs {PREBOOT_DEVICE} {XR26_MOUNTS['XR26-AppOS']} ;; esac'
        )

        # Backup cameracaptured once if not backed up
        sys_mnt = XR26_MOUNTS["XR26-System"]
        ssh(f"[ -f {sys_mnt}/usr/libexec/cameracaptured.orig ] || /bin/cat {sys_mnt}/usr/libexec/cameracaptured > {sys_mnt}/usr/libexec/cameracaptured.orig")

        dirs = sorted({str(Path(rel).parent) for _, rel, _ in all_items})
        ssh("/bin/mkdir -p " + " ".join(f"'{sys_mnt}/{d}'" for d in dirs))

        mtree_entries: list[tuple[str, int, str]] = []
        for idx, (src, rel, mode) in enumerate(all_items, 1):
            data = src.read_bytes()
            ssh(f"/bin/cat > '{sys_mnt}/{rel}'", stdin_bytes=data)
            mtree_entries.append((rel, len(data), mode))
            if idx % 25 == 0 or idx == len(all_items):
                print(f"  [{idx}/{len(all_items)}] uploaded {rel}", flush=True)

        spec = build_mtree_spec(mtree_entries)
        ssh(f"/usr/sbin/mtree -U -e -p {sys_mnt} >/dev/null", stdin_bytes=spec)
        diff = ssh(f"/usr/sbin/mtree -e -p {sys_mnt}", stdin_bytes=spec)
        if diff.strip():
            raise RuntimeError("mtree 校验失败:\n" + diff)

        ssh(
            f"/usr/local/bin/xr26_fastcopy --umount {NATIVE_SYSTEM_MOUNT} 2>&1 || true; "
            f"/usr/local/bin/xr26_fastcopy --umount {XR26_MOUNTS['XR26-System']} 2>&1 || true; "
            f"/usr/local/bin/xr26_fastcopy --umount {XR26_MOUNTS['XR26-AppOS']} 2>&1 || true"
        )
        ssh("/sbin/reboot", check=False)
        return {"dry_run": False, "deployed_files": len(all_items), "mtree_ok": True}
    finally:
        if master_started:
            subprocess.run(["ssh", "-O", "exit"] + ssh_opts, capture_output=True)
        iproxy.terminate()


def run() -> dict:
    return deploy_fixes(dry_run=True)
