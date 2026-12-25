"""Experimental first-stage XR26 volume population over maintenance USB SSH.

This stage creates and populates only XR26-System, XR26-SysOS and XR26-AppOS.
It does not edit native Preboot, Data roles, Baseband or calibration volumes.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import selectors
import shlex
import subprocess
import time
from pathlib import Path

from .apfs_role import BLOCK_SIZE
from .ramdisk_deploy import build_ssh_opts, select_usbmux_device
from .system_plan import TARGETS
from .volume_check import IDENTITY_COMMAND, VOLUME_COMMAND, assess, parse_volumes

MOUNTS = {"XR26-System": "/mnt9", "XR26-SysOS": "/mnt10", "XR26-AppOS": "/mnt11"}
EXPECTED_DEVICES = {"XR26-System": "/dev/disk1s9", "XR26-SysOS": "/dev/disk1s10",
                    "XR26-AppOS": "/dev/disk1s11"}
ORDER = ("XR26-SysOS", "XR26-AppOS", "XR26-System")


def _progress(label: str, done: int, total: int, started: float, *, final: bool = False,
              start_bytes: int = 0) -> None:
    elapsed = max(time.monotonic() - started, 0.001)
    rate = (done - start_bytes) / elapsed
    percent = 100.0 if total == 0 else min(done * 100.0 / total, 100.0)
    print(f"\r{label}: {percent:6.2f}% {done / 2**20:,.1f}/{total / 2**20:,.1f} MiB "
          f"{rate / 2**20:,.1f} MiB/s", end="\n" if final else "", flush=True)


def _quote(value: str) -> str:
    return shlex.quote(value)


def _marker_content(volume: str, digest: str, state: str) -> bytes:
    return (json.dumps({"volume": volume, "sha384": digest, "state": state}, sort_keys=True) + "\n").encode()


def parse_mounts(text: str) -> list[tuple[str, str, set[str]]]:
    entries = []
    for line in text.splitlines():
        match = re.fullmatch(r"(.+?) on (.+?) \(([^\n]*)\)", line.strip())
        if match:
            entries.append((match[1], match[2], {item.strip() for item in match[3].split(",")}))
    return entries


def image_devices(output: str) -> tuple[str, str]:
    """Return (mountable volume, backing image disk) from hdik's attach output.

    An APFS image can expose disk5, its partition disk5s1, a synthesized
    container disk6 and volume disk6s1. Eject disk5, rather than disk6.
    """
    devices = re.findall(r"^(/dev/disk\d+(?:s\d+)*)\b", output, re.M)
    slices = [device for device in devices if re.fullmatch(r"/dev/disk\d+(?:s\d+)+", device)]
    if not slices:
        raise ValueError("Cannot identify a mountable volume in hdik output")
    if any(int(re.match(r"/dev/disk(\d+)", device).group(1)) <= 1 for device in devices):
        raise ValueError("镜像源意外指向设备内部卷")
    whole_disks = [device for device in devices if re.fullmatch(r"/dev/disk\d+", device)]
    # Some hdik versions print only a slice for a directly mountable image.
    # A single disk number is unambiguous; multiple numbers require a root.
    parents = {re.match(r"/dev/disk\d+", device).group(0) for device in devices}
    if not whole_disks and len(parents) != 1:
        raise ValueError("Cannot identify the backing image disk in hdik output")
    return slices[-1], whole_disks[0] if whole_disks else next(iter(parents))


def ensure_mounted(remote, device: str, mount: str, *, readonly: bool = False,
                   command: str | None = None) -> None:
    """Reuse an exact device/mount pair, including after an interrupted run."""
    def reusable() -> bool:
        entries = parse_mounts(remote.run("/sbin/mount"))
        at_target = [(source, options) for source, target, options in entries if target == mount]
        elsewhere = [target for source, target, _ in entries if source == device and target != mount]
        if elsewhere:
            raise ValueError(f"{device} is already mounted at {', '.join(elsewhere)}; expected {mount}")
        if not at_target:
            return False
        if len(at_target) != 1 or at_target[0][0] != device:
            raise ValueError(f"Mountpoint {mount} is occupied by another device: {at_target[0][0]}")
        read_only = bool({"read-only", "ro"} & at_target[0][1])
        if read_only != readonly:
            raise ValueError(f"{device} at {mount} is {'read-only' if read_only else 'writable'}; "
                             f"expected {'read-only' if readonly else 'writable'}")
        print(f"Resume: {device} already mounted at {mount}; reusing", flush=True)
        return True

    if reusable():
        return
    mount_command = command or f"/sbin/mount_apfs {'-o ro ' if readonly else ''}{_quote(device)} {_quote(mount)}"
    try:
        remote.run(mount_command, timeout=120)
    except RuntimeError:
        # A mount can have succeeded in another process between listing and mounting.
        if reusable():
            return
        raise


class USBRemote:
    def __init__(self, key: Path, port: int = 2223, *, verify_transfers: bool = True,
                 udid: str | None = None):
        if not key.is_file():
            raise FileNotFoundError(key)
        if udid is not None and not re.fullmatch(r"[A-Za-z0-9-]{8,64}", udid):
            raise ValueError("Invalid explicit USB device UDID")
        self.port = port
        self.udid = udid
        self.options = build_ssh_opts(key, port)
        self.proxy = None
        self.verify_transfers = verify_transfers

    def __enter__(self):
        udid = self.udid or select_usbmux_device()
        self.proxy = subprocess.Popen(["iproxy", "-u", udid, f"{self.port}:22"],
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        last_error = "no SSH response"
        try:
            for _ in range(30):
                try:
                    probe = subprocess.run(["ssh", *self.options, "echo XR26_SSH_READY"],
                                           capture_output=True, text=True, timeout=12)
                except subprocess.TimeoutExpired:
                    last_error = "SSH connection attempt timed out"
                    continue
                if probe.returncode == 0 and "XR26_SSH_READY" in probe.stdout:
                    return self
                last_error = probe.stderr.strip() or f"SSH exit code {probe.returncode}"
                if self.proxy.poll() is not None:
                    break
                time.sleep(1)
            raise TimeoutError(f"Maintenance USB SSH unavailable for {udid}: {last_error}")
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_):
        if self.proxy is not None:
            self.proxy.terminate()
            try:
                self.proxy.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.proxy.kill()
                self.proxy.wait()
            self.proxy = None

    def run(self, command: str, data: bytes | None = None, timeout: int = 60) -> str:
        if data is None and "xr26_fastcopy --sync-tree " in command:
            return self.run_streamed(command, timeout=timeout)
        process = subprocess.run(["ssh", *self.options, command], input=data,
                                 capture_output=True, timeout=timeout)
        if process.returncode:
            raise RuntimeError(f"维护环境命令失败 ({process.returncode}): {command}\n"
                               + process.stderr.decode(errors="replace"))
        return process.stdout.decode(errors="replace")

    def run_file(self, command: str, source: Path, *, timeout: int = 600) -> str:
        """Stream a local file to an SSH command without loading it into memory."""
        with source.open("rb") as stream:
            process = subprocess.run(["ssh", *self.options, command], stdin=stream,
                                     capture_output=True, timeout=timeout)
        if process.returncode:
            raise RuntimeError(f"USB SSH file transfer failed ({process.returncode}): {command}\n"
                               + process.stderr.decode(errors="replace"))
        return process.stdout.decode(errors="replace")

    def write_verified(self, source: Path, basename: str, *,
                       expected_old_sha256: str | None = None, timeout: int = 600) -> dict:
        from .disk_transfer import write_verified
        return write_verified(self, source, basename,
                              expected_old_sha256=expected_old_sha256, timeout=timeout)

    def run_streamed(self, command: str, *, timeout: int = 7200,
                     heartbeat_interval: float = 15) -> str:
        """Display copy output immediately and keep showing elapsed time during silence."""
        process = subprocess.Popen(["ssh", *self.options, command], stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT)
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ)
        output = bytearray()
        pending = bytearray()
        started = last_message = time.monotonic()
        try:
            while selector.get_map():
                now = time.monotonic()
                if now - started >= timeout:
                    raise TimeoutError(f"Maintenance tree copy exceeded {timeout} seconds: {command}")
                events = selector.select(min(1, heartbeat_interval, timeout - (now - started)))
                for key, _ in events:
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    output.extend(chunk)
                    pending.extend(chunk)
                    while b"\n" in pending:
                        line, _, rest = pending.partition(b"\n")
                        pending = bytearray(rest)
                        print(line.decode(errors="replace").rstrip("\r"), flush=True)
                        last_message = time.monotonic()
                now = time.monotonic()
                if now - last_message >= heartbeat_interval:
                    print(f"Copy still running: {now - started:.0f}s elapsed; waiting for the next device update", flush=True)
                    last_message = now
            if pending:
                print(pending.decode(errors="replace"), flush=True)
            remaining = max(0.01, timeout - (time.monotonic() - started))
            if process.wait(timeout=remaining):
                raise RuntimeError(f"Maintenance tree copy failed ({process.returncode}): {command}\n"
                                   + output.decode(errors="replace"))
            return output.decode(errors="replace")
        finally:
            selector.close()
            if process.poll() is None:
                process.kill()
                process.wait()
            process.stdout.close()

    def run_bytes(self, command: str, timeout: int = 60) -> bytes:
        process = subprocess.run(["ssh", *self.options, command], capture_output=True, timeout=timeout)
        if process.returncode:
            raise RuntimeError(f"维护环境命令失败 ({process.returncode}): {command}\n"
                               + process.stderr.decode(errors="replace"))
        return process.stdout

    def read_block(self, address: int) -> bytes:
        if address < 0:
            raise ValueError("负数 APFS 块地址")
        response = subprocess.run(["ssh", *self.options, f"/usr/local/bin/xr26_roleblock read {address}"],
                                  capture_output=True, timeout=20)
        if response.returncode or len(response.stdout) != 4096:
            raise RuntimeError(f"APFS 原始块读取失败: {address}")
        return response.stdout

    def read_blocks(self, address: int, count: int) -> bytes:
        """Read checkpoint blocks in one helper call, or grouped legacy calls."""
        if not isinstance(address, int) or not isinstance(count, int) or address < 0 or not 1 <= count <= 4096:
            raise ValueError("Invalid APFS block range")
        total = count * BLOCK_SIZE
        started = time.monotonic()
        print(f"Reading {count} APFS checkpoint blocks ({total / 2**20:.2f} MiB)", flush=True)
        if getattr(self, "_range_supported", True):
            command = f"/usr/local/bin/xr26_roleblock read-range {address} {count}"
            result = subprocess.run(["ssh", *self.options, command], capture_output=True, timeout=60)
            if result.returncode == 0:
                if len(result.stdout) != total:
                    raise RuntimeError(f"APFS range read is incomplete: {len(result.stdout)}/{total} bytes")
                self._range_supported = True
                _progress("Read APFS checkpoint region", total, total, started, final=True)
                return result.stdout
            # Old helpers reject unknown commands with usage and exit 2. A
            # genuine disk read error must propagate instead of being hidden.
            if result.returncode != 2 or b"usage:" not in result.stderr.lower():
                raise RuntimeError("APFS range read failed: " + result.stderr.decode(errors="replace"))
            self._range_supported = False
            print("Legacy APFS helper: grouping reads over SSH; a new maintenance build enables native range reads", flush=True)
        data = bytearray()
        for start in range(address, address + count, 16):
            end = min(start + 16, address + count)
            command = (f"i={start}; while [ \"$i\" -lt {end} ]; do "
                       "/usr/local/bin/xr26_roleblock read \"$i\" || exit $?; i=$((i+1)); done")
            chunk = self.run_bytes(command, timeout=60)
            if len(chunk) != (end - start) * BLOCK_SIZE:
                raise RuntimeError("APFS grouped read is incomplete")
            data.extend(chunk)
            _progress("Read APFS checkpoint region", len(data), total, started, final=end == address + count)
        return bytes(data)

    def _read_image_hash(self, path: str, total: int, *, local_prefix: Path | None = None) -> tuple[int, str]:
        """Read and hash bytes without depending on ls/stat/wc in the ramdisk."""
        digest = hashlib.sha384()
        local_digest = hashlib.sha384()
        local = local_prefix.open("rb") if local_prefix else None
        started = time.monotonic()
        done = 0
        process = subprocess.Popen(["ssh", *self.options, f"/bin/cat {_quote(path)}"],
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            while chunk := process.stdout.read(8 * 1024**2):
                digest.update(chunk)
                done += len(chunk)
                if done > total:
                    raise ValueError(f"Saved image is larger than the selected source: {path}")
                if local is not None:
                    local_digest.update(local.read(len(chunk)))
                if done == total or done % (64 * 1024**2) < len(chunk):
                    _progress(f"Verify saved {Path(path).name}", done, total, started)
            stderr = process.stderr.read()
            if process.wait(timeout=3600):
                raise RuntimeError(f"Image readback failed: {path}\n{stderr.decode(errors='replace')}")
            if local is not None and digest.digest() != local_digest.digest():
                raise ValueError(f"Saved partial image does not match the selected source prefix: {path}; saved bytes preserved")
            _progress(f"Verify saved {Path(path).name}", done, total, started, final=True)
            return done, digest.hexdigest()
        finally:
            if local is not None:
                local.close()
            if process.poll() is None:
                process.kill()
                process.wait()
            process.stdout.close()
            process.stderr.close()

    def _image_exists(self, path: str) -> bool:
        output = self.run(f"[ -f {_quote(path)} ] && echo YES || echo NO").strip()
        if output not in ("YES", "NO"):
            raise ValueError(f"Cannot determine whether a saved image exists: {path}")
        return output == "YES"

    def _remote_image_size(self, path: str) -> int:
        """Only read directory metadata using mtree from the stock ramdisk."""
        parent = str(Path(path).parent)
        name = Path(path).name
        tree = self.run(f"/usr/sbin/mtree -c -k type,size -p {_quote(parent)}")
        tree = re.sub(r"\\\s*\n\s*", " ", tree)
        match = re.search(r"^\s*(?:\./)?" + re.escape(name) + r"\s+([^\n]+)", tree, re.M)
        size = re.search(r"\bsize=(\d+)\b", match.group(1)) if match else None
        if not size:
            raise ValueError(f"Cannot read saved image size from mtree: {path}")
        return int(size.group(1))

    def upload_verified(self, source: Path, destination: str, expected_sha384: str) -> None:
        partial = destination + ".partial"
        self.run(f"/bin/mkdir -p {_quote(str(Path(destination).parent))}")
        total = source.stat().st_size
        if total <= 0:
            raise ValueError(f"Source image is empty: {source}")
        strict = getattr(self, "verify_transfers", True)
        if self._image_exists(destination):
            if strict:
                print(f"Found staged image {destination}; checking it for reuse", flush=True)
                size, digest = self._read_image_hash(destination, total)
            else:
                size, digest = self._remote_image_size(destination), None
            if size != total or (strict and digest != expected_sha384):
                raise ValueError(f"Staged image does not match the selected IPSW: {destination}; saved bytes preserved")
            print(f"Reusing staged {source.name}; no upload required", flush=True)
            return
        offset = 0
        if self._image_exists(partial):
            if strict:
                print(f"Checking saved partial upload {partial}", flush=True)
                offset, prefix_hash = self._read_image_hash(partial, total, local_prefix=source)
            else:
                offset, prefix_hash = self._remote_image_size(partial), None
            if offset > total:
                raise ValueError(f"Saved partial image is larger than source: {partial}")
            if offset == total:
                if strict and prefix_hash != expected_sha384:
                    raise ValueError(f"Complete partial image SHA-384 mismatch: {partial}")
                self.run(f"/bin/mv {_quote(partial)} {_quote(destination)}")
                print(f"Reusing complete partial upload {source.name}; no upload required", flush=True)
                return
        print(f"Uploading {source.name} to {destination} ({total / 2**30:.2f} GiB) from {offset / 2**20:,.1f} MiB", flush=True)
        started = time.monotonic()
        if offset < total:
            redirect = ">>" if offset else ">"
            process = subprocess.Popen(["ssh", *self.options, f"/bin/cat {redirect} {_quote(partial)}"],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            done = offset
            try:
                with source.open("rb") as stream:
                    stream.seek(offset)
                    while chunk := stream.read(8 * 1024**2):
                        process.stdin.write(chunk)
                        done += len(chunk)
                        if done == total or done % (64 * 1024**2) < len(chunk):
                            _progress(f"Upload {source.name}", done, total, started, start_bytes=offset)
                process.stdin.close()
                stderr = process.stderr.read()
                if process.wait(timeout=3600):
                    raise RuntimeError(f"Image upload failed: {source.name}\n{stderr.decode(errors='replace')}")
                _progress(f"Upload {source.name}", done, total, started, final=True, start_bytes=offset)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                process.stdin.close()
                process.stdout.close()
                process.stderr.close()
        if strict:
            print(f"Reading back {destination} ({total / 2**30:.2f} GiB)")
            size, digest = self._read_image_hash(partial, total)
        else:
            size, digest = self._remote_image_size(partial), None
        if size != total or (strict and digest != expected_sha384):
            raise ValueError(f"Device image readback mismatch: {destination}; partial file preserved")
        self.run(f"/bin/mv {_quote(partial)} {_quote(destination)}")

    def sync_image(self, staged: str, destination: str) -> str:
        output = self.run(f"/usr/sbin/hdik -nomount {_quote(staged)}", timeout=120)
        source_dev, base = image_devices(output)
        source_mounted = False
        try:
            scratch = "/mnt_img"
            ensure_mounted(self, source_dev, scratch, readonly=True,
                           command=f"/sbin/mount_apfs -o ro {_quote(source_dev)} {scratch} || "
                                   f"/sbin/mount_hfs -o ro {_quote(source_dev)} {scratch}")
            source_mounted = True
            print(f"Syncing staged image tree {staged} -> {destination}; this can take several minutes", flush=True)
            result = self.run(f"/usr/local/bin/xr26_fastcopy --sync-tree {scratch} {_quote(destination)}",
                              timeout=7200)
            if not re.search(r"\berrors=0\b", result):
                raise ValueError(f"Fastcopy did not report zero errors: {destination}")
            print(f"Finished syncing {destination}", flush=True)
            return result
        finally:
            try:
                if source_mounted:
                    self.run("/usr/local/bin/xr26_fastcopy --umount /mnt_img", timeout=120)
            finally:
                try:
                    self.run(f"/usr/sbin/hdik -e {_quote(base)}", timeout=120)
                except RuntimeError as error:
                    if not source_mounted:
                        print(f"Temporary image {base} could not be ejected after mount failure: {error}", flush=True)
                        # Keep the original mount conflict as the reported failure.
                    else:
                        # Unmounting the image's filesystem does not detach its
                        # backing file. A leaked attachment keeps the staging
                        # volume busy even after the DMG pathname is deleted.
                        present = self.run(f"if [ -e {_quote(base)} ]; then echo PRESENT; else echo GONE; fi").strip()
                        if present == "GONE":
                            print(f"Temporary image {base} is already detached; continuing after hdik eject warning", flush=True)
                        else:
                            raise RuntimeError(f"Temporary image {base} is still attached; its backing volume cannot "
                                               f"be safely unmounted. Copied files are retained.\n{error}") from error


def _layout(remote) -> tuple[dict[str, str], dict]:
    volumes = parse_volumes(remote.run(VOLUME_COMMAND))
    result = assess(volumes, remote.run(IDENTITY_COMMAND))
    if not result["layout_valid"]:
        raise ValueError("原生卷布局不匹配: " + "; ".join(result["issues"]))
    return volumes, result


def populate(plan: dict, remote) -> dict:
    """Populate only the three named XR26 volumes after live identity checks."""
    volumes, before = _layout(remote)
    for name, device in EXPECTED_DEVICES.items():
        if name in volumes and volumes[name] != device:
            raise ValueError(f"{name} 不在预期设备节点 {device}")
        if name not in volumes and device in volumes.values():
            raise ValueError(f"预期目标设备节点已被其他卷占用: {device}")
    native_before = before["native_volumes"]
    created = []
    mounted = []
    completed = []
    try:
        for name in EXPECTED_DEVICES:
            if name not in volumes:
                remote.run(f"/sbin/newfs_apfs -A -v {_quote(name)} /dev/disk1", timeout=120)
                created.append(name)
                volumes, after = _layout(remote)
                if after["native_volumes"] != native_before or volumes.get(name) != EXPECTED_DEVICES[name]:
                    raise ValueError(f"创建 {name} 后卷布局不符合预期，停止后续写入")
                ensure_mounted(remote, EXPECTED_DEVICES[name], MOUNTS[name])
                mounted.append(name)
                marker = MOUNTS[name] + "/.xr26-install-state.json"
                remote.run(f"/bin/cat > {_quote(marker)}",
                           _marker_content(name, plan["target_volumes"][name]["sha384"], "in_progress"))
        for name, device in EXPECTED_DEVICES.items():
            if name not in mounted:
                ensure_mounted(remote, device, MOUNTS[name])
                mounted.append(name)
        for name in ORDER:
            record = plan["target_volumes"][name]
            mount = MOUNTS[name]
            marker = mount + "/.xr26-install-state.json"
            existing = remote.run(f"/bin/cat {_quote(marker)} 2>/dev/null || true").strip()
            expected_complete = _marker_content(name, record["sha384"], "complete").decode().strip()
            expected_started = _marker_content(name, record["sha384"], "in_progress").decode().strip()
            expected_synced = _marker_content(name, record["sha384"], "files_synced").decode().strip()
            if existing == expected_complete:
                print(f"Resume: {name} is already complete; skipping upload and copy", flush=True)
                completed.append(name)
                continue
            if existing and existing not in (expected_started, expected_synced):
                raise ValueError(f"目标卷已有不匹配的安装标记: {name}")
            if not existing and name not in created:
                raise ValueError(f"已有 {name} 卷缺少安装标记，拒绝覆盖")
            stage_mount = "/mnt11" if name == "XR26-System" else "/mnt9"
            staged = stage_mount + "/_xr26_stage/" + name + ".dmg"
            if existing != expected_synced:
                remote.run(f"/bin/cat > {_quote(marker)}", _marker_content(name, record["sha384"], "in_progress"))
                remote.upload_verified(Path(record["image"]), staged, record["sha384"])
                remote.sync_image(staged, mount)
                remote.run(f"/bin/cat > {_quote(marker)}", _marker_content(name, record["sha384"], "files_synced"))
            else:
                print(f"Resume: {name} files are synced; finishing cleanup", flush=True)
            remote.run(f"/bin/rm -f {_quote(staged)} {_quote(staged + '.partial')}")
            remote.run(f"/bin/cat > {_quote(marker)}", _marker_content(name, record["sha384"], "complete"))
            completed.append(name)
    finally:
        cleanup_errors = []
        for name in reversed(mounted):
            try:
                remote.run(f"/usr/local/bin/xr26_fastcopy --umount {_quote(MOUNTS[name])}", timeout=120)
            except Exception as error:
                cleanup_errors.append(f"{name}: {error}")
    if cleanup_errors:
        raise RuntimeError("目标卷安全卸载失败: " + "; ".join(cleanup_errors))
    for name, device in EXPECTED_DEVICES.items():
        remote.run(f"/sbin/fsck_apfs -q -y {_quote(device)}", timeout=1200)
    final_volumes, final = _layout(remote)
    if final["native_volumes"] != native_before or any(
            final_volumes.get(name) != device for name, device in EXPECTED_DEVICES.items()):
        raise ValueError("安装后卷布局与原生卷位置发生变化")
    return {"created": created, "completed": completed, "native_volume_names_unchanged": True,
            "preboot_modified": False, "native_data_role_modified": False,
            "boot_package_installed": False, "device_boot_verified": False}
