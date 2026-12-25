"""Stage XR camera resources and initialize software keychain on new XR26 volumes."""
from __future__ import annotations

import hashlib
import os
import plistlib
import re

from . import audio_tunings
from .role_apply import verify_identity
from .system_deploy import _layout

from .layout import (
    XR26_DATA_DEVICE,
    NATIVE_SYSTEM_DEVICE,
    NATIVE_SYSTEM_MOUNT,
    PREBOOT_DEVICE,
    XR26_EXPECTED_DEVICES,
    XR26_MOUNTS,
)

_SYS_MNT = XR26_MOUNTS["XR26-System"]
_DATA_MNT = XR26_MOUNTS["XR26-SysOS"]
_PREBOOT_MNT = XR26_MOUNTS["XR26-AppOS"]
_DATA_DEV = XR26_EXPECTED_DEVICES["XR26-SysOS"]

NATIVE_CAMERA = f"{NATIVE_SYSTEM_MOUNT}/System/Library/PrivateFrameworks/CMCapture.framework/N841"
NATIVE_AFPP = f"{NATIVE_SYSTEM_MOUNT}/System/Library/Isp/afpp/n841/ispane.afpp"
SYSTEM_CAMERA = f"{_SYS_MNT}/System/Library/PrivateFrameworks/CMCapture.framework"
SYSTEM_AFPP = f"{_SYS_MNT}/System/Library/Isp/afpp/n841/ispane.afpp"
SYSTEM_ISP = f"{_SYS_MNT}/usr/standalone/firmware/FUD/ISP.img4"
SYSTEM_MULTITOUCH = f"{_SYS_MNT}/usr/standalone/firmware/FUD/Multitouch.img4"


def _stage_multitouch(remote, active: str) -> dict:
    """Reuse this XR's signed native touch firmware from its own Preboot."""
    source = f"{_PREBOOT_MNT}/{active}/usr/standalone/firmware/FUD/Multitouch.img4"
    remote.run(f"[ -f {source} ] && [ ! -L {source} ]")
    payload = remote.run_bytes(f"/bin/cat {source}", timeout=120)
    if not (300_000 <= len(payload) <= 500_000 and b"IMG4" in payload[:32]
            and b"IM4P" in payload[:64] and b"IM4M" in payload[-20_000:]):
        raise ValueError("Native XR Preboot Multitouch IMG4 is incomplete")
    remote.run(f"[ ! -L {SYSTEM_MULTITOUCH} ]")
    present = remote.run(f"[ -f {SYSTEM_MULTITOUCH} ] && echo YES || echo NO").strip()
    if present not in {"YES", "NO"}:
        raise ValueError("Cannot inspect XR26 Multitouch firmware")
    if present == "YES":
        if remote.run_bytes(f"/bin/cat {SYSTEM_MULTITOUCH}", timeout=120) != payload:
            raise ValueError("Existing XR26 Multitouch firmware differs from native Preboot")
    else:
        remote.run(f"/bin/cat > {SYSTEM_MULTITOUCH}", payload, timeout=120)
    spec = (". type=dir\n"
            f"  Multitouch.img4 type=file uid=0 gid=0 mode=0644 size={len(payload)}\n"
            "..\n").encode()
    parent = SYSTEM_MULTITOUCH.rsplit("/", 1)[0]
    remote.run(f"/usr/sbin/mtree -U -e -p {parent} >/dev/null", spec)
    if remote.run(f"/usr/sbin/mtree -e -p {parent}", spec).strip():
        raise ValueError("XR26 Multitouch firmware metadata differs")
    if remote.run_bytes(f"/bin/cat {SYSTEM_MULTITOUCH}", timeout=120) != payload:
        raise ValueError("XR26 Multitouch firmware readback differs")
    return {"source": source, "sha256": hashlib.sha256(payload).hexdigest(),
            "bytes": len(payload), "reused": present == "YES"}


def _copy_tree(remote, source: str, destination: str) -> None:
    result = remote.run(f"/usr/local/bin/xr26_fastcopy --sync-tree {source} {destination}", timeout=7200)
    if not re.search(r"\berrors=0\b", result):
        raise ValueError(f"XR 原生资源复制未报告零错误: {destination}")


def _initialize_keychain(remote) -> dict:
    remote.run("/bin/mkdir -p /mnt10/root/Library /mnt10/Keychains/xra1n-keychain-blobs")
    remote.run("/bin/cat > /mnt9/usr/lib/.xra1n-keychain", b"1\n")
    remote.run("/bin/cat > /mnt10/root/Library/.xra1n-keychain", b"1\n")
    master = "/mnt10/Keychains/xra1n-keychain.master"
    exists = remote.run(f"[ -f {master} ] && echo YES || echo NO").strip()
    if exists not in ("YES", "NO"):
        raise ValueError("无法判断 Keychain 主密钥状态")
    generated = exists == "NO"
    expected = os.urandom(32) if generated else remote.run_bytes(f"/bin/cat {master}")
    if len(expected) != 32:
        raise ValueError("Keychain 主密钥长度错误")
    if generated:
        remote.run(f"/bin/cat > {master}", expected)
    if remote.run_bytes(f"/bin/cat {master}") != expected:
        raise ValueError("Keychain 主密钥回读不符")
    system_spec = (". type=dir\n"
                   "  .xra1n-keychain type=file uid=0 gid=0 mode=0644 size=2\n"
                   "..\n").encode()
    remote.run("/usr/sbin/mtree -U -e -p /mnt9/usr/lib >/dev/null", system_spec)
    if remote.run("/usr/sbin/mtree -e -p /mnt9/usr/lib", system_spec).strip():
        raise ValueError("系统 Keychain 标记权限校验失败")
    spec = ("/set type=file uid=0 gid=0 mode=0644\n"
            ". type=dir\n"
            "root type=dir uid=0 gid=0 mode=0750\n"
            "  Library type=dir uid=0 gid=0 mode=0755\n"
            "    .xra1n-keychain size=2\n"
            "  ..\n"
            "..\n"
            "Keychains type=dir uid=64 gid=0 mode=0755\n"
            "  xra1n-keychain.master uid=64 gid=0 mode=0600 size=32\n"
            "  xra1n-keychain-blobs type=dir uid=64 gid=0 mode=0700\n"
            "  ..\n"
            "..\n"
            "..\n").encode()
    remote.run("/usr/sbin/mtree -U -e -p /mnt10 >/dev/null", spec)
    if remote.run("/usr/sbin/mtree -e -p /mnt10", spec).strip():
        raise ValueError("Keychain 文件权限与大小校验失败")
    return {"master_generated": generated, "master_sha256": hashlib.sha256(expected).hexdigest()}


def _enable_camera_services(remote) -> list[str]:
    directory = "/mnt10/db/com.apple.xpc.launchd"
    names = ("com.apple.applecamerad", "com.apple.cameracaptured", "com.apple.dietapplecamerad")
    changed = []
    for filename in ("disabled.plist", "disabled.501.plist"):
        path = directory + "/" + filename
        if remote.run(f"[ -f {path} ] && echo YES || echo NO").strip() != "YES":
            continue
        raw = remote.run_bytes(f"/bin/cat {path}")
        content = plistlib.loads(raw)
        if not isinstance(content, dict):
            raise ValueError(f"相机服务禁用清单格式错误: {filename}")
        if any(name in content for name in names):
            for name in names:
                content.pop(name, None)
            updated = plistlib.dumps(content, fmt=plistlib.FMT_XML, sort_keys=True)
            spec = (". type=dir\n" + f"  {filename} type=file uid=0 gid=0 mode=0644 flags=none\n" + "..\n").encode()
            remote.run(f"/usr/sbin/mtree -U -e -p {directory} >/dev/null", spec)
            remote.run(f"/bin/cat > {path}", updated)
            if plistlib.loads(remote.run_bytes(f"/bin/cat {path}")) != content:
                raise ValueError(f"相机服务禁用清单回读不符: {filename}")
            changed.append(filename)
    return changed


def stage(remote, expected_ecid: int, *, execute: bool = False) -> dict:
    verify_identity(remote, expected_ecid)
    volumes, _ = _layout(remote)
    if volumes.get("System") != NATIVE_SYSTEM_DEVICE or volumes.get("Preboot") != PREBOOT_DEVICE:
        raise ValueError("XR 原生 System/Preboot 卷位置不符")
    if volumes.get("XR26-System") != XR26_EXPECTED_DEVICES["XR26-System"] or volumes.get("XR26-Data") != XR26_DATA_DEVICE:
        raise ValueError("XR26-System/Data 卷位置不符")
    result = {"device_ecid_verified": True, "device_write_performed": False}
    if not execute:
        return result
    if re.search(r"/dev/disk1s\d+", remote.run("/sbin/mount")):
        raise ValueError("内部 APFS 卷仍已挂载")
    mounted = []
    try:
        for device, mount, readonly in ((NATIVE_SYSTEM_DEVICE, NATIVE_SYSTEM_MOUNT, True),
                                        (PREBOOT_DEVICE, _PREBOOT_MNT, True),
                                        (XR26_EXPECTED_DEVICES["XR26-System"], _SYS_MNT, False),
                                        (XR26_DATA_DEVICE, _DATA_MNT, False)):
            remote.run(f"/sbin/mount_apfs {'-o ro ' if readonly else ''}{device} {mount}", timeout=120)
            mounted.append(mount)
        remote.run(f"[ -d {NATIVE_CAMERA} ] && [ -f {NATIVE_AFPP} ]")
        active = remote.run(f"/bin/cat {_PREBOOT_MNT}/active").strip()
        if not re.fullmatch(r"[0-9A-Fa-f]{96}", active):
            raise ValueError("原生 Preboot active 哈希无效")
        original_isp = f"{_PREBOOT_MNT}/{active}/usr/standalone/firmware/FUD/ISP.img4"
        remote.run(f"[ -f {original_isp} ]")
        _copy_tree(remote, NATIVE_CAMERA, SYSTEM_CAMERA + "/N841")
        _copy_tree(remote, NATIVE_CAMERA, SYSTEM_CAMERA + "/D79")
        camera_spec = (". type=dir uid=0 gid=0 mode=0755\n"
                       "  AVCaptureSession.plist type=file uid=0 gid=0 mode=0644\n"
                       "  CameraSetup.plist type=file uid=0 gid=0 mode=0644\n"
                       "..\n").encode()
        remote.run(f"/usr/sbin/mtree -U -e -p {SYSTEM_CAMERA}/D79 >/dev/null", camera_spec)
        if remote.run(f"/usr/sbin/mtree -e -p {SYSTEM_CAMERA}/D79", camera_spec).strip():
            raise ValueError("CMCapture/D79 文件权限校验失败")
        for rel in ("System/Library/Frameworks/MediaToolbox.framework/N841",
                    "System/Library/PrivateFrameworks/ACTFramework.framework/N841",
                    "System/Library/PrivateFrameworks/MediaExperience.framework/N841",
                    "System/Library/Audio/Tunings/N841"):
            if remote.run(f"[ -d /mnt1/{rel} ] && echo YES || echo NO").strip() == "YES":
                _copy_tree(remote, f"{NATIVE_SYSTEM_MOUNT}/" + rel, f"{_SYS_MNT}/" + rel)
        remote.run("/bin/mkdir -p /mnt9/System/Library/Isp/afpp/n841 /mnt9/usr/standalone/firmware/FUD")
        afpp = remote.run_bytes(f"/bin/cat {NATIVE_AFPP}")
        isp = remote.run_bytes(f"/bin/cat {original_isp}", timeout=120)
        remote.run(f"/bin/cat > {SYSTEM_AFPP}", afpp)
        remote.run(f"/bin/cat > {SYSTEM_ISP}", isp)
        if remote.run_bytes(f"/bin/cat {SYSTEM_AFPP}") != afpp or remote.run_bytes(f"/bin/cat {SYSTEM_ISP}", timeout=120) != isp:
            raise ValueError("XR ISP 资源回读不符")
        touch = _stage_multitouch(remote, active)
        remote.run(f"[ -f {SYSTEM_CAMERA}/D79/AVCaptureSession.plist ] && "
                   f"[ -f {SYSTEM_CAMERA}/D79/CameraSetup.plist ]")
        audio = audio_tunings.stage(remote)
        keychain = _initialize_keychain(remote)
        enabled = _enable_camera_services(remote)
        result.update(device_write_performed=True, camera_resources_ready=True,
                      isp_sha256=hashlib.sha256(isp).hexdigest(), keychain=keychain,
                      audio_tunings=audio,
                      multitouch=touch,
                      camera_service_plists_updated=enabled)
    finally:
        for mount in reversed(mounted):
            remote.run(f"/usr/local/bin/xr26_fastcopy --umount {mount}", timeout=120)
    for device in (XR26_EXPECTED_DEVICES["XR26-System"], XR26_DATA_DEVICE):
        remote.run(f"/sbin/fsck_apfs -q -y {device}", timeout=1200)
    return result
