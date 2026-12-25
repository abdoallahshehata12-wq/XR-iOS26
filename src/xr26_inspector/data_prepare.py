"""Experimental XR26-Data creation and seed stage before the APFS role swap."""
from __future__ import annotations

import json
import re

from .apfs_container import ContainerReader
from .role_apply import verify_identity
from .system_deploy import EXPECTED_DEVICES, _layout

from .layout import XR26_MOUNTS

DATA_DEVICE = "/dev/disk1s12"
DATA_MOUNT = XR26_MOUNTS["XR26-SysOS"]
SYSTEM_MOUNT = XR26_MOUNTS["XR26-System"]

# The official 23A355 OS image has /private/var owned by mobile:staff with
# mode 0755.  fastcopy --sync-tree attempts to copy the source directory's
# metadata to the destination root, but its chown/chmod calls currently ignore
# errors.  Verify the result explicitly.  A root that UID 501 cannot traverse
# prevents preferences, caches and the first user session from opening.
DATA_ROOT_SPEC = b". type=dir uid=501 gid=20 mode=0755\n..\n"

# These directories are created by Apple's first Data initialization on a
# restored device.  The official OS image only contains a sparse /private/var
# skeleton, so a freshly seeded XR26-Data must create them before UMD_INIT.
# Keep this list data-only and generic: persona.kb/usersession.kb are generated
# by the device and are never copied from an older experiment.
BOOTSTRAP_DIRECTORIES = (
    ("keybags", 0, 0, "0755"),
    ("PersonaVolumes", 0, 0, "0755"),
    ("Users", 0, 0, "0755"),
    # LaunchServices runs as UID 501 and creates its database under /var/db.
    # The official 23A355 /private/var template owns both directories by 501:20.
    ("db", 501, 20, "0755"),
    ("db/lsd", 501, 20, "0755"),
    ("db/com.apple.xpc.launchd", 0, 0, "0755"),
    ("db/UserManagement", 0, 0, "0755"),
    ("Logs/CrashReporter", 0, 0, "0755"),
    ("mobile/tmp", 501, 501, "1777"),
)


def _roles(remote) -> dict[str, dict]:
    return {item["name"]: item for item in ContainerReader(remote.read_block).volumes()}


def _ensure_data_root_metadata(remote) -> bool:
    """Give the mounted Data root the metadata of official /private/var.

    This only changes the root inode, never its children.  It is safe to call
    again on an already seeded volume and reports whether a repair was needed.
    """
    remote.run(f"[ -d {DATA_MOUNT} ] && [ ! -L {DATA_MOUNT} ]")
    check = f'/usr/sbin/mtree -e -p {DATA_MOUNT} || [ "$?" -eq 2 ]'
    if not remote.run(check, DATA_ROOT_SPEC).strip():
        return False
    remote.run(f"/usr/sbin/mtree -U -e -p {DATA_MOUNT} >/dev/null", DATA_ROOT_SPEC)
    if remote.run(check, DATA_ROOT_SPEC).strip():
        raise ValueError("XR26-Data root metadata differs from official /private/var")
    return True


def _ensure_bootstrap_directories(remote) -> dict:
    """Create the generic Data layout Apple expects before user session init.

    ``mtree -U`` is used for ownership and mode because the maintenance
    ramdisk does not provide a reliable chmod/chown pair.  This function never
    writes persona.kb, usersession.kb, activation records or device identity.
    """
    changed = []
    for relative, uid, gid, mode in BOOTSTRAP_DIRECTORIES:
        target = f"{DATA_MOUNT}/{relative}"
        parent = target.rsplit("/", 1)[0]
        current = DATA_MOUNT
        for part in relative.split("/"):
            current += "/" + part
            if remote.run(f"[ -L {current} ] && echo LINK || echo CLEAR").strip() != "CLEAR":
                raise ValueError(f"XR26-Data bootstrap path is a symlink: {current}")
        existed = remote.run(f"[ -d {target} ] && echo PRESENT || echo ABSENT").strip()
        if existed not in ("PRESENT", "ABSENT"):
            raise ValueError(f"Cannot inspect XR26-Data bootstrap directory: {relative}")
        remote.run(f"/bin/mkdir -p {target}")
        remote.run(f"[ -d {target} ] && [ ! -L {target} ]")
        if existed == "ABSENT":
            changed.append(relative)
        name = target.rsplit("/", 1)[1]
        spec = (". type=dir\n"
                f"  {name} type=dir uid={uid} gid={gid} mode={mode}\n"
                "..\n").encode()
        check = f'/usr/sbin/mtree -e -p {parent} || [ "$?" -eq 2 ]'
        if remote.run(check, spec).strip():
            remote.run(f"/usr/sbin/mtree -U -e -p {parent} >/dev/null", spec)
            if relative not in changed:
                changed.append(relative)
        if remote.run(check, spec).strip():
            raise ValueError(f"XR26-Data bootstrap directory metadata differs: {relative}")
    return {"directories": [item[0] for item in BOOTSTRAP_DIRECTORIES],
            "changed": changed, "persona_files_generated_on_device": False}


def prepare(remote, expected_ecid: int, *, execute: bool = False) -> dict:
    verify_identity(remote, expected_ecid)
    volumes, _ = _layout(remote)
    for name, path in EXPECTED_DEVICES.items():
        if volumes.get(name) != path:
            raise ValueError(f"缺少已填充的 XR26 目标卷: {name}")
    if volumes.get("XR26-Data") not in (None, DATA_DEVICE):
        raise ValueError("XR26-Data 不在预期设备节点")
    if "XR26-Data" not in volumes and DATA_DEVICE in volumes.values():
        raise ValueError("目标 Data 设备节点已被占用")
    roles = _roles(remote)
    if roles.get("Data", {}).get("role") != 0x40 or roles["Data"]["unencrypted"]:
        raise ValueError("原生 Data 角色状态不符合切换前预期")
    if "XR26-Data" in roles and (roles["XR26-Data"]["role"], roles["XR26-Data"]["unencrypted"]) != (0x20, True):
        raise ValueError("现有 XR26-Data 角色或加密状态异常")
    result = {"device_ecid_verified": True, "target_device": DATA_DEVICE,
              "xr26_data_exists": "XR26-Data" in volumes,
              "native_data_role": 0x40, "device_write_performed": False}
    if not execute:
        return result
    if re.search(r"/dev/disk1s\d+", remote.run("/sbin/mount")):
        raise ValueError("内部 APFS 卷仍已挂载")
    remote.run(f"/sbin/mount_apfs -o ro {EXPECTED_DEVICES['XR26-System']} {SYSTEM_MOUNT}", timeout=120)
    try:
        preflight_marker = remote.run(f"/bin/cat {SYSTEM_MOUNT}/.xr26-install-state.json 2>/dev/null || true").strip()
        try:
            preflight_origin = json.loads(preflight_marker)
        except json.JSONDecodeError as error:
            raise ValueError("XR26-System 缺少本工具的已完成标记") from error
        if preflight_origin.get("volume") != "XR26-System" or preflight_origin.get("state") != "complete":
            raise ValueError("XR26-System 尚未完成镜像填充")
    finally:
        remote.run(f"/usr/local/bin/xr26_fastcopy --umount {SYSTEM_MOUNT}", timeout=120)
    created = False
    if "XR26-Data" not in volumes:
        remote.run("/sbin/newfs_apfs -A -R i -v XR26-Data /dev/disk1", timeout=120)
        created = True
        volumes, _ = _layout(remote)
        if volumes.get("XR26-Data") != DATA_DEVICE:
            raise ValueError("创建 XR26-Data 后设备节点不符合预期")
        roles = _roles(remote)
        if (roles["XR26-Data"]["role"], roles["XR26-Data"]["unencrypted"]) != (0x20, True):
            raise ValueError("新 Data 卷角色或非加密状态不符合预期")
    mounted = []
    try:
        remote.run(f"/sbin/mount_apfs -o ro {EXPECTED_DEVICES['XR26-System']} {SYSTEM_MOUNT}", timeout=120)
        mounted.append(SYSTEM_MOUNT)
        remote.run(f"/sbin/mount_apfs {DATA_DEVICE} {DATA_MOUNT}", timeout=120)
        mounted.append(DATA_MOUNT)
        system_marker = remote.run(f"/bin/cat {SYSTEM_MOUNT}/.xr26-install-state.json 2>/dev/null || true").strip()
        try:
            origin = json.loads(system_marker)
        except json.JSONDecodeError as error:
            raise ValueError("XR26-System 缺少本工具的已完成标记") from error
        if origin.get("volume") != "XR26-System" or origin.get("state") != "complete":
            raise ValueError("XR26-System 尚未完成镜像填充")
        if origin != preflight_origin:
            raise ValueError("XR26-System 标记在创建 Data 卷期间发生变化")
        marker = f"{DATA_MOUNT}/.xr26-data-state.json"
        existing = remote.run(f"/bin/cat {marker} 2>/dev/null || true").strip()
        desired = {"source_sha384": origin["sha384"], "state": "complete"}
        skip_copy = False
        if existing:
            observed = json.loads(existing)
            if observed == desired:
                result.update(device_write_performed=created, data_seeded=True, reused=True)
                skip_copy = True
                print("Resume: XR26-Data is already complete; skipping initialization copy", flush=True)
            elif observed != {**desired, "state": "in_progress"}:
                raise ValueError("XR26-Data 存在不匹配的断点标记")
        elif not created:
            raise ValueError("已有 XR26-Data 卷缺少断点标记，拒绝覆盖")
        layout = {"directories": [item[0] for item in BOOTSTRAP_DIRECTORIES],
                  "changed": [], "persona_files_generated_on_device": False}
        root_metadata_changed = False
        if not skip_copy:
            remote.run(f"/bin/cat > {marker}", (json.dumps({**desired, "state": "in_progress"}) + "\n").encode())
            source = remote.run(f"if [ -d {SYSTEM_MOUNT}/private/var_template ]; then echo var_template; "
                                f"elif [ -d {SYSTEM_MOUNT}/private/var ]; then echo var; fi").strip()
            if source not in ("var", "var_template"):
                raise ValueError("XR26-System 缺少 Data 模板")
            copied = remote.run(f"/usr/local/bin/xr26_fastcopy --sync-tree "
                                f"{SYSTEM_MOUNT}/private/{source} {DATA_MOUNT}", timeout=7200)
            if not re.search(r"\berrors=0\b", copied):
                raise ValueError("XR26-Data 同步未报告零错误")
            root_metadata_changed = _ensure_data_root_metadata(remote)
            layout = _ensure_bootstrap_directories(remote)
            remote.run(f"/bin/cat > {marker}", (json.dumps(desired) + "\n").encode())
            result.update(device_write_performed=True, data_seeded=True, reused=False,
                          source=source, copy_result=copied.strip()[:240])
        else:
            root_metadata_changed = _ensure_data_root_metadata(remote)
            layout = _ensure_bootstrap_directories(remote)
            result["device_write_performed"] |= root_metadata_changed or bool(layout["changed"])
        layout["root_metadata_changed"] = root_metadata_changed
        result["data_bootstrap_layout"] = layout
    finally:
        for mount in reversed(mounted):
            remote.run(f"/usr/local/bin/xr26_fastcopy --umount {mount}", timeout=120)
    remote.run(f"/sbin/fsck_apfs -q -y {DATA_DEVICE}", timeout=1200)
    # Copying files does not change APFS volume roles. The role-application
    # stage locates and validates fresh superblocks again before raw writes.
    return result


def repair_existing_layout(remote, expected_ecid: int, *, execute: bool = False) -> dict:
    """Repair only generic Data directories on an already-created XR26-Data.

    This is the resumable path for installations made before the bootstrap
    layout was added to ``prepare``.  It never formats Data, changes APFS
    roles, or fabricates persona/session files.
    """
    verify_identity(remote, expected_ecid)
    volumes, _ = _layout(remote)
    roles = _roles(remote)
    if volumes.get("XR26-Data") != DATA_DEVICE:
        raise ValueError("XR26-Data is not at the expected disk1s12 node")
    native = roles.get("Data", {})
    xr26 = roles.get("XR26-Data", {})
    if (native.get("role"), native.get("unencrypted"),
            xr26.get("role"), xr26.get("unencrypted")) not in (
                (0x40, False, 0x20, True), (0, False, 0x40, True)):
        raise ValueError("Data roles or encryption state differ from the verified XR26 layouts")
    result = {"target_device": DATA_DEVICE, "device_ecid_verified": True,
              "device_write_performed": False, "dry_run": not execute}
    if not execute:
        return result
    if re.search(r"/dev/disk1s\d+", remote.run("/sbin/mount")):
        raise ValueError("An internal APFS volume is already mounted")
    remote.run(f"/sbin/mount_apfs {DATA_DEVICE} {DATA_MOUNT}", timeout=120)
    try:
        root_metadata_changed = _ensure_data_root_metadata(remote)
        layout = _ensure_bootstrap_directories(remote)
        layout["root_metadata_changed"] = root_metadata_changed
        result.update(device_write_performed=root_metadata_changed or bool(layout["changed"]),
                      data_bootstrap_layout=layout)
    finally:
        remote.run(f"/usr/local/bin/xr26_fastcopy --umount {DATA_MOUNT}", timeout=120)
    remote.run(f"/sbin/fsck_apfs -q -y {DATA_DEVICE}", timeout=1200)
    return result
