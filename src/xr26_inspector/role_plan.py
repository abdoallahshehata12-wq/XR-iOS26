"""Offline byte-exact APFS Data-role transition plan, without device I/O."""
from __future__ import annotations

import hashlib
import os
import struct
from pathlib import Path

from .apfs_container import ContainerReader
from .apfs_role import ROLE_OFFSET, fletcher64, inspect_block
from .config import save


def _updated(block: bytes, role: int) -> bytes:
    changed = bytearray(block)
    struct.pack_into("<H", changed, ROLE_OFFSET, role)
    struct.pack_into("<Q", changed, 0, fletcher64(changed))
    result = bytes(changed)
    after = inspect_block(result)
    if after["role"] != role:
        raise ValueError("APFS 角色写入计划回读失败")
    differing = {index for index, (before, now) in enumerate(zip(block, result)) if before != now}
    if not differing.issubset(set(range(8)) | {ROLE_OFFSET, ROLE_OFFSET + 1}):
        raise ValueError("APFS 角色计划修改了其他字段")
    return result


def plan_native_data(native_block: bytes, xr26_block: bytes) -> dict:
    native = inspect_block(native_block)
    xr26 = inspect_block(xr26_block)
    if (native["name"], native["role"], native["unencrypted"]) != ("Data", 0x40, False):
        raise ValueError("原生 Data 超级块状态不符合预期")
    if (xr26["name"], xr26["role"], xr26["unencrypted"]) != ("XR26-Data", 0x20, True):
        raise ValueError("XR26-Data 超级块状态不符合预期")
    xr26_after = _updated(xr26_block, 0x40)
    native_after = _updated(native_block, 0x00)
    return {"write_order": ["XR26-Data", "Data"],
            "changes": {
                "XR26-Data": {"before_sha256": xr26["sha256"],
                              "after_sha256": hashlib.sha256(xr26_after).hexdigest(),
                              "old_role": 0x20, "new_role": 0x40},
                "Data": {"before_sha256": native["sha256"],
                         "after_sha256": hashlib.sha256(native_after).hexdigest(),
                         "old_role": 0x40, "new_role": 0x00}},
            "device_write_performed": False, "physical_blocks_verified": False}


def plan_files(native_file: Path, xr26_file: Path, report_path: Path) -> dict:
    result = plan_native_data(native_file.read_bytes(), xr26_file.read_bytes())
    result["inputs"] = {"Data": str(native_file.resolve()), "XR26-Data": str(xr26_file.resolve())}
    save(report_path, result)
    return result



def inspect_role_state(records: list[dict]) -> dict:
    """Read-only summary of Data/XR26-Data slots and roles without backups or writes."""
    names = [r.get("name") for r in records]
    duplicates = sorted({n for n in names if names.count(n) > 1})
    by_name = {r["name"]: r for r in records if "name" in r}
    native = by_name.get("Data")
    xr26 = by_name.get("XR26-Data")
    data_role_volumes = [r.get("name") for r in records if r.get("role") == 0x40]
    issues: list[str] = []
    if duplicates:
        issues.append(f"duplicate volume names: {duplicates}")
    if native is None:
        issues.append("missing Data volume")
    if xr26 is None:
        issues.append("missing XR26-Data volume")
    if native is not None and native.get("slot") != 2:
        issues.append(f"unexpected Data slot: {native.get('slot')}")
    if xr26 is not None and xr26.get("slot", 0) <= 8:
        issues.append(f"unexpected XR26-Data slot: {xr26.get('slot')}")
    state = (native.get("role"), xr26.get("role")) if (native and xr26) else None
    slots = (native.get("slot"), xr26.get("slot")) if (native and xr26) else None
    return {
        "volume_count": len(records),
        "volumes": [{"name": r.get("name"), "slot": r.get("slot"), "role": r.get("role")} for r in records],
        "has_native_data": native is not None,
        "has_xr26_data": xr26 is not None,
        "slots": slots,
        "reverse_slot_pair_matches_2_12": slots == (2, 12),
        "role_pair": state,
        "data_role_volumes": data_role_volumes,
        "live_plan_ready": len(issues) == 0,
        "issues": issues,
    }


def plan_live(read_block, output_dir: Path, *, records: list[dict] | None = None) -> dict:
    """Read current blocks, save exact backups, and compute a no-write role plan."""
    if records is None:
        records = ContainerReader(read_block).volumes()
    by_name = {record["name"]: record for record in records}
    if len(by_name) != len(records) or "Data" not in by_name or "XR26-Data" not in by_name:
        raise ValueError("APFS 卷名缺失或重复")
    native_record, xr26_record = by_name["Data"], by_name["XR26-Data"]
    if native_record["slot"] != 2 or xr26_record["slot"] <= 8:
        raise ValueError("Data 卷槽位不符合 XR 预期")
    if native_record["unencrypted"] or not xr26_record["unencrypted"]:
        raise ValueError("Data 卷加密状态不符合预期")
    native = read_block(native_record["physical_block"])
    xr26 = read_block(xr26_record["physical_block"])
    if hashlib.sha256(native).hexdigest() != native_record["sha256"] or hashlib.sha256(xr26).hexdigest() != xr26_record["sha256"]:
        raise ValueError("APFS 卷超级块在扫描后发生变化")
    state = (native_record["role"], xr26_record["role"])
    data_roles = [record["name"] for record in records if record["role"] == 0x40]
    expected_roles = ({(0x40, 0x20): ["Data"],
                       (0x40, 0x40): ["Data", "XR26-Data"],
                       (0x00, 0x40): ["XR26-Data"]}).get(state)
    if data_roles != expected_roles:
        raise ValueError(f"Data 角色卷数量或名称异常: {data_roles}")
    if state == (0x40, 0x40):
        native_backup = output_dir / "Data-before.bin"
        xr26_backup = output_dir / "XR26-Data-before.bin"
        if not native_backup.is_file() or not xr26_backup.is_file():
            raise ValueError("双 Data 角色中间态缺少先前备份")
        prior = plan_native_data(native_backup.read_bytes(), xr26_backup.read_bytes())
        if (hashlib.sha256(native).hexdigest() != prior["changes"]["Data"]["before_sha256"]
                or hashlib.sha256(xr26).hexdigest() != prior["changes"]["XR26-Data"]["after_sha256"]):
            raise ValueError("双 Data 角色中间态与已保存计划不匹配")
        prior.update(partially_applied=True, write_order=["Data"], physical_blocks_verified=True,
                     device_ecid_verified=False, blocks={"Data": native_record, "XR26-Data": xr26_record},
                     backups={"Data": str(native_backup), "XR26-Data": str(xr26_backup)})
        save(output_dir / "data-role-live-plan.json", prior)
        return prior
    if state == (0x00, 0x40):
        output_dir.mkdir(parents=True, exist_ok=True)
        report = {"already_applied": True, "device_write_performed": False,
                  "physical_blocks_verified": True, "blocks": {
                      "Data": native_record, "XR26-Data": xr26_record}}
        save(output_dir / "data-role-live-plan.json", report)
        return report
    if state != (0x40, 0x20):
        raise ValueError(f"Data 角色状态不符合前态或后态: {state}")
    plan = plan_native_data(native, xr26)
    output_dir.mkdir(parents=True, exist_ok=True)
    for label, block in (("Data", native), ("XR26-Data", xr26)):
        path = output_dir / (label + "-before.bin")
        if path.exists() and path.read_bytes() != block:
            raise ValueError(f"已有备份与当前设备不同: {path}")
        if not path.exists():
            with path.open("xb") as stream:
                stream.write(block)
                stream.flush()
                os.fsync(stream.fileno())
            if path.read_bytes() != block:
                raise ValueError(f"APFS 本地备份回读失败: {path}")
    plan["physical_blocks_verified"] = True
    plan["device_ecid_verified"] = False
    plan["blocks"] = {"Data": native_record, "XR26-Data": xr26_record}
    plan["backups"] = {label: str(output_dir / (label + "-before.bin")) for label in ("Data", "XR26-Data")}
    save(output_dir / "data-role-live-plan.json", plan)
    return plan


def plan_reverse_data(native_block: bytes, xr26_block: bytes) -> dict:
    """Plan the temporary V17-style Data roles from the completed XR26 layout."""
    native = inspect_block(native_block)
    xr26 = inspect_block(xr26_block)
    if (native["name"], native["role"], native["unencrypted"]) != ("Data", 0, False):
        raise ValueError("原生 Data 不在已完成安装的 role=0 状态")
    if (xr26["name"], xr26["role"], xr26["unencrypted"]) != ("XR26-Data", 0x40, True):
        raise ValueError("XR26-Data 不在已完成安装的 role=0x40 非加密状态")
    native_after = _updated(native_block, 0x40)
    xr26_after = _updated(xr26_block, 0x20)
    return {"direction": "temporary_first_boot",
            "write_order": ["Data", "XR26-Data"],
            "changes": {
                "Data": {"before_sha256": native["sha256"],
                         "after_sha256": hashlib.sha256(native_after).hexdigest(),
                         "old_role": 0, "new_role": 0x40},
                "XR26-Data": {"before_sha256": xr26["sha256"],
                              "after_sha256": hashlib.sha256(xr26_after).hexdigest(),
                              "old_role": 0x40, "new_role": 0x20}},
            "device_write_performed": False, "physical_blocks_verified": False}


def plan_reverse_live(read_block, output_dir: Path, *,
                      records: list[dict] | None = None) -> dict:
    """Save fresh block backups and plan a resumable temporary role reversal.

    The intermediate state has two Data-role volumes. It is accepted only if
    both original blocks were already backed up in this reverse-plan folder.
    """
    if records is None:
        records = ContainerReader(read_block).volumes()
    by_name = {record["name"]: record for record in records}
    if len(by_name) != len(records) or "Data" not in by_name or "XR26-Data" not in by_name:
        raise ValueError("APFS 卷名缺失或重复")
    native_record, xr26_record = by_name["Data"], by_name["XR26-Data"]
    if (native_record["slot"], xr26_record["slot"]) != (2, 12):
        raise ValueError("临时角色操作只支持当前 XR 的 Data 槽位 2/12")
    if native_record["unencrypted"] or not xr26_record["unencrypted"]:
        raise ValueError("Data 卷加密状态不符合预期")
    native = read_block(native_record["physical_block"])
    xr26 = read_block(xr26_record["physical_block"])
    if (hashlib.sha256(native).hexdigest() != native_record["sha256"]
            or hashlib.sha256(xr26).hexdigest() != xr26_record["sha256"]):
        raise ValueError("APFS 卷超级块在扫描后发生变化")
    state = (native_record["role"], xr26_record["role"])
    expected_names = {(0, 0x40): ["XR26-Data"],
                      (0x40, 0x40): ["Data", "XR26-Data"],
                      (0x40, 0x20): ["Data"]}.get(state)
    actual_names = [record["name"] for record in records if record["role"] == 0x40]
    if expected_names is None or actual_names != expected_names:
        raise ValueError(f"临时 Data 角色前态或中间态异常: {state}, {actual_names}")
    blocks = {"Data": native_record, "XR26-Data": xr26_record}
    report_path = output_dir / "reverse-data-role-live-plan.json"
    if state == (0x40, 0x20):
        report = {"direction": "temporary_first_boot", "already_applied": True,
                  "device_write_performed": False, "physical_blocks_verified": True,
                  "blocks": blocks}
        save(report_path, report)
        return report

    backups = {name: output_dir / (name + "-before-reverse.bin")
               for name in ("Data", "XR26-Data")}
    if state == (0x40, 0x40):
        if any(not path.is_file() or path.is_symlink() for path in backups.values()):
            raise ValueError("双 Data 角色中间态缺少可信的反向操作备份")
        prior = plan_reverse_data(backups["Data"].read_bytes(),
                                  backups["XR26-Data"].read_bytes())
        if (hashlib.sha256(native).hexdigest() != prior["changes"]["Data"]["after_sha256"]
                or hashlib.sha256(xr26).hexdigest() != prior["changes"]["XR26-Data"]["before_sha256"]):
            raise ValueError("双 Data 角色中间态与反向操作备份不匹配")
        prior.update(partially_applied=True, write_order=["XR26-Data"],
                     physical_blocks_verified=True, device_ecid_verified=False,
                     blocks=blocks, backups={name: str(path) for name, path in backups.items()})
        save(report_path, prior)
        return prior

    plan = plan_reverse_data(native, xr26)
    output_dir.mkdir(parents=True, exist_ok=True)
    for name, block in (("Data", native), ("XR26-Data", xr26)):
        path = backups[name]
        if path.is_symlink() or (path.exists() and path.read_bytes() != block):
            raise ValueError(f"已有反向操作备份与当前设备不同: {path}")
        if not path.exists():
            with path.open("xb") as stream:
                stream.write(block)
                stream.flush()
                os.fsync(stream.fileno())
            if path.read_bytes() != block:
                raise ValueError(f"APFS 反向操作备份回读失败: {path}")
    plan.update(physical_blocks_verified=True, device_ecid_verified=False,
                blocks=blocks, backups={name: str(path) for name, path in backups.items()})
    save(report_path, plan)
    return plan
