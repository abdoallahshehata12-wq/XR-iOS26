"""Repair generic userland prerequisites on an already installed XR26 system."""
from __future__ import annotations

import re
from pathlib import Path

from . import boot_transport, data_migration, data_prepare, disk_ssh, system_deploy
from .config import load, save
from .layout import XR26_EXPECTED_DEVICES, XR26_MOUNTS


def repair(config: dict, ssh_key: Path, ipsw_tool: Path, img4_tool: Path,
           *, execute: bool = False) -> dict:
    root = Path(config["workspace"]) / "xr26-inspector"
    custom = load(root / "make-custom.json")
    if custom.get("offline_prepared") is not True or custom.get("boot_candidates_ready") is not True:
        raise ValueError("An installed, source-built XR26 candidate is required")
    candidate = Path(custom.get("maintenance_candidate") or root / "maintenance-candidate-v12o")
    proof = boot_transport.validate_maintenance(candidate, hash_payloads=False)
    if proof["target"]["ECID"] <= 0:
        raise ValueError("Maintenance candidate has no target XR ECID")
    raw = root / "source-disk-bundle"
    source = load(raw / "readback.json")
    if source.get("input_ipsw_sha256") != custom.get("ipsw_sha256"):
        raise ValueError("The existing disk source bundle does not match the selected firmware")
    if not ssh_key.is_file() or not ipsw_tool.is_file() or not img4_tool.is_file():
        raise FileNotFoundError("Repair requires the existing SSH key, ipsw and img4 tools")

    state = {"target_ecid": f"{proof['target']['ECID']:016X}",
             "device_write_performed": False, "maintenance_ready": True,
             "system_images_reuploaded": False, "data_role_modified": False,
             "ticket_refresh_required": True}
    known = load(root / "live-role-plan/data-role-live-plan.json").get("blocks")
    if not execute:
        state["dry_run"] = True
        return state

    print("Refreshing only the disk TrustCache and raw boot source for signed SSH tools", flush=True)
    receiver_path = root / "disk-receiver/xr26_receive"
    receiver = receiver_path if receiver_path.is_file() else None
    extras = {disk_ssh.RECEIVER: receiver} if receiver is not None else None
    updated = disk_ssh.refresh_existing_disk_candidate(
        root, ipsw_tool, img4_tool, additional_binaries=extras) if extras else \
        disk_ssh.refresh_existing_disk_candidate(root, ipsw_tool, img4_tool)
    payloads = {name: Path(path) for name, path in updated["disk_ssh_binaries"].items()}
    trustcache = raw / "RestoreTrustCache.bin"
    with system_deploy.USBRemote(ssh_key, verify_transfers=False) as remote:
        print("Checking installed XR26-Data and its migration marker", flush=True)
        layout = data_prepare.repair_existing_layout(
            remote, proof["target"]["ECID"], execute=True)
        state["data_bootstrap_layout"] = layout
        state["device_write_performed"] |= layout["device_write_performed"]
        migration = data_migration.stage(remote, proof["target"]["ECID"], execute=True,
                                         known_record=known)
        state["migration"] = migration
        state["device_write_performed"] |= migration["device_write_performed"]
        save(root / "userland-repair-state.json", state)

        volumes, _ = system_deploy._layout(remote)
        if volumes.get("XR26-System") != XR26_EXPECTED_DEVICES["XR26-System"]:
            raise ValueError(f"XR26-System is not at {XR26_EXPECTED_DEVICES['XR26-System']}")
        if re.search(r"/dev/disk1s\d+", remote.run("/sbin/mount")):
            raise ValueError("An internal volume is mounted before disk SSH staging")
        remote.run(f"/sbin/mount_apfs {XR26_EXPECTED_DEVICES['XR26-System']} {XR26_MOUNTS['XR26-System']}", timeout=120)
        try:
            print("Staging signed SSH tools and generating a device host key", flush=True)
            ssh_result = disk_ssh.stage(remote, proof["target"]["ECID"], ssh_key,
                                        payloads, trustcache, receiver=receiver)
            state["disk_ssh"] = ssh_result
            state["device_write_performed"] |= bool(ssh_result["files_written"])
            save(root / "userland-repair-state.json", state)
        finally:
            remote.run(f"/usr/local/bin/xr26_fastcopy --umount {XR26_MOUNTS['XR26-System']}", timeout=120)
        remote.run(f"/sbin/fsck_apfs -q -y {XR26_EXPECTED_DEVICES['XR26-System']}", timeout=1200)
    state["completed"] = True
    save(root / "userland-repair-state.json", state)
    return state
