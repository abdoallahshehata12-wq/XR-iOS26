"""Add only omitted XR GPU and timing data to an installed XR26 system."""
from __future__ import annotations

import re
from pathlib import Path

from . import asset_delta_deploy, asset_stage, boot_transport, image_mount, system_deploy, timing_assets
from .config import load, save
from .role_apply import verify_identity
from .layout import XR26_EXPECTED_DEVICES, XR26_MOUNTS


def prepare_local(config: dict) -> dict:
    root = Path(config["workspace"]) / "xr26-inspector"
    custom = load(root / "make-custom.json")
    if custom.get("offline_prepared") is not True or custom.get("boot_candidates_ready") is not True:
        raise ValueError("A locally built and installed XR26 candidate is required")
    images = custom.get("images") or {}
    ipad = Path(images["ipad-os"])
    phone = Path(images["phone-os"])
    stage = root / "h11_stage"
    original = load(stage / "manifest.json")
    provenance = original.get("image_provenance")
    if not isinstance(provenance, dict) or provenance.get("manifest_sha384_verified") is not True:
        raise ValueError("A12 asset provenance was not verified by make-custom")
    with image_mount.mounted_os(ipad, Path(config["ipad"]), verifier=lambda *_: None) as mounted:
        delta = asset_stage.stage_metal_bundle_delta(mounted, stage, Path(config["ipad"]),
                                                     verified_provenance=provenance)
    prior_plan = load(root / "asset-repair-plan.json")
    records = delta["new_files"] or prior_plan.get("gpu_files", [])
    if not isinstance(records, list):
        raise ValueError("Saved GPU delta manifest is invalid")
    phone_provenance = load(root / "overlays/build.json").get("image_provenance")
    with image_mount.mounted_os(phone, Path(config["phone"]), verifier=lambda *_: None) as mounted:
        timings = timing_assets.stage_source(mounted, Path(config["phone"]),
                                             root / "timing_stage", provenance=phone_provenance)
    plan = {"gpu_files": records, "gpu_new_count": len(records),
            "gpu_new_bytes": sum(item[1] for item in records),
            "timing_files": timings["manifest"]["files"],
            "system_image_reuploaded": False, "source_firmware_rebuilt": False,
            "device_write_performed": False}
    save(root / "asset-repair-plan.json", plan)
    return plan


def repair(config: dict, ssh_key: Path, *, execute: bool = False) -> dict:
    root = Path(config["workspace"]) / "xr26-inspector"
    plan = prepare_local(config)
    if not execute:
        return {**plan, "dry_run": True}
    proof = boot_transport.validate_maintenance(root / "maintenance-candidate-v12o", hash_payloads=False)
    ecid = proof["target"]["ECID"]
    with system_deploy.USBRemote(ssh_key, verify_transfers=False) as remote:
        verify_identity(remote, ecid)
        volumes, _ = system_deploy._layout(remote)
        if volumes.get("XR26-System") != XR26_EXPECTED_DEVICES["XR26-System"]:
            raise ValueError(f"XR26-System is not at {XR26_EXPECTED_DEVICES['XR26-System']}")
        if re.search(r"/dev/disk1s\d+", remote.run("/sbin/mount")):
            raise ValueError("An internal APFS volume is already mounted")
        remote.run(f"/sbin/mount_apfs {XR26_EXPECTED_DEVICES['XR26-System']} {XR26_MOUNTS['XR26-System']}", timeout=120)
        try:
            gpu = asset_delta_deploy.stage(remote, ecid, root / "h11_stage", plan["gpu_files"])
            timing = timing_assets.deploy(remote, ecid, root / "timing_stage")
        finally:
            remote.run(f"/usr/local/bin/xr26_fastcopy --umount {XR26_MOUNTS['XR26-System']}", timeout=120)
        remote.run(f"/sbin/fsck_apfs -q -y {XR26_EXPECTED_DEVICES['XR26-System']}", timeout=1200)
    result = {**plan, "gpu": gpu, "timing": timing,
              "device_write_performed": bool(gpu["files_written"] or timing["files_written"]),
              "completed": True}
    save(root / "asset-repair-result.json", result)
    return result
