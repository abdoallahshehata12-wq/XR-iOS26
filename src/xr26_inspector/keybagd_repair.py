"""Apply the reviewed keybagd early-init branch patch to an installed XR26 system."""
from __future__ import annotations

import re
from pathlib import Path

from . import boot_transport, disk_ssh, image_mount, keybagd_deploy, keybagd_patch, system_deploy
from .config import load, save
from .role_apply import verify_identity
from .layout import XR26_EXPECTED_DEVICES, XR26_MOUNTS
from .trustcache import missing_cdhashes


def repair(config: dict, ssh_key: Path, ipsw_tool: Path, img4_tool: Path,
           *, execute: bool = False) -> dict:
    root = Path(config["workspace"]) / "xr26-inspector"
    custom = load(root / "make-custom.json")
    if custom.get("offline_prepared") is not True or custom.get("boot_candidates_ready") is not True:
        raise ValueError("A built XR26 source and installed system are required")
    proof = boot_transport.validate_maintenance(root / "maintenance-candidate-v12o", hash_payloads=False)
    ecid = proof["target"]["ECID"]
    image = Path(custom.get("images", {}).get("phone-os", ""))
    phone_ipsw = Path(config["phone"])
    provenance = load(root / "overlays/build.json").get("image_provenance")
    if not image.is_file() or not phone_ipsw.is_file() or not isinstance(provenance, dict):
        raise FileNotFoundError("Verified official iPhone 11 OS input is missing")
    if not ssh_key.is_file() or not ipsw_tool.is_file() or not img4_tool.is_file():
        raise FileNotFoundError("Repair needs the selected SSH key, ipsw and img4 tools")

    with image_mount.mounted_os(image, phone_ipsw, verifier=lambda *_: None) as mounted:
        built = keybagd_patch.build(mounted, phone_ipsw, root / "keybagd", provenance=provenance)
    patched = root / "keybagd/keybagd"
    state = {"target_ecid": f"{ecid:016X}", "stock_sha256": keybagd_patch.STOCK_SHA256,
             "patched_sha256": built["file"]["sha256"],
             "patched_cdhash": built["file"]["cdhash"],
             "source_firmware_rebuilt": False, "system_images_reuploaded": False,
             "ticket_refresh_required": True, "device_write_performed": False,
             "experimental": True}
    if not execute:
        return {**state, "dry_run": True}

    print("Adding the signed keybagd patch to the existing disk TrustCache", flush=True)
    refresh = disk_ssh.refresh_existing_disk_candidate(root, ipsw_tool, img4_tool,
        additional_binaries={"keybagd": patched})
    trustcache = root / "source-disk-bundle/RestoreTrustCache.bin"
    if missing_cdhashes(trustcache, {"keybagd": patched}):
        raise ValueError("Refreshed disk TrustCache lacks patched keybagd")
    state["source_bundle_refreshed"] = not refresh["reused"]
    save(root / "keybagd-repair-state.json", state)

    with system_deploy.USBRemote(ssh_key, verify_transfers=False) as remote:
        verify_identity(remote, ecid)
        volumes, _ = system_deploy._layout(remote)
        if volumes.get("XR26-System") != XR26_EXPECTED_DEVICES["XR26-System"]:
            raise ValueError(f"XR26-System is not at {XR26_EXPECTED_DEVICES['XR26-System']}")
        if re.search(r"/dev/disk1s\d+", remote.run("/sbin/mount")):
            raise ValueError("An internal APFS volume is already mounted")
        remote.run(f"/sbin/mount_apfs {XR26_EXPECTED_DEVICES['XR26-System']} {XR26_MOUNTS['XR26-System']}", timeout=120)
        try:
            result = keybagd_deploy.stage(remote, ecid, patched,
                                           keybagd_patch.STOCK_SHA256, trustcache)
            state["device_write_performed"] = result["device_write_performed"]
            state["device"] = result
            save(root / "keybagd-repair-state.json", state)
        finally:
            remote.run(f"/usr/local/bin/xr26_fastcopy --umount {XR26_MOUNTS['XR26-System']}", timeout=120)
        remote.run(f"/sbin/fsck_apfs -q -y {XR26_EXPECTED_DEVICES['XR26-System']}", timeout=1200)
    state["completed"] = True
    save(root / "keybagd-repair-state.json", state)
    return state
