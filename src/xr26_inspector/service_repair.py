"""Mount XR26-Data for the reviewed launchd service-state repair."""
from __future__ import annotations

from pathlib import Path

from . import boot_transport, service_state, system_deploy
from .config import save
from .role_apply import verify_identity
from .layout import XR26_EXPECTED_DEVICES, XR26_MOUNTS


def repair(config: dict, ssh_key: Path, *, execute: bool = False) -> dict:
    root = Path(config["workspace"]) / "xr26-inspector"
    proof = boot_transport.validate_maintenance(root / "maintenance-candidate-v12o", hash_payloads=False)
    ecid = proof["target"]["ECID"]
    backup = root / "private/service-state-backups"
    with system_deploy.USBRemote(ssh_key, verify_transfers=False) as remote:
        verify_identity(remote, ecid)
        volumes, _ = system_deploy._layout(remote)
        if volumes.get("XR26-Data") != service_state.DATA_DEVICE:
            raise ValueError(f"XR26-Data is not at {XR26_EXPECTED_DEVICES['XR26-SysOS']}")
        mounts = system_deploy.parse_mounts(remote.run("/sbin/mount"))
        if any(source.startswith("/dev/disk1s") or target == service_state.DATA_MOUNT
               for source, target, _ in mounts):
            raise ValueError(f"An internal volume or {XR26_MOUNTS['XR26-SysOS']} is already mounted")
        mode = "" if execute else "-o ro "
        remote.run(f"/sbin/mount_apfs {mode}{service_state.DATA_DEVICE} {service_state.DATA_MOUNT}",
                   timeout=120)
        try:
            result = service_state.reconcile(remote, ecid, backup, execute=execute)
        finally:
            remote.run(f"/usr/local/bin/xr26_fastcopy --umount {service_state.DATA_MOUNT}", timeout=120)
        if execute:
            remote.run(f"/sbin/fsck_apfs -q -y {service_state.DATA_DEVICE}", timeout=1200)
    if execute:
        save(root / "service-state-result.json", result)
    return result
