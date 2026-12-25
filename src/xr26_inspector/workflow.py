"""High-level local make-custom orchestration over user-supplied firmware."""
from __future__ import annotations

import logging
from pathlib import Path

from . import (activation_records, asset_stage, boot, boot_candidate, boot_overlays, bootchain_build, components_build, data_migration, device_fixes, device_tree_build, disk_ssh,
               image_extract, image_mount, iboot_build, maintenance_candidate, nano_stub_deploy, nano_stubs_build, overlays_build, preboot_prepare, ramdisk_deploy,
               receive_build, role_apply, role_helper_build, runtime_build, service_state, system_deploy,
               system_plan, ticketed_candidate, timing_assets, trustcache, boot_transport, source_boot,
               data_prepare)
from .config import load, save
from .firmware_audit import audit
from .image_provenance import verify_mounted_phone_os
from .runtime_build import sha256
from .layout import XR26_DATA_DEVICE, PREBOOT_DEVICE, XR26_MOUNTS

BUILT_FILES = (("runtime", "l8keychain.dylib"), ("components", "securityd.patched"),
               ("runtime", "xra1n_coreauth.dylib"), ("components", "coreauthd.patched"),
               ("runtime", "xra1n_poster.dylib"), ("components", "PosterBoard.patched"),
               ("runtime", "xrcam.dylib"), ("components", "cameracaptured.patched"))


def built_inputs(root: Path) -> dict[str, Path]:
    files = {}
    for folder, name in BUILT_FILES:
        path = root / folder / name
        record = load(root / folder / "build.json").get("files", {}).get(name, {})
        if not path.is_file() or record.get("sha256") != sha256(path):
            raise ValueError(f"构建产物缺失或与报告不符: {path}")
        files[name] = path
    return files


def overlay_inputs(root: Path) -> dict[str, Path]:
    report = load(root / "overlays/build.json")
    result = {}
    for name in ("mount", "usermanagerd"):
        path = root / "overlays" / name
        if not path.is_file() or report.get("files", {}).get(name, {}).get("sha256") != sha256(path):
            raise ValueError(f"早期启动产物缺失或与报告不符: {path}")
        result[name] = path
    return result


def nano_stub_inputs(root: Path) -> dict[str, Path]:
    """Return the two verified local V53 framework shims."""
    report = load(root / "nano-stubs/build.json")
    result = {}
    for name in nano_stubs_build.FRAMEWORKS:
        path = root / "nano-stubs" / name
        if (not path.is_file() or path.is_symlink()
                or report.get("files", {}).get(name, {}).get("sha256") != sha256(path)):
            raise ValueError(f"Nano framework build artifact differs from its report: {path}")
        result[name] = path
    return result


def _source_ticket(bundle: Path, private_dir: Path) -> Path:
    metadata = load(bundle / "ticketed/packaging.json")
    digest = metadata.get("ticket_sha256")
    if not isinstance(digest, str) or len(digest) != 64:
        raise ValueError(f"源启动包缺少票据哈希: {bundle}")
    path = private_dir / (digest + ".im4m")
    if not path.is_file() or sha256(path) != digest:
        raise FileNotFoundError(f"缺少与源包匹配的本地设备票据: {path}")
    return path


def _verify_bundle_firmware(bundle: Path, firmware_hashes: dict[str, str]) -> None:
    found = set()
    def visit(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if key == "input_ipsw_sha256" and isinstance(item, str):
                    found.add(item)
                else:
                    visit(item)
        elif isinstance(value, list):
            for item in value:
                visit(item)
    visit(load(bundle / "readback.json"))
    if not {firmware_hashes["xr"], firmware_hashes["ipad"]}.issubset(found) or not found.issubset(set(firmware_hashes.values())):
        raise ValueError(f"启动源包的固件来源与当前所选 IPSW 不符: {bundle}")


def _stage_progress(index: int, total: int, message: str) -> None:
    print(f"[{index}/{total}] {message}", flush=True)


def make_custom(config: dict, log, *, source_dir: Path, device_source: Path,
                ipsw_tool: Path, img4_tool: Path | None = None, disk_bundle: Path | None = None,
                maintenance_bundle: Path | None = None, ticket: Path | None = None,
                maintenance_ticket: Path | None = None,
                image_paths: dict[str, Path] | None = None, force: bool = False,
                ssh_payload: Path | None = None, ssh_public_key: Path | None = None) -> dict:
    root = Path(config["workspace"]) / "xr26-inspector"
    verified = audit(config, log, full=True, force=force)
    runtime_build.build_runtime(source_dir, root / "runtime",
        ipsw_hashes={key: entry["sha256"] for key, entry in verified.items()}, force=force)
    helper = role_helper_build.build_helper(device_source, root / "role-helper", force=force)
    receiver = receive_build.build(device_source, root / "disk-receiver", force=force)
    selected = {}
    supplied = image_paths or {}
    for kind in ("ipad-os", "phone-os", "ipad-system", "phone-app"):
        if kind in supplied:
            selected[kind] = supplied[kind].expanduser().resolve(strict=True)
        else:
            selected[kind] = Path(image_extract.extract_image(kind, config, root / "images",
                                                              ipsw_tool, force=force)["image"])
    with image_mount.mounted_os(selected["ipad-os"], Path(config["ipad"])) as mounted:
        components_build.build_components(mounted, root / "components",
            mounted_root=True, ipsw_path=Path(config["ipad"]), force=force)
        assets = asset_stage.stage_h11_assets(mounted, root / "h11_stage", ipsw_path=Path(config["ipad"]))
    with image_mount.mounted_os(selected["phone-os"], Path(config["phone"]),
                                verifier=verify_mounted_phone_os) as mounted:
        overlay_build = overlays_build.build(mounted, Path(config["phone"]), overlays_build.default_source(),
                                             root / "overlays", force=force)
        nano_build = nano_stubs_build.build(mounted, Path(config["phone"]), root / "nano-stubs",
                                           provenance=overlay_build["image_provenance"], force=force)
        timing = timing_assets.stage_source(mounted, Path(config["phone"]), root / "timing_stage",
                                            provenance=overlay_build["image_provenance"])
    plan = system_plan.plan_images(config, {key: selected[key] for key in system_plan.TARGETS},
                                   root / "system-plan.json")
    binaries = built_inputs(root)
    overlays = overlay_inputs(root)
    nano = nano_stub_inputs(root)
    hashes = {key: entry["sha256"] for key, entry in verified.items()}
    stock_boot = None
    source_chain = None
    if img4_tool and img4_tool.is_file():
        stock_boot = source_boot.stage(config, root / "stock-boot-inputs", img4_tool,
                                       force=force, verified_hashes=hashes)
        packaged_payload = Path(__file__).resolve().parent / "vendor/ssh-minimal.tar.gz"
        checkout_payload = Path(__file__).resolve().parents[2] / "vendor/ssh-minimal.tar.gz"
        payload = ssh_payload or (packaged_payload if packaged_payload.is_file() else checkout_payload)
        public_key = ssh_public_key
        if public_key and public_key.is_file() and payload.is_file():
            source_chain = bootchain_build.build_source_bundles(
                config, root, ipsw_tool, img4_tool, root / "role-helper/xr26_roleblock",
                overlays, payload, public_key, receiver=root / "disk-receiver/xr26_receive",
                force=force)
            disk_raw = Path(source_chain["disk"])
            maint_raw = Path(source_chain["maintenance"])
            disk_ticket = ticket
            maint_ticket = maintenance_ticket or ticket
            if disk_ticket and maint_ticket:
                disk_final = root / "boot-candidate-v59"
                maint_final = root / "maintenance-candidate-v12o"
                bootchain_build.finalize_source_bundle(disk_raw, disk_final, disk_ticket, img4_tool, role="disk")
                bootchain_build.finalize_source_bundle(maint_raw, maint_final, maint_ticket, img4_tool, role="maintenance")
                source_chain["disk_raw"] = str(disk_raw)
                source_chain["maintenance_raw"] = str(maint_raw)
                source_chain["disk_final"] = str(disk_final)
                source_chain["maintenance_final"] = str(maint_final)
                source_chain["ticketed"] = True
            else:
                source_chain["disk_raw"] = str(disk_raw)
                source_chain["maintenance_raw"] = str(maint_raw)
                source_chain["ticketed"] = False
    if source_chain and source_chain.get("ticketed"):
        boot_ready = True
        disk_bundle = Path(source_chain["disk_final"])
        maintenance_bundle = Path(source_chain["maintenance_final"])
        report_ticket_sha = {"disk": sha256(ticket), "maintenance": sha256(maintenance_ticket or ticket)}
    elif source_chain:
        boot_ready = False
        disk_bundle = Path(source_chain["disk_raw"])
        maintenance_bundle = Path(source_chain["maintenance_raw"])
        report_ticket_sha = None
    else:
        boot_ready = all((disk_bundle, maintenance_bundle, img4_tool))
        report_ticket_sha = None
    if boot_ready and not (source_chain and source_chain.get("ticketed")):
        disk_bundle = disk_bundle.expanduser().resolve(strict=True)
        maintenance_bundle = maintenance_bundle.expanduser().resolve(strict=True)
        boot.validate_bundle(disk_bundle)
        boot.validate_bundle(maintenance_bundle)
        _verify_bundle_firmware(disk_bundle, hashes)
        _verify_bundle_firmware(maintenance_bundle, hashes)
        private = Path(config["xr"]).parent / "work/ram-tests/private"
        disk_ticket = ticket or _source_ticket(disk_bundle, private)
        ram_ticket = maintenance_ticket or _source_ticket(maintenance_bundle, private)
        trusted_disk_files = {**binaries, **overlays, **nano,
                              "xr26_receive": root / "disk-receiver/xr26_receive"}
        trustcache.build_candidate(disk_bundle / "RestoreTrustCache.bin", trusted_disk_files,
            root / "trustcache-built-candidate", ipsw_tool, img4_tool, force=force)
        boot_candidate.create_candidate(disk_bundle, root / "trustcache-built-candidate",
                                        root / "boot-candidate-v59", trusted_disk_files)
        ticketed_candidate.finalize_with_ticket(disk_bundle, root / "boot-candidate-v59",
                                                 disk_ticket, img4_tool, allow_fresh=True)
        maintenance_candidate.build_candidate(maintenance_bundle, root / "role-helper/xr26_roleblock",
                                              root / "maintenance-candidate-v12o", ipsw_tool, img4_tool)
        ticketed_candidate.finalize_with_ticket(maintenance_bundle, root / "maintenance-candidate-v12o",
                                                 ram_ticket, img4_tool, allow_fresh=True)
        report_ticket_sha = {"disk": sha256(disk_ticket), "maintenance": sha256(ram_ticket)}
    report = {"ipsw_sha256": hashes,
              "images": {kind: str(path) for kind, path in selected.items()},
              "system_plan": plan, "runtime_files": len(runtime_build.SOURCES),
              "component_files": len(components_build.COMPONENTS),
              "assets": assets["count"] + timing["count"],
              "nano_stub_files": len(nano_build["files"]),
              "overlay_files": len(overlays),
              "boot_candidates_ready": bool(boot_ready),
              "stock_boot_inputs_verified": bool(stock_boot and stock_boot["stock_inputs_verified"]),
              "stock_boot_report": str(root / "stock-boot-inputs/source-inputs.json") if stock_boot else None,
              "source_iboot_verified": bool(stock_boot),
              "source_devicetree_verified": bool(stock_boot),
              "source_bootchain": source_chain,
              "disk_candidate": str(root / "boot-candidate-v59") if boot_ready else None,
              "maintenance_candidate": str(root / "maintenance-candidate-v12o") if boot_ready else None,
              "source_bundles": {"disk": str(disk_bundle) if disk_bundle else None,
                                 "maintenance": str(maintenance_bundle) if maintenance_bundle else None},
              "ticket_sha256": report_ticket_sha if boot_ready else None,
              "role_helper_sha256": helper["sha256"],
              "disk_receiver_sha256": receiver["sha256"],
              "offline_prepared": True, "device_tested": False, "boot_result": "unknown"}
    save(root / "make-custom.json", report)
    return report


def finalize_raw_candidates(config: dict, ticket: Path, img4_tool: Path) -> dict:
    """Ticket both source-built bundles after an offline raw build."""
    root = Path(config["workspace"]) / "xr26-inspector"
    report_path = root / "make-custom.json"
    report = load(report_path)
    chain = report.get("source_bootchain") or {}
    if report.get("offline_prepared") is not True or not chain.get("disk_raw") or not chain.get("maintenance_raw"):
        raise ValueError("Run make-custom to build both raw boot bundles first")
    for role, key in (("disk", "disk_raw"), ("maintenance", "maintenance_raw")):
        source = Path(chain[key])
        boot.validate_bundle(source)
        if load(source / "readback.json").get("input_ipsw_sha256") != report.get("ipsw_sha256"):
            raise ValueError(f"{role} source bundle does not match the selected IPSWs")
    disk_final = root / "boot-candidate-v59"
    maintenance_final = root / "maintenance-candidate-v12o"
    bootchain_build.finalize_source_bundle(Path(chain["disk_raw"]), disk_final, ticket, img4_tool, role="disk")
    bootchain_build.finalize_source_bundle(Path(chain["maintenance_raw"]), maintenance_final,
                                           ticket, img4_tool, role="maintenance")
    disk_proof = boot_transport.validate_disk(disk_final)
    maintenance_proof = boot_transport.validate_maintenance(maintenance_final)
    if disk_proof["target"] != maintenance_proof["target"]:
        raise ValueError("Disk and maintenance tickets target different devices")
    chain.update(disk_final=str(disk_final), maintenance_final=str(maintenance_final), ticketed=True)
    report.update(source_bootchain=chain, boot_candidates_ready=True,
                  disk_candidate=str(disk_final), maintenance_candidate=str(maintenance_final),
                  ticket_sha256={"disk": sha256(ticket), "maintenance": sha256(ticket)})
    save(report_path, report)
    return report


def flash(config: dict, *, loader: Path, irecovery: Path, ssh_key: Path,
          execute: bool = False, maintenance_ready: bool = False,
          serial: Path | None = None, verify_transfers: bool = False) -> dict:
    root = Path(config["workspace"]) / "xr26-inspector"
    custom = load(root / "make-custom.json")
    if custom.get("offline_prepared") is not True:
        raise ValueError("请先运行 make-custom 并完成离线构建")
    if custom.get("boot_candidates_ready") is not True:
        raise ValueError("启动候选尚未构建；flash 需要本地磁盘与维护源包及设备票据")
    current = audit(config, logging.getLogger("xr26.flash"), full=True, prepared=True)
    if custom.get("ipsw_sha256") != {key: item["sha256"] for key, item in current.items()}:
        raise ValueError("当前 IPSW 与 make-custom 使用的固件不同")
    maintenance = Path(custom.get("maintenance_candidate") or root / "maintenance-candidate-v12o")
    disk = Path(custom.get("disk_candidate") or root / "boot-candidate-v59")
    maintenance_proof = boot_transport.validate_maintenance(maintenance, hash_payloads=False)
    boot_transport.validate_disk(disk, hash_payloads=False)
    image_paths = {name: Path(path) for name, path in custom["images"].items()}
    plan = system_plan.plan_images(config, {kind: image_paths[kind] for kind in system_plan.TARGETS},
                                   root / "system-plan.json", reuse_prepared=True,
                                   prepared=custom.get("system_plan"))
    binaries = built_inputs(root)
    overlays = overlay_inputs(root)
    nano = nano_stub_inputs(root)
    ssh_payloads = disk_ssh.extract_payload(disk_ssh.default_payload(), root / "source-disk-ssh")
    missing_overlay_hashes = trustcache.missing_cdhashes(disk / "RestoreTrustCache.bin", overlays)
    if missing_overlay_hashes:
        raise ValueError(f"启动 TrustCache 缺少早期启动产物: {missing_overlay_hashes}")
    missing_nano_hashes = trustcache.missing_cdhashes(disk / "RestoreTrustCache.bin", nano)
    if missing_nano_hashes:
        raise ValueError(f"Disk TrustCache lacks V53 Nano framework CDHashes: {missing_nano_hashes}")
    missing_ssh_hashes = trustcache.missing_cdhashes(disk / "RestoreTrustCache.bin", ssh_payloads)
    if missing_ssh_hashes:
        raise ValueError(f"Disk TrustCache lacks signed SSH tools: {missing_ssh_hashes}; rebuild with make-custom or repair-userland")
    stage_dirs = (root / "h11_stage", root / "timing_stage")
    if (root / "h11_stage_v59").is_dir():
        stage_dirs = (stage_dirs[0], root / "h11_stage_v59", stage_dirs[1])
    preview = ramdisk_deploy.deploy_fixes(tccd_dir=root, ssh_key=ssh_key, dry_run=True,
        trustcache_bin=disk / "RestoreTrustCache.bin", binary_overrides=binaries,
        stage_dirs=stage_dirs, verify_asset_hashes=False)
    if not preview["complete"]:
        raise ValueError("兼容产物部署清单不完整: " + "; ".join(preview["missing"] + preview["problems"]))
    steps = ["maintenance_ram_upload", "capture_activation_records", "populate_xr26_volumes",
             "prepare_xr26_data", "prepare_preboot", "stage_xr_resources",
             "stage_boot_overlays", "apply_data_roles", "restore_activation_records",
             "deploy_runtime_and_assets", "reboot"]
    state = {"steps": steps, "planned_files": preview["total_files"],
             "transfer_verification": "sha384" if verify_transfers else "size",
             "maintenance_target_ecid": f"{maintenance_proof['target']['ECID']:016X}",
             "maintenance_candidate_sha256": (sha256(maintenance / "ticketed/packaging.json")
                                               if (maintenance / "ticketed/packaging.json").is_file() else None),
             "device_write_performed": False, "device_write_attempted": False,
             "completed": [], "boot_result": "unknown"}
    if not execute:
        return state
    if not maintenance_ready:
        _stage_progress(1, len(steps), "Uploading and booting the maintenance ramdisk")
        boot_transport.boot_maintenance(maintenance, loader, irecovery, execute=True,
                                        serial=serial, log_dir=root / "logs/maintenance")
        state["completed"].append("maintenance_ram_upload")
        save(root / "flash-state.json", state)
    with system_deploy.USBRemote(ssh_key, verify_transfers=verify_transfers) as remote:
        _stage_progress(2, len(steps), "Backing up same-device iOS 18 activation records")
        role_apply.verify_identity(remote, maintenance_proof["target"]["ECID"])
        if maintenance_ready:
            state["completed"].append("maintenance_ram_upload")
            state["resumed_over_ssh"] = True
        try:
            state["activation_backup"] = activation_records.capture(
                remote, maintenance_proof["target"]["ECID"], root,
                custom["ipsw_sha256"]["xr"])
        except BaseException as error:
            state["failure"] = {"stage": "capture_activation_records",
                                "type": type(error).__name__, "message": str(error)}
            save(root / "flash-state.json", state)
            raise
        state["completed"].append("capture_activation_records")
        save(root / "flash-state.json", state)

        _stage_progress(3, len(steps), "Checking device identity and populating XR26 volumes")
        # A stage can copy gigabytes before its final unmount fails. Until it
        # returns, a boolean False would wrongly claim that no writes occurred.
        state.update(device_write_attempted=True, device_write_performed=None,
                     volume_population_status="in_progress")
        save(root / "flash-state.json", state)
        try:
            system_deploy.populate(plan, remote)
        except BaseException as error:
            state["volume_population_status"] = "interrupted" if isinstance(error, KeyboardInterrupt) else "failed"
            state["failure"] = {"stage": "populate_xr26_volumes", "type": type(error).__name__,
                                "message": str(error)}
            save(root / "flash-state.json", state)
            raise
        state["completed"].append("populate_xr26_volumes")
        state["device_write_performed"] = True
        state["volume_population_status"] = "complete"
        save(root / "flash-state.json", state)
        _stage_progress(4, len(steps), "Preparing XR26 Data")
        state["data_prepare"] = data_prepare.prepare(
            remote, maintenance_proof["target"]["ECID"], execute=True)
        state["completed"].append("prepare_xr26_data")
        save(root / "flash-state.json", state)
        _stage_progress(5, len(steps), "Preparing native Preboot")
        preboot_prepare.prepare(remote, maintenance_proof["target"]["ECID"], execute=True)
        if any(source.startswith("/dev/disk1s") for source, _, _ in
               system_deploy.parse_mounts(remote.run("/sbin/mount"))):
            raise ValueError("An internal volume remains mounted before Nano framework staging")
        remote.run(f"/sbin/mount_apfs {PREBOOT_DEVICE} {XR26_MOUNTS['XR26-AppOS']}", timeout=120)
        try:
            state["nano_stubs"] = nano_stub_deploy.stage(
                remote, maintenance_proof["target"]["ECID"], nano,
                disk / "RestoreTrustCache.bin", execute=True)
        finally:
            remote.run(f"/usr/local/bin/xr26_fastcopy --umount {XR26_MOUNTS['XR26-AppOS']}", timeout=120)
        remote.run(f"/sbin/fsck_apfs -q -y {PREBOOT_DEVICE}", timeout=1200)
        state["completed"].append("prepare_preboot")
        save(root / "flash-state.json", state)
        _stage_progress(6, len(steps), "Staging XR camera, audio, and Keychain resources")
        device_fixes.stage(remote, maintenance_proof["target"]["ECID"], execute=True)
        state["completed"].append("stage_xr_resources")
        save(root / "flash-state.json", state)
        _stage_progress(7, len(steps), "Staging early boot overlays and wireless files")
        disk_receiver = root / "disk-receiver/xr26_receive"
        boot_overlays.stage(remote, maintenance_proof["target"]["ECID"], overlays, execute=True,
                            disk_ssh_payloads=ssh_payloads, ssh_key=ssh_key,
                            trustcache_bin=disk / "RestoreTrustCache.bin",
                            disk_receiver=disk_receiver if disk_receiver.is_file() else None)
        state["completed"].append("stage_boot_overlays")
        save(root / "flash-state.json", state)
        _stage_progress(8, len(steps), "Applying APFS Data roles")
        role_apply.apply(remote, root / "live-role-plan", maintenance_proof["target"]["ECID"], execute=True)
        state["migration"] = data_migration.stage(remote, maintenance_proof["target"]["ECID"],
            execute=True, known_record=load(root / "live-role-plan/data-role-live-plan.json").get("blocks"))
        # The V56 live XR baseline keeps camera daemons enabled while disabling
        # the Pearl/PassKit services that otherwise block SpringBoard on this
        # SEP-less Data layout. Reconcile the lists after the role swap so the
        # helper sees the final XR26-Data role and preserves unrelated keys.
        service_backup = root / "private/service-state-backups"
        remote.run(f"/sbin/mount_apfs {XR26_DATA_DEVICE} {XR26_MOUNTS['XR26-SysOS']}", timeout=120)
        try:
            state["service_state"] = service_state.reconcile(
                remote, maintenance_proof["target"]["ECID"], service_backup, execute=True)
        finally:
            remote.run(f"/usr/local/bin/xr26_fastcopy --umount {XR26_MOUNTS['XR26-SysOS']}", timeout=120)
        remote.run(f"/sbin/fsck_apfs -q -y {XR26_DATA_DEVICE}", timeout=1200)
        state["completed"].append("apply_data_roles")
        save(root / "flash-state.json", state)
        _stage_progress(9, len(steps), "Restoring activation files to XR26-Data")
        try:
            state["activation_restore"] = activation_records.restore(
                remote, maintenance_proof["target"]["ECID"], root,
                custom["ipsw_sha256"]["xr"])
        except BaseException as error:
            state["failure"] = {"stage": "restore_activation_records",
                                "type": type(error).__name__, "message": str(error)}
            save(root / "flash-state.json", state)
            raise
        state["completed"].append("restore_activation_records")
        save(root / "flash-state.json", state)
    _stage_progress(10, len(steps), "Deploying runtime libraries, components, and A12 assets")
    ramdisk_deploy.deploy_fixes(tccd_dir=root, ssh_key=ssh_key, dry_run=False,
        trustcache_bin=disk / "RestoreTrustCache.bin", binary_overrides=binaries,
        stage_dirs=stage_dirs, verify_asset_hashes=False)
    state["completed"].extend(("deploy_runtime_and_assets", "reboot"))
    _stage_progress(11, len(steps), "Rebooting the device")
    state["awaiting_pwned_dfu_for_disk_boot"] = True
    save(root / "flash-state.json", state)
    return state
