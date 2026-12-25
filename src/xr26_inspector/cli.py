import argparse
import logging
import shlex
import subprocess
import zipfile
from pathlib import Path

from . import apfs_role, asset_repair, asset_stage, boot, boot_candidate, boot_lineage, boot_overlays, boot_transport, bootchain_build, components_build, data_prepare, device_check, device_fixes, disk_ssh, image_extract, image_mount, keybagd_repair, maintenance_candidate, preboot_prepare, ramdisk_deploy, role_apply, role_helper_build, role_plan, runtime_build, service_repair, source_boot, system_deploy, system_plan, ticket_fetch, ticketed_candidate, trustcache, userland_repair, volume_check, workflow
from .config import CONFIG, HOME, TARGETS, firmware_folder, load, save, settings
from .env_check import check
from .env_check import _which
from .firmware_audit import audit, discover, inventory
from .logging_utils import setup
from .runtime_build import sha256
from . import layout

MENU = """
  iOS 26.0.1 for iPhone XR (N841AP)  ·  Interactive CLI
  M  Make Custom · Build locally from official IPSWs
  F  Flash       · Review or run device installation
  R  Resume Flash · Continue installation over existing USB SSH
  1  Check environment and disk space
  2  Configure workspace and three official IPSWs
  8  Verify local IPSWs
  A  Advanced stages and resume
  0  Exit
"""

ADVANCED_MENU = """
  3  Prepare · Verify IPSWs and compile four arm64e libraries
  4  Ramdisk · Boot the locally built maintenance ramdisk
  5  Install · Deploy compatibility files and A12 assets
  6  Boot · Boot the built or imported iOS 26 package
  7  Adopt · Import an existing verified boot package
  9  Build Runtime · Compile four arm64e libraries
  10 Stage Assets · Stage A12 data from a mounted iPad image
  11 Device · Read-only XR 18.7.12 identity check
  12 TrustCache · Build an offline TrustCache candidate
  13 Build Components · Weak-link and sign four system components
  14 Extract Image · Extract and verify an OS image
  15 Prepare Offline · Extract, mount read-only, and build local files
  16 Boot Candidate · Assemble an unticketed boot candidate
  17 Finalize Candidate · Package a candidate with a device ticket
  18 System Plan · Verify three images and target volumes
  19 Volume Check · Read-only APFS volume inspection
  20 Populate Volumes · Populate separate XR26 volumes
  21 APFS Role Audit · Inspect saved volume superblocks
  22 Plan Data Role · Plan role changes from local backups
  23 Build Role Helper · Compile the guarded maintenance helper
  24 Maintenance Candidate · Assemble a maintenance package
  25 Finalize Maintenance · Add a device ticket
  26 Boot Maintenance Draft · Validate or upload the RAM image
  27 Boot Disk Draft · Validate or upload the disk boot package
  28 Apply Data Role · Change XR26 Data volume roles
  29 Prepare Data · Create and populate XR26-Data
  30 Prepare Preboot · Prepare native Preboot from XR26 cryptexes
  31 Audit Boot Lineage · Trace historical boot inputs
  32 Stage XR Resources · Install camera/ISP and Keychain resources
  33 Stage Boot Overlays · Install early boot and wireless files
  34 Fetch Ticket · Request a ticket for the current DFU nonce
  35 Stock Boot Inputs · Extract stock components from three IPSWs
  36 Repair Userland · Add migration marker and disk SSH on installed XR26
  37 Repair Services · Reconcile archived camera/Face ID launchd choices
  38 Repair Assets · Add missing A12 Metal bundles and XR touch timing data
  39 Repair Keybagd · Apply reviewed SEP-less early-init compatibility patch
  0  Back to main menu
"""


def ask_path(title, default=None):
    value = input(f"{title}" + (f" [{default}]" if default else "") + " > ").strip()
    if not value:
        if default:
            return Path(default).expanduser().resolve()
        raise ValueError("Path cannot be empty")
    if value.startswith(("'", '"')) or "\\" in value:
        parts = shlex.split(value)
        if len(parts) != 1:
            raise ValueError("Enter one path at a time")
        value = parts[0]
    return Path(value).expanduser().resolve()


def ask_yes(prompt: str) -> bool:
    return input(f"{prompt} [y/N] > ").strip().lower() in ("y", "yes")


def menu_tool_path(name: str, path: Path) -> Path:
    if path.is_file():
        print(f"{name}: {path}")
        return path
    selected = ask_path(f"Path to {name} executable")
    if not selected.is_file():
        raise FileNotFoundError(f"{name} not found: {selected}")
    return selected


def _reticket_boot_candidate(config: dict, candidate: Path, role: str, *,
                             irecovery: Path, tsschecker: Path, img4: Path) -> dict:
    """Reticket an existing boot-only candidate without rebuilding its payloads."""
    if role not in ("maintenance", "disk"):
        raise ValueError(f"Unsupported boot candidate role: {role}")
    root = Path(config["workspace"]) / "xr26-inspector"
    prepared = load(root / "make-custom.json")
    chain = prepared.get("source_bootchain") or {}
    raw_source = chain.get(f"{role}_raw")
    source = raw_source or (prepared.get("source_bundles") or {}).get(role)
    if not source:
        raise ValueError(f"No local {role} source bundle is recorded; prepare the boot inputs first")
    source_bundle = Path(source)
    if not source_bundle.is_dir():
        raise FileNotFoundError(f"Local {role} source bundle not found: {source_bundle}")
    if not img4.is_file():
        raise FileNotFoundError(f"Ticket repackaging requires a local img4 executable: {img4}")
    print(f"Requesting a fresh {role} boot ticket for the current pwned DFU nonce...", flush=True)
    fresh = ticket_fetch.fetch(config, irecovery, tsschecker, root / "private-tickets")
    ticket = Path(fresh["ticket"])
    if raw_source:
        bootchain_build.finalize_source_bundle(source_bundle, candidate, ticket, img4, role=role)
    else:
        ticketed_candidate.finalize_with_ticket(source_bundle, candidate, ticket, img4, allow_fresh=True)
    print(f"{role.capitalize()} boot candidate ticketed for the current nonce: {ticket}", flush=True)
    return fresh


def configure(config_path, source):
    try:
        previous = settings(config_path)
    except ValueError:
        previous = {}
    defaults = {**discover(source), **previous}
    while True:
        folder = ask_path("Workspace directory (not an executable)", defaults.get("workspace", HOME / "workspace"))
        if folder.exists() and not folder.is_dir():
            print(f"Please select a directory, not a file: {folder}")
            continue
        if not folder.parent.is_dir():
            print(f"Parent directory does not exist: {folder.parent}")
            continue
        break
    config = dict(previous)
    config["workspace"] = str(folder)
    for key, (name, version, build, _) in TARGETS.items():
        while True:
            path = ask_path(f"{name} {version} ({build})", defaults.get(key))
            try:
                if not path.is_file() or path.suffix.lower() != ".ipsw":
                    raise ValueError("Select a local .ipsw file")
                if inventory(path)["role"] != key:
                    raise ValueError("Firmware model does not match this prompt")
            except (OSError, ValueError, RuntimeError, zipfile.BadZipFile) as exc:
                print(f"Try again: {exc}")
                continue
            config[key] = str(path)
            break
    (folder / "xr26-inspector").mkdir(parents=True, exist_ok=True)
    save(config_path, config)
    print(f"Configuration saved to {config_path}")


def adopt_bundle(config_path: Path, bundle_dir: Path) -> None:
    boot_sh = boot.validate_bundle(bundle_dir)
    try:
        cfg = settings(config_path)
    except ValueError:
        cfg = {}
    cfg["adopted_bundle"] = str(boot_sh.parent)
    save(config_path, cfg)
    print(f"Boot bundle imported: {boot_sh.parent}")


def built_binary_sources(config: dict) -> dict[str, Path]:
    root = Path(config["workspace"]) / "xr26-inspector"
    names = (("runtime", "l8keychain.dylib"), ("components", "securityd.patched"),
             ("runtime", "xra1n_coreauth.dylib"), ("components", "coreauthd.patched"),
             ("runtime", "xra1n_poster.dylib"), ("components", "PosterBoard.patched"),
             ("runtime", "xrcam.dylib"), ("components", "cameracaptured.patched"))
    result = {}
    for folder, name in names:
        path = root / folder / name
        report = load(root / folder / "build.json")
        record = report.get("files", {}).get(name, {})
        if not path.is_file() or record.get("sha256") != sha256(path):
            raise ValueError(f"Build output is missing or does not match its report: {path}")
        result[name] = path
    return result


def runtime_sources() -> Path:
    checkout = Path(__file__).resolve().parents[2] / "runtime"
    return checkout if checkout.is_dir() else Path(__file__).resolve().parent / "runtime"


def ssh_public_key_path(config: dict, private_key: Path | None) -> Path | None:
    explicit = []
    if private_key:
        explicit.extend((private_key.with_name(private_key.name + ".pub"),
                         private_key.with_suffix(private_key.suffix + ".pub")))
        existing = next((path.expanduser().resolve() for path in explicit if path.is_file()), None)
        if existing:
            return existing
        if private_key.expanduser().is_file() and config.get("workspace"):
            destination = Path(config["workspace"]) / "xr26-inspector/private/ssh-authorized_key.pub"
            destination.parent.mkdir(parents=True, exist_ok=True)
            try:
                result = subprocess.run(["ssh-keygen", "-y", "-P", "", "-f", str(private_key.expanduser())],
                                        check=True, capture_output=True, text=True, timeout=15)
                public = result.stdout.strip()
                if public and "\n" not in public:
                    destination.write_text(public + "\n")
                    destination.chmod(0o644)
                    return destination
            except (OSError, subprocess.SubprocessError):
                pass
    candidates = []
    if config.get("workspace"):
        candidates.append(Path(config["workspace"]) / "private/control_ssh_rsa.pub")
        if config.get("xr"):
            candidates.append(Path(config["xr"]).expanduser().resolve().parent /
                              "work/ram-tests/private/control_ssh_rsa.pub")
    candidates.extend((Path.home() / ".ssh/id_rsa.pub", Path.home() / ".ssh/id_ed25519.pub"))
    existing = next((path.expanduser().resolve() for path in candidates if path.is_file()), None)
    return existing


def ssh_private_key_path(config: dict, explicit: Path | None) -> Path:
    def is_unencrypted_rsa(path: Path) -> bool:
        if not path.is_file():
            return False
        try:
            result = subprocess.run(["ssh-keygen", "-y", "-P", "", "-f", str(path)],
                                    capture_output=True, text=True, timeout=15)
            return result.returncode == 0 and result.stdout.startswith("ssh-rsa ")
        except (OSError, subprocess.SubprocessError):
            return False
    if explicit:
        selected = explicit.expanduser().resolve()
        if not is_unencrypted_rsa(selected):
            raise ValueError("Maintenance Dropbear requires an unencrypted RSA SSH private key")
        return selected
    candidates = []
    if config.get("xr"):
        candidates.append(Path(config["xr"]).expanduser().resolve().parent /
                          "work/ram-tests/private/control_ssh_rsa")
    candidates.append(Path.home() / ".ssh/id_rsa")
    for path in candidates:
        if is_unencrypted_rsa(path):
            return path
    private = HOME / "private/maintenance_rsa"
    private.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    private.parent.chmod(0o700)
    if not private.exists():
        subprocess.run(["ssh-keygen", "-q", "-t", "rsa", "-b", "3072", "-N", "",
                        "-f", str(private)], check=True, timeout=30)
    private.chmod(0o600)
    if not is_unencrypted_rsa(private):
        raise ValueError(f"Generated maintenance SSH key is invalid: {private}")
    return private


def print_activation_restore(state: dict) -> None:
    backup = state.get("activation_backup")
    restored = state.get("activation_restore")
    if not isinstance(backup, dict) or not isinstance(restored, dict):
        return
    count = len(restored.get("files_written", [])) + len(restored.get("files_reused", []))
    print(f"Private same-device activation backup saved under {backup['backup_directory']} "
          f"({len(backup.get('files', {}))} files, reused={backup.get('reused', False)})")
    print(f"Restored {count} activation files. Their flags are uchg and directory flags remain none.")


def main(argv=None):
    parser = argparse.ArgumentParser(description="iOS 26.0.1 for iPhone XR (N841AP) CLI")
    parser.add_argument(
        "action", nargs="?", default="menu",
        choices=["menu", "make-custom", "flash", "resume", "env", "configure", "prepare", "ramdisk", "install", "boot", "adopt", "verify", "full", "build-runtime", "stage-assets", "device", "trustcache", "build-components", "extract-image", "prepare-offline", "boot-candidate", "finalize-candidate", "system-plan", "volume-check", "populate-volumes", "apfs-role-audit", "plan-data-role", "build-role-helper", "maintenance-candidate", "finalize-maintenance", "boot-maintenance-candidate", "boot-disk-candidate", "apply-data-role", "prepare-data", "prepare-preboot", "audit-boot-lineage", "stage-device-fixes", "stage-boot-overlays", "fetch-ticket", "stage-boot-source", "repair-userland", "repair-services", "repair-assets", "repair-keybagd"],
    )
    parser.add_argument("--firmware-dir", "--source", dest="source", type=Path, help="Directory containing the three official IPSWs")
    parser.add_argument("--existing-bundle", type=Path, help="Existing boot bundle for adopt or legacy commands")
    parser.add_argument("--staging-dir", type=Path, help="Directory with previously built compatibility files")
    parser.add_argument("--ssh-key", type=Path, help="SSH private key for the maintenance environment")
    parser.add_argument("--ramdisk-boot", type=Path, help="Existing maintenance boot.sh")
    parser.add_argument("--runtime-source", type=Path, help="Directory with four runtime library sources")
    parser.add_argument("--components-source", type=Path, help="Directory with four original system binaries")
    parser.add_argument("--components-root", type=Path, help="Mounted system root containing original binaries")
    parser.add_argument("--ipad-root", type=Path, help="Mounted iPad A12 26.0.1 system root")
    parser.add_argument("--stage-output", type=Path, help="A12 data asset staging directory")
    parser.add_argument("--ipsw-tool", type=Path, help="Local ipsw executable")
    parser.add_argument("--image", choices=image_extract.IMAGE_TYPES, default="ipad-os", help="OS image to extract")
    parser.add_argument("--image-output", type=Path, help="Image extraction workspace")
    parser.add_argument("--image-path", type=Path, help="Previously extracted iPad OS DMG")
    parser.add_argument("--img4-tool", type=Path, help="Local img4 executable")
    parser.add_argument("--ticket", type=Path, help="Local device IM4M ticket")
    parser.add_argument("--maintenance-ticket", type=Path, help="IM4M ticket for the maintenance candidate")
    parser.add_argument("--fresh-ticket", action="store_true", help="Repackage containers for a new nonce on the same XR")
    parser.add_argument("--main-image", type=Path, help="iPhone 11 main system DMG")
    parser.add_argument("--sys-image", type=Path, help="iPad A12 SystemOS Cryptex DMG")
    parser.add_argument("--app-image", type=Path, help="iPhone 11 AppOS Cryptex DMG")
    parser.add_argument("--block-file", type=Path, action="append", help="Saved APFS superblock for read-only inspection; repeatable")
    parser.add_argument("--native-data-block", type=Path, help="Saved native Data volume superblock")
    parser.add_argument("--xr26-data-block", type=Path, help="Saved XR26-Data volume superblock")
    parser.add_argument("--live-role", action="store_true", help="Read current APFS roles over maintenance SSH")
    parser.add_argument("--device-source", type=Path, help="Maintenance helper C sources and entitlements")
    parser.add_argument("--maintenance-bundle", type=Path, help="Existing maintenance ramdisk bundle")
    parser.add_argument("--loader", type=Path, help="Local usbliter8ctl executable")
    parser.add_argument("--irecovery-tool", type=Path, help="Local irecovery executable")
    parser.add_argument("--tsschecker", type=Path, help="Local tsschecker executable")
    parser.add_argument("--fetch-ticket", action="store_true", help="Request a ticket for the current pwned DFU nonce")
    parser.add_argument("--apfs-raw", action="store_true", help="Inspect live APFS roles from raw blocks")
    parser.add_argument("--use-built", action="store_true", help="Use the eight newly built binaries for TrustCache")
    parser.add_argument("--force", action="store_true", help="Ignore cached verification results")
    parser.add_argument("--execute", action="store_true", help="Perform device writes or boot; default is dry-run")
    parser.add_argument("--maintenance-ready", action="store_true", help="Resume over SSH in an already booted maintenance environment")
    parser.add_argument("--verify-transfers", action="store_true", help="Opt in to full image readback hashes during transfer and resume")
    parser.add_argument("--boot-after-install", action="store_true", help="Prompt for pwned DFU and attempt disk boot after installation")
    parser.add_argument("--serial", type=str, default="/dev/cu.usbserial-A507BMX4", help="Optional DCSD serial device")
    parser.add_argument("--capture-serial", action="store_true", help="Record optional DCSD serial output")
    args = parser.parse_args(argv)
    sibling = Path.cwd().parent / "XR-iOS26"
    source = args.source or (sibling if sibling.is_dir() else Path.cwd())
    menu = args.action == "menu"
    actions = {
        "m": "make-custom", "f": "flash", "r": "resume",
        "1": "env", "2": "configure", "3": "prepare", "4": "ramdisk",
        "5": "install", "6": "boot", "7": "adopt", "8": "verify", "9": "build-runtime", "10": "stage-assets", "11": "device", "12": "trustcache", "13": "build-components", "14": "extract-image", "15": "prepare-offline", "16": "boot-candidate", "17": "finalize-candidate", "18": "system-plan", "19": "volume-check", "20": "populate-volumes", "21": "apfs-role-audit", "22": "plan-data-role", "23": "build-role-helper", "24": "maintenance-candidate", "25": "finalize-maintenance", "26": "boot-maintenance-candidate", "27": "boot-disk-candidate", "28": "apply-data-role", "29": "prepare-data", "30": "prepare-preboot", "31": "audit-boot-lineage", "32": "stage-device-fixes", "33": "stage-boot-overlays", "34": "fetch-ticket", "35": "stage-boot-source", "36": "repair-userland", "37": "repair-services", "38": "repair-assets", "39": "repair-keybagd",
    }
    log = logging.getLogger("xr26")
    while True:
        try:
            action = args.action
            if menu:
                print(MENU)
                choice = input("Select > ").strip().lower()
                if choice == "0":
                    return 0
                if choice == "a":
                    print(ADVANCED_MENU)
                    choice = input("Advanced stage > ").strip().lower()
                    if choice == "0":
                        continue
                if choice not in actions:
                    print("Choose M, F, R, 1, 2, 8, or A for advanced stages")
                    continue
                action = actions[choice]

            if action == "configure":
                configure(CONFIG, source.expanduser())
            elif action == "stage-boot-source":
                cfg = settings(CONFIG)
                if not cfg:
                    raise ValueError("Configure the three official IPSWs first")
                result = source_boot.stage(cfg, Path(cfg["workspace"]) / "xr26-inspector/stock-boot-inputs",
                    args.img4_tool or Path(_which("img4")), force=args.force)
                count = sum(len(item["components"]) for item in result["roles"].values())
                print(f"Extracted and verified {count} stock boot components from the three IPSWs. Compatibility transforms are still required.")
            elif action == "fetch-ticket":
                cfg = settings(CONFIG)
                if not cfg:
                    raise ValueError("Configure the official XR IPSW first")
                result = ticket_fetch.fetch(cfg, args.irecovery_tool or Path(_which("irecovery")),
                    args.tsschecker or Path(_which("tsschecker")),
                    Path(cfg["workspace"]) / "xr26-inspector" / "private-tickets", force=args.force)
                print(f"Current XR ticket saved locally: {result['ticket']} (reused={result['reused']})")
            elif action in ("make-custom", "full"):
                cfg = settings(CONFIG)
                if args.source:
                    discovered = discover(source.expanduser())
                    if len(discovered) != len(TARGETS):
                        raise ValueError("The firmware directory must contain one IPSW for each required device")
                    cfg = {**cfg, **discovered, "workspace": cfg.get("workspace", str(source.expanduser().resolve()))}
                    save(CONFIG, cfg)
                if not cfg:
                    raise ValueError("Choose menu option 2 or run configure first")
                log = setup(Path(cfg["workspace"]) / "xr26-inspector")
                local_ipsw = args.ipsw_tool or Path(_which("ipsw"))
                if not local_ipsw.is_file():
                    local_ipsw = Path(cfg["xr"]).expanduser().resolve().parent / "work/tools/ipsw/ipsw"
                img4 = args.img4_tool or Path(_which("img4"))
                if menu:
                    local_ipsw = menu_tool_path("ipsw", local_ipsw)
                    img4 = menu_tool_path("img4", img4)
                if args.ipsw_tool and not local_ipsw.is_file():
                    raise FileNotFoundError(f"Specified ipsw executable not found: {local_ipsw}")
                if args.img4_tool and not img4.is_file():
                    raise FileNotFoundError(f"Specified img4 executable not found: {img4}")
                try:
                    disk_bundle = args.existing_bundle or boot.resolve_boot_script(cfg).parent
                except FileNotFoundError:
                    disk_bundle = None
                maintenance = args.maintenance_bundle or (Path(cfg["xr"]).expanduser().resolve().parent /
                    "artifacts/ram-tests/xr26-role-maintenance-v12k")
                if not maintenance.is_dir():
                    if args.maintenance_bundle:
                        raise FileNotFoundError(maintenance)
                    maintenance = None
                if args.existing_bundle:
                    boot.validate_bundle(disk_bundle)
                if maintenance and args.maintenance_bundle:
                    boot.validate_bundle(maintenance)
                images = {kind: path for kind, path in (("ipad-os", args.image_path),
                          ("phone-os", args.main_image), ("ipad-system", args.sys_image),
                          ("phone-app", args.app_image)) if path}
                if len(images) < 4 and not local_ipsw.is_file():
                    raise FileNotFoundError("Image extraction requires a local ipsw executable; use --ipsw-tool")
                selected_ticket = args.ticket
                selected_maintenance_ticket = args.maintenance_ticket
                fetch_now = args.fetch_ticket
                if menu and not fetch_now and not selected_ticket:
                    mode = input("Ticket: 1 fetch from current pwned DFU, 2 select local IM4M, 3 build raw bundles only [3] > ").strip() or "3"
                    if mode == "1":
                        fetch_now = True
                    elif mode == "2":
                        selected_ticket = ask_path("Current XR IM4M ticket")
                        selected_maintenance_ticket = selected_ticket
                    elif mode != "3":
                        raise ValueError("Choose ticket mode 1, 2, or 3")
                if fetch_now:
                    irecovery_tool = args.irecovery_tool or Path(_which("irecovery"))
                    tss_tool = args.tsschecker or Path(_which("tsschecker"))
                    if menu:
                        irecovery_tool = menu_tool_path("irecovery", irecovery_tool)
                        tss_tool = menu_tool_path("tsschecker", tss_tool)
                    ticket_result = ticket_fetch.fetch(cfg, irecovery_tool, tss_tool,
                        Path(cfg["workspace"]) / "xr26-inspector" / "private-tickets", force=args.force)
                    selected_ticket = selected_maintenance_ticket = Path(ticket_result["ticket"])
                private_key = ssh_private_key_path(cfg, args.ssh_key)
                if menu:
                    private_key = menu_tool_path("SSH private key", private_key)
                result = workflow.make_custom(cfg, log, source_dir=args.runtime_source or runtime_sources(),
                    device_source=args.device_source or role_helper_build.default_sources(),
                    ipsw_tool=local_ipsw, img4_tool=img4 if img4.is_file() else None, disk_bundle=disk_bundle,
                    maintenance_bundle=maintenance, ticket=selected_ticket,
                    maintenance_ticket=selected_maintenance_ticket, image_paths=images, force=args.force,
                    ssh_payload=(Path(__file__).resolve().parents[2] / "vendor/ssh-minimal.tar.gz"),
                    ssh_public_key=ssh_public_key_path(cfg, private_key))
                boot_status = ("ticketed and ready for preflight" if result["boot_candidates_ready"] else
                               "raw bundles built; a current device ticket is required" if result.get("source_bootchain") else
                               "boot build inputs are missing")
                print(f"Local build complete: {result['runtime_files']} runtime libraries, {result['component_files']} system components, {result.get('nano_stub_files', 0)} Nano compatibility frameworks, {result['assets']} A12 assets. Boot candidates: {boot_status}.")
                if action == "full":
                    key = ssh_private_key_path(cfg, args.ssh_key)
                    state = workflow.flash(cfg, loader=args.loader or Path(_which("usbliter8ctl")),
                        irecovery=args.irecovery_tool or Path(_which("irecovery")), ssh_key=key,
                        execute=args.execute, maintenance_ready=args.maintenance_ready,
                        verify_transfers=args.verify_transfers,
                        serial=Path(args.serial) if args.capture_serial else None)
                    if args.execute:
                        print_activation_restore(state)
                    print(f"Full workflow {'device installation stages finished' if args.execute else 'dry-run passed'}: {state['planned_files']} planned files. Device boot still needs validation.")
            elif action in ("flash", "resume"):
                cfg = settings(CONFIG)
                if not cfg:
                    raise ValueError("Run make-custom first")
                key = ssh_private_key_path(cfg, args.ssh_key)
                do_exec = action == "resume" or args.execute or (menu and ask_yes(
                    "Execute installation with private same-device activation backup and restore?"))
                resume_maintenance = action == "resume" or args.maintenance_ready
                if action == "resume":
                    print("Resuming installation over USB SSH. The live XR identity will be checked before writes.", flush=True)
                if menu and do_exec and not resume_maintenance:
                    previous_state = load(Path(cfg["workspace"]) / "xr26-inspector/flash-state.json")
                    if "maintenance_ram_upload" in previous_state.get("completed", []):
                        resume_maintenance = ask_yes("Continue through the maintenance ramdisk already running on the XR? Select Y to resume over USB SSH")
                loader = args.loader or Path(_which("usbliter8ctl"))
                irecovery = args.irecovery_tool or Path(_which("irecovery"))
                if menu and do_exec:
                    key = menu_tool_path("SSH private key", key)
                    if not resume_maintenance:
                        loader = menu_tool_path("usbliter8ctl", loader)
                        irecovery = menu_tool_path("irecovery", irecovery)
                fetch_for_flash = args.fetch_ticket or (menu and do_exec and not resume_maintenance
                    and ask_yes("Fetch a fresh ticket for the current pwned DFU nonce?"))
                if do_exec and fetch_for_flash and not resume_maintenance:
                    root = Path(cfg["workspace"]) / "xr26-inspector"
                    manifest = load(root / "make-custom.json")
                    chain = manifest.get("source_bootchain") or {}
                    if manifest.get("boot_candidates_ready") is not True and not (
                            chain.get("disk_raw") and chain.get("maintenance_raw")):
                        raise ValueError("Boot inputs are incomplete; run make-custom first")
                    img4 = args.img4_tool or Path(_which("img4"))
                    if menu:
                        img4 = menu_tool_path("img4", img4)
                    if not img4.is_file():
                        raise FileNotFoundError("Ticket repackaging requires a local img4 executable")
                    irecovery_tool = irecovery
                    tss_tool = args.tsschecker or Path(_which("tsschecker"))
                    if menu:
                        irecovery_tool = menu_tool_path("irecovery", irecovery_tool)
                        tss_tool = menu_tool_path("tsschecker", tss_tool)
                    print("Requesting a fresh device ticket from Apple TSS for the current DFU nonce...", flush=True)
                    fresh = ticket_fetch.fetch(cfg, irecovery_tool, tss_tool, root / "private-tickets")
                    print(f"Fresh ticket received: {fresh['ticket']}", flush=True)
                    fresh_ticket = Path(fresh["ticket"])
                    if chain.get("disk_raw") and chain.get("maintenance_raw"):
                        if manifest.get("boot_candidates_ready") is not True:
                            workflow.finalize_raw_candidates(cfg, fresh_ticket, img4)
                            print("Both raw boot bundles were ticketed and verified for the current XR.")
                        else:
                            bootchain_build.finalize_source_bundle(Path(chain["maintenance_raw"]),
                                root / "maintenance-candidate-v12o", fresh_ticket, img4,
                                role="maintenance")
                    else:
                        sources = manifest.get("source_bundles") or {}
                        source_bundle = Path(sources["maintenance"])
                        ticketed_candidate.finalize_with_ticket(source_bundle,
                            root / "maintenance-candidate-v12o", fresh_ticket, img4, allow_fresh=True)
                state = workflow.flash(cfg, loader=loader,
                    irecovery=irecovery, ssh_key=key,
                    execute=do_exec, maintenance_ready=resume_maintenance,
                    verify_transfers=args.verify_transfers,
                    serial=Path(args.serial) if args.capture_serial else None)
                if do_exec:
                    print_activation_restore(state)
                    print(f"Device installation stages finished: {state['completed']}. Disk boot requires pwned DFU and a ticket matching the current nonce after restart.")
                    boot_now = args.boot_after_install or (menu and ask_yes("Attempt disk boot after the device re-enters pwned DFU?"))
                    if boot_now:
                        input("Place the XR in pwned DFU, then press Enter > ")
                        candidate = Path(cfg["workspace"]) / "xr26-inspector" / "boot-candidate-v59"
                        if fetch_for_flash:
                            root = Path(cfg["workspace"]) / "xr26-inspector"
                            sources = load(root / "make-custom.json").get("source_bundles") or {}
                            source_bundle = Path(sources["disk"])
                            img4 = args.img4_tool or Path(_which("img4"))
                            if menu:
                                img4 = menu_tool_path("img4", img4)
                            if not img4.is_file():
                                raise FileNotFoundError("Ticket repackaging requires a local img4 executable")
                            tss_tool = args.tsschecker or Path(_which("tsschecker"))
                            if menu:
                                tss_tool = menu_tool_path("tsschecker", tss_tool)
                            print("Requesting the disk-boot ticket for the re-entered DFU nonce...", flush=True)
                            fresh = ticket_fetch.fetch(cfg, irecovery, tss_tool, root / "private-tickets")
                            print(f"Disk-boot ticket received: {fresh['ticket']}", flush=True)
                            chain = load(root / "make-custom.json").get("source_bootchain") or {}
                            if chain.get("disk_raw"):
                                bootchain_build.finalize_source_bundle(Path(chain["disk_raw"]), candidate,
                                    Path(fresh["ticket"]), img4, role="disk")
                            else:
                                ticketed_candidate.finalize_with_ticket(source_bundle,
                                    candidate, Path(fresh["ticket"]), img4, allow_fresh=True)
                        result = boot_transport.boot_disk(candidate,
                            loader, irecovery, execute=True,
                            serial=Path(args.serial) if args.capture_serial else None,
                            log_dir=Path(cfg["workspace"]) / "xr26-inspector/logs/disk")
                        print(f"Disk boot images uploaded. Confirm actual system startup on the device: {result['boot_result']}")
                else:
                    print(f"Installation dry-run passed: {state['planned_files']} planned files, stages {state['steps']}. No device writes performed.")
            elif action == "env":
                for key, value in check(Path(settings(CONFIG).get("workspace", HOME))).items():
                    print(f"{key:14} {value}")
            elif action == "device":
                result = device_check.inspect()
                cfg = settings(CONFIG)
                if cfg:
                    save(Path(cfg["workspace"]) / "xr26-inspector" / "device-baseline.json", result)
                for key, value in result.items():
                    print(f"{key:14} {value}")
                if not result["ready"]:
                    raise ValueError(result["reason"])
            elif action == "trustcache":
                cfg = settings(CONFIG)
                bundle = boot.resolve_boot_script(cfg, args.existing_bundle).parent
                stage = args.staging_dir or firmware_folder(cfg) / "work/tccd-debug"
                ipsw_path = args.ipsw_tool or Path(_which("ipsw"))
                img4_path = args.img4_tool or Path(_which("img4"))
                names = ("l8keychain.dylib", "securityd.patched", "xra1n_coreauth.dylib",
                         "coreauthd.patched", "xra1n_poster.dylib", "PosterBoard.patched",
                         "xrcam.dylib", "cameracaptured.patched")
                binaries = (built_binary_sources(cfg) if args.use_built else {name: stage / name for name in names})
                result = trustcache.build_candidate(bundle / "RestoreTrustCache.bin",
                    binaries,
                    Path(cfg["workspace"]) / "xr26-inspector" / ("trustcache-built-candidate" if args.use_built else "trustcache-candidate"),
                    ipsw_path, img4_path, force=args.force)
                print(f"TrustCache candidate verified: {len(result['added'])} additions, reused={result['reused']}. Boot package not yet built.")
            elif action == "boot-candidate":
                cfg = settings(CONFIG)
                root = Path(cfg["workspace"]) / "xr26-inspector"
                source_bundle = boot.resolve_boot_script(cfg, args.existing_bundle).parent
                result = boot_candidate.create_candidate(source_bundle,
                    root / "trustcache-built-candidate", root / "boot-candidate-v59",
                    built_binary_sources(cfg))
                print(f"Assembled {len(result['files'])} offline candidate files. A device ticket is still required.")
            elif action == "finalize-candidate":
                cfg = settings(CONFIG)
                if not args.ticket:
                    raise ValueError("Provide a local IM4M ticket with --ticket")
                img4 = args.img4_tool or Path(_which("img4"))
                root = Path(cfg["workspace"]) / "xr26-inspector"
                source_bundle = boot.resolve_boot_script(cfg, args.existing_bundle).parent
                result = ticketed_candidate.finalize_with_ticket(source_bundle,
                    root / "boot-candidate-v59", args.ticket, img4, allow_fresh=args.fresh_ticket)
                print(f"Verified {len(result['files'])} ticketed containers offline. Current nonce and device boot remain unverified.")
            elif action in ("system-plan", "populate-volumes"):
                cfg = settings(CONFIG)
                image_root = args.image_output or Path(cfg["workspace"]) / "xr26-inspector" / "images"
                images = {"phone-os": args.main_image or image_root / "phone-os/043-93104-010.dmg",
                          "ipad-system": args.sys_image or image_root / "ipad-system/043-93415-010.dmg",
                          "phone-app": args.app_image or image_root / "phone-app/043-93709-010.dmg"}
                report = Path(cfg["workspace"]) / "xr26-inspector" / "system-plan.json"
                result = system_plan.plan_images(cfg, images, report)
                print(f"Three images match the selected IPSWs ({sum(item['bytes'] for item in result['target_volumes'].values()):,} bytes). Device volume layout is unverified.")
                if action == "populate-volumes":
                    do_exec = args.execute or (menu and ask_yes("Create or populate three XR26 volumes in the maintenance environment?"))
                    if do_exec:
                        print("Experimental first stage: populating three XR26 volumes. Device execution has not been validated.")
                        key = ssh_private_key_path(cfg, args.ssh_key)
                        with system_deploy.USBRemote(key) as remote:
                            deployed = system_deploy.populate(result, remote)
                        save(Path(cfg["workspace"]) / "xr26-inspector" / "system-populate-result.json", deployed)
                        print(f"Volume population finished: {deployed['completed']}. Preboot, Data roles, and boot remain pending.")
            elif action == "volume-check":
                cfg = settings(CONFIG)
                key = ssh_private_key_path(cfg, args.ssh_key)
                result = volume_check.inspect(key, raw_roles=args.apfs_raw)
                save(Path(cfg["workspace"]) / "xr26-inspector" / "volume-check.json", result)
                print(f"Device volume layout {'passed' if result['layout_valid'] else 'failed'}; XR26 volumes: {result['target_volumes']}")
                if not result["layout_valid"]:
                    raise ValueError("; ".join(result["issues"]))
            elif action == "apfs-role-audit":
                paths = args.block_file or [ask_path("Saved APFS superblock file")]
                records = [apfs_role.inspect_file(path) for path in paths]
                cfg = settings(CONFIG)
                if cfg:
                    save(Path(cfg["workspace"]) / "xr26-inspector" / "apfs-role-audit.json",
                         {"read_only": True, "blocks": records})
                for record in records:
                    print(f"{record['name']}: role=0x{record['role']:x}, unencrypted={record['unencrypted']}, checksum_valid=True")
            elif action == "plan-data-role":
                cfg = settings(CONFIG)
                if args.live_role:
                    key = ssh_private_key_path(cfg, args.ssh_key)
                    output = Path(cfg["workspace"]) / "xr26-inspector" / "live-role-plan"
                    with system_deploy.USBRemote(key) as remote:
                        from .apfs_container import ContainerReader
                        records = ContainerReader(remote.read_block).volumes()
                        diag = role_plan.inspect_role_state(records)
                        if not diag["live_plan_ready"]:
                            print(
                                f"Diagnostic only (no backups/writes): ready=False, "
                                f"slots={diag['slots']}, roles={diag['role_pair']}, "
                                f"issues={diag['issues']}"
                            )
                            return
                        result = role_plan.plan_live(remote.read_block, output, records=records)
                    print(f"Live APFS read-only plan saved to {output}; already_applied={result.get('already_applied', False)}. No device writes.")
                else:
                    if not args.native_data_block or not args.xr26_data_block:
                        raise ValueError("Specify both --native-data-block and --xr26-data-block")
                    report = Path(cfg["workspace"]) / "xr26-inspector" / "data-role-plan.json"
                    result = role_plan.plan_files(args.native_data_block, args.xr26_data_block, report)
                    print(f"Offline plan saved to {report}; write order: {result['write_order']}. No device writes.")
            elif action == "build-role-helper":
                cfg = settings(CONFIG)
                result = role_helper_build.build_helper(args.device_source or role_helper_build.default_sources(),
                    Path(cfg["workspace"]) / "xr26-inspector" / "role-helper", force=args.force)
                print(f"Maintenance helper built or reused; arm64={result['arch']}, reused={result['reused']}. Not yet added to ramdisk.")
            elif action == "maintenance-candidate":
                cfg = settings(CONFIG)
                root = Path(cfg["workspace"]) / "xr26-inspector"
                helper = root / "role-helper/xr26_roleblock"
                built = load(root / "role-helper/build.json")
                if not helper.is_file() or built.get("sha256") != sha256(helper):
                    raise ValueError("Maintenance helper does not match its report; run build-role-helper first")
                source_bundle = args.maintenance_bundle or firmware_folder(cfg) / "artifacts/ram-tests/xr26-role-maintenance-v12k"
                ipsw_tool = args.ipsw_tool or Path(_which("ipsw"))
                if not ipsw_tool.is_file():
                    ipsw_tool = firmware_folder(cfg) / "work/tools/ipsw/ipsw"
                img4_tool = args.img4_tool or Path(_which("img4"))
                result = maintenance_candidate.build_candidate(source_bundle, helper,
                    root / "maintenance-candidate-v12o", ipsw_tool, img4_tool)
                print(f"Maintenance candidate verified offline: {len(result['files'])} files, reused={result['reused']}. Ticket and boot remain pending.")
            elif action == "finalize-maintenance":
                if not (args.ticket or args.maintenance_ticket):
                    raise ValueError("Provide a local IM4M with --maintenance-ticket or --ticket")
                cfg = settings(CONFIG)
                root = Path(cfg["workspace"]) / "xr26-inspector"
                source_bundle = args.maintenance_bundle or firmware_folder(cfg) / "artifacts/ram-tests/xr26-role-maintenance-v12k"
                img4_tool = args.img4_tool or Path(_which("img4"))
                result = ticketed_candidate.finalize_with_ticket(source_bundle,
                    root / "maintenance-candidate-v12o", args.maintenance_ticket or args.ticket,
                    img4_tool, allow_fresh=args.fresh_ticket)
                print(f"Maintenance candidate verified offline: {len(result['files'])} ticketed containers. Current nonce and boot remain unverified.")
            elif action in ("boot-maintenance-candidate", "boot-disk-candidate"):
                cfg = settings(CONFIG)
                role = "maintenance" if action == "boot-maintenance-candidate" else "disk"
                root = Path(cfg["workspace"]) / "xr26-inspector"
                candidate = root / ("maintenance-candidate-v12o" if role == "maintenance" else "boot-candidate-v59")
                prompt = ("Upload maintenance images to the XR in matching pwned DFU?" if role == "maintenance" else
                          "Have the matching system volumes been installed and is the XR in matching pwned DFU?")
                do_exec = args.execute or (menu and ask_yes(prompt))
                irecovery = args.irecovery_tool or Path(_which("irecovery"))
                if do_exec and args.fetch_ticket:
                    _reticket_boot_candidate(cfg, candidate, role, irecovery=irecovery,
                        tsschecker=args.tsschecker or Path(_which("tsschecker")),
                        img4=args.img4_tool or Path(_which("img4")))
                if do_exec and role == "disk":
                    raw = root / "source-disk-bundle"
                    source_tc = raw / "RestoreTrustCache.bin"
                    candidate_tc = candidate / "RestoreTrustCache.bin"
                    lineage = load(candidate / "candidate.json").get("source_bundle")
                    if (lineage == str(raw.resolve()) and source_tc.is_file() and candidate_tc.is_file()
                            and sha256(source_tc) != sha256(candidate_tc)):
                        raise ValueError("Disk candidate TrustCache is older than its raw source; "
                                         "use --fetch-ticket before booting")
                transport = boot_transport.boot_maintenance if role == "maintenance" else boot_transport.boot_disk
                result = transport(candidate, args.loader or Path(_which("usbliter8ctl")),
                    irecovery, execute=do_exec,
                    serial=Path(args.serial) if args.capture_serial else None,
                    log_dir=root / "logs" / role)
                caption = "Maintenance candidate" if role == "maintenance" else "Disk boot candidate"
                print(f"{caption} {'uploaded' if do_exec else 'verified offline'}; boot result: {result['boot_result']}")
            elif action == "apply-data-role":
                cfg = settings(CONFIG)
                root = Path(cfg["workspace"]) / "xr26-inspector"
                candidate = root / "maintenance-candidate-v12o"
                proof = boot_transport.validate_maintenance(candidate)
                key = ssh_private_key_path(cfg, args.ssh_key)
                do_exec = args.execute or (menu and ask_yes("Change both Data volume roles in the verified maintenance environment?"))
                with system_deploy.USBRemote(key) as remote:
                    result = role_apply.apply(remote, root / "live-role-plan", proof["target"]["ECID"], execute=do_exec)
                print(f"Data role {'write and readback finished' if result['device_write_performed'] else 'read-only plan finished'}. See live-role-plan.")
            elif action == "prepare-data":
                cfg = settings(CONFIG)
                root = Path(cfg["workspace"]) / "xr26-inspector"
                proof = boot_transport.validate_maintenance(root / "maintenance-candidate-v12o")
                key = ssh_private_key_path(cfg, args.ssh_key)
                do_exec = args.execute or (menu and ask_yes("Create or populate the XR26-Data volume?"))
                with system_deploy.USBRemote(key) as remote:
                    result = data_prepare.prepare(remote, proof["target"]["ECID"], execute=do_exec)
                save(root / "data-prepare-result.json", result)
                print(f"XR26-Data {'populated' if result.get('data_seeded') else 'read-only check complete'}. Data roles are unchanged.")
            elif action == "prepare-preboot":
                cfg = settings(CONFIG)
                root = Path(cfg["workspace"]) / "xr26-inspector"
                proof = boot_transport.validate_maintenance(root / "maintenance-candidate-v12o")
                key = ssh_private_key_path(cfg, args.ssh_key)
                do_exec = args.execute or (menu and ask_yes("Update native Preboot from populated XR26 volumes?"))
                with system_deploy.USBRemote(key) as remote:
                    result = preboot_prepare.prepare(remote, proof["target"]["ECID"], execute=do_exec)
                save(root / "preboot-prepare-result.json", result)
                print(f"Preboot {'prepared' if result.get('preboot_ready') else 'read-only check complete'}. Report saved in the workspace.")
            elif action == "repair-userland":
                cfg = settings(CONFIG)
                if not cfg:
                    raise ValueError("Run make-custom with the three official IPSWs first")
                key = ssh_private_key_path(cfg, args.ssh_key)
                do_exec = args.execute or (menu and ask_yes(
                    "Repair the installed XR26 Data migration marker and disk SSH over maintenance USB?"))
                result = userland_repair.repair(cfg, key,
                    args.ipsw_tool or Path(_which("ipsw")),
                    args.img4_tool or Path(_which("img4")), execute=do_exec)
                if do_exec:
                    print("Userland repair finished. Re-enter pwned DFU and use boot-disk-candidate "
                          "--execute --fetch-ticket --capture-serial with the refreshed TrustCache.")
                else:
                    print(f"Userland repair plan: {result}")
            elif action == "repair-services":
                cfg = settings(CONFIG)
                if not cfg:
                    raise ValueError("Configure the installed XR26 workspace first")
                key = ssh_private_key_path(cfg, args.ssh_key)
                do_exec = args.execute or (menu and ask_yes(
                    "Apply the reviewed V56 camera/Face ID launchd service choices to XR26-Data?"))
                result = service_repair.repair(cfg, key, execute=do_exec)
                changed = [name for name, record in result["files"].items() if record["changed"]]
                print(f"Launchd service state {'updated' if do_exec else 'reviewed'}: {changed or 'already matches'}")
            elif action == "repair-assets":
                cfg = settings(CONFIG)
                if not cfg:
                    raise ValueError("Configure the three official IPSWs and local workspace first")
                key = ssh_private_key_path(cfg, args.ssh_key)
                do_exec = args.execute or (menu and ask_yes(
                    "Install only the missing A12 GPU bundle and XR touch timing data?"))
                result = asset_repair.repair(cfg, key, execute=do_exec)
                if do_exec:
                    print(f"Asset repair finished: {len(result['gpu']['files_written'])} GPU files and "
                          f"{len(result['timing']['files_written'])} timing profiles written.")
                else:
                    print(f"Asset repair plan: {result['gpu_new_count']} GPU files, "
                          f"{len(result['timing_files'])} timing profiles; no device writes")
            elif action == "repair-keybagd":
                cfg = settings(CONFIG)
                if not cfg:
                    raise ValueError("Configure the three official IPSWs and local workspace first")
                key = ssh_private_key_path(cfg, args.ssh_key)
                do_exec = args.execute or (menu and ask_yes(
                    "Apply the reviewed keybagd early-init patch to the installed XR26 system?"))
                result = keybagd_repair.repair(cfg, key,
                    args.ipsw_tool or Path(_which("ipsw")),
                    args.img4_tool or Path(_which("img4")), execute=do_exec)
                if do_exec:
                    print("Keybagd repair finished with a verified stock backup. Re-enter pwned DFU "
                          "and boot-disk-candidate --execute --fetch-ticket --capture-serial.")
                else:
                    print(f"Keybagd repair plan: {result}")
            elif action == "audit-boot-lineage":
                cfg = settings(CONFIG)
                source_bundle = args.existing_bundle or boot.resolve_boot_script(cfg).parent
                report = Path(cfg["workspace"]) / "xr26-inspector" / "boot-lineage.json"
                result = boot_lineage.trace(source_bundle, report)
                print(f"Boot lineage has {result['stage_count']} stages, base {result['base']}. Report: {report}")
            elif action == "stage-device-fixes":
                cfg = settings(CONFIG)
                root = Path(cfg["workspace"]) / "xr26-inspector"
                proof = boot_transport.validate_maintenance(root / "maintenance-candidate-v12o")
                key = ssh_private_key_path(cfg, args.ssh_key)
                do_exec = args.execute or (menu and ask_yes("Install XR camera, audio, ISP, and Keychain resources?"))
                with system_deploy.USBRemote(key) as remote:
                    result = device_fixes.stage(
                        remote, proof["target"]["ECID"], execute=do_exec)
                save(root / "device-fixes-result.json", result)
                print(f"XR resources {'written and read back' if result['device_write_performed'] else 'checked read-only'}.")
            elif action == "stage-boot-overlays":
                cfg = settings(CONFIG)
                root = Path(cfg["workspace"]) / "xr26-inspector"
                proof = boot_transport.validate_maintenance(root / "maintenance-candidate-v12o")
                overlays = workflow.overlay_inputs(root)
                missing = trustcache.missing_cdhashes(root / "boot-candidate-v59/RestoreTrustCache.bin", overlays)
                if missing:
                    raise ValueError(f"Boot TrustCache lacks early boot files: {missing}")
                ssh_payloads = disk_ssh.extract_payload(disk_ssh.default_payload(), root / "source-disk-ssh")
                disk_ssh._validated_payloads(ssh_payloads, root / "boot-candidate-v59/RestoreTrustCache.bin")
                receiver_path = root / "disk-receiver/xr26_receive"
                receiver = receiver_path if receiver_path.is_file() else None
                key = ssh_private_key_path(cfg, args.ssh_key)
                do_exec = args.execute or (menu and ask_yes("Install early boot overlays and XR wireless firmware?"))
                with system_deploy.USBRemote(key) as remote:
                    result = boot_overlays.stage(remote, proof["target"]["ECID"], overlays, execute=do_exec,
                        disk_ssh_payloads=ssh_payloads, ssh_key=key,
                        trustcache_bin=root / "boot-candidate-v59/RestoreTrustCache.bin",
                        disk_receiver=receiver)
                save(root / "boot-overlays-result.json", result)
                print(f"Early boot files {'written and read back' if result['device_write_performed'] else 'checked read-only'}.")
            elif action == "adopt":
                target = args.existing_bundle or ask_path("Existing boot bundle directory (contains boot.sh)")
                adopt_bundle(CONFIG, target)
            elif action == "ramdisk":
                cfg = settings(CONFIG)
                do_exec = args.execute or (menu and ask_yes("Boot the source-built SSH ramdisk on the XR in pwned DFU?"))
                candidate = Path(cfg["workspace"]) / "xr26-inspector" / "maintenance-candidate-v12o"
                if not args.ramdisk_boot and (candidate / "candidate.json").is_file():
                    result = boot_transport.boot_maintenance(candidate,
                        args.loader or Path(_which("usbliter8ctl")),
                        args.irecovery_tool or Path(_which("irecovery")), execute=do_exec,
                        serial=Path(args.serial) if args.capture_serial else None,
                        log_dir=Path(cfg["workspace"]) / "xr26-inspector/logs/maintenance")
                    print(f"Source-built maintenance candidate {'uploaded' if do_exec else 'verified offline'}; boot result: {result['boot_result']}")
                else:
                    ramdisk_script = args.ramdisk_boot or firmware_folder(cfg) / "artifacts/ram-tests/xr26-role-maintenance-v12k/boot.sh"
                    rc = ramdisk_deploy.boot_ssh_ramdisk(boot_sh=ramdisk_script,
                                                        serial=args.serial if do_exec else None, execute=do_exec)
                    print(f"Ramdisk boot exit code: {rc}")
            elif action == "install":
                cfg = settings(CONFIG)
                boot_sh = boot.resolve_boot_script(cfg, args.existing_bundle)
                trustcache_bin = boot_sh.parent / "RestoreTrustCache.bin"
                root = firmware_folder(cfg) if not args.ssh_key else None
                stage = args.staging_dir or (root / "work/tccd-debug" if root else Path(cfg["workspace"]))
                key = ssh_private_key_path(cfg, args.ssh_key)
                built_root = Path(cfg["workspace"]) / "xr26-inspector"
                overrides = built_binary_sources(cfg) if args.use_built else None
                stages = (built_root / "h11_stage",) if args.use_built else None
                preview = ramdisk_deploy.deploy_fixes(tccd_dir=stage, ssh_key=key, dry_run=True,
                                                      trustcache_bin=trustcache_bin,
                                                      binary_overrides=overrides, stage_dirs=stages)
                print(f"Deployment preflight: binaries/libraries={preview['binaries_ready']}, A12 assets={preview['stage_assets_ready']}, total={preview['total_files']} files")
                if not preview["complete"]:
                    raise ValueError(f"Deployment inputs incomplete: {len(preview['missing'])} missing, {len(preview['problems'])} other problems. Details: {preview['missing'] + preview['problems']}")
                do_exec = args.execute or (menu and ask_yes(f"Write compatibility files to {layout.XR26_EXPECTED_DEVICES['XR26-System']} through the SSH ramdisk?"))
                if do_exec:
                    res = ramdisk_deploy.deploy_fixes(tccd_dir=stage, ssh_key=key, dry_run=False,
                                                      trustcache_bin=trustcache_bin,
                                                      binary_overrides=overrides, stage_dirs=stages)
                    print(f"Write finished: {res}")
            elif action == "boot":
                cfg = settings(CONFIG)
                do_exec = args.execute or (menu and ask_yes("Boot iOS 26.0.1 on the XR in pwned DFU?"))
                candidate = Path(cfg["workspace"]) / "xr26-inspector" / "boot-candidate-v59"
                if not args.existing_bundle and (candidate / "candidate.json").is_file():
                    result = boot_transport.boot_disk(candidate,
                        args.loader or Path(_which("usbliter8ctl")),
                        args.irecovery_tool or Path(_which("irecovery")), execute=do_exec,
                        serial=Path(args.serial) if args.capture_serial else None,
                        log_dir=Path(cfg["workspace"]) / "xr26-inspector/logs/disk")
                    print(f"Source-built disk candidate {'uploaded' if do_exec else 'verified offline'}; boot result: {result['boot_result']}")
                else:
                    boot_sh = boot.resolve_boot_script(cfg, args.existing_bundle)
                    print(f"Using boot bundle: {boot_sh}")
                    rc = boot.boot_ios26(boot_sh=boot_sh, serial=args.serial if do_exec else None, execute=do_exec)
                    print(f"Boot exit code: {rc}")
            elif action in ("prepare", "verify", "build-runtime", "stage-assets", "build-components", "extract-image", "prepare-offline"):
                config = settings(CONFIG)
                if not config and args.source:
                    discovered = discover(source.expanduser())
                    if len(discovered) == len(TARGETS):
                        config = {**discovered, "workspace": str(source.expanduser())}
                        save(CONFIG, config)
                if not config:
                    raise ValueError("Choose menu option 2 or run `./xr26.sh configure` first")
                log = setup(Path(config["workspace"]) / "xr26-inspector")
                verified = audit(config, log, full=True, force=args.force)
                if action == "extract-image":
                    local_ipsw = args.ipsw_tool or Path(_which("ipsw"))
                    if not local_ipsw.is_file():
                        local_ipsw = firmware_folder(config) / "work/tools/ipsw/ipsw"
                    output = args.image_output or Path(config["workspace"]) / "xr26-inspector" / "images"
                    extracted = image_extract.extract_image(args.image, config, output, local_ipsw, force=args.force)
                    print(f"Image extracted and verified against IPSW manifest: {extracted['image']}, reused={extracted['reused']}")
                if action in ("prepare", "build-runtime", "prepare-offline"):
                    source_dir = args.runtime_source or runtime_sources()
                    built = runtime_build.build_runtime(source_dir,
                            Path(config["workspace"]) / "xr26-inspector" / "runtime",
                            ipsw_hashes={key: item["sha256"] for key, item in verified.items()}, force=args.force)
                    print(f"Built or reused {len(built['files'])} arm64e compatibility libraries.")
                if action == "prepare-offline":
                    helper = role_helper_build.build_helper(args.device_source or role_helper_build.default_sources(),
                        Path(config["workspace"]) / "xr26-inspector" / "role-helper", force=args.force)
                    print(f"Maintenance helper built or reused, reused={helper['reused']}. Not yet added to ramdisk.")
                    if args.image_path:
                        image_path = args.image_path
                    else:
                        local_ipsw = args.ipsw_tool or Path(_which("ipsw"))
                        if not local_ipsw.is_file():
                            local_ipsw = firmware_folder(config) / "work/tools/ipsw/ipsw"
                        extracted = image_extract.extract_image("ipad-os", config,
                            args.image_output or Path(config["workspace"]) / "xr26-inspector" / "images",
                            local_ipsw, force=args.force)
                        image_path = Path(extracted["image"])
                    output_root = Path(config["workspace"]) / "xr26-inspector"
                    with image_mount.mounted_os(image_path, Path(config["ipad"])) as mounted:
                        components = components_build.build_components(mounted, output_root / "components",
                            mounted_root=True, ipsw_path=Path(config["ipad"]), force=args.force)
                        staged = asset_stage.stage_h11_assets(mounted, output_root / "h11_stage",
                            ipsw_path=Path(config["ipad"]))
                    print(f"Offline preparation complete: {len(components['files'])} signed components and {staged['count']} A12 assets. Boot package not yet built.")
                    if args.img4_tool:
                        local_ipsw = args.ipsw_tool or Path(_which("ipsw"))
                        if not local_ipsw.is_file():
                            local_ipsw = firmware_folder(config) / "work/tools/ipsw/ipsw"
                        bundle = boot.resolve_boot_script(config, args.existing_bundle).parent
                        candidate = trustcache.build_candidate(bundle / "RestoreTrustCache.bin",
                            built_binary_sources(config), output_root / "trustcache-built-candidate",
                            local_ipsw, args.img4_tool, force=args.force)
                        print(f"Also built an offline TrustCache candidate with {len(candidate['added'])} additions.")
                if action == "build-components" or ((args.components_source or args.components_root) and action == "prepare"):
                    if args.components_source and args.components_root:
                        raise ValueError("Choose either --components-source or --components-root")
                    component_source = args.components_root or args.components_source or firmware_folder(config) / "work/tccd-debug"
                    built = components_build.build_components(component_source,
                        Path(config["workspace"]) / "xr26-inspector" / "components",
                        mounted_root=bool(args.components_root),
                        ipsw_path=Path(config["ipad"]) if args.components_root else None,
                        force=args.force)
                    print(f"Built or reused {len(built['files'])} signed components from {component_source}.")
                if action == "stage-assets" or (args.ipad_root and action == "prepare"):
                    root = args.ipad_root or ask_path("Mounted iPad system root")
                    output = args.stage_output or Path(config["workspace"]) / "xr26-inspector" / "h11_stage"
                    staged = asset_stage.stage_h11_assets(root, output, ipsw_path=Path(config["ipad"]))
                    print(f"Staged {staged['count']} A12 data assets from {root}; selected iPad IPSW manifest verified.")
            if not menu:
                return 0
        except (KeyboardInterrupt, EOFError):
            print("\nExited. Completed stages are retained for resume.")
            return 130
        except Exception as exc:
            log.error("%s — %s", type(exc).__name__, exc)
            if not menu:
                return 1
