import logging
import json
import struct
import plistlib
import tempfile
import unittest
import zipfile
import hashlib
from pathlib import Path
from unittest.mock import patch

from xr26_inspector import apfs_container, apfs_role, asset_stage, boot_candidate, boot_transport, cli, device_check, firmware_audit as fw, image_extract, image_mount, image_provenance, role_plan, system_deploy, system_plan, ticketed_candidate, trustcache, trustcache_v1, volume_check
from xr26_inspector.config import TARGETS, firmware_folder, settings


class InspectorTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        for key, (_, version, build, products) in TARGETS.items():
            with zipfile.ZipFile(self.root / f"{key}.ipsw", "w") as z:
                z.writestr("BuildManifest.plist", plistlib.dumps(dict(
                    ProductVersion=version, ProductBuildVersion=build,
                    SupportedProductTypes=sorted(products))))
                z.writestr("example", b"sample-data")
        self.config = dict(fw.discover(self.root), workspace=str(self.root))
        self.log = logging.getLogger("test")

    def test_menu(self):
        path = self.root / "settings.json"
        with patch.object(cli, "CONFIG", path), patch("builtins.input", side_effect=[
                "2", str(self.root), "", "", "", "8", "0"]), patch("builtins.print"):
            self.assertEqual(cli.main(["--source", str(self.root)]), 0)
        self.assertEqual(settings(path), self.config)
        self.assertTrue((self.root / "xr26-inspector/verified.json").exists())

    def test_configure_rejects_executable_workspace_and_accepts_escaped_comma(self):
        config_path = self.root / "config.json"
        executable = self.root / "ipsw"
        executable.write_bytes(b"tool")
        xr = Path(self.config["xr"])
        escaped = str(xr).replace(",", "\\,")
        with patch("builtins.input", side_effect=[str(executable), str(self.root), escaped, "", ""]), patch("builtins.print"):
            cli.configure(config_path, self.root)
        self.assertEqual(settings(config_path)["workspace"], str(self.root))
        self.assertEqual(settings(config_path)["xr"], str(xr))

    def test_advanced_menu_returns_to_main(self):
        with patch("builtins.input", side_effect=["a", "0", "0"]), patch("builtins.print"):
            self.assertEqual(cli.main([]), 0)

    def test_wrong_role(self):
        self.config["xr"] = self.config["ipad"]
        with self.assertRaises(ValueError):
            fw.audit(self.config, self.log)

    def test_firmware_folder(self):
        self.assertEqual(firmware_folder(self.config), self.root)
        other = self.root / "other"
        other.mkdir()
        self.config["phone"] = str(other / "phone.ipsw")
        with self.assertRaisesRegex(ValueError, "different directories"):
            firmware_folder(self.config)

    def test_crc_failure(self):
        path = Path(self.config["xr"])
        path.write_bytes(path.read_bytes().replace(b"sample-data", b"broken-data"))
        with self.assertRaisesRegex(ValueError, "CRC"):
            fw.audit(self.config, self.log, full=True)
        self.assertFalse((self.root / "xr26-inspector/verified.json").exists())

    def test_resume(self):
        with patch.object(zipfile.ZipFile, "testzip", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                fw.audit(self.config, self.log, full=True)
        with patch.object(fw, "digest", wraps=fw.digest) as digest:
            fw.audit(self.config, self.log, full=True)
            self.assertEqual(digest.call_count, 2)
            fw.audit(self.config, self.log, full=True)
            self.assertEqual(digest.call_count, 2)
            with zipfile.ZipFile(self.config["ipad"], "a") as z:
                z.writestr("new", b"new")
            fw.audit(self.config, self.log, full=True)
            self.assertEqual(digest.call_count, 3)
            fw.audit(self.config, self.log, full=True, force=True)
            self.assertEqual(digest.call_count, 6)

    def test_deploy_and_boot_dry_run(self):
        res = cli.ramdisk_deploy.deploy_fixes(tccd_dir=self.root, dry_run=True)
        self.assertTrue(res["dry_run"])
        self.assertEqual(res["total_files"], 0)
        self.assertFalse(res["complete"])
        with self.assertRaisesRegex(ValueError, "Deployment inputs incomplete"):
            cli.ramdisk_deploy.deploy_fixes(tccd_dir=self.root, dry_run=False)
        self.assertIsNone(cli.boot.find_latest_boot_script(self.root))

    def test_stage_manifest_missing_file(self):
        stage = self.root / "h11_stage"
        stage.mkdir()
        (stage / "manifest.json").write_text(json.dumps({"files": [["System/missing", 3, "0644"]]}))
        result = cli.ramdisk_deploy.deploy_fixes(tccd_dir=self.root, include_h11_stages=("h11_stage",))
        self.assertIn(str(stage / "System/missing"), result["missing"])
        self.assertFalse(result["complete"])

    def test_stage_manifest_rejects_remote_shell_metacharacters(self):
        stage = self.root / "h11_stage"
        stage.mkdir()
        (stage / "manifest.json").write_text(json.dumps({"files": [[
            "System/Library/evil';touch /tmp/x;#", 1, "0644"]]}))
        result = cli.ramdisk_deploy.deploy_fixes(tccd_dir=self.root, include_h11_stages=("h11_stage",))
        self.assertFalse(result["complete"])
        self.assertTrue(any("unsupported characters" in problem for problem in result["problems"]))

    def test_boot_bundle_hash_validation(self):
        bundle = self.root / "boot-bundle"
        bundle.mkdir()
        (bundle / "boot.sh").write_text("#!/bin/sh\nexit 0\n")
        payload = bundle / "KernelCache.im4p"
        payload.write_bytes(b"original")
        import hashlib
        (bundle / "readback.json").write_text(json.dumps({
            "offline_verified": True,
            "files": {payload.name: {"bytes": 8, "sha256": hashlib.sha256(b"original").hexdigest()}},
        }))
        self.assertEqual(cli.boot.validate_bundle(bundle), bundle / "boot.sh")
        payload.write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            cli.boot.validate_bundle(bundle)

    def test_asset_stage_excludes_fat_macho_and_records_digest(self):
        root = self.root / "ipad-root"
        source = root / "System/Library/ImagingNetworks"
        source.mkdir(parents=True)
        (source / "model.H11.bin").write_bytes(b"model-data")
        (source / "binary.H11").write_bytes(b"\xca\xfe\xba\xbe" + struct.pack(">I", 1) +
                                               struct.pack(">I", 0x0100000C) + b"\0" * 16)
        (source / "gpu.g11p").write_bytes(b"\xcf\xfa\xed\xfe" + struct.pack("<I", 0x01000013) + b"GPU")
        result = asset_stage.stage_h11_assets(root, self.root / "staged")
        self.assertEqual(result["count"], 2)
        manifest = json.loads((self.root / "staged/manifest.json").read_text())
        self.assertEqual({row[0] for row in manifest["files"]}, {
            "System/Library/ImagingNetworks/model.H11.bin",
            "System/Library/ImagingNetworks/gpu.g11p"})
        self.assertEqual(len(manifest["files"][0][2]), 64)

    def test_device_identity_preflight(self):
        from subprocess import CompletedProcess
        responses = [CompletedProcess([], 0, "device-id\n", "")]
        responses.extend(CompletedProcess([], 0, value + "\n", "") for value in device_check.EXPECTED.values())
        with patch.object(device_check, "_which", return_value="tool"), patch.object(device_check, "_run", side_effect=responses):
            result = device_check.inspect()
        self.assertTrue(result["ready"])
        self.assertNotIn("device-id", str(result))
        with patch.object(device_check, "_which", return_value="tool"), patch.object(device_check, "_run", side_effect=[
                CompletedProcess([], 0, "device-id\n", ""),
                CompletedProcess([], 255, "", "Invalid HostID (-21)"),
        ]):
            result = device_check.inspect()
        self.assertFalse(result["ready"])
        self.assertIn("配对记录无效", result["reason"])

    def test_trustcache_detects_missing_signed_binary(self):
        tc = self.root / "RestoreTrustCache.bin"
        tc.write_bytes(struct.pack("<I16sI", 2, b"\0" * 16, 1) + b"a" * 20 + b"\x02\0\0\0")
        with patch.object(trustcache, "get_cdhash", side_effect=[b"a" * 20, b"b" * 20]):
            missing = trustcache.missing_cdhashes(tc, {"included": self.root / "a", "missing": self.root / "b"})
        self.assertEqual(missing, ["missing"])
        tc.write_bytes(b"short")
        with self.assertRaisesRegex(ValueError, "过短"):
            trustcache.missing_cdhashes(tc, {})

    def test_trustcache_candidate_is_reusable(self):
        source = self.root / "source.bin"
        source.write_bytes(struct.pack("<I16sI", 2, b"\0" * 16, 0))
        binary = self.root / "camera.dylib"
        binary.write_bytes(b"signed-test")
        ipsw = self.root / "ipsw"
        img4 = self.root / "img4"
        ipsw.write_bytes(b"ipsw-tool")
        img4.write_bytes(b"img4-tool")
        def package(tc, out, *_):
            out.write_bytes(tc.read_bytes())
        with patch.object(trustcache, "get_cdhash", return_value=b"c" * 20), patch.object(trustcache, "pack_im4p", side_effect=package) as pack:
            first = trustcache.build_candidate(source, {"camera": binary}, self.root / "candidate", ipsw, img4)
            second = trustcache.build_candidate(source, {"camera": binary}, self.root / "candidate", ipsw, img4)
        self.assertFalse(first["reused"])
        self.assertTrue(second["reused"])
        self.assertEqual(pack.call_count, 1)

    def test_built_binary_sources_rejects_tampering(self):
        from xr26_inspector.runtime_build import sha256
        root = self.root / "xr26-inspector"
        for folder, names in (("runtime", ("l8keychain.dylib", "xra1n_coreauth.dylib", "xra1n_poster.dylib", "xrcam.dylib")),
                              ("components", ("securityd.patched", "coreauthd.patched", "PosterBoard.patched", "cameracaptured.patched"))):
            target = root / folder
            target.mkdir(parents=True)
            records = {}
            for name in names:
                path = target / name
                path.write_bytes(name.encode())
                records[name] = {"sha256": sha256(path)}
            (target / "build.json").write_text(json.dumps({"files": records}))
        sources = cli.built_binary_sources(self.config)
        self.assertEqual(len(sources), 8)
        sources["xrcam.dylib"].write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "does not match its report"):
            cli.built_binary_sources(self.config)

    def test_mounted_image_matches_selected_ipsw_manifest(self):
        import hashlib
        root = self.root / "mount"
        root.mkdir()
        image = self.root / "system.dmg"
        image.write_bytes(b"official-image")
        ipsw = self.root / "ipad-test.ipsw"
        digest = hashlib.sha384(image.read_bytes()).digest()
        manifest = {"BuildIdentities": [{"Info": {"DeviceClass": "j210ap"},
                                         "Manifest": {"OS": {"Digest": digest}}}]}
        with zipfile.ZipFile(ipsw, "w") as archive:
            archive.writestr("BuildManifest.plist", plistlib.dumps(manifest))
        hdiutil = plistlib.dumps({"images": [{"image-path": str(image),
                         "system-entities": [{"mount-point": str(root)}]}]})
        with patch.object(image_provenance.subprocess, "check_output", return_value=hdiutil):
            self.assertTrue(image_provenance.verify_mounted_os(root, ipsw)["manifest_sha384_verified"])
            image.write_bytes(b"changed-image")
            with self.assertRaisesRegex(ValueError, "SHA-384"):
                image_provenance.verify_mounted_os(root, ipsw)
            phone_ipsw = self.root / "phone-image.ipsw"
            phone_manifest = {"BuildIdentities": [{"Info": {"DeviceClass": "n104ap"},
                              "Manifest": {"OS": {"Digest": hashlib.sha384(image.read_bytes()).digest()}}}]}
            with zipfile.ZipFile(phone_ipsw, "w") as archive:
                archive.writestr("BuildManifest.plist", plistlib.dumps(phone_manifest))
            self.assertEqual(image_provenance.verify_mounted_phone_os(root, phone_ipsw)["component"], "OS")

    def test_local_image_extraction_checks_manifest(self):
        import hashlib
        member = "043-test.dmg.aea"
        payload = b"test-image"
        manifest = {"BuildIdentities": [{"Info": {"DeviceClass": "j210ap"},
                    "Manifest": {"OS": {"Info": {"Path": member},
                                        "Digest": hashlib.sha384(payload).digest()}}}]}
        ipsw = self.root / "image-test.ipsw"
        with zipfile.ZipFile(ipsw, "w") as archive:
            archive.writestr("BuildManifest.plist", plistlib.dumps(manifest))
            archive.writestr(member, payload)
        cfg = dict(self.config, ipad=str(ipsw))
        tool = self.root / "ipsw-tool"
        tool.write_text("tool")
        def decrypt(command, **_):
            Path(command[5], member.removesuffix(".aea")).write_bytes(payload)
        with patch.object(image_extract.subprocess, "run", side_effect=decrypt) as run:
            first = image_extract.extract_image("ipad-os", cfg, self.root / "images", tool)
            second = image_extract.extract_image("ipad-os", cfg, self.root / "images", tool)
        self.assertFalse(first["reused"])
        self.assertTrue(second["reused"])
        self.assertEqual(run.call_count, 1)
        manifest["BuildIdentities"][0]["Manifest"]["OS"]["Digest"] = b"\0" * 48
        with zipfile.ZipFile(ipsw, "w") as archive:
            archive.writestr("BuildManifest.plist", plistlib.dumps(manifest))
            archive.writestr(member, payload)
        with patch.object(image_extract.subprocess, "run", side_effect=decrypt):
            with self.assertRaisesRegex(ValueError, "SHA-384"):
                image_extract.extract_image("ipad-os", cfg, self.root / "images_bad", tool)

    def test_plain_app_image_needs_no_decryption_tool(self):
        import hashlib
        member = "043-app.dmg"
        payload = b"app-cryptex"
        manifest = {"BuildIdentities": [{"Info": {"DeviceClass": "n104ap"},
                    "Manifest": {"Cryptex1,AppOS": {"Info": {"Path": member},
                                                       "Digest": hashlib.sha384(payload).digest()}}}]}
        ipsw = self.root / "phone-app.ipsw"
        with zipfile.ZipFile(ipsw, "w") as archive:
            archive.writestr("BuildManifest.plist", plistlib.dumps(manifest))
            archive.writestr(member, payload)
        with patch.object(image_extract.subprocess, "run") as run:
            result = image_extract.extract_image("phone-app", dict(self.config, phone=str(ipsw)),
                                                 self.root / "plain-images", self.root / "missing-tool")
        self.assertTrue(result["manifest_sha384_verified"])
        run.assert_not_called()

    def test_mount_manager_reuses_existing_mount(self):
        image = self.root / "system.dmg"
        image.write_bytes(b"image")
        mount = self.root / "mount"
        mount.mkdir()
        with patch.object(image_mount, "_mounted_at", return_value=mount), patch.object(
                image_mount, "verify_mounted_os", return_value={}) as verify, patch.object(
                image_mount.subprocess, "run") as run:
            with image_mount.mounted_os(image, self.root / "ipad.ipsw") as actual:
                self.assertEqual(actual, mount)
        verify.assert_called_once()
        run.assert_not_called()

    def test_mount_manager_detaches_after_verification_failure(self):
        from subprocess import CompletedProcess
        image = self.root / "system.dmg"
        image.write_bytes(b"image")
        attach_output = plistlib.dumps({"system-entities": [
            {"dev-entry": "/dev/disk-test"}, {"mount-point": str(self.root / "mount")}]})
        calls = []
        def run(command, **_):
            calls.append(command)
            return CompletedProcess(command, 0, attach_output if "attach" in command else b"", b"")
        with patch.object(image_mount, "_mounted_at", return_value=None), patch.object(
                image_mount, "verify_mounted_os", side_effect=ValueError("bad image")), patch.object(
                image_mount.subprocess, "run", side_effect=run):
            with self.assertRaisesRegex(ValueError, "bad image"):
                with image_mount.mounted_os(image, self.root / "ipad.ipsw"):
                    pass
        self.assertEqual(calls[-1], ["hdiutil", "detach", "/dev/disk-test"])

    def test_install_preflight_uses_built_inputs(self):
        names = ("l8keychain.dylib", "securityd.patched", "xra1n_coreauth.dylib",
                 "coreauthd.patched", "xra1n_poster.dylib", "PosterBoard.patched",
                 "xrcam.dylib", "cameracaptured.patched")
        binaries = {}
        for name in names:
            path = self.root / name
            path.write_bytes(b"built")
            binaries[name] = path
        stage = self.root / "assets"
        stage.mkdir()
        asset = stage / "System/Library/model.H11"
        asset.parent.mkdir(parents=True)
        asset.write_bytes(b"model")
        import hashlib
        (stage / "manifest.json").write_text(json.dumps({"files": [[
            "System/Library/model.H11", 5, hashlib.sha256(b"model").hexdigest()]]}))
        result = cli.ramdisk_deploy.deploy_fixes(tccd_dir=self.root / "absent",
                    binary_overrides=binaries, stage_dirs=(stage,), dry_run=True)
        self.assertTrue(result["complete"])
        self.assertEqual(result["total_files"], 9)
        with self.assertRaisesRegex(ValueError, "构建产物列表不完整"):
            cli.ramdisk_deploy.deploy_fixes(binary_overrides={"l8keychain.dylib": binaries["l8keychain.dylib"]})

    def test_boot_candidate_remains_nonbootable(self):
        import hashlib
        source = self.root / "source-bundle"
        source.mkdir()
        (source / "boot.sh").write_text("#!/bin/sh\nexit 0\n")
        payloads = {"RestoreTrustCache.bin": b"old-bin", "RestoreTrustCache.im4p": b"old-im4p"}
        for name, data in payloads.items():
            (source / name).write_bytes(data)
        (source / "readback.json").write_text(json.dumps({"offline_verified": True, "files": {
            name: {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}
            for name, data in payloads.items()}}))
        tc = self.root / "tc"
        tc.mkdir()
        (tc / "RestoreTrustCache.bin").write_bytes(b"new-bin")
        (tc / "RestoreTrustCache.im4p").write_bytes(b"new-im4p")
        (tc / "candidate.json").write_text(json.dumps({"offline_payload_verified": True,
            "boot_package_created": False, "sha256": {
                "bin": hashlib.sha256(b"new-bin").hexdigest(),
                "im4p": hashlib.sha256(b"new-im4p").hexdigest()}}))
        with patch.object(boot_candidate, "missing_cdhashes", return_value=[]):
            result = boot_candidate.create_candidate(source, tc, self.root / "candidate-bundle", {})
        self.assertFalse(result["offline_verified"])
        self.assertEqual((self.root / "candidate-bundle/RestoreTrustCache.bin").read_bytes(), b"new-bin")
        self.assertFalse((self.root / "candidate-bundle/boot.sh").exists())
        (self.root / "candidate-bundle/boot.sh").write_text("stale")
        with patch.object(boot_candidate, "missing_cdhashes", return_value=[]):
            with self.assertRaisesRegex(ValueError, "意外文件"):
                boot_candidate.create_candidate(source, tc, self.root / "candidate-bundle", {})

    def test_ticketed_candidate_rejects_different_ticket(self):
        import hashlib
        source = self.root / "source-ticketed"
        (source / "ticketed").mkdir(parents=True)
        (source / "boot.sh").write_text("#!/bin/sh\n")
        payload = source / "RestoreTrustCache.bin"
        payload.write_bytes(b"old")
        (source / "readback.json").write_text(json.dumps({"offline_verified": True,
            "files": {payload.name: {"bytes": 3, "sha256": hashlib.sha256(b"old").hexdigest()}}}))
        (source / "ticketed/packaging.json").write_text(json.dumps({"ticket_sha256": "0" * 64}))
        ticket = self.root / "ticket.im4m"
        ticket.write_bytes(b"different")
        tool = self.root / "img4"
        tool.write_bytes(b"tool")
        with self.assertRaisesRegex(ValueError, "票据不同"):
            ticketed_candidate.finalize_same_ticket(source, self.root / "candidate", ticket, tool)

    def test_system_plan_checks_all_three_manifest_digests(self):
        import hashlib
        config = dict(self.config)
        images = {}
        for role, board, parts in (("phone", "n104ap", ("phone-os", "phone-app")),
                                   ("ipad", "j210ap", ("ipad-system",))):
            entries = {}
            for kind in parts:
                image = self.root / (kind + ".dmg")
                image.write_bytes(kind.encode())
                images[kind] = image
                component = image_extract.IMAGE_TYPES[kind][1]
                entries[component] = {"Digest": hashlib.sha384(image.read_bytes()).digest()}
            path = self.root / (role + "-plan.ipsw")
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("BuildManifest.plist", plistlib.dumps({"BuildIdentities": [
                    {"Info": {"DeviceClass": board}, "Manifest": entries}]}))
            config[role] = str(path)
        report = self.root / "system-plan.json"
        result = system_plan.plan_images(config, images, report)
        self.assertEqual(set(result["target_volumes"]), {"XR26-System", "XR26-SysOS", "XR26-AppOS"})
        self.assertFalse(result["device_layout_verified"])
        with patch.object(Path, "open", side_effect=AssertionError("Should not read image bytes")):
            reused = system_plan.plan_images(config, images, report, reuse_prepared=True, prepared=result)
        self.assertEqual(reused, result)
        images["phone-app"].write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "Saved image plan"):
            system_plan.plan_images(config, images, report, reuse_prepared=True, prepared=result)
        with self.assertRaisesRegex(ValueError, "清单不符"):
            system_plan.plan_images(config, images, report)

    def test_prepared_firmware_reuses_report_without_opening_ipsws(self):
        fw.audit(self.config, self.log, full=True)
        with patch.object(fw, "inventory", side_effect=AssertionError("Should not reopen IPSW")), patch.object(
                fw, "digest", side_effect=AssertionError("Should not hash IPSW")):
            report = fw.audit(self.config, self.log, full=True, prepared=True)
        self.assertEqual(set(report), set(TARGETS))

    def test_prepared_firmware_survives_remount_without_hashing_or_reopening(self):
        original = fw.audit(self.config, self.log, full=True)
        root = Path(self.config["workspace"]) / "xr26-inspector"
        for item in original.values():
            item["fingerprint"][1] += 1  # st_dev changes after the host reboots.
        (root / "verified.json").write_text(json.dumps(original))
        with patch.object(fw, "inventory", side_effect=AssertionError("No IPSW reopen")), patch.object(
                fw, "digest", side_effect=AssertionError("No full hash")):
            result = fw.audit(self.config, self.log, full=True, prepared=True)
        self.assertEqual(result, original)

    def test_full_verification_cache_survives_device_number_change(self):
        fw.audit(self.config, self.log, full=True)
        root = Path(self.config["workspace"]) / "xr26-inspector"
        cache = json.loads((root / "checkpoint.json").read_text())
        for item in cache.values():
            item["fingerprint"][1] += 1
        (root / "checkpoint.json").write_text(json.dumps(cache))
        with patch.object(fw, "digest", side_effect=AssertionError("No repeat hash")), patch.object(
                zipfile.ZipFile, "testzip", side_effect=AssertionError("No repeat CRC")):
            result = fw.audit(self.config, self.log, full=True)
        self.assertTrue(all(item["crc_ok"] for item in result.values()))

    def test_prepared_firmware_uses_path_and_size_when_file_metadata_changes(self):
        report = fw.audit(self.config, self.log, full=True)
        root = Path(self.config["workspace"]) / "xr26-inspector"
        for item in report.values():
            for index in (1, 2, 4, 5):
                item["fingerprint"][index] += 1
        (root / "verified.json").write_text(json.dumps(report))
        with patch.object(fw, "inventory", side_effect=AssertionError("No IPSW reopen")), patch.object(
                fw, "digest", side_effect=AssertionError("No full hash")):
            self.assertEqual(fw.audit(self.config, self.log, full=True, prepared=True), report)
        original_path = Path(self.config["xr"])
        original_path.write_bytes(original_path.read_bytes() + b"changed-size")
        with self.assertRaisesRegex(ValueError, "path/size"):
            fw.audit(self.config, self.log, full=True, prepared=True)

    def test_full_verification_cache_rechecks_a_changed_timestamp(self):
        fw.audit(self.config, self.log, full=True)
        root = Path(self.config["workspace"]) / "xr26-inspector"
        cache = json.loads((root / "checkpoint.json").read_text())
        cache["xr"]["fingerprint"][4] += 1
        (root / "checkpoint.json").write_text(json.dumps(cache))
        with patch.object(fw, "digest", wraps=fw.digest) as digest, patch.object(
                zipfile.ZipFile, "testzip", return_value=None) as crc:
            fw.audit(self.config, self.log, full=True)
        self.assertEqual(digest.call_count, 1)
        digest.assert_called_once_with(Path(self.config["xr"]))
        self.assertEqual(crc.call_count, 1)

    def test_read_only_volume_layout_parser(self):
        names = ["System", "Data", "xART", "Baseband Data", "Hardware", "Preboot", "Update", "User"]
        text = "\n".join(f"/dev/disk1s{index}:{name}" for index, name in enumerate(names, 1))
        text += "\n/dev/disk1s9:XR26-System\n/dev/disk1s10:XR26-SysOS\n/dev/disk1s11:XR26-AppOS\n"
        volumes = volume_check.parse_volumes(text)
        result = volume_check.assess(volumes, '"target-type" = <"N841">')
        self.assertTrue(result["layout_valid"])
        self.assertTrue(result["read_only"])
        self.assertFalse(result["volume_roles_verified"])
        volumes["Data"] = "/dev/disk1s12"
        self.assertFalse(volume_check.assess(volumes, 'N841')["layout_valid"])

    def test_packaged_runtime_sources_match_repository(self):
        repo = Path(__file__).resolve().parents[1]
        package = repo / "src/xr26_inspector/runtime"
        for source in (repo / "runtime").iterdir():
            self.assertEqual(source.read_bytes(), (package / source.name).read_bytes())
        for source in (repo / "device").iterdir():
            self.assertEqual(source.read_bytes(), (repo / "src/xr26_inspector/device" / source.name).read_bytes())
        for source in (repo / "overlays").iterdir():
            self.assertEqual(source.read_bytes(), (repo / "src/xr26_inspector/overlays" / source.name).read_bytes())

    def test_new_xr_volumes_populate_without_native_commands(self):
        class FakeRemote:
            def __init__(self):
                self.volumes = {name: f"/dev/disk1s{index}" for index, name in enumerate(system_plan.NATIVE_VOLUMES, 1)}
                self.markers = {}
                self.commands = []
                self.uploads = []
                self.syncs = []
                self.fail_cleanup = False
                self.mounts = {}
            def run(self, command, data=None, timeout=60):
                self.commands.append(command)
                if command == "/sbin/mount":
                    return "\n".join(f"{device} on {mount} (apfs, local, journaled)"
                                     for mount, device in self.mounts.items())
                if command.startswith("/sbin/mount_apfs "):
                    device, mount = command.split()[-2:]
                    if mount in self.mounts:
                        raise RuntimeError("Resource busy")
                    self.mounts[mount] = device
                if command.startswith("/usr/local/bin/xr26_fastcopy --umount "):
                    self.mounts.pop(command.split()[-1], None)
                if command == volume_check.VOLUME_COMMAND:
                    return "\n".join(f"{path}:{name}" for name, path in self.volumes.items())
                if command == volume_check.IDENTITY_COMMAND:
                    return '"target-type" = <"N841">'
                if command.startswith("/bin/rm -f") and self.fail_cleanup:
                    self.fail_cleanup = False
                    raise RuntimeError("simulated cleanup interruption")
                if command.startswith("/sbin/newfs_apfs"):
                    name = command.split()[3]
                    self.volumes[name] = system_deploy.EXPECTED_DEVICES[name]
                if command.startswith("/bin/cat >"):
                    self.markers[command.split(" > ", 1)[1]] = data.decode()
                if command.startswith("/bin/cat "):
                    return self.markers.get(command.split()[1], "")
                return ""
            def upload_verified(self, source, destination, expected_sha384):
                self.uploads.append(destination)
            def sync_image(self, staged, destination):
                self.syncs.append(destination)
                return "FASTCOPY_DONE errors=0"
        plan = {"target_volumes": {name: {"image": str(self.root / (name + ".dmg")),
                   "sha384": "a" * 96} for name in system_deploy.EXPECTED_DEVICES}}
        remote = FakeRemote()
        result = system_deploy.populate(plan, remote)
        self.assertEqual(len(result["created"]), 3)
        self.assertEqual(len(result["completed"]), 3)
        self.assertTrue(result["native_volume_names_unchanged"])
        import re
        self.assertFalse(any(re.search(r"/dev/disk1s[1-8](?!\d)", cmd) and
                             any(word in cmd for word in ("newfs", "--sync-tree", "/bin/cat >"))
                             for cmd in remote.commands))
        self.assertEqual(len(remote.uploads), 3)
        resumed = system_deploy.populate(plan, remote)
        self.assertEqual(resumed["created"], [])
        self.assertEqual(len(remote.uploads), 3)
        bad = FakeRemote()
        bad.volumes["Data"] = "/dev/disk1s12"
        with self.assertRaisesRegex(ValueError, "原生卷布局不匹配"):
            system_deploy.populate(plan, bad)
        self.assertFalse(any("newfs_apfs" in cmd for cmd in bad.commands))
        interrupted = FakeRemote()
        interrupted.fail_cleanup = True
        with self.assertRaisesRegex(RuntimeError, "cleanup interruption"):
            system_deploy.populate(plan, interrupted)
        self.assertEqual(len(interrupted.uploads), 1)
        self.assertEqual(len(interrupted.syncs), 1)
        resumed = system_deploy.populate(plan, interrupted)
        self.assertEqual(len(resumed["completed"]), 3)
        self.assertEqual(len(interrupted.uploads), 3)
        self.assertEqual(len(interrupted.syncs), 3)
        live_resume = FakeRemote()
        live_resume.volumes.update(system_deploy.EXPECTED_DEVICES)
        live_resume.mounts["/mnt9"] = "/dev/disk1s9"
        for name, mount in system_deploy.MOUNTS.items():
            live_resume.markers[mount + "/.xr26-install-state.json"] = system_deploy._marker_content(
                name, plan["target_volumes"][name]["sha384"], "in_progress").decode()
        result = system_deploy.populate(plan, live_resume)
        self.assertEqual(result["created"], [])
        self.assertEqual(len(result["completed"]), 3)
        self.assertNotIn("/sbin/mount_apfs /dev/disk1s9 /mnt9", live_resume.commands)
        self.assertEqual(live_resume.mounts, {})

    def test_image_sync_uses_detachable_image_device(self):
        remote = object.__new__(system_deploy.USBRemote)
        calls = []
        responses = iter(["/dev/disk3\n/dev/disk4s1\n", "", "", "FASTCOPY_DONE copied=1 errors=0", "", ""])
        def run(command, **_):
            calls.append(command)
            return next(responses)
        remote.run = run
        self.assertIn("errors=0", remote.sync_image("/mnt9/_stage/image.dmg", "/mnt10"))
        self.assertEqual(calls[-2:], ["/usr/local/bin/xr26_fastcopy --umount /mnt_img",
                                      "/usr/sbin/hdik -e /dev/disk3"])
        remote.run = lambda command, **_: "/dev/disk1s9\n"
        with self.assertRaisesRegex(ValueError, "内部卷"):
            remote.sync_image("/mnt9/_stage/image.dmg", "/mnt10")

    def test_image_sync_ignores_eject_warning_only_when_backing_disk_is_gone(self):
        remote = object.__new__(system_deploy.USBRemote)
        calls = []
        def run(command, **_):
            calls.append(command)
            if command.startswith("/usr/sbin/hdik -nomount"):
                return "/dev/disk4s1\n"
            if command == "/usr/local/bin/xr26_fastcopy --umount /mnt_img":
                return "UMOUNT_OK"
            if command == "/usr/sbin/hdik -e /dev/disk4":
                raise RuntimeError("hdik eject failed")
            if command.startswith("if [ -e /dev/disk4 ]"):
                return "GONE"
            if command == "/sbin/mount":
                return ""
            return "FASTCOPY_DONE errors=0"
        remote.run = run
        self.assertIn("errors=0", remote.sync_image("/mnt9/_stage/image.dmg", "/mnt10"))
        self.assertIn("/usr/sbin/hdik -e /dev/disk4", calls)

    def test_apfs_role_backup_inspection(self):
        block = bytearray(4096)
        block[32:36] = b"APSB"
        block[0x2C0:0x2C5] = b"Data\0"
        struct.pack_into("<H", block, 0x3C4, 0x40)
        struct.pack_into("<Q", block, 0x108, 0x100)
        struct.pack_into("<Q", block, 0, apfs_role.fletcher64(block))
        result = apfs_role.inspect_block(bytes(block))
        self.assertEqual((result["name"], result["role"], result["unencrypted"]), ("Data", 0x40, False))
        block[0x3C4] = 0x20
        with self.assertRaisesRegex(ValueError, "Fletcher"):
            apfs_role.inspect_block(bytes(block))

    def test_apfs_container_locates_volume_superblock(self):
        blocks = {index: bytearray(4096) for index in (0, 2, 3, 4)}
        nx = blocks[0]
        nx[32:36] = b"NXSB"
        struct.pack_into("<Q", nx, 16, 1)
        struct.pack_into("<I", nx, 0x24, 4096)
        struct.pack_into("<Q", nx, 0xA0, 2)
        struct.pack_into("<I", nx, 0xB4, 1)
        struct.pack_into("<Q", nx, 0xB8, 42)
        struct.pack_into("<Q", nx, 0, apfs_role.fletcher64(nx))
        struct.pack_into("<Q", blocks[2], 0x30, 3)
        struct.pack_into("<I", blocks[2], 24, 0x4000000B)
        struct.pack_into("<Q", blocks[2], 0, apfs_role.fletcher64(blocks[2]))
        tree = blocks[3]
        struct.pack_into("<I", tree, 24, 0x40000002)
        struct.pack_into("<HHI", tree, 32, 0, 0, 1)
        struct.pack_into("<HH", tree, 40, 0, 4)
        struct.pack_into("<HH", tree, 56, 0, 16)
        struct.pack_into("<QQ", tree, 60, 42, 1)
        struct.pack_into("<Q", tree, 4088, 4)
        struct.pack_into("<Q", tree, 0, apfs_role.fletcher64(tree))
        volume = blocks[4]
        volume[32:36] = b"APSB"
        volume[0x2C0:0x2C5] = b"Data\0"
        struct.pack_into("<H", volume, 0x3C4, 0x40)
        struct.pack_into("<Q", volume, 0, apfs_role.fletcher64(volume))
        reader = apfs_container.ContainerReader(lambda address: bytes(blocks[address]))
        result = reader.volumes()
        self.assertEqual([(entry["slot"], entry["physical_block"], entry["name"]) for entry in result],
                         [(1, 4, "Data")])

    def test_raw_role_records_must_match_device_nodes(self):
        records = [{"slot": 2, "physical_block": 100, "name": "Data", "role": 0x40}]
        with patch.object(volume_check.ContainerReader, "volumes", return_value=records):
            self.assertEqual(volume_check.verify_raw_roles({"Data": "/dev/disk1s2"}, lambda _: b""), records)
            with self.assertRaisesRegex(ValueError, "不一致"):
                volume_check.verify_raw_roles({"Data": "/dev/disk1s9"}, lambda _: b"")

    def test_offline_data_role_plan_is_byte_limited(self):
        def block(name, role, unencrypted):
            data = bytearray(4096)
            data[32:36] = b"APSB"
            encoded = name.encode() + b"\0"
            data[0x2C0:0x2C0 + len(encoded)] = encoded
            struct.pack_into("<H", data, 0x3C4, role)
            struct.pack_into("<Q", data, 0x108, 1 if unencrypted else 0x100)
            struct.pack_into("<Q", data, 0, apfs_role.fletcher64(data))
            return bytes(data)
        native = block("Data", 0x40, False)
        xr26 = block("XR26-Data", 0x20, True)
        result = role_plan.plan_native_data(native, xr26)
        self.assertEqual(result["write_order"], ["XR26-Data", "Data"])
        self.assertFalse(result["device_write_performed"])
        with self.assertRaisesRegex(ValueError, "原生 Data"):
            role_plan.plan_native_data(xr26, native)

    def test_maintenance_trustcache_v1_adds_both_cdhash_types(self):
        source = self.root / "source-v1.bin"
        source.write_bytes(struct.pack("<I16sI", 1, b"\0" * 16, 0))
        helper = self.root / "helper"
        helper.write_bytes(b"signed")
        output = self.root / "out-v1.bin"
        candidate_lines = "CandidateCDHash sha1=" + "a" * 40 + "\nCandidateCDHash sha256=" + "b" * 40 + "\n"
        with patch.object(trustcache_v1.subprocess, "check_output", return_value=candidate_lines):
            result = trustcache_v1.update_v1(source, output, {"helper": helper})
        self.assertEqual(result["entries"], 2)
        self.assertEqual(len(result["added"]["helper"]), 2)
        self.assertEqual(output.stat().st_size, 24 + 2 * 22)

    def test_maintenance_boot_dry_run_checks_all_hashes(self):
        import hashlib
        candidate = self.root / "maintenance"
        (candidate / "ticketed").mkdir(parents=True)
        (candidate / "iBSS.raw").write_bytes(b"ibss")
        (candidate / "candidate.json").write_text(json.dumps({
            "boot_package_created": False, "offline_payload_verified": True,
            "files": {"iBSS.raw": {"bytes": 4, "sha256": hashlib.sha256(b"ibss").hexdigest()}}}))
        names = {name for name, _ in boot_transport.MAINTENANCE_SEQUENCE} | {"iBEC.img4"}
        records = {}
        for name in names:
            path = candidate / "ticketed" / name
            path.write_bytes(name.encode())
            records[name] = {"bytes": path.stat().st_size, "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
        (candidate / "ticketed/packaging.json").write_text(json.dumps({
            "final_containers_offline_verified": True, "same_ticket_as_source": True,
            "target": {"CHIP": 0x8020, "BORD": 0x0C, "ECID": 123},
            "apnonce_sha256": "a" * 64, "boot_profile": "surreal-a12",
            "ticket_sha256": "b" * 64, "files": records}))
        result = boot_transport.boot_maintenance(candidate, self.root / "missing-loader",
                                                 self.root / "missing-irecovery")
        self.assertTrue(result["dry_run"])
        with patch.object(boot_transport, "_digest", side_effect=AssertionError("No repeated hash scan")):
            proof = boot_transport.validate_maintenance(candidate, hash_payloads=False)
        self.assertFalse(proof["payload_hashes_checked"])
        loader = self.root / "loader"
        irecovery = self.root / "irecovery"
        loader.write_bytes(b"tool")
        irecovery.write_bytes(b"tool")
        current = {"CPID": 0x8020, "BDID": 0x0C, "ECID": 123,
                   "mode": "DFU", "pwn_marker": "usbliter8", "nonce": "b" * 64}
        with patch.object(boot_transport, "_query", return_value=current), patch.object(
                boot_transport.subprocess, "run") as usb:
            with self.assertRaisesRegex(ValueError, "ApNonce"):
                boot_transport.boot_maintenance(candidate, loader, irecovery, execute=True)
            usb.assert_not_called()
        (candidate / "ticketed" / next(iter(names))).write_bytes(b"tampered")
        with self.assertRaisesRegex(ValueError, "损坏"):
            boot_transport.validate_maintenance(candidate)

    def test_irecovery_query_parser(self):
        text = "CPID: 0x8020\nBDID: 0x0c\nECID: 0x001c75c00c79002e\nMODE: DFU\nPWND: usbliter8\nNONC: " + "a" * 64
        result = boot_transport.parse_query(text)
        self.assertEqual((result["CPID"], result["BDID"], result["mode"]), (0x8020, 0x0C, "DFU"))

    def test_live_role_plan_saves_current_blocks_without_writes(self):
        def block(name, role, flags):
            data = bytearray(4096)
            data[32:36] = b"APSB"
            value = name.encode() + b"\0"
            data[0x2C0:0x2C0 + len(value)] = value
            struct.pack_into("<H", data, 0x3C4, role)
            struct.pack_into("<Q", data, 0x108, flags)
            struct.pack_into("<Q", data, 0, apfs_role.fletcher64(data))
            return bytes(data)
        blocks = {100: block("Data", 0x40, 0x100), 200: block("XR26-Data", 0x20, 1)}
        records = [dict(slot=slot, physical_block=address, **apfs_role.inspect_block(data))
                   for slot, address, data in ((2, 100, blocks[100]), (12, 200, blocks[200]))]
        with patch.object(role_plan.ContainerReader, "volumes", return_value=records):
            result = role_plan.plan_live(lambda address: blocks[address], self.root / "live-role")
        self.assertTrue(result["physical_blocks_verified"])
        self.assertFalse(result["device_write_performed"])
        self.assertEqual((self.root / "live-role/Data-before.bin").read_bytes(), blocks[100])
        changed = {**blocks, 200: block("XR26-Data", 0x40, 1)}
        after_records = [dict(slot=slot, physical_block=address, **apfs_role.inspect_block(changed[address]))
                         for slot, address in ((2, 100), (12, 200))]
        with patch.object(role_plan.ContainerReader, "volumes", return_value=after_records):
            partial = role_plan.plan_live(lambda address: changed[address], self.root / "live-role")
        self.assertTrue(partial["partially_applied"])
        self.assertEqual(partial["write_order"], ["Data"])
        with patch.object(role_plan.ContainerReader, "volumes", return_value=after_records):
            with self.assertRaisesRegex(ValueError, "缺少先前备份"):
                role_plan.plan_live(lambda address: changed[address], self.root / "no-backup")
