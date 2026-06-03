from __future__ import annotations

import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import scanner_mcp.server as server


class ServerFirmwareTest(unittest.TestCase):
    def test_parse_aapt_badging_extracts_package_and_label(self) -> None:
        parsed = server._parse_aapt_badging(
            "\n".join(
                [
                    "package: name='cl.entel.tv' versionCode='1' versionName='1.0'",
                    "application-label:'Entel TV'",
                ]
            )
        )

        self.assertEqual(parsed["package_name"], "cl.entel.tv")
        self.assertEqual(parsed["application_label"], "Entel TV")

    def test_collect_apk_inventory_marks_default_android_and_oem(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            run_dir = root / "run"
            settings_apk = run_dir / "android-ota" / "mnt" / "system" / "app" / "Settings" / "Settings.apk"
            atv_axel_apk = run_dir / "android-ota" / "mnt" / "product" / "priv-app" / "AtvAxel" / "AtvAxel.apk"
            netflix_apk = run_dir / "android-ota" / "mnt" / "product" / "app" / "Netflix" / "Netflix.apk"
            entel_apk = run_dir / "android-ota" / "mnt" / "product" / "priv-app" / "EntelTV" / "EntelTV.apk"
            overlay_apk = run_dir / "android-ota" / "mnt" / "product" / "overlay" / "DLGOverlay.apk"
            exoplayer_apk = run_dir / "android-ota" / "mnt" / "product" / "app" / "ExoPlayer" / "ExoPlayer.apk"
            droid_settings_apk = run_dir / "android-ota" / "mnt" / "product" / "app" / "DroidTvSettings" / "DroidTvSettings.apk"
            updater_apk = run_dir / "android-ota" / "mnt" / "product" / "app" / "ABUpdater" / "ABUpdater.apk"
            settings_apk.parent.mkdir(parents=True, exist_ok=True)
            atv_axel_apk.parent.mkdir(parents=True, exist_ok=True)
            netflix_apk.parent.mkdir(parents=True, exist_ok=True)
            entel_apk.parent.mkdir(parents=True, exist_ok=True)
            overlay_apk.parent.mkdir(parents=True, exist_ok=True)
            exoplayer_apk.parent.mkdir(parents=True, exist_ok=True)
            droid_settings_apk.parent.mkdir(parents=True, exist_ok=True)
            updater_apk.parent.mkdir(parents=True, exist_ok=True)
            settings_apk.write_bytes(b"settings")
            atv_axel_apk.write_bytes(b"atv")
            netflix_apk.write_bytes(b"netflix")
            entel_apk.write_bytes(b"entel")
            overlay_apk.write_bytes(b"overlay")
            exoplayer_apk.write_bytes(b"exo")
            droid_settings_apk.write_bytes(b"droid")
            updater_apk.write_bytes(b"updater")

            metadata_by_path = {
                str(settings_apk): {
                    "package_name": "com.android.settings",
                    "application_label": "Settings",
                    "metadata_source": "aapt",
                },
                str(atv_axel_apk): {
                    "package_name": "com.google.android.tv.axel",
                    "application_label": "Android TV Infrared Service",
                    "metadata_source": "aapt",
                },
                str(netflix_apk): {
                    "package_name": "com.netflix.ninja",
                    "application_label": "Netflix",
                    "metadata_source": "aapt",
                },
                str(entel_apk): {
                    "package_name": "cl.entel.tv",
                    "application_label": "Entel TV",
                    "metadata_source": "aapt",
                },
                str(overlay_apk): {
                    "package_name": "com.dlg.framework.overlay",
                    "application_label": "DLG Overlay",
                    "metadata_source": "aapt",
                },
                str(exoplayer_apk): {
                    "package_name": "com.droidlogic.exoplayer2.demo",
                    "application_label": "AM Player",
                    "metadata_source": "aapt",
                },
                str(droid_settings_apk): {
                    "package_name": "com.droidlogic.tv.settings",
                    "application_label": "Droid TV Settings",
                    "metadata_source": "aapt",
                },
                str(updater_apk): {
                    "package_name": "com.droidlogic.updater",
                    "application_label": "Updater",
                    "metadata_source": "aapt",
                },
            }

            with patch.object(
                server,
                "_extract_apk_metadata",
                side_effect=lambda path: metadata_by_path[str(path)],
            ):
                inventory = server._collect_apk_inventory([run_dir], base_dir=run_dir)

            self.assertEqual(len(inventory), 8)
            settings_item = next(item for item in inventory if item["package_name"] == "com.android.settings")
            atv_axel_item = next(item for item in inventory if item["package_name"] == "com.google.android.tv.axel")
            netflix_item = next(item for item in inventory if item["package_name"] == "com.netflix.ninja")
            entel_item = next(item for item in inventory if item["package_name"] == "cl.entel.tv")
            overlay_item = next(item for item in inventory if item["package_name"] == "com.dlg.framework.overlay")
            exoplayer_item = next(item for item in inventory if item["package_name"] == "com.droidlogic.exoplayer2.demo")
            droid_settings_item = next(item for item in inventory if item["package_name"] == "com.droidlogic.tv.settings")
            updater_item = next(item for item in inventory if item["package_name"] == "com.droidlogic.updater")
            self.assertEqual(settings_item["classification"], "aosp_core")
            self.assertTrue(settings_item["excluded_from_review"])
            self.assertFalse(settings_item["reviewable"])
            self.assertEqual(settings_item["source_partition"], "system")
            self.assertEqual(settings_item["relative_path"], "android-ota/mnt/system/app/Settings/Settings.apk")
            self.assertEqual(atv_axel_item["classification"], "google_base")
            self.assertTrue(atv_axel_item["excluded_from_review"])
            self.assertFalse(atv_axel_item["reviewable"])
            self.assertEqual(netflix_item["classification"], "third_party_base")
            self.assertTrue(netflix_item["excluded_from_review"])
            self.assertFalse(netflix_item["reviewable"])
            self.assertEqual(entel_item["classification"], "custom_or_oem")
            self.assertFalse(entel_item["excluded_from_review"])
            self.assertTrue(entel_item["reviewable"])
            self.assertEqual(entel_item["source_partition"], "product")
            self.assertEqual(overlay_item["classification"], "resource_overlay")
            self.assertTrue(overlay_item["excluded_from_review"])
            self.assertFalse(overlay_item["reviewable"])
            self.assertEqual(exoplayer_item["classification"], "demo_or_sample")
            self.assertTrue(exoplayer_item["excluded_from_review"])
            self.assertFalse(exoplayer_item["reviewable"])
            self.assertEqual(droid_settings_item["classification"], "platform_vendor_base")
            self.assertTrue(droid_settings_item["excluded_from_review"])
            self.assertFalse(droid_settings_item["reviewable"])
            self.assertEqual(updater_item["classification"], "custom_or_oem")
            self.assertFalse(updater_item["excluded_from_review"])
            self.assertTrue(updater_item["reviewable"])

    def test_collect_apk_inventory_does_not_truncate_discovered_items(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            run_dir = root / "run"
            apk_paths: list[Path] = []
            metadata_by_path: dict[str, dict[str, str]] = {}
            total = server.MAX_FIRMWARE_APKS + 5

            for index in range(total):
                apk_path = run_dir / "android-ota" / "mnt" / "system" / "priv-app" / f"App{index:02d}" / f"App{index:02d}.apk"
                apk_path.parent.mkdir(parents=True, exist_ok=True)
                apk_path.write_bytes(f"apk-{index}".encode("utf-8"))
                apk_paths.append(apk_path)
                metadata_by_path[str(apk_path)] = {
                    "package_name": f"com.vendor.app{index:02d}",
                    "application_label": f"Vendor App {index:02d}",
                    "metadata_source": "aapt",
                }

            with patch.object(
                server,
                "_extract_apk_metadata",
                side_effect=lambda path: metadata_by_path[str(path)],
            ):
                inventory = server._collect_apk_inventory([run_dir], base_dir=run_dir)

            self.assertEqual(len(inventory), total)
            discovered_names = {item["name"] for item in inventory}
            self.assertIn(f"App{total - 1:02d}.apk", discovered_names)

    def test_embedded_elf_review_flags_filter_platform_runtime_and_keep_operational_bins(self) -> None:
        runtime = server._embedded_elf_review_flags(
            "readable/rootfs/system/framework/oat/arm/services.odex",
            "/tmp/services.odex",
        )
        library = server._embedded_elf_review_flags(
            "readable/rootfs/vendor/lib/libGLES_mali.so",
            "/tmp/libGLES_mali.so",
        )
        binary = server._embedded_elf_review_flags(
            "readable/rootfs/system/bin/sana_worker",
            "/tmp/sana_worker",
        )

        self.assertFalse(runtime["auto_review_eligible"])
        self.assertFalse(runtime["manual_review_available"])
        self.assertEqual(runtime["classification"], "android_runtime_or_kernel_artifact")
        self.assertFalse(library["auto_review_eligible"])
        self.assertFalse(library["manual_review_available"])
        self.assertEqual(library["classification"], "platform_library")
        self.assertTrue(binary["auto_review_eligible"])
        self.assertTrue(binary["manual_review_available"])

    def test_classify_firmware_family_detects_android_ota_ab(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            ota_root = root / "ota"
            (ota_root / "META-INF" / "com" / "android").mkdir(parents=True)
            (ota_root / "META-INF" / "com" / "android" / "metadata").write_text(
                "ota-type=AB\npre-device=entel_diw252v\n",
                encoding="utf-8",
            )
            (ota_root / "payload.bin").write_bytes(b"payload")
            prepared = {
                "container_type": "zip",
                "expanded": True,
                "source_root": ota_root,
                "input_files": [ota_root / "payload.bin"],
            }

            family = server._classify_firmware_family(
                blob=ota_root / "firmware.zip",
                prepared=prepared,
                scan_roots=[ota_root],
                unblob_runs=[],
            )

            self.assertEqual(family["family_detected"], "android_ota_ab")
            self.assertIn(family["family_confidence"], {"medium", "high"})
            self.assertTrue(any(item["type"] == "android_metadata" for item in family["family_evidence"]))

    def test_classify_firmware_family_detects_packaged_agent(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            agent_root = root / "agent"
            agent_root.mkdir()
            (agent_root / "ba").write_bytes(b"\x7fELFdemo")
            (agent_root / "libssl.so").write_bytes(b"so")
            (agent_root / "agent.ini").write_text("mqtt=ssl://broker.example.com:8883\n", encoding="utf-8")
            prepared = {
                "container_type": "tar",
                "expanded": True,
                "source_root": agent_root,
                "input_files": [agent_root / "ba"],
            }

            family = server._classify_firmware_family(
                blob=agent_root / "agent.tar.gz",
                prepared=prepared,
                scan_roots=[agent_root],
                unblob_runs=[],
            )

            self.assertEqual(family["family_detected"], "packaged_agent")
            self.assertTrue(any(item["type"] == "packaged_agent_layout" for item in family["family_evidence"]))

    def test_extract_text_tree_findings_detects_firmware_templates_and_private_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            etc_dir = root / "extract" / "etc"
            etc_dir.mkdir(parents=True)

            (etc_dir / "IGD.skl").write_text("<URLBase>http://%s:52869</URLBase>\n", encoding="utf-8")
            (etc_dir / "prikey.pem").write_text(
                "\n".join(
                    [
                        "-----BEGIN RSA PRIVATE KEY-----",
                        "MIICXQIBAAKBgQDO+5w8SZFD6opwK4tWOeH7f+yTRKy6dXvmRtUwiIjrgb/Djnl8",
                        "qHMrYJoFYN1d8tNdbO+87SWZnwd3CSEjUh/aGW0rC0H9",
                        "-----END RSA PRIVATE KEY-----",
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            (etc_dir / "mt7916.dbdc.b1.dat").write_text("own_ip_addr=192.168.1.1\nWapiPsk1=\n", encoding="utf-8")

            findings = server._extract_text_tree_findings(
                [root / "extract"],
                source="regex_static",
                include_ips=True,
                allow_extensionless=True,
                extra_extensions=server.FIRMWARE_TEXT_EXTENSIONS,
            )

            self.assertTrue(any(item["value"] == "http://%s:52869" for item in findings["urls"]))
            self.assertTrue(any(item["value"] == "http://%s:52869" for item in findings["api_endpoints"]))
            self.assertTrue(any(item["kind"] == "pem_private_key" for item in findings["candidate_secrets"]))
            self.assertTrue(any(item["value"] == "192.168.1.1" for item in findings["ips"]))

    def test_extract_text_blob_findings_rejects_system_paths_from_endpoints(self) -> None:
        text = "\n".join(
            [
                "GET /registries HTTP/1.1",
                "Host: homolog.beegol.com",
                "POST /api/v1/device HTTP/1.1",
                "Content-Type: application/json",
                "mqtt subscribe beegol/agents/status/",
                "mqtt publish foo/bar",
                "Upgrade: websocket",
                "GET /socket HTTP/1.1",
                "noise /home/david/",
                "noise /lib/ld-uClibc.so.0",
                "noise /proc/loginfo",
                "noise /root:/bin/sh",
                "noise /usr/local/ct/dispatch",
                "noise android/media/tv/tuner/filter/DownloadEvent",
                "noise peer/initiator",
                "noise Versionwchar_sizemin_enum_sizers_allocationaallocnullElemreturnElemrs_retvalsizeOfdprsGetElementAteSizersSetElementAt/frameworks/rs/script_api/include",
                "mqtt publish events/binder/binder_lock",
                "mqtt publish tracing/events/binder/binder_lock",
                "mqtt topic config/usb_gadget/g1/bDeviceClass",
                "noise kernel/time/clockevents.c",
                "noise firmware/devicetree/base/avf",
                "noise 15s/device/driver",
                "noise Lpt/multiverso/t4hblelibrary/requests/T4HDeviceRequest",
                "noise bootable/recovery/install/wipe_device.cpp",
                "mqtt publish www.googleapis.com/certificateprovisioning/v1/devicecertificates",
            ]
        )

        findings = server._extract_text_blob_findings(
            text,
            source="strings_static",
            path=Path("/tmp/demo/strings.txt"),
        )

        endpoint_values = {item["value"] for item in findings["endpoints"]}
        self.assertIn("/registries", endpoint_values)
        self.assertIn("/api/v1/device", endpoint_values)
        self.assertIn("/socket", endpoint_values)
        self.assertIn("beegol/agents/status", endpoint_values)
        self.assertIn("foo/bar", endpoint_values)
        self.assertNotIn("/home/david/", endpoint_values)
        self.assertNotIn("/lib/ld-uClibc.so.0", endpoint_values)
        self.assertNotIn("/proc/loginfo", endpoint_values)
        self.assertNotIn("/root:/bin/sh", endpoint_values)
        self.assertNotIn("/usr/local/ct/dispatch", endpoint_values)
        self.assertNotIn("android/media/tv/tuner/filter/DownloadEvent", endpoint_values)
        self.assertNotIn("peer/initiator", endpoint_values)
        self.assertNotIn("events/binder/binder_lock", endpoint_values)
        self.assertNotIn("tracing/events/binder/binder_lock", endpoint_values)
        self.assertNotIn("config/usb_gadget/g1/bDeviceClass", endpoint_values)
        self.assertNotIn("kernel/time/clockevents.c", endpoint_values)
        self.assertNotIn("firmware/devicetree/base/avf", endpoint_values)
        self.assertNotIn("15s/device/driver", endpoint_values)
        self.assertNotIn("Lpt/multiverso/t4hblelibrary/requests/T4HDeviceRequest", endpoint_values)
        self.assertNotIn("bootable/recovery/install/wipe_device.cpp", endpoint_values)
        self.assertNotIn("www.googleapis.com/certificateprovisioning/v1/devicecertificates", endpoint_values)

        rejected_values = {item["value"] for item in findings["endpoint_rejected_candidates"]}
        self.assertIn("/home/david/", rejected_values)
        self.assertIn("/lib/ld-uClibc.so.0", rejected_values)
        self.assertIn("/proc/loginfo", rejected_values)
        self.assertIn("/root:/bin/sh", rejected_values)
        self.assertIn("/usr/local/ct/dispatch", rejected_values)
        self.assertIn("android/media/tv/tuner/filter/DownloadEvent", rejected_values)
        self.assertIn("peer/initiator", rejected_values)
        self.assertIn("events/binder/binder_lock", rejected_values)
        self.assertIn("tracing/events/binder/binder_lock", rejected_values)
        self.assertIn("config/usb_gadget/g1/bDeviceClass", rejected_values)
        self.assertIn("kernel/time/clockevents.c", rejected_values)
        self.assertIn("firmware/devicetree/base/avf", rejected_values)
        self.assertIn("15s/device/driver", rejected_values)
        self.assertIn("Lpt/multiverso/t4hblelibrary/requests/T4HDeviceRequest", rejected_values)
        self.assertIn("bootable/recovery/install/wipe_device.cpp", rejected_values)
        self.assertIn("www.googleapis.com/certificateprovisioning/v1/devicecertificates", rejected_values)
        self.assertTrue(any(str(value).startswith("Versionwchar_sizemin") for value in rejected_values))

    def test_persist_observable_raw_outputs_writes_endpoint_rejections(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            persisted_dir = Path(tmpdir) / "result"
            report = {
                "findings": {
                    "domains": [],
                    "urls": [],
                    "endpoints": [],
                    "api_endpoints": [],
                    "ips": [],
                    "candidate_secrets": [],
                    "endpoint_rejected_candidates": [
                        {
                            "value": "/proc/loginfo",
                            "source_path": "/tmp/fw/rootfs/bin/demo",
                            "line": 12,
                            "rejection_reason": "system_path_excluded",
                            "path_classification": "procfs_sysfs_path",
                        }
                    ],
                }
            }

            artifacts = server._persist_observable_raw_outputs(persisted_dir, report)

            rejected_path = Path(artifacts["observable_endpoint_rejected_path"])
            self.assertTrue(rejected_path.exists())
            contents = rejected_path.read_text(encoding="utf-8")
            self.assertIn("/proc/loginfo", contents)
            self.assertIn("procfs_sysfs_path", contents)

    def test_prepare_firmware_inputs_extracts_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            firmware_zip = root / "firmware.bin.zip"
            inner_name = "firmware.bin"
            with zipfile.ZipFile(firmware_zip, "w") as archive:
                archive.writestr(inner_name, b"firmware")

            prepared = server._prepare_firmware_inputs(firmware_zip, root / "run")

            self.assertEqual(prepared["container_type"], "zip")
            self.assertTrue(prepared["expanded"])
            self.assertEqual(len(prepared["input_files"]), 1)
            self.assertEqual(prepared["input_files"][0].name, inner_name)

    def test_extract_apex_archives_creates_output_dir_before_unzip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            apex_path = root / "com.android.runtime.apex"
            apex_path.write_bytes(b"apex")
            run_dir = root / "android-ota"
            observed_dir: Path | None = None

            def fake_run_optional_tool(tool_name: str, command: list[str], **_: object) -> dict[str, object]:
                nonlocal observed_dir
                self.assertEqual(tool_name, "unzip")
                observed_dir = Path(command[-1])
                self.assertTrue(observed_dir.exists())
                (observed_dir / "apex_manifest.pb").write_text("manifest", encoding="utf-8")
                return {"ok": True, "stdout": "", "stderr": "", "exit_code": 0}

            with patch.object(server, "_run_optional_tool", side_effect=fake_run_optional_tool):
                outputs, roots = server._extract_apex_archives(
                    [{"path": str(apex_path), "name": apex_path.name, "size": apex_path.stat().st_size}],
                    run_dir=run_dir,
                    scan_errors=[],
                )

            self.assertEqual(len(outputs), 1)
            self.assertIsNotNone(observed_dir)
            self.assertEqual(roots, [observed_dir])

    def test_pkcs12_invalid_password_is_recorded_without_scan_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            p12_path = root / "demo.p12"
            p12_path.write_bytes(b"pkcs12")
            scan_errors: list[str] = []

            with patch.object(
                server,
                "_run_optional_tool",
                return_value={
                    "ok": False,
                    "skipped": False,
                    "stdout": "",
                    "stderr": "Mac verify error: invalid password?",
                    "exit_code": 1,
                },
            ):
                details = server._maybe_collect_pkcs12_details(
                    [{"path": str(p12_path), "name": p12_path.name, "size": p12_path.stat().st_size}],
                    run_dir=root,
                    scan_errors=scan_errors,
                )

            self.assertEqual(scan_errors, [])
            self.assertEqual(len(details), 1)
            self.assertEqual(details[0]["status"], "blocked_by_missing_material")
            self.assertIn("passphrase", str(details[0]["note"]))

    def test_firmware_static_analysis_returns_normalized_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            blob = root / "firmware.bin"
            blob.write_bytes(b"firmware")
            run_dir = root / "run"
            run_dir.mkdir()
            extract_root = run_dir / "extract" / "00-firmware"
            extract_root.mkdir(parents=True)
            persisted_dir = root / "artifacts" / "firmware"
            persisted_dir.mkdir(parents=True)
            embedded = extract_root / "agent"
            embedded.write_bytes(b"\x7fELFdemo")

            baseline = {
                "prepared": {
                    "container_type": "zip",
                    "expanded": True,
                    "source_root": run_dir / "container-input",
                    "input_files": [run_dir / "container-input" / "firmware.bin"],
                },
                "extract_roots": [extract_root],
                "unblob_runs": [
                    {
                        "input": str(run_dir / "container-input" / "firmware.bin"),
                        "extract_dir": str(extract_root),
                        "report": str(run_dir / "unblob-00-firmware.json"),
                        "report_json": {},
                        "command": ["unblob"],
                        "ok": True,
                        "exit_code": 0,
                        "stdout": "",
                        "stderr": "",
                    }
                ],
            }
            text_findings = {
                "domains": [],
                "ips": [],
                "urls": [],
                "repo_urls": [],
                "api_endpoints": [],
                "candidate_secrets": [],
                "decoded_hits": [],
            }
            embedded_result = {
                "sample_path": str(embedded),
                "ok": True,
                "metadata": {"arch": "arm", "bits": "32", "stripped": "true"},
                "legibility": {"level": "medium", "summary": "good enough"},
                "errors": [],
                "artifacts": {"strings": str(run_dir / "strings.txt")},
                "raw_results": {"file": {"ok": True}},
                "findings": {
                    "domains": [
                        {
                            "kind": "domain",
                            "value": "homolog.beegol.com",
                            "source": "strings_static",
                            "confidence": "medium",
                        }
                    ],
                    "ips": [
                        {
                            "kind": "ip",
                            "value": "127.0.0.1",
                            "source": "strings_static",
                            "confidence": "medium",
                        }
                    ],
                    "urls": [
                        {
                            "kind": "url",
                            "value": "https://homolog.beegol.com/downloads",
                            "source": "strings_static",
                            "confidence": "medium",
                        }
                    ],
                    "repo_urls": [],
                    "api_endpoints": [
                        {
                            "kind": "api_endpoint",
                            "value": "https://homolog.beegol.com/downloads",
                            "source": "strings_static",
                            "confidence": "medium",
                        }
                    ],
                    "candidate_secrets": [],
                    "decoded_hits": [],
                },
                "summary": {
                    "domains_count": 1,
                    "ips_count": 1,
                    "urls_count": 1,
                    "repo_urls_count": 0,
                    "api_endpoints_count": 1,
                    "candidate_secrets_count": 0,
                    "decoded_hits_count": 0,
                },
            }

            with (
                patch.object(server, "_make_run_dir", return_value=run_dir),
                patch.object(server, "_run_firmware_baseline", return_value=baseline),
                patch.object(
                    server,
                    "_analyze_generic_blob",
                    return_value={
                        "scan_roots": [extract_root],
                        "findings": {
                            "domains": embedded_result["findings"]["domains"],
                            "ips": embedded_result["findings"]["ips"],
                            "urls": embedded_result["findings"]["urls"],
                            "repo_urls": [],
                            "api_endpoints": embedded_result["findings"]["api_endpoints"],
                            "candidate_secrets": [],
                            "decoded_hits": [],
                        },
                        "embedded_elf_files": [embedded],
                        "embedded_elf_results": [embedded_result],
                        "partition_inventory": [],
                        "filesystem_inventory": [],
                        "boot_artifacts": [],
                        "apk_inventory": [],
                        "apk_decompilations": [],
                        "apex_inventory": [],
                        "apex_extractions": [],
                        "cert_keystore_inventory": [],
                        "pkcs12_details": [],
                        "sbom": {"syft": None, "grype": None},
                        "active_validations": [],
                        "ota_metadata": {},
                        "payload_properties": {},
                        "payload_dump": None,
                        "avb_artifacts": [],
                        "binwalk": {"status": "skipped", "result": {"skipped": True}},
                    },
                ),
                patch.object(server, "_sha256", return_value="deadbeef"),
                patch.object(server, "_load_runtime_scanner_config", return_value={"results_root": str(root / "results"), "project_prefix": "Project_", "result_type_dirs": {"firmware": "Firmware_Results"}, "supported_extensions": {"firmware_static_analysis": [".zip", ".bin"]}}),
                patch.object(
                    server,
                    "_generate_analysis_outputs",
                    return_value={
                        "analysis_json_path": str(run_dir / "analysis.json"),
                        "analysis_md_path": str(run_dir / "analysis.md"),
                    },
                ),
                patch.object(
                    server,
                    "_persist_run_artifacts",
                    return_value={
                        "persisted_dir": str(persisted_dir),
                        "persisted_report_path": str(persisted_dir / "report.json"),
                    },
                ),
            ):
                report = server.firmware_static_analysis(str(blob), "Router Audit")

            self.assertEqual(report["artifact"]["type"], "firmware")
            self.assertEqual(report["artifact"]["container_type"], "zip")
            self.assertEqual(report["artifact"]["project_name"], "Router Audit")
            self.assertEqual(report["summary"]["embedded_elfs_analyzed"], 1)
            self.assertEqual(report["summary"]["domains_count"], 1)
            self.assertEqual(report["summary"]["ips_count"], 1)
            self.assertEqual(report["scan"]["status"], "success")
            self.assertIn("family_detected", report["summary"])
            self.assertIn("family", report)
            self.assertEqual(
                report["analysis_plan_executed"],
                report["family"]["analysis_plan_executed"],
            )
            self.assertIn("methodology_steps", report)
            self.assertTrue(any("Family detected:" in note for note in report["scan"]["notes"]))
            self.assertTrue((run_dir / "report.json").exists())


if __name__ == "__main__":
    unittest.main()
