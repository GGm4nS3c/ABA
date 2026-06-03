from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scanner_core.runtime_status import configured_external_tool_statuses, configured_tool_statuses
from scanner_core.tool_resolver import build_runtime_env, resolve_tool, scoped_runtime_env


class ToolResolverTest(unittest.TestCase):
    def test_resolve_tool_prefers_configured_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tool = Path(tmp) / "apkleaks"
            tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
            config = {
                "codex": {"command": "codex"},
                "tools": {
                    "paths": {"apkleaks": str(tool)},
                    "lanes": {"apk": ["apkleaks"]},
                },
            }
            status = resolve_tool("apkleaks", config)
            self.assertTrue(status["available"])
            self.assertEqual(status["resolved_path"], str(tool))
            self.assertEqual(status["resolution"], "configured_path")

    def test_runtime_env_prepends_configured_tool_dirs(self) -> None:
        config = {
            "codex": {"command": "codex"},
            "tools": {
                "paths": {"unblob": "/opt/aba/bin/unblob"},
                "lanes": {"firmware": ["unblob"]},
            },
        }
        env = build_runtime_env(config, base_env={"PATH": "/usr/bin:/bin"})
        self.assertTrue(env["PATH"].startswith("/opt/aba/bin"))

    def test_configured_tool_statuses_reports_resolution_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tool = Path(tmp) / "capa"
            tool.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            tool.chmod(tool.stat().st_mode | stat.S_IXUSR)
            config = {
                "codex": {"command": "codex"},
                "tools": {
                    "paths": {"capa": str(tool)},
                    "lanes": {"binary": ["capa"]},
                },
            }
            items = configured_tool_statuses(config)
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["resolution"], "configured_path")
            self.assertEqual(items[0]["configured_path"], str(tool))
            self.assertEqual(items[0]["group_key"], "binary_re")
            self.assertEqual(items[0]["group_label"], "Análisis de binarios y reversing")
            self.assertTrue(items[0]["multifunctional"])
            self.assertIn("analysis", items[0]["capability_tags"])

    def test_configured_tool_statuses_falls_back_to_uncategorized(self) -> None:
        config = {
            "codex": {"command": "codex"},
            "tools": {
                "paths": {},
                "lanes": {"binary": ["custom-tool"]},
            },
        }
        items = configured_tool_statuses(config)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["group_key"], "uncategorized")
        self.assertEqual(items[0]["group_order"], 9)
        self.assertFalse(items[0]["multifunctional"])
        self.assertTrue(items[0]["purpose_summary"].startswith("Herramienta disponible en runtime"))

    def test_configured_external_tool_statuses_include_taxonomy(self) -> None:
        config = {
            "codex": {"command": "codex"},
            "tools": {
                "external": {
                    "mobsf": {
                        "enabled": True,
                        "lanes": ["apk"],
                        "description": "Backend externo para análisis estático móvil.",
                        "config_document": "mobsf",
                    }
                },
                "lanes": {"apk": ["mobsf"]},
            },
        }
        with patch(
            "scanner_core.runtime_status.mobsf_healthcheck_data",
            return_value={"ok": False, "errors": ["container_not_running"], "backend": {"mode": "docker"}},
        ):
            items = configured_external_tool_statuses(config)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["group_key"], "sbom_vulns")
        self.assertIn("mobile_static_analysis", items[0]["capability_tags"])
        self.assertTrue(items[0]["multifunctional"])

    def test_scoped_runtime_env_restores_path(self) -> None:
        original = os.environ.get("PATH")
        config = {
            "codex": {"command": "codex"},
            "tools": {
                "paths": {"floss": "/opt/aba/bin/floss"},
                "lanes": {"binary": ["floss"]},
            },
        }
        with scoped_runtime_env(config):
            self.assertTrue(os.environ["PATH"].startswith("/opt/aba/bin"))
        self.assertEqual(os.environ.get("PATH"), original)


if __name__ == "__main__":
    unittest.main()
