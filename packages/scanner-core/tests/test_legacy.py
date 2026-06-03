from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from scanner_core.legacy import instrument_legacy_tools
from scanner_mcp import server as legacy_server


class LegacyToolInstrumentationTest(unittest.TestCase):
    def test_streams_safe_tool_output_as_job_events(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tool = Path(tmpdir) / "jadx"
            tool.write_text(
                "#!/bin/sh\n"
                "echo 'INFO  - progress: 10 of 20 (50%)'\n"
                "echo 'ERROR - malformed metadata' >&2\n",
                encoding="utf-8",
            )
            tool.chmod(0o755)

            events: list[dict] = []

            def emit(kind, phase, title, message, tool_name=None, severity="info", payload=None):
                events.append(
                    {
                        "kind": kind,
                        "phase": phase,
                        "title": title,
                        "message": message,
                        "tool": tool_name,
                        "severity": severity,
                        "payload": payload,
                    }
                )

            with instrument_legacy_tools(emit, phase="apk"):
                result = legacy_server._run([str(tool)], timeout=5)

        self.assertTrue(result["ok"])
        self.assertIn("progress: 10 of 20", result["stdout"])
        self.assertIn("malformed metadata", result["stderr"])
        self.assertEqual(events[0]["kind"], "tool.started")
        self.assertEqual(events[-1]["kind"], "tool.finished")
        output_events = [event for event in events if event["kind"] == "tool.output"]
        self.assertTrue(any("progress: 10 of 20" in event["message"] for event in output_events))
        self.assertTrue(any("malformed metadata" in event["message"] for event in output_events))

    def test_redacts_sensitive_stdout_and_keeps_stderr_logs(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tool = Path(tmpdir) / "trufflehog"
            tool.write_text(
                "#!/bin/sh\n"
                "echo '{\"Raw\":\"SECRET_VALUE\"}'\n"
                "echo '-----BEGIN PRIVATE KEY-----'\n"
                "echo 'MIIEvAIBADANBgkqhkiG9w0BAQEFAASCABCDEFGH0123456789ABCDEFGH0123456789'\n"
                "echo 'scan completed with warning' >&2\n",
                encoding="utf-8",
            )
            tool.chmod(0o755)

            events: list[dict] = []

            def emit(kind, phase, title, message, tool_name=None, severity="info", payload=None):
                events.append(
                    {
                        "kind": kind,
                        "phase": phase,
                        "title": title,
                        "message": message,
                        "tool": tool_name,
                        "severity": severity,
                        "payload": payload,
                    }
                )

            with instrument_legacy_tools(emit, phase="apk"):
                result = legacy_server._run_full([str(tool)], timeout=5)

        self.assertTrue(result["ok"])
        self.assertIn("SECRET_VALUE", result["stdout"])
        messages = [str(event["message"]) for event in events if event["kind"] == "tool.output"]
        self.assertFalse(any("SECRET_VALUE" in message for message in messages))
        self.assertFalse(any("MIIEvAIB" in message for message in messages))
        self.assertTrue(any("<redacted>" in message for message in messages))
        self.assertTrue(any("<redacted-private-key>" in message for message in messages))
        self.assertTrue(any("scan completed with warning" in message for message in messages))

    def test_streams_noisy_tool_stdout_with_limit_and_suppression_event(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tool = Path(tmpdir) / "strings"
            tool.write_text(
                "#!/bin/sh\n"
                "i=1\n"
                "while [ $i -le 65 ]; do\n"
                "  echo \"line-$i\"\n"
                "  i=$((i + 1))\n"
                "done\n",
                encoding="utf-8",
            )
            tool.chmod(0o755)

            events: list[dict] = []

            def emit(kind, phase, title, message, tool_name=None, severity="info", payload=None):
                events.append(
                    {
                        "kind": kind,
                        "phase": phase,
                        "title": title,
                        "message": message,
                        "tool": tool_name,
                        "severity": severity,
                        "payload": payload,
                    }
                )

            with instrument_legacy_tools(emit, phase="elf"):
                result = legacy_server._run_full([str(tool)], timeout=5)

        self.assertTrue(result["ok"])
        output_events = [event for event in events if event["kind"] == "tool.output"]
        suppressed_events = [event for event in events if event["kind"] == "tool.output_suppressed"]
        self.assertEqual(len(output_events), 60)
        self.assertEqual(len(suppressed_events), 1)
        self.assertEqual(suppressed_events[0]["payload"]["suppressed_lines"], 5)
        self.assertTrue(any("line-60" in str(event["message"]) for event in output_events))
        self.assertFalse(any("line-61" in str(event["message"]) for event in output_events))


if __name__ == "__main__":
    unittest.main()
