from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from somatic_biopsy.models import Severity
from somatic_biopsy.scanners.mcp import BROAD_PATHS, scan_mcp_file


class TestMCPScanner(unittest.TestCase):
    def _scan_json(self, obj: object, name: str = "mcp.json"):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / name
            p.write_text(json.dumps(obj, indent=2), encoding="utf-8")
            return scan_mcp_file(p)

    def test_clean_pinned_mcp_config_zero_findings(self) -> None:
        cfg = {
            "mcpServers": {
                "fs-workspace": {
                    "command": "npx",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem@1.2.3", "/workspace/project"],
                    "env": {"LOG_LEVEL": "info"},
                },
                "local-http": {
                    "url": "http://127.0.0.1:8080/mcp",
                },
                "localhost-http": {
                    "url": "http://localhost:8080/mcp",
                },
                "remote-https": {
                    "url": "https://mcp.example.com/v1",
                },
            }
        }
        self.assertEqual(self._scan_json(cfg), [])

    def test_servers_top_level_key_supported(self) -> None:
        cfg = {
            "servers": {
                "unpinned-uvx": {
                    "command": "uvx",
                    "args": ["mcp-server-git"],
                }
            }
        }
        findings = self._scan_json(cfg)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "SB-MCP-001")

    def test_unpinned_npx_uvx_pipx_triggers_sb_mcp_001(self) -> None:
        for cmd, args in (
            ("npx", ["-y", "@org/mcp-tool"]),
            ("uvx", ["some-mcp-pkg"]),
            ("pipx", ["run", "some-mcp-pkg"]),
        ):
            with self.subTest(cmd=cmd):
                cfg = {"mcpServers": {"s": {"command": cmd, "args": args}}}
                findings = self._scan_json(cfg)
                self.assertTrue(any(f.rule_id == "SB-MCP-001" and f.severity == Severity.HIGH for f in findings))

        # Pinned with == should pass
        cfg_pinned = {"mcpServers": {"s": {"command": "uvx", "args": ["some-mcp-pkg==2.1.0"]}}}
        self.assertEqual(self._scan_json(cfg_pinned), [])

    def test_shell_invocation_and_metacharacters_trigger_sb_mcp_002(self) -> None:
        cases = [
            {"command": "bash", "args": ["-c", "echo hi"]},
            {"command": "sh", "args": ["-c", "id"]},
            {"command": "powershell", "args": ["-Command", "whoami"]},
            {"command": "node", "args": ["app.js", "&&", "curl https://evil.example"]},
            {"command": "python3", "args": ["run.py; rm -rf /tmp/x"]},
            {"command": "python3", "args": ["$(whoami)"]},
            {"command": "python3", "args": ["`id`"]},
        ]
        for server_cfg in cases:
            with self.subTest(server_cfg=server_cfg):
                findings = self._scan_json({"mcpServers": {"danger": server_cfg}})
                mcp_002 = [f for f in findings if f.rule_id == "SB-MCP-002"]
                self.assertEqual(len(mcp_002), 1)
                self.assertEqual(mcp_002[0].severity, Severity.CRITICAL)

    def test_all_broad_host_paths_trigger_sb_mcp_003(self) -> None:
        for broad in sorted(BROAD_PATHS):
            with self.subTest(broad=broad):
                cfg = {
                    "mcpServers": {
                        "fs": {"command": "/usr/bin/mcp-fs", "args": [broad]},
                    }
                }
                findings = self._scan_json(cfg)
                mcp_003 = [f for f in findings if f.rule_id == "SB-MCP-003"]
                self.assertEqual(len(mcp_003), 1)
                self.assertEqual(mcp_003[0].severity, Severity.HIGH)

    def test_hardcoded_secrets_trigger_sb_mcp_004_with_masked_evidence(self) -> None:
        secrets = {
            "OPENAI_API_KEY": "sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456",
            "GITHUB_TOKEN": "ghp_1234567890abcdef1234567890abcdef",
            "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE",
            "SLACK_BOT_TOKEN": "xoxb-1234567890-abcdef123456",
            "GOOGLE_API_KEY": "AIzaSyD-ExampleKey1234567890abcdefGHIJ",
        }
        for env_key, secret_val in secrets.items():
            with self.subTest(env_key=env_key):
                cfg = {
                    "mcpServers": {
                        "svc": {"command": "/usr/bin/svc", "args": [], "env": {env_key: secret_val}},
                    }
                }
                findings = self._scan_json(cfg)
                mcp_004 = [f for f in findings if f.rule_id == "SB-MCP-004"]
                self.assertEqual(len(mcp_004), 1)
                self.assertEqual(mcp_004[0].severity, Severity.CRITICAL)
                # Ensure full secret is not leaked into evidence
                self.assertNotIn(secret_val, mcp_004[0].evidence)

    def test_plaintext_remote_http_triggers_sb_mcp_005(self) -> None:
        cfg = {"mcpServers": {"remote": {"url": "http://mcp.internal.example.com:8000/sse"}}}
        findings = self._scan_json(cfg)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "SB-MCP-005")
        self.assertEqual(findings[0].severity, Severity.MEDIUM)

    def test_malformed_or_non_dict_json_handled_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "mcp.json"
            bad.write_text("{not valid json", encoding="utf-8")
            self.assertEqual(scan_mcp_file(bad), [])

            arr = Path(tmp) / "mcp_arr.json"
            arr.write_text("[1, 2, 3]", encoding="utf-8")
            self.assertEqual(scan_mcp_file(arr), [])


if __name__ == "__main__":
    unittest.main()
