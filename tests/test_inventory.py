from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from somatic_biopsy.cli import main
from somatic_biopsy.inventory import build_inventory

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestGovernanceInventory(unittest.TestCase):
    def test_inventory_discovers_skills_mcp_modelfile_and_hf_config_with_hashes(self) -> None:
        inv = build_inventory(REPO_ROOT / "examples/clean")
        self.assertEqual(inv["summary"]["total"], 4)
        types = {a["type"] for a in inv["artifacts"]}
        self.assertEqual(types, {"skill", "mcp_config", "modelfile", "hf_config"})
        for art in inv["artifacts"]:
            self.assertEqual(len(art["sha256"]), 64)
            self.assertGreater(art["size"], 0)

    def test_cli_inventory_json_and_sarif_output(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "inv.json"
            rc = main(["inventory", str(REPO_ROOT / "examples/clean"), "--format", "json", "-o", str(out_json)])
            self.assertEqual(rc, 0)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(data["tool"], "somatic-biopsy")
            self.assertEqual(data["summary"]["total"], 4)

            out_sarif = Path(tmp) / "inv.sarif"
            rc2 = main(["inventory", str(REPO_ROOT / "examples/clean"), "--format", "sarif", "-o", str(out_sarif)])
            self.assertEqual(rc2, 0)
            sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["artifacts"]), 4)
            self.assertIn("sha-256", sarif["runs"][0]["artifacts"][0]["hashes"])

    def test_cli_inventory_missing_target_returns_2(self) -> None:
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["inventory", "/nonexistent/biopsy_inv"]), 2)


if __name__ == "__main__":
    unittest.main()
