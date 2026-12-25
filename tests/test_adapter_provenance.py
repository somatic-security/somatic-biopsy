from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from somatic_biopsy.engine import scan_target
from somatic_biopsy.models import Severity
from somatic_biopsy.pin import create_lockfile


class TestAdapterProvenance(unittest.TestCase):
    def test_unpinned_adapter_config_triggers_sb_adp_001_high(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "adapter_config.json"
            p.write_text(
                json.dumps({"peft_type": "LORA", "base_model_name_or_path": "untrusted-org/llama-3-8b"}),
                encoding="utf-8",
            )
            findings, _ = scan_target(p)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule_id, "SB-ADP-001")
            self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_pinned_adapter_config_zero_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "adapter_config.json"
            p.write_text(
                json.dumps(
                    {
                        "peft_type": "LORA",
                        "base_model_name_or_path": "meta-llama/Llama-3-8B",
                        "revision": "a" * 40,
                    }
                ),
                encoding="utf-8",
            )
            findings, _ = scan_target(p)
            self.assertEqual(findings, [])

    def test_modelfile_unpinned_adapter_vs_locked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            mf = root / "Modelfile"
            mf.write_text("FROM llama3.2:3b\nADAPTER ./lora.safetensors\n", encoding="utf-8")
            (root / "lora.safetensors").write_bytes(b"SAFETENSORS_HEADER_V1")

            # Without biopsy.lock -> flagged SB-ADP-001
            f_unlocked, _ = scan_target(root)
            self.assertTrue(any(f.rule_id == "SB-ADP-001" for f in f_unlocked))

            # Pin with biopsy.lock -> clean
            create_lockfile(root)
            f_locked, _ = scan_target(root)
            self.assertEqual(f_locked, [])

            # Tamper with lora.safetensors -> HIGH drift SB-PIN-001
            (root / "lora.safetensors").write_bytes(b"BACKDOORED_ADAPTER_WEIGHTS")
            f_tampered, _ = scan_target(root)
            pin_hits = [f for f in f_tampered if f.rule_id == "SB-PIN-001"]
            self.assertEqual(len(pin_hits), 1)
            self.assertEqual(pin_hits[0].severity, Severity.HIGH)

    def test_python_peft_unpinned_vs_pinned_load(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "load_lora.py"
            p.write_text(
                "from peft import PeftModel\n"
                "m1 = PeftModel.from_pretrained(base, 'org/lora-adapter')\n"
                f"m2 = PeftModel.from_pretrained(base, 'org/lora-adapter', revision='{'b' * 40}')\n",
                encoding="utf-8",
            )
            findings, _ = scan_target(p)
            adp_002 = [f for f in findings if f.rule_id == "SB-ADP-002"]
            self.assertEqual(len(adp_002), 1)
            self.assertEqual(adp_002[0].line, 2)


if __name__ == "__main__":
    unittest.main()
