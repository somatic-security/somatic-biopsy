from __future__ import annotations

import pickle
import tempfile
import unittest
import zipfile
from pathlib import Path

from somatic_biopsy.models import Severity
from somatic_biopsy.scanners.weights import scan_weight_file


class TestWeightsScanner(unittest.TestCase):
    def test_dangerous_raw_pickle_markers_trigger_sb_wgt_001(self) -> None:
        markers = [
            (b"\x80\x04\x95\x10\x00\x00\x00\x00\x00\x00\x00cposix\nsystem\n.", "posix.system"),
            (b"\x80\x04cos\nsystem\n.", "os.system"),
            (b"\x80\x04csubprocess\nPopen\n.", "subprocess.Popen"),
            (b"\x80\x04csubprocess\ncheck_output\n.", "subprocess.check_output"),
            (b"\x80\x04cbuiltins\neval\n.", "builtins.eval"),
            (b"\x80\x04cbuiltins\nexec\n.", "builtins.exec"),
            (b"\x80\x04cbuiltins\n__import__\n.", "builtins.__import__"),
            (b"\x80\x04cwebbrowser\nopen\n.", "webbrowser.open"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for idx, (payload, expected_hit) in enumerate(markers):
                with self.subTest(expected_hit=expected_hit):
                    p = Path(tmp) / f"malicious_{idx}.pkl"
                    p.write_bytes(payload)
                    findings = scan_weight_file(p)
                    self.assertEqual(len(findings), 1)
                    self.assertEqual(findings[0].rule_id, "SB-WGT-001")
                    self.assertEqual(findings[0].severity, Severity.CRITICAL)
                    self.assertIn(expected_hit, findings[0].evidence)

    def test_dangerous_pickle_inside_pytorch_zip_triggers_sb_wgt_001(self) -> None:
        for ext in (".pt", ".pth", ".bin", ".ckpt"):
            with self.subTest(ext=ext), tempfile.TemporaryDirectory() as tmp:
                p = Path(tmp) / f"checkpoint{ext}"
                with zipfile.ZipFile(p, "w") as zf:
                    zf.writestr("archive/data.pkl", b"\x80\x02csubprocess\ncall\n.")
                findings = scan_weight_file(p)
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0].rule_id, "SB-WGT-001")
                self.assertEqual(findings[0].severity, Severity.CRITICAL)
                self.assertIn("subprocess.call", findings[0].evidence)

    def test_benign_pickle_raw_and_zipped_trigger_sb_wgt_002(self) -> None:
        safe_bytes = pickle.dumps({"weights": [1.0, 2.0, 3.0]}, protocol=4)
        with tempfile.TemporaryDirectory() as tmp:
            raw_p = Path(tmp) / "benign.pkl"
            raw_p.write_bytes(safe_bytes)
            findings = scan_weight_file(raw_p)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule_id, "SB-WGT-002")
            self.assertEqual(findings[0].severity, Severity.MEDIUM)

            zip_p = Path(tmp) / "benign.pt"
            with zipfile.ZipFile(zip_p, "w") as zf:
                zf.writestr("model/data.pkl", safe_bytes)
            zip_findings = scan_weight_file(zip_p)
            self.assertEqual(len(zip_findings), 1)
            self.assertEqual(zip_findings[0].rule_id, "SB-WGT-002")

    def test_non_pickle_binary_and_unknown_extension_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bin_p = Path(tmp) / "raw.bin"
            bin_p.write_bytes(b"\x00\x01\x02\x03random_weights_data")
            self.assertEqual(scan_weight_file(bin_p), [])

            txt_p = Path(tmp) / "notes.txt"
            txt_p.write_text("torch.load('model.pt')", encoding="utf-8")
            self.assertEqual(scan_weight_file(txt_p), [])

    def test_python_unsafe_torch_load_and_safe_weights_only(self) -> None:
        code = "\n".join(
            [
                "import torch",
                "m1 = torch.load('a.pt', map_location='cpu')",
                "m2 = torch.load('b.pt', weights_only=True)",
                "m3 = torch.load(",
                "    'c.pt',",
                "    weights_only = True,",
                ")",
                "m4 = torch.load(",
                "    'd.pt',",
                "    map_location='cuda',",
                ")",
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "loader.py"
            p.write_text(code, encoding="utf-8")
            findings = scan_weight_file(p)
            wgt_003 = [f for f in findings if f.rule_id == "SB-WGT-003"]
            self.assertEqual(len(wgt_003), 2)
            self.assertEqual([f.line for f in wgt_003], [2, 8])
            self.assertTrue(all(f.severity == Severity.HIGH for f in wgt_003))

    def test_python_trust_remote_code_true_vs_false(self) -> None:
        code = "\n".join(
            [
                "from transformers import AutoModelForCausalLM",
                "safe = AutoModelForCausalLM.from_pretrained('org/m', trust_remote_code=False)",
                "risky = AutoModelForCausalLM.from_pretrained('org/m', trust_remote_code=True)",
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "hf_load.py"
            p.write_text(code, encoding="utf-8")
            findings = scan_weight_file(p)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule_id, "SB-HF-004")
            self.assertEqual(findings[0].severity, Severity.HIGH)
            self.assertEqual(findings[0].line, 3)


if __name__ == "__main__":
    unittest.main()
