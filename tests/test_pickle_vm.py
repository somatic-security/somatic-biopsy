from __future__ import annotations

import collections
import json
import pickle
import struct
import subprocess
import sys
import tempfile
import time
import tracemalloc
import types
import unittest
import zipfile
from pathlib import Path
from unittest import mock

from somatic_biopsy import __version__
from somatic_biopsy.cli import main as cli_main
from somatic_biopsy.models import Finding, Severity
from somatic_biopsy.reporters import format_json, format_sarif, format_terminal
from somatic_biopsy.scanners.pickle_vm import (
    BytesSummary,
    CallableRef,
    CallExpr,
    LiteralVal,
    analyze_pickle_stream,
    format_call_expr,
)
from somatic_biopsy.scanners.weights import scan_weight_file


class _InertReduce:
    """Test helper that serializes a callable reference without ever invoking it."""

    def __init__(self, func: object, args: tuple[object, ...]) -> None:
        self._func = func
        self._args = args

    def __reduce__(self) -> tuple[object, tuple[object, ...]]:
        return (self._func, self._args)


def _dump_posix_system(arg: str, protocol: int = 4) -> bytes:
    """Serialize a posix.system(arg) call without importing posix (cross-platform)."""

    def _system(_cmd: str) -> None:
        return None

    _system.__module__ = "posix"
    _system.__name__ = "system"
    _system.__qualname__ = "system"
    fake_posix = types.ModuleType("posix")
    fake_posix.system = _system  # type: ignore[attr-defined]
    with mock.patch.dict(sys.modules, {"posix": fake_posix}):
        return pickle.dumps(_InertReduce(_system, (arg,)), protocol=protocol)


def _short_binunicode(text: str) -> bytes:
    encoded = text.encode("utf-8")
    return b"\x8c" + bytes([len(encoded)]) + encoded


def _clean_pytorch_like_pickle() -> bytes:
    """Build an inert protocol-4 pickle referencing OrderedDict and torch._utils._rebuild_tensor_v2."""
    return (
        b"\x80\x04"
        b"ccollections\nOrderedDict\n"
        b")R"
        b"}"
        + _short_binunicode("layer.weight")
        + b"ctorch._utils\n_rebuild_tensor_v2\n"
        b"(K\x00"
        b"K\x04"
        b"K\x01"
        b"tR"
        b"s."
    )


class TestPickleVM(unittest.TestCase):
    def test_version_bumped_to_0_2_1(self) -> None:
        self.assertEqual(__version__, "0.2.1")

    def test_direct_call_protocols_0_through_5(self) -> None:
        for proto in (0, 2, 3, 4, 5):
            with self.subTest(protocol=proto), tempfile.TemporaryDirectory() as tmp:
                data = _dump_posix_system("echo PWNED", protocol=proto)
                result = analyze_pickle_stream(data)
                self.assertFalse(result.truncated)
                self.assertIsNone(result.parse_error)
                self.assertEqual(len(result.invocations), 1)
                self.assertEqual(result.invocations[0].fqname, "posix.system")
                self.assertEqual(result.invocations[0].evidence, "posix.system('echo PWNED')")
                self.assertEqual(result.uninvoked_globals, [])

                p = Path(tmp) / f"evil_p{proto}.pkl"
                p.write_bytes(data)
                findings = scan_weight_file(p)
                self.assertEqual(len(findings), 1)
                self.assertEqual(findings[0].rule_id, "SB-WGT-001")
                self.assertEqual(findings[0].severity, Severity.CRITICAL)
                self.assertEqual(findings[0].owasp, "LLM03:2025 Supply Chain")
                self.assertEqual(findings[0].evidence, "posix.system('echo PWNED')")

    def test_truncated_stream_after_reduce_preserves_finding(self) -> None:
        # Valid posix.system('echo PWNED') + REDUCE followed by truncated SHORT_BINUNICODE header
        data = b"\x80\x04cposix\nsystem\n" + _short_binunicode("echo PWNED") + b"\x85R\x8c\x10abc"
        result = analyze_pickle_stream(data)
        self.assertTrue(result.truncated)
        self.assertIsNotNone(result.parse_error)
        self.assertEqual(len(result.invocations), 1)
        self.assertEqual(result.invocations[0].evidence, "posix.system('echo PWNED')")

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "trunc_after.pkl"
            p.write_bytes(data)
            findings = scan_weight_file(p)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule_id, "SB-WGT-001")
            self.assertEqual(findings[0].evidence, "posix.system('echo PWNED')")

    def test_truncated_stream_before_reduce_emits_fallback(self) -> None:
        data = b"\x80\x04cposix\nsystem\n"
        result = analyze_pickle_stream(data)
        self.assertTrue(result.truncated)
        self.assertEqual(result.invocations, [])
        self.assertEqual(result.uninvoked_globals, [CallableRef("posix", "system")])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "trunc_before.pkl"
            p.write_bytes(data)
            findings = scan_weight_file(p)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule_id, "SB-WGT-001")
            self.assertEqual(findings[0].severity, Severity.CRITICAL)
            self.assertEqual(
                findings[0].evidence,
                "posix.system (referenced; stream truncated before invocation)",
            )

    def test_truncated_benign_stream_emits_high_sb_wgt_002(self) -> None:
        data = b"\x80\x04}\x8c\x10incomplete"
        result = analyze_pickle_stream(data)
        self.assertTrue(result.truncated)
        self.assertEqual(result.invocations, [])
        self.assertEqual(result.uninvoked_globals, [])

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "trunc_benign.pkl"
            p.write_bytes(data)
            findings = scan_weight_file(p)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule_id, "SB-WGT-002")
            self.assertEqual(findings[0].severity, Severity.HIGH)

    def test_subprocess_popen_list_args(self) -> None:
        data = pickle.dumps(_InertReduce(subprocess.Popen, (["echo", "BIOPSY_MARKER"],)), protocol=4)
        result = analyze_pickle_stream(data)
        self.assertFalse(result.truncated)
        self.assertEqual(len(result.invocations), 1)
        self.assertEqual(
            result.invocations[0].evidence,
            "subprocess.Popen(['echo', 'BIOPSY_MARKER'])",
        )

    def test_chained_getattr_evasion(self) -> None:
        # builtins.getattr(posix, 'system')('echo BIOPSY_MARKER')
        data = (
            b"\x80\x04"
            b"cbuiltins\ngetattr\n"
            b"cposix\n\n"
            + _short_binunicode("system")
            + b"\x86R"  # TUPLE2, REDUCE -> builtins.getattr(posix, 'system')
            + _short_binunicode("echo BIOPSY_MARKER")
            + b"\x85R."  # TUPLE1, REDUCE, STOP
        )
        result = analyze_pickle_stream(data)
        self.assertFalse(result.truncated)
        self.assertEqual(len(result.invocations), 1)
        self.assertEqual(
            result.invocations[0].evidence,
            "builtins.getattr(posix, 'system')('echo BIOPSY_MARKER')",
        )

    def test_memoized_callable_reuse_memoize_binget(self) -> None:
        # GLOBAL 'os' 'system' -> MEMOIZE (0) -> POP -> BINGET 0 -> 'whoami' -> TUPLE1 -> REDUCE -> STOP
        data = (
            b"\x80\x04"
            b"cos\nsystem\n"
            b"\x94"  # MEMOIZE (slot 0)
            b"0"     # POP
            b"h\x00" # BINGET 0
            + _short_binunicode("whoami")
            + b"\x85R."
        )
        result = analyze_pickle_stream(data)
        self.assertFalse(result.truncated)
        self.assertEqual(len(result.invocations), 1)
        self.assertEqual(result.invocations[0].fqname, "os.system")
        self.assertEqual(result.invocations[0].evidence, "os.system('whoami')")

    def test_ansi_escape_sanitization_across_outputs(self) -> None:
        evil_arg = "\x1b[2J\x1b[Hfake clean output"
        data = _dump_posix_system(evil_arg, protocol=4)
        result = analyze_pickle_stream(data)
        self.assertEqual(len(result.invocations), 1)
        ev = result.invocations[0].evidence
        self.assertIn("\\x1b", ev)
        self.assertNotIn("\x1b", ev)

        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "ansi.pkl"
            p.write_bytes(data)
            findings = scan_weight_file(p)
            term = format_terminal(findings, 1, use_color=False)
            js = format_json(findings, 1)
            sarif_str = format_sarif(findings)
            for rendered in (term, js, sarif_str):
                self.assertNotIn("\x1b", rendered)
                self.assertIn("\\x1b", rendered)

            sarif = json.loads(sarif_str)
            res = sarif["runs"][0]["results"][0]
            self.assertEqual(res["properties"]["evidence"], ev)
            self.assertIn(ev, res["message"]["text"])

    def test_large_10mb_binbytes_performance_and_memory(self) -> None:
        blob = b"\x00" * (10 * 1024 * 1024)
        data = (
            b"\x80\x04}("
            + _short_binunicode("tensor")
            + b"B"
            + struct.pack("<I", len(blob))
            + blob
            + b"u."
        )
        tracemalloc.start()
        t0 = time.perf_counter()
        result = analyze_pickle_stream(data)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        current_bytes, _ = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        self.assertFalse(result.truncated)
        self.assertEqual(result.invocations, [])
        self.assertEqual(result.uninvoked_globals, [])
        self.assertLess(elapsed_ms, 100.0, f"10MB BINBYTES took {elapsed_ms:.1f} ms")
        self.assertLess(current_bytes, 1024 * 1024, f"Retained memory {current_bytes} bytes exceeded 1 MB")

    def test_clean_pytorch_negative_control(self) -> None:
        clean_bytes = _clean_pytorch_like_pickle()
        result = analyze_pickle_stream(clean_bytes)
        self.assertFalse(result.truncated)
        self.assertEqual(result.invocations, [])
        self.assertEqual(result.uninvoked_globals, [])

        with tempfile.TemporaryDirectory() as tmp:
            pt = Path(tmp) / "clean_model.pt"
            with zipfile.ZipFile(pt, "w") as zf:
                zf.writestr("model/data.pkl", clean_bytes)
            exit_code = cli_main(["scan", str(pt), "--no-color"])
            self.assertEqual(exit_code, 0)

    def test_zip_checkpoint_prefixes_member_path_and_dedups(self) -> None:
        call = _dump_posix_system("echo DUP", protocol=4)
        # Repeat the exact same call twice in one member to verify deduplication
        dup_stream = (
            b"\x80\x04cposix\nsystem\n"
            + _short_binunicode("echo DUP")
            + b"\x85R0"
            b"cposix\nsystem\n"
            + _short_binunicode("echo DUP")
            + b"\x85R."
        )
        dedup_res = analyze_pickle_stream(dup_stream)
        self.assertEqual(len(dedup_res.invocations), 1)
        self.assertEqual(dedup_res.invocations[0].offset, 27)

        with tempfile.TemporaryDirectory() as tmp:
            pt = Path(tmp) / "bundle.pt"
            with zipfile.ZipFile(pt, "w") as zf:
                zf.writestr("model/data.pkl", call)
                zf.writestr("model/extra.pkl", pickle.dumps(_InertReduce(collections.OrderedDict, ()), protocol=4))
            findings = scan_weight_file(pt)
            crit = [f for f in findings if f.rule_id == "SB-WGT-001"]
            self.assertEqual(len(crit), 1)
            self.assertIn("model/data.pkl", crit[0].file_path)
            self.assertTrue(crit[0].message.startswith("model/data.pkl:"))
            self.assertEqual(crit[0].evidence, "posix.system('echo DUP')")

    def test_format_call_expr_truncation_and_bytes_summary(self) -> None:
        long_arg = "A" * 200
        expr = CallExpr(
            target=CallableRef("posix", "system"),
            args=(
                LiteralVal(long_arg),
                LiteralVal("B" * 200),
                BytesSummary(b"ok", 2),
                BytesSummary(b"\x1b" * 4, 4),
                BytesSummary(b"x" * 64, 512),
            ),
        )
        rendered = format_call_expr(expr, max_len=200)
        self.assertEqual(len(rendered), 200)
        self.assertTrue(rendered.endswith("..."))

        single_long = format_call_expr(
            CallExpr(target=CallableRef("posix", "system"), args=(LiteralVal(long_arg),)),
            max_len=200,
        )
        self.assertLessEqual(len(single_long), 140)
        self.assertIn("...", single_long)

        short_bytes_expr = CallExpr(
            target=CallableRef("posix", "system"),
            args=(BytesSummary(b"hi", 2), BytesSummary(b"\x1b!", 2), BytesSummary(b"x" * 64, 300)),
        )
        self.assertEqual(
            format_call_expr(short_bytes_expr),
            "posix.system(b'hi', <bytes: 2 bytes>, <bytes: 300 bytes>)",
        )

    def test_opcode_and_stack_bounds_fail_closed(self) -> None:
        data = b"\x80\x04cposix\nsystem\n" + _short_binunicode("id") + b"\x85R."
        res_ops = analyze_pickle_stream(data, max_opcodes=3)
        self.assertTrue(res_ops.truncated)
        self.assertIn("opcode limit", res_ops.parse_error or "")
        self.assertEqual(res_ops.uninvoked_globals, [CallableRef("posix", "system")])

        res_stack = analyze_pickle_stream(data, max_stack_depth=1)
        self.assertTrue(res_stack.truncated)
        self.assertIn("stack depth limit", res_stack.parse_error or "")
        self.assertEqual(res_stack.uninvoked_globals, [CallableRef("posix", "system")])

    def test_build_opcode_with_dangerous_state_and_benign_state(self) -> None:
        # BUILD where state dict contains a dangerous callable -> flagged
        dangerous_build = (
            b"\x80\x04cfoo\nBar\n)R}"
            + _short_binunicode("fn")
            + b"cos\nsystem\nsb."
        )
        res = analyze_pickle_stream(dangerous_build)
        self.assertFalse(res.truncated)
        self.assertEqual(len(res.invocations), 1)
        self.assertEqual(res.invocations[0].opcode, "BUILD")
        self.assertIn("os.system", res.invocations[0].evidence)

        # BUILD where state dict only has safe data -> not flagged
        safe_build = b"\x80\x04cfoo\nBar\n)R}" + _short_binunicode("k") + b"K\x01sb."
        res_safe = analyze_pickle_stream(safe_build)
        self.assertFalse(res_safe.truncated)
        self.assertEqual(res_safe.invocations, [])
        self.assertEqual(res_safe.uninvoked_globals, [])

    def test_set_frozenset_persid_buffer_opcodes_and_bypass_regression(self) -> None:
        # Benign set pickle must not crash on MEMOIZE or trigger HIGH SB-WGT-002
        benign_set = pickle.dumps({1, 2}, protocol=4)
        res_set = analyze_pickle_stream(benign_set)
        self.assertFalse(res_set.truncated)
        self.assertEqual(res_set.invocations, [])
        self.assertEqual(res_set.uninvoked_globals, [])
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "benign_set.pkl"
            p.write_bytes(benign_set)
            findings = scan_weight_file(p)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule_id, "SB-WGT-002")
            self.assertEqual(findings[0].severity, Severity.MEDIUM)

        # Protocol-4 EMPTY_SET memo-shift bypass regression
        bypass_stream = (
            b"\x80\x04"
            b"\x8f"  # EMPTY_SET
            b"\x94"  # MEMOIZE (0)
            b"0"     # POP
            b"cos\nsystem\n"
            b"\x94"  # MEMOIZE (1)
            b"0"     # POP
            b"h\x01" # BINGET 1
            + _short_binunicode("echo PWNED")
            + b"\x85R."
        )
        res_bypass = analyze_pickle_stream(bypass_stream)
        self.assertFalse(res_bypass.truncated)
        self.assertEqual(len(res_bypass.invocations), 1)
        self.assertEqual(res_bypass.invocations[0].fqname, "os.system")
        self.assertEqual(res_bypass.invocations[0].evidence, "os.system('echo PWNED')")

        # FROZENSET, PERSID, BINPERSID, NEXT_BUFFER, READONLY_BUFFER preserve stack balance
        mixed = (
            b"\x80\x05"
            b"(K\x01K\x02\x920"   # MARK 1 2 FROZENSET POP
            b"Ppid1\n0"            # PERSID POP
            b"K\x07Q0"             # 7 BINPERSID POP
            b"\x97\x980"           # NEXT_BUFFER READONLY_BUFFER POP
            b"cposix\nsystem\n"
            + _short_binunicode("id")
            + b"\x85R."
        )
        res_mixed = analyze_pickle_stream(mixed)
        self.assertFalse(res_mixed.truncated)
        self.assertEqual([i.evidence for i in res_mixed.invocations], ["posix.system('id')"])

        # ADDITEMS containing a dangerous callable passed to BUILD
        set_build = b"\x80\x04cfoo\nBar\n)R\x8f(cos\nsystem\n\x90b."
        res_sb = analyze_pickle_stream(set_build)
        self.assertFalse(res_sb.truncated)
        self.assertEqual(len(res_sb.invocations), 1)
        self.assertEqual(res_sb.invocations[0].opcode, "BUILD")
        self.assertIn("os.system", res_sb.invocations[0].evidence)

    def test_memoized_dag_exponential_dos_bounded(self) -> None:
        # Build a compact DAG: branch=64, depth=5 via MEMOIZE/BINGET (64^5 = 1B paths without visited/budget)
        chunks = [b"\x80\x04" + _short_binunicode("leaf") + b"\x94"]  # memo 0
        for level in range(5):
            chunks.append(b"](")
            chunks.append(bytes([ord("h"), level]) * 64)
            chunks.append(b"e\x94")
        # Append a dangerous call referencing the DAG root (memo 5)
        chunks.append(b"cfoo\nBar\n)R}" + _short_binunicode("dag") + b"h\x05sb.")
        chunks.append(b"")
        dag_stream = (
            b"".join(chunks[:-2])
            + b"0"
            + b"cposix\nsystem\nh\x05\x85R."
        )
        t0 = time.perf_counter()
        res = analyze_pickle_stream(dag_stream)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        self.assertFalse(res.truncated)
        self.assertEqual(len(res.invocations), 1)
        self.assertLess(elapsed_ms, 50.0, f"DAG analysis took {elapsed_ms:.1f} ms")

        # Also verify BUILD scanning the same DAG finishes fast without hiding a dangerous leaf
        dag_evil_chunks = [b"\x80\x04cos\nsystem\n\x94"]
        for level in range(4):
            dag_evil_chunks.append(b"](")
            dag_evil_chunks.append(bytes([ord("h"), level]) * 64)
            dag_evil_chunks.append(b"e\x94")
        dag_evil_stream = b"".join(dag_evil_chunks) + b"0cfoo\nBar\n)Rh\x04b."
        t1 = time.perf_counter()
        res_evil = analyze_pickle_stream(dag_evil_stream)
        elapsed_evil_ms = (time.perf_counter() - t1) * 1000.0
        self.assertFalse(res_evil.truncated)
        self.assertEqual(len(res_evil.invocations), 1)
        self.assertEqual(res_evil.invocations[0].fqname, "os.system")
        self.assertLess(elapsed_evil_ms, 50.0, f"Evil DAG BUILD took {elapsed_evil_ms:.1f} ms")

    def test_huge_long4_int_does_not_drop_findings(self) -> None:
        # 5000-digit integer exceeds Python's default 4300-digit int-to-str limit
        huge = 10**5000
        huge_bytes = huge.to_bytes((huge.bit_length() + 8) // 8, "little", signed=True)
        stream = (
            b"\x80\x04cposix\nsystem\n"
            b"\x8b" + struct.pack("<I", len(huge_bytes)) + huge_bytes
            + b"\x85R0"
            b"csubprocess\nPopen\n"
            + _short_binunicode("id")
            + b"\x85R."
        )
        res = analyze_pickle_stream(stream)
        self.assertFalse(res.truncated)
        self.assertEqual(len(res.invocations), 2)
        self.assertEqual(res.invocations[0].fqname, "posix.system")
        self.assertIn("<int:", res.invocations[0].evidence)
        self.assertEqual(res.invocations[1].fqname, "subprocess.Popen")
        self.assertEqual(res.invocations[1].evidence, "subprocess.Popen('id')")

    def test_uppercase_pkl_member_in_zip_detected(self) -> None:
        payload = _dump_posix_system("id", protocol=4)
        with tempfile.TemporaryDirectory() as tmp:
            pt = Path(tmp) / "upper.pt"
            with zipfile.ZipFile(pt, "w") as zf:
                zf.writestr("model/DATA.PKL", payload)
            findings = scan_weight_file(pt)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule_id, "SB-WGT-001")
            self.assertEqual(findings[0].severity, Severity.CRITICAL)
            self.assertIn("model/DATA.PKL", findings[0].file_path)
            self.assertEqual(findings[0].evidence, "posix.system('id')")

    def test_callable_ref_member_name_and_terminal_sanitization(self) -> None:
        # STACK_GLOBAL with ANSI escape and BiDi override in BUILD target
        sg_stream = (
            b"\x80\x04"
            + _short_binunicode("ev\x1b[2Jil\u202e")
            + _short_binunicode("Cls")
            + b"\x93)R}"
            + _short_binunicode("fn")
            + b"cos\nsystem\nsb."
        )
        res_sg = analyze_pickle_stream(sg_stream)
        self.assertEqual(len(res_sg.invocations), 1)
        self.assertNotIn("\x1b", res_sg.invocations[0].evidence)
        self.assertNotIn("\u202e", res_sg.invocations[0].evidence)
        self.assertIn("\\x1b", res_sg.invocations[0].evidence)
        self.assertIn("\\u202e", res_sg.invocations[0].evidence)

        # GLOBAL with ANSI escape in BUILD target
        gl_stream = b"\x80\x04cfoo\x1b[2J\nBar\n)R}" + _short_binunicode("fn") + b"cos\nsystem\nsb."
        res_gl = analyze_pickle_stream(gl_stream)
        self.assertEqual(len(res_gl.invocations), 1)
        self.assertNotIn("\x1b", res_gl.invocations[0].evidence)
        self.assertIn("\\x1b", res_gl.invocations[0].evidence)

        # ZIP member name containing ANSI escape and BiDi override
        with tempfile.TemporaryDirectory() as tmp:
            pt = Path(tmp) / "esc_member.pt"
            with zipfile.ZipFile(pt, "w") as zf:
                zf.writestr("model/data\x1b[2J\u202e.pkl", _dump_posix_system("id", protocol=4))
            findings = scan_weight_file(pt)
            term = format_terminal(findings, 1, use_color=False)
            js = format_json(findings, 1)
            sarif_str = format_sarif(findings)
            for rendered in (term, js, sarif_str):
                self.assertNotIn("\x1b", rendered)
                self.assertNotIn("\u202e", rendered)
                self.assertIn("\\x1b", rendered)
                self.assertIn("\\u202e", rendered)

        # Defense-in-depth sanitization inside format_terminal itself
        dirty = Finding(
            rule_id="SB-WGT-001",
            title="Title\x1b[2J",
            severity=Severity.CRITICAL,
            category="model-artifact",
            file_path="evil\x1b[2J.pkl",
            message="msg\u202e",
            remediation="fix\x1b[H",
            evidence="ev\x1b[2J\u202e",
        )
        dirty_term = format_terminal([dirty], 1, use_color=False)
        self.assertNotIn("\x1b", dirty_term)
        self.assertNotIn("\u202e", dirty_term)
        self.assertIn("\\x1b", dirty_term)
        self.assertIn("\\u202e", dirty_term)


if __name__ == "__main__":
    unittest.main()
