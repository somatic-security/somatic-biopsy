from __future__ import annotations

import ast
import contextlib
import io
import json
import pickle
import re
import struct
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
from somatic_biopsy.models import Severity
from somatic_biopsy.reporters import (
    _sanitize_terminal_text,
    format_json,
    format_sarif,
    format_terminal,
)
from somatic_biopsy.scanners.pickle_vm import (
    MAX_CONTAINER_ITEMS,
    MAX_STRING_LEN,
    BytesSummary,
    CallableRef,
    CallExpr,
    LiteralVal,
    SetVal,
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
    return (
        b"\x80\x04"
        b"ccollections\nOrderedDict\n"
        b")R}"
        + _short_binunicode("layer.weight")
        + b"ctorch._utils\n_rebuild_tensor_v2\n"
        b"(K\x00K\x04K\x01tRs."
    )


def _capture_cli(argv: list[str]) -> tuple[int, str, str]:
    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with contextlib.redirect_stdout(stdout_buf), contextlib.redirect_stderr(stderr_buf):
        code = cli_main(argv)
    return code, stdout_buf.getvalue(), stderr_buf.getvalue()


class TestPickleVMProtocolsAndOpcodes(unittest.TestCase):
    def test_pickle_vm_uses_no_unsafe_imports_or_exec_calls(self) -> None:
        vm_path = Path(__file__).resolve().parent.parent / "src" / "somatic_biopsy" / "scanners" / "pickle_vm.py"
        source = vm_path.read_text(encoding="utf-8")
        tree = ast.parse(source)

        imported_modules: set[str] = set()
        called_names: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_modules.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_modules.add(node.module)
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    called_names.add(node.func.id)
                elif isinstance(node.func, ast.Attribute):
                    called_names.add(node.func.attr)

        self.assertNotIn("pickle", imported_modules)
        self.assertNotIn("importlib", imported_modules)
        self.assertIn("pickletools", imported_modules)
        for forbidden in ("eval", "exec", "load", "loads", "import_module"):
            self.assertNotIn(forbidden, called_names)

    def test_protocol_1_direct_call(self) -> None:
        data = _dump_posix_system("echo P1", protocol=1)
        result = analyze_pickle_stream(data)
        self.assertFalse(result.truncated)
        self.assertEqual(len(result.invocations), 1)
        self.assertEqual(result.invocations[0].fqname, "posix.system")
        self.assertEqual(result.invocations[0].evidence, "posix.system('echo P1')")

    def test_protocol_0_inst_and_put_get_opcodes(self) -> None:
        inst_stream = b"(S'echo INST'\niposix\nsystem\n."
        res_inst = analyze_pickle_stream(inst_stream)
        self.assertFalse(res_inst.truncated)
        self.assertEqual(len(res_inst.invocations), 1)
        self.assertEqual(res_inst.invocations[0].opcode, "INST")
        self.assertEqual(res_inst.invocations[0].evidence, "posix.system('echo INST')")

        put_get_stream = b"cposix\nsystem\np0\n0g0\n(S'echo GET'\ntR."
        res_pg = analyze_pickle_stream(put_get_stream)
        self.assertFalse(res_pg.truncated)
        self.assertEqual(len(res_pg.invocations), 1)
        self.assertEqual(res_pg.invocations[0].evidence, "posix.system('echo GET')")

    def test_protocol_2_obj_and_long_bin_memo_opcodes(self) -> None:
        obj_stream = b"\x80\x02(cposix\nsystem\nX\x08\x00\x00\x00echo OBJo."
        res_obj = analyze_pickle_stream(obj_stream)
        self.assertFalse(res_obj.truncated)
        self.assertEqual(len(res_obj.invocations), 1)
        self.assertEqual(res_obj.invocations[0].opcode, "OBJ")
        self.assertEqual(res_obj.invocations[0].evidence, "posix.system('echo OBJ')")

        long_memo = b"\x80\x04cposix\nsystem\nr\x01\x00\x00\x000j\x01\x00\x00\x00" + _short_binunicode("hi") + b"\x85R."
        res_lm = analyze_pickle_stream(long_memo)
        self.assertFalse(res_lm.truncated)
        self.assertEqual(len(res_lm.invocations), 1)
        self.assertEqual(res_lm.invocations[0].evidence, "posix.system('hi')")

    def test_newobj_and_newobj_ex_with_ansi_kwargs(self) -> None:
        newobj_stream = b"\x80\x04cbuiltins\neval\n" + _short_binunicode("1+1") + b"\x85\x81."
        res_newobj = analyze_pickle_stream(newobj_stream)
        self.assertFalse(res_newobj.truncated)
        self.assertEqual(len(res_newobj.invocations), 1)
        self.assertEqual(res_newobj.invocations[0].opcode, "NEWOBJ")
        self.assertEqual(res_newobj.invocations[0].evidence, "builtins.eval('1+1')")

        newobj_ex_stream = (
            b"\x80\x04cbuiltins\neval\n"
            + _short_binunicode("1+1")
            + b"\x85}"
            + _short_binunicode("\x1b[2Jbad")
            + _short_binunicode("\x1b[31mval")
            + b"s\x92."
        )
        res_ex = analyze_pickle_stream(newobj_ex_stream)
        self.assertFalse(res_ex.truncated)
        self.assertEqual(len(res_ex.invocations), 1)
        self.assertEqual(res_ex.invocations[0].opcode, "NEWOBJ_EX")
        self.assertNotIn("\x1b", res_ex.invocations[0].evidence)
        self.assertIn("\\x1b", res_ex.invocations[0].evidence)

    def test_ext_and_protocol_5_buffer_opcodes_safe(self) -> None:
        ext_stream = b"\x80\x04\x82\x01\x83\x02\x00\x84\x03\x00\x00\x00."
        res_ext = analyze_pickle_stream(ext_stream)
        self.assertFalse(res_ext.truncated)
        self.assertEqual(res_ext.invocations, [])
        self.assertEqual(res_ext.uninvoked_globals, [])

        p5_buf_stream = b"\x80\x05\x97\x98."
        res_buf = analyze_pickle_stream(p5_buf_stream)
        self.assertFalse(res_buf.truncated)
        self.assertEqual(res_buf.invocations, [])
        self.assertEqual(res_buf.uninvoked_globals, [])

    def test_protocol_5_large_10mb_bytearray8_bounded(self) -> None:
        blob = b"\x00" * (10 * 1024 * 1024)
        data = b"\x80\x05}\x8c\x01t\x96" + struct.pack("<Q", len(blob)) + blob + b"s."
        tracemalloc.start()
        t0 = time.perf_counter()
        result = analyze_pickle_stream(data)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        current_bytes, _ = tracemalloc.get_traced_memory()
        tracemalloc.stop()

        self.assertFalse(result.truncated)
        self.assertEqual(result.invocations, [])
        self.assertEqual(result.uninvoked_globals, [])
        self.assertLess(elapsed_ms, 100.0, f"10MB BYTEARRAY8 took {elapsed_ms:.1f} ms")
        self.assertLess(current_bytes, 1024 * 1024)

    def test_operator_indirection_and_nested_import_getattr(self) -> None:
        attrgetter_stream = (
            b"\x80\x04coperator\nattrgetter\n"
            + _short_binunicode("system")
            + b"\x85Rcposix\n\n\x85R"
            + _short_binunicode("whoami")
            + b"\x85R."
        )
        res_ag = analyze_pickle_stream(attrgetter_stream)
        self.assertFalse(res_ag.truncated)
        self.assertEqual(len(res_ag.invocations), 1)
        self.assertEqual(res_ag.invocations[0].fqname, "operator.attrgetter")
        self.assertEqual(res_ag.invocations[0].evidence, "operator.attrgetter('system')(posix)('whoami')")

        methodcaller_stream = (
            b"\x80\x04coperator\nmethodcaller\n"
            + _short_binunicode("system")
            + _short_binunicode("whoami")
            + b"\x86Rcposix\n\n\x85R."
        )
        res_mc = analyze_pickle_stream(methodcaller_stream)
        self.assertFalse(res_mc.truncated)
        self.assertEqual(len(res_mc.invocations), 1)
        self.assertEqual(res_mc.invocations[0].fqname, "operator.methodcaller")
        self.assertEqual(res_mc.invocations[0].evidence, "operator.methodcaller('system', 'whoami')(posix)")

        nested_stream = (
            b"\x80\x04cbuiltins\ngetattr\ncbuiltins\n__import__\n"
            + _short_binunicode("os")
            + b"\x85R"
            + _short_binunicode("system")
            + b"\x86R"
            + _short_binunicode("id")
            + b"\x85R."
        )
        res_nested = analyze_pickle_stream(nested_stream)
        self.assertFalse(res_nested.truncated)
        fqnames = [inv.fqname for inv in res_nested.invocations]
        self.assertIn("builtins.__import__", fqnames)
        self.assertIn("os.system", fqnames)
        self.assertTrue(
            any("builtins.getattr(builtins.__import__('os'), 'system')('id')" == inv.evidence for inv in res_nested.invocations)
        )

    def test_stack_global_truncated_and_partial_wrapper_reported(self) -> None:
        sg_trunc = b"\x80\x04" + _short_binunicode("posix") + _short_binunicode("system") + b"\x93"
        res_sg = analyze_pickle_stream(sg_trunc)
        self.assertTrue(res_sg.truncated)
        self.assertEqual(res_sg.invocations, [])
        self.assertEqual(res_sg.uninvoked_globals, [CallableRef("posix", "system")])

        partial_stream = (
            b"\x80\x04cfunctools\npartial\ncposix\nsystem\n"
            + _short_binunicode("id")
            + b"\x86R)R."
        )
        res_part = analyze_pickle_stream(partial_stream)
        self.assertFalse(res_part.truncated)
        self.assertEqual(res_part.uninvoked_globals, [CallableRef("posix", "system")])

    def test_container_string_and_memo_caps(self) -> None:
        # > MAX_CONTAINER_ITEMS list items via APPENDS
        many_items = b"](" + (b"K\x01" * (MAX_CONTAINER_ITEMS + 20)) + b"e."
        res_list = analyze_pickle_stream(b"\x80\x04" + many_items)
        self.assertFalse(res_list.truncated)

        # > MAX_CONTAINER_ITEMS dict entries via SETITEMS
        many_kv = b"}(" + (b"K\x01K\x02" * (MAX_CONTAINER_ITEMS + 20)) + b"u."
        res_dict = analyze_pickle_stream(b"\x80\x04" + many_kv)
        self.assertFalse(res_dict.truncated)

        # > MAX_STRING_LEN string arg truncated cleanly
        long_cmd = "echo " + ("A" * (MAX_STRING_LEN + 200))
        long_str_stream = b"\x80\x04cposix\nsystem\nX" + struct.pack("<I", len(long_cmd)) + long_cmd.encode("ascii") + b"\x85R."
        res_str = analyze_pickle_stream(long_str_stream)
        self.assertFalse(res_str.truncated)
        self.assertEqual(len(res_str.invocations), 1)
        self.assertIn("...", res_str.invocations[0].evidence)
        self.assertLessEqual(len(res_str.invocations[0].evidence), 200)

        # memo cap fails closed and preserves prior seen_callables
        memo_bomb = bytearray(b"\x80\x04cposix\nsystem\n")
        for _ in range(32):
            memo_bomb += b"K\x01\x940"
        memo_bomb += b"."
        res_memo = analyze_pickle_stream(bytes(memo_bomb), max_memo_size=10)
        self.assertTrue(res_memo.truncated)
        self.assertIn("memo size limit", res_memo.parse_error or "")
        self.assertEqual(res_memo.uninvoked_globals, [CallableRef("posix", "system")])

    def test_benign_stack_edge_opcodes(self) -> None:
        # POP_MARK without MARK, DUP on empty stack, missing BINGET, APPENDS on non-list, SETITEMS on non-dict
        streams = [
            b"\x80\x041.",
            b"\x80\x042.",
            b"\x80\x04h\x09.",
            b"\x80\x04K\x01(K\x02e.",
            b"\x80\x04K\x01(K\x02K\x03u.",
            b"\x80\x04cposix\nsystem\n" + _short_binunicode("id") + b"R.",
        ]
        for idx, stream in enumerate(streams):
            with self.subTest(case=idx):
                res = analyze_pickle_stream(stream)
                self.assertFalse(res.truncated)


class TestPickleVMMalformedInputs(unittest.TestCase):
    def test_empty_header_only_and_minimal_stop_streams(self) -> None:
        for data, expect_trunc in (
            (b"", True),
            (b"\x80\x04", True),
            (b"\x80\x04.", False),
            (b".", False),
        ):
            with self.subTest(data=data):
                res = analyze_pickle_stream(data)
                self.assertEqual(res.truncated, expect_trunc)
                self.assertEqual(res.invocations, [])
                self.assertEqual(res.uninvoked_globals, [])

    def test_prefix_truncation_fuzz_preserves_dangerous_global_once_read(self) -> None:
        payload = _dump_posix_system("echo PWNED", protocol=4)
        # Protocol 4 emits STACK_GLOBAL (\x93) once module & name strings are pushed
        global_end = payload.index(b"\x93") + 1
        for cut in range(len(payload)):
            with self.subTest(cut=cut):
                res = analyze_pickle_stream(payload[:cut])
                self.assertTrue(res.truncated)
                if cut >= global_end:
                    detected = {inv.fqname for inv in res.invocations} | {ref.fqname for ref in res.uninvoked_globals}
                    self.assertIn("posix.system", detected)

    def test_invalid_opcode_and_underflow_streams_fail_closed(self) -> None:
        bad_streams = [
            b"\x80\x04\x1b",
            b"\x80\x04\x85.",
            b"\x80\x04\x86.",
            b"\x80\x04\x87.",
            b"\x80\x04R.",
            b"\x80\x04\x81.",
            b"\x80\x04\x92.",
            b"\x80\x04\x94.",
            b"\x80\x04q\x00.",
            b"\x80\x04a.",
            b"\x80\x04s.",
            b"\x80\x04\x93.",
            b"\x80\x04cposix  system\n",
        ]
        for stream in bad_streams:
            with self.subTest(stream=stream):
                res = analyze_pickle_stream(stream)
                self.assertTrue(res.truncated)
                self.assertIsNotNone(res.parse_error)
                self.assertNotIn("\x1b", res.parse_error or "")

    def test_multiple_distinct_calls_and_deduplication_order(self) -> None:
        stream = (
            b"\x80\x04cposix\nsystem\n"
            + _short_binunicode("echo FIRST")
            + b"\x85R0"
            b"csubprocess\nPopen\n"
            + _short_binunicode("echo SECOND")
            + b"\x85R0"
            b"cposix\nsystem\n"
            + _short_binunicode("echo FIRST")
            + b"\x85R."
        )
        res = analyze_pickle_stream(stream)
        self.assertFalse(res.truncated)
        self.assertEqual(
            [inv.evidence for inv in res.invocations],
            ["posix.system('echo FIRST')", "subprocess.Popen('echo SECOND')"],
        )
        self.assertLess(res.invocations[0].offset, res.invocations[1].offset)

    def test_deep_nested_call_expr_and_corrupt_zip_safe(self) -> None:
        expr = CallExpr(target=CallableRef("posix", "system"), args=())
        for _ in range(20):
            expr = CallExpr(target=expr, args=(LiteralVal("x"),))
        rendered = format_call_expr(expr, max_len=200)
        self.assertLessEqual(len(rendered), 200)

        with tempfile.TemporaryDirectory() as tmp:
            bad_pt = Path(tmp) / "corrupt.pt"
            bad_pt.write_bytes(b"PK\x03\x04truncated_zip_header")
            self.assertEqual(scan_weight_file(bad_pt), [])


class TestPickleVMUnicodeAndSanitization(unittest.TestCase):
    def test_protocol_0_string_and_unicode_escape_sanitization(self) -> None:
        p0_ansi = b"cposix\nsystem\n(S'\x1b[2Jhello'\ntR."
        res_ansi = analyze_pickle_stream(p0_ansi)
        self.assertFalse(res_ansi.truncated)
        self.assertEqual(len(res_ansi.invocations), 1)
        self.assertNotIn("\x1b", res_ansi.invocations[0].evidence)
        self.assertIn("\\x1b", res_ansi.invocations[0].evidence)

        p0_uni = b"cposix\nsystem\n(V\\u202ehello\ntR."
        res_uni = analyze_pickle_stream(p0_uni)
        self.assertFalse(res_uni.truncated)
        self.assertEqual(len(res_uni.invocations), 1)
        self.assertNotIn("\u202e", res_uni.invocations[0].evidence)
        self.assertIn("\\u202e", res_uni.invocations[0].evidence)

    def test_control_bidi_zwj_and_unicode_tags_sanitized_in_all_formats(self) -> None:
        evil = "cmd\r\n\x00\x1b[31m\u202e\u200d\U000e0001end"
        data = _dump_posix_system(evil, protocol=4)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "unicode_ctrl.pkl"
            p.write_bytes(data)
            findings = scan_weight_file(p)
            self.assertEqual(len(findings), 1)
            ev = findings[0].evidence
            for forbidden in ("\r", "\n", "\x00", "\x1b", "\u202e", "\u200d", "\U000e0001"):
                self.assertNotIn(forbidden, ev)

            term = format_terminal(findings, 1, use_color=False)
            js = format_json(findings, 1)
            sarif_str = format_sarif(findings)
            for out in (term, js, sarif_str):
                for forbidden in ("\x00", "\x1b", "\u202e", "\u200d", "\U000e0001"):
                    self.assertNotIn(forbidden, out)

    def test_invalid_utf8_preserves_uninvoked_dangerous_global(self) -> None:
        bad_utf8 = b"\x80\x04cposix\nsystem\n\x8c\x02\xff\xfe\x85R."
        res = analyze_pickle_stream(bad_utf8)
        self.assertTrue(res.truncated)
        self.assertIn("UnicodeDecodeError", res.parse_error or "")
        self.assertEqual(res.uninvoked_globals, [CallableRef("posix", "system")])

    def test_format_call_expr_edge_cases(self) -> None:
        expr = CallExpr(
            target=CallableRef("posix", "system"),
            args=(BytesSummary(b"hi\r\nthere", 9), BytesSummary(b"\xff\xfe", 2)),
        )
        self.assertEqual(
            format_call_expr(expr),
            "posix.system(b'hi\\r\\nthere', <bytes: 2 bytes>)",
        )
        self.assertEqual(len(format_call_expr(expr, max_len=3)), 3)


class TestPickleWeightsSarifAndCLI(unittest.TestCase):
    def test_version_and_zero_dependencies_contract(self) -> None:
        pyproject_path = Path(__file__).resolve().parent.parent / "pyproject.toml"
        text = pyproject_path.read_text(encoding="utf-8")
        ver_match = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
        self.assertIsNotNone(ver_match)
        self.assertEqual(ver_match.group(1), "0.2.1")
        self.assertEqual(__version__, "0.2.1")
        deps_match = re.search(r"^dependencies\s*=\s*\[\s*\]", text, re.MULTILINE)
        self.assertIsNotNone(deps_match)

    def test_clean_pytorch_archive_exit_codes_and_findings(self) -> None:
        clean_bytes = _clean_pytorch_like_pickle()
        with tempfile.TemporaryDirectory() as tmp:
            pt = Path(tmp) / "clean.pt"
            with zipfile.ZipFile(pt, "w") as zf:
                zf.writestr("model/data.pkl", clean_bytes)
            findings = scan_weight_file(pt)
            self.assertEqual([f for f in findings if f.rule_id == "SB-WGT-001"], [])
            self.assertEqual([f for f in findings if f.severity >= Severity.HIGH], [])
            self.assertTrue(all(f.rule_id == "SB-WGT-002" and f.severity == Severity.MEDIUM for f in findings))

            code_high, _, _ = _capture_cli(["scan", str(pt), "--no-color"])
            self.assertEqual(code_high, 0)
            code_med, _, _ = _capture_cli(["scan", str(pt), "--fail-on", "medium", "--no-color"])
            self.assertEqual(code_med, 1)

    def test_truncated_zip_member_emits_high_sb_wgt_002_and_exit_codes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pt = Path(tmp) / "trunc.pt"
            with zipfile.ZipFile(pt, "w") as zf:
                zf.writestr("model/data.pkl", b"\x80\x04}\x8c\x10abc")
            findings = scan_weight_file(pt)
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].rule_id, "SB-WGT-002")
            self.assertEqual(findings[0].severity, Severity.HIGH)
            self.assertIn("!model/data.pkl", findings[0].file_path)
            self.assertTrue(findings[0].message.startswith("model/data.pkl:"))

            code_high, _, _ = _capture_cli(["scan", str(pt), "--no-color"])
            self.assertEqual(code_high, 1)
            code_crit, _, _ = _capture_cli(["scan", str(pt), "--fail-on", "critical", "--no-color"])
            self.assertEqual(code_crit, 0)

    def test_sarif_json_and_terminal_outputs_for_pickle_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            evil_pt = d / "evil.pt"
            with zipfile.ZipFile(evil_pt, "w") as zf:
                zf.writestr("model/data.pkl", _dump_posix_system("echo PWNED", protocol=4))
            trunc_pkl = d / "trunc_before.pkl"
            trunc_pkl.write_bytes(b"\x80\x04cposix\nsystem\n")
            trunc_benign = d / "trunc_benign.pkl"
            trunc_benign.write_bytes(b"\x80\x04}\x8c\x10abc")
            benign_pkl = d / "benign.pkl"
            benign_pkl.write_bytes(pickle.dumps({"a": 1}, protocol=4))
            clean_pt = d / "clean.pt"
            with zipfile.ZipFile(clean_pt, "w") as zf:
                zf.writestr("model/data.pkl", _clean_pytorch_like_pickle())
            (d / "safe.safetensors").write_bytes(b"safe")

            code_sarif, sarif_out, _ = _capture_cli(["scan", str(d), "--format", "sarif"])
            self.assertEqual(code_sarif, 1)
            sarif = json.loads(sarif_out)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(sarif["$schema"], "https://json.schemastore.org/sarif-2.1.0.json")
            run = sarif["runs"][0]
            self.assertEqual(run["tool"]["driver"]["version"], "0.2.1")
            results = run["results"]
            by_rule = {r["ruleId"] for r in results}
            self.assertEqual(by_rule, {"SB-WGT-001", "SB-WGT-002"})
            rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
            self.assertEqual(rule_ids, by_rule)

            evil_res = next(r for r in results if r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith("!model/data.pkl") and r["ruleId"] == "SB-WGT-001")
            self.assertEqual(evil_res["level"], "error")
            self.assertEqual(evil_res["properties"]["evidence"], "posix.system('echo PWNED')")
            self.assertIn("posix.system('echo PWNED')", evil_res["message"]["text"])
            self.assertGreaterEqual(evil_res["locations"][0]["physicalLocation"]["region"]["startLine"], 1)

            trunc_res = next(r for r in results if r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"].endswith("trunc_before.pkl"))
            self.assertEqual(
                trunc_res["properties"]["evidence"],
                "posix.system (referenced; stream truncated before invocation)",
            )

            code_json, json_out, _ = _capture_cli(["scan", str(evil_pt), "--format", "json", "--fail-on", "none"])
            self.assertEqual(code_json, 0)
            payload = json.loads(json_out)
            self.assertEqual(payload["tool"], "somatic-biopsy")
            self.assertEqual(payload["version"], "0.2.1")
            self.assertEqual(payload["finding_count"], 1)
            self.assertEqual(payload["findings"][0]["evidence"], "posix.system('echo PWNED')")

            code_term, term_out, _ = _capture_cli(["scan", str(evil_pt), "--no-color", "--fail-on", "critical"])
            self.assertEqual(code_term, 1)
            self.assertNotIn("\x1b", term_out)
            self.assertIn("Somatic Biopsy v0.2.1", term_out)
            self.assertIn("Evidence : posix.system('echo PWNED')", term_out)
            self.assertIn("Mapping  : LLM03:2025 Supply Chain", term_out)

    def test_frame_truncation_setval_and_c1_cf_sanitization(self) -> None:
        # Truncated FRAME header/body preserves uninvoked global and flags truncation
        frame_trunc = b"\x80\x04\x95\xff\x00\x00\x00\x00\x00\x00\x00cposix\nsystem\n"
        res_frame = analyze_pickle_stream(frame_trunc)
        self.assertTrue(res_frame.truncated)
        self.assertEqual(res_frame.uninvoked_globals, [CallableRef("posix", "system")])

        # SetVal formatting and >MAX_CONTAINER_ITEMS cap
        set_cap = b"\x80\x04\x8f(" + (b"K\x01" * (MAX_CONTAINER_ITEMS + 20)) + b"\x90."
        res_set = analyze_pickle_stream(set_cap)
        self.assertFalse(res_set.truncated)
        self.assertEqual(
            format_call_expr(
                CallExpr(CallableRef("posix", "system"), (SetVal(()), SetVal((LiteralVal(1), LiteralVal("a")))))
            ),
            "posix.system(set(), {1, 'a'})",
        )

        # C1 controls, DEL, and Unicode Cf format chars are escaped in terminal sanitizer
        dirty = "a\x7fb\x85c\x9bd\u200be\u2066f\U000e0001g"
        cleaned = _sanitize_terminal_text(dirty)
        for bad in ("\x7f", "\x85", "\x9b", "\u200b", "\u2066", "\U000e0001"):
            self.assertNotIn(bad, cleaned)
        self.assertEqual(cleaned, "a\\x7fb\\x85c\\x9bd\\u200be\\u2066f\\U000e0001g")


if __name__ == "__main__":
    unittest.main()
