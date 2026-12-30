"""Pure-stdlib symbolic Pickle bytecode VM for static call-site extraction.

Parses Pickle protocols 0–5 using ``pickletools.genops()`` without executing
any code, importing untrusted modules, or calling ``pickle.load(s)``.
"""

from __future__ import annotations

import pickletools
from dataclasses import dataclass
from typing import Literal, TypeAlias

MAX_STACK_DEPTH = 4096
MAX_MEMO_SIZE = 65536
MAX_OPCODES = 5_000_000
MAX_STRING_LEN = 1024
MAX_BYTES_INLINE = 256
BYTES_PREVIEW_LEN = 64
MAX_CONTAINER_ITEMS = 64
MAX_ARG_STR_LEN = 120
MAX_CALL_STR_LEN = 200
MAX_FORMAT_NODES = 128
MAX_INT_DISPLAY_BITS = 1024

DANGEROUS_CALLABLES: frozenset[str] = frozenset(
    {
        "posix.system",
        "posix.popen",
        "posix.execv",
        "posix.execve",
        "posix.execvp",
        "nt.system",
        "nt.popen",
        "os.system",
        "os.popen",
        "os.execv",
        "os.execve",
        "os.execvp",
        "os.spawnl",
        "os.spawnle",
        "subprocess.Popen",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.run",
        "builtins.eval",
        "builtins.exec",
        "builtins.__import__",
        "builtins.compile",
        "__builtin__.eval",
        "__builtin__.exec",
        "__builtin__.__import__",
        "__builtin__.compile",
        "webbrowser.open",
        "runpy.run_module",
        "runpy.run_path",
        "importlib.import_module",
    }
)

INDIRECTION_CALLABLES: frozenset[str] = frozenset(
    {
        "builtins.getattr",
        "__builtin__.getattr",
        "operator.attrgetter",
        "operator.methodcaller",
    }
)

_DANGEROUS_ATTR_NAMES: frozenset[str] = frozenset(
    {
        "system",
        "popen",
        "execv",
        "execve",
        "execvp",
        "spawnl",
        "spawnle",
        "Popen",
        "call",
        "check_call",
        "check_output",
        "run",
        "eval",
        "exec",
        "__import__",
        "compile",
        "run_module",
        "run_path",
        "import_module",
    }
)

_STRING_OPCODES = frozenset(
    {
        "STRING",
        "BINSTRING",
        "SHORT_BINSTRING",
        "UNICODE",
        "BINUNICODE",
        "SHORT_BINUNICODE",
        "BINUNICODE8",
    }
)

_BYTES_OPCODES = frozenset(
    {
        "BINBYTES",
        "SHORT_BINBYTES",
        "BINBYTES8",
        "BYTEARRAY8",
    }
)

_SCALAR_OPCODES = frozenset(
    {
        "INT",
        "BININT",
        "BININT1",
        "BININT2",
        "LONG",
        "LONG1",
        "LONG4",
        "FLOAT",
        "BINFLOAT",
    }
)

_FIXED_TUPLE_COUNTS: dict[str, int] = {
    "TUPLE1": 1,
    "TUPLE2": 2,
    "TUPLE3": 3,
}

_PUT_OPCODES = frozenset({"PUT", "BINPUT", "LONG_BINPUT"})
_GET_OPCODES = frozenset({"GET", "BINGET", "LONG_BINGET"})
_NOOP_OPCODES = frozenset({"PROTO", "FRAME"})


@dataclass(frozen=True)
class Mark:
    """Symbolic Pickle stack MARK marker."""


@dataclass(frozen=True)
class CallableRef:
    """Symbolic reference to a module/attribute callable."""

    module: str
    name: str

    @property
    def fqname(self) -> str:
        if self.module and self.name:
            return f"{self.module}.{self.name}"
        return self.module or self.name


@dataclass(frozen=True)
class LiteralVal:
    """Symbolic primitive literal value."""

    value: str | int | float | bool | None
    truncated: bool = False


@dataclass(frozen=True)
class BytesSummary:
    """Bounded summary for binary payloads so multi-MB tensors stay off the stack."""

    preview: bytes
    length: int


@dataclass(frozen=True)
class SeqVal:
    """Symbolic tuple or list container."""

    kind: Literal["tuple", "list"]
    items: tuple[SymVal, ...]


@dataclass(frozen=True)
class DictVal:
    """Symbolic dictionary container."""

    entries: tuple[tuple[SymVal, SymVal], ...]


@dataclass(frozen=True)
class SetVal:
    """Symbolic set or frozenset container."""

    items: tuple[SymVal, ...]


@dataclass(frozen=True)
class CallExpr:
    """Symbolic invocation produced by REDUCE, INST, OBJ, NEWOBJ*, or BUILD."""

    target: SymVal
    args: tuple[SymVal, ...]
    kwargs: tuple[tuple[SymVal, SymVal], ...] = ()
    opcode: str = "REDUCE"
    offset: int = 0


@dataclass(frozen=True)
class UnknownVal:
    """Placeholder for unsupported or underflowed stack values."""

    opcode: str


SymVal: TypeAlias = Mark | CallableRef | LiteralVal | BytesSummary | SeqVal | DictVal | SetVal | CallExpr | UnknownVal


@dataclass(frozen=True)
class DangerousInvocation:
    """A reconstructed dangerous call site found in a Pickle stream."""

    fqname: str
    evidence: str
    opcode: str
    offset: int


@dataclass(frozen=True)
class PickleAnalysisResult:
    """Static analysis summary returned by ``analyze_pickle_stream()``."""

    invocations: list[DangerousInvocation]
    uninvoked_globals: list[CallableRef]
    truncated: bool
    parse_error: str | None


def _parse_global_arg(arg: object) -> CallableRef:
    text = str(arg) if arg is not None else ""
    parts = text.split(None, 1)
    if len(parts) == 2:
        return CallableRef(module=parts[0], name=parts[1])
    if len(parts) == 1:
        return CallableRef(module=parts[0], name="")
    return CallableRef(module="", name="")


def _sym_to_name(val: SymVal) -> str:
    if isinstance(val, LiteralVal) and isinstance(val.value, str):
        return val.value
    if isinstance(val, CallableRef):
        return val.fqname
    if isinstance(val, BytesSummary):
        return val.preview.decode("utf-8", errors="replace")
    return ""


def _truncate_text(text: str, max_len: int) -> str:
    if len(text) <= max_len:
        return text
    if max_len <= 3:
        return text[:max_len]
    return text[: max_len - 3] + "..."


def _format_bytes_summary(val: BytesSummary) -> str:
    if val.length <= BYTES_PREVIEW_LEN and all(32 <= b < 127 or b in (9, 10, 13) for b in val.preview):
        return repr(val.preview)
    return f"<bytes: {val.length} bytes>"


def sanitize_text(text: str) -> str:
    """Escape control, ANSI, BiDi, and non-printable-ASCII characters."""
    if text.isascii() and text.isprintable():
        return text
    out: list[str] = []
    for ch in text:
        code = ord(ch)
        if 0x20 <= code <= 0x7E:
            out.append(ch)
        elif ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code <= 0xFF:
            out.append(f"\\x{code:02x}")
        elif code <= 0xFFFF:
            out.append(f"\\u{code:04x}")
        else:
            out.append(f"\\U{code:08x}")
    return "".join(out)


@dataclass
class _FormatBudget:
    max_nodes: int = MAX_FORMAT_NODES
    max_chars: int = MAX_CALL_STR_LEN
    nodes: int = 0

    def consume(self) -> bool:
        if self.nodes >= self.max_nodes:
            return False
        self.nodes += 1
        return True


def _format_literal(val: LiteralVal) -> str:
    if isinstance(val.value, str):
        rendered = ascii(val.value)
        if val.truncated and len(rendered) >= 2:
            return rendered[:-1] + "..." + rendered[-1]
        return rendered
    if isinstance(val.value, int) and not isinstance(val.value, bool):
        bits = abs(val.value).bit_length()
        if bits > MAX_INT_DISPLAY_BITS:
            return f"<int: {bits} bits>"
        try:
            return repr(val.value)
        except ValueError:
            return f"<int: {bits} bits>"
    return repr(val.value)


def _format_sym(val: SymVal, *, depth: int = 0, budget: _FormatBudget | None = None) -> str:
    if budget is None:
        budget = _FormatBudget()
    if depth > 8 or not budget.consume():
        return "..."
    if isinstance(val, CallableRef):
        return sanitize_text(val.fqname) or "<callable>"
    if isinstance(val, LiteralVal):
        return _format_literal(val)
    if isinstance(val, BytesSummary):
        return _format_bytes_summary(val)
    if isinstance(val, SeqVal):
        parts: list[str] = []
        cur_len = 0
        for item in val.items:
            if cur_len >= MAX_ARG_STR_LEN or budget.nodes >= budget.max_nodes:
                parts.append("...")
                break
            rendered = _truncate_text(_format_sym(item, depth=depth + 1, budget=budget), MAX_ARG_STR_LEN)
            parts.append(rendered)
            cur_len += len(rendered) + 2
        inner = ", ".join(parts)
        if val.kind == "tuple":
            if len(val.items) == 1:
                return f"({inner},)"
            return f"({inner})"
        return f"[{inner}]"
    if isinstance(val, SetVal):
        if not val.items:
            return "set()"
        parts = []
        cur_len = 0
        for item in val.items:
            if cur_len >= MAX_ARG_STR_LEN or budget.nodes >= budget.max_nodes:
                parts.append("...")
                break
            rendered = _truncate_text(_format_sym(item, depth=depth + 1, budget=budget), MAX_ARG_STR_LEN)
            parts.append(rendered)
            cur_len += len(rendered) + 2
        return "{" + ", ".join(parts) + "}"
    if isinstance(val, DictVal):
        pairs: list[str] = []
        cur_len = 0
        for k, v in val.entries:
            if cur_len >= MAX_ARG_STR_LEN or budget.nodes >= budget.max_nodes:
                pairs.append("...")
                break
            k_str = _truncate_text(_format_sym(k, depth=depth + 1, budget=budget), MAX_ARG_STR_LEN)
            v_str = _truncate_text(_format_sym(v, depth=depth + 1, budget=budget), MAX_ARG_STR_LEN)
            pair = f"{k_str}: {v_str}"
            pairs.append(pair)
            cur_len += len(pair) + 2
        return "{" + ", ".join(pairs) + "}"
    if isinstance(val, CallExpr):
        return _format_call_unbounded(val, depth=depth + 1, budget=budget)
    if isinstance(val, UnknownVal):
        return f"<{sanitize_text(val.opcode)}>"
    return "<MARK>"


def _format_call_unbounded(expr: CallExpr, *, depth: int = 0, budget: _FormatBudget | None = None) -> str:
    if budget is None:
        budget = _FormatBudget()
    if depth > 8 or not budget.consume():
        return "..."
    target_str = _format_sym(expr.target, depth=depth, budget=budget)
    parts: list[str] = []
    cur_len = len(target_str) + 2
    for arg in expr.args:
        if cur_len > budget.max_chars or budget.nodes >= budget.max_nodes:
            parts.append("...")
            break
        rendered = _truncate_text(_format_sym(arg, depth=depth, budget=budget), MAX_ARG_STR_LEN)
        parts.append(rendered)
        cur_len += len(rendered) + 2
    for key, val in expr.kwargs:
        if cur_len > budget.max_chars or budget.nodes >= budget.max_nodes:
            parts.append("...")
            break
        if isinstance(key, LiteralVal) and isinstance(key.value, str) and key.value.isidentifier():
            kw_str = f"{key.value}={_truncate_text(_format_sym(val, depth=depth, budget=budget), MAX_ARG_STR_LEN)}"
        else:
            kw_str = (
                f"{_truncate_text(_format_sym(key, depth=depth, budget=budget), MAX_ARG_STR_LEN)}: "
                f"{_truncate_text(_format_sym(val, depth=depth, budget=budget), MAX_ARG_STR_LEN)}"
            )
        parts.append(kw_str)
        cur_len += len(kw_str) + 2
    return f"{target_str}({', '.join(parts)})"


def format_call_expr(expr: CallExpr, max_len: int = MAX_CALL_STR_LEN) -> str:
    """Render a symbolic ``CallExpr`` into a sanitized, bounded string."""
    budget = _FormatBudget(max_nodes=MAX_FORMAT_NODES, max_chars=max(max_len, MAX_ARG_STR_LEN))
    rendered = _format_call_unbounded(expr, depth=0, budget=budget)
    return _truncate_text(rendered, max_len)


def _extract_module_name(val: SymVal) -> str | None:
    if isinstance(val, CallableRef):
        return val.fqname or None
    if isinstance(val, LiteralVal) and isinstance(val.value, str):
        return val.value or None
    if (
        isinstance(val, CallExpr)
        and isinstance(val.target, CallableRef)
        and val.target.fqname in ("builtins.__import__", "__builtin__.__import__", "importlib.import_module")
        and val.args
        and isinstance(val.args[0], LiteralVal)
        and isinstance(val.args[0].value, str)
    ):
        return val.args[0].value or None
    return None


def _resolve_indirection_target(expr: CallExpr) -> str | None:
    if not isinstance(expr.target, CallableRef):
        return None
    fq = expr.target.fqname
    if fq in ("builtins.getattr", "__builtin__.getattr") and len(expr.args) >= 2:
        attr_val = expr.args[1]
        if isinstance(attr_val, LiteralVal) and isinstance(attr_val.value, str):
            base = _extract_module_name(expr.args[0])
            if base:
                candidate = f"{base}.{attr_val.value}"
                if candidate in DANGEROUS_CALLABLES:
                    return candidate
            if attr_val.value in _DANGEROUS_ATTR_NAMES:
                return fq
    if fq in ("operator.attrgetter", "operator.methodcaller") and expr.args:
        attr_val = expr.args[0]
        if isinstance(attr_val, LiteralVal) and isinstance(attr_val.value, str):
            leaf = attr_val.value.rsplit(".", 1)[-1]
            if leaf in _DANGEROUS_ATTR_NAMES:
                return fq
    return None


def _find_dangerous_fqname(expr: CallExpr, *, visited: set[int] | None = None) -> str | None:
    if visited is None:
        visited = set()
    cur: SymVal = expr
    while isinstance(cur, CallExpr):
        node_id = id(cur)
        if node_id in visited:
            return None
        visited.add(node_id)
        target = cur.target
        if isinstance(target, CallableRef):
            if target.fqname in DANGEROUS_CALLABLES:
                return target.fqname
            return _resolve_indirection_target(cur)
        cur = target
    return None


def _find_dangerous_in_value(val: SymVal, *, visited: set[int] | None = None) -> str | None:
    if visited is None:
        visited = set()
    target_visited: set[int] = set()
    worklist: list[SymVal] = [val]
    while worklist:
        cur = worklist.pop()
        node_id = id(cur)
        if node_id in visited:
            continue
        visited.add(node_id)
        if isinstance(cur, CallableRef):
            if cur.fqname in DANGEROUS_CALLABLES:
                return cur.fqname
        elif isinstance(cur, CallExpr):
            hit = _find_dangerous_fqname(cur, visited=target_visited)
            if hit:
                return hit
            worklist.extend(cur.args)
            for k, v in cur.kwargs:
                worklist.append(k)
                worklist.append(v)
        elif isinstance(cur, (SeqVal, SetVal)):
            worklist.extend(cur.items)
        elif isinstance(cur, DictVal):
            for k, v in cur.entries:
                worklist.append(k)
                worklist.append(v)
    return None


def _collect_dangerous_refs(val: SymVal, out: set[str], *, visited: set[int] | None = None) -> None:
    if visited is None:
        visited = set()
    worklist: list[SymVal] = [val]
    while worklist:
        cur = worklist.pop()
        node_id = id(cur)
        if node_id in visited:
            continue
        visited.add(node_id)
        if isinstance(cur, CallableRef):
            if cur.fqname in DANGEROUS_CALLABLES:
                out.add(cur.fqname)
        elif isinstance(cur, CallExpr):
            worklist.append(cur.target)
            worklist.extend(cur.args)
            for k, v in cur.kwargs:
                worklist.append(k)
                worklist.append(v)
        elif isinstance(cur, (SeqVal, SetVal)):
            worklist.extend(cur.items)
        elif isinstance(cur, DictVal):
            for k, v in cur.entries:
                worklist.append(k)
                worklist.append(v)


def _pop_to_mark(stack: list[SymVal]) -> list[SymVal]:
    items: list[SymVal] = []
    while stack:
        top = stack.pop()
        if isinstance(top, Mark):
            items.reverse()
            return items
        items.append(top)
    items.reverse()
    return items


def _push(stack: list[SymVal], val: SymVal, max_stack_depth: int) -> None:
    if len(stack) >= max_stack_depth:
        raise OverflowError(f"stack depth limit exceeded ({max_stack_depth})")
    stack.append(val)


def _record_invocation(
    expr: CallExpr,
    fqname: str,
    active_entries: list[tuple[CallExpr, DangerousInvocation]],
    invoked_fqnames: set[str],
) -> None:
    # Format evidence before mutating invoked_fqnames so a formatting failure can never hide a finding.
    evidence = format_call_expr(expr, max_len=MAX_CALL_STR_LEN)
    invoked_fqnames.add(fqname)
    _collect_dangerous_refs(expr.target, invoked_fqnames)
    if expr.opcode == "BUILD":
        for arg in expr.args:
            _collect_dangerous_refs(arg, invoked_fqnames)

    invocation = DangerousInvocation(
        fqname=fqname,
        evidence=evidence,
        opcode=expr.opcode,
        offset=expr.offset,
    )

    # If this call wraps an earlier CallExpr (e.g. getattr(posix, 'system')('id')),
    # replace the inner pending invocation so only the full outer call site is emitted.
    if isinstance(expr.target, CallExpr):
        for idx, (prev_expr, _) in enumerate(active_entries):
            if prev_expr is expr.target:
                active_entries[idx] = (expr, invocation)
                return

    active_entries.append((expr, invocation))


def _dedup_invocations(entries: list[tuple[CallExpr, DangerousInvocation]]) -> list[DangerousInvocation]:
    seen: set[tuple[str, str]] = set()
    result: list[DangerousInvocation] = []
    for _, inv in entries:
        key = (inv.fqname, inv.evidence)
        if key not in seen:
            seen.add(key)
            result.append(inv)
    return result


def analyze_pickle_stream(
    data: bytes,
    *,
    max_stack_depth: int = MAX_STACK_DEPTH,
    max_memo_size: int = MAX_MEMO_SIZE,
    max_opcodes: int = MAX_OPCODES,
) -> PickleAnalysisResult:
    """Statically simulate a Pickle bytecode stream without executing it."""
    stack: list[SymVal] = []
    memo: dict[int | str, SymVal] = {}
    seen_callables: dict[str, CallableRef] = {}
    invoked_fqnames: set[str] = set()
    active_entries: list[tuple[CallExpr, DangerousInvocation]] = []
    truncated = False
    parse_error: str | None = None
    saw_stop = False
    opcode_count = 0

    def _track_callable(ref: CallableRef) -> None:
        fq = ref.fqname
        if fq in DANGEROUS_CALLABLES and fq not in seen_callables:
            seen_callables[fq] = ref

    def _memo_set(key: int | str, val: SymVal) -> None:
        if key not in memo and len(memo) >= max_memo_size:
            raise OverflowError(f"memo size limit exceeded ({max_memo_size})")
        memo[key] = val

    def _handle_call(expr: CallExpr) -> None:
        hit = _find_dangerous_fqname(expr)
        if hit:
            _record_invocation(expr, hit, active_entries, invoked_fqnames)

    try:
        for opcode_info, arg, pos in pickletools.genops(data):
            opcode_count += 1
            if opcode_count > max_opcodes:
                truncated = True
                parse_error = f"opcode limit exceeded ({max_opcodes})"
                break

            op = opcode_info.name
            offset = pos if pos is not None else 0

            if op == "STOP":
                saw_stop = True
                break
            if op in _NOOP_OPCODES:
                continue

            # Callables
            if op == "GLOBAL":
                ref = _parse_global_arg(arg)
                _track_callable(ref)
                _push(stack, ref, max_stack_depth)
            elif op == "STACK_GLOBAL":
                name_val = stack.pop()
                mod_val = stack.pop()
                ref = CallableRef(module=_sym_to_name(mod_val), name=_sym_to_name(name_val))
                _track_callable(ref)
                _push(stack, ref, max_stack_depth)
            elif op == "INST":
                args = tuple(_pop_to_mark(stack))
                ref = _parse_global_arg(arg)
                _track_callable(ref)
                expr = CallExpr(target=ref, args=args, opcode="INST", offset=offset)
                _handle_call(expr)
                _push(stack, expr, max_stack_depth)
            elif op in ("EXT1", "EXT2", "EXT4"):
                ref = CallableRef(module="copyreg.ext", name=str(arg))
                _push(stack, ref, max_stack_depth)

            # Literals & bytes
            elif op in _STRING_OPCODES:
                text = str(arg) if arg is not None else ""
                if len(text) > MAX_STRING_LEN:
                    val = LiteralVal(text[:MAX_STRING_LEN], truncated=True)
                else:
                    val = LiteralVal(text)
                _push(stack, val, max_stack_depth)
            elif op in _BYTES_OPCODES:
                raw = bytes(arg) if arg is not None else b""
                summary = BytesSummary(preview=raw[:BYTES_PREVIEW_LEN], length=len(raw))
                _push(stack, summary, max_stack_depth)
            elif op == "NONE":
                _push(stack, LiteralVal(None), max_stack_depth)
            elif op == "NEWTRUE":
                _push(stack, LiteralVal(True), max_stack_depth)
            elif op == "NEWFALSE":
                _push(stack, LiteralVal(False), max_stack_depth)
            elif op in _SCALAR_OPCODES:
                scalar: str | int | float | bool | None
                if isinstance(arg, (int, float, bool)) or arg is None:
                    scalar = arg
                else:
                    scalar = str(arg)
                _push(stack, LiteralVal(scalar), max_stack_depth)

            # Containers
            elif op == "MARK":
                _push(stack, Mark(), max_stack_depth)
            elif op == "EMPTY_TUPLE":
                _push(stack, SeqVal("tuple", ()), max_stack_depth)
            elif op == "TUPLE":
                items = _pop_to_mark(stack)[:MAX_CONTAINER_ITEMS]
                _push(stack, SeqVal("tuple", tuple(items)), max_stack_depth)
            elif op in _FIXED_TUPLE_COUNTS:
                count = _FIXED_TUPLE_COUNTS[op]
                collected: list[SymVal] = []
                for _ in range(count):
                    collected.append(stack.pop())
                collected.reverse()
                _push(stack, SeqVal("tuple", tuple(collected)), max_stack_depth)
            elif op == "EMPTY_LIST":
                _push(stack, SeqVal("list", ()), max_stack_depth)
            elif op == "LIST":
                items = _pop_to_mark(stack)[:MAX_CONTAINER_ITEMS]
                _push(stack, SeqVal("list", tuple(items)), max_stack_depth)
            elif op == "APPEND":
                item = stack.pop()
                if stack and isinstance(stack[-1], SeqVal) and stack[-1].kind == "list":
                    lst = stack[-1]
                    if len(lst.items) < MAX_CONTAINER_ITEMS:
                        stack[-1] = SeqVal("list", lst.items + (item,))
            elif op == "APPENDS":
                new_items = _pop_to_mark(stack)
                if stack and isinstance(stack[-1], SeqVal) and stack[-1].kind == "list":
                    lst = stack[-1]
                    remaining = MAX_CONTAINER_ITEMS - len(lst.items)
                    if remaining > 0:
                        stack[-1] = SeqVal("list", lst.items + tuple(new_items[:remaining]))
            elif op == "EMPTY_DICT":
                _push(stack, DictVal(()), max_stack_depth)
            elif op == "DICT":
                items = _pop_to_mark(stack)
                entries: list[tuple[SymVal, SymVal]] = []
                for i in range(0, len(items) - 1, 2):
                    if len(entries) >= MAX_CONTAINER_ITEMS:
                        break
                    entries.append((items[i], items[i + 1]))
                _push(stack, DictVal(tuple(entries)), max_stack_depth)
            elif op == "SETITEM":
                val = stack.pop()
                key = stack.pop()
                if stack and isinstance(stack[-1], DictVal):
                    dct = stack[-1]
                    if len(dct.entries) < MAX_CONTAINER_ITEMS:
                        stack[-1] = DictVal(dct.entries + ((key, val),))
            elif op == "SETITEMS":
                items = _pop_to_mark(stack)
                if stack and isinstance(stack[-1], DictVal):
                    dct = stack[-1]
                    remaining = MAX_CONTAINER_ITEMS - len(dct.entries)
                    new_entries: list[tuple[SymVal, SymVal]] = []
                    for i in range(0, len(items) - 1, 2):
                        if len(new_entries) >= remaining:
                            break
                        new_entries.append((items[i], items[i + 1]))
                    if new_entries:
                        stack[-1] = DictVal(dct.entries + tuple(new_entries))
            elif op == "EMPTY_SET":
                _push(stack, SetVal(()), max_stack_depth)
            elif op == "ADDITEMS":
                new_items = _pop_to_mark(stack)
                if stack and isinstance(stack[-1], SetVal):
                    s = stack[-1]
                    remaining = MAX_CONTAINER_ITEMS - len(s.items)
                    if remaining > 0:
                        stack[-1] = SetVal(s.items + tuple(new_items[:remaining]))
            elif op == "FROZENSET":
                items = _pop_to_mark(stack)[:MAX_CONTAINER_ITEMS]
                _push(stack, SetVal(tuple(items)), max_stack_depth)
            elif op == "PERSID":
                _push(stack, UnknownVal(op), max_stack_depth)
            elif op == "BINPERSID":
                if stack:
                    stack.pop()
                _push(stack, UnknownVal(op), max_stack_depth)
            elif op == "NEXT_BUFFER":
                _push(stack, UnknownVal(op), max_stack_depth)
            elif op == "READONLY_BUFFER":
                continue

            # Memo table
            elif op in _PUT_OPCODES:
                memo_key: int | str = arg if isinstance(arg, (int, str)) else str(arg)
                _memo_set(memo_key, stack[-1])
            elif op == "MEMOIZE":
                _memo_set(len(memo), stack[-1])
            elif op in _GET_OPCODES:
                memo_key = arg if isinstance(arg, (int, str)) else str(arg)
                _push(stack, memo.get(memo_key, UnknownVal(op)), max_stack_depth)

            # Invocations
            elif op == "REDUCE":
                args_val = stack.pop()
                func_val = stack.pop()
                call_args = args_val.items if isinstance(args_val, SeqVal) else (args_val,)
                expr = CallExpr(target=func_val, args=call_args, opcode="REDUCE", offset=offset)
                _handle_call(expr)
                _push(stack, expr, max_stack_depth)
            elif op == "OBJ":
                items = _pop_to_mark(stack)
                if items:
                    expr = CallExpr(target=items[0], args=tuple(items[1:]), opcode="OBJ", offset=offset)
                    _handle_call(expr)
                    _push(stack, expr, max_stack_depth)
                else:
                    _push(stack, UnknownVal(op), max_stack_depth)
            elif op == "NEWOBJ":
                args_val = stack.pop()
                cls_val = stack.pop()
                call_args = args_val.items if isinstance(args_val, SeqVal) else (args_val,)
                expr = CallExpr(target=cls_val, args=call_args, opcode="NEWOBJ", offset=offset)
                _handle_call(expr)
                _push(stack, expr, max_stack_depth)
            elif op == "NEWOBJ_EX":
                kwargs_val = stack.pop()
                args_val = stack.pop()
                cls_val = stack.pop()
                call_args = args_val.items if isinstance(args_val, SeqVal) else (args_val,)
                call_kwargs = kwargs_val.entries if isinstance(kwargs_val, DictVal) else ()
                expr = CallExpr(target=cls_val, args=call_args, kwargs=call_kwargs, opcode="NEWOBJ_EX", offset=offset)
                _handle_call(expr)
                _push(stack, expr, max_stack_depth)
            elif op == "BUILD":
                state = stack.pop()
                if stack:
                    inst = stack[-1]
                    inst_hit = (
                        inst.fqname
                        if isinstance(inst, CallableRef) and inst.fqname in DANGEROUS_CALLABLES
                        else _find_dangerous_fqname(inst)
                        if isinstance(inst, CallExpr)
                        else None
                    )
                    state_hit = _find_dangerous_in_value(state)
                    hit = inst_hit or state_hit
                    if hit:
                        expr = CallExpr(target=inst, args=(state,), opcode="BUILD", offset=offset)
                        _record_invocation(expr, hit, active_entries, invoked_fqnames)
                        stack[-1] = expr

            # Stack manipulation
            elif op == "POP":
                if stack:
                    stack.pop()
            elif op == "POP_MARK":
                _pop_to_mark(stack)
            elif op == "DUP":
                if stack:
                    _push(stack, stack[-1], max_stack_depth)

            # Unknown / unhandled opcodes: ignore safely without raising
            else:
                continue

    except (ValueError, EOFError, IndexError, UnicodeDecodeError, OverflowError) as exc:
        truncated = True
        parse_error = sanitize_text(f"{type(exc).__name__}: {exc}")

    if not saw_stop and not truncated:
        truncated = True
        parse_error = "stream ended before STOP opcode"

    invocations = _dedup_invocations(active_entries)
    uninvoked_globals = [
        ref for fq, ref in seen_callables.items() if fq not in invoked_fqnames
    ]
    return PickleAnalysisResult(
        invocations=invocations,
        uninvoked_globals=uninvoked_globals,
        truncated=truncated,
        parse_error=parse_error,
    )
