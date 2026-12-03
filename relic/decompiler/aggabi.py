"""Structs passed and returned by value (x86-64 System V).

A struct is passed in registers when it is at most 16 bytes: each eightbyte in the next integer
register (rdi, rsi, ...) or, when all it holds are floats / doubles, the next SSE register (xmm0,
...). Bigger ones, ones with a `long double`, and ones that no longer fit in the registers left
go on the stack, copied whole. A struct result comes back the same way in rax / rdx and xmm0 /
xmm1, or, when it would go in memory, through a pointer the caller passes in rdi (returned in rax).

Only prototypes say a function takes or returns a struct by value: an imported header's, with the
struct imported too (its layout is what is classified). `plan` gives where each C parameter and
the result are, which the pipeline (parameters), the C writer (the function's own signature and
body) and call recovery (its callers) use.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..analysis import Analysis
    from .arch import ArchInfo

_INT_REGS = ("rdi", "rsi", "rdx", "rcx", "r8", "r9")
_SSE_REGS = tuple(f"xmm{n}" for n in range(8))
_FLOATS = ("float", "double")


@dataclass(frozen=True)
class Piece:
    """One part of a struct: a register (an eightbyte) or a stack word, and the field it holds
    (None: several fields share it -- shown as the struct's bytes there)."""
    loc: str | int          # a register, or an offset from the first stack parameter
    off: int                # its offset in the struct
    field: str | None
    bits: int
    float: bool = False
    ctype: str = ""         # the field's C type ("": a plain integer of `bits`)


@dataclass
class Param:
    ctype: str              # C type as the prototype spells it
    pieces: list[Piece] = field(default_factory=list)   # a struct by value: where its parts are
    loc: str | int | None = None                        # a scalar: its register / stack offset
    ref: str | int | None = None    # a struct passed by reference (AArch64 over 16 bytes, Win64 not
                                    # 1/2/4/8): the register, or stack offset, of its address
    lane: int = 0           # a scalar in the high bits of its register (ARM VFP `s3`: d1's bits 32-63)
    hi: str | int | None = None     # a soft-float double's high word (`loc` holds the low one)

    @property
    def is_struct(self) -> bool:
        return bool(self.pieces) or self.ref is not None


@dataclass
class Plan:
    params: list[Param]
    ret: str                            # the result's C type
    ret_pieces: list[Piece] = field(default_factory=list)   # a struct result in registers
    ret_memory: bool = False            # ... through the pointer passed in `ret_ptr`
    ret_ptr: str = "rdi"                # (System V: the first argument; AArch64: x8, an extra one)

    def locs(self) -> list[str | int]:
        """Every register / stack offset a parameter (or the result pointer) arrives in, in C order."""
        out: list[str | int] = [self.ret_ptr] if self.ret_memory else []
        for p in self.params:
            out += [p.ref] if p.ref else [x.loc for x in p.pieces] if p.pieces else \
                [p.loc] if p.hi is None else [p.loc, p.hi]
        return out


@dataclass
class _Struct:
    name: str
    size: int
    align: int
    fields: list[tuple[int, int, str, str]]     # (offset, bytes, C type, name), arrays flattened


def struct_of(an: "Analysis", ctype: str) -> _Struct | None:
    """An imported struct named by `ctype` (`struct pt`, or a typedef of one), passed by value."""
    t = an.resolve_type(ctype).strip()
    if not t.startswith("struct ") or "*" in t or "[" in t:
        return None
    name = t[7:].strip()
    entry = an.struct_names.get(name) or {}
    layout = entry.get("layout")
    decl = entry.get("decl") or []
    if not layout or (decl and decl[0].lstrip().startswith("union")):
        return None
    names = entry.get("fields", {})
    fields = []
    for key, spec in sorted(layout.items(), key=lambda kv: int(kv[0], 16)):
        off, bits, ct = int(key, 16), spec[0], spec[1] or ""
        count = spec[2] if len(spec) > 2 and isinstance(spec[2], int) else 1
        label = names.get(f"f_{off:x}", f"f_{off:x}")
        for k in range(max(count, 1)):
            fields.append((off + k * bits // 8, bits // 8, ct, label if count == 1 else f"{label}[{k}]"))
    if not fields:
        return None
    align = max(min(b, 16) for _, b, _, _ in fields)
    end = max(o + b for o, b, _, _ in fields)
    size = end + (-end % align)
    return _Struct(name, size, align, fields)


def packed(st: _Struct) -> bool:
    """Passed in registers with floats sharing one (`struct { float x, y; }` in xmm0): their
    parts are the register's 32-bit lanes, which the C writer follows through shuffles, shifts
    and packed arithmetic (emit.lane_of)."""
    return st.size <= 16 and any(sum(1 for o, _, ct, _ in st.fields if e <= o < e + 8 and ct in _FLOATS) > 1
                                 for e in range(0, st.size, 8))


def classify(st: _Struct) -> list[tuple[str, int]] | None:
    """System V: the eightbytes' classes, ("INTEGER" / "SSE", offset); None: in memory."""
    if st.size > 16 or any(b > 8 or o % b for o, b, _, _ in st.fields):
        return None                         # (a long double, an __int128, a packed field: memory)
    out = []
    for e in range(0, st.size, 8):
        inside = [f for f in st.fields if e <= f[0] < e + 8]
        if not inside:
            out.append(("SSE", e))          # (padding only: no register of its own -- treated as SSE)
            continue
        sse = all(ct in _FLOATS for _, _, ct, _ in inside)
        out.append(("SSE" if sse else "INTEGER", e))    # (two floats in one: its lanes, see emit)
    return out


def _pieces(st: _Struct, classes, regs_int: list, regs_sse: list) -> list[Piece]:
    out = []
    for cls, e in classes:
        inside = [f for f in st.fields if e <= f[0] < e + 8]
        reg = regs_sse.pop(0) if cls == "SSE" else regs_int.pop(0)
        one = inside[0] if len(inside) == 1 and inside[0][0] == e else None
        bits = one[1] * 8 if one else min(64, (st.size - e) * 8)
        out.append(Piece(reg, e, one[3] if one else None, bits, cls == "SSE", one[2] if one else ""))
    return out


def _stack_pieces(st: _Struct, at: int) -> list[Piece]:
    return [Piece(at + o, o, name, b * 8, ct in _FLOATS, ct) for o, b, ct, name in st.fields]


_ABIS = ("x64-sysv", "arm64-aapcs", "riscv64-lp64d", "riscv32-ilp32d", "x64-win", "arm-aapcs", "arm-aapcs-vfp",
         "ppc64-elfv2", "mips-n64", "mips-o32", "ppc32-sysv", "ppc64-elfv1")


def plan(an: "Analysis", arch: "ArchInfo", name: str) -> Plan | None:
    """Where the parameters and result of `name` are, from its prototype -- only when it takes or
    returns a struct by value (otherwise the usual parameter recovery stands)."""
    if arch.name not in _ABIS or not name:
        return None
    return plan_proto(an, arch, an.user_types.get("prototypes", {}).get(name))


def hfa(st: _Struct) -> str | None:
    """AArch64: a homogeneous floating-point aggregate (one to four floats, or doubles, and
    nothing else) -- each member in a SIMD register of its own. Its member type, or None."""
    types = {ct for _, _, ct, _ in st.fields}
    if 1 <= len(st.fields) <= 4 and len(types) == 1 and types <= {"double", "float"}:
        return types.pop()
    return None


def _a64_regs_ok(st: _Struct) -> bool:
    """AArch64, up to 16 bytes and not an HFA: in core registers, eight bytes each -- shown as a
    struct when each holds one integer field (a double there would need its bits reinterpreted)."""
    return not any(ct == "long double" for _, _, ct, _ in st.fields)    # (floats there: the bits)


def _a64_pieces(st: _Struct, xs: list, vs: list) -> list[Piece] | None:
    """The registers of a struct of 16 bytes or less (AArch64), or None (not shown / no room)."""
    t = hfa(st)
    if t is not None:
        if len(st.fields) > len(vs):
            return None
        return [Piece(vs.pop(0), o, name, b * 8, True, ct) for o, b, ct, name in st.fields]
    if not _a64_regs_ok(st) or (st.size + 7) // 8 > len(xs):
        return None
    out = []
    for e in range(0, st.size, 8):
        inside = [f for f in st.fields if e <= f[0] < e + 8]
        reg = xs.pop(0)
        if len(inside) == 1 and inside[0][0] == e and inside[0][2] not in _FLOATS:
            o, b, ct, name = inside[0]
            out.append(Piece(reg, e, name, b * 8, False, ct))
        elif inside:                    # (several fields: the register's bits, read as fields by the C writer)
            out.append(Piece(reg, e, None, min(64, (st.size - e) * 8), False, ""))
    return out


def _plan_aapcs(an: "Analysis", params: list, ret: str, structs: list, rst) -> Plan | None:
    """AAPCS64: up to 16 bytes in core registers (an HFA in SIMD registers), bigger ones by
    reference (a pointer in the next core register); a big result through x8."""
    xs, vs = [f"x{n}" for n in range(8)], [f"v{n}" for n in range(8)]
    out = Plan([], ret, ret_ptr="x8")
    if rst is not None:
        if rst.size > 16 and hfa(rst) is None:
            out.ret_memory = True
        else:
            pieces = _a64_pieces(rst, ["x0", "x1"], ["v0", "v1", "v2", "v3"])
            if pieces is None:
                return None
            out.ret_pieces = pieces
    stack = 0
    for t, st in zip(params, structs):
        if st is None:
            ct = an.resolve_type(t).strip()
            if ct == "long double":
                return None
            pool = vs if ct in _FLOATS else xs
            if pool:
                out.params.append(Param(t, loc=pool.pop(0)))
            elif ct in _FLOATS:
                return None             # (a float on the stack: not handled)
            else:
                out.params.append(Param(t, loc=stack))
                stack += 8
            continue
        if st.size > 16 and hfa(st) is None:
            if xs:
                out.params.append(Param(t, ref=xs.pop(0)))
            else:
                out.params.append(Param(t, ref=stack))
                stack += 8
            continue
        pieces = _a64_pieces(st, xs, vs)
        if pieces is None:
            if hfa(st) is not None:
                vs.clear()              # (an HFA that does not fit: on the stack, no more SIMD registers)
            elif (st.size + 7) // 8 > len(xs) and _a64_regs_ok(st):
                xs.clear()              # (a struct that does not fit: all on the stack, no more core registers)
            else:
                return None
            stack += -stack % max(8, st.align)
            pieces = _stack_pieces(st, stack)
            stack += st.size + (-st.size % 8)
        out.params.append(Param(t, pieces))
    return out


def _rv_fp_pieces(st: _Struct, xs: list, fs: list, word: int = 8) -> list[Piece] | None:
    """RISC-V hardware floating-point convention: a struct of one or two floats / doubles (each in
    an FP register of its own), or of one float and one integer (one of each). None: not such a
    struct, or no room -- then the integer convention applies."""
    if len(st.fields) not in (1, 2) or any(ct == "long double" or b > 8 for _, b, ct, _ in st.fields):
        return None
    fl = [ct in _FLOATS for _, _, ct, _ in st.fields]
    if not any(fl) or any(not f and b > word for (_, b, _, _), f in zip(st.fields, fl)):
        return None                         # (RV32: an 8-byte integer beside a float: integer convention)
    need_f, need_x = sum(fl), len(fl) - sum(fl)
    if need_f > len(fs) or need_x > len(xs):
        return None
    return [Piece(fs.pop(0) if f else xs.pop(0), o, name, b * 8, f, ct)
            for (o, b, ct, name), f in zip(st.fields, fl)]


def _rv_int_pieces(st: _Struct, xs: list, word: int = 8) -> list[Piece] | None:
    """RISC-V integer convention, up to two registers: XLEN bits per register (`a0`..`a7`), fields
    sharing one, and floats there, read as its bits (RV32: an 8-byte field in two). None: no
    room."""
    if (st.size + word - 1) // word > len(xs):
        return None                         # (split between a7 and the stack: not handled)
    if any(ct == "long double" for _, _, ct, _ in st.fields):
        return None
    out = []                                # (a float there: the register's bits, read as its field)
    for e in range(0, st.size, word):
        inside = [f for f in st.fields if e <= f[0] < e + word or f[0] < e < f[0] + f[1]]
        reg = xs.pop(0)
        if len(inside) == 1 and inside[0][0] == e and inside[0][1] <= word and inside[0][2] not in _FLOATS:
            o, b, ct, name = inside[0]
            out.append(Piece(reg, e, name, b * 8, False, ct))
        elif inside:
            out.append(Piece(reg, e, None, min(word * 8, (st.size - e) * 8), False, ""))
    return out


def _plan_riscv(an: "Analysis", params: list, ret: str, structs: list, rst, word: int = 8) -> Plan | None:
    """RISC-V LP64D / ILP32D (`word` = XLEN / 8): a struct of one or two floating-point fields (or
    one of each kind) in FP registers (`fa0`..), other structs up to two words in integer
    registers, bigger ones by reference; a big result through a pointer the caller passes first,
    in a0. Past the registers, a word per stack slot (a struct split between a7 and the stack)."""
    xs, fs = [f"a{n}" for n in range(8)], [f"fa{n}" for n in range(8)]
    out = Plan([], ret, ret_ptr="a0")
    stack = 0
    big = 2 * word
    if rst is not None:
        # (the floating-point convention first: on RV32 two doubles are 16 bytes and still in fa0 / fa1)
        pieces = _rv_fp_pieces(rst, ["a0", "a1"], ["fa0", "fa1"], word)
        if pieces is None and rst.size > big:
            out.ret_memory = True
            xs.pop(0)
        else:
            pieces = pieces or _rv_int_pieces(rst, ["a0", "a1"], word)
            if pieces is None:
                return None
            out.ret_pieces = pieces
    for t, st in zip(params, structs):
        if st is None:
            ct = an.resolve_type(t).strip()
            if ct == "long double":
                return None
            if word == 4 and (ct in ("long long", "unsigned long long", "int64_t", "uint64_t") or
                              ct == "double" and not fs):
                return None             # (RV32: in a pair of registers: the usual parameters)
            pool = fs if ct in _FLOATS and fs else xs
            if pool:
                out.params.append(Param(t, loc=pool.pop(0)))
            elif ct in _FLOATS:
                return None             # (a float on the stack: not handled)
            else:
                out.params.append(Param(t, loc=stack))
                stack += word
            continue
        pieces = _rv_fp_pieces(st, xs, fs, word)
        if pieces is None and st.size > big:
            if xs:
                out.params.append(Param(t, ref=xs.pop(0)))
                continue
            return None                 # (its pointer on the stack: not handled)
        if pieces is None:
            if any(ct == "long double" for _, _, ct, _ in st.fields):
                return None
            words = (st.size + word - 1) // word
            if words <= len(xs):
                pieces = _rv_int_pieces(st, xs, word)
            else:
                # what does not fit in the registers left goes on the stack, a word at a time
                regs = [xs.pop(0) for _ in range(len(xs))]
                first = len(regs) * word
                pieces = _rv_int_pieces(_Struct(st.name, first, st.align, [f for f in st.fields if f[0] < first]),
                                        regs, word) if regs else []
                if pieces is None or any(o < first < o + b for o, b, _, _ in st.fields):
                    return None
                if word == 4 and stack % 8 and st.align == 8 and not regs:
                    stack += 4                      # (8-byte aligned on the stack)
                pieces += [Piece(stack + o - first, o, name, b * 8, False, ct)
                           for o, b, ct, name in st.fields if o >= first]
                stack += words * word - first
            if pieces is None:
                return None
        out.params.append(Param(t, pieces))
    return out


def _win64_in_reg(st: _Struct) -> bool:
    """Win64: a struct of 1, 2, 4 or 8 bytes travels in one integer register (as its bits, even
    floats); any other size by reference."""
    return st.size in (1, 2, 4, 8)


def _win64_piece(st: _Struct, loc) -> Piece | None:
    """The register (or stack word) holding a struct of 1, 2, 4 or 8 bytes. None: a float there
    (its bits in an integer register: not shown as a struct)."""
    if any(ct == "long double" for _, _, ct, _ in st.fields):
        return None
    if len(st.fields) == 1 and st.fields[0][0] == 0 and st.fields[0][2] not in _FLOATS:
        o, b, ct, name = st.fields[0]
        return Piece(loc, 0, name, b * 8, False, ct)
    return Piece(loc, 0, None, st.size * 8, False, "")


def _plan_win64(an: "Analysis", params: list, ret: str, structs: list, rst) -> Plan | None:
    """Microsoft x64: each argument takes the next of four slots (rcx, rdx, r8, r9, or xmm0-3 for
    a float), then a stack word; a struct of 1, 2, 4 or 8 bytes as an integer, any other by
    reference (a pointer to a copy the caller makes). A struct result of 1, 2, 4 or 8 bytes
    comes back in rax, any other through a pointer the caller passes first, in rcx."""
    ints, fps = ["rcx", "rdx", "r8", "r9"], ["xmm0", "xmm1", "xmm2", "xmm3"]
    out = Plan([], ret, ret_ptr="rcx")
    slot = 0
    if rst is not None:
        if _win64_in_reg(rst):
            piece = _win64_piece(rst, "rax")
            if piece is None:
                return None
            out.ret_pieces = [piece]
        else:
            out.ret_memory = True
            slot = 1
    for t, st in zip(params, structs):
        reg = slot < 4
        if st is None:
            ct = an.resolve_type(t).strip()
            if ct == "long double":
                return None
            if reg:
                out.params.append(Param(t, loc=(fps if ct in _FLOATS else ints)[slot]))
            elif ct in _FLOATS:
                return None             # (a float on the stack: not handled)
            else:
                out.params.append(Param(t, loc=(slot - 4) * 8))
        elif _win64_in_reg(st):
            piece = _win64_piece(st, ints[slot] if reg else (slot - 4) * 8)
            if piece is None:
                return None
            out.params.append(Param(t, [piece]))
        else:
            out.params.append(Param(t, ref=ints[slot] if reg else (slot - 4) * 8))
        slot += 1
    return out


def _arm_words(st: _Struct, locs: list) -> list[Piece] | None:
    """32-bit ARM: a struct's 4-byte words, each in the next of `locs` (a core register or a
    stack offset): a word holding one 32-bit field is that field, else its bits. None: an
    8-byte field (it would span two words)."""
    if any(b > 8 or b == 8 and o % 8 for o, b, _, _ in st.fields):
        return None
    out = []
    for k, loc in enumerate(locs):
        e = 4 * k
        inside = [f for f in st.fields if e <= f[0] < e + 4 or f[0] < e < f[0] + f[1]]    # (an 8-byte one: both)
        if len(inside) == 1 and inside[0][0] == e and inside[0][1] == 4 and inside[0][2] not in _FLOATS:
            o, b, ct, name = inside[0]
            out.append(Piece(loc, e, name, 32, False, ct))
        elif inside:
            out.append(Piece(loc, e, None, min(32, (st.size - e) * 8), False, ""))
    return out


def _vfp_alloc(free: list, count: int, align: int) -> int | None:
    """AAPCS-VFP: the first run of `count` free s registers starting at a multiple of `align`
    (back-filling the gaps a double left), taken; its first s register, or None (and then no
    more VFP arguments: the caller marks all used)."""
    for k in range(0, len(free) - count + 1, align):
        if all(free[k:k + count]):
            for j in range(k, k + count):
                free[j] = False
            return k
    return None


def _vfp_pieces(st: _Struct, first: int) -> list[Piece] | None:
    """An HFA starting at s register `first`: a double each in its d register; floats two to a
    d register (its 32-bit lanes), one alone in the low half. None: one that starts in a high half."""
    t = hfa(st)
    if t == "double":
        return [Piece(f"d{first // 2 + k}", o, name, 64, True, ct) for k, (o, b, ct, name) in enumerate(st.fields)]
    if first % 2:
        return None
    out = []
    for k in range(0, len(st.fields), 2):
        pair = st.fields[k:k + 2]
        reg = f"d{(first + k) // 2}"
        if len(pair) == 2:
            out.append(Piece(reg, pair[0][0], None, 64, True, ""))
        else:
            o, b, ct, name = pair[0]
            out.append(Piece(reg, o, name, 32, True, ct))
    return out


def _plan_arm(an: "Analysis", params: list, ret: str, structs: list, rst, vfp: bool) -> Plan | None:
    """AAPCS (32-bit ARM): arguments in 4-byte words, r0-r3 then the stack; a struct takes as
    many words as it needs and may start in registers and end on the stack. With hard float
    (VFP) a float / double, or an HFA, goes in the s / d registers (back-filling). A struct
    result of up to 4 bytes comes back in r0 (an HFA in s0-s3 / d0-d3), any other through a
    pointer the caller passes first, in r0."""
    rs = ["r0", "r1", "r2", "r3"]
    free = [True] * 16                  # s0-s15 (d0-d7)
    out = Plan([], ret, ret_ptr="r0")
    stack = 0
    if rst is not None:
        if vfp and hfa(rst) is not None:
            pieces = _vfp_pieces(rst, 0)
            if pieces is None:
                return None
            out.ret_pieces = pieces
        elif rst.size <= 4:
            pieces = _arm_words(rst, ["r0"])
            if pieces is None:
                return None
            out.ret_pieces = pieces
        else:
            out.ret_memory = True
            rs.pop(0)
    for t, st in zip(params, structs):
        if st is None:
            ct = an.resolve_type(t).strip()
            if vfp and ct in _FLOATS:
                k = _vfp_alloc(free, 2 if ct == "double" else 1, 2 if ct == "double" else 1)
                if k is None:
                    return None         # (on the stack: the usual parameters)
                out.params.append(Param(t, loc=f"d{k // 2}", lane=32 * (k % 2)))
                continue
            if ct in ("double", "long double") and not vfp:
                # (soft float: an even register pair, or an 8-aligned pair of stack words)
                if len(rs) % 2:
                    rs.pop(0)
                if rs:
                    out.params.append(Param(t, loc=rs.pop(0), hi=rs.pop(0)))
                else:
                    stack += stack % 8
                    out.params.append(Param(t, loc=stack, hi=stack + 4))
                    stack += 8
                continue
            if ct in ("long long", "unsigned long long", "int64_t", "uint64_t", "long double"):
                return None             # (8-byte integers and soft floats in register pairs: the usual parameters)
            if rs:
                out.params.append(Param(t, loc=rs.pop(0)))
            else:
                out.params.append(Param(t, loc=stack))
                stack += 4
            continue
        if vfp and hfa(st) is not None:
            k = _vfp_alloc(free, len(st.fields) * (2 if hfa(st) == "double" else 1), 2 if hfa(st) == "double" else 1)
            if k is None:
                return None             # (an HFA on the stack: not handled)
            pieces = _vfp_pieces(st, k)
            if pieces is None:
                return None
            out.params.append(Param(t, pieces))
            continue
        if st.align > 8:
            return None
        if st.align == 8:               # (8-byte aligned: from an even register, an 8-aligned stack word)
            if len(rs) % 2:
                rs.pop(0)
            if not rs:
                stack += stack % 8
        words = (st.size + 3) // 4
        locs = []
        for _ in range(words):
            if rs:
                locs.append(rs.pop(0))
            else:
                locs.append(stack)
                stack += 4
        pieces = _arm_words(st, locs)
        if pieces is None:
            return None
        out.params.append(Param(t, pieces))
    return out


def _dword_pieces(st: _Struct, locs: list) -> list[Piece]:
    """A struct's doublewords, each in the next of `locs` (a register or a stack offset): one
    holding a single integer field is that field, else its bits (floats there too)."""
    out = []
    for k, loc in enumerate(locs):
        e = 8 * k
        inside = [f for f in st.fields if e <= f[0] < e + 8]
        if len(inside) == 1 and inside[0][0] == e and inside[0][2] not in _FLOATS:
            o, b, ct, name = inside[0]
            out.append(Piece(loc, e, name, b * 8, False, ct))
        else:
            out.append(Piece(loc, e, None, min(64, (st.size - e) * 8), False, ""))
    return out


def _plan_elfv1(an: "Analysis", params: list, ret: str, structs: list, rst) -> Plan | None:
    """Big-endian PowerPC64 (ELFv1), structs of 8-byte fields (long, pointer, double): every
    argument takes doubleword positions, r3-r10 then the stack; a struct's doublewords travel in
    GPRs as they are in memory (doubles too: no HFA in FPRs), a scalar double in the next FPR
    (its position used up); every struct result through a pointer in r3. Smaller fields would
    sit in the high bits of a register (big-endian): those prototypes keep the usual parameters."""
    for st in [*structs, rst]:
        if st is not None and any(b != 8 or o % 8 for o, b, _, _ in st.fields):
            return None
    fps = [f"f{n}" for n in range(1, 14)]
    pos = 0
    out = Plan([], ret, ret_ptr="r3")

    def loc(k):
        return f"r{3 + k}" if k < 8 else (k - 8) * 8
    if rst is not None:
        out.ret_memory = True
        pos = 1
    for t, st in zip(params, structs):
        if st is None:
            ct = an.resolve_type(t).strip()
            if ct in ("float", "long double"):
                return None
            if ct == "double":
                if not fps:
                    return None
                out.params.append(Param(t, loc=fps.pop(0)))
            else:
                out.params.append(Param(t, loc=loc(pos)))
            pos += 1
            continue
        out.params.append(Param(t, [Piece(loc(pos + k), o, name, 64, False, ct)
                                    for k, (o, b, ct, name) in enumerate(st.fields)]))
        pos += len(st.fields)
    return out


def _plan_elfv2(an: "Analysis", params: list, ret: str, structs: list, rst) -> Plan | None:
    """PowerPC64 ELFv2 (little-endian): every argument takes doubleword positions in the
    parameter save area, the first eight in r3-r10 and the rest on the stack; a struct takes as
    many as it needs (it may straddle). A double, and each member of an HFA of doubles, goes in
    the next FPR (f1-f13) and still uses up its positions. A struct result of up to 16 bytes
    comes back in r3 / r4 (an HFA of doubles in f1-f8), a bigger one through r3."""
    fps = [f"f{n}" for n in range(1, 14)]
    pos = 0
    out = Plan([], ret, ret_ptr="r3")

    def loc(k):
        return f"r{3 + k}" if k < 8 else (k - 8) * 8
    if rst is not None:
        if hfa(rst) == "double" and len(rst.fields) <= 8:
            out.ret_pieces = [Piece(f"f{1 + k}", o, name, 64, True, ct)
                              for k, (o, b, ct, name) in enumerate(rst.fields)]
        elif hfa(rst) is not None:
            return None             # (an HFA of floats: gcc converts each with VSX, not lifted yet)
        elif rst.size <= 16:
            out.ret_pieces = _dword_pieces(rst, ["r3", "r4"][:(rst.size + 7) // 8])
        else:
            out.ret_memory = True
            pos = 1
    for t, st in zip(params, structs):
        if st is None:
            ct = an.resolve_type(t).strip()
            if ct == "long double":
                return None
            if ct in _FLOATS:
                if not fps:
                    return None
                out.params.append(Param(t, loc=fps.pop(0)))
            else:
                out.params.append(Param(t, loc=loc(pos)))
            pos += 1
            continue
        words = (st.size + 7) // 8
        if hfa(st) == "double" and len(st.fields) <= len(fps):
            out.params.append(Param(t, [Piece(fps.pop(0), o, name, 64, True, ct) for o, b, ct, name in st.fields]))
        elif hfa(st) is not None or st.align > 8:
            return None
        else:
            out.params.append(Param(t, _dword_pieces(st, [loc(pos + k) for k in range(words)])))
        pos += words
    return out


def _plan_ppc32(an: "Analysis", params: list, ret: str, structs: list, rst) -> Plan | None:
    """32-bit PowerPC SVR4: a struct argument is a pointer to a copy the caller makes (in the next
    of r3-r10), a struct result goes where a pointer the caller passes first, in r3, points. A
    float / double in the next of f1-f8, any other argument in the next GPR; 8-byte integers (in
    register pairs) and arguments past the registers keep the usual parameters."""
    gprs = [f"r{n}" for n in range(3, 11)]
    fprs = [f"f{n}" for n in range(1, 9)]
    out = Plan([], ret, ret_ptr="r3")
    if rst is not None:
        out.ret_memory = True
        gprs.pop(0)
    for t, st in zip(params, structs):
        if st is not None:
            if not gprs:
                return None
            out.params.append(Param(t, ref=gprs.pop(0)))
            continue
        ct = an.resolve_type(t).strip()
        if ct in ("long long", "unsigned long long", "int64_t", "uint64_t", "long double"):
            return None
        pool = fprs if ct in _FLOATS else gprs
        if not pool:
            return None
        out.params.append(Param(t, loc=pool.pop(0)))
    return out


def _plan_o32(an: "Analysis", params: list, ret: str, structs: list, rst) -> Plan | None:
    """MIPS o32, structs of 4-byte integer fields: arguments in 4-byte words, a0-a3 then the
    stack past the callee's 16-byte home area; every struct result through a pointer in a0.
    Floats (not modelled on MIPS) and fields of other sizes (a register's bytes are the other way
    round on a big-endian target) keep the usual parameters."""
    for st in [*structs, rst]:
        if st is not None and any(b != 4 or ct in _FLOATS for _, b, ct, _ in st.fields):
            return None
    if any(an.resolve_type(t).strip() in (*_FLOATS, "long double", "long long", "unsigned long long",
                                          "int64_t", "uint64_t") for t in [*params, ret]):
        return None
    words = ["a0", "a1", "a2", "a3"]
    stack = 0
    out = Plan([], ret, ret_ptr="a0")
    if rst is not None:
        out.ret_memory = True
        words.pop(0)

    def nxt():
        nonlocal stack
        if words:
            return words.pop(0)
        stack += 4
        return stack - 4
    for t, st in zip(params, structs):
        if st is None:
            out.params.append(Param(t, loc=nxt()))
            continue
        out.params.append(Param(t, [Piece(nxt(), o, name, 32, False, ct) for o, b, ct, name in st.fields]))
    return out


def _plan_n64(an: "Analysis", params: list, ret: str, structs: list, rst) -> Plan | None:
    """MIPS n64 (little-endian), integer structs: every argument takes the next doubleword
    position, a0-a7 then the stack; a struct result of up to 16 bytes comes back in v0 / v1, a
    bigger one through a pointer in a0. Floating point is not modelled on MIPS: a prototype with
    a float or a struct holding one keeps the usual parameters."""
    if any(ct in _FLOATS or ct == "long double" for st in [*structs, rst] if st is not None
           for _, _, ct, _ in st.fields):
        return None
    if any(an.resolve_type(t).strip() in (*_FLOATS, "long double") for t in [*params, ret]):
        return None
    pos = 0
    out = Plan([], ret, ret_ptr="a0")

    def loc(k):
        return f"a{k}" if k < 8 else (k - 8) * 8
    if rst is not None:
        if rst.size <= 16:
            out.ret_pieces = _dword_pieces(rst, ["v0", "v1"][:(rst.size + 7) // 8])
        else:
            out.ret_memory = True
            pos = 1
    for t, st in zip(params, structs):
        if st is None:
            out.params.append(Param(t, loc=loc(pos)))
            pos += 1
            continue
        if st.align > 8:
            return None
        words = (st.size + 7) // 8
        out.params.append(Param(t, _dword_pieces(st, [loc(pos + k) for k in range(words)])))
        pos += words
    return out


def plan_proto(an: "Analysis", arch: "ArchInfo", proto: dict | None) -> Plan | None:
    """`plan` for a prototype ({"ret", "params", "variadic"}, as `user_types["prototypes"]` keeps
    them)."""
    if arch.name not in _ABIS or not proto or proto.get("variadic"):
        return None
    params = list(proto.get("params", []))
    if params == ["void"]:
        params = []
    ret = proto.get("ret", "int")
    structs = [struct_of(an, t) for t in params]
    rst = struct_of(an, ret)
    if not any(structs) and rst is None:
        return None
    if arch.name == "arm64-aapcs":
        return _plan_aapcs(an, params, ret, structs, rst)
    if arch.name == "riscv64-lp64d":
        return _plan_riscv(an, params, ret, structs, rst)
    if arch.name == "riscv32-ilp32d":
        return _plan_riscv(an, params, ret, structs, rst, word=4)
    if arch.name == "x64-win":
        return _plan_win64(an, params, ret, structs, rst)
    if arch.name.startswith("arm-aapcs"):
        return _plan_arm(an, params, ret, structs, rst, arch.name == "arm-aapcs-vfp")
    if arch.name == "mips-o32":
        return _plan_o32(an, params, ret, structs, rst)
    if arch.name == "ppc32-sysv":
        return _plan_ppc32(an, params, ret, structs, rst)
    if arch.name == "mips-n64":
        if an.bin.endian != "little":
            return None
        return _plan_n64(an, params, ret, structs, rst)
    if arch.name == "ppc64-elfv1":
        return _plan_elfv1(an, params, ret, structs, rst)
    if arch.name == "ppc64-elfv2":
        if an.bin.endian != "little":
            return None
        return _plan_elfv2(an, params, ret, structs, rst)
    ints, sses = list(_INT_REGS), list(_SSE_REGS)
    out = Plan([], ret)
    if rst is not None:
        classes = classify(rst)
        if classes is None:
            out.ret_memory = True
            ints.pop(0)                     # (rdi: where the result goes)
        else:
            out.ret_pieces = _pieces(rst, classes, ["rax", "rdx"], ["xmm0", "xmm1"])
    stack = 0
    for t, st in zip(params, structs):
        if st is None:
            ct = an.resolve_type(t).strip()
            if ct == "long double":
                return None                 # (x87 stack argument: not handled here)
            wants_sse = ct in _FLOATS
            pool = sses if wants_sse else ints
            if pool:
                out.params.append(Param(t, loc=pool.pop(0)))
            else:
                out.params.append(Param(t, loc=stack))
                stack += 8
            continue
        classes = classify(st)
        need_i = sum(1 for c, _ in classes or () if c == "INTEGER")
        need_s = sum(1 for c, _ in classes or () if c == "SSE")
        if classes is not None and need_i <= len(ints) and need_s <= len(sses):
            out.params.append(Param(t, _pieces(st, classes, ints, sses)))
            continue
        stack += -stack % max(8, st.align)
        out.params.append(Param(t, _stack_pieces(st, stack)))
        stack += st.size + (-st.size % 8)
    return out


def func_plan(an: "Analysis", func) -> Plan | None:
    """`plan` for one of the binary's functions, by its name (cached per analysis: prototypes
    change only by an import, which starts a new analysis of the types)."""
    from .arch import arch_for
    from .sigs import base_name
    try:
        arch = arch_for(an.bin)
    except NotImplementedError:
        return None
    name = base_name(an.name(func.addr) or func.name)
    key = (func.addr, name, id(an.user_types.get("prototypes")), len(an.struct_names))
    cache = an.__dict__.setdefault("_agg_plans", {})
    if key not in cache:
        cache[key] = plan(an, arch, name)
    return cache[key]


def _a64(an: "Analysis") -> bool:
    return an.bin.arch == "arm64"


def _ppc64(an: "Analysis") -> bool:
    return an.bin.arch in ("ppc64", "mips64")


def _arm(an: "Analysis") -> bool:
    return an.bin.arch == "arm"


def _win(an: "Analysis") -> bool:
    return an.bin.arch == "x64" and an.bin.format in ("PE", "COFF")


def _rv(an: "Analysis") -> bool:
    return an.bin.arch in ("riscv64", "riscv32")


def _word(an: "Analysis") -> int:
    """Bytes per register part of a struct: 4 on 32-bit RISC-V, else 8."""
    return 4 if an.bin.arch == "riscv32" else 8


def _rv_fp(st: _Struct, word: int = 8) -> bool:
    """RISC-V: passed by the floating-point convention (a field per register; see _rv_fp_pieces)."""
    return _rv_fp_pieces(st, ["a0", "a1"], ["fa0", "fa1"], word) is not None


def part_fields(an: "Analysis", name: str, n: int) -> list[list[tuple[int, int, str]]] | None:
    """The fields in each of the `n` parts of a `struct name` value, (shift in bits, bits, C type):
    its eightbytes when passed in registers, its fields when on the stack. None: not known."""
    st = struct_of(an, f"struct {name}")
    if st is None:
        return None
    if (_a64(an) and hfa(st) is not None or _rv(an) and _rv_fp(st, _word(an)) or _arm(an) and hfa(st) == "double") and \
            len(st.fields) == n:
        return [[(0, b * 8, ct)] for _, b, ct, _ in st.fields]
    if _arm(an) and hfa(st) == "float" and (len(st.fields) + 1) // 2 == n:
        return [[((o - st.fields[k][0]) * 8, b * 8, ct) for o, b, ct, _ in st.fields[k:k + 2]]
                for k in range(0, len(st.fields), 2)]
    if _arm(an):
        # (the words that hold something, as _arm_words gives them pieces: padding has none)
        words = [e for e in range(0, st.size, 4) if any(o <= e < o + b or e <= o < e + 4 for o, b, _, _ in st.fields)]
        if len(words) == n:
            return [[((o - e) * 8, b * 8, ct) for o, b, ct, _ in st.fields if e <= o < e + 4] for e in words]
    if _ppc64(an) and (hfa(st) == "double" or an.bin.endian != "little") and len(st.fields) == n:
        return [[(0, 64, ct)] for _, b, ct, _ in st.fields]
    if _rv(an) and _word(an) == 4:
        # (RV32: words; an 8-byte field is in two, as _rv_int_pieces gives them)
        words = list(range(0, st.size, 4))
        if len(words) == n:
            return [[((o - e) * 8, b * 8, ct) for o, b, ct, _ in st.fields if e <= o < e + 4] for e in words]
    if _a64(an) or _rv(an) or _win(an) or _ppc64(an):
        eights = list(range(0, st.size, 8))
        if len(eights) == n:
            return [[((o - e) * 8, b * 8, ct) for o, b, ct, _ in st.fields if e <= o < e + 8] for e in eights]
    classes = classify(st)
    if classes is not None and len(classes) == n:
        return [[((o - e) * 8, b * 8, ct) for o, b, ct, _ in st.fields if e <= o < e + 8] for _, e in classes]
    if len(st.fields) == n:
        return [[(0, b * 8, ct)] for _, b, ct, _ in st.fields]
    return None


def part_floats(an: "Analysis", name: str, n: int) -> list[bool]:
    """Which of the `n` parts of a `struct name` value are floating point: its eightbytes when
    passed in registers, its fields when passed on the stack."""
    st = struct_of(an, f"struct {name}")
    if st is None:
        return [False] * n
    if _win(an):
        return [False] * n
    if _ppc64(an) and an.bin.endian != "little":
        return [False] * n                  # (ELFv1: every part in a GPR)
    if _ppc64(an):
        return [hfa(st) == "double" and len(st.fields) == n] * n
    if _arm(an):
        return [hfa(st) == "double" and len(st.fields) == n or
                hfa(st) == "float" and (len(st.fields) + 1) // 2 == n] * n
    if _rv(an):
        if _rv_fp(st, _word(an)) and len(st.fields) == n:
            return [ct in _FLOATS for _, _, ct, _ in st.fields]
        return [False] * n
    if _a64(an):
        return [hfa(st) is not None] * n       # (an HFA's members in SIMD registers, else core ones)
    classes = classify(st)
    if classes is not None and len(classes) == n:
        return [c == "SSE" for c, _ in classes]
    if len(st.fields) == n:
        return [ct in _FLOATS for _, _, ct, _ in st.fields]
    return [False] * n


STRUCT = "struct:"          # Intrinsic name prefix: a struct value made of its parts (`(struct pt){x, y}`)
STRUCT_COPY = "structat:"   # ... the struct at an address (its one argument), passed by value


def set_struct_returns(an: "Analysis", func, fn) -> bool:
    """A function returning a struct in registers (rax / rdx, xmm0 / xmm1): its lifted `return`s
    return all of it, so what goes in rdx is not dead code. Whether it did."""
    p = func_plan(an, func)
    if p is None or not p.ret_pieces:
        return False
    from .ir import Cast, Intrinsic, Reg, Return
    from .fpabi import is_fp_reg
    parts = []
    for x in p.ret_pieces:
        # (xmm and AArch64's v registers: 128 bits; RISC-V fa0, ARM d0, MIPS v0: 64; RV32's a0: 32)
        full = 128 if x.loc.startswith("xmm") or x.loc.startswith("v") and _a64(an) else 64
        if an.bin.arch == "riscv32" and not is_fp_reg(x.loc):
            full = 32
        r = Reg(x.loc, full)
        parts.append(Cast("low", r, x.bits) if x.bits < full else r)
    name = STRUCT + an.resolve_type(p.ret).strip()[7:].strip()
    for s in fn.stmts():
        if isinstance(s, Return):
            s.value = Intrinsic(name, tuple(parts), 64 * len(parts))
    return True


__all__ = ["Piece", "Param", "Plan", "STRUCT", "STRUCT_COPY", "classify", "func_plan", "hfa", "part_fields",
           "part_floats", "plan", "plan_proto", "set_struct_returns", "struct_of"]
