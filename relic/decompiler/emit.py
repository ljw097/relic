"""Stage 5: render the structured IR as C-like pseudocode.

`decompile(an, func)` runs `pipeline.prepare` and prints the result:

    int checksum(char *a1)
    {
        int var_c;      // ret-0xc
        ...
    }

Every output line carries the address of the instruction it came from, so
the CLI and the GUI can map between pseudocode and disassembly.
"""
from __future__ import annotations

import re

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from . import ir
from .aggabi import STRUCT, STRUCT_COPY
from .ir import (Assign, BinOp, CallStmt, Cast, Const, Effect, Expr, Extract, Intrinsic, Ite, Load, Reg, Return,
                 StackAddr, StackVar, Store, UnOp, Unknown, Var)
from .fp import FARITH, FCMP, FP_INTRINSICS
from .fpconst import float_operands, is_float_expr
from .sigs import base_name
from .structure import Block, If, Jump1, Loop, Ret, Seq, SetFlag, Switch, _last, _negate, case_labels
from .vartypes import CType, infer_types, int_type, library_types, parse_ctype

if TYPE_CHECKING:
    from ..analysis import Analysis, Function
    from .pipeline import Prepared


def objc_method(name: str):
    """(`-` / `+`, class, selector) of an Objective-C method's name (`-[Animal speak:times:]`,
    `+[NSString(Extra) foo]`), else None."""
    import re
    m = re.fullmatch(r"([-+])\[([A-Za-z_$][\w$]*)(?:\([^)]*\))? ([^\]\s]+)\]", name)
    return (m.group(1), m.group(2), m.group(3)) if m else None


# SSE / AVX instructions the lifter keeps as intrinsics: the names of Intel's C intrinsics
_SSE = {"padd": "add_epi", "psub": "sub_epi", "padds": "adds_epi", "paddus": "adds_epu", "psubs": "subs_epi",
        "psubus": "subs_epu", "pcmpeq": "cmpeq_epi", "pcmpgt": "cmpgt_epi", "pmaxs": "max_epi", "pmins": "min_epi",
        "pmaxu": "max_epu", "pminu": "min_epu", "pavg": "avg_epu", "pabs": "abs_epi", "psrl": "srli_epi",
        "psll": "slli_epi", "psra": "srai_epi", "punpckl": "unpacklo_epi", "punpckh": "unpackhi_epi"}
_SSE_WIDTH = {"b": "8", "w": "16", "d": "32", "q": "64", "bw": "8", "wd": "16", "dq": "32", "qdq": "64"}
_SSE_FIXED = {"pand": "and_si", "por": "or_si", "pxor": "xor_si", "pandn": "andnot_si", "pmovmskb": "movemask_epi8",
              "psrldq": "srli_si", "pslldq": "slli_si", "pmullw": "mullo_epi16", "pmulld": "mullo_epi32",
              "pmulhw": "mulhi_epi16", "pmulhuw": "mulhi_epu16", "pmuludq": "mul_epu32", "pmaddwd": "madd_epi16",
              "psadbw": "sad_epu8", "pshufd": "shuffle_epi32", "pshufb": "shuffle_epi8", "ptest": "testz_si",
              "packsswb": "packs_epi16", "packssdw": "packs_epi32", "packuswb": "packus_epi16",
              "pshuflw": "shufflelo_epi16", "pshufhw": "shufflehi_epi16", "palignr": "alignr_epi8",
              "movmskps": "movemask_ps", "movmskpd": "movemask_pd", "shufps": "shuffle_ps", "shufpd": "shuffle_pd",
              "unpcklps": "unpacklo_ps", "unpckhps": "unpackhi_ps", "unpcklpd": "unpacklo_pd",
              "unpckhpd": "unpackhi_pd", "andps": "and_ps", "andpd": "and_pd", "orps": "or_ps", "orpd": "or_pd",
              "xorps": "xor_ps", "xorpd": "xor_pd", "andnps": "andnot_ps", "andnpd": "andnot_pd"}
for _op in ("add", "sub", "mul", "div", "min", "max", "sqrt"):
    _SSE_FIXED[_op + "ps"], _SSE_FIXED[_op + "pd"] = f"{_op}_ps", f"{_op}_pd"


def _sse_name(m: str, bits: int) -> str | None:
    """`paddd` -> `_mm_add_epi32`, `vpaddd` on 256 bits -> `_mm256_add_epi32`; None if not one."""
    core = m[1:] if m.startswith("v") and len(m) > 3 else m
    name = _SSE_FIXED.get(core)
    if name is None:
        for stem in sorted(_SSE, key=len, reverse=True):
            if core.startswith(stem) and core[len(stem):] in _SSE_WIDTH:
                name = _SSE[stem] + _SSE_WIDTH[core[len(stem):]]
                break
    if name is None:
        return None
    prefix = "_mm256_" if bits == 256 else "_mm_"
    if name.endswith("_si"):
        name += "256" if bits == 256 else "128"
    return prefix + name


_NUMBER_TYPES = ("size_t", "ssize_t", "int", "unsigned int", "long", "unsigned long", "off_t", "socklen_t",
                 "mode_t", "pid_t", "uid_t", "gid_t", "useconds_t", "time_t")
_OPEN_MODE = {"open": 2, "open64": 2, "openat": 3, "__open_2": 2}     # their (variadic) mode argument
_COPY = re.compile(r"([A-Za-z_]\w*) = ([A-Za-z_]\w*);")


@dataclass
class Line:
    text: str
    addr: int | None = None
    depth: int = 0


@dataclass
class Decompiled:
    name: str
    addr: int
    lines: list[Line] = field(default_factory=list)
    variables: dict[str, str] = field(default_factory=dict)   # shown name -> generated name
    structs: dict[str, str] = field(default_factory=dict)     # shown struct name -> generated name
    fields: dict[str, list] = field(default_factory=dict)     # shown field -> [(struct, field), ...]
    types: dict[str, str] = field(default_factory=dict)       # generated variable name -> C type shown

    @property
    def text(self) -> str:
        return "\n".join(("    " * ln.depth + ln.text) if ln.text else "" for ln in self.lines)

    def __str__(self) -> str:
        return self.text

    def lines_at(self, addr: int) -> list[int]:
        """Line numbers produced from the instruction at `addr`."""
        return [k for k, ln in enumerate(self.lines) if ln.addr == addr]


# ----------------------------------------------------------------- constants
def number(v: int) -> str:
    """Decimal when it reads better (small, or rounder in decimal), else hex."""
    if v < 10:
        return str(v)
    dec, hx = str(v), f"{v:x}"
    zeros = lambda s: len(s) - len(s.rstrip("0"))
    return dec if v < 256 or zeros(dec) > zeros(hx) else f"{v:#x}"


def _bare(e: Expr) -> Expr:
    """Strip extensions C performs implicitly (argument passing, return)."""
    while isinstance(e, Cast) and e.kind in ("zext", "sext"):
        e = e.a
    return e


_NUMERIC_OPS = {"*", "/u", "/s", "%u", "%s", "<<", ">>u", ">>s", "&", "|", "^"}

# C precedence, larger binds tighter
PREC_TERNARY, PREC_UNARY, PREC_POSTFIX = 3, 14, 15
BIN = {"||": ("||", 4), "&&": ("&&", 5), "|": ("|", 6), "^": ("^", 7), "&": ("&", 8),
       "==": ("==", 9), "!=": ("!=", 9), "<s": ("<", 10), "<=s": ("<=", 10), "<u": ("<", 10), "<=u": ("<=", 10),
       "<<": ("<<", 11), ">>u": (">>", 11), ">>s": (">>", 11), "+": ("+", 12), "-": ("-", 12),
       "*": ("*", 13), "/u": ("/", 13), "/s": ("/", 13), "%u": ("%", 13), "%s": ("%", 13)}
FLIP = {"<": ">", "<=": ">="}


def _x87_conv(e: Expr) -> bool:
    """`fpconv` between a long double and a double (lift/x87.py: `fld tbyte`, `fstp tbyte`)."""
    if not (isinstance(e, Intrinsic) and e.name == "fpconv" and len(e.args) == 1):
        return False
    x = e.args[0]
    # (a call's result is in the x87 register whatever width the call expression has)
    return {e.bits, x.bits} == {64, 80} or e.bits == 80 and isinstance(x, ir.Call)


def float_ctype(bits: int) -> str:
    return {32: "float", 80: "long double"}.get(bits, "double")


def _c_ident(name: str) -> str:
    """A symbol as a C identifier: gcc's clones (`f.constprop.0`, `f.isra.0`, `f.part.1`) and
    function-local statics (`buf.0`) with `_` for the dots."""
    if not re.fullmatch(r"[A-Za-z_][\w.$?\-]*", name):
        return name             # (C++ `ns::f`, an Objective-C method `-[Cls sel:]`: as they are)
    return re.sub(r"[.$?\-]", "_", name)


def _mem_type(bits: int) -> str:
    """The type memory of this width is read as when nothing says more: an integer, but ten bytes
    can only be an x87 long double."""
    return "long double" if bits == 80 else int_type(bits)


class CWriter:
    _bf_vars: set[str] = frozenset()     # reads only a bit-field store used: see _bitfield_stores

    def __init__(self, an: "Analysis", prep: "Prepared"):
        self.an = an
        self.p = prep
        self.ptr_bits = prep.arch.bits
        self.types: dict[str, CType] = infer_types(prep.fn, self.ptr_bits, self.is_addr, self._param_hints())
        # library calls name what plain integers really are (`strlen(a1)`: a1 is a `char *`); a
        # pointer type recovered from how memory is accessed says more and is kept
        lib_structs: dict[str, str] = {}
        for name, t in library_types(prep.fn, self.ptr_bits, prep.arch.ret, self._callee_name,
                                     lambda a: an.bin.read_cstring(a, 512), an, prep.arch).items():
            cur = self.types.get(name)
            if cur is not None and cur.ptr == 0:
                self.types[name] = t
            elif t.ptr == 1 and t.base.startswith("struct ") and t.base[7:] in an.struct_names and \
                    (cur is None or cur.ptr <= 1 and not cur.base.startswith("struct ")):
                # a prototype's `struct tm *` (with the struct in the project, from a header or
                # a type library) says more than `int *` guessed from the accesses
                self.types[name] = t
                lib_structs[name] = f"{t.base} *"
        # floats and doubles: what floating-point operations read and produce, float parameters
        # and results (fpconst.float_types)
        from .fpabi import callee_ret, fp_params
        from .fpconst import float_types
        from .fpabi import fp_result_reg
        fparams = dict(fp_params(an, prep.arch, prep.fn.addr))
        self.ftypes = float_types(prep.fn, fparams, prep.ret_float, lambda st: callee_ret(an, st),
                                  lambda w: fp_result_reg(prep.arch, w))
        self._bit_built_not_floats(fparams)
        from .fpabi import is_fp_arch, soft_float
        if is_fp_arch(prep.arch) or soft_float(prep.arch):
            # a float a call returns is that wide, whatever else its register is used for later
            # (ARM: a float result in s0 is the low half of d0; soft float: r0, or r0:r1 as one)
            for st in prep.fn.stmts():
                if isinstance(st, CallStmt):
                    w = callee_ret(an, st)
                    if w in (32, 64):
                        reg = "r0" if soft_float(prep.arch) else fp_result_reg(prep.arch, w)
                        v = next((v for r, v in st.defs if r == reg), None)
                        if not isinstance(v, Var):
                            continue
                        if self.ftypes.get(v.name, w) != w or soft_float(prep.arch) and v.bits == w:
                            self.ftypes[v.name] = w     # (soft float: the r0 / r0:r1 result is untyped yet)
        for name, w in list(self.ftypes.items()):
            cur = self.types.get(name)
            if cur is not None and cur.ptr and name not in fparams:
                del self.ftypes[name]                # dereferenced: a pointer, whatever is copied to it
                continue
            self.types[name] = CType(float_ctype(w))
        from .fpconst import float_pointees
        for name, w in float_pointees(prep.fn, self.ftypes, self.is_addr).items():
            cur = self.types.get(name)
            if cur is not None and cur.ptr == 1 and cur.base in (int_type(w), int_type(w, True)):
                self.types[name] = CType(float_ctype(w), 1)
        self._agg_float_parts()
        self.shown_structs: dict[str, str] = {}
        self.shown_fields: dict[str, list] = {}
        self.names: dict[str, str] = {}
        # user names for variables (Analysis.var_names), keyed by the generated name
        self.user: dict[str, str] = dict(an.var_names.get(prep.fn.addr, {}))
        self.shown: dict[str, str] = {}
        self.commented: set[int] = set()
        self.out: list[Line] = []
        self._bf_vars = set()
        self._name_vars()
        if self._is_main():
            self._spread_types([r for r in self.p.params[1:3]])
        # user types (Analysis.var_types, keyed by generated name) -> by the IR's variable names
        wanted = an.var_types.get(prep.fn.addr, {})
        user_types: dict[str, str] = {}
        for name in set(self.types) | set(self.p.params):
            if name in self.agg_fields:
                continue        # (a struct's register: RISC-V `a1` is not the parameter named a1)
            gen = self.names.get(name, name)
            if gen in wanted:
                user_types[name] = wanted[gen]
        for name, t in lib_structs.items():              # (the user's own type still wins)
            user_types.setdefault(name, t)
        if self._agg is not None and self._agg.ret_memory:  # the struct result is written through it
            user_types[self._agg_vars[self._agg.ret_ptr]] = an.resolve_type(self._agg.ret).strip() + " *"
        if self._agg is not None:                         # structs passed by reference: pointers to them
            for prm in self._agg.params:
                if prm.ref is not None:
                    user_types[self._agg_vars[prm.ref]] = an.resolve_type(prm.ctype).strip() + " *"
        # plain copies of a variable the user typed `struct X *` (`var_18 = a1` at -O0) point to X too
        todo = [n for n, t in user_types.items() if t.startswith("struct ") and t.count("*") == 1]
        while todo:
            n = todo.pop()
            for st in prep.fn.stmts():
                if isinstance(st, Assign) and isinstance(st.src, (Var, StackVar)) and st.src.name == n and \
                        isinstance(st.dst, (Var, StackVar)) and st.dst.bits == self.ptr_bits and \
                        st.dst.name not in user_types:
                    user_types[st.dst.name] = user_types[n]
                    todo.append(st.dst.name)
        from .structs import StructView
        self.structs = StructView(an, prep.fn, self.ptr_bits, user_types)
        for name in list(self.types):
            st = self.structs.var_struct(name)
            if st is not None and self.types[name].ptr <= 1:
                self.types[name] = CType(f"struct {self.sname(st)}", 1)
            else:
                ft = self.structs.var_field_type(name)
                if ft is not None and self.types[name].ptr <= 1:
                    self.types[name] = parse_ctype(ft)
        self.notes: list[str] = []
        for name, t in user_types.items():
            try:
                ct = parse_ctype(t)
            except ValueError:
                continue
            st = self.structs.forced.get(name)
            if st is not None:
                self.types[name] = CType(f"struct {self.sname(st)}", 1)
            elif ct.base.startswith("struct "):
                # no struct by that name (yet): keep what was recovered rather than declare one
                self.notes.append(f"// {self.names.get(name, name)}: no struct {ct.base[7:]} to apply "
                                  "(rename a recovered struct to it first)")
            else:
                self.types[name] = ct
        self.ret_type = an.var_types.get(prep.fn.addr, {}).get("@return")
        if self._agg is not None and self._agg.ret_memory:
            # (a hidden first argument: where the caller wants it -- as C, a struct of this function's)
            ct = an.resolve_type(self._agg.ret).strip()
            self.notes.append(f"{ct} *{self.vname(self._agg_vars[self._agg.ret_ptr])} = &({ct}){{0}};  "
                              "// the result (the caller's, passed as a hidden first argument)")
        self._spread_user_types([n for n, t in self.types.items() if t.base.startswith("enum ") and not t.ptr])
        if self.ret_type and self.ret_type.endswith("*"):
            # what is returned is a pointer of that type (`v1 = "idle"; ... return v1;`)
            rt = parse_ctype(self.ret_type)
            for s in prep.fn.stmts():
                if isinstance(s, Return) and s.value is not None and isinstance(_bare(s.value), (Var, StackVar)):
                    v = _bare(s.value)
                    cur = self.types.get(v.name)
                    if v.bits == self.ptr_bits and (cur is None or not cur.ptr):
                        self.types[v.name] = rt
                        self._spread_user_types([v.name])
        # readable names for what the code shows the variables are (varnames.py); the user's win
        self.auto: dict[str, str] = {}
        if getattr(an, "auto_names", True):
            from .varnames import suggest
            self.auto = suggest(self)

    def _spread_user_types(self, names: list[str]):
        """Plain copies of these variables (`var_c = a1` at -O0) and variables they are copied
        from get their type when theirs is a plain integer of the same width."""
        todo = list(names)
        while todo:
            n = todo.pop()
            t = self.types.get(n)
            for st in self.p.fn.stmts():
                if not (isinstance(st, Assign) and isinstance(st.src, (Var, StackVar)) and
                        isinstance(st.dst, (Var, StackVar)) and st.dst.bits == st.src.bits):
                    continue
                other = st.dst.name if st.src.name == n else st.src.name if st.dst.name == n else None
                if other is None or other == n or str(self.types.get(other)) == str(t):
                    continue
                cur = self.types.get(other)
                if cur is None or not cur.ptr and not cur.base.startswith(("struct ", "enum ")) and \
                        cur.base not in ("float", "double"):
                    self.types[other] = t
                    todo.append(other)

    # --------------------------------------------------------------- enums
    def enum_of(self, e: Expr) -> dict[str, int] | None:
        """The enumerators of `e`'s type when it is an imported enum: a variable typed `enum X`
        or a struct field of that type."""
        while isinstance(e, Cast):
            e = e.a
        t = None
        if "types" not in self.__dict__:           # (a bare writer: structure tests)
            return None
        if isinstance(e, (Var, StackVar)):
            ct = self.types.get(e.name)
            if ct is not None and ct.ptr == 0:
                t = ct.base
        elif isinstance(e, Load):
            fa = self.structs.field(e.addr, e.bits)
            if fa is not None:
                t = self.ftype(fa[1], fa[2])
        if t and t.startswith("enum ") and "*" not in t:
            return self.an.enum(t[5:].strip())
        return None

    def enum_value(self, values: dict[str, int] | None, v: int, bits: int = 32) -> str | None:
        """An enumerator for `v` (`RED`), or an OR of flag enumerators (`MODE_A | MODE_C`)."""
        if not values:
            return None
        v &= (1 << bits) - 1
        if v >> (bits - 1):
            v -= 1 << bits
        for name, x in values.items():
            if x == v:
                return name
        flags = [(n, x) for n, x in values.items() if x > 0 and x & (x - 1) == 0]
        if v > 0 and flags and len(flags) == sum(1 for x in values.values() if x):
            parts = [n for n, x in sorted(flags, key=lambda nx: nx[1]) if v & x]
            if sum(values[n] for n in parts) == v:
                return " | ".join(parts)
        return None

    def _enum_text(self, other: Expr, c: Expr) -> str | None:
        if isinstance(c, Const):
            return self.enum_value(self.enum_of(other), c.value, c.bits)
        return None

    # ----------------------------------------------------------- bit-fields
    def _unit_bitfield(self, load: Expr, bit: int, width: int | None) -> str | None:
        """`p->flags` when `load` reads (part of) an imported struct's bit-field storage unit and
        the bits from `bit` (of the load) on, `width` of them (None: up to the load's top), are
        exactly one bit-field."""
        while isinstance(load, Cast):
            load = load.a
        if "structs" not in self.__dict__:
            return None
        if isinstance(load, (Var, StackVar)):            # `v1 = p->unit` read once, used twice
            load = self.structs.defs.get(load.name)
            while isinstance(load, Cast):
                load = load.a
        if not isinstance(load, Load):
            return None
        from .structs import split_addr
        sp = split_addr(load.addr)
        if sp is None:
            return None
        st = self.structs.struct_of(sp[0])
        if st is None:
            return None
        fields = self.an.struct_names.get(st.name, {}).get("bitfields")
        if not fields:
            return None
        width = load.bits - bit if width is None else width
        for f in st.fields.values():
            bfs = fields.get(f.name)
            if bfs and f.offset <= sp[1] < f.end:
                pos = (sp[1] - f.offset) * 8 + bit
                for name, b, w in bfs:
                    if b == pos and w == width and pos + width <= (sp[1] - f.offset) * 8 + load.bits:
                        return f"{self.sbase(sp[0], st)}->{name}"
        return None

    def _unit_of(self, e: Expr) -> Load | None:
        """The memory read `e` is (through casts, or a variable set once from it)."""
        while isinstance(e, Cast):
            e = e.a
        if isinstance(e, (Var, StackVar)):
            e = self.structs.defs.get(e.name)
            while isinstance(e, Cast):
                e = e.a
        return e if isinstance(e, Load) else None

    def bitfield_writes(self, s: Store) -> list[str] | None:
        """A store to an imported struct's bit-field storage unit, as one assignment per bit-field
        it changes: `unit = unit & keep | (x & m) << k | c` -> `p->f = x; p->g = c;` (the
        read-modify-write a compiler makes of `p->f = x`). None when it is not exactly that."""
        if "structs" not in self.__dict__:
            return None
        from .structs import split_addr
        sp = split_addr(s.dst)
        st = self.structs.struct_of(sp[0]) if sp is not None else None
        fields = self.an.struct_names.get(st.name, {}).get("bitfields") if st is not None else None
        if not fields:
            return None
        size = s.bits
        # (a container can overlap the next unit: `unsigned int a : 4` then a `short` unit at +2)
        inside, partly = [], []
        for unit in st.fields.values():
            if inside or not fields.get(unit.name) or not unit.offset <= sp[1] < sp[1] + size // 8 <= unit.end:
                continue
            base = (sp[1] - unit.offset) * 8
            near = [(n, b - base, w) for n, b, w in fields[unit.name] if b < base + size and b + w > base]
            partly = [(p, w) for _, p, w in near if p < 0 or p + w > size]   # its bits there must be kept
            inside = [x for x in near if 0 <= x[1] and x[1] + x[2] <= size]
        if not inside:
            return None
        terms: list[Expr] = []

        def flat(e):
            while isinstance(e, Cast) and e.kind in ("low", "zext"):
                e = e.a
            if isinstance(e, BinOp) and e.op == "|":
                flat(e.a)
                flat(e.b)
            else:
                terms.append(e)
        flat(s.src)
        keep, const, values, kept_var = 0, 0, [], None
        full = (1 << size) - 1
        for t in terms:
            if isinstance(t, Const):
                const |= t.value & full
                continue
            if isinstance(t, BinOp) and t.op == "&" and isinstance(t.b, Const):
                old = self._unit_of(t.a)
                if old is not None and old.addr == s.dst and old.bits >= size:
                    if keep:
                        return None
                    keep = t.b.value & full
                    a = t.a
                    while isinstance(a, Cast):
                        a = a.a
                    kept_var = a if isinstance(a, Var) else None
                    continue
            k = 0
            if isinstance(t, BinOp) and t.op == "<<" and isinstance(t.b, Const):
                t, k = t.a, t.b.value
                while isinstance(t, Cast) and t.kind in ("low", "zext"):
                    t = t.a
            if not 0 <= k < size:
                return None
            m = t.b.value if isinstance(t, BinOp) and t.op == "&" and isinstance(t.b, Const) else 0
            if m and m & (m + 1) == 0 and k + m.bit_length() <= size:
                values.append([k, m.bit_length(), t.a, False])
            else:
                values.append([k, size - k, t, False])
        for p, w in partly:
            lo, hi = max(p, 0), min(p + w, size)
            fm = ((1 << (hi - lo)) - 1) << lo
            if keep & fm != fm or const & fm or any(v[0] < hi and v[0] + v[1] > lo for v in values):
                return None
        ptr = self.sbase(sp[0], st)
        out = []
        for name, p, w in sorted(inside, key=lambda x: x[1]):
            fm = ((1 << w) - 1) << p
            hits = [v for v in values if v[0] < p + w and v[0] + v[1] > p]
            if keep & fm == fm:
                if hits or const & fm:
                    return None
                continue
            if keep & fm:
                return None                      # part of the field kept, part written
            if not hits:
                out.append(f"{ptr}->{name} = {number((const >> p) & ((1 << w) - 1))};")
                continue
            if len(hits) != 1 or hits[0][0] != p or hits[0][1] != w or const & fm:
                return None
            hits[0][3] = True
            x = hits[0][2]
            while isinstance(x, Cast) and x.kind in ("low", "zext") and x.bits >= w:
                x = x.a
            out.append(f"{ptr}->{name} = {self.expr(_bare(x))};")
        if not out or not all(v[3] for v in values):
            return None
        if kept_var is not None and not self._unit_unchanged(kept_var.name, s, sp):
            return None
        self._bf_kept = kept_var
        return out

    def _unit_unchanged(self, name: str, s: Store, sp) -> bool:
        """No store can change the bytes `s` writes between `name = <them>` and `s`: both in one
        block with no such store between, else no such store anywhere in the function."""
        from .structs import split_addr
        lo, hi = sp[1], sp[1] + s.bits // 8

        def clobbers(o) -> bool:
            if not isinstance(o, Store):
                return False
            op = split_addr(o.dst)
            return op is None or op[0] == sp[0] and op[1] < hi and op[1] + o.bits // 8 > lo
        for b in self.p.fn.blocks.values():
            d = next((k for k, o in enumerate(b.stmts) if isinstance(o, Assign) and isinstance(o.dst, Var)
                      and o.dst.name == name), None)
            w = next((k for k, o in enumerate(b.stmts) if isinstance(o, Store) and o.addr == s.addr
                      and o.dst == s.dst), None)
            if d is not None and w is not None and d < w:
                return not any(clobbers(o) for o in b.stmts[d + 1:w])
        return not any(clobbers(o) for o in self.p.fn.stmts() if not (o.addr == s.addr and o.dst == s.dst))

    def _drop_unit_reads(self):
        """`v1 = *(char *)a1;` read once for bit-fields that are all shown as `a1->version`,
        `a1->ihl`: the variable is left only in its declaration and that assignment -- drop both."""
        if not any(d.get("bitfields") for d in self.an.struct_names.values()):
            return
        from .structs import split_addr
        for st in self.p.fn.stmts():
            if not (isinstance(st, Assign) and isinstance(st.dst, Var) and st.dst.name in self.names):
                continue
            ld = st.src
            while isinstance(ld, Cast):
                ld = ld.a
            sp = split_addr(ld.addr) if isinstance(ld, Load) else None
            u = self.structs.struct_of(sp[0]) if sp is not None else None
            if u is None or not self.an.struct_names.get(u.name, {}).get("bitfields"):
                continue
            name = self.vname(st.dst.name)
            word = re.compile(rf"\b{re.escape(name)}\b")
            hits = [k for k, ln in enumerate(self.out) if word.search(ln.text)]
            if len(hits) != 2:
                continue
            decl, asg = (self.out[k].text for k in hits)
            if decl.endswith((f" {name};", f"*{name};")) and asg.startswith(f"{name} = "):
                for k in reversed(hits):
                    del self.out[k]
        # declarations all gone: no blank line under the brace
        if len(self.out) > 2 and self.out[1].text == "{" and self.out[2].text == "" and self.out[2].depth == 1:
            del self.out[2]

    def _bitfield_stores(self):
        """Find the stores `bitfield_writes` shows as field assignments (before the body is
        written), and hide the read of the old unit when that store was its only use (`v1 =
        *(char *)(p + 3)` at -O2)."""
        if not any(d.get("bitfields") for d in self.an.struct_names.values()):
            return
        stmts = list(self.p.fn.stmts())
        uses: dict[str, int] = {}
        for s in stmts:
            for top in ir.stmt_exprs(s):
                for x in ir.walk(top):
                    if isinstance(x, Var):
                        uses[x.name] = uses.get(x.name, 0) + 1
        for s in stmts:
            if isinstance(s, Store):
                self._bf_kept = None
                if self.bitfield_writes(s) is not None:
                    if self._bf_kept is not None and uses.get(self._bf_kept.name) == 1:
                        self._bf_vars.add(self._bf_kept.name)

    def _bit_unit(self, st, f) -> bool:
        """`f` is the storage of bit-fields (C has no name for it, nor its address): memory there
        that is not one bit-field is shown as plain memory."""
        return f is not None and bool(self.an.struct_names.get(st.name, {}).get("bitfields", {}).get(f.name))

    def bitfield(self, e: Expr) -> str | None:
        """A read of one bit-field: `(unit >> k) & (2^w - 1)`, `unit & (2^w - 1)`, `unit >> k`
        (the top bits)."""
        while isinstance(e, Cast) and e.kind in ("low", "zext"):
            e = e.a
        if isinstance(e, BinOp) and e.op == "&" and isinstance(e.b, Const):
            m = e.b.value & ((1 << e.b.bits) - 1)
            if m and m & (m + 1) == 0:
                x = e.a
                while isinstance(x, Cast) and x.kind in ("low", "zext"):
                    x = x.a
                if isinstance(x, BinOp) and x.op in (">>u", ">>s") and isinstance(x.b, Const):
                    return self._unit_bitfield(x.a, x.b.value, m.bit_length())
                return self._unit_bitfield(x, 0, m.bit_length())
        if isinstance(e, BinOp) and e.op == ">>u" and isinstance(e.b, Const):
            return self._unit_bitfield(e.a, e.b.value, e.bits - e.b.value)
        return None

    # ------------------------------------------------------------- structs
    def sname(self, st) -> str:
        shown = self.an.struct_names.get(st.name, {}).get("name") or st.name
        self.shown_structs[shown] = st.name
        return shown

    def sbase(self, base: Expr, st) -> str:
        """The pointer `base` in `base->field` of struct `st`: a value read from memory that isn't a
        field or global of that pointer type (an element of an integer array, `a1[3]`) is cast to it."""
        text = self.expr(base, PREC_POSTFIX)
        # (a global's element printed as a raw read, `*(int64_t *)(i * 8 + 0x4040)`: no type either)
        if isinstance(base, Load) and (not self.structs.typed_as(base, st) or text.lstrip("(").startswith("*(")):
            return f"((struct {self.sname(st)} *){self.expr(base, PREC_UNARY)})"
        return text

    def ftype(self, st, f) -> str | None:
        """The user's type of a field; a struct it names is shown by its current name."""
        t = self.structs.field_type(st, f)
        if t and t.startswith("struct "):
            target = self.structs.find(t[7:].rstrip(" *"))
            if target is not None:
                return f"struct {self.sname(target)} " + "*" * t.count("*")
        return t

    def fname(self, st, f) -> str:
        shown = self.an.struct_names.get(st.name, {}).get("fields", {}).get(f.name) or f.name
        pairs = self.shown_fields.setdefault(shown, [])
        if (st.name, f.name) not in pairs:
            pairs.append((st.name, f.name))
        return shown

    # ------------------------------------------------------------- naming
    MAIN_PARAMS = (("argc", "int"), ("argv", "char **"), ("envp", "char **"))

    def _is_main(self) -> bool:
        return base_name(self.an.name(self.p.fn.addr) or self.p.fn.name) == "main"

    def _spread_types(self, names: list[str]):
        """Copies of these variables (`var_28 = argv`) get their type."""
        todo = list(names)
        while todo:
            n = todo.pop()
            t = self.types.get(n)
            for st in self.p.fn.stmts():
                if isinstance(st, Assign) and isinstance(st.src, (Var, StackVar)) and st.src.name == n and \
                        isinstance(st.dst, (Var, StackVar)) and st.dst.bits == st.src.bits and \
                        str(self.types.get(st.dst.name)) != str(t):
                    cur = self.types.get(st.dst.name)
                    if cur is None or cur.base in (int_type(self.ptr_bits), "char", "int") and cur.ptr <= 1:
                        self.types[st.dst.name] = t
                        todo.append(st.dst.name)

    def _param_hints(self) -> dict[str, CType]:
        """The parameters' types a prototype gives (a header's, the user's), by variable: `p + i`
        then reads `p[i]` (type inference alone may take the index for the pointer)."""
        wanted = self.an.var_types.get(self.p.fn.addr, {})
        out: dict[str, CType] = {}

        def put(var: str, t: str):
            try:
                ct = parse_ctype(self.an.resolve_type(t))
            except ValueError:
                return
            if not ct.base.startswith(("struct ", "enum ")) or ct.ptr:
                out[var] = ct
        plan = self._agg
        if plan is not None:
            for prm in plan.params:
                for x in prm.pieces:
                    if x.ctype:
                        put(self._agg_vars[x.loc], x.ctype)
                if not prm.is_struct:
                    put(self._agg_vars[prm.loc], prm.ctype)
            return out
        if self._is_main():
            return out
        for k, r in enumerate(self.p.params):
            t = wanted.get(f"a{k + 1}")
            if t:
                put(r, t)
        return out

    @property
    def _agg(self):
        """The prototype's structs by value (aggabi.Plan), or None."""
        return getattr(self.p, "agg", None)

    @property
    def _agg_vars(self) -> dict:
        return getattr(self.p, "agg_vars", None) or {}

    def _name_agg_params(self) -> bool:
        """A prototype with structs by value (aggabi): parameters by their place in C -- a struct's
        registers / stack words are its fields (`a1.x`), the result pointer is `result`."""
        plan, where = self._agg, self._agg_vars
        if plan is None:
            return False
        if plan.ret_memory:
            self.names[where[plan.ret_ptr]] = "result"
        for k, prm in enumerate(plan.params):
            if not prm.is_struct and prm.lane:
                # a float in the high half of its register (ARM VFP s3 in d1): those bits are it
                self.lane_params[(where[prm.loc], prm.lane)] = f"a{k + 1}"
                continue
            if not prm.is_struct:
                self.names[where[prm.loc]] = f"a{k + 1}"
                continue
            base = f"__agg{k}"
            self.names[base] = f"a{k + 1}"
            if prm.ref is not None:
                # passed by reference (AArch64): the pointer the callee gets reads as the struct
                # itself (`a1.b`; `&a1` where the address itself is used) -- see emit()
                token = f"__REF{k}__"
                self.names[where[prm.ref]] = token
                self.ref_subst[token] = base
                continue
            for x in prm.pieces:
                var = where[x.loc]
                slot = next((sl for sl in self.p.frame.slots.values() if sl.name() == var), None) \
                    if isinstance(x.loc, int) else None
                if slot is not None and slot.width * 8 != x.bits:
                    # a stack word that is not one field (gcc copies structs a word at a time): the
                    # struct's bytes there
                    from dataclasses import replace
                    x = replace(x, field=None, bits=slot.width * 8)
                self.agg_fields[var] = (base, x)
                try:
                    self.types[var] = parse_ctype(x.ctype) if x.ctype else CType(int_type(x.bits))
                except ValueError:
                    self.types[var] = CType(int_type(x.bits))
        return True

    def _name_agg_results(self):
        """Calls of functions with structs by value (aggabi): which they are (`agg_calls`), and for a
        struct result in registers a variable `r1` whose fields the result registers are."""
        from .aggabi import plan
        from .sigs import base_name
        self.agg_calls: dict = {}
        self.agg_locals: dict[str, str] = {}        # struct result variable -> its C type
        for s in self.p.fn.stmts():
            if not isinstance(s, CallStmt) or id(s) in self.p.hidden or not s.struct_result:
                continue                        # (only a call recovered as one: calls.py `_agg_call`)
            name = base_name(self._callee_name(s.call) or s.name or "")
            p = plan(self.an, self.p.arch, name) if name else None
            if p is None or not (p.ret_pieces or p.ret_memory):
                continue
            base = f"__r{len(self.agg_calls)}"
            self.agg_calls[id(s)] = (p, base)
            if p.ret_memory:
                continue
            self.names[base] = f"r{len(self.agg_locals) + 1}"
            self.agg_locals[base] = p.ret
            defs = dict(s.defs)
            for x in p.ret_pieces:
                d = defs.get(x.loc)
                if isinstance(d, Var):
                    self.agg_fields[d.name] = (base, x)

    def _agg_aliases(self):
        """A register variable that is only a copy of a struct's register (or of its low bits,
        or widened: `_v24 = zext128(_v9)`, `_v9 = r1's xmm0`) is that register: its reads are the
        struct's fields, and the copy says nothing."""
        self.agg_alias_stmts: set[int] = set()
        if not self.agg_fields:
            return
        defs: dict[str, list] = {}
        for st in self.p.fn.stmts():
            for d in ir.stmt_defs(st):
                if isinstance(d, (Var, StackVar)):
                    defs.setdefault(d.name, []).append(st)
        changed = True
        while changed:
            changed = False
            for st in self.p.fn.stmts():
                if not (isinstance(st, Assign) and isinstance(st.dst, Var) and st.dst.name not in self.agg_fields):
                    continue
                src, low = st.src, None
                while isinstance(src, Cast) and src.kind in ("zext", "low"):
                    low = src.bits if low is None else min(low, src.bits)
                    src = src.a
                if not isinstance(src, Var) or src.name not in self.agg_fields or len(defs.get(st.dst.name, ())) != 1 \
                        or len(defs.get(src.name, ())) > 1:
                    continue
                root, piece = self.agg_fields[src.name]
                if piece.field is not None or (low is not None and low < piece.bits):
                    continue
                self.agg_fields[st.dst.name] = (root, piece)
                self.agg_alias_stmts.add(id(st))
                changed = True

    def _name_vars(self):
        main = self._is_main() and len(self.p.params) <= 3
        self.agg_fields: dict = {}
        self.lane_params: dict[tuple[str, int], str] = {}
        self.ref_subst: dict[str, str] = {}
        agg = self._name_agg_params()
        params = [] if agg else list(self.p.params)
        if params[:1] == ["x8"] and self.p.arch.name.startswith("arm64"):
            self.names["x8"] = "result"         # (AArch64: where the caller wants a struct result)
            params = params[1:]
        for k, r in enumerate(params):
            self.names[r] = self.MAIN_PARAMS[k][0] if main else f"a{k + 1}"
            if main:
                self.types[r] = parse_ctype(self.MAIN_PARAMS[k][1])
        m = objc_method(self.an.name(self.p.fn.addr) or "")
        if m is not None and len(self.p.params) >= 2:
            # an Objective-C method: the receiver and the selector come first
            kind, cls, _sel = m
            self.names[self.p.params[0]], self.names[self.p.params[1]] = "self", "_cmd"
            self.types[self.p.params[0]] = CType(cls, 1) if kind == "-" else CType("Class")
            self.types[self.p.params[1]] = CType("SEL")
        self._name_agg_results()
        self._agg_aliases()
        n = 0
        for s in self.p.fn.stmts():
            if id(s) in self.p.hidden:
                continue
            for d in ir.stmt_defs(s):
                if isinstance(d, Var) and d.name.startswith("_v") and d.name not in self.names and \
                        d.name not in self.agg_fields:
                    n += 1
                    self.names[d.name] = f"v{n}"

    def _find_stack_structs(self):
        """Stack slots whose address a call takes as a `struct S *` (a prototype, or a function
        the user typed) with S in the project: `struct stat buf_a8;`, and the stack variables
        inside it read as its fields (`buf_a8.st_size`)."""
        self.stack_structs: dict[int, tuple[str, int]] = {}     # slot offset -> (struct, size)
        self.stack_fields: dict[str, str] = {}                  # inner slot name -> `base.field`
        self._inner_slots: set[str] = set()
        if not self.an.struct_names:
            return
        from .sigs import lookup
        conflicts: set[int] = set()
        for st in self.p.fn.stmts():
            for top in ir.stmt_exprs(st):
                for c in ir.walk(top):
                    if isinstance(c, Intrinsic) and c.name.startswith(STRUCT_COPY) and \
                            isinstance(c.args[0], StackAddr):
                        # a local struct passed by value (aggabi): `struct q var_98;` -- unless the
                        # compiler reuses the place for structs of different types
                        name = c.name[len(STRUCT_COPY):]
                        off = c.args[0].offset
                        if off in conflicts:
                            continue
                        if off in self.stack_structs and self.stack_structs[off][0] != name:
                            del self.stack_structs[off]
                            conflicts.add(off)
                        elif name in self.an.struct_names:
                            self.stack_structs[off] = (name, c.bits // 8)
                        continue
                    if not isinstance(c, ir.Call):
                        continue
                    sig = lookup(self._callee_name(c), self.an)
                    types = list(sig.types) if sig is not None else []
                    if isinstance(c.target, Const) and c.target.value in self.an.functions:
                        wanted = self.an.var_types.get(c.target.value) or {}
                        types = types or [wanted.get(f"a{k + 1}", "") for k in range(len(c.args))]
                    if isinstance(st, CallStmt) and id(st) in self.__dict__.get("agg_calls", {}) and \
                            self.agg_calls[id(st)][0].ret_memory and c is st.call:
                        # the result pointer of a function returning a struct in memory (aggabi)
                        types = [self.an.resolve_type(self.agg_calls[id(st)][0].ret).strip() + " *"]
                    for k, a in enumerate(c.args):
                        t = types[k] if k < len(types) else ""
                        if isinstance(a, Intrinsic) and a.name.startswith("structret:"):
                            a = a.args[0]
                        if isinstance(a, StackAddr) and t.startswith("struct ") and t.count("*") == 1:
                            name = t[7:].replace("*", "").strip()
                            if a.offset in conflicts:
                                continue
                            if a.offset in self.stack_structs and self.stack_structs[a.offset][0] != name:
                                del self.stack_structs[a.offset]     # (a place reused for structs of
                                conflicts.add(a.offset)              # several types: its bytes)
                                continue
                            entry = self.an.struct_names.get(name)
                            m = re.search(r"(\d+) bytes", (entry or {}).get("decl", [""])[0]) if entry else None
                            if m:
                                self.stack_structs[a.offset] = (name, int(m.group(1)))
        self.base_fields: dict[str, tuple[str, int]] = {}      # a struct's own slot read as its first field
        self.float_fields: dict[str, tuple[str, int]] = {}     # slot shown as a float field -> (type, bits)
        self.stack_puns: dict[str, tuple[str, int, int]] = {}  # inner slot -> (struct slot, offset, bits)
        self.struct_slots: set[str] = set()                     # the stack structs' own slots
        for base, (name, size) in self.stack_structs.items():
            entry = self.an.struct_names[name]
            base_slot = self.p.frame.slots.get(base)
            if base_slot is None:
                continue
            # the fields at each offset, an array's elements each (`w[1]`)
            at: dict[int, tuple[str, int]] = {}
            ctypes_at: dict[int, str] = {}
            for key, spec in entry.get("layout", {}).items():
                off, bits = int(key, 16), spec[0]
                count = spec[2] if len(spec) > 2 and isinstance(spec[2], int) else 1
                label = entry.get("fields", {}).get(f"f_{off:x}", f"f_{off:x}")
                for k in range(max(count, 1)):
                    at[off + k * bits // 8] = (label if count == 1 else f"{label}[{k}]", bits)
                    ctypes_at[off + k * bits // 8] = spec[1] or ""
            self.struct_slots.add(base_slot.name())
            if ctypes_at.get(0) in ("float", "double"):
                self.float_fields[base_slot.name()] = (ctypes_at[0], at[0][1])
            if 0 in at:
                self.base_fields[base_slot.name()] = at[0]
                self._field_float(base_slot.name(), entry, 0, at[0][1], base_slot.width * 8)
            for off, sl in self.p.frame.slots.items():
                rel = off - base
                if off == base or not 0 < rel < size or sl.kind not in ("local", "buffer"):
                    continue
                self._inner_slots.add(sl.name())
                f = at.get(rel)
                if f is not None and f[1] == sl.width * 8:
                    self.stack_fields[sl.name()] = f"{base_slot.name()}.{f[0]}"
                    if ctypes_at.get(rel) in ("float", "double"):
                        self.float_fields[sl.name()] = (ctypes_at[rel], f[1])
                    self._field_float(sl.name(), entry, rel, f[1], sl.width * 8)
                elif sl.kind == "local":
                    # a word of the struct that is not one field (copied a word at a time): its
                    # bytes there, not a variable of its own
                    self.stack_puns[sl.name()] = (base_slot.name(), rel, sl.width * 8)

    def _bit_built_not_floats(self, fparams):
        """A variable wider than the float read out of its low bits, and built only with integer
        bit operations (`x | y << 32`: two floats packed in a 64-bit register), holds bits, not a
        float: its lanes are read as floats where they are (`*(float *)&v1`)."""
        defs: dict[str, list] = {}
        for st in self.p.fn.stmts():
            if isinstance(st, Assign) and isinstance(st.dst, (Var, StackVar)):
                defs.setdefault(st.dst.name, []).append(st.src)
            else:
                for d in ir.stmt_defs(st):
                    if isinstance(d, (Var, StackVar)):
                        defs.setdefault(d.name, []).append(None)
        for name, w in list(self.ftypes.items()):
            srcs = defs.get(name)
            if name in fparams or not srcs or any(x is None for x in srcs):
                continue
            if all(isinstance(x, BinOp) and x.op in ("|", "<<", ">>u", "&") and x.bits > w and
                   not is_float_expr(x) for x in srcs):
                del self.ftypes[name]

    def _floats_into_fields(self):
        """A variable only ever copied whole into float / double variables (a stack struct's float
        field, a struct argument's float part) holds one: RISC-V loads a double constant with `ld`
        into an integer register, then stores it."""
        while True:
            into: dict[str, int] = {}
            other: set[str] = set()
            for st in self.p.fn.stmts():
                if isinstance(st, Assign) and isinstance(st.dst, (Var, StackVar)) and st.dst.name in self.ftypes \
                        and isinstance(st.src, (Var, StackVar)) and st.src.bits == st.dst.bits:
                    into[st.src.name] = st.dst.bits
                    continue
                for top in ir.stmt_exprs(st):
                    if isinstance(st, Assign) and top is st.dst:
                        continue
                    for e in ir.walk(top):
                        if isinstance(e, (Var, StackVar)):
                            other.add(e.name)
            new = [(n, b) for n, b in into.items() if n not in other and n not in self.ftypes and b in (32, 64)
                   and not (self.types.get(n) is not None and self.types[n].ptr)]
            if not new:
                return
            for name, bits in new:
                self.ftypes[name] = bits
                self.types[name] = CType(float_ctype(bits))

    def _field_float(self, slot: str, entry: dict, rel: int, bits: int, width: int):
        """A stack struct's float / double field: the slot holding it is one (`var_b8.x = 1.0`,
        not the constant's bits)."""
        ct = (entry.get("layout", {}).get(f"{rel:#x}") or [0, ""])[1]
        if ct in ("float", "double") and bits == width and slot not in self.ftypes:
            self.ftypes[slot] = bits
            self.types[slot] = CType(ct)

    def vname(self, name: str) -> str:
        """Display name of a variable: the user's name, else the generated one (`v3`, `a1`, `var_c`)."""
        pun = self.__dict__.get("stack_puns", {}).get(name)
        if pun is not None:                          # bytes of a stack struct: `*(int64_t *)((char *)&s + 8)`
            base, rel, bits = pun
            return f"*({int_type(bits)} *)((char *)&{self.vname(base)} + {rel})"
        agg = self.__dict__.get("agg_fields", {}).get(name)
        if agg is not None:                          # part of a struct parameter: `a1.x`
            base, piece = agg
            if piece.field is not None:
                return f"{self.vname(base)}.{piece.field}"
            t = int_type(piece.bits)
            if piece.off * 8 % piece.bits == 0:
                return f"(({t} *)&{self.vname(base)})[{piece.off * 8 // piece.bits}]"
            return f"*({t} *)((char *)&{self.vname(base)} + {piece.off})"
        field = self.__dict__.get("stack_fields", {}).get(name)
        if field is not None:                        # a field of a stack struct: `buf_a8.st_size`
            base, _, rest = field.partition(".")
            return f"{self.vname(base)}.{rest}"
        gen = self.names.get(name, name)
        shown = self.user.get(gen) or self.__dict__.get("auto", {}).get(gen, gen)
        self.shown[shown] = gen
        return shown

    # -------------------------------------------------------- expressions
    def symbol(self, v: int) -> str | None:
        if not v:
            return None
        n = self.an.name(v)
        if n and "(" in n:                      # demangled C++: `Cls::method(int)` -> `Cls::method`
            from ..demangle import short_name
            n = short_name(n)
        return _c_ident(base_name(n)) if n else None

    def _user_format(self, c: Const) -> str | None:
        """The number as the user chose to show it (H / R / B on the number), keyed by the value as shown."""
        if not self.an.num_formats:
            return None
        v = c.value
        nums = self.an.num_formats.get(self.p.fn.addr, {})
        shown = c.signed if c.bits >= 8 and v >> (c.bits - 1) and c.signed > -0x10000 else v
        fmt = nums.get(str(shown)) or nums.get(str(v))
        if fmt is None:
            return None
        from ..numfmt import format_number
        return format_number(v, fmt, c.bits)

    def const(self, c: Const) -> str:
        v = c.value
        text = self._user_format(c)
        if text is not None:
            return text
        if c.bits == self.ptr_bits and v and self.an.bin.is_mapped(v):
            lit = self.string(v)
            if lit is not None:
                return lit
            sym = self.symbol(v)
            if sym:
                return sym if v in self.an.functions else f"&{sym}"
        if c.bits == self.ptr_bits and v:
            inside = self._inside_object(v)
            if inside is not None:                # in or just past a data object (an end pointer)
                return f"(char *)&{inside[0]} + {number(inside[1])}"
        if c.bits >= 8 and v >> (c.bits - 1) and c.signed > -0x10000:
            return "-" + number(-c.signed)
        return number(v)

    def _inside_object(self, v: int) -> tuple[str, int] | None:
        """(object symbol, offset) for an address inside a sized data object or one past its
        end (`&pool[4]`, a loop's end pointer)."""
        objs = self.__dict__.get("_objs")
        if objs is None:
            import bisect
            objs = sorted((s.addr, s.size, s.name) for s in self.an.bin.symbols.values()
                          if s.kind == "object" and s.size)
            self._objs = objs
            self._obj_starts = [o[0] for o in objs]
            self._bisect = bisect
        k = self._bisect.bisect_left(self._obj_starts, v) - 1
        if k < 0:
            return None
        a, size, name = self._objs[k]
        if a < v <= a + size:
            return base_name(self.an.name(a) or name), v - a
        return None

    def string(self, v: int) -> str | None:
        from ..analysis.strings import escape
        from .refs import _kind
        s = self.an.string_at(v)
        if s is not None:
            return f'"{escape(s.value)}"'
        # other literals (short ones the string scan skips: "> ", "%d") must start a string:
        # a NUL before them -- not the middle of one, which a small integer in a PIE often hits
        prev = self.an.bin.read(v - 1, 1)
        if prev != b"\0":
            return None
        if _kind(self.an, v) == "string":
            return f'"{escape(self.an.bin.read_cstring(v, 256))}"'
        sec = self.an.bin.section_at(v)
        if sec is not None and sec.loaded and not sec.x and not getattr(sec, "w", False):
            text = self.an.bin.read_cstring(v, 256)
            if text and text.isprintable():
                return f'"{escape(text)}"'
        return None

    def _declared_string(self, v: int) -> str | None:
        from ..analysis.strings import escape
        sec = self.an.bin.section_at(v)
        if sec is None or not sec.loaded or sec.x:
            return None
        text = self.an.bin.read_cstring(v, 256)
        return f'"{escape(text)}"' if text and all(ch.isprintable() or ch in "\n\t\r" for ch in text) else None

    def _num(self, c: Const) -> str:
        if c.bits >= 8 and c.value >> (c.bits - 1) and c.signed > -0x10000:
            return "-" + number(-c.signed)
        return number(c.value)

    def is_addr(self, v: int) -> bool:
        return bool(v) and self.an.bin.is_mapped(v) and v >= 0x100

    def mem(self, addr: Expr, bits: int) -> str:
        """An lvalue/rvalue for the `bits`-wide memory at `addr`."""
        size = bits // 8
        if bits == 80:                  # a long double: ten bytes, twelve or sixteen apart in arrays
            size = 16 if self.ptr_bits == 64 else 12
        if isinstance(addr, Const):
            sym = self.symbol(addr.value)
            if sym:
                # the first element of an array object (`pool[0]`): the bare name is the array
                s = self.an.bin.symbols.get(addr.value)
                if s is not None and s.kind == "object" and s.size > size and s.size % size == 0:
                    return f"{sym}[0]"
                return sym
            # a GOT slot read on its own (kept in a register): the address of the import
            imp = self.an.bin.imports_by_got.get(addr.value)
            if imp is not None and imp.name and bits == self.an.bin.bits:
                return f"&{base_name(imp.name)}"
            if self.string(addr.value) is not None and not self.an.string_at(addr.value):
                # data read whole that happens to look like text (a stripped `stdout`'s
                # pointer bytes): an address, not a string literal
                return f"*({_mem_type(bits)} *){number(addr.value)}"
        if isinstance(addr, Load) and isinstance(addr.addr, Const):
            # through a GOT slot: `*(*(stdout@got))` is the imported object itself
            imp = self.an.bin.imports_by_got.get(addr.addr.value)
            if imp is not None and imp.name:
                return base_name(imp.name)
        if isinstance(addr, StackAddr) and addr.offset in self.__dict__.get("stack_structs", {}):
            entry = self.an.struct_names[self.stack_structs[addr.offset][0]]   # its first field
            lay = entry.get("layout", {}).get("0x0")
            if lay and lay[0] == bits:
                return f"{self.vname(addr.name)}.{entry['fields'].get('f_0', 'f_0')}"
        ivar = self._objc_ivar(addr)
        if ivar is not None:
            return ivar
        fa = self.structs.field(addr, bits)
        if fa is not None and not self._bit_unit(*fa[1:]):
            return f"{self.sbase(fa[0], fa[1])}->{self.fname(*fa[1:])}"
        ar = self.structs.array_ref(addr, bits)
        if ar is not None and not self._has_ptr(_bare(ar[3])):
            base, st, f, idx = ar
            return f"{self.sbase(base, st)}->{self.fname(st, f)}[{self.expr(_bare(idx))}]"
        if self.an.bin.endian == "little":
            pa = self.structs.part_of_field(addr, bits)
            if pa is not None and not self._bit_unit(*pa[1:]):     # the low bytes of a wider field
                return f"*({_mem_type(bits)} *)&{self.sbase(pa[0], pa[1])}->{self.fname(*pa[1:])}"
        ct = self._const_table_ref(addr, bits)
        if ct is not None:                      # a lookup table in read-only data (`CSWTCH`)
            return ct
        idx = self._indexed(addr, size)
        if idx is not None and not self._has_ptr(idx[1]):   # (an index that is a pointer: not C)
            base, i = idx
            return f"{base}[{self.expr(i)}]"
        if isinstance(addr, BinOp) and addr.op == "+" and isinstance(addr.a, StackAddr) and \
                isinstance(addr.b, Const) and addr.b.value % size == 0:
            slot = self.p.frame.slots.get(addr.a.offset)
            if slot is not None and slot.kind != "buffer" and \
                    addr.a.offset not in self.__dict__.get("stack_structs", {}):
                # a word of a wider local (`((int *)&var_20)[1]`: the high half of a double)
                return f"(({_mem_type(bits)} *)&{self.vname(addr.a.name)})[{addr.b.value // size}]"
        base = addr if isinstance(addr, (Var, StackVar)) else None
        if base is not None:
            t = self.types.get(base.name)
            if t is not None and t.ptr == 1 and (t.base == _mem_type(bits) or self._float_of(t.base, bits)) \
                    or t is not None and t.ptr >= 2 and bits == self.ptr_bits:
                return f"*{self.expr(base, PREC_UNARY)}"
        return f"*({_mem_type(bits)} *){self.expr(addr, PREC_UNARY)}"

    @staticmethod
    def _float_of(base: str, bits: int) -> bool:
        return base == "double" and bits == 64 or base == "float" and bits == 32 or \
            base == "long double" and bits == 80

    @staticmethod
    def _split_index(addr: Expr, size: int) -> tuple[int, Expr] | None:
        """(constant base, index) for `base + i*size` / `base + (i << k)`."""
        if not (isinstance(addr, BinOp) and addr.op == "+"):
            return None
        for base, off in ((addr.a, addr.b), (addr.b, addr.a)):
            if not isinstance(base, Const):
                continue
            if isinstance(off, BinOp) and off.op == "*" and isinstance(off.b, Const) and off.b.value == size:
                return base.value, off.a
            if isinstance(off, BinOp) and off.op == "<<" and isinstance(off.b, Const) and 1 << off.b.value == size:
                return base.value, off.a
            if size == 1 and not isinstance(off, Const):
                return base.value, off
        return None

    def const_tables(self) -> dict[int, tuple[int, int]]:
        """Lookup tables in read-only data the function indexes with a bounded index -- gcc turns
        `switch (d) { case 0: return 2; ... }` into one (`CSWTCH.49[d]`) -- as table address ->
        (element bits, count): the pseudocode declares them with their contents, so it does not
        read the binary's memory. The count comes from the bounds check (`if (d <= 6)`);
        elements of 1, 2 or 4 bytes (wider ones are often pointers or doubles), no symbol there."""
        got = self.__dict__.get("_ctables")
        if got is not None:
            return got
        got = self._ctables = {}
        b = self.an.bin
        bounds: dict[Expr, int] = {}
        loads = []
        for st in self.p.fn.stmts():
            for top in ir.stmt_exprs(st):
                for x in ir.walk(top):
                    if isinstance(x, BinOp) and x.op in ("<u", "<=u"):
                        if isinstance(x.b, Const):
                            bounds[_bare(x.a)] = x.b.value + (x.op == "<=u")
                        elif isinstance(x.a, Const):          # `6 <u d`: d past the table
                            bounds[_bare(x.b)] = x.a.value + (x.op == "<u")
                    elif isinstance(x, Load) and x.bits in (8, 16, 32):
                        loads.append(x)
        for x in loads:
            sp = self._split_index(x.addr, x.bits // 8)
            if sp is None:
                continue
            base, idx = sp
            n = bounds.get(_bare(idx))
            sec = b.section_at(base)
            if not n or not 1 <= n <= 1024 or sec is None or sec.w or sec.x or not sec.loaded or \
                    base + n * x.bits // 8 > sec.end or self.symbol(base) or self.string(base) is not None:
                continue
            if got.get(base, (x.bits, 0))[0] == x.bits:
                got[base] = (x.bits, max(n, got.get(base, (0, 0))[1]))
        return got

    def _const_table_ref(self, addr: Expr, bits: int) -> str | None:
        sp = self._split_index(addr, bits // 8)
        if sp is None or self.const_tables().get(sp[0], (None,))[0] != bits:
            return None
        return f"tbl_{sp[0]:x}[{self.expr(_bare(sp[1]))}]"

    def _indexed(self, addr: Expr, size: int):
        """(base text, index) for `base + i*size` where base is a symbol or a matching pointer."""
        if not (isinstance(addr, BinOp) and addr.op == "+"):
            return None
        for base, off in ((addr.a, addr.b), (addr.b, addr.a)):
            i = None
            if isinstance(off, BinOp) and off.op == "*" and isinstance(off.b, Const) and off.b.value == size:
                i = off.a
            elif isinstance(off, BinOp) and off.op == "<<" and isinstance(off.b, Const) and 1 << off.b.value == size:
                i = off.a
            elif size == 1 and not isinstance(off, Const):
                i = off
            elif isinstance(off, Const) and off.value % size == 0 and self._ptr_size(base) == size:
                i = Const(off.value // size, off.bits)
            if i is None:
                continue
            if isinstance(base, Const):
                sym = self.symbol(base.value)
                if sym:
                    return sym, _bare(i)
            if isinstance(base, (Var, StackVar)):
                t = self.types.get(base.name)
                if t is not None and t.ptr == 1 and (t.base == int_type(size * 8) or self._float_of(t.base, size * 8)) \
                        or t is not None and t.ptr >= 2 and size * 8 == self.ptr_bits:
                    return self.vname(base.name), _bare(i)
            if isinstance(base, StackAddr):
                return self.vname(base.name), _bare(i)
        return None

    def expr(self, e: Expr, prec: int = 0) -> str:
        text, p = self._expr(e)
        return f"({text})" if p < prec else text

    # ------------------------------------------------------------ floating point
    def _float_var(self, e: Expr) -> bool:
        return isinstance(e, (Var, StackVar)) and e.name in self.ftypes

    def _unwrap_float(self, e: Expr, loose: bool = False) -> Expr:
        """`low64(x)` / `zext128(x)` around a float: C sees just the float. `loose`: where a float
        is expected anyway, also around constants and memory."""
        while isinstance(e, Cast) and e.kind in ("low", "zext") and (
                self._float_var(e.a) or is_float_expr(e.a) or
                loose and isinstance(e.a, (Cast, Const, Load))):
            e = e.a
        return e

    def fexpr(self, e: Expr, prec: int = 0, bits: int | None = None) -> str:
        """`e` where a float of `bits` (default: its width) is expected: constants are literals,
        memory is read as `double` / `float`."""
        w = bits or e.bits
        if self.p.arch.name == "arm-aapcs-vfp":
            sp = self._vfp_param(e)
            if sp is not None:
                return self.vname(sp)
        if w in (32, 64):
            lane = self._agg_lane(e, w, True)
            if lane is not None:                # a float field out of its struct's register: `a1.y`
                return lane
            lane = self._float_lane(e, w)
            if lane is not None:
                return lane
            if isinstance(e, Extract):
                x = lane_of(e, 0, w)            # (a float that was packed into a wider value: that float)
                if x is not None and not isinstance(x, (Extract, Cast)) and x is not e:
                    return self.fexpr(x, prec, w)
        e = self._unwrap_float(e, True)
        while _x87_conv(e) and not isinstance(self._unwrap_float(e.args[0], True), (Const, Load)):
            e = self._unwrap_float(e.args[0], True)         # (see _fintrinsic)
        if _x87_conv(e):
            e, w = self._unwrap_float(e.args[0], True), e.args[0].bits
        if isinstance(e, Const):
            from .fp import literal
            fw = 32 if w == 32 else 80 if w == 80 and e.bits == 80 else 64    # (a double where a long double goes)
            v = literal(e.value & ((1 << fw) - 1), fw)
            return f"({v})" if v.startswith("-") and prec > PREC_UNARY else v
        v = e.a if isinstance(e, Cast) and e.kind == "low" and isinstance(e.a, (Var, StackVar)) else e
        if isinstance(v, (Var, StackVar)) and w in (32, 64) and v.bits >= w and not self._lv_float(v) and \
                v.name not in self.__dict__.get("agg_fields", {}) and \
                v.name not in self.__dict__.get("stack_fields", {}) and \
                v.name not in self.__dict__.get("base_fields", {}) and \
                v.name not in self.__dict__.get("stack_puns", {}):
            t = self.types.get(v.name)
            if t is None or not (t.ptr or t.base.startswith("struct ")):
                # an integer variable read as a float: its bits are one (conversions are sitofp)
                text = f"*({float_ctype(w)} *)&{self.vname(v.name)}"
                return f"({text})" if prec > PREC_UNARY else text
        if isinstance(e, Load) and e.bits in (32, 64, 80):
            from .fpconst import _ro_value
            c = _ro_value(self.an, e)
            if c is not None and self.symbol(e.addr.value) is None:      # a constant in .rodata
                return self.fexpr(c, prec, e.bits)
            text = self.mem(e.addr, e.bits)
            ft = float_ctype(e.bits)
            raw = f"*({int_type(e.bits)} *)"
            if text.startswith(raw):
                text = f"*({ft} *)" + text[len(raw):]
            elif text.startswith(f"(({int_type(e.bits)} *)"):     # (`((int64_t *)&v)[1]`: a double there)
                text = f"(({ft} *)" + text[len(f"(({int_type(e.bits)} *)"):]
            return f"({text})" if prec > PREC_UNARY and text.startswith("*") else text
        if isinstance(e, BinOp) and e.op in ("|", "<<", "&", "^", ">>u") and e.bits == w and w in (32, 64):
            # an integer computation of the bits (halves put together): those bits are the float
            return self._as_float(e, w)
        return self.expr(e, prec)

    _FCMP_C = {"f<": "<", "f<=": "<=", "f==": "==", "f!=": "!=", "f<u": "<", "f<=u": "<=", "f==u": "==",
               "f!=o": "!="}
    _FARITH_C = {"f+": ("+", 12), "f-": ("-", 12), "f*": ("*", 13), "f/": ("/", 13)}
    _FCASTS = {"sitofp", "uitofp", "fptosi", "fptoui", "fpconv"}

    def _fbinop(self, e: BinOp) -> tuple[str, int]:
        if e.op in self._FARITH_C:
            op, p = self._FARITH_C[e.op]
            return f"{self.fexpr(e.a, p)} {op} {self.fexpr(e.b, p + 1)}", p
        if e.op in ("funord", "ford"):
            text = f"isunordered({self.fexpr(e.a)}, {self.fexpr(e.b)})"
            return (text, PREC_POSTFIX) if e.op == "funord" else (f"!{text}", PREC_UNARY)
        if e.op in ("f<u", "f<=u"):
            # unordered or less (than or equal): exactly "not greater (than or equal)" in C, NaN included
            neg = ">=" if e.op == "f<u" else ">"
            return f"!({self.fexpr(e.a, 10)} {neg} {self.fexpr(e.b, 11)})", PREC_UNARY
        a, b, op = e.a, e.b, self._FCMP_C[e.op]
        if isinstance(self._unwrap_float(a), Const) and not isinstance(self._unwrap_float(b), Const):
            a, b, op = b, a, FLIP.get(op, op)
        elif op in ("<", "<="):                   # `b < a` reads better as `a > b` when a is a name
            if not isinstance(self._unwrap_float(a), (Var, StackVar)) and \
                    isinstance(self._unwrap_float(b), (Var, StackVar)):
                a, b, op = b, a, FLIP[op]
        return f"{self.fexpr(a, 10)} {op} {self.fexpr(b, 11)}", 10

    def _fintrinsic(self, e: Intrinsic) -> tuple[str, int]:
        x = e.args[0]
        if e.name in ("sitofp", "uitofp"):
            t = "double" if e.bits == 64 else "float"
            if e.name == "sitofp" and isinstance(x, Cast) and x.kind == "zext" and x.a.bits < x.bits:
                # a zero-extended narrower integer converted as a signed wider one: an unsigned one
                inner = self.expr(_bare(x.a), PREC_UNARY)
                if not self._unsigned(x.a):
                    inner = f"({int_type(x.a.bits, True)}){inner}"
                return f"({t}){inner}", PREC_UNARY
            inner = self.expr(_bare(x), PREC_UNARY)
            if e.name == "uitofp" and not self._unsigned(x):
                inner = f"({int_type(x.bits, True)}){inner}"
            return f"({t}){inner}", PREC_UNARY
        if e.name in ("fptosi", "fptoui"):
            return f"({int_type(e.bits, e.name == 'fptoui')}){self.fexpr(x, PREC_UNARY)}", PREC_UNARY
        if e.name == "fpconv":
            t = float_ctype(e.bits)
            if isinstance(x, (Var, StackVar)) and self.ftypes.get(x.name) == e.bits:
                return self._expr(x)               # (PowerPC: a float variable held as a double)
            if _x87_conv(e):
                # a long double and the double the x87 lifter models its registers as: C converts
                # implicitly, and the x87 computes in long double anyway
                if isinstance(self._unwrap_float(x, True), (Const, Load)):
                    return self.fexpr(x, PREC_UNARY), PREC_UNARY
                return self._expr(x)
            return f"({t}){self.fexpr(x, PREC_UNARY)}", PREC_UNARY
        name = e.name
        if name in ("sqrt", "fabs", "rint", "floor", "ceil", "trunc") and self._long_double(x):
            name += "l"                 # (32-bit x86: the x87 serves doubles and long doubles alike)
        return f"{name}({', '.join(self.fexpr(a) for a in e.args)})", PREC_POSTFIX

    def _long_double(self, e: Expr) -> bool:
        """`e` computes with a long double: an x87 conversion of one or a long double variable."""
        return any(_x87_conv(x) and x.args[0].bits == 80 or isinstance(x, Load) and x.bits == 80 or
                   isinstance(x, (Var, StackVar)) and self.ftypes.get(x.name) == 80 for x in ir.walk(e))

    def _vfp_param(self, e: Expr) -> str | None:
        """ARM hard-float: `low32(d1)` / the high half of `d1` read on entry is the float
        parameter passed in s2 / s3."""
        if isinstance(e, Var) and e.bits == 32:                 # narrowed to the float it holds
            v, odd = e, 0
        elif isinstance(e, Cast) and e.kind == "low" and e.bits == 32:
            v, odd = e.a, 0
        elif isinstance(e, Extract) and e.lo == 32 and e.bits == 32:
            v, odd = e.a, 1
        else:
            return None
        if isinstance(v, Var) and v.name[:1] == "d" and v.name[1:].isdigit():
            s = f"s{2 * int(v.name[1:]) + odd}"
            if s in self.p.params:
                return s
        return None

    def _double_word(self, e: Expr) -> str | None:
        """A word of a double variable's bits (RV32 copies doubles through core registers a word at
        a time): `((unsigned int *)&x)[0]`, the low word on a little-endian target."""
        if e.bits != 32 or self.p.arch.bits != 32:
            return None
        if isinstance(e, Cast) and e.kind == "low":
            x, hi = e.a, False
            if isinstance(x, BinOp) and x.op == ">>u" and isinstance(x.b, Const) and x.b.value == 32:
                x, hi = x.a, True
        elif isinstance(e, Extract) and e.lo == 32:
            x, hi = e.a, True
        else:
            return None
        if not (isinstance(x, (Var, StackVar)) and x.bits == 64 and self.ftypes.get(x.name) == 64):
            return None
        k = int(hi) ^ (getattr(self.an.bin, "endian", "little") == "big")
        return f"((unsigned int *)&{self.vname(x.name)})[{k}]"

    def _agg_lane(self, e: Expr, w: int, want_float: bool) -> str | None:
        """A field of a struct read out of the bits or lanes of its register (aggabi), for a
        float (`want_float`) or an integer of `w` bits: `a1.y`. None: not such a read."""
        agg_fields = self.__dict__.get("agg_fields")
        lanes = self.__dict__.get("lane_params")
        if not agg_fields and not lanes:
            return None
        if w == 64 and self.p.arch.bits == 32 and agg_fields:
            pair = self._agg_pair_field(e)
            if pair is not None:
                return pair
        x = lane_of(e, 0, w)
        if x is None:
            return None
        if lanes and isinstance(x, Extract) and isinstance(x.a, (Var, StackVar)) and (x.a.name, x.lo) in lanes:
            return lanes[(x.a.name, x.lo)]
        if isinstance(x, Cast) and x.kind == "low":
            var, at = x.a, 0
        elif isinstance(x, Extract):
            var, at = x.a, x.lo
        elif isinstance(x, (Var, StackVar)) and x.bits == w:
            var, at = x, 0
        else:
            return None
        if not isinstance(var, (Var, StackVar)) or var.name not in agg_fields or at % 8:
            return None
        root, piece = agg_fields[var.name]
        if piece.field is not None:
            return None if at or w != piece.bits or piece.float != want_float else None
        st = self._agg_struct(root)
        if st is None:
            return None
        f = next(((name, b * 8, ct) for o, b, ct, name in st.fields if o == piece.off + at // 8), None)
        if f is None or f[1] != w or (f[2] in ("float", "double")) != want_float:
            return None
        return f"{self.vname(root)}.{f[0]}"

    def _float_lane(self, e: Expr, w: int) -> str | None:
        """A float read out of part of a wider variable that holds a double or a struct's
        register (a spilled `struct { float x, y; }`): `((float *)&var_28)[1]`."""
        x = lane_of(e, 0, w) if isinstance(e, (Cast, Extract, BinOp)) else None
        if isinstance(x, Cast) and x.kind == "low" and isinstance(x.a, (Var, StackVar)):
            v, at = x.a, 0
        elif isinstance(x, Extract) and isinstance(x.a, (Var, StackVar)):
            v, at = x.a, x.lo
        else:
            return None
        held = self.ftypes.get(v.name)
        if at % w or not (held is not None and held > w or held is None and at) or \
                v.name in self.__dict__.get("agg_fields", {}):
            return None
        t = self.types.get(v.name)
        if t is not None and (t.ptr or t.base.startswith("struct ")):
            return None
        k = at // w
        ft = float_ctype(w)
        return f"*({ft} *)&{self.vname(v.name)}" if k == 0 else f"(({ft} *)&{self.vname(v.name)})[{k}]"

    def _agg_pair_field(self, e: Expr) -> str | None:
        """32-bit ARM: an 8-byte field (a double, a long long) of a struct read out of the two
        registers that hold its words (`vmov d6, r2, r3`): `a1.v`."""
        parts = []
        for bit in (0, 32):
            x = lane_of(e, bit, 32)
            v = x.a if isinstance(x, Cast) and x.kind == "low" else x
            if not isinstance(v, (Var, StackVar)) or v.bits != 32 or v.name not in self.agg_fields:
                return None
            parts.append(self.agg_fields[v.name])
        (r0, p0), (r1, p1) = parts
        if r0 != r1 or p1.off != p0.off + 4:
            return None
        st = self._agg_struct(r0)
        f = next((name for o, b, ct, name in st.fields if o == p0.off and b == 8), None) if st else None
        return f"{self.vname(r0)}.{f}" if f else None

    def _agg_struct(self, root: str):
        """The struct (aggabi._Struct) a parameter `__aggK` or a call result `__rK` is."""
        from .aggabi import struct_of
        if root.startswith("__agg") and self._agg is not None:
            return struct_of(self.an, self._agg.params[int(root[5:])].ctype)
        for plan, base in self.__dict__.get("agg_calls", {}).values():
            if base == root:
                return struct_of(self.an, plan.ret)
        return None

    def _packed_field(self, e: Expr) -> str | None:
        """A field read out of a struct parameter's register that several fields share (aggabi):
        `(int)P` -> `a1.a`, `(int)(P >> 32)` -> `a1.b`, `P >> 32` (the top field, widened) ->
        `(int64_t)a1.b`. None: not such a read."""
        if not self.__dict__.get("agg_fields"):
            return None
        if isinstance(e, Cast) and e.kind == "low" and isinstance(e.a, BinOp) and \
                e.a.op in ("+", "-", "*", "&", "|", "^") and not getattr(self, "_in_packed", False):
            # the low bits of `P + 1` are those of `P`, plus one (`a1.a + 1`): truncation
            # distributes over these operations
            def cut(x):
                return Const(x.value & ((1 << e.bits) - 1), e.bits) if isinstance(x, Const) else Cast("low", x, e.bits)
            low = BinOp(e.a.op, cut(e.a.a), cut(e.a.b), e.bits)
            self._in_packed = True
            try:
                if any(self._packed_field(x) is not None for x in (low.a, low.b)):
                    return self.expr(low)
            finally:
                self._in_packed = False
            return None
        bits, shift, base = e.bits, 0, e
        if isinstance(base, Cast) and base.kind == "low":
            base = base.a
        elif isinstance(base, BinOp) and base.op in (">>u", ">>s") and isinstance(base.b, Const):
            pass
        else:
            return None
        widen = None
        if isinstance(base, BinOp) and base.op in (">>u", ">>s") and isinstance(base.b, Const):
            shift = base.b.value
            if e is base:                       # (the top field, widened: no low cast around it)
                widen, bits = e.bits, base.a.bits - shift
            base = base.a
        if not isinstance(base, (Var, StackVar)):
            return None
        agg = self.agg_fields.get(base.name)
        if agg is None or agg[1].field is not None or agg[1].float:
            return None
        root, piece = agg
        from .aggabi import struct_of
        st = struct_of(self.an, self._agg.params[int(root[5:])].ctype) if self._agg and root.startswith("__agg") \
            else None
        if st is None:
            return None
        f = next(((name, b * 8, ct) for o, b, ct, name in st.fields if o == piece.off + shift // 8 and shift % 8 == 0),
                 None)
        if f is None or f[1] != bits:
            return None
        text = f"{self.vname(root)}.{f[0]}"
        return f"({int_type(widen)}){text}" if widen else text

    def _expr(self, e: Expr) -> tuple[str, int]:
        packed = self._packed_field(e) if isinstance(e, (Cast, BinOp)) else None
        if packed is not None:
            return packed, PREC_UNARY if packed.startswith("(") else PREC_POSTFIX
        if isinstance(e, (Cast, Extract, Var)) and self.p.arch.name == "arm-aapcs-vfp":
            s = self._vfp_param(e)
            if s is not None:
                return self.vname(s), PREC_POSTFIX
        half = self._double_word(e)
        if half is not None:
            return half, PREC_POSTFIX
        if isinstance(e, Cast) and e.kind in ("low", "zext") and self._unwrap_float(e) is not e:
            return self._expr(self._unwrap_float(e))
        if isinstance(e, Const):
            return self.const(e), PREC_POSTFIX
        if isinstance(e, Var):
            return self.vname(e.name), PREC_POSTFIX
        if isinstance(e, Reg):
            return e.name, PREC_POSTFIX
        if isinstance(e, StackVar):
            f = self.__dict__.get("base_fields", {}).get(e.name)
            if f is not None and f[1] == e.bits:      # (a stack struct's first field: `var_98.a`)
                return f"{self.vname(e.name)}.{f[0]}", PREC_POSTFIX
            if e.name in self.__dict__.get("struct_slots", ()):
                # the struct's first bytes as one word (a copy a word at a time)
                return f"*({int_type(e.bits)} *)&{self.vname(e.name)}", PREC_UNARY
            return self.vname(e.name), PREC_POSTFIX
        if isinstance(e, StackAddr):
            slot = self.p.frame.slots.get(e.offset)
            if e.offset in self.__dict__.get("stack_structs", {}):
                return f"&{self.vname(e.name)}", PREC_UNARY
            if slot is not None and slot.kind == "buffer":
                return self.vname(e.name), PREC_POSTFIX
            return f"&{self.vname(e.name)}", PREC_UNARY
        if isinstance(e, Load) and isinstance(e.addr, Const) and e.bits in (32, 64):
            # an unnamed constant in read-only data read as an integer (the bits of a double
            # `ld` into an integer register): its value, not the address (wrong once relocated)
            from .fpconst import _ro_value
            c = _ro_value(self.an, e)
            if c is not None and self.symbol(e.addr.value) is None and self.string(e.addr.value) is None and \
                    self.an.bin.section_at(c.value) is None:
                return self._num(c), PREC_POSTFIX
        if isinstance(e, Load):
            text = self.mem(e.addr, e.bits)
            return text, PREC_UNARY if text.startswith("*") else PREC_POSTFIX
        if isinstance(e, BinOp):
            return self._binop(e)
        if isinstance(e, UnOp):
            if e.op == "!":
                neg = _negate(e.a)
                if not (isinstance(neg, UnOp) and neg.op == "!"):
                    return self._expr(neg)
            if e.op == "fneg":
                return f"-{self.fexpr(e.a, PREC_UNARY)}", PREC_UNARY
            return f"{e.op}{self.expr(e.a, PREC_UNARY)}", PREC_UNARY
        if isinstance(e, Cast):
            if e.a.bits == 1:                     # bool widened to an int: C does this already
                return self._expr(e.a)
            t = int_type(e.bits, e.kind == "zext")
            if e.kind == "zext" and e.a.bits in (8, 16, 32, 64) and e.a.bits < e.bits and not self._unsigned(e.a) \
                    and not isinstance(e.a, Const):
                # C widens a signed value with its sign: zero-extend through the unsigned type
                inner = e.a.a if isinstance(e.a, Cast) and e.a.kind == "low" else e.a
                return f"({t})({int_type(e.a.bits, True)}){self.expr(inner, PREC_UNARY)}", PREC_UNARY
            return f"({t}){self.expr(e.a, PREC_UNARY)}", PREC_UNARY
        if isinstance(e, Extract):
            fa = self._float_operand(e.a)       # (the high word of a double: its bits shifted)
            inner = self.expr(fa if fa is not None else e.a, 11)
            return f"({int_type(e.bits, True)})({inner} >> {e.lo})", PREC_UNARY
        if isinstance(e, Ite) and e.bits == 1 and (isinstance(e.a, Const) or isinstance(e.b, Const)):
            from .passes import bool_ite
            return self._expr(bool_ite(e))            # `c ? x : 0` reads `c && x`
        if isinstance(e, Ite):
            fl = float_operands(e)
            sub = self.fexpr if fl else self.expr
            return (f"{self.expr(e.cond, PREC_TERNARY + 1)} ? {sub(e.a, PREC_TERNARY + 1)} : "
                    f"{sub(e.b, PREC_TERNARY)}"), PREC_TERNARY
        if isinstance(e, Intrinsic) and (e.name in self._FCASTS or e.name in FP_INTRINSICS):
            return self._fintrinsic(e)
        if isinstance(e, Intrinsic) and e.name == "fbits":
            text = self._fbits(e)
            return text, PREC_UNARY if text.startswith("*") else PREC_POSTFIX
        if isinstance(e, Intrinsic) and e.name.startswith(STRUCT):
            return self._struct_value(e), PREC_POSTFIX
        if isinstance(e, Intrinsic) and e.name.startswith(("resultat:", "structret:")):
            return self._expr(e.args[0])             # (an indirect result's place: its address)
        if isinstance(e, Intrinsic) and e.name.startswith(STRUCT_COPY):
            # the struct there, by value: `buf_48` (a local of that struct), `*p`, else the bytes
            # there as one (`*(struct big *)&var_e0`: a place reused for structs of several types)
            name = e.name[len(STRUCT_COPY):]
            a = e.args[0]
            if isinstance(a, StackAddr):
                own = self.__dict__.get("stack_structs", {}).get(a.offset)
                if own is not None and own[0] == name:
                    return self.expr(a)[1:], PREC_POSTFIX
                return f"*(struct {name} *){self.expr(a, PREC_UNARY)}", PREC_UNARY
            t = self.types.get(a.name) if isinstance(a, (Var, StackVar)) else None
            if t is not None and t.ptr == 1 and t.base == f"struct {name}":
                return f"*{self.expr(a, PREC_UNARY)}", PREC_UNARY
            return f"*(struct {name} *){self.expr(a, PREC_UNARY)}", PREC_UNARY
        if isinstance(e, Intrinsic):
            name = _sse_name(e.name, e.bits) or f"__{e.name}"
            return f"{name}({', '.join(self.expr(a) for a in e.args)})", PREC_POSTFIX
        if isinstance(e, ir.Call):
            return self.call(e), PREC_POSTFIX
        return str(e), PREC_POSTFIX

    def _agg_call_stmt(self, s: CallStmt) -> str:
        """A call returning a struct (aggabi): `r1 = add(...)` for a result in registers (its
        parts read as `r1.x`, `r1.y`), `buf_48 = make(n)` for one written through the pointer the
        caller passes (when it is a local's address), else `*p = make(n)`."""
        plan, base = self.agg_calls[id(s)]
        c = s.call
        if plan.ret_memory:
            rest = ir.Call(c.target, c.args[1:], c.bits, tuple((k - 1, w) for k, w in c.fargs if k))
            dst = c.args[0] if c.args else None
            if isinstance(dst, Intrinsic) and dst.name.startswith("structret:"):
                dst = dst.args[0]
            target = self.expr(dst)
            ret = self.an.resolve_type(plan.ret).strip()
            own = self.__dict__.get("stack_structs", {}).get(dst.offset) if isinstance(dst, StackAddr) else None
            if target.startswith("&") and (own is not None and f"struct {own[0]}" == ret or
                                           not isinstance(dst, StackAddr)):
                lhs = target[1:]
            elif isinstance(dst, StackAddr) and target.startswith("&"):
                lhs = f"*({ret} *){target}"         # (a local of another type: its bytes)
            elif isinstance(dst, StackAddr):        # (a place reused for several types: its bytes)
                lhs = f"*({ret} *){self.expr(dst, PREC_UNARY)}"
            else:
                t = self.types.get(dst.name) if isinstance(dst, (Var, StackVar)) else None
                if t is not None and t.ptr == 1 and t.base == ret:
                    lhs = f"*{self.expr(dst, PREC_UNARY)}"
                else:                           # (an address into some other object: its bytes)
                    lhs = f"*({ret} *)({self.expr(dst)})"
            return f"{lhs} = {self.call(rest)};"
        return f"{self.vname(base)} = {self.call(c)};"

    def _agg_float_parts(self):
        """A variable passed as a struct's float / double part (aggabi) is one."""
        from .aggabi import part_fields, part_floats
        for st in self.p.fn.stmts():
            for top in ir.stmt_exprs(st):
                for e in ir.walk(top):
                    if not (isinstance(e, Intrinsic) and e.name.startswith(STRUCT)):
                        continue
                    name = e.name[len(STRUCT):]
                    layout = part_fields(self.an, name, len(e.args)) or [[]] * len(e.args)
                    for a, fl, fields in zip(e.args, part_floats(self.an, name, len(e.args)), layout):
                        if len(fields) > 1:
                            continue            # (floats sharing the register: its lanes, not one double)
                        if fl and isinstance(a, (Var, StackVar)) and a.bits in (32, 64) and a.name not in self.ftypes:
                            self.ftypes[a.name] = a.bits
                            self.types[a.name] = CType(float_ctype(a.bits))

    def _struct_value(self, e: Intrinsic) -> str:
        """A struct made of its registers (aggabi): `(struct pt){ a1.x + a2.x, a1.y * a2.y }`."""
        from .aggabi import part_fields, part_floats
        name = e.name[len(STRUCT):]
        floats = part_floats(self.an, name, len(e.args))
        layout = part_fields(self.an, name, len(e.args)) or [[]] * len(e.args)
        parts = []
        args = list(e.args)
        for k, (a, fl, fields) in enumerate(zip(args, floats, layout)):
            if not fields:
                continue                        # (the second word of an 8-byte field: see below)
            if not fl and len(fields) == 1 and fields[0][1] > a.bits and k + 1 < len(args):
                # 32-bit ARM: an 8-byte field across two words (r2:r3): both, as one value
                b = args[k + 1]
                a = BinOp("|", Cast("zext", a, 64) if a.bits < 64 else a,
                          BinOp("<<", Cast("zext", b, 64) if b.bits < 64 else b, Const(32, 8), 64), 64)
                ct = fields[0][2]
                parts.append(self._as_float(a, 64) if ct in ("float", "double") else self.expr(a))
                continue
            if fl and len(fields) > 1:
                # floats sharing an SSE register: its 32-bit lanes (`unpcklps` of the two results)
                for shift, bits, ct in fields:
                    x = lane_of(a, shift, bits)
                    if x is None:
                        x = Extract(a, shift, bits) if shift else Cast("low", a, bits)
                    parts.append(self.fexpr(x, 0, bits) if ct in ("float", "double") else self.expr(x))
                continue
            if not fl and len(fields) == 1 and fields[0][2] in ("float", "double"):
                # one float alone in an integer register (RISC-V `struct { float x, y, z; }`'s z): its bits
                shift, bits, _ = fields[0]
                x = lane_of(a, shift, bits)
                if x is None:
                    x = Extract(a, shift, bits) if shift else Cast("low", a, bits) if a.bits > bits else a
                parts.append(self.fexpr(x, 0, bits))
                continue
            if fl or len(fields) <= 1 and not (fields and fields[0][0]):
                parts.append(self.fexpr(a, 0, min(a.bits, 64)) if fl else self.expr(a))
                continue
            # several fields in one register: each from its bits (`(int)p`, `(int)(p >> 32)`) -- out
            # of `x | y << 32` the term that holds them (`y`)
            for shift, bits, ct in fields:
                t = ct or int_type(bits)
                if ct in ("float", "double"):   # (a float among integers in one register: its bits)
                    x = lane_of(a, shift, bits)
                    if x is None:
                        x = Extract(a, shift, bits) if shift else Cast("low", a, bits)
                    parts.append(self.fexpr(x, 0, bits))
                    continue
                term, at = _bits_term(a, shift, bits)
                if isinstance(term, Const):     # (a constant's bits there: `7`)
                    v = (term.value >> at) & ((1 << bits) - 1)
                    parts.append(self._num(Const(v, bits)))
                    continue
                if at == 0:
                    x = Cast("low", term, bits) if term.bits > bits else term
                    v = self.expr(x, PREC_UNARY)
                    if self._packed_field(x) is not None or isinstance(x, BinOp) and x.bits == bits:
                        parts.append(v)             # (already the field's width: `a1.b`, `a1.a + 1`)
                        continue
                else:
                    v = f"({self.expr(term, PREC_UNARY + 1)} >> {at})"
                parts.append(v if v.startswith(f"({t})") else f"({t}){v}")
        return f"(struct {name}){{ {', '.join(parts)} }}"

    def _offset(self, e: Expr, prec: int) -> str:
        """An offset added to a pointer: a constant is a number there, never the string or the
        symbol at that address (`(char *)a1 + 123`, not `(char *)a1 + "{"`)."""
        return self._num(e) if isinstance(e, Const) else self.expr(e, prec)

    _INT_ONLY = ("*", "/u", "/s", "%u", "%s", "&", "|", "^", "<<", ">>u", ">>s")

    def _ptr_var(self, e: Expr) -> bool:
        """A variable typed as a pointer (or a local array, which C turns into one)."""
        if isinstance(e, (Var, StackVar)):
            t = self.types.get(e.name)
            return t is not None and t.ptr >= 1
        if isinstance(e, StackAddr):
            slot = self.p.frame.slots.get(e.offset)
            return slot is not None and slot.kind == "buffer"
        if isinstance(e, BinOp) and e.op in ("+", "-") and e.bits == self.ptr_bits:
            # pointer plus / minus an integer is still a pointer (`(char *)buf + 8`)
            a, b = self._ptr_var(e.a), self._ptr_var(e.b)
            return a != b if e.op == "+" else a and not b
        return False

    def _has_ptr(self, e: Expr) -> bool:
        """A pointer-typed variable is part of `e` (outside any cast to an integer)."""
        if self._ptr_var(e):
            return True
        if isinstance(e, BinOp) and e.op in ("+", "-"):
            return self._has_ptr(e.a) or self._has_ptr(e.b)
        return False

    def _float_operand(self, x: Expr) -> Expr | None:
        """`x` of an integer operation when it is a float (a float variable, a float result):
        `fbits(x)`, its bits as an integer of the same width, widened as `x` is."""
        core, wrap = x, []
        while isinstance(core, Cast) and core.kind in ("zext", "low"):
            wrap.append(core)
            core = core.a
        w = self.ftypes.get(core.name) if isinstance(core, (Var, StackVar)) else core.bits if is_float_expr(core) \
            else None
        if w is not None and isinstance(core, (Var, StackVar)):
            t = self.types.get(core.name)           # (what it is declared as: a float in d0 is 32 bits)
            if t is not None and not t.ptr and t.base in ("float", "double"):
                w = 32 if t.base == "float" else 64
        agg = self.__dict__.get("agg_fields", {}).get(core.name) if isinstance(core, (Var, StackVar)) else None
        if agg is not None:             # a struct's float field in its own register (an AArch64 HFA)
            w = agg[1].bits if agg[1].float and agg[1].field is not None else None
        if w not in (32, 64):
            return None
        out: Expr = Intrinsic("fbits", (core,), w)
        return Cast("zext", out, x.bits) if x.bits > w else Cast("low", out, x.bits) if x.bits < w else out

    def _as_float(self, e: Expr, w: int) -> str:
        """Bits as a float of `w` bits: a float expression as it is, a field or a variable's
        bits read as one, else through a union (`((union { uint64_t u; double f; }){ x }).f`)."""
        if is_float_expr(e) or self._lv_float(e):
            return self.fexpr(e, 0, w)
        if isinstance(e, BinOp) and e.bits == w and isinstance(e.b, Const) and \
                (e.op == "^" and e.b.value == 1 << (w - 1) or e.op == "&" and e.b.value == (1 << (w - 1)) - 1):
            # the sign bit flipped / cleared (-O0's integer `xor` / `and` of a float's bits)
            inner = self._as_float(e.a, w)
            if e.op == "^":
                return f"-{inner}" if inner[:1].isalnum() or inner[:1] in "(*" and not inner.startswith("-") \
                    else f"-({inner})"
            return f"{'fabs' if w == 64 else 'fabsf'}({inner})"
        f = self._agg_lane(e, w, True) if w in (32, 64) else None
        if f is not None:
            return f
        if isinstance(e, (Var, StackVar)) and e.bits == w:
            return f"*({float_ctype(w)} *)&{self.vname(e.name)}"
        if isinstance(e, Const):
            return self.fexpr(e, 0, w)
        return f"((union {{ {int_type(w, True)} u; {float_ctype(w)} f; }}){{ {self.expr(e)} }}).f"

    def _fbits(self, e: Intrinsic) -> str:
        """A float's bits as an integer: `*(uint32_t *)&v`, or through a union for a value."""
        x, w = e.args[0], e.bits
        u = int_type(w, True)
        if isinstance(x, (Var, StackVar)):
            return f"*({u} *)&{self.vname(x.name)}"
        return f"((union {{ {float_ctype(w)} f; {u} u; }}){{ {self.fexpr(x, 0, w)} }}).u"

    def _binop(self, e: BinOp) -> tuple[str, int]:
        if e.op in ("|", "^", "&", "<<", ">>u", ">>s", "+", "-", "*") and e.op[0] != "f":
            fa, fb = self._float_operand(e.a), self._float_operand(e.b) if e.op != "<<" or True else None
            if fa is not None or fb is not None:
                return self._binop(BinOp(e.op, fa or e.a, fb or e.b, e.bits))
        bf = self.bitfield(e) if e.op in ("&", ">>u") else None
        if bf is not None:                        # `p->ihl`
            return bf, PREC_POSTFIX
        ptrs = [x for x in (e.a, e.b) if self._ptr_var(x)]
        if ptrs and e.op in BIN and (e.op in self._INT_ONLY or e.op in ("+", "-") and len(ptrs) == 2 or
                                     e.op == "-" and ptrs == [e.b]):
            # arithmetic C does not do on pointers (`p & -8`, `p * 2`), or two pointers added, or
            # subtracted (C would count elements, the machine counts bytes): their integer values
            op, p = BIN[e.op]
            ta, tb = (f"({int_type(self.ptr_bits)}){self.expr(x, PREC_UNARY)}" if x in ptrs else
                      self.expr(x, p + (x is e.b)) for x in (e.a, e.b))
            return f"{ta} {op} {tb}", p
        if e.op in ("==", "!=") and isinstance(e.b, Const) and isinstance(e.a, BinOp) and e.a.op == "&" and \
                isinstance(e.a.b, Const):
            # `(unit & 0xe0) == 0x40`: the bit-field there compared with 2
            m = e.a.b.value & ((1 << e.a.b.bits) - 1)
            low = (m & -m).bit_length() - 1 if m else 0
            run = m >> low
            if m and run & (run + 1) == 0 and e.b.value & ~m & ((1 << e.b.bits) - 1) == 0:
                bf = self._unit_bitfield(e.a.a, low, run.bit_length())
                if bf is not None:
                    op = BIN[e.op][0]
                    return f"{bf} {op} {number(e.b.value >> low)}", BIN[e.op][1]
        if e.op == "+" and e.bits == self.ptr_bits:
            fa = self.structs.field_addr(e)
            if fa is not None and not self._bit_unit(*fa[1:]):     # the address of a field: `&p->f_8`
                return f"&{self.sbase(fa[0], fa[1])}->{self.fname(*fa[1:])}", PREC_UNARY
        if e.op[0] == "f" and (e.op in FARITH or e.op in FCMP):
            return self._fbinop(e)
        if e.op not in BIN:                       # carry / sborrow / rol ...
            c = self._helper_c(e)
            if c is not None:
                return c, PREC_POSTFIX
            return f"__{e.op}({self.expr(e.a)}, {self.expr(e.b)})", PREC_POSTFIX
        signed = self._signed_operands(e)
        if signed is not None:
            return signed
        if e.op in _NUMERIC_OPS:
            # operands of *, /, %, shifts and bit operations are numbers, never addresses
            a = Const(e.a.value, e.a.bits) if isinstance(e.a, Const) else e.a
            b = e.b
            if isinstance(a, Const) or isinstance(b, Const):
                op, p = BIN[e.op]
                flag = self._enum_text(b, a) or None if e.op in ("&", "|", "^") else None
                ta = flag if flag else self._num(a) if isinstance(a, Const) else self.expr(a, p)
                if e.op in ("/u", "%u", ">>u") and not isinstance(a, Const) and a.bits in (8, 16, 32, 64) and \
                        not self._unsigned(a) and isinstance(a, Cast):
                    # an unsigned operation on a narrowed signed value: C needs the unsigned type
                    ta = f"(unsigned {int_type(a.bits)}){self.expr(a.a if a.kind == 'low' else a, PREC_UNARY)}" \
                        if a.bits in (8, 16, 32) else f"({int_type(a.bits, True)}){self.expr(a, PREC_UNARY)}"
                flag = self._enum_text(a, b) if e.op in ("&", "|", "^") else None
                tb = flag if flag else self._num(b) if isinstance(b, Const) else self.expr(b, p + 1)
                return f"{ta} {op} {tb}", p
        op, p = BIN[e.op]
        a, b = e.a, e.b
        if e.op in ("==", "!=") and isinstance(b, Const) and b.value == 0 and isinstance(a, BinOp) and \
                a.op == "&" and isinstance(a.b, Const) and a.b.value == 1 and isinstance(a.a, BinOp) and \
                a.a.op in (">>u", ">>s") and isinstance(a.a.b, Const):
            # a bit test (`tbz`) of a flag: `((o >> 2) & 1) != 0` is `(o & OPT_DRY) != 0`
            x, k = a.a.a, a.a.b.value
            name = self.enum_value(self.enum_of(x), 1 << k) if k < 31 else None
            if name is not None and " " not in name:
                return f"({self.expr(x, 8)} & {name}) {op} 0", p
        if p in (9, 10):                                            # `state == RUNNING`
            x, y = (b, a) if isinstance(a, Const) and not isinstance(b, Const) else (a, b)
            name = self._enum_text(x, y)
            if name is not None:
                op2 = FLIP.get(op, op) if x is not a else op
                return f"{self.expr(x, p)} {op2} {name if ' ' not in name else f'({name})'}", p
        if p == 10:
            if isinstance(a, Const) and not isinstance(b, Const):   # `5 < x` reads as `x > 5`
                a, b, op = b, a, FLIP[op]
            if e.op.endswith("u") and not self._unsigned(a):
                left = f"(unsigned {int_type(a.bits)}){self.expr(a, PREC_UNARY)}" if a.bits in (8, 16, 32) \
                    else f"({int_type(a.bits, True)}){self.expr(a, PREC_UNARY)}"
                return f"{left} {op} {self.expr(b, p + 1)}", p
        if e.op in ("+", "-") and (self._struct_ptr(a) or e.op == "+" and self._struct_ptr(b)):
            # a byte offset from a struct pointer (not a field: a loop's end pointer, say)
            if self._struct_ptr(b) and not self._struct_ptr(a):
                a, b = b, a
            return f"(char *){self.expr(a, PREC_UNARY)} {op} {self._offset(b, p + 1)}", p
        if e.op in ("+", "-"):
            ptr = self._scaled(a, b)
            if ptr is not None:
                b = ptr
            elif e.op == "+" and self._ptr_size(b) and not self._ptr_size(a):
                ptr = self._scaled(b, a)
                if ptr is not None:
                    a, b = b, ptr
                elif self._ptr_size(b) > 1:     # (a byte offset that is not a whole element)
                    return f"(char *){self.expr(b, PREC_UNARY)} + {self._offset(a, p + 1)}", p
            elif self._ptr_size(a) > 1:   # byte offset that is not a whole element
                return f"(char *){self.expr(a, PREC_UNARY)} {op} {self._offset(b, p + 1)}", p
        if e.op in ("+", "-"):
            for x, y in ((a, b), (b, a)) if e.op == "+" else ((a, b),):
                if isinstance(x, (Const, StackAddr)) and not isinstance(y, (Const, StackAddr)) or \
                        isinstance(x, StackAddr) and isinstance(y, Const):
                    obj = self.expr(x)
                    if obj.startswith("&"):
                        # a byte offset from an object's address: C would scale `&table + n` (and
                        # `&var_9c + 4`) by the size of the whole object
                        return f"(char *){obj} {op} {self.expr(y, p + 1)}", p
        if e.op == "+" and isinstance(b, Const) and b.signed < 0 and b.bits >= 8:
            return f"{self.expr(a, p)} - {number(-b.signed)}", p
        if e.op == "-" and isinstance(b, Const) and b.signed < 0 and b.bits >= 8 and -b.signed < 0x10000:
            return f"{self.expr(a, p)} + {number(-b.signed)}", p
        if e.op == "+" and isinstance(a, Const) and not isinstance(b, Const):
            a, b = b, a
        return f"{self.expr(a, p)} {op} {self.expr(b, p + 1)}", p

    _SIZES = {"char": 1, "unsigned char": 1, "short": 2, "unsigned short": 2, "int": 4, "unsigned int": 4,
              "int64_t": 8, "uint64_t": 8, "float": 4, "double": 8, "bool": 1, "__int128": 16,
              "unsigned __int128": 16}

    def _struct_ptr(self, e: Expr) -> bool:
        if isinstance(e, (Var, StackVar)):
            t = self.types.get(e.name)
            # (a `FILE *` too: C would scale arithmetic on it by an unknown size)
            return t is not None and t.ptr >= 1 and (t.base.startswith("struct ") or t.base == "FILE")
        return False

    def _struct_size(self, e: Expr) -> int:
        """The size of the struct a struct-pointer variable points to (0: not known)."""
        t = self.types.get(e.name) if isinstance(e, (Var, StackVar)) else None
        if t is None or t.ptr != 1 or not t.base.startswith("struct ") or "structs" not in self.__dict__:
            return 0
        st = self.structs.find(t.base[7:].strip())
        return st.size if st is not None else 0

    def _ptr_size(self, e: Expr) -> int:
        """Element size if `e` is a typed pointer variable (C scales arithmetic on it), else 0."""
        if isinstance(e, (Var, StackVar)):
            t = self.types.get(e.name)
            if t is not None and t.ptr == 1:
                if t.base == "long double":             # (x87: ten bytes padded to 12 or 16)
                    return 16 if self.ptr_bits == 64 else 12
                return self._SIZES.get(t.base, 0)
            if t is not None and t.ptr >= 2:           # a pointer to pointers
                return self.ptr_bits // 8
        if isinstance(e, BinOp) and e.op in ("+", "-") and e.bits == self.ptr_bits:
            # pointer arithmetic is a pointer too: `a1 + i` an `int *` when the offset scaled to
            # elements, a `char *` when it didn't (`(char *)a1 + 6`)
            for p, off in ((e.a, e.b), (e.b, e.a)) if e.op == "+" else ((e.a, e.b),):
                size = self._ptr_size(p)
                if size:
                    return size if self._scaled(p, off) is not None else 1
        return 0

    def _scaled(self, ptr: Expr, off: Expr) -> Expr | None:
        """`off` in elements for `ptr + off` (byte offsets in the IR), when it divides evenly."""
        size = self._ptr_size(ptr)
        if size <= 1:
            return off if size == 1 else None
        if isinstance(off, Const) and off.value % size == 0:
            return Const(off.value // size, off.bits)
        if isinstance(off, BinOp) and off.op == "*" and isinstance(off.b, Const) and off.b.value % size == 0:
            k = off.b.value // size
            return off.a if k == 1 else BinOp("*", off.a, Const(k, off.b.bits), off.bits)
        if isinstance(off, BinOp) and off.op == "<<" and isinstance(off.b, Const) and \
                (1 << off.b.value) % size == 0:
            k = off.b.value - (size.bit_length() - 1)
            return off.a if k == 0 else BinOp("<<", off.a, Const(k, off.b.bits), off.bits)
        return None

    def _helper_c(self, e: BinOp) -> str | None:
        """A rotate or an add / subtract flag in plain C: `x << k | x >> (64 - k)`, carry as
        `(u)(a + b) < a`, signed overflow as the sign of `(a ^ b) & (a ^ (a - b))`."""
        w = e.a.bits
        if w not in (8, 16, 32, 64):
            return None
        u, sg = int_type(w, True), int_type(w)
        x = f"({u}){self.expr(e.a, PREC_UNARY)}"
        if e.op in ("rol", "ror"):
            left, right = ("<<", ">>") if e.op == "rol" else (">>", "<<")
            if isinstance(e.b, Const):
                k = e.b.value % w
                return f"({u}){self.expr(e.a, PREC_UNARY)}" if k == 0 else \
                    f"({u})({x} {left} {k} | {x} {right} {w - k})"
            n = self.expr(e.b, PREC_UNARY)
            return f"({u})({x} {left} ({n} & {w - 1}) | {x} {right} (-{n} & {w - 1}))"
        y = f"({u}){self.expr(e.b, PREC_UNARY)}"
        if e.op == "carry":
            return f"(({u})({x} + {y}) < {x})"
        if e.op == "borrow":
            return f"({x} < {y})"
        if e.op == "scarry":
            return f"(({sg})({u})(~({x} ^ {y}) & ({x} ^ ({u})({x} + {y}))) < 0)"
        if e.op == "sborrow":
            return f"(({sg})({u})(({x} ^ {y}) & ({x} ^ ({u})({x} - {y}))) < 0)"
        return None

    def _signed_operands(self, e: BinOp) -> tuple[str, int] | None:
        """A signed operation (`/`, `%`, `>>`, `<`) with an operand C would take as unsigned: a
        variable of an unsigned type (cast to the signed one) or a constant with its top bit set
        (written negative: `0xffffffff80000000` is an unsigned long, and turns the comparison
        unsigned)."""
        if e.op not in ("/s", "%s", ">>s", "<s", "<=s"):
            return None
        a, b = e.a, e.b
        shift = e.op == ">>s"
        if not any(self._unsigned(x) or isinstance(x, Const) and x.value >> (x.bits - 1) and x.bits >= 8
                   for x in ((a,) if shift else (a, b))):
            return None
        op, p = BIN[e.op]
        if p == 10 and isinstance(a, Const) and not isinstance(b, Const):
            a, b, op = b, a, FLIP[op]

        def side(x: Expr, prec: int) -> str:
            if isinstance(x, Const):
                if x.value >> (x.bits - 1) and x.bits >= 8:
                    if x.signed == -(1 << (x.bits - 1)):      # (no negative literal for INT_MIN)
                        return f"({int_type(x.bits)}){number(x.value)}"
                    # (a hex literal past INT_MAX is unsigned: `-0x80000000` is 2147483648)
                    return "-" + number(-x.signed) + ("LL" if -x.signed > 0x7FFFFFFF else "")
                return number(x.value)
            if self._unsigned(x) and x.bits in (8, 16, 32, 64):
                return f"({int_type(x.bits)}){self.expr(x, PREC_UNARY)}"
            return self.expr(x, prec)
        return f"{side(a, p)} {op} {side(b, p + 1) if not shift else self.expr(b, p + 1)}", p

    def _unsigned(self, e: Expr) -> bool:
        if isinstance(e, (Var, StackVar)):
            t = self.types.get(e.name)
            return t is not None and t.ptr == 0 and (t.base.startswith(("unsigned", "uint")) or t.base == "size_t")
        if isinstance(e, BinOp) and e.bits >= 32 and not self._ptr_var(e):
            # C's usual arithmetic conversions: an unsigned operand of int's width or more makes
            # the result unsigned (narrower ones are promoted to int)
            if e.op in ("/u", "%u", ">>u"):
                return True
            if e.op in ("+", "-", "*", "&", "|", "^"):
                return any(x.bits == e.bits and self._unsigned(x) for x in (e.a, e.b))
        return isinstance(e, Cast) and e.kind == "zext"

    def _callee_name(self, c: ir.Call) -> str | None:
        t = c.target
        if isinstance(t, Load) and isinstance(t.addr, Const):
            imp = self.an.bin.imports_by_got.get(t.addr.value)
            if imp is not None:                 # through the import's GOT slot (MIPS `jalr $t9`)
                return base_name(imp.name)
            got = getattr(self.an.bin, "got_names", {}).get(t.addr.value)
            if got and any(i.name == got for i in self.an.bin.imports):      # (a second GOT slot)
                return base_name(got)
        if isinstance(t, Const):
            return self.symbol(t.value) or f"sub_{t.value:x}"
        names = self.__dict__.get("_call_names")
        if names is None:                       # (the callee the lifter traced a register call to)
            names = self._call_names = {id(st.call): st.name for st in self.p.fn.stmts()
                                        if isinstance(st, CallStmt) and st.name}
        name = names.get(id(c))
        return base_name(name) if name else None

    def _ivar_vars(self) -> dict:
        """Variables whose only definition loads an ivar offset: name -> that load."""
        got = self.__dict__.get("_ivar_var_map")
        if got is None:
            objc = self.an.bin.objc
            defs: dict = {}
            for st in self.p.fn.stmts():
                if isinstance(st, Assign) and isinstance(st.dst, Var):
                    src = st.src
                    while isinstance(src, Cast):        # (arm64 `ldrsw`: sign-extended)
                        src = src.a
                    defs.setdefault(st.dst.name, []).append(src)
            got = self._ivar_var_map = {
                n: srcs[0] for n, srcs in defs.items() if len(srcs) == 1 and isinstance(srcs[0], Load)
                and isinstance(srcs[0].addr, Const) and srcs[0].addr.value in objc.ivar_slots}
        return got

    def _objc_ivar(self, addr) -> str | None:
        """`obj->ivar`: an object plus the ivar offset its metadata says the code reads."""
        objc = getattr(self.an.bin, "objc", None)
        if objc is None or not objc.ivar_slots or not (isinstance(addr, BinOp) and addr.op == "+"):
            return None
        for obj, off in ((addr.a, addr.b), (addr.b, addr.a)):
            o = off
            while isinstance(o, Cast):
                o = o.a
            if isinstance(o, Var):              # the offset loaded once, ahead of a loop
                o = self._ivar_vars().get(o.name, o)
            if isinstance(o, Load) and isinstance(o.addr, Const) and o.addr.value in objc.ivar_slots:
                return f"{self.expr(obj, PREC_POSTFIX)}->{objc.ivar_slots[o.addr.value][1]}"
        return None

    def _objc_ref(self, e, table: str) -> str | None:
        """What an Objective-C selector / class reference load names, else None."""
        objc = getattr(self.an.bin, "objc", None)
        e = _bare(e)
        if objc is None or not (isinstance(e, Load) and isinstance(e.addr, Const)):
            return None
        return getattr(objc, table).get(e.addr.value)

    def _objc_send(self, name: str, c: ir.Call) -> str | None:
        """`[receiver part1:arg1 part2:arg2]` for a message send (and clang's alloc / init / new
        shortcuts), else None."""
        from .sigs import OBJC_SENDS
        args = c.args
        if name in ("objc_alloc_init", "objc_alloc", "objc_opt_new") and len(args) == 1:
            cls = self._objc_ref(args[0], "classrefs") or self.expr(args[0])
            return {"objc_alloc_init": f"[[{cls} alloc] init]", "objc_alloc": f"[{cls} alloc]",
                    "objc_opt_new": f"[{cls} new]"}[name]
        if name not in OBJC_SENDS or len(args) < 2:
            return None
        sel = self._objc_ref(args[1], "selrefs")
        if sel is None:
            return None
        if name.startswith("objc_msgSendSuper"):
            recv = "super"
        else:
            recv = self._objc_ref(args[0], "classrefs") or self.expr(args[0], PREC_POSTFIX)
        parts = sel.split(":")
        if len(parts) == 1:
            return f"[{recv} {sel}]"
        rest = [self.expr(_bare(a)) for a in args[2:]]
        words = [f"{p}:{rest[k] if k < len(rest) else '?'}" for k, p in enumerate(parts[:-1])]
        return f"[{recv} {' '.join(words)}]"

    def call(self, c: ir.Call) -> str:
        target = c.target
        if getattr(self.an.bin, "func_descriptors", None) and isinstance(target, Load) and \
                isinstance(target.addr, (Load, Var, StackVar)):
            target = target.addr                # (PowerPC64 ELFv1: through the function's descriptor)
        name = self._callee_name(c)
        if name is None:
            fp = self.expr(target, PREC_UNARY)
            t = self.types.get(target.name) if isinstance(target, (Var, StackVar)) else None
            if t is not None and not t.ptr:     # (an integer variable holding the address: a function pointer in C)
                fp = f"({int_type(c.bits) if c.bits else 'void'} (*)()){fp}"
            name = f"(*{fp})"
        send = self._objc_send(name, c)
        if send is not None:
            return send
        fl = dict(c.fargs)
        from .sigs import arg_type, lookup
        sig = lookup(name, self.an)
        args = []
        for k, a in enumerate(c.args):
            if k in fl:
                args.append(self.fexpr(a, 0, fl[k]))
                continue
            if sig is not None and arg_type(sig, k) == "char *" and isinstance(a, Const) and \
                    self.string(a.value) is None:
                lit = self._declared_string(a.value)     # a string by the signature, wherever it sits
                if lit is not None:
                    args.append(lit)
                    continue
            if isinstance(_bare(a), Const) and self._user_format(_bare(a)) is not None:
                args.append(self._user_format(_bare(a)))        # (the user's choice wins)
                continue
            ptype = self._param_type(c, k)
            if ptype is not None and ptype.startswith("enum ") and isinstance(_bare(a), Const):
                text = self.enum_value(self.an.enum(ptype[5:]), _bare(a).value, _bare(a).bits)
                if text is not None:                    # `set_mode(MODE_A | MODE_C)`
                    args.append(text)
                    continue
            if isinstance(_bare(a), Const) and ptype is None:
                from .consts import constant_name
                text = constant_name(name, k, _bare(a).value, _bare(a).bits, self.an.bin.arch)
                if text is not None:                    # `mmap(0, n, PROT_READ | PROT_WRITE, ...)`
                    args.append(text)
                    continue
            ty = arg_type(sig, k) if sig is not None else None
            if isinstance(_bare(a), Const) and (ty == "mode_t" or k == _OPEN_MODE.get(base_name(name or ""))):
                args.append(f"0{_bare(a).value & 0o7777:o}")      # (file permissions: `0644`)
                continue
            if isinstance(_bare(a), Const) and ty in _NUMBER_TYPES:
                cv = _bare(a)                       # (a size or a count, never an address)
                args.append(number(cv.signed if ty not in ("size_t", "unsigned int", "unsigned long") else cv.value))
                continue
            args.append(self.expr(_bare(a)))
        return f"{name}({', '.join(args)})"

    def _param_type(self, c: ir.Call, k: int) -> str | None:
        """The type the user gave (or a header declared for) parameter `k` of the function called."""
        if not isinstance(c.target, Const) or c.target.value not in self.an.functions:
            return None
        t = self.an.var_types.get(c.target.value, {}).get(f"a{k + 1}")
        if t is None:                   # (a library function a header declared: its prototype)
            proto = self.an.user_types.get("prototypes", {}).get(base_name(self._callee_name(c) or ""))
            params = proto.get("params", []) if proto else []
            t = params[k] if k < len(params) and params[k].startswith("enum ") else None
        return t

    # --------------------------------------------------------- statements
    def stmt(self, s) -> str | None:
        if id(s) in self.__dict__.get("agg_alias_stmts", ()):
            return None                         # (a copy of a struct's register: see _agg_aliases)
        if isinstance(s, Assign):
            if isinstance(s.src, ir.Phi):
                return None
            if isinstance(s.dst, Var) and getattr(self.an.bin, "objc", None) is not None and \
                    s.dst.name in self._ivar_vars():
                return None                     # (an ivar offset: its uses read `obj->ivar`)
            lhs = self.expr(s.dst)
            src = s.src
            if isinstance(src, BinOp) and src.a == s.dst and src.op in ("+", "-", "*", "&", "|", "^", "<<"):
                b = src.b
                if src.op in ("+", "-") and self._ptr_size(s.dst):
                    b = self._scaled(s.dst, b)
                    if b is None:
                        return f"{lhs} = {self.expr(src)};"
                elif src.op in ("+", "-") and self._struct_ptr(s.dst):
                    # a struct pointer moved by whole structs (`p++`), else by bytes
                    size = self._struct_size(s.dst)
                    if not (size and isinstance(b, Const) and b.value % size == 0):
                        return f"{lhs} = {self.expr(src)};"
                    b = Const(b.value // size, b.bits)
                if src.op in ("+", "-") and isinstance(b, Const) and b.value == 1:
                    return f"{lhs}{src.op}{src.op};"
                name = self._enum_text(s.dst, b) if src.op in ("&", "|", "^") else None
                return f"{lhs} {BIN[src.op][0]}= {name or self.expr(b)};"
            moved = self._bit_move(s.dst, src, lhs)
            if moved is not None:
                return moved
            if self._float_var(s.dst):
                return f"{lhs} = {self.fexpr(src, 0, s.dst.bits if s.dst.bits in (32, 64, 80) else None)};"
            name = self._enum_text(s.dst, _bare(src))
            if name is not None:
                return f"{lhs} = {name};"
            return f"{lhs} = {self.expr(_bare(src) if self._implicit(s.dst, src) else src)};"
        if isinstance(s, Store):
            bf = self.bitfield_writes(s)
            if bf is not None:
                return ", ".join(t.rstrip(";") for t in bf) + ";"
            name = self._enum_text(ir.Load(s.dst, s.bits), _bare(s.src))
            lhs = self.mem(s.dst, s.bits)
            src = self._unwrap_float(s.src)
            agg = self.__dict__.get("agg_fields", {}).get(src.name) if isinstance(src, (Var, StackVar)) else None
            agg_float = agg is not None and agg[1].float and agg[1].field is not None and agg[1].bits == s.bits
            if name is None and s.bits in (32, 64) and (src.bits == s.bits or agg_float) and \
                    (self._float_var(src) or is_float_expr(src) or agg_float):
                # a float stored whole into memory typed as an integer: its bits, not the number
                raw = f"*({_mem_type(s.bits)} *)"
                if lhs.startswith(raw):
                    return f"*({float_ctype(s.bits)} *){lhs[len(raw):]} = {self.fexpr(src, 0, s.bits)};"
                raw = f"(({_mem_type(s.bits)} *)"
                if lhs.startswith(raw):
                    return f"(({float_ctype(s.bits)} *){lhs[len(raw):]} = {self.fexpr(src, 0, s.bits)};"
            if name is None and lhs.startswith(("*(int", "*(uint", "((int", "((uint", "*(unsigned", "((unsigned")):
                fb = self._float_operand(s.src)
                if fb is not None and fb.bits == s.bits:
                    return f"{lhs} = {self.expr(fb)};"     # (a float's bits into integer memory)
            return f"{lhs} = {name or self.expr(s.src)};"
        if isinstance(s, CallStmt) and id(s) in self.agg_calls:
            return self._agg_call_stmt(s)
        if isinstance(s, CallStmt) and not s.defs and self.an.bin.format in ("PE", "COFF") and \
                base_name(self._callee_name(s.call) or "") == "__main" and self._is_main():
            return None             # (MinGW's static constructors, run first thing in main)
        if isinstance(s, CallStmt):
            text = self.call(s.call)
            from .fpabi import callee_ret
            from .fpabi import fp_result_reg, is_fp_arch
            w = callee_ret(self.an, s) if is_fp_arch(self.p.arch) else None
            reg = fp_result_reg(self.p.arch, w) if w else self.p.arch.ret
            ret = next((v for r, v in s.defs if r == reg), None)
            if ret is not None:
                text = f"{self.expr(ret)} = {text}"
            return text + ";"
        if isinstance(s, ir.IndirectJump):
            return f"goto *{self.expr(s.expr, PREC_UNARY)};  // unresolved jump"
        if isinstance(s, Effect):
            return f"__{s.name}({', '.join(self.expr(a) for a in s.args)});"
        if isinstance(s, Unknown):
            return f'__asm("{s.text}");'
        return f"/* {s} */"

    def _lv_float_mem(self, lhs: str) -> bool:
        """The memory written is a float: `*(float *)...`, `((double *)...)[k]`, a float field."""
        return lhs.startswith(("*(float *)", "*(double *)", "((float *)", "((double *)"))

    def _lv_float(self, e: Expr) -> bool:
        """A variable, or a stack struct's float field, that holds a float / double."""
        if not isinstance(e, (Var, StackVar)):
            return False
        if e.name in self.ftypes:
            return True
        f = self.__dict__.get("float_fields", {}).get(e.name)
        return f is not None and f[1] == e.bits

    def _bit_move(self, dst: Expr, src: Expr, lhs: str) -> str | None:
        """An integer variable copied into a float place, or a float into an integer variable: the
        bits move (the IR converts only with sitofp / fptosi), as `*(double *)&v`."""
        if dst.bits not in (32, 64) or not isinstance(dst, (Var, StackVar)):
            return None
        bare = self._unwrap_float(src)
        if isinstance(bare, Cast) and bare.kind == "low" and bare.bits == dst.bits and \
                isinstance(bare.a, (Var, StackVar)) and bare.a.name in self.__dict__.get("agg_fields", {}):
            bare = bare.a
        dst_f = self._lv_float(dst)
        agg = self.__dict__.get("agg_fields", {}).get(bare.name) if isinstance(bare, (Var, StackVar)) else None
        if dst_f and agg is not None and agg[1].field is None and bare.bits >= dst.bits:
            # a struct's register copied whole (a spill of `struct { float x, y; }`): its bytes
            root, piece = agg
            at = f"&{self.vname(root)}" if not piece.off else f"((char *)&{self.vname(root)} + {piece.off})"
            return f"{lhs} = *({float_ctype(dst.bits)} *){at};"
        int_field = agg is not None and agg[1].field is not None and not agg[1].float and \
            agg[1].ctype not in ("float", "double")
        if dst_f and isinstance(bare, (Var, StackVar)) and bare.bits == dst.bits and \
                (not self._lv_float(bare) or int_field):
            t = self.types.get(bare.name)
            if t is not None and (t.ptr or t.base.startswith("struct ")):
                return None
            if agg is not None and not (agg[1].field is not None and not agg[1].float and
                                        agg[1].bits == dst.bits):
                return None             # (an integer field moved whole: `*(double *)&a1.n`, below)
            if bare.name in self.__dict__.get("stack_puns", {}):
                return None
            return f"{lhs} = *({float_ctype(dst.bits)} *)&{self.vname(bare.name)};"
        if dst_f or dst.name in self.__dict__.get("agg_fields", {}):
            return None
        t = self.types.get(dst.name)
        if t is not None and (t.ptr or t.base.startswith("struct ")):
            return None
        fb = self._float_operand(src if not (isinstance(src, Cast) and src.kind == "zext") else src.a)
        if fb is not None and fb.bits <= dst.bits:
            # a float's bits into an integer variable (AArch64 `fmov w1, s0`; `bfi` packs them)
            return f"{lhs} = {self.expr(fb)};"
        return None

    def _implicit(self, dst: Expr, src: Expr) -> bool:
        """Assignment converts integers implicitly: `int64_t x = (int64_t)i` -> `x = i`."""
        return isinstance(src, Cast) and src.kind in ("zext", "sext") and dst.bits == src.bits

    # ------------------------------------------------------------- blocks
    def emit(self, text: str, addr: int | None, depth: int):
        for token, base in self.__dict__.get("ref_subst", {}).items():
            if token in text:                   # a struct passed by reference: `a1.b`, `&a1`
                shown = self.vname(base)
                text = text.replace(f"{token}->", f"{shown}.").replace(f"*{token}", shown) \
                    .replace(token, f"&{shown}")
        # a user comment on the instruction shows once, on the first line it produced
        note = self.an.comments.get(addr) if addr is not None and depth > 0 else None
        if note and addr not in self.commented:
            self.commented.add(addr)
            text = f"{text}  // {note}"
        m = _COPY.fullmatch(text)
        if m and self.out and self.out[-1].depth == depth and \
                self.out[-1].text == f"{m.group(2)} = {m.group(1)};":
            return                              # `a = b; b = a`: b holds that value already
        self.out.append(Line(text, addr, depth))

    def node(self, n, depth: int):
        if isinstance(n, Seq):
            items = _tidy(_flatten(n))
            k = 0
            while k < len(items):
                it = items[k]
                nxt = items[k + 1] if k + 1 < len(items) else None
                parts = _for_parts(it, nxt, self.p.gotos) if isinstance(nxt, Loop) else None
                if parts is not None:
                    prev, init, step, body = parts
                    self.node(prev, depth)
                    self._for(nxt, init, step, body, depth)
                    k += 2
                    continue
                self.node(it, depth)
                k += 1
        elif isinstance(n, Block):
            if n.addr in self.p.gotos and not n.copy:
                self.emit(f"loc_{n.addr:x}:", n.addr, max(depth - 1, 0))
            for s in n.stmts:
                if id(s) in getattr(self.p, "hidden", ()) or \
                        isinstance(s, Assign) and isinstance(s.dst, Var) and s.dst.name in self._bf_vars:
                    continue
                bf = self.bitfield_writes(s) if isinstance(s, Store) else None
                if bf is not None:
                    for text in bf:
                        self.emit(text, s.addr, depth)
                    continue
                text = self.stmt(s)
                if text is not None:
                    self.emit(text, s.addr, depth)
        elif isinstance(n, Ret):
            v = n.stmt.value
            plan = self._agg
            if plan is not None and plan.ret_memory:
                # the struct written through the result pointer (what is left in the result
                # register says nothing: AArch64 leaves x0 as it was)
                text = f"return *{self.vname(self._agg_vars[plan.ret_ptr])};"
            elif v is not None and self.p.ret_float:
                text = f"return {self.fexpr(v, 0, self.p.ret_bits)};"
            else:
                text = "return;" if v is None else f"return {self.expr(_bare(v))};"
            self.emit(text, n.stmt.addr, depth)
        elif isinstance(n, Jump1):
            self.emit(f"goto loc_{n.addr:x};" if n.kind == "goto" else f"{n.kind};", None, depth)
        elif isinstance(n, SetFlag):
            self.emit(f"{n.name} = {self.expr(n.value)};", None, depth)
        elif isinstance(n, If):
            addr = self._term_addr(n.addr)
            cond, then, els = n.cond, n.then, n.els
            # if (a) { if (b) { X } }  ->  if (a && b) { X }
            inner = _only_if(then, self.p.gotos) if els is None else None
            while inner is not None and inner.els is None:
                cond, then = BinOp("&&", cond, inner.cond, 1), inner.then
                inner = _only_if(then, self.p.gotos)
            # if (c) { ...; return; } else { Y }  ->  if (c) { ...; return; } Y
            if els is not None and _exits(then):
                self.node(If(n.addr, cond, then), depth)
                self.node(els, depth)
                return
            if els is not None and then is not None and _exits(els) and not _exits(then):
                self.node(If(n.addr, _negate(cond), els), depth)
                self.node(then, depth)
                return
            self.emit(f"if ({self.expr(cond)}) {{", addr, depth)
            self.node(then or Seq(), depth + 1)
            while els is not None:
                inner = _only_if(els, self.p.gotos)
                if inner is None:
                    self.emit("} else {", None, depth)
                    self.node(els, depth + 1)
                    break
                self.emit(f"}} else if ({self.expr(inner.cond)}) {{", self._term_addr(inner.addr), depth)
                self.node(inner.then or Seq(), depth + 1)
                els = inner.els
            self.emit("}", None, depth)
        elif isinstance(n, Loop):
            body = n.body
            if n.kind == "while" and n.header in self.p.gotos:
                # the header is only the test: a jump to it re-enters the loop before the test
                self.emit(f"loc_{n.header:x}:", n.header, max(depth - 1, 0))
            if n.kind == "while":
                self.emit(f"while ({self.expr(n.cond)}) {{", None, depth)
            elif n.kind == "dowhile":
                self.emit("do {", None, depth)
            else:
                self.emit("while (1) {", None, depth)
            self.node(_loop_body(body), depth + 1)
            out = getattr(self, "out", None)
            if out and out[-1].text == "continue;" and out[-1].depth == depth + 1:
                out.pop()                       # (the end of the body continues anyway)
            self.emit(f"}} while ({self.expr(n.cond)});" if n.kind == "dowhile" else "}", None, depth)
        elif isinstance(n, Switch):
            self.emit(f"switch ({self.expr(_bare(n.expr))}) {{", self._term_addr(n.addr), depth)
            values = self.enum_of(_bare(n.expr))

            def label_of(v: int) -> str:
                name = self.enum_value(values, v, 64) if values else None
                return name if name is not None and " " not in name else number(v)
            for case in n.cases:
                for label in case_labels(case, label_of):
                    self.emit(f"{label}:", case.addr, depth)
                self.node(case.body, depth + 1)
            self.emit("}", None, depth)

    def _for(self, loop: Loop, init, step, body, depth: int):
        text = lambda st: self.stmt(st).rstrip(";")
        self.emit(f"for ({text(init)}; {self.expr(loop.cond)}; {text(step)}) {{", init.addr, depth)
        self.node(body, depth + 1)
        self.emit("}", None, depth)

    def _term_addr(self, block_addr: int) -> int | None:
        b = self.p.fn.blocks.get(block_addr)
        return b.stmts[-1].addr if b is not None and b.stmts else block_addr

    # ------------------------------------------------------------ function
    def signature(self) -> str:
        fn = self.p.fn
        name = base_name(self.an.name(fn.addr) or fn.name)
        if "(" in name:
            from ..demangle import short_name
            name = short_name(name)
        name = _c_ident(name)
        params = []
        plan = self._agg
        spelled_agg = (self.an.user_types.get("prototypes", {}).get(name) or {}).get("spelled") if plan else None
        if plan is not None:
            for k, prm in enumerate(plan.params):
                if prm.is_struct:
                    params.append(f"{prm.ctype} {self.vname(f'__agg{k}')}")
                    continue
                if prm.lane:
                    params.append(f"{prm.ctype} a{k + 1}")
                    continue
                r = self._agg_vars[prm.loc]
                t = self.types.get(r) or CType(int_type(self.ptr_bits))
                params.append(self._as_declared(spelled_agg[k] if spelled_agg else prm.ctype, t, self.vname(r)))
        spelled = self._proto_spellings(name) if plan is None else None
        for k, r in enumerate([] if plan is not None else self.p.params):
            t = self.types.get(r) or CType(int_type(self.ptr_bits))
            params.append(self._as_declared(spelled[k], t, self.vname(r)) if spelled else t.decl(self.vname(r)))
        ret = "void"
        if self.ret_type:
            ret = self.ret_type
        elif self.p.returns:
            vals = [s.value for s in fn.stmts() if isinstance(s, Return) and s.value is not None]
            if self.p.ret_float:
                ret = float_ctype(self.p.ret_bits)
            elif self.p.ret_bits is not None:
                ret = int_type(self.p.ret_bits)
            else:
                ret = self._ret_type(vals[0]) if vals else "int"
        from .calls import variadic_fixed
        if variadic_fixed(self.an, self.p.arch, fn.addr) is not None:
            params.append("...")
        return f"{ret}{'' if ret.endswith('*') else ' '}{name}({', '.join(params) or 'void'})"

    def _as_declared(self, spelled: str | None, t: CType, name: str) -> str:
        """A parameter as its prototype spells it (`const char *s`) when that is the type it has
        here, else as the type says."""
        try:
            bare = spelled.replace("const ", "", 1) if spelled and spelled.startswith("const ") else spelled
            same = spelled is not None and str(parse_ctype(self.an.resolve_type(bare))) == str(t) and \
                "(" not in spelled and "[" not in spelled
        except ValueError:
            same = False
        if not same:
            return t.decl(name)
        s = spelled.strip()
        return f"{s}{name}" if s.endswith("*") else f"{s} {name}"

    def _proto_spellings(self, name: str) -> list[str] | None:
        """The prototype's parameter types (a header's), when they line up with the parameters
        one to one (no float ones: those come after the integer ones here)."""
        proto = self.an.user_types.get("prototypes", {}).get(name)
        if not proto or len(proto.get("params", [])) != len(self.p.params):
            return None
        ps = list(proto.get("spelled") or proto["params"])
        if any(self.an.resolve_type(t).strip() in ("float", "double", "long double") for t in ps):
            return None
        return ps

    def _ret_type(self, v: Expr) -> str:
        v = _bare(v)
        if isinstance(v, (Var, StackVar)) and v.name in self.types:
            return str(self.types[v.name])
        if isinstance(v, ir.Call):               # `return strdup(s)`: the library's result type
            from .sigs import lookup
            sig = lookup(self._callee_name(v), self.an)
            if sig is not None and sig.ret.endswith("*") and v.bits == self.ptr_bits:
                return sig.ret
        return int_type(v.bits) if v.bits != 1 else "bool"

    @property
    def _base(self) -> str:
        """What stack offsets are relative to: the return address on x86 (it is on the stack
        at entry), the entry stack pointer elsewhere (the return address is in a register)."""
        return "ret" if self.p.arch.name.startswith(("x64", "x86")) else "sp0"

    def declarations(self, depth: int):
        for note in self.notes:
            self.emit(note, None, depth)
        for name in getattr(self.p, "flags", ()):     # goto elimination's flags
            self.emit(f"int {name} = 0;", None, depth)
        for base, (bits, n) in sorted(self.const_tables().items()):
            vals = [self.an.bin.read_int(base + k * bits // 8, bits // 8, signed=True) for k in range(n)]
            if None in vals:
                continue
            self.emit(f"static const {int_type(bits)} tbl_{base:x}[{n}] = {{ {', '.join(map(str, vals))} }};",
                      None, depth)
        frame = self.p.frame
        used = {x.name for s in self.p.fn.stmts() for top in ir.stmt_exprs(s) for x in ir.walk(top)
                if isinstance(x, (StackVar, StackAddr))}
        used |= {d.name for s in self.p.fn.stmts() for d in ir.stmt_defs(s) if isinstance(d, StackVar)}
        if frame.realigned:
            self.emit("// stack realigned on entry: ret-relative offsets are approximate", None, depth)
        for slot in frame.locals():
            if slot.name() in self.p.params:
                continue                       # a stack parameter: declared in the signature
            if slot.kind == "canary":
                self.emit(f"// stack canary at {self._base}-{-slot.offset:#x} (check hidden)", None, depth)
                continue
            gen = slot.name()
            if gen in self._inner_slots and (gen in self.stack_fields or gen in self.stack_puns):
                continue                         # declared as a field of the stack struct around it
            if gen not in used and slot.offset not in self.stack_structs:
                continue
            name = self.vname(gen)
            where = f"// {self._base}-{-slot.offset:#x}" if slot.offset < 0 else f"// {self._base}+{slot.offset:#x}"
            if slot.offset in self.stack_structs:
                sname = self.stack_structs[slot.offset][0]
                shown = self.an.struct_names.get(sname, {}).get("name") or sname
                self.emit(f"struct {shown} {name};  {where}", None, depth)
            elif slot.kind == "buffer":
                self.emit(f"char {name}[{number(slot.size)}];  {where}", None, depth)
            else:
                t = self.types.get(gen) or CType(int_type(slot.width * 8))
                self.emit(f"{t.decl(name)};  {where}", None, depth)
        for base, ctype in self.__dict__.get("agg_locals", {}).items():
            self.emit(f"{ctype} {self.vname(base)};", None, depth)
        regs = sorted({v for v in self.names if v.startswith("_v") and v not in self.p.params},
                      key=lambda n: int(self.names[n][1:]))
        for v in regs:
            t = self.types.get(v)
            if t is not None and v not in self._bf_vars:
                self.emit(f"{t.decl(self.vname(v))};", None, depth)
        if self.out and self.out[-1].depth == depth:
            self.emit("", None, depth)

    def render(self) -> list[Line]:
        self.emit(self.signature(), self.p.fn.addr, 0)
        self.emit("{", None, 0)
        self._bitfield_stores()
        self._find_stack_structs()
        self._floats_into_fields()
        self.declarations(1)
        body = _flatten(self.p.tree)
        if body and isinstance(body[-1], Ret) and body[-1].stmt.value is None and \
                not (self._agg is not None and self._agg.ret_memory):
            body.pop()            # `return;` at the end of a void function says nothing
        self.node(Seq(body), 1)
        self._drop_unit_reads()
        # a `return;` that ends a void function says nothing
        if len(self.out) >= 2 and self.out[-1].text == "return;" and self.out[-1].depth == 1:
            self.out.pop()
        self.emit("}", None, 0)
        bare = self.an.user_types.get("bare")
        if bare:
            # `enum options_t` / `struct point` of a typedef'd anonymous enum / struct: C names it bare
            pat = re.compile(r"\b(?:enum|struct|union) (" + "|".join(map(re.escape, bare)) + r")\b")
            for ln in self.out:
                ln.text = pat.sub(r"\1", ln.text)
        if self.structs.used:                     # the structs the body refers to, above it
            from .structs import struct_declaration
            done: set = set()
            head = []
            for st in self.structs.used:
                lines = struct_declaration(self.an, st, self.sname, lambda f, st=st: self.fname(st, f),
                                           lambda f, st=st: self.ftype(st, f), done)
                head += [Line(t, None, 0) for t in lines + ([""] if lines else [])]
            self.out[:0] = head
        return self.out


# ------------------------------------------------------------- tree tidying
def _only_if(n, gotos=()):
    """`n` if it is (a Seq of) exactly one If node -- an `else if` / `&&` candidate.

    Empty blocks are ignored unless they carry a label some `goto` jumps to:
    folding the If into `else if` / `&&` would lose that label.
    """
    items = [x for x in _flatten(n)
             if not (isinstance(x, Block) and not x.stmts and (x.copy or x.addr not in gotos))] \
        if n is not None else []
    return items[0] if len(items) == 1 and isinstance(items[0], If) else None


def _exits(n) -> bool:
    """Control never falls out of the end of `n` (return / break / continue / goto)."""
    items = _flatten(n) if n is not None else []
    return bool(items) and isinstance(items[-1], (Ret, Jump1))


def _ends_with(n, kind: str) -> bool:
    while isinstance(n, Seq) and n.items:
        n = n.items[-1]
    return isinstance(n, Jump1) and n.kind == kind


def _is_jump(n, kind: str) -> bool:
    while isinstance(n, Seq) and len(n.items) == 1:
        n = n.items[0]
    return isinstance(n, Jump1) and n.kind == kind


def _drop_last(n):
    if isinstance(n, Jump1):
        return Seq()
    if isinstance(n, Seq) and n.items:
        if isinstance(n.items[-1], Jump1):
            return Seq(n.items[:-1])
        return Seq(n.items[:-1] + [_drop_last(n.items[-1])])
    return n


def _loop_body(body):
    """Tidy a loop body: drop the trailing `continue`, and turn a final
    `if (c) { X; continue; } else { break; }` into `if (!c) break; X`."""
    items = _flatten(body)
    while items and isinstance(items[-1], Jump1) and items[-1].kind == "continue":
        items.pop()
    if items and isinstance(items[-1], If):
        last = items[-1]
        for keep, leave, cond in ((last.then, last.els, _negate(last.cond)), (last.els, last.then, last.cond)):
            # (only when `leave` does leave: falling out of it must not run X)
            if keep is not None and leave is not None and _ends_with(keep, "continue") and \
                    not _ends_with(leave, "continue") and _exits(leave):
                items[-1] = If(last.addr, cond, leave)
                items.append(_drop_last(keep))
                break
            if keep is not None and _is_jump(keep, "continue") and leave is not None:
                items[-1] = If(last.addr, cond, leave)
                break
    return Seq(items)


def _flatten(n) -> list:
    if isinstance(n, Seq):
        return [x for it in n.items for x in _flatten(it)]
    return [n]


def _for_parts(prev, loop, gotos):
    """Split `X = init; while (c(X)) { ...; X += k; }` into for-loop parts.

    Returns (block without the init, init statement, step statement, body
    without the step) or None. A `continue` of this loop in the body rules it
    out: in a `while` it skips the step, in a `for` it would run it.
    """
    if loop.kind != "while" or loop.header in gotos or not isinstance(prev, Block) or not prev.stmts:
        return None
    init = prev.stmts[-1]
    if not isinstance(init, Assign) or not isinstance(init.dst, (Var, StackVar)):
        return None
    x = init.dst
    if not any(v == x for v in ir.walk(loop.cond)):
        return None
    items = _flatten(_loop_body(loop.body))
    last = items[-1] if items else None
    if not isinstance(last, Block) or not last.stmts or (last.addr in gotos and not last.copy):
        return None
    step = last.stmts[-1]
    if not (isinstance(step, Assign) and step.dst == x and isinstance(step.src, BinOp)
            and step.src.op in ("+", "-") and step.src.a == x and isinstance(step.src.b, Const)):
        return None
    if _has_continue(Seq(items)):
        return None
    body = Seq(items[:-1] + ([Block(last.addr, last.stmts[:-1], last.copy)] if last.stmts[:-1] else []))
    return Block(prev.addr, prev.stmts[:-1], prev.copy), init, step, body


def _has_continue(n) -> bool:
    """A `continue` that belongs to the enclosing loop (not to a nested one)."""
    if isinstance(n, Jump1):
        return n.kind == "continue"
    if isinstance(n, Loop):
        return False
    if isinstance(n, Seq):
        return any(_has_continue(x) for x in n.items)
    if isinstance(n, If):
        return _has_continue(n.then) or _has_continue(n.els)
    if isinstance(n, Switch):
        return any(_has_continue(c.body) for c in n.cases)
    return False


def _tidy(items):
    """Drop an empty `else`, and an unreachable `break` right after a `return`."""
    out = []
    for it in items:
        if out and isinstance(it, Jump1) and isinstance(_last(out[-1]), (Ret, Jump1)):
            continue
        out.append(it)
    return out


# ----------------------------------------------------------------- entry
def _bit_range(e: Expr) -> tuple[int, int]:
    """[low, high) of the bits value `e` can have set (a safe over-estimate)."""
    if isinstance(e, Const):
        v = e.value
        return ((v & -v).bit_length() - 1 if v else 0), v.bit_length()
    if isinstance(e, Cast) and e.kind == "zext":
        return _bit_range(e.a)[0], min(_bit_range(e.a)[1], e.a.bits)
    if isinstance(e, Cast) and e.kind == "low":
        lo, hi = _bit_range(e.a)
        return min(lo, e.bits), min(hi, e.bits)
    if isinstance(e, BinOp) and e.op == "<<" and isinstance(e.b, Const):
        lo, hi = _bit_range(e.a)
        return min(lo + e.b.value, e.bits), min(hi + e.b.value, e.bits)
    if isinstance(e, BinOp) and e.op == ">>u" and isinstance(e.b, Const):
        lo, hi = _bit_range(e.a)
        return max(lo - e.b.value, 0), max(hi - e.b.value, 0)
    if isinstance(e, BinOp) and e.op == "&" and isinstance(e.b, Const):
        lo, hi = _bit_range(e.a)
        m = e.b.value
        return max(lo, (m & -m).bit_length() - 1 if m else 0), min(hi, m.bit_length())
    if isinstance(e, BinOp) and e.op in ("|", "^"):
        (a0, a1), (b0, b1) = _bit_range(e.a), _bit_range(e.b)
        return min(a0, b0), max(a1, b1)
    return 0, e.bits


_LANE_ARITH = {"addps": "f+", "subps": "f-", "mulps": "f*", "divps": "f/"}


def lane_of(e: Expr, bit: int, w: int, depth: int = 0) -> Expr | None:
    """Bits [bit, bit + w) of `e` as a value of their own: the 32-bit lanes of an SSE register
    through gcc's shuffles (`shufps`, `unpcklps`, `movlhps`, `movshdup`), packed arithmetic
    (`mulps`: the lanes' product), shifts and masks of its bits (`movq rax, xmm0; shr rax, 32`),
    and what was packed with `|`. A variable's bits there: `Extract(v, bit, w)` (`low` at 0).
    None: not known."""
    if depth > 24 or bit < 0 or bit + w > e.bits:
        return None
    x = _lane_of(e, bit, w, depth)
    return e if x is None and bit == 0 and e.bits == w else x


def _lane_of(e: Expr, bit: int, w: int, depth: int) -> Expr | None:
    if isinstance(e, BinOp) and e.op in ("&", "|", "^") and isinstance(e.a, Const) and not isinstance(e.b, Const):
        e = BinOp(e.op, e.b, e.a, e.bits)
    if isinstance(e, Const):
        return Const((e.value >> bit) & ((1 << w) - 1), w)
    if isinstance(e, Cast) and e.kind == "low":
        return lane_of(e.a, bit, w, depth + 1)
    if isinstance(e, Cast) and e.kind == "zext":
        if bit + w <= e.a.bits:
            return lane_of(e.a, bit, w, depth + 1)
        return Const(0, w) if bit >= e.a.bits else None
    if isinstance(e, Cast) and e.kind == "sext" and bit + w <= e.a.bits:
        return lane_of(e.a, bit, w, depth + 1)          # (RISC-V `fmv.x.w`: a float's bits, widened)
    if isinstance(e, Extract):
        return lane_of(e.a, e.lo + bit, w, depth + 1)
    if isinstance(e, BinOp) and isinstance(e.b, Const):
        k = e.b.value
        if e.op == "<<":
            if bit >= k:
                return lane_of(e.a, bit - k, w, depth + 1)
            return Const(0, w) if bit + w <= k else None
        if e.op == ">>u" and bit + k + w <= e.a.bits:
            return lane_of(e.a, bit + k, w, depth + 1)
        if e.op == "&":
            span = ((1 << w) - 1) << bit
            if k & span == span:
                return lane_of(e.a, bit, w, depth + 1)
            if not k & span:
                return Const(0, w)
    if isinstance(e, BinOp) and e.op == "|":
        span = (bit, bit + w)
        terms, todo = [], [e]
        while todo:
            t = todo.pop()
            if isinstance(t, BinOp) and t.op == "|" and t.bits == e.bits:
                todo += [t.a, t.b]
            else:
                terms.append(t)
        hit = [t for t in terms if _bit_range(t)[0] < span[1] and _bit_range(t)[1] > span[0]]
        if len(hit) == 1:
            return lane_of(hit[0], bit, w, depth + 1)
        if not hit:
            return Const(0, w)
        return None
    if isinstance(e, Intrinsic) and w == 32 and bit % 32 == 0 and e.bits == 128:
        m = e.name
        avx = m.startswith("v")
        base = m[1:] if avx else m
        args = e.args[1:] if avx and len(e.args) >= 3 else e.args
        k = bit // 32

        def lane(x: Expr, j: int):
            return lane_of(x, 32 * j, 32, depth + 1) if x.bits >= 32 * (j + 1) else None
        if base in _LANE_ARITH and len(args) >= 2:
            a, b = lane(args[0], k), lane(args[1], k)
            return BinOp(_LANE_ARITH[base], a, b, 32) if a is not None and b is not None else None
        if base == "shufps" and len(args) >= 3 and isinstance(args[-1], Const):
            imm = args[-1].value
            src = args[0] if k < 2 else args[1]
            return lane(src, (imm >> (2 * k)) & 3)
        if base == "unpcklps" and len(args) >= 2:
            return lane(args[k % 2], k // 2)
        if base == "unpckhps" and len(args) >= 2:
            return lane(args[k % 2], 2 + k // 2)
        if base == "movlhps" and len(args) >= 2:
            return lane(args[k // 2], k % 2)
        if base == "movhlps" and len(args) >= 2:
            return lane(args[1], k + 2) if k < 2 else lane(args[0], k)
        if base in ("movshdup", "movsldup") and args:
            return lane(args[-1], (k | 1) if base == "movshdup" else (k & ~1))
        return None
    if isinstance(e, Load) and bit % 8 == 0 and w % 8 == 0:
        # (little-endian: the bytes at that offset)
        return Load(e.addr if not bit else BinOp("+", e.addr, Const(bit // 8, e.addr.bits), e.addr.bits), w)
    if isinstance(e, (Var, StackVar, Reg)):
        if bit == 0 and e.bits == w:
            return e
        return Cast("low", e, w) if bit == 0 else Extract(e, bit, w)
    return None


def _bits_term(e: Expr, shift: int, bits: int) -> tuple[Expr, int]:
    """Out of `x | y << k` (a struct's fields packed into one register), the term that holds bits
    [shift, shift + bits) and where they are in it: (`y`, shift - k), or (`e`, shift) when no
    single term does."""
    if isinstance(e, BinOp) and e.op == "|":
        terms, todo = [], [e]
        while todo:
            t = todo.pop()
            if isinstance(t, BinOp) and t.op == "|":
                todo += [t.a, t.b]
            else:
                terms.append(t)
        hit = [t for t in terms if _bit_range(t)[0] < shift + bits and _bit_range(t)[1] > shift]
        if len(hit) == 1:
            t = hit[0]
            if isinstance(t, BinOp) and t.op == "<<" and isinstance(t.b, Const) and t.b.value <= shift:
                return _bits_term(t.a, shift - t.b.value, bits)
            return _bits_term(t, shift, bits) if t is not e else (t, shift)
    if isinstance(e, Cast) and e.kind == "zext" and shift + bits <= e.a.bits:
        return _bits_term(e.a, shift, bits)
    if isinstance(e, BinOp) and e.op == "&" and isinstance(e.b, Const):
        want = ((1 << bits) - 1) << shift
        if e.b.value & want == want:            # (the mask keeps those bits: what they come from)
            return _bits_term(e.a, shift, bits)
    return e, shift


def decompile(an: "Analysis", func: "Function") -> Decompiled:
    from .pipeline import prepared
    prep = prepared(an, func)
    w = CWriter(an, prep)
    lines = w.render()
    from ..extend import DECOMPILE_HOOKS
    for hook in DECOMPILE_HOOKS:             # plugins may rewrite the pseudocode (relic.extend)
        try:
            new = hook(an, func, lines)
        except Exception as e:  # noqa: BLE001 - a plugin bug must not lose the pseudocode
            import sys
            print(f"relic: decompile hook {getattr(hook, '__name__', hook)}: {e}", file=sys.stderr)
            continue
        if new is not None:
            lines = list(new)
    types = {w.names.get(n, n): str(t) for n, t in w.types.items()}
    return Decompiled(an.name(func.addr) or func.name, func.addr, lines, dict(w.shown), dict(w.shown_structs),
                      {k: list(v) for k, v in w.shown_fields.items()}, types)


__all__ = ["Decompiled", "Line", "decompile", "number"]
