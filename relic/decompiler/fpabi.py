"""Floating-point arguments and results in the x86-64 calling conventions.

SysV passes `double` / `float` arguments in xmm0-xmm7 (separately from the
integer registers) and returns them in xmm0; Win64 gives every argument a
position, in rcx/rdx/r8/r9 or xmm0-xmm3 by its type. Which registers carry
floats is worked out the same way as for integers: from libc signatures and
format strings, from what an internal callee reads on entry, and -- for
results -- from what callers read after the call.
"""
from __future__ import annotations

from typing import TYPE_CHECKING

from .arch import ArchInfo
from .ir import (Assign, BinOp, CallStmt, Cast, Const, Expr, Extract, IRFunction, Phi, Reg, Return, Var, children,
                 stmt_defs, stmt_exprs, walk)

if TYPE_CHECKING:
    from ..analysis import Analysis, Function

FP_ARGS = {"x64-sysv": tuple(f"xmm{k}" for k in range(8)), "x64-win": tuple(f"xmm{k}" for k in range(4)),
           "arm64-aapcs": tuple(f"v{k}" for k in range(8)),
           "arm64-aapcs-apple": tuple(f"v{k}" for k in range(8)),
           "arm-aapcs-vfp": tuple(f"d{k}" for k in range(8)),
           "riscv64-lp64d": tuple(f"fa{k}" for k in range(8)),
           "riscv32-ilp32d": tuple(f"fa{k}" for k in range(8)),
           "mips-n64": tuple(f"f{k}" for k in range(12, 20)),
           "mips-o32": ("f12", "f14"),        # (only while the arguments so far are all floats)
           "ppc32-sysv": tuple(f"f{k}" for k in range(1, 9)),
           "ppc64-elfv2": tuple(f"f{k}" for k in range(1, 14)),
           "ppc64-elfv1": tuple(f"f{k}" for k in range(1, 14)),
           "x86-cdecl": ()}             # (on the stack; a result in x87_0)
FP_RET = "xmm0"                  # x86-64; AArch64 returns floats in v0 (see fp_ret_reg)


def fp_ret_reg(arch: ArchInfo) -> str:
    if arch.name.startswith("arm64"):
        return "v0"
    if arch.name == "arm-aapcs-vfp":
        return "d0"                      # a float result is s0, its low half
    if arch.name.startswith("riscv"):
        return "fa0"
    if arch.name.startswith("ppc"):
        return "f1"
    if arch.name.startswith("mips"):
        return "f0"
    if arch.name == "x86-cdecl":
        return "x87_0"                   # the bottom of the x87 stack (lift/x87.py)
    return FP_RET


def fp_result_reg(arch: ArchInfo, bits: int | None) -> str:
    """The register a float result of this width comes back in: x86-64 returns a long double on
    the x87 stack, everything else in fp_ret_reg."""
    return "x87_0" if bits == 80 else fp_ret_reg(arch)


def fp_part(name: str) -> tuple[str, int, int | None]:
    """(register holding it, low bit, width or None for the whole) of an FP argument location:
    ARM `s5` is the high half of `d2`; `d2`, `xmm3`, `v3` are themselves; RISC-V `=a1` (a float
    a variadic call passes in a core register) is `a1`."""
    if name[:1] == "=":
        return name[1:], 0, None
    if name[:1] == "s" and name[1:].isdigit():
        k = int(name[1:])
        return f"d{k // 2}", 32 * (k & 1), 32
    return name, 0, None


def reg_bits(name: str) -> int:
    """Width of a full FP register: ARM `d`, RISC-V `fa` and x87 64, SSE / AArch64 128."""
    return 64 if name[:1] in ("d", "f") or name.startswith("x87_") else 128


def is_fp_reg(name: str) -> bool:
    """An SSE / SIMD-and-FP register (`xmm3`, AArch64 `v3`, ARM VFP `d3` / `s5`, RISC-V `fa3`)."""
    return name.startswith(("xmm", "x87_")) or name[:1] in ("v", "d", "s", "f") and name[1:].isdigit() or \
        name[:2] in ("fa", "ft", "fs") and name[2:].isdigit()
FLOAT_CONVS = "eEfFgGaA"
# libc functions taking / returning floating point: argument codes `d` double, `f` float
FP_SIGS = {
    "sqrt": ("d", "double"), "sqrtf": ("f", "float"), "pow": ("dd", "double"), "powf": ("ff", "float"),
    "sin": ("d", "double"), "cos": ("d", "double"), "tan": ("d", "double"), "atan": ("d", "double"),
    "atan2": ("dd", "double"), "exp": ("d", "double"), "log": ("d", "double"), "log10": ("d", "double"),
    "log2": ("d", "double"), "floor": ("d", "double"), "ceil": ("d", "double"), "round": ("d", "double"),
    "trunc": ("d", "double"), "fabs": ("d", "double"), "fmod": ("dd", "double"), "hypot": ("dd", "double"),
    "sinf": ("f", "float"), "cosf": ("f", "float"), "expf": ("f", "float"), "logf": ("f", "float"),
    "floorf": ("f", "float"), "ceilf": ("f", "float"), "fabsf": ("f", "float"), "roundf": ("f", "float"),
    "fmin": ("dd", "double"), "fmax": ("dd", "double"), "ldexp": ("di", "double"), "frexp": ("dp", "double"),
    "lround": ("d", "long"), "lrint": ("d", "long"),
    "atof": ("s", "double"), "strtod": ("sp", "double"), "strtof": ("sp", "float"), "drand48": ("", "double"),
    "difftime": ("ii", "double"),
    # long double (x86 / x86-64: the x87's 80 bits)
    "sqrtl": ("L", "long double"), "fabsl": ("L", "long double"), "floorl": ("L", "long double"),
    "ceill": ("L", "long double"), "truncl": ("L", "long double"), "roundl": ("L", "long double"),
    "expl": ("L", "long double"), "logl": ("L", "long double"), "log10l": ("L", "long double"),
    "sinl": ("L", "long double"), "cosl": ("L", "long double"), "powl": ("LL", "long double"),
    "fmodl": ("LL", "long double"), "strtold": ("sp", "long double"),
}


def is_fp_arch(arch: ArchInfo) -> bool:
    return arch.name in FP_ARGS


def fp_sig(name: str | None):
    from .sigs import base_name
    return FP_SIGS.get(base_name(name))


def ret_bits_of(name: str | None) -> int | None:
    s = fp_sig(name)
    if s is None:
        return None
    return {"double": 64, "float": 32, "long double": 80}.get(s[1])


def _width(e: Expr) -> int | None:
    """Width of the float a written xmm value holds: `zext128(<w-bit value>)` -> w; 0 for a
    zeroed register (`pxor xmm0, xmm0`: 0.0 of either width); None: no float."""
    from .fpconst import is_float_expr
    from .ir import Const, Load
    if isinstance(e, Const):
        return 0 if e.value == 0 else None
    if isinstance(e, BinOp) and e.op == "|" and e.bits == 64 and any(
            isinstance(x, BinOp) and x.op == "<<" and isinstance(x.a, Cast) and x.a.kind == "zext"
            and x.a.a.bits == 32 for x in (e.a, e.b)) and not any(
            isinstance(x, BinOp) and x.op == "&" for x in (e.a, e.b)):
        return 64                       # ARM `vmov d7, r2, r3`: a double put together from core registers
    e = _unmerge(e)                                     # ARM `s0 = v` merged into d0
    if isinstance(e, Cast) and e.kind == "zext" and e.a.bits in (32, 64):
        e = e.a
    from .fp import is_fcmp
    from .ir import Ite
    if is_float_expr(e) or isinstance(e, Load) and e.bits in (32, 64) or \
            isinstance(e, Ite) and e.bits in (32, 64) and (is_fcmp(e.cond) or _xmm_source(e.a) or _xmm_source(e.b)):
        return e.bits
    return None


def _unmerge(e: Expr) -> Expr:
    """The value written into part of a register: ARM `(d0 & ~0xffffffff) | zext(v)` -> zext(v)."""
    if isinstance(e, BinOp) and e.op == "|":
        for a, b in ((e.a, e.b), (e.b, e.a)):
            if isinstance(a, BinOp) and a.op == "&" and isinstance(b, (Cast, BinOp)):
                return b.a if isinstance(b, BinOp) and b.op == "<<" else b
    return e


def _xmm_source(e: Expr) -> str | None:
    """The FP register a copy reads: `xmm2`, `zext128(low64(xmm2))` (movsd between registers), ARM
    `s15` (the high half of d7)."""
    e = _unmerge(e)
    if isinstance(e, Cast) and e.kind == "zext":
        e = e.a
    if isinstance(e, (Cast, Extract)) and (not isinstance(e, Cast) or e.kind == "low"):
        e = e.a
    return e.name if isinstance(e, Reg) and is_fp_reg(e.name) else None


def _cache(an: "Analysis", key: str) -> dict:
    return an.__dict__.setdefault("_fpabi_" + key, {})


def fp_return(an: "Analysis", func: "Function") -> int | None:
    """Width (64 double, 32 float, 80 long double) of a floating-point result `func` returns (in
    xmm0, or the register fp_result_reg names), else None."""
    from .arch import arch_for
    try:
        arch = arch_for(an.bin)
    except NotImplementedError:
        return None
    if func.is_import or (an.name(func.addr) or "") == "main":
        return None
    if soft_float(arch):
        c = _cache(an, "softret")
        if func.addr not in c:
            c[func.addr] = None
            user = an.var_types.get(func.addr, {}).get("@return")      # the user's / a header's type
            if user is not None:
                user = an.resolve_type(user).strip()
                c[func.addr] = {"double": 64, "float": 32}.get(user)
            else:
                c[func.addr] = _soft_return(an, func)
        return c[func.addr]
    if not is_fp_arch(arch):
        return None
    c = _cache(an, "ret")
    if func.addr in c:
        return c[func.addr]
    from .aggabi import func_plan
    p = func_plan(an, func)
    if p is not None and an.resolve_type(p.ret).strip() not in ("float", "double"):
        c[func.addr] = None                     # (its prototype says what it returns: a struct, ...)
        return None
    if p is not None:                           # (and a float is that wide: ARM's s0 is half of d0)
        c[func.addr] = 32 if an.resolve_type(p.ret).strip() == "float" else 64
        return c[func.addr]
    busy = _cache(an, "busy")
    c[func.addr] = None                         # recursion guard
    busy[func.addr] = True
    try:
        c[func.addr] = r = _fp_return(an, func, arch)
    finally:
        busy.pop(func.addr, None)
    return r


def fp_return_pending(an: "Analysis", addr: int) -> bool:
    """`fp_return` of this function is being worked out further up the stack (its answer so far,
    None, is only the recursion guard: nothing derived from it should be kept)."""
    return addr in _cache(an, "busy")


def set_fp_returns(an: "Analysis", func: "Function", fn: IRFunction) -> int | None:
    """Make the `return`s of a lifted function that returns a float read it from xmm0 (SSA
    construction would otherwise return rax); the float's width, or None."""
    w = fp_return(an, func)
    from .arch import arch_for
    if w is not None and soft_float(arch_for(an.bin)):
        for s in fn.stmts():           # (soft float: r0, or the double in r0:r1)
            if isinstance(s, Return) and s.value is None:
                s.value = soft_pair("r0", "r1") if w == 64 else Reg("r0", 32)
        return w
    if w is not None:
        reg = fp_result_reg(arch_for(an.bin), w)
        ppc = an.bin.arch.startswith("ppc")
        for s in fn.stmts():
            if isinstance(s, Return) and s.value is None:
                if (ppc or reg.startswith("x87_")) and w in (32, 80):
                    # a float result is the double form's value (an x87 register: a long double)
                    from .ir import Intrinsic
                    s.value = Intrinsic("fpconv", (Reg(reg, 64),), w)
                else:
                    s.value = Cast("low", Reg(reg, reg_bits(reg)), w) if w < reg_bits(reg) else Reg(reg, w)
    return w


def _fp_return(an, func, arch) -> int | None:
    from .cleanup import _lifted, result_reads
    if arch.name == "x86-cdecl":
        return _x87_return(an, func, arch)
    if arch.name.startswith("x64") and _x87_leaves_one(an, func, only=80):
        return 80                   # x86-64 returns a long double on the x87 stack, the rest in xmm0
    # the function must leave a float in xmm0 on every return path, written after any write of
    # the integer result register: worked out first, from the function alone -- how callers read
    # the result means lifting every caller, and says nothing when it does not
    try:
        fn = _lifted(an, func)
    except Exception:
        return None
    last = _last_writes(an, fn, arch)
    if last is None:
        return None
    xr = result_reads(an, func, fp_ret_reg(arch))
    ir_ = result_reads(an, func, arch.ret)
    xmm_w = [r for r in xr if isinstance(r, int)]
    if fp_ret_reg(arch)[:1] in ("d", "f") and not arch.name.startswith("ppc"):
        # ARM d0 / RISC-V fa0 read whole: a double (a PowerPC FPR always holds a double form)
        xmm_w += [64 for r in xr if r == "whole"]
    int_r = [r for r in ir_ if r != "none"]
    ppc_whole = arch.name.startswith("ppc") and any(r == "whole" for r in xr)
    if int_r and not xmm_w and not ppc_whole:
        # callers use the integer result -- unless the function never writes it: a caller that
        # knows so (gcc's -fipa-ra) keeps its own value there across the call
        if not ("whole" in xr and not any(isinstance(d, Reg) and d.name == arch.ret
                                          for s in fn.stmts() for d in stmt_defs(s))):
            return None
    # (callers handing xmm0 straight to another call show no read: their calls' arguments are
    # not known yet)
    if xmm_w:
        return 32 if all(w == 32 for w in xmm_w) else 64
    if ppc_whole and not last:
        return 64          # PowerPC: callers read f1 (its double form), the callee only passes one on
    return last or None


def _x87_return(an, func, arch) -> int | None:
    """x87: a function returns a float exactly when it leaves one value on the stack at every
    `ret` (the ABI hands back an empty stack otherwise) -- or tail-calls one that does. A float
    when callers store it as one (`fstp dword`) or its values are float arithmetic, else a double."""
    from .cleanup import result_reads
    if not _x87_leaves_one(an, func):
        return None
    every = result_reads(an, func, fp_ret_reg(arch))
    reads = [r for r in every if isinstance(r, int)]
    if reads and all(r == 32 for r in reads) or not reads and _x87_float_result(an, func, arch):
        return 32
    # (a caller storing it whole, `fstp qword`, takes a double)
    if reads and all(r == 80 for r in reads) or not reads and "whole" not in every and _x87_long_double(func):
        return 80
    return 64


def _x87_pushers(an) -> set[int]:
    """The functions that can leave anything on the x87 stack: the ones with an x87 instruction,
    the ones calling a function the signatures say returns a float there (any float on 32-bit
    x86, a long double on x86-64), and their callers. Any other leaves it empty at every `ret`,
    without walking it and asking each callee what it returns."""
    got = an.__dict__.get("_x87_pushers")
    if got is not None:
        return got
    from .lift.x87 import is_x87
    x64 = an.bin.bits == 64

    def pushes(t):
        w = ret_bits_of(an.name(t) or "")
        return w is not None and (w == 80 or not x64)
    out = {a for a, f in an.functions.items() if not f.is_import and (
        any(is_x87(i.mnemonic) for b in f.blocks.values() for i in b.insns) or
        any(pushes(t) for t in f.calls | f.tail_calls))}
    callers: dict[int, set[int]] = {}
    for a, f in an.functions.items():
        for t in f.calls | f.tail_calls:
            callers.setdefault(t, set()).add(a)
    work = list(out)
    while work:
        for c in callers.get(work.pop(), ()):
            if c not in out:
                out.add(c)
                work.append(c)
    an.__dict__["_x87_pushers"] = out
    return out


def _x87_leaves_one(an, func, only: int | None = None) -> bool:
    """Whether the function leaves one value on the x87 stack at every `ret`, or tail-calls one
    that does: its float result (32-bit x86), its long double one (x86-64: `only` = 80, the one
    width the x87 returns there)."""
    from ..disasm import RET
    from .lift.x87 import depths
    if func.addr not in _x87_pushers(an):
        return False                    # (nothing in it or below it pushes: an empty stack)
    if not any(i.mnemonic.startswith("f") for b in func.blocks.values() for i in b.insns) and \
            not getattr(func, "tail_calls", ()):
        return False                    # (no x87 instruction: no walk)
    try:
        d = depths(an, func)
    except Exception:  # noqa: BLE001 - no x87 summary for a function that does not decode
        return False
    exits = [d.get(i.addr) for b in func.blocks.values() for i in b.insns if i.kind == RET]
    tails = [an.functions.get(t) for t in getattr(func, "tail_calls", ())]
    if not exits and not tails:
        return False
    if any(x != 1 for x in exits):
        return False
    def width(t):
        return ret_bits_of(an.name(t.addr)) if t.is_import else fp_return(an, t)
    return not any(t is None or width(t) is None or only is not None and width(t) != only for t in tails)


def _x87_long_double(func) -> bool:
    """32-bit x86: the function reads or writes a long double (`fld tbyte`, `fstp tbyte`) -- what
    it leaves on the x87 stack is one too, when no caller says otherwise -- and does not reload
    its result from a double or a float just before returning (how a long double is rounded to
    the `double` the function returns)."""
    from ..disasm import OP_MEM, RET
    from .lift.x87 import is_x87
    mem = lambda i: next((o.size for o in i.cs.operands if o.type == OP_MEM), None)
    if not any(is_x87(i.mnemonic) and mem(i) == 10 for b in func.blocks.values() for i in b.insns):
        return False
    for b in func.blocks.values():
        if not b.insns or b.insns[-1].kind != RET:
            continue
        last = next((i for i in reversed(b.insns) if is_x87(i.mnemonic)), None)
        if last is not None and last.mnemonic == "fld" and mem(last) in (4, 8):
            return False
    return True


def _x87_float_result(an, func, arch) -> bool:
    """x87: every value the function returns is float arithmetic (fp.as_float) -- a `float`
    function, whose result the stack holds at its own precision as for any other."""
    import copy

    from .cleanup import _lifted
    from .fp import as_float
    from .ir import Phi, Var, rebuild
    from .passes import optimize
    from .ssa import to_ssa
    fn = copy.deepcopy(_lifted(an, func))
    for s in fn.stmts():
        if isinstance(s, Return):
            s.value = Reg(fp_ret_reg(arch), 64)
    try:
        fn = optimize(to_ssa(fn, arch), arch)
    except Exception:  # noqa: BLE001 - no evidence from a function that does not optimise
        return False
    defs = {s.dst: s.src for s in fn.stmts() if isinstance(s, Assign) and isinstance(s.dst, Var)}

    def expand(e, depth):
        if isinstance(e, Var) and e in defs and not isinstance(defs[e], Phi) and depth < 8:
            return expand(defs[e], depth + 1)
        kids = children(e)
        if not kids:
            return e
        return rebuild(e, tuple(expand(k, depth) for k in kids))

    def values(e, seen):
        if isinstance(e, Var) and isinstance(defs.get(e), Phi):
            if e in seen:
                return []
            seen.add(e)
            return [x for _, v in defs[e].sources for x in values(v, seen)]
        return [expand(e, 0)]
    outs = [x for s in fn.stmts() if isinstance(s, Return) and s.value is not None for x in values(s.value, set())]
    return bool(outs) and all(as_float(x) is not None for x in outs)


def _last_writes(an, fn: IRFunction, arch: ArchInfo) -> int | None:
    """Width of the float in xmm0 at every `return`, when each path's last write of xmm0 / rax
    is xmm0 with a float (0: only zeroed, or an untouched float parameter); None otherwise."""
    widths = set()
    for b in fn.blocks.values():
        if not b.stmts or not isinstance(b.stmts[-1], Return):
            continue
        w = _scan_back(an, fn, b, len(b.stmts) - 1, arch, set(), 0)
        if w is None:
            return None
        widths.add(w)
    widths.discard(0)
    if not widths:                  # nothing but zeroing / float parameters: no evidence either way
        return 0
    return 32 if widths == {32} else 64


def _mips_moved_in(e) -> int | None:
    """MIPS: core-register bits moved into the result FPR -- `dmtc1 $v0, $f0` (a double), `mtc1`
    into its low half (a float): -O0 negates with an integer `xor` of the sign bit."""
    from .ir import BinOp, Cast
    if isinstance(e, Reg) and e.bits == 64 and not (e.name[:1] == "f" and e.name[1:].isdigit()):
        return 64                       # (a core register: MIPS's v0 is no vector register)
    if isinstance(e, BinOp) and e.op == "|":
        if any(isinstance(x, BinOp) and x.op == "<<" and isinstance(x.b, Const) and x.b.value == 32
               for x in (e.a, e.b)):
            return 64                   # (`mthc1`: the high half -- of a double)
        if any(isinstance(x, Cast) and x.kind == "zext" and x.a.bits == 32 for x in (e.a, e.b)):
            return 32
    return None


def _scan_back(an, fn, b, k, arch, seen, depth, reg: str | None = None) -> int | None:
    """Width of the float `reg` holds before statement `k` of block `b`, following copies between
    xmm registers back (`movapd xmm0, xmm2` after `minsd xmm2, ...`); 0 for a zeroed register or an
    untouched float parameter (either width); None when it is not a float (or rax is the result)."""
    ret = fp_ret_reg(arch)
    reg = reg or ret
    for s in reversed(b.stmts[:k]):
        if isinstance(s, CallStmt):
            return callee_ret(an, s) if reg == ret else None
        for d in stmt_defs(s):
            if reg == ret and isinstance(d, Reg) and d.name == arch.ret:
                return None
            if isinstance(d, Reg) and d.name == reg and isinstance(s, Assign):
                if arch.name.startswith("mips") and _mips_moved_in(s.src) is not None:
                    return _mips_moved_in(s.src)
                src = _xmm_source(s.src)
                if src is not None:
                    reg = src                           # a copy: what the source held
                    break
                w = _width(s.src)
                if w == 64 and arch.name.startswith("ppc") and _widened_float(s.src):
                    return 32                           # PowerPC: a float result, held as a double
                return w
            if isinstance(d, Reg) and d.name == reg:
                return None
    if not b.preds:                                     # the function's entry
        return 0 if reg in dict(fp_params(an, arch, fn.addr)) else None
    if depth > 6 or b.addr in seen:
        return None
    seen = seen | {b.addr}
    ws = [_scan_back(an, fn, fn.blocks[p], len(fn.blocks[p].stmts) - (1 if _ends_jump(fn.blocks[p]) else 0),
                     arch, seen, depth + 1, reg) for p in b.preds if p in fn.blocks]
    if not ws or any(w is None for w in ws):
        return None
    ws = [w for w in ws if w]
    return 0 if not ws else 32 if all(w == 32 for w in ws) else 64


def _widened_float(e: Expr) -> bool:
    """A float widened to double (`fpconv64(<32-bit>)`): how a PowerPC FPR holds a single."""
    from .ir import Intrinsic
    return isinstance(e, Intrinsic) and e.name == "fpconv" and e.bits == 64 and e.args[0].bits == 32


def _ends_jump(b) -> bool:
    from .ir import TERMINATORS
    return bool(b.stmts) and isinstance(b.stmts[-1], TERMINATORS)


def callee_ret(an: "Analysis", s: CallStmt) -> int | None:
    """Width of the float result of the call (libc signature or internal callee), else None."""
    w = ret_bits_of(s.name)
    if w is not None:
        return w
    t = s.call.target
    f = an.functions.get(t.value) if hasattr(t, "value") else None
    if f is not None and not f.is_import:
        return fp_return(an, f)
    if f is not None:
        return ret_bits_of(an.name(f.addr) or f.name)
    return None


def fp_params(an: "Analysis", arch: ArchInfo, target: int) -> list[tuple[str, int]]:
    """xmm parameters of an internal callee: the contiguous prefix of xmm argument registers it
    reads on entry, with the width it reads them at (64 double, 32 float)."""
    if not is_fp_arch(arch):
        return []
    c = _cache(an, "params")
    if target in c:
        return c[target]
    from .calls import _entry_ssa, variadic_fixed
    if variadic_fixed(an, arch, target) is not None:
        c[target] = []                      # (va_start saves xmm0-7: no float parameters)
        return c[target]
    ssa = _entry_ssa(an, arch, target)
    out: list[tuple[str, int]] = []
    if ssa is not None:
        regs = set(FP_ARGS[arch.name])
        widths: dict[str, int] = {}

        halves: dict[str, set] = {}                      # ARM: d register -> {"lo", "hi", "whole"}
        ppc = arch.name.startswith("ppc")

        def visit(e: Expr, under: int | None):
            if isinstance(e, Var) and e.version == 0 and e.name in regs:
                w = under if under in (32, 64) else 64
                widths[e.name] = max(widths.get(e.name, 0), w) if e.name in widths else w
                halves.setdefault(e.name, set()).add("lo" if under == 32 else "whole")
                return
            if isinstance(e, Extract) and isinstance(e.a, Var) and e.a.version == 0 and e.a.name in regs \
                    and e.lo == 32 and e.bits == 32:
                halves.setdefault(e.a.name, set()).add("hi")
                widths.setdefault(e.a.name, 32)
                return
            if isinstance(e, Cast) and e.kind == "low":
                visit(e.a, e.bits)
                return
            if ppc and type(e).__name__ == "Intrinsic" and e.name == "fpsingle":
                visit(e.args[0], 32)                    # PowerPC: a float read from its double form
                return
            if isinstance(e, BinOp) and e.op == "&" and isinstance(e.a, Var) and isinstance(e.b, Const) and \
                    e.b.value in (0xFFFFFFFF, 0xFFFFFFFF00000000):
                return              # ARM: the half a write of the other half keeps -- not a read
            for k in children(e):
                visit(k, None)
        for s in ssa.stmts():
            if isinstance(s, CallStmt):
                fs = fp_sig(s.name)
                if fs is not None:                       # a wrapper handing its float on
                    for r, v in s.uses:
                        if r in FP_ARGS[arch.name][:sum(1 for ch in fs[0] if ch in "df")]:
                            visit(v, 32 if "f" in fs[0] else 64)
                for k in children(s.call):
                    visit(k, None)
                continue
            if isinstance(s, Assign) and type(s.src).__name__ == "Phi":
                continue
            for top in stmt_exprs(s):
                visit(top, None)
        for k, r in enumerate(FP_ARGS[arch.name]):
            if r not in widths:
                if arch.name == "mips-n64":
                    continue                # (positional: f13 is argument 1 whatever argument 0 was)
                break
            h = halves.get(r, set())
            if arch.name == "arm-aapcs-vfp" and "whole" not in h:
                out += [(f"s{2 * k}", 32)] + ([(f"s{2 * k + 1}", 32)] if "hi" in h else [])
            else:
                out.append((r, widths[r]))
    c[target] = out
    return out


# ------------------------------------------------------------------ soft float (ARM, no FPU)
def soft_float(arch: ArchInfo) -> bool:
    """32-bit ARM without the hard-float ABI: floats travel in core registers (a double in a pair,
    the low word first) and libgcc helpers do the arithmetic (lift/arm.py `_softfp`)."""
    return arch.name == "arm-aapcs"


def soft_pair(lo: str, hi: str, version: int | None = None):
    """The double in a register pair, as the lifter builds it (`hi << 32 | lo`)."""
    from .ir import BinOp, Const
    if version is None:
        a, b = Reg(hi, 32), Reg(lo, 32)
    else:
        a, b = Var(hi, version, 32), Var(lo, version, 32)
    return BinOp("|", BinOp("<<", Cast("zext", a, 64), Const(32, 8), 64), Cast("zext", b, 64), 64)


def _pair_regs(e):
    """(lo, hi) of `soft_pair` over two entry values, else None."""
    from .ir import BinOp, Const
    if not (isinstance(e, BinOp) and e.op == "|" and e.bits == 64):
        return None
    for sh, lo in ((e.a, e.b), (e.b, e.a)):
        if isinstance(sh, BinOp) and sh.op == "<<" and isinstance(sh.b, Const) and sh.b.value == 32 and \
                isinstance(sh.a, Cast) and sh.a.kind == "zext" and isinstance(sh.a.a, Var) and \
                isinstance(lo, Cast) and lo.kind == "zext" and isinstance(lo.a, Var) and \
                sh.a.a.version == 0 and lo.a.version == 0 and lo.a.bits == 32 and sh.a.a.bits == 32:
            return lo.a.name, sh.a.a.name
    return None


def _float_operand_vars(e) -> set[str]:
    """Entry values read as a 32-bit float operand in `e`."""
    from .fpconst import float_operands
    out = set()
    for x in walk(e):
        for k in float_operands(x):
            if isinstance(k, Var) and k.version == 0 and k.bits == 32 and k.name in ("r0", "r1", "r2", "r3"):
                out.add(k.name)
    return out


def soft_params(an: "Analysis", arch: ArchInfo, target: int) -> list[tuple[str, int]]:
    """Soft-float ARM: the parameters that are floats -- a double is a register pair (r0:r1,
    r2:r3) the function only ever reads as one 64-bit value, a float a register it only reads as
    a float operand. [("r0:r1", 64), ("r2", 32), ...] in register order."""
    c = _cache(an, "softp")
    if target in c:
        return c[target]
    c[target] = []
    from .calls import _entry_opt
    ssa = _entry_opt(an, arch, target)
    if ssa is None:
        return []
    from .ir import stmt_exprs
    pairs: set[tuple[str, str]] = set()
    floats: set[str] = set()
    other: set[str] = set()

    def visit(e):
        p = _pair_regs(e)
        if p is not None:
            pairs.add(p)
            return
        if isinstance(e, Var) and e.version == 0:
            other.add(e.name)
            return
        from .ir import children
        for k in children(e):
            visit(k)
    # -O0 spills each register to its own word and reloads the slots as the float: a pair stored
    # side by side and read back as 64 bits, a register stored and read back as a float operand
    from .calls import _split_addr
    from .fpconst import float_operands
    from .ir import Load, Store
    argregs = ("r0", "r1", "r2", "r3")
    spill = {_split_addr(st.dst): st.src.name for st in ssa.stmts()
             if isinstance(st, Store) and isinstance(st.src, Var) and st.src.version == 0 and
             st.src.bits == 32 and st.src.name in argregs}
    wide, fwords = set(), set()
    for st in ssa.stmts():
        for top in stmt_exprs(st):
            for x in walk(top):
                if isinstance(x, Load) and x.bits == 64:
                    wide.add(_split_addr(x.addr))
                for k in float_operands(x):
                    if isinstance(k, Load) and k.bits == 32:
                        fwords.add(_split_addr(k.addr))
    spilled = set()
    for (base, k), r in spill.items():
        h = spill.get((base, k + 4))
        if (base, k) in wide and h is not None and (r, h) in (("r0", "r1"), ("r2", "r3")):
            pairs.add((r, h))
            spilled |= {r, h}
        elif (base, k) in fwords:
            floats.add(r)
            spilled.add(r)
    for st in ssa.stmts():
        if isinstance(st, Assign) and isinstance(st.src, Phi):
            for _, v in st.src.sources:
                visit(v)
            continue
        if isinstance(st, Store) and isinstance(st.src, Var) and st.src.version == 0 and st.src.name in spilled:
            visit(st.dst)
            continue
        for top in stmt_exprs(st):
            floats |= _float_operand_vars(top)
            visit(top)
    out = []
    for lo, hi in sorted(pairs):
        if (lo, hi) in (("r0", "r1"), ("r2", "r3")) and lo not in other and hi not in other:
            out.append((f"{lo}:{hi}", 64))
    taken = {x for r, _ in out for x in r.split(":")}
    # a float operand read nowhere else (`mov r0, r4` only to pass it on counts as else)
    reads = Counter_reads(ssa)
    for r in sorted(floats - taken):
        if reads.get(r, 0) and r not in {x for p in pairs for x in p}:
            out.append((r, 32))
    order = ["r0", "r1", "r2", "r3"]
    out.sort(key=lambda rw: order.index(rw[0].split(":")[0]))
    c[target] = out
    return out


def Counter_reads(ssa) -> dict[str, int]:
    """How often each entry value of r0-r3 is read."""
    from .ir import stmt_exprs
    out: dict[str, int] = {}
    for st in ssa.stmts():
        for top in stmt_exprs(st):
            for x in walk(top):
                if isinstance(x, Var) and x.version == 0 and x.name in ("r0", "r1", "r2", "r3"):
                    out[x.name] = out.get(x.name, 0) + 1
    return out


def _called_soft_return(an: "Analysis", s) -> int | None:
    """Width of the float the callee of `s` returns (soft-float ARM), else None."""
    from .ir import Const
    t = s.call.target
    if not isinstance(t, Const):
        return None
    f = an.functions.get(t.value)
    if f is not None and not f.is_import:
        return fp_return(an, f)
    return ret_bits_of(s.name or an.name(t.value))


def _soft_return(an: "Analysis", func: "Function") -> int | None:
    """Soft-float ARM: the function returns a double when every `return` leaves r0 and r1 the two
    halves of one 64-bit float value, a float when it leaves r0 a float operation's result."""
    from .cleanup import _lifted
    from .fp import FARITH
    from .ir import BinOp, Extract, Intrinsic
    try:
        fn = _lifted(an, func)
    except Exception:  # noqa: BLE001
        return None
    widths = set()
    tmp_defs = {s.dst: s.src for s in fn.stmts() if isinstance(s, Assign)}

    def is_float(e, w):
        for _ in range(4):
            if isinstance(e, Reg) and e in tmp_defs and e.name[:1] == "t" and e.name[1:].isdigit():
                e = tmp_defs[e]
            else:
                break
        return isinstance(e, BinOp) and e.op in FARITH and e.bits == w or \
            isinstance(e, Intrinsic) and e.name in ("sitofp", "uitofp", "fpconv") and e.bits == w
    for b in fn.blocks.values():
        if not b.stmts or not isinstance(b.stmts[-1], Return):
            continue
        r0 = r1 = None
        want = ["r0", "r1"]                 # (followed through register copies: -O0's `mov r2, r0`)
        for s in reversed(b.stmts[:-1]):
            if isinstance(s, CallStmt):
                if r0 is None and r1 is None and want == ["r0", "r1"]:
                    r0 = r1 = s             # (the double / float a call left there)
                break
            if isinstance(s, Assign) and isinstance(s.dst, Reg):
                for k in (0, 1):
                    if s.dst.name != want[k] or (r0, r1)[k] is not None:
                        continue
                    if isinstance(s.src, Reg) and s.src.bits == 32:
                        want[k] = s.src.name
                    elif k == 0:
                        r0 = s.src
                    else:
                        r1 = s.src
                    break
            if r0 is not None and r1 is not None:
                break
        if isinstance(r0, CallStmt):
            w = _called_soft_return(an, r0)
            if w is None:
                return None
            widths.add(w)
        elif isinstance(r0, Cast) and r0.kind == "low" and isinstance(r1, Extract) and r1.lo == 32 and \
                r0.a == r1.a and is_float(r0.a, 64):
            widths.add(64)
        elif isinstance(r0, Const) and isinstance(r1, Const):
            widths.add(None)            # (a constant double, or two ints: the other returns decide)
        elif r0 is not None and is_float(r0, 32):
            widths.add(32)
        else:
            return None
    widths.discard(None)
    return widths.pop() if len(widths) == 1 else None


def float_int_params(an: "Analysis", arch: ArchInfo, target: int) -> list[tuple[str, int]]:
    """RISC-V: once fa0-fa7 are taken, further float arguments travel in the integer argument
    registers. The ones an internal callee moves straight into an FP register (`fmv.d.x fa5, a0`)
    with the width moved (64 double, 32 float); empty unless every fa register is a parameter.
    RV32 has no 64-bit move: a double comes in a pair of registers (`a0:a1`) the callee stores
    side by side and reloads with `fld`."""
    if soft_float(arch):
        return soft_params(an, arch, target)
    if not arch.name.startswith("riscv") or len(fp_params(an, arch, target)) < len(FP_ARGS[arch.name]):
        return []
    c = _cache(an, "fint")
    if target in c:
        return c[target]
    from .calls import _entry_ssa, int_arg_regs
    ssa = _entry_ssa(an, arch, target)
    found: dict[str, int] = {}
    if ssa is not None:
        from .ir import Load, Store
        regs = set(int_arg_regs(arch))
        # -O0 spills the register and reloads the slot into an FP register (`sd a0, -80(s0)`,
        # `fld fa5, -80(s0)`)
        spilled = {s.dst: s.src for s in ssa.stmts() if isinstance(s, Store) and isinstance(s.src, Var)
                   and s.src.version == 0 and s.src.name in regs}
        from .calls import _split_addr
        words: dict = {}                  # the word stored at each stack slot so far (in order)
        order = list(int_arg_regs(arch))
        for s in ssa.stmts():
            if isinstance(s, Store):
                words[_split_addr(s.dst)] = s.src
                continue
            if not (isinstance(s, Assign) and isinstance(s.dst, Var) and is_fp_reg(s.dst.name)):
                continue
            src = s.src
            if arch.bits == 32 and isinstance(src, Load) and src.bits == 64:
                base, k = _split_addr(src.addr)
                lo, hi = words.get((base, k)), words.get((base, k + 4))
                if isinstance(lo, Var) and isinstance(hi, Var) and lo.version == hi.version == 0 and \
                        lo.name in order and hi.name in order and \
                        order.index(hi.name) == order.index(lo.name) + 1:
                    found[f"{lo.name}:{hi.name}"] = 64
                continue
            if isinstance(src, Load) and src.addr in spilled:
                src = spilled[src.addr] if src.bits == 64 else Cast("low", spilled[src.addr], src.bits)
                if src.bits < 64:
                    src = Cast("zext", src, 64)
            w = 64
            if isinstance(src, Cast) and src.kind in ("zext", "sext") and isinstance(src.a, Cast) and \
                    src.a.kind == "low":
                src, w = src.a.a, src.a.bits
            if isinstance(src, Var) and src.version == 0 and src.name in regs:
                found[src.name] = w
    regs = list(int_arg_regs(arch))
    c[target] = out = sorted(found.items(), key=lambda rw: regs.index(rw[0].split(":")[0]))
    return out


def join_pair_params(fn, pairs: list[str]):
    """RV32: each double that came in a pair of core registers (`a0:a1`) becomes one 64-bit entry
    value named after the low register, and the two word stores spilling its halves next to each
    other one store of it (so the `fld` that reloads them reads the double)."""
    from .calls import _split_addr
    from .ir import Load, Store, map_stmt, stmt_exprs, transform, walk
    halves = {}
    for p in pairs:
        lo, hi = p.split(":")
        whole = Var(lo, 0, 64)
        halves[(lo, 32)] = Cast("low", whole, 32)
        halves[(hi, 32)] = Extract(whole, 32, 32)

    def sub(e):
        if isinstance(e, Var) and e.version == 0:
            return halves.get((e.name, e.bits), e)
        return e
    for s in fn.stmts():
        map_stmt(s, lambda e: transform(e, sub))
    for b in fn.blocks.values():
        stmts = b.stmts
        for j, s in enumerate(stmts):
            if not (isinstance(s, Store) and isinstance(s.src, Cast) and s.src.kind == "low" and
                    isinstance(s.src.a, Var) and s.src.a.bits == 64 and s.src.a.version == 0):
                continue
            base, k = _split_addr(s.dst)
            for j2 in range(j + 1, len(stmts)):
                t = stmts[j2]
                if isinstance(t, Store) and isinstance(t.src, Extract) and t.src.a == s.src.a and \
                        t.src.lo == 32 and _split_addr(t.dst) == (base, k + 4):
                    s.src = s.src.a
                    stmts[j2] = None
                    break
                if not isinstance(t, (Assign, Store)) or isinstance(t, Store) and \
                        _split_addr(t.dst)[0] == base or any(isinstance(x, Load) and _split_addr(x.addr)[0] == base
                                                              for e in stmt_exprs(t) for x in walk(e)):
                    break                               # (something between may read the slot)
        b.stmts = [s for s in stmts if s is not None]


def arg_classes(sig, fmt: str | None, fsig=None, scan: bool = False, wide: bool = False,
                ldouble: bool = False) -> list[str] | None:
    """`i` / `d` / `f` per argument of a libc call, in order: the signature's fixed arguments and,
    for printf-style formats, one per conversion (`%f` and friends take a double). With `wide`,
    `q` for a 64-bit integer conversion (`%lld`, `%jd`: two words on a 32-bit stack). With
    `ldouble` (x86, x86-64), `L` for a long double (`%Lf`), which goes on the stack; else it is
    a double."""
    if fsig is not None:
        return ["d" if ch == "d" else "f" if ch == "f" else ("L" if ldouble else "d") if ch == "L" else "i"
                for ch in fsig[0]]
    if sig is None:
        return None
    from .sigs import _CONV
    fixed = [{"double": "d", "float": "f"}.get(t, "i") for t in sig.types] if sig.types else []
    out = (fixed + ["i"] * sig.argc)[:sig.argc]
    if sig.fmt is None or fmt is None:
        return out
    out = out[:sig.fmt + 1]
    for m in _CONV.finditer(fmt):
        conv = m.group(6)
        if conv == "%":
            continue
        out += ["i"] * ((m.group(2) == "*") + (m.group(4) == "*"))
        wide_int = wide and not scan and m.group(5) in ("ll", "j") and conv in "diouxX"
        if conv in FLOAT_CONVS and not scan:
            out.append("L" if ldouble and m.group(5) == "L" else "d")
        else:
            out.append("q" if wide_int else "i")
    return out


def place_args(arch: ArchInfo, classes: list[str], int_regs: tuple[str, ...],
               variadic: bool = False, fixed: int | None = None) -> list[str | None]:
    """Where each argument goes, in argument order: its register, or None for the stack. SysV /
    AAPCS64 fill integer and float registers separately (a float after the seventh integer still
    gets an xmm register); Win64 gives argument k the k-th register of its kind."""
    fpr = FP_ARGS.get(arch.name, ())
    out: list[str | None] = []
    if arch.name == "arm64-aapcs-apple" and variadic and fixed is not None:
        # Apple arm64: the fixed arguments in registers, every variadic one in an 8-byte stack slot
        return place_args(arch, classes[:fixed], int_regs) + [None] * (len(classes) - fixed)
    if arch.name == "arm-aapcs-vfp" and variadic or soft_float(arch):
        # a variadic call uses the base standard even on armhf (and soft float always does): a
        # double in an even-odd pair of core registers (`r2:r3`), else on the stack -- and once one
        # is there, all that follow; a float (soft float, not variadic) in one core register
        ncrn = 0
        for c in classes:
            if c == "f" and soft_float(arch) and not variadic:
                out.append("=" + int_regs[ncrn] if ncrn < len(int_regs) else None)
                ncrn += 1
            elif c in "df":
                ncrn += ncrn & 1
                if ncrn + 1 < len(int_regs):
                    out.append(f"{int_regs[ncrn]}:{int_regs[ncrn + 1]}")
                    ncrn += 2
                else:
                    ncrn = len(int_regs)
                    out.append(None)
            else:
                out.append(int_regs[ncrn] if ncrn < len(int_regs) else None)
                ncrn += 1
        return out
    if arch.name in ("ppc64-elfv2", "ppc64-elfv1"):
        # ELFv2 (and v1): every argument takes the next doubleword position (r3-r10); a float / double
        # goes in the next FPR and still uses up its position
        nf = 0
        for k, c in enumerate(classes):
            if c in "df":
                out.append(fpr[nf] if nf < len(fpr) else None)
                nf += 1
            else:
                out.append(int_regs[k] if k < len(int_regs) else None)
        return out
    if arch.name == "arm-aapcs-vfp":
        # AAPCS-VFP: a double takes the first free aligned pair of single slots (d0-d7), a float
        # the first free slot (s0-s15) -- back-filling a hole a double left -- until one goes to
        # the stack, after which every float argument does
        free = [True] * 16
        ni, stacked = 0, False
        for c in classes:
            if c not in "df":
                out.append(int_regs[ni] if ni < len(int_regs) else None)
                ni += 1
                continue
            slot = None
            if not stacked:
                if c == "d":
                    slot = next((k for k in range(0, 16, 2) if free[k] and free[k + 1]), None)
                else:
                    slot = next((k for k in range(16) if free[k]), None)
            if slot is None:
                stacked = True
                out.append(None)
                continue
            if c == "d":
                free[slot] = free[slot + 1] = False
                out.append(f"d{slot // 2}")
            else:
                free[slot] = False
                out.append(f"s{slot}")
        return out
    if arch.name.startswith("riscv") and variadic and arch.bits == 32:
        # RV32: a variadic double in an even-aligned pair of core registers (`a2:a3`), else on the
        # stack
        n = 0
        for c in classes:
            if c in "df":
                n += n & 1
                if n + 1 < len(int_regs):
                    out.append(f"{int_regs[n]}:{int_regs[n + 1]}")
                    n += 2
                else:
                    n = len(int_regs)
                    out.append(None)
            else:
                out.append(int_regs[n] if n < len(int_regs) else None)
                n += 1
        return out
    if arch.name.startswith("riscv") and variadic:
        # the variadic arguments of a RISC-V call travel in core registers, floats too (and the
        # fixed ones of printf-like functions are pointers and integers)
        out = [None if k >= len(int_regs) else ("=" if c in "df" else "") + int_regs[k]
               for k, c in enumerate(classes)]
        return out
    if arch.name == "mips-n64" and variadic:
        # n64: a variadic float travels in the integer register of its position
        return [None if k >= len(int_regs) else ("=" if c in "df" else "") + int_regs[k]
                for k, c in enumerate(classes)]
    if arch.name in ("x64-win", "mips-n64"):
        # argument k in the k-th register of its kind (MIPS n64: a(k) or f(12 + k))
        for k, c in enumerate(classes):
            regs = fpr if c in "df" else int_regs
            out.append(regs[k] if k < len(regs) else None)
        return out
    if arch.name == "mips-o32":
        # o32: the first two arguments in f12 / f14 while they are floats; every other one takes
        # the next 4-byte slots of a0-a3 (a double two, 8-aligned), then the stack
        slot, lead = 0, True
        for k, c in enumerate(classes):
            if c in "df" and lead and k < 2:
                out.append(fpr[k])
                slot += 2 if c == "d" else 1
                continue
            lead = False
            if c in "df":
                return out + [None] * (len(classes) - len(out))     # (a double in core registers: not handled)
            out.append(int_regs[slot] if slot < len(int_regs) else None)
            slot += 1
        return out
    ni = nf = 0
    for c in classes:
        if c == "L":
            out.append(None)                # a long double: always in memory (SysV x86-64)
        elif c in "df":
            out.append(fpr[nf] if nf < len(fpr) else None)
            nf += 1
        else:
            out.append(int_regs[ni] if ni < len(int_regs) else None)
            ni += 1
    return out


def stack_arg_base(arch: ArchInfo) -> int:
    """Offset of the first stack argument from the stack pointer at the call (Win64 leaves the
    callee 32 bytes of home space for the register arguments)."""
    if arch.name.startswith("ppc32"):
        return 8                    # past the back chain and the LR save word
    if arch.name == "ppc64-elfv1":
        return 112                  # (ELFv1: past a 48-byte frame header)
    if arch.name.startswith("ppc64"):
        return 96                   # the parameter save area past the 8 register doublewords
    if arch.name == "mips-o32":
        return 16                   # past the home slots of a0-a3
    return 32 if arch.name == "x64-win" else 0
