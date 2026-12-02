"""The decompiler pipeline from a function to structured, non-SSA IR.

    lift -> SSA -> optimise -> calls     (decompile_ir)
    frame -> canary / return value -> stack locals -> DCE
    out-of-SSA -> forward empty blocks -> result widths -> narrow -> inline temporaries
    -> structure

`prepare` returns everything the C emitter needs.
"""
from __future__ import annotations

import contextlib
import copy
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from .arch import ArchInfo, arch_for
from .arith import recover_division
from .cleanup import (cached_ir, drop_return_values, drop_stack_pointer_chains, fold_short_circuits,
                      forward_empty_blocks, hide_canary, inline_single_use, narrow_library_results, narrow_returns,
                      return_width, returns_value, rewrite_locals)
from .ir import IRFunction
from .outssa import out_of_ssa
from .passes import _dce, _fold_pass
from .stack import Frame, analyze_frame
from .structure import Structurer
from .vartypes import narrow

if TYPE_CHECKING:
    from ..analysis import Analysis, Function


@dataclass
class Prepared:
    fn: IRFunction          # structured-ready, non-SSA IR
    arch: ArchInfo
    frame: Frame
    params: list[str]       # parameter registers, in order
    returns: bool
    tree: object            # structure.Seq
    gotos: set
    ret_bits: int | None = None   # width of the result, when known
    ret_float: bool = False       # the result is a float / double (in xmm0)
    hidden: frozenset = frozenset()   # ids of statements the structurer made redundant
    # a prototype with structs by value (aggabi.Plan), and the variable each location is here
    agg: object = None
    agg_vars: dict | None = None
    flags: list = field(default_factory=list)     # goto elimination's flags (gotoelim.py)


# functions prepared for another one's struct scan (structs._scan_function), kept for their own
# decompilation while `prepared_once` is in effect (in this thread only): function -> Prepared
_KEPT: ContextVar[dict | None] = ContextVar("relic_prepared_once", default=None)
KEEP_MAX = 256


@contextlib.contextmanager
def prepared_once():
    """Decompiling many functions in a row, nothing editing the analysis meanwhile (`relic
    decompile --all`, the C export): a function prepared for another one's struct scan is not
    prepared again for its own pseudocode (the same steps on the same analysis give the same
    result). The GUI does not use it: the user may edit between two decompilations."""
    token = _KEPT.set({})
    try:
        yield
    finally:
        _KEPT.reset(token)


def keep_prepared(func_addr: int, prep: Prepared) -> None:
    kept = _KEPT.get()
    if kept is None:
        return
    kept[func_addr] = prep
    while len(kept) > KEEP_MAX:                 # (the oldest goes: it is prepared again if needed)
        del kept[next(iter(kept))]


def prepared(an: "Analysis", func: "Function") -> Prepared:
    """`prepare(an, func)`, or the one a struct scan kept (see prepared_once), used once."""
    kept = _KEPT.get()
    prep = kept.pop(func.addr, None) if kept else None
    return prep if prep is not None else prepare(an, func)


def prepare(an: "Analysis", func: "Function") -> Prepared:
    arch = arch_for(an.bin)
    fn = copy.deepcopy(cached_ir(an, func))
    _join_abi_pieces(an, func, fn, arch)
    from .cleanup import stack_guards
    frame = analyze_frame(fn, arch, stack_guards(an))
    hide_canary(fn, frame)
    fret, rets, user_ret = _result(an, func, fn, arch)
    if not rets:
        drop_return_values(fn)
    _locals_out_of_ssa(fn, frame)
    fn = out_of_ssa(fn)
    forward_empty_blocks(fn)
    from .aggabi import func_plan
    agg = func_plan(an, func)
    agg_vars = _agg_vars(arch, frame, agg) if agg is not None else None
    params = list(agg_vars.values()) if agg_vars is not None else _params(an, func, frame, arch)
    from .calls import indirect_result
    if agg_vars is None and indirect_result(an, arch, func.addr):
        params = ["x8"] + params                # (AArch64: the struct result's place, `result`)
    from .calls import narrow_call_args
    from .cleanup import fold_param_spills
    fold_param_spills(fn, params)           # -O0: `var_1c = argc` once on entry, then var_1c read
    narrow_library_results(fn)
    narrow_call_args(an, arch, fn)
    w = _result_width(an, func, fn, arch, fret, user_ret, rets)
    _simplify(an, fn, arch, agg)
    st = Structurer(fn)
    tree = st.run()
    from .chains import switchify
    tree = switchify(tree, frozenset(st.gotos))     # compare chains on one value -> switch
    # the gotos left: flags instead (Analysis.goto_elim: "readable" where that does not nest the
    # code much deeper, "all", or "keep")
    from .gotoelim import MAX_DEEPER, eliminate_gotos
    mode = getattr(an, "goto_elim", "readable")
    gotos, flags = st.gotos, []
    if mode != "keep":
        tree, gotos, flags = eliminate_gotos(tree, st.gotos, None if mode == "all" else MAX_DEEPER)
    return Prepared(fn, arch, frame, params, rets, tree, gotos, w, fret is not None, frozenset(st.hidden),
                    agg, agg_vars, flags)


def _agg_vars(arch: ArchInfo, frame: Frame, agg) -> dict:
    """Location (a register, or an offset from the first stack parameter) -> the variable it is
    in this function's IR, for a prototype with structs by value (aggabi)."""
    from .calls import param_base
    from .fpabi import stack_arg_base
    # (the callee's view: past the return address, and Win64's home space for rcx..r9; PowerPC's
    # parameter save area is in param_base already)
    first = param_base(arch) + (stack_arg_base(arch) if arch.name in ("x64-win", "mips-o32") else 0)
    out = {}
    for loc in agg.locs():
        if isinstance(loc, int):
            slot = frame.slots.get(first + loc)
            out[loc] = slot.name() if slot is not None else f"arg_{first + loc:x}"
        else:
            out[loc] = loc
    return out


def _join_abi_pieces(an: "Analysis", func: "Function", fn: IRFunction, arch: ArchInfo):
    """Values the ABI splits over several registers / stack words, made one again: RV32's
    doubles in integer register pairs, x86's word-by-word copies of a wide argument."""
    from .fpabi import soft_float
    if arch.bits == 32 and arch.name.startswith("riscv") or soft_float(arch):
        from .fpabi import float_int_params, join_pair_params
        from .aggabi import func_plan
        agg = func_plan(an, func) if soft_float(arch) else None
        if agg is not None:                 # (a prototype with structs by value says where they are)
            pairs = [f"{p.loc}:{p.hi}" for p in agg.params if isinstance(p.hi, str)]
        else:
            pairs = [r for r, _ in float_int_params(an, arch, func.addr) if ":" in r]
        if pairs:
            join_pair_params(fn, pairs)
    if arch.name == "x86-cdecl":
        from .calls import merge_word_copies
        if merge_word_copies(fn, arch):
            _dce(fn)


def _result(an: "Analysis", func: "Function", fn: IRFunction, arch: ArchInfo):
    """(the float result's width or None, whether the function returns a value, the user's /
    a header's return type or None)."""
    from .fpabi import fp_return
    fret = fp_return(an, func)
    rets = fret is not None or returns_value(an, func, fn, arch.ret)
    user_ret = an.var_types.get(func.addr, {}).get("@return")       # the user's / a header's type
    enc = getattr(an.bin, "objc_types", {}).get(func.addr, "").lstrip("rnNoORV")
    if user_ret is None and enc[:1] == "v":
        user_ret = "void"                       # an Objective-C method's type encoding says so
    if user_ret is not None and fret is None:
        rets = user_ret != "void"
    return fret, rets, user_ret


def _locals_out_of_ssa(fn: IRFunction, frame: Frame):
    """Stack slots as named locals, the stack pointer's own arithmetic and dead stores gone."""
    from .cleanup import drop_dead_locals
    rewrite_locals(fn, frame)
    drop_stack_pointer_chains(fn, frame)
    drop_dead_locals(fn)
    _dce(fn)


def _params(an: "Analysis", func: "Function", frame: Frame, arch: ArchInfo) -> list[str]:
    """The function's parameters in C order: registers (by name) and stack slots (by local)."""
    from .calls import int_arg_regs, stack_param_slots
    if arch.name == "x86-cdecl":
        # stack parameters: [esp_0 + 4], [esp_0 + 8], ... are a1, a2, ...
        word = arch.bits // 8
        # (a double takes two words: one parameter)
        return [frame.slots[word + rel].name() if word + rel in frame.slots else f"arg_{word + rel:x}"
                for rel, _, _ in stack_param_slots(an, arch, func.addr)]
    if (an.name(func.addr) or "") == "main":
        # main(argc, argv, envp): an unused argc before a used argv is still the first parameter
        from .calls import livein_regs
        regs = int_arg_regs(arch)[:3]
        live = livein_regs(an, arch, func.addr)
        return list(regs[:max((k + 1 for k, r in enumerate(regs) if r in live), default=0)])
    from .calls import _livein_arg_regs, param_base, positional_order, stack_params_used
    from .emit import objc_method
    from .fpabi import float_int_params, fp_params
    fints = [r for r, _ in float_int_params(an, arch, func.addr)]       # RISC-V: floats past fa7
    halves = {x for r in fints for x in r.split(":")}
    ints = [r for r in _livein_arg_regs(an, arch, func.addr) if r not in halves]
    from .fpabi import soft_float
    if soft_float(arch) and halves:
        # (soft float: a register left empty before an aligned double -- `f(int, double)` puts the
        # double in r2:r3 -- is no parameter of its own)
        from .calls import livein_regs
        real = livein_regs(an, arch, func.addr)
        ints = [r for r in ints if r in real or not any(h for h in halves if int_arg_regs(arch).index(h) >
                                                          int_arg_regs(arch).index(r))]
    fpl = fp_params(an, arch, func.addr)
    if arch.name == "mips-n64" and fpl:
        # (n64: argument k is a(k) or f(12 + k): where a float is, there is no integer)
        taken = {f"a{int(r[1:]) - 12}" for r, _ in fpl}
        ints = [r for r in ints if r not in taken]
    fints = [r.split(":")[0] for r in fints]          # (RV32: a pair is named after its low register)
    m = objc_method(an.name(func.addr) or "")
    if m is not None and not fpl:
        # an Objective-C method: self, _cmd, then one per `:` of its selector, used or not
        n = 2 + m[2].count(":")
        ints = list(int_arg_regs(arch)[:n]) + [r for r in ints if r not in int_arg_regs(arch)[:n]]
    params = ints + [r for r, _ in fpl] + fints
    from .fpabi import soft_float
    if soft_float(arch):                    # (soft-float ARM: floats among the integers, by register)
        params.sort(key=lambda r: int_arg_regs(arch).index(r) if r in int_arg_regs(arch) else 99)
    order = positional_order(arch, ints, fpl)
    if order is not None:                   # PowerPC64: in the order C had them
        params = [params[k] for k in order] + fints
    if stack_params_used(arch):
        # parameters past the registers, on the stack (above the return address on x86-64,
        # and past Win64's home space for the four register parameters)
        from .fpabi import stack_arg_base
        # (PowerPC's offset from the caller's r1 is the same from this function's entry r1)
        first = param_base(arch) + (0 if arch.name.startswith("ppc") else stack_arg_base(arch))
        params += [frame.slots[first + rel].name() if first + rel in frame.slots else f"arg_{first + rel:x}"
                   for rel, _, _ in stack_param_slots(an, arch, func.addr)]
    return params


def _result_width(an: "Analysis", func: "Function", fn: IRFunction, arch: ArchInfo, fret, user_ret, rets: bool):
    """The result's width in bits (None: unknown); an integer result narrower than a register
    is narrowed where it is returned."""
    if fret is not None:
        return fret
    if user_ret is not None:
        w = _type_bits(user_ret, arch.bits)
        if w is not None and w < arch.bits:
            narrow_returns(fn, w)
        return w
    if rets:
        w = return_width(an, func, arch.ret)
        if w is not None:
            narrow_returns(fn, w)
        return w
    return None


def _simplify(an: "Analysis", fn: IRFunction, arch: ArchInfo, agg=None):
    """Narrowing, constants, temporaries inlined, divisions by constants, short circuits: the
    clean-up between out-of-SSA and structuring."""
    from .arch import sext_ints
    from .calls import int_arg_regs
    from .cleanup import fold_unsigned_conversions, propagate_ro_loads
    from .fpconst import fold_float_constants
    from .passes import _redundant_masks
    # RISC-V and MIPS n64 pass an `int` sign-extended to 64 bits: a parameter read as its low half and
    # otherwise only compared is one
    sext_params = frozenset(int_arg_regs(arch)) if sext_ints(arch) else frozenset()
    if agg is not None and sext_params:
        # (a struct's register is not one sign-extended int: its fields' bits, a long, a pointer)
        sext_params -= {x.loc for p in agg.params for x in p.pieces if isinstance(x.loc, str)}
        sext_params -= {p.ref for p in agg.params if p.ref}
        sext_params -= {p.loc for p in agg.params if isinstance(p.loc, str) and
                        _type_bits(an.resolve_type(p.ctype).strip(), arch.bits) != 32}
    narrow(fn, sext_params=set(sext_params))
    _redundant_masks(fn)                    # (narrowing leaves `(int)c & 0xff` of a loaded byte)
    if arch.name.startswith(("riscv", "mips")):
        propagate_ro_loads(an, fn)          # `fld` of a constant into a register used several times
    fold_float_constants(an, fn)
    if arch.name == "x86-cdecl" or arch.name.startswith("mips"):
        from .cleanup import drop_dead_locals, forward_local_constants
        # x87 code keeps the constants of a call sequence in the frame (MIPS: the floats a call
        # sequence needs more of than it has registers for)
        if forward_local_constants(fn, an):
            drop_dead_locals(fn)
            _dce(fn)
            fold_float_constants(an, fn)    # (a read-only constant forwarded: a literal now)
    _fold_pass(fn)          # (`low8(x) & 0 | ...` of a `setne` reads x once: then it can be inlined)
    inline_single_use(fn)
    if arch.name == "x86-cdecl":
        from .fpconst import narrow_x87
        narrow_x87(fn)      # x87: float arithmetic computed as doubles of floats
    _fold_pass(fn)          # constants exposed by narrowing and inlining
    if recover_division(fn, sext_params):       # magic-number multiplies -> x / c, x % c
        _fold_pass(fn)
        if sext_params:                         # (a 32-bit dividend now read only as its low half)
            _dce(fn)
            narrow(fn, sext_params=set(sext_params))
            _fold_pass(fn)
    _dce(fn)
    if fold_unsigned_conversions(an, fn):       # `(double)(uint64_t)x` from the compiler's two-way code
        _dce(fn)
    fold_short_circuits(fn)


def _type_bits(ctype: str, ptr_bits: int) -> int | None:
    """Width of an integer / pointer C type; None for what is not one (or unknown)."""
    if ctype.endswith("*"):
        return ptr_bits
    if ctype.startswith("enum "):
        return 32
    from .structs import _CTYPE_BITS
    return _CTYPE_BITS.get(ctype, 64 if ctype in ("long", "unsigned long", "size_t", "ssize_t") else None)


__all__ = ["Prepared", "prepare"]
