"""Leaving SSA: phi copies + coalescing must keep the function's meaning."""
import random

import pytest

from relic.analysis import analyze
from relic.decompiler.arch import arch_for
from relic.decompiler.interp import Interpreter, Machine
from relic.decompiler.ir import (Assign, BinOp, Branch, Const, IRBlock, IRFunction, Jump, Phi, Return, Var,
                                 stmt_exprs, walk)
from relic.decompiler.lift import lift_function
from relic.decompiler.outssa import out_of_ssa
from relic.decompiler.passes import optimize
from relic.decompiler.ssa import to_ssa

from test_passes import run_ssa


@pytest.mark.parametrize("variant", ["vuln64", "vuln64_pie"])
@pytest.mark.parametrize("name", ["checksum", "classify"])
def test_out_of_ssa_preserves_meaning(request, variant, name):
    an = analyze(request.getfixturevalue(variant))
    arch = arch_for(an.bin)
    opt = optimize(to_ssa(lift_function(an, an.function_by_name(name)), arch), arch)
    conv = out_of_ssa(opt)
    rnd = random.Random(2)
    for _ in range(50):
        if name == "checksum":
            data = bytes(rnd.randrange(1, 256) for _ in range(rnd.randrange(0, 24)))

            def setup(m, data=data):
                m.write_bytes(0x500000, data + b"\0")

            assert run_ssa(an, opt, (0x500000,), setup) == run_ssa(an, conv, (0x500000,), setup)
        else:
            x = rnd.randrange(-6, 14)
            assert run_ssa(an, opt, (x,)) == run_ssa(an, conv, (x,))


@pytest.mark.parametrize("variant", ["vuln64", "vuln64_pie"])
def test_no_phis_and_few_copies(request, variant):
    an = analyze(request.getfixturevalue(variant))
    arch = arch_for(an.bin)
    for f in an.functions.values():
        if f.is_import:
            continue
        conv = out_of_ssa(optimize(to_ssa(lift_function(an, f), arch), arch))
        copies = 0
        for s in conv.stmts():
            assert not (isinstance(s, Assign) and isinstance(s.src, Phi)), f.name
            for top in stmt_exprs(s):
                assert not any(isinstance(x, Phi) for x in walk(top))
            # every phi temporary was coalesced away (none left as a `x = y` copy)
            if isinstance(s, Assign) and isinstance(s.src, Var):
                copies += 1
        assert copies <= 2, f"{f.name}: {copies} copies left\n{conv}"


def _swap_loop():
    """a, b = 1, 2; loop n times { a, b = b, a } -- the classic lost-swap trap."""
    a0, b0, n0 = Var("a", 1, 64), Var("b", 1, 64), Var("rdi", 0, 64)
    a1, b1, i1, i2 = Var("a", 2, 64), Var("b", 2, 64), Var("i", 1, 64), Var("i", 2, 64)
    i0 = Var("i", 0, 64)
    fn = IRFunction(0x10, "swap")
    fn.blocks[0x10] = IRBlock(0x10, [Assign(0x10, a0, Const(1, 64)), Assign(0x10, b0, Const(2, 64)),
                                     Assign(0x10, i0, Const(0, 64)), Jump(0x10, 0x20)], [0x20], [])
    fn.blocks[0x20] = IRBlock(0x20, [
        Assign(0x20, a1, Phi(((0x10, a0), (0x20, b1)), 64)),
        Assign(0x20, b1, Phi(((0x10, b0), (0x20, a1)), 64)),
        Assign(0x20, i1, Phi(((0x10, i0), (0x20, i2)), 64)),
        Assign(0x20, i2, BinOp("+", i1, Const(1, 64), 64)),
        Branch(0x20, BinOp("<u", i2, n0, 1), 0x20, 0x30)], [0x20, 0x30], [0x10, 0x20])
    fn.blocks[0x30] = IRBlock(0x30, [Return(0x30, BinOp("-", a1, b1, 64))], [], [0x20])
    return fn


def test_parallel_phi_swap():
    fn = _swap_loop()
    conv = out_of_ssa(fn)
    for n in range(1, 6):
        res = []
        for f in (fn, conv):
            m = Machine()
            m.regs["rdi"] = n
            it = Interpreter(f, m)
            it.run()
            res.append(it.result)
        assert res[0] == res[1], (n, str(conv))


# ------------------------------------------------------------- fewer variables (C writer's view)
def _decl_count(text: str) -> int:
    import re
    body = text[text.index("{"):]
    return len(re.findall(r"(?m)^    (?!return)\w[\w ]*[ *]+\w+(\[\d+\])?;(  //.*)?$", body))


def test_accumulator_and_result_are_one_variable(flow_O2):
    """`r` of `nested` lives in one register on the loop paths and is copied into the result's
    on the exits; the copies are of one value (phi temporaries filled from the same variable or
    the same constant at the end of a block), so they coalesce: no `result = total`."""
    from relic.decompiler.emit import decompile
    an = analyze(flow_O2)
    text = decompile(an, an.function_by_name("nested")).text
    assert _decl_count(text) == 4, text                 # r, i, j and gcc's running i * j
    assert text.count(" = 0;") == 4, text               # (no repeated `= 0` of one that holds 0)


def test_parameters_reused_through_32_bit_moves(flow_O2):
    """`mov %edi, %eax` copies a 32-bit parameter into another 64-bit register; nothing reads the
    upper half, so it is the parameter: gcd works on a1 and a2 and needs one temporary."""
    from relic.decompiler.emit import decompile
    an = analyze(flow_O2)
    gcd = decompile(an, an.function_by_name("gcd")).text
    assert _decl_count(gcd) == 1 and "a1 = a2;" in gcd, gcd
    digsum = decompile(an, an.function_by_name("digsum")).text
    assert _decl_count(digsum) == 2 and "a1 = " in digsum, digsum


def test_socket_kept_in_one_variable(libcalls_O1):
    from relic.decompiler.emit import decompile
    an = analyze(libcalls_O1)
    text = decompile(an, an.function_by_name("serve")).text
    import re
    m = re.search(r"(\w+) = socket\(", text)
    assert m and _decl_count(text) == 2, text           # the address and the socket
    assert f"listen({m[1]}, 5)" in text and f"return {m[1]};" in text, text


def test_call_result_folded_where_its_name_has_several_definitions():
    """After coalescing one temporary can be set on two paths (`_v1 = strcmp(...)` on each), each
    definition read once right after: each call goes into its use, while a definition whose
    value is read again later stays."""
    from relic.decompiler.cleanup import inline_single_use
    from relic.decompiler.ir import Call, CallStmt
    t1, t2, r = Var("_v1", 0, 64), Var("_v2", 0, 64), Var("_v9", 0, 64)

    def call(addr, f):
        return CallStmt(addr, Call(Const(f, 64), (), 64), defs=[("rax", t1)])
    b0 = IRBlock(0, [Branch(0, BinOp("==", Var("rdi", 0, 64), Const(0, 64), 1), 1, 2)], [1, 2], [])
    b1 = IRBlock(1, [call(1, 0x100), Assign(1, t2, BinOp("+", t1, Const(1, 64), 64)), Jump(1, 3)], [3], [0])
    b2 = IRBlock(2, [call(2, 0x200), Assign(2, t2, BinOp("+", t1, Const(2, 64), 64)),
                     Assign(2, r, t1), Jump(2, 3)], [3], [0])
    b3 = IRBlock(3, [Return(3, BinOp("+", t2, r, 64))], [], [1, 2])
    fn = IRFunction(0, "f", {0: b0, 1: b1, 2: b2, 3: b3})
    inline_single_use(fn)
    assert not any(isinstance(s, CallStmt) for s in fn.blocks[1].stmts), fn      # folded into `_v2 = f() + 1`
    assert isinstance(fn.blocks[1].stmts[0], Assign) and isinstance(fn.blocks[1].stmts[0].src, BinOp)
    assert isinstance(fn.blocks[2].stmts[0], CallStmt), fn                      # read twice: kept
