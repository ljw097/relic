"""Soft-float 32-bit ARM (arm-linux-gnueabi, base AAPCS): a double travels in a core register pair
(r0:r1, r2:r3, or two stack words), a float in one core register, and the arithmetic is calls to
libgcc's helpers (`__aeabi_dmul`, `__aeabi_cdcmple`, ...). The pseudocode shows `double` / `float`
parameters, results and operators; built again and run under qemu, it prints what the program
prints."""
import os
import re
import shutil
import subprocess

import pytest

from relic.analysis import analyze
from relic.decompiler.emit import decompile

HERE = os.path.dirname(__file__)
FUNCS = ["mix", "half", "poly", "below", "scale", "trunc_to", "avg", "main"]
SYSROOT = "/usr/arm-linux-gnueabi"


def _tools():
    cc, qemu = shutil.which("arm-linux-gnueabi-gcc"), shutil.which("qemu-arm")
    if cc is None or qemu is None or not os.path.isdir(SYSROOT):
        pytest.skip("needs arm-linux-gnueabi-gcc and qemu-arm")
    return cc, [qemu, "-L", SYSROOT]


def _roundtrip(opt: str, tmp_path, header: bool) -> dict[str, str]:
    cc, run = _tools()
    src, hdr = (os.path.join(HERE, "src", f"softfloat.{x}") for x in ("c", "h"))
    exe = str(tmp_path / "p")
    subprocess.run([cc, f"-{opt}", "-fno-inline", "-o", exe, src], check=True, capture_output=True)
    an = analyze(exe)
    with open(hdr) as fp:
        proto = fp.read()
    if header:
        an.import_header(proto)
    code = {f: decompile(an, an.function_by_name(f)).text for f in FUNCS}
    re_c = tmp_path / "re.c"
    re_c.write_text("#include <stdio.h>\n#include <stdint.h>\n" + proto + "\n" + "\n".join(code.values()))
    out = str(tmp_path / "re")
    r = subprocess.run([cc, "-w", "-o", out, str(re_c)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr + re_c.read_text()
    for args in ([], ["x"], ["x", "y", "z", "w"]):
        want = subprocess.run([*run, exe, *args], capture_output=True, text=True).stdout
        got = subprocess.run([*run, out, *args], capture_output=True, text=True).stdout
        assert got == want and want, re_c.read_text()
    return code


def _sig(code: str, name: str) -> str:
    return next(ln for ln in code.splitlines() if re.match(rf"[\w ]+[ *]{name}\(", ln))


@pytest.mark.parametrize("opt", ["O0", "O1", "O2", "O3"])
def test_recompiles_with_the_header(opt, tmp_path):
    code = _roundtrip(opt, tmp_path, header=True)
    assert _sig(code["mix"], "mix") == "double mix(double a1, double a2, float a3)"
    assert "a1 * a2 + (double)a3" in code["mix"]
    assert "__aeabi" not in "".join(code.values())
    assert "union" not in code["main"], code["main"]        # (doubles handed on as doubles)


@pytest.mark.parametrize("opt", ["O1", "O2"])
def test_types_without_a_header(opt, tmp_path):
    """Without prototypes: a register pair read only as one 64-bit float is a double parameter,
    r0:r1 left the halves of a float result a double result."""
    cc, _ = _tools()
    src = os.path.join(HERE, "src", "softfloat.c")
    exe = str(tmp_path / "p")
    subprocess.run([cc, f"-{opt}", "-fno-inline", "-o", exe, src], check=True, capture_output=True)
    an = analyze(exe)
    sig = {f: _sig(decompile(an, an.function_by_name(f)).text, f) for f in ("mix", "poly", "below", "half")}
    assert sig["mix"] == "double mix(double a1, double a2, float a3)", sig
    assert sig["poly"] == "double poly(double a1)", sig
    assert sig["below"].endswith("below(double a1, double a2)"), sig
    assert sig["half"] == "float half(float a1, int a2)", sig


@pytest.mark.parametrize("opt", ["O0", "O1", "O2"])
@pytest.mark.parametrize("prog", ["structval", "structval2", "structval_floats", "structval_dwords"])
def test_structs_by_value(prog, opt, tmp_path):
    """Structs by value with doubles and floats among them: a struct in words from r0 on and past
    r3 on the stack, a double scalar in an even register pair or 8-aligned stack words."""
    from test_structval import _cross_roundtrip
    cc, run = _tools()
    code = _cross_roundtrip(cc, run, opt, prog, tmp_path)
    if prog == "structval2":
        assert _sig(code["v3scale"], "v3scale") == "struct vec3 v3scale(struct vec3 a1, double a2)"
