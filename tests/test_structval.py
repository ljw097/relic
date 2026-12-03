"""Structs passed and returned by value (relic.decompiler.aggabi, x86-64 System V): with the
prototypes from a header, a function takes `struct pt a1` and reads `a1.x`; it returns
`(struct pt){ ... }`, or through the hidden result pointer; its callers pass compound literals
and local structs and read the result's fields. Checked by recompiling the pseudocode."""
import os
import re
import shutil
import subprocess

import pytest

from relic.analysis import analyze
from relic.decompiler.emit import decompile

HERE = os.path.dirname(__file__)
SRC, HDR = (os.path.join(HERE, "src", n) for n in ("structval.c", "structval.h"))
FUNCS = ["add", "norm", "scale", "make", "total", "late", "build", "fill", "main"]


@pytest.fixture(scope="module", params=["O0", "O1", "O2"])
def built(request, tmp_path_factory):
    if shutil.which("gcc") is None:
        pytest.skip("no gcc")
    d = tmp_path_factory.mktemp("structval")
    exe = str(d / f"sv_{request.param}")
    try:
        subprocess.run(["gcc", f"-{request.param}", "-fno-inline", "-fno-tree-vectorize", "-o", exe, SRC],
                       check=True, capture_output=True)
    except subprocess.CalledProcessError as e:
        pytest.skip(f"gcc cannot build it here: {e.stderr[-200:]!r}")
    an = analyze(exe)
    if an.bin.arch != "x64":
        pytest.skip("x86-64 only")
    with open(HDR) as fp:
        an.import_header(fp.read())
    return exe, an, {f: decompile(an, an.function_by_name(f)).text for f in FUNCS}


def test_signatures(built):
    _, _, code = built
    first = {f: code[f].splitlines()[0] for f in FUNCS if f != "main"}
    # (a struct the code makes a pointer to is declared above the function first)
    sig = {f: next(ln for ln in code[f].splitlines() if f + "(" in ln) for f in first}
    assert sig["add"] == "struct pt add(struct pt a1, struct pt a2)"
    assert sig["norm"] == "double norm(struct fpt a1)"
    assert sig["scale"] == "double scale(struct mix a1, int a2)"
    assert sig["make"] == "struct big make(long a1)"
    assert sig["total"] == "long total(struct big a1)"
    assert sig["late"] == "long late(long a1, long a2, long a3, long a4, long a5, struct q a6, struct q a7)"
    assert sig["build"] == "struct wide build(struct q a1, struct dq a2)"
    assert sig["fill"] == "struct five fill(int a1, struct five a2)"
    assert "a1.x" in code["add"] and "return (struct pt){" in code["add"]
    assert "a1.tag" in code["scale"] and "a1.v" in code["scale"]
    assert "return *result;" in code["make"]


def test_callers(built):
    _, _, code = built
    main = code["main"]
    assert re.search(r"r1 = add\(\(struct pt\)\{ .*\}, \(struct pt\)\{ .*\}\);", main), main
    assert re.search(r"\w+ = make\(", main) and "r1.x" in main and "r1.y" in main
    assert "(struct mix){" in main and "(struct fpt){" in main
    assert re.search(r"late\(1, 2, 3, 4, 5, ", main)


def test_recompiled_pseudocode_runs_like_the_program(built, tmp_path):
    exe, an, code = built
    with open(HDR) as fp:
        header = fp.read()
    body = []
    for f in FUNCS:
        # (the header declares the structs: drop the copies the pseudocode shows above a function)
        body.append(re.sub(r"(?ms)^struct \w+ \{.*?^\};\n\n?", "", code[f]))
    src = tmp_path / "re.c"
    src.write_text("#include <stdio.h>\n#include <stdint.h>\nextern int __printf_chk(int, const char *, ...);\n"
                   + header + "\n" + "\n".join(body))
    out = str(tmp_path / "re")
    r = subprocess.run(["gcc", "-w", "-o", out, str(src)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr + src.read_text()
    for args in ([], ["x"], ["x", "y", "z", "w"]):
        want = subprocess.run([exe, *args], capture_output=True, text=True).stdout
        got = subprocess.run([out, *args], capture_output=True, text=True).stdout
        assert got == want, src.read_text()


@pytest.mark.parametrize("opt", ["O0", "O1", "O2"])
def test_fields_sharing_a_register(opt, tmp_path):
    """`struct pair { int a, b; }` travels in one register (`tri`'s first two ints too, `name`'s
    eight chars): its fields are that register's bits -- read back as `a1.b`, built as
    `(struct pair){ a1.b, a1.a + 1 }` -- and the pseudocode compiled again runs like the program."""
    if shutil.which("gcc") is None:
        pytest.skip("no gcc")
    src, hdr = (os.path.join(HERE, "src", n) for n in ("structval_packed.c", "structval_packed.h"))
    exe = str(tmp_path / "p")
    subprocess.run(["gcc", f"-{opt}", "-fno-inline", "-fno-tree-vectorize", "-o", exe, src], check=True)
    an = analyze(exe)
    with open(hdr) as fp:
        header = fp.read()
    an.import_header(header)
    funcs = ["swap", "tsum", "first", "mk", "main"]
    code = {f: decompile(an, an.function_by_name(f)).text for f in funcs}
    assert code["swap"].splitlines()[0] == "struct pair swap(struct pair a1)"
    if opt != "O0":
        assert "return (struct pair){ a1.b, a1.a + 1 };" in code["swap"], code["swap"]
        assert "a1.x" in code["tsum"] and "a1.y" in code["tsum"] and "a1.z" in code["tsum"], code["tsum"]
    body = [re.sub(r"(?ms)^struct \w+ \{.*?^\};\n\n?", "", code[f]) for f in funcs]
    re_c = tmp_path / "re.c"
    re_c.write_text("#include <stdio.h>\n#include <stdint.h>\nextern int __printf_chk(int, const char *, ...);\n"
                    + header + "\n" + "\n".join(body))
    out = str(tmp_path / "re")
    r = subprocess.run(["gcc", "-w", "-o", out, str(re_c)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr + re_c.read_text()
    for args in ([], ["x", "y", "z"]):
        want = subprocess.run([exe, *args], capture_output=True, text=True).stdout
        assert subprocess.run([out, *args], capture_output=True, text=True).stdout == want and want, re_c.read_text()


FUNCS2 = ["v2add", "v2dot", "v3cross", "v3scale", "span_from", "span_skip", "span_count", "parse", "rgba_sum", "main"]


@pytest.mark.parametrize("opt", ["O0", "O1", "O2"])
def test_everyday_program_recompiles(opt, tmp_path):
    """Vector math (two doubles in SSE registers, three in memory), a `const char *` + length
    span, a result with a flag, and a struct of four chars (shown the usual way): the pseudocode,
    compiled again, prints what the program prints."""
    src2, hdr2 = (os.path.join(HERE, "src", n) for n in ("structval2.c", "structval2.h"))
    if shutil.which("gcc") is None:
        pytest.skip("no gcc")
    exe = str(tmp_path / "v")
    subprocess.run(["gcc", f"-{opt}", "-fno-inline", "-fno-tree-vectorize", "-o", exe, src2], check=True,
                   capture_output=True)
    an = analyze(exe)
    with open(hdr2) as fp:
        header = fp.read()
    an.import_header(header)
    body = [re.sub(r"(?ms)^struct \w+ \{.*?^\};\n\n?", "", decompile(an, an.function_by_name(f)).text)
            for f in FUNCS2]
    src = tmp_path / "re.c"
    src.write_text("#include <stdio.h>\n#include <stdint.h>\n#include <string.h>\n"
                   "extern int __printf_chk(int, const char *, ...);\n" + header + "\n" + "\n".join(body))
    out = str(tmp_path / "re")
    r = subprocess.run(["gcc", "-w", "-o", out, str(src)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr + src.read_text()
    for args in ([], ["77,1,,2"], ["x", "9"]):
        want = subprocess.run([exe, *args], capture_output=True, text=True).stdout
        got = subprocess.run([out, *args], capture_output=True, text=True).stdout
        assert got == want, src.read_text()


def test_classify():
    """System V classes: two INTEGER eightbytes, two SSE, one of each; more than 16 bytes and
    floats packed in one register are not passed as parts."""
    from relic.decompiler.aggabi import _Struct, classify, packed
    assert classify(_Struct("pt", 16, 8, [(0, 8, "long", "x"), (8, 8, "long", "y")])) == \
        [("INTEGER", 0), ("INTEGER", 8)]
    assert classify(_Struct("mix", 16, 8, [(0, 4, "", "tag"), (8, 8, "double", "v")])) == \
        [("INTEGER", 0), ("SSE", 8)]
    assert classify(_Struct("big", 24, 8, [(0, 8, "long", "a"), (8, 8, "long", "b"), (16, 8, "long", "c")])) is None
    ff = _Struct("ff", 8, 4, [(0, 4, "float", "u"), (4, 4, "float", "v")])
    assert classify(ff) == [("SSE", 0)] and packed(ff)     # (two floats: the lanes of xmm0)
    # two ints in one register: passed as that register's bits, shown as the struct
    assert not packed(_Struct("pair", 8, 4, [(0, 4, "", "a"), (4, 4, "", "b")]))


def _gcc(tmp_path, src: str, opt: str = "-O0") -> str:
    if shutil.which("gcc") is None:
        pytest.skip("no gcc")
    (tmp_path / "t.c").write_text(src)
    exe = str(tmp_path / "t")
    subprocess.run(["gcc", opt, "-w", "-o", exe, str(tmp_path / "t.c")], check=True)
    return exe


def test_header_types_decide_pointer_and_index(tmp_path):
    """`p[i]` at -O0 is `p + i` of two 64-bit values: the prototype's `const char *p` says which is
    the pointer (inference alone took the index for it: `count[a1]`), and the signature keeps
    the header's `const`."""
    exe = _gcc(tmp_path, "#include <stddef.h>\n__attribute__((noinline)) size_t cnt(const char *p, size_t n, char c)\n"
                         "{ size_t k = 0; for (size_t i = 0; i < n; i++) k += p[i] == c; return k; }\n"
                         "int main(int a, char **v) { return cnt(v[0], 3, 'x'); }\n")
    an = analyze(exe)
    an.import_header("#include <stddef.h>\nsize_t cnt(const char *p, size_t n, char c);\n")
    code = decompile(an, an.function_by_name("cnt")).text
    assert code.splitlines()[0] == "size_t cnt(const char *a1, size_t a2, char a3)", code
    assert re.search(r"a1\[\w+\]", code) and not re.search(r"\w+\[a1\]", code), code


def test_a_register_read_back_a_byte_at_a_time_is_one_variable(tmp_path):
    """-O0 spills a 4-byte struct (in edi) whole and reads its bytes back one at a time: those
    are bytes of that one slot, not variables of their own (which nothing writes)."""
    src = ("#include <stdio.h>\nstruct rgba { unsigned char r, g, b, a; };\n"
           "__attribute__((noinline)) unsigned sum(struct rgba c) { return c.r + c.g * 3 + c.b * 5 + c.a * 7; }\n"
           "int main(int n, char **v) { struct rgba c = { 1, 2, (unsigned char)n, 4 };"
           " printf(\"%u\\n\", sum(c)); return 0; }\n")
    exe = _gcc(tmp_path, src)
    an = analyze(exe)
    code = decompile(an, an.function_by_name("sum")).text
    assert "char var_" not in code, code              # (no byte variables beside the spilled word)
    want = subprocess.run([exe, "x", "y"], capture_output=True, text=True).stdout
    re_c = tmp_path / "re.c"
    re_c.write_text("#include <stdio.h>\n#include <stdint.h>\n" + code + "\n"
                    "int main(int n, char **v) { printf(\"%u\\n\", sum(1 | 2 << 8 | n << 16 | 4 << 24)); }\n")
    subprocess.run(["gcc", "-w", "-o", str(tmp_path / "re"), str(re_c)], check=True)
    assert subprocess.run([str(tmp_path / "re"), "x", "y"], capture_output=True, text=True).stdout == want


@pytest.mark.parametrize("opt", ["O0", "O1", "O2"])
@pytest.mark.parametrize("prog", ["structval", "structval2", "structval_packed", "structval_floats"])
def test_win64_recompiles(prog, opt, tmp_path):
    """Microsoft x64 (MinGW): a struct of 1, 2, 4 or 8 bytes in one integer register, any other
    by reference to the caller's copy (in a register or, fifth and on, on the stack), a result
    of any other size through the pointer in rcx. Windows' `long` is 32 bits, so the program is
    built with `long long` where it says `long`; the pseudocode, built for Linux, prints what the
    program built for Linux prints (the output does not depend on the ABI; wine is not needed)."""
    cc = shutil.which("x86_64-w64-mingw32-gcc")
    if cc is None or shutil.which("gcc") is None:
        pytest.skip("needs x86_64-w64-mingw32-gcc")
    funcs = _PROGRAMS[prog]
    src, hdr = (os.path.join(HERE, "src", f"{prog}.{x}") for x in ("c", "h"))

    def ll(t):
        return re.sub(r"\blong\b", "long long", t).replace("%ld", "%lld")
    with open(hdr) as fp:
        header = ll(fp.read())
    (tmp_path / os.path.basename(hdr)).write_text(header)
    with open(src) as fp:
        (tmp_path / "w.c").write_text(ll(fp.read()))
    exe = str(tmp_path / "w.exe")
    subprocess.run([cc, "-D__USE_MINGW_ANSI_STDIO=0", f"-{opt}", "-fno-inline", "-fno-tree-vectorize", "-o", exe,
                    str(tmp_path / "w.c")], check=True, capture_output=True)
    native = str(tmp_path / "native")
    subprocess.run(["gcc", f"-{opt}", "-fno-inline", "-o", native, src, "-lm"], check=True, capture_output=True)
    an = analyze(exe)
    an.import_header(header)
    code = {f: decompile(an, an.function_by_name(f)).text for f in funcs}
    if prog == "structval":
        sig = {f: next(ln for ln in code[f].splitlines() if f + "(" in ln) for f in ("make", "late", "add")}
        assert sig["make"] == "struct big make(long long a1)", code["make"]
        assert sig["add"] == "struct pt add(struct pt a1, struct pt a2)"
        assert sig["late"].endswith("struct q a6, struct q a7)"), code["late"]
        assert "return *result;" in code["make"] and "__main" not in code["main"]
    body = [re.sub(r"(?ms)^struct \w+ \{.*?^\};\n\n?", "", code[f]) for f in funcs]
    re_c = tmp_path / "re.c"
    re_c.write_text("#include <stdio.h>\n#include <stdint.h>\n#include <string.h>\n#include <math.h>\n"
                    + header + "\n" + "\n".join(body))
    out = str(tmp_path / "re")
    r = subprocess.run(["gcc", "-w", "-o", out, str(re_c), "-lm"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr + re_c.read_text()
    for args in ([], ["x"], ["x", "y", "z", "w"]):
        want = subprocess.run([native, *args], capture_output=True, text=True).stdout
        got = subprocess.run([out, *args], capture_output=True, text=True).stdout
        assert got == want and want, re_c.read_text()


@pytest.mark.parametrize("opt", ["O0", "O1", "O2"])
def test_cross_aarch64_fields_sharing_a_register(opt, tmp_path):
    """AArch64: `struct pair` in one x register (gcc packs it with `bfi`, takes it apart with
    `lsr` / `asr`): read and built as fields, and the pseudocode runs like the program."""
    cc, qemu = shutil.which("aarch64-linux-gnu-gcc"), shutil.which("qemu-aarch64")
    if cc is None or qemu is None or not os.path.isdir("/usr/aarch64-linux-gnu"):
        pytest.skip("needs aarch64-linux-gnu-gcc and qemu-aarch64")
    src, hdr = (os.path.join(HERE, "src", n) for n in ("structval_packed.c", "structval_packed.h"))
    exe = str(tmp_path / "p")
    subprocess.run([cc, f"-{opt}", "-fno-inline", "-fno-tree-vectorize", "-o", exe, src], check=True)
    an = analyze(exe)
    with open(hdr) as fp:
        header = fp.read()
    an.import_header(header)
    funcs = ["swap", "tsum", "first", "mk", "main"]
    code = {f: decompile(an, an.function_by_name(f)).text for f in funcs}
    assert code["swap"].splitlines()[0] == "struct pair swap(struct pair a1)"
    if opt != "O0":
        assert "a1.b" in code["swap"] and "a1.y" in code["tsum"], code
    body = [re.sub(r"(?ms)^struct \w+ \{.*?^\};\n\n?", "", code[f]) for f in funcs]
    re_c = tmp_path / "re.c"
    re_c.write_text("#include <stdio.h>\n#include <stdint.h>\nextern int __printf_chk(int, const char *, ...);\n"
                    + header + "\n" + "\n".join(body))
    out = str(tmp_path / "re")
    r = subprocess.run([cc, "-w", "-o", out, str(re_c)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr + re_c.read_text()
    run = [qemu, "-L", "/usr/aarch64-linux-gnu"]
    for args in ([], ["x", "y"]):
        want = subprocess.run([*run, exe, *args], capture_output=True, text=True).stdout
        assert subprocess.run([*run, out, *args], capture_output=True, text=True).stdout == want and want


@pytest.mark.parametrize("opt", ["O0", "O1", "O2"])
def test_cross_aarch64_recompiles(opt, tmp_path):
    """AAPCS64: two-register structs in x0..x7, an HFA of doubles in v0.., a struct over 16 bytes
    by reference (the callee reads it through the pointer: `a1.b`), a big result through x8 --
    the pseudocode, built again for AArch64 and run under qemu, prints what the program prints."""
    cc, qemu = shutil.which("aarch64-linux-gnu-gcc"), shutil.which("qemu-aarch64")
    if cc is None or qemu is None or not os.path.isdir("/usr/aarch64-linux-gnu"):
        pytest.skip("needs aarch64-linux-gnu-gcc and qemu-aarch64")
    src, hdr = (os.path.join(HERE, "src", n) for n in ("structval_a64.c", "structval_a64.h"))
    exe = str(tmp_path / "a")
    subprocess.run([cc, f"-{opt}", "-fno-inline", "-fno-tree-vectorize", "-o", exe, src], check=True)
    an = analyze(exe)
    with open(hdr) as fp:
        header = fp.read()
    an.import_header(header)
    funcs = ["add", "norm", "make", "total", "fill", "main"]
    code = {f: decompile(an, an.function_by_name(f)).text for f in funcs}
    assert next(ln for ln in code["total"].splitlines() if "total(" in ln) == "long total(struct big a1)"
    assert "a1.b" in code["total"] and "return *result;" in code["make"], code
    assert re.search(r"\w+ = make\(", code["main"]), code["main"]
    body = [re.sub(r"(?ms)^struct \w+ \{.*?^\};\n\n?", "", code[f]) for f in funcs]
    re_c = tmp_path / "re.c"
    re_c.write_text("#include <stdio.h>\n#include <stdint.h>\n#include <math.h>\n"
                    "extern int __printf_chk(int, const char *, ...);\n" + header + "\n" + "\n".join(body))
    out = str(tmp_path / "re")
    r = subprocess.run([cc, "-w", "-o", out, str(re_c), "-lm"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr + re_c.read_text()
    run = [qemu, "-L", "/usr/aarch64-linux-gnu"]
    for args in ([], ["x", "y"]):
        want = subprocess.run([*run, exe, *args], capture_output=True, text=True).stdout
        got = subprocess.run([*run, out, *args], capture_output=True, text=True).stdout
        assert got == want and want, re_c.read_text()


@pytest.mark.parametrize("opt", ["O0", "O1", "O2"])
def test_cross_aarch64_result_pointer_without_a_header(opt, tmp_path):
    """No header: a function returning a struct too big for registers writes it where x8 points.
    It takes that pointer as a first parameter `result`; its caller passes the place, one object
    as big as what the callee writes there (not three locals side by side)."""
    cc, qemu = shutil.which("aarch64-linux-gnu-gcc"), shutil.which("qemu-aarch64")
    if cc is None or qemu is None or not os.path.isdir("/usr/aarch64-linux-gnu"):
        pytest.skip("needs aarch64-linux-gnu-gcc and qemu-aarch64")
    src = tmp_path / "m.c"
    src.write_text("#include <stdio.h>\nstruct big { long a; long b; long c; };\n"
                   "__attribute__((noinline)) struct big make(long n, long k)\n"
                   "{ struct big b = { n, n * k, n - k }; return b; }\n"
                   "int main(int argc, char **argv) { struct big b = make(argc, 7);"
                   " printf(\"%ld %ld %ld\\n\", b.a, b.b, b.c); return 0; }\n")
    exe = str(tmp_path / "m")
    subprocess.run([cc, f"-{opt}", "-fno-inline", "-o", exe, str(src)], check=True)
    an = analyze(exe)
    code = {f: decompile(an, an.function_by_name(f)).text for f in ("make", "main")}
    assert code["make"].splitlines()[0] == "void make(int64_t *result, int64_t a1, int64_t a2)", code["make"]
    assert not re.search(r"\bx8\b", code["make"]) and re.search(r"make\(&?buf_\w+, ", code["main"]), code
    re_c = tmp_path / "re.c"
    re_c.write_text("#include <stdio.h>\n#include <stdint.h>\nextern int __printf_chk(int, const char *, ...);\n"
                    + code["make"] + "\n" + code["main"])
    out = str(tmp_path / "re")
    subprocess.run([cc, "-w", "-o", out, str(re_c)], check=True)
    run = [qemu, "-L", "/usr/aarch64-linux-gnu"]
    for args in ([], ["x", "y"]):
        want = subprocess.run([*run, exe, *args], capture_output=True, text=True).stdout
        assert subprocess.run([*run, out, *args], capture_output=True, text=True).stdout == want and want


_PROGRAMS = {
    "structval": ["add", "norm", "scale", "make", "total", "late", "build", "fill", "main"],
    "structval2": ["v2add", "v2dot", "v3cross", "v3scale", "span_from", "span_skip", "span_count", "parse",
                   "rgba_sum", "main"],
    "structval_packed": ["swap", "tsum", "first", "mk", "main"],
    "structval_floats": ["addf", "dotf", "scl", "lenz", "mkfi", "usefi", "main"],
}
_O32 = ["swap", "tsum", "mk", "late", "grow", "main"]
_DWORDS = ["add", "norm", "make", "total", "late", "mid", "main"]


@pytest.mark.parametrize("opt", ["O0", "O1", "O2", "O3"])
def test_floats_sharing_a_register(opt, tmp_path):
    """x86-64: `struct { float x, y; }` travels in the low 64 bits of one xmm register; gcc takes
    it apart and builds it with `movq` + shifts, `shufps`, `unpcklps`, packed `mulps`, or a spill
    and two `movss`. The fields read as `a1.y` and the struct is built as `(struct v2f){ ... }`;
    a float next to an int in one integer register reads as its field too. The pseudocode,
    compiled again, prints what the program prints."""
    if shutil.which("gcc") is None:
        pytest.skip("no gcc")
    code = _cross_roundtrip("gcc", [], opt, "structval_floats", tmp_path)
    assert code["addf"].splitlines()[0] == "struct v2f addf(struct v2f a1, struct v2f a2)"
    if opt != "O0":
        assert "a1.y * a2.y" in code["addf"] and "a1.y * a2.y" in code["dotf"], code
        assert "a1.f" in code["usefi"] and "r1.y" in code["main"], code


def _cross_roundtrip(cc: str, run: list[str], opt: str, prog: str, tmp_path, flags=(), libs=("-lm",)):
    """Build `tests/src/<prog>.c` with `cc`, decompile its functions with the header's prototypes,
    build the pseudocode again and run both (under `run`): the pseudocode of every function."""
    src, hdr = (os.path.join(HERE, "src", f"{prog}.{x}") for x in ("c", "h"))
    exe = str(tmp_path / "p")
    subprocess.run([cc, f"-{opt}", "-fno-inline", "-fno-tree-vectorize", *flags, "-o", exe, src, *libs],
                   check=True, capture_output=True)
    an = analyze(exe)
    with open(hdr) as fp:
        header = fp.read()
    an.import_header(header)
    funcs = _PROGRAMS.get(prog) or {"structval_o32": _O32, "structval_dwords": _DWORDS}[prog]
    code = {f: decompile(an, an.function_by_name(f)).text for f in funcs}
    body = [re.sub(r"(?ms)^struct \w+ \{.*?^\};\n\n?", "", code[f]) for f in funcs]
    re_c = tmp_path / "re.c"
    re_c.write_text("#include <stdio.h>\n#include <stdint.h>\n#include <string.h>\n#include <math.h>\n"
                    "extern int __printf_chk(int, const char *, ...);\n" + header + "\n" + "\n".join(body))
    out = str(tmp_path / "re")
    r = subprocess.run([cc, "-w", *flags, "-o", out, str(re_c), *libs], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr + re_c.read_text()
    for args in ([], ["x"], ["x", "y", "z", "w"]):
        want = subprocess.run([*run, exe, *args], capture_output=True, text=True).stdout
        got = subprocess.run([*run, out, *args], capture_output=True, text=True).stdout
        assert got == want and want, re_c.read_text()
    return code


@pytest.mark.parametrize("opt", ["O0", "O1", "O2"])
@pytest.mark.parametrize("prog", sorted(_PROGRAMS))
def test_cross_riscv64_recompiles(prog, opt, tmp_path):
    """RISC-V LP64D: a struct of one or two floating-point fields in fa registers (one of each
    kind: `struct mix` in a0 and fa0), others up to 16 bytes in a registers (fields sharing one
    read as its bits), bigger ones by reference, a big result through a0, a struct split between
    a7 and the stack -- the pseudocode, built again and run under qemu, prints what the program
    prints."""
    cc, qemu = shutil.which("riscv64-linux-gnu-gcc"), shutil.which("qemu-riscv64")
    if cc is None or qemu is None or not os.path.isdir("/usr/riscv64-linux-gnu"):
        pytest.skip("needs riscv64-linux-gnu-gcc and qemu-riscv64")
    code = _cross_roundtrip(cc, [qemu, "-L", "/usr/riscv64-linux-gnu"], opt, prog, tmp_path)
    if prog == "structval":
        sig = {f: next(ln for ln in code[f].splitlines() if f + "(" in ln) for f in ("add", "scale", "late", "build")}
        assert sig["add"] == "struct pt add(struct pt a1, struct pt a2)"
        assert sig["scale"] == "double scale(struct mix a1, int a2)"
        assert sig["late"] == "long late(long a1, long a2, long a3, long a4, long a5, struct q a6, struct q a7)"
        assert sig["build"] == "struct wide build(struct q a1, struct dq a2)"
        assert "no struct" not in code["add"] and "a1.tag" in code["scale"]
    if prog == "structval_packed" and opt != "O0":
        assert "a1.b" in code["swap"] and "a1.y" in code["tsum"], code


@pytest.mark.parametrize("opt", ["O0", "O1", "O2"])
@pytest.mark.parametrize("prog", sorted(_PROGRAMS) + ["structval_dwords"])
def test_cross_riscv32_recompiles(prog, opt, tmp_path):
    """RISC-V ILP32D: two words of integer registers per struct (an 8-byte field in two, a bigger
    struct by reference), the floating-point convention first (two doubles: 16 bytes, still fa0 /
    fa1), double constants the linker put in `.sdata`. Freestanding (tests/src/rv32rt.c), run under
    qemu-riscv32."""
    from test_floats import RV32_RUN
    cc, qemu = shutil.which("riscv64-linux-gnu-gcc"), shutil.which("qemu-riscv32")
    if cc is None or qemu is None:
        pytest.skip("needs riscv64-linux-gnu-gcc and qemu-riscv32")
    code = _cross_roundtrip(cc, [qemu], opt, prog, tmp_path, flags=RV32_RUN,
                            libs=(os.path.join(HERE, "src", "rv32rt.c"),))
    if prog == "structval":
        sig = {f: next(ln for ln in code[f].splitlines() if f + "(" in ln) for f in ("add", "norm", "scale", "build")}
        assert sig["add"] == "struct pt add(struct pt a1, struct pt a2)"
        assert sig["norm"] == "double norm(struct fpt a1)" and "a1.x" in code["norm"], code["norm"]
        assert sig["scale"] == "double scale(struct mix a1, int a2)" and "a1.tag" in code["scale"]
        assert sig["build"] == "struct wide build(struct q a1, struct dq a2)" and "4.0" in code["build"]


@pytest.mark.parametrize("opt", ["O0", "O1", "O2"])
@pytest.mark.parametrize("prog", sorted(_PROGRAMS))
def test_cross_aarch64_programs_recompile(prog, opt, tmp_path):
    """AAPCS64 with every program: a struct that no longer fits in the core registers goes on the
    stack whole (`late`'s second `struct q`), an HFA of floats in s registers, floats in core
    registers (gcc packs them with `bfi`, takes them apart with `ushr`), fixed-point conversions,
    a 32-byte copy with `ld1` / `st1`."""
    cc, qemu = shutil.which("aarch64-linux-gnu-gcc"), shutil.which("qemu-aarch64")
    if cc is None or qemu is None or not os.path.isdir("/usr/aarch64-linux-gnu"):
        pytest.skip("needs aarch64-linux-gnu-gcc and qemu-aarch64")
    code = _cross_roundtrip(cc, [qemu, "-L", "/usr/aarch64-linux-gnu"], opt, prog, tmp_path)
    if prog == "structval":
        late = next(ln for ln in code["late"].splitlines() if "late(" in ln)
        assert late == "long late(long a1, long a2, long a3, long a4, long a5, struct q a6, struct q a7)"
    if prog == "structval_floats" and opt != "O0":
        assert "a1.x * a2" in code["scl"] and "a1.f" in code["usefi"], code


@pytest.mark.parametrize("opt", ["O0", "O1", "O2"])
@pytest.mark.parametrize("prog", sorted(_PROGRAMS))
def test_cross_arm_hardfloat_recompiles(prog, opt, tmp_path):
    """AAPCS-VFP (32-bit ARM, armhf): structs in 4-byte words from r0 on and past r3 on the stack
    (one may straddle both), an 8-byte field in an even register pair, HFAs in s / d registers
    with back-filling (a float argument after a three-float HFA is s3, d1's high half), a
    result of more than 4 bytes through r0 -- built again and run under qemu."""
    cc, qemu = shutil.which("arm-linux-gnueabihf-gcc"), shutil.which("qemu-arm")
    if cc is None or qemu is None or not os.path.isdir("/usr/arm-linux-gnueabihf"):
        pytest.skip("needs arm-linux-gnueabihf-gcc and qemu-arm")
    code = _cross_roundtrip(cc, [qemu, "-L", "/usr/arm-linux-gnueabihf"], opt, prog, tmp_path)
    if prog == "structval":
        sig = next(ln for ln in code["scale"].splitlines() if "scale(" in ln)
        assert sig == "double scale(struct mix a1, int a2)" and "a1.tag" in code["scale"], code["scale"]
    if prog == "structval_floats":
        assert next(ln for ln in code["scl"].splitlines() if "scl(" in ln) == "struct v3f scl(struct v3f a1, float a2)"


@pytest.mark.parametrize("opt", ["O0", "O1", "O2"])
@pytest.mark.parametrize("prog", ["structval", "structval2", "structval_packed"])
def test_cross_ppc64le_recompiles(prog, opt, tmp_path):
    """PowerPC64 ELFv2 (little-endian): structs in doubleword positions, r3-r10 then the
    parameter save area (late's second struct q on the stack), an HFA of doubles in FPRs that
    still uses up its positions, a result of up to 16 bytes in r3 / r4, a bigger one through r3
    (written at an address inside another local: one object); gcc's -O0 copies through VSX
    `lxv` / `mfvsrld`. Floats packed in HFAs are not shown as structs on PowerPC yet."""
    cc, qemu = shutil.which("powerpc64le-linux-gnu-gcc"), shutil.which("qemu-ppc64le")
    if cc is None or qemu is None or not os.path.isdir("/usr/powerpc64le-linux-gnu"):
        pytest.skip("needs powerpc64le-linux-gnu-gcc and qemu-ppc64le")
    code = _cross_roundtrip(cc, [qemu, "-L", "/usr/powerpc64le-linux-gnu"], opt, prog, tmp_path)
    if prog == "structval":
        late = next(ln for ln in code["late"].splitlines() if "late(" in ln)
        assert late == "long late(long a1, long a2, long a3, long a4, long a5, struct q a6, struct q a7)"
        assert "a1.tag" in code["scale"] and "return *result;" in code["make"]


@pytest.mark.parametrize("opt", ["O0", "O1", "O2"])
def test_cross_mips64el_integer_structs(opt, tmp_path):
    """MIPS n64 (little-endian), integer structs: doubleword positions from a0, a result of up to
    16 bytes in v0 / v1 (gcc builds it with `dins`). Floating point is not modelled on MIPS."""
    cc, qemu = shutil.which("mips64el-linux-gnuabi64-gcc"), shutil.which("qemu-mips64el")
    if cc is None or qemu is None or not os.path.isdir("/usr/mips64el-linux-gnuabi64"):
        pytest.skip("needs mips64el-linux-gnuabi64-gcc and qemu-mips64el")
    code = _cross_roundtrip(cc, [qemu, "-L", "/usr/mips64el-linux-gnuabi64"], opt, "structval_packed", tmp_path)
    assert code["swap"].splitlines()[0] == "struct pair swap(struct pair a1)"


@pytest.mark.parametrize("opt", ["O0", "O1", "O2"])
def test_cross_mips_o32_integer_structs(opt, tmp_path):
    """MIPS o32 (big-endian), structs of int fields: 4-byte words in a0-a3 and then on the stack
    past the 16-byte home area (late's struct tri straddles both), every struct result through
    a pointer in a0."""
    cc, qemu = shutil.which("mips-linux-gnu-gcc"), shutil.which("qemu-mips")
    if cc is None or qemu is None or not os.path.isdir("/usr/mips-linux-gnu"):
        pytest.skip("needs mips-linux-gnu-gcc and qemu-mips")
    code = _cross_roundtrip(cc, [qemu, "-L", "/usr/mips-linux-gnu"], opt, "structval_o32", tmp_path)
    assert next(ln for ln in code["late"].splitlines() if "late(" in ln) == \
        "int late(int a1, int a2, int a3, struct pair a4, struct tri a5)"
    assert next(ln for ln in code["grow"].splitlines() if "grow(" in ln) == "struct big grow(struct big a1, int a2)"


def _ppc(cc: str, qemu: str, sysroot: str):
    path, q = shutil.which(cc), shutil.which(qemu)
    if path is None or q is None or not os.path.isdir(sysroot):
        pytest.skip(f"needs {cc} and {qemu}")
    return path, [q, "-L", sysroot]


@pytest.mark.parametrize("opt,prog", [(o, p) for o in ("O0", "O1", "O2") for p in ("structval", "structval_packed")]
                         + [("O0", "structval2"), ("O1", "structval2"), ("O1", "structval_floats"),
                            ("O2", "structval_floats")])
def test_cross_ppc32_recompiles(opt, prog, tmp_path):
    """32-bit PowerPC SVR4: a struct argument is a pointer to the caller's copy, a struct result
    goes through r3; a float argument in an FPR is in double form. (The other levels of
    structval2 / structval_floats copy doubles a word at a time through the stack, which the
    frame does not follow yet.)"""
    cc, run = _ppc("powerpc-linux-gnu-gcc", "qemu-ppc", "/usr/powerpc-linux-gnu")
    code = _cross_roundtrip(cc, run, opt, prog, tmp_path)
    if prog == "structval":
        assert next(ln for ln in code["scale"].splitlines() if "scale(" in ln) == "double scale(struct mix a1, int a2)"


@pytest.mark.parametrize("opt", ["O0", "O1", "O2"])
def test_cross_ppc64_big_endian_recompiles(opt, tmp_path):
    """Big-endian PowerPC64 (ELFv1), structs of 8-byte fields: doubleword positions in r3-r10
    and on the stack past a 48-byte frame header, doubles of a struct in GPRs, every struct
    result through r3; gcc -O0 copies with VSX `lxvd2x` / `stxvd2x`."""
    cc, run = _ppc("powerpc64-linux-gnu-gcc", "qemu-ppc64", "/usr/powerpc64-linux-gnu")
    code = _cross_roundtrip(cc, run, opt, "structval_dwords", tmp_path)
    assert next(ln for ln in code["late"].splitlines() if "late(" in ln) == \
        "long late(long a1, long a2, long a3, long a4, long a5, struct pt a6, struct big a7)"
