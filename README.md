# Relic

**English** | [한국어](README.ko.md)

Relic is a disassembler and decompiler I'm building for reverse engineering and CTF pwn
challenges. The GUI uses PySide6 and the disassembly comes from capstone. Everything on top of
that, from the analysis to the decompiler and the debugger, I wrote myself.

The goal is admittedly ambitious: something as good as IDA Pro with Hex-Rays, and better where I
can manage it. It isn't there yet. But for the everyday stuff it already works well: opening an
x86-64 or ARM binary, finding your way around, naming things, reading the pseudocode, and
measuring an overflow offset in the debugger. The current release is
[1.11.0](https://github.com/ljw097/relic/releases/tag/v1.11.0).

![The Relic debugger stopped in vuln() right after gets(): the AAAA… input shows up in the registers and the stack telescope](docs/screenshots/debugger.png)

## Installing

Grab the executable for your system from the
[release page](https://github.com/ljw097/relic/releases/tag/v1.11.0) and run it. There's nothing
to install:

- **Windows**: `relic-<version>-windows-x86_64.exe`
- **Linux**: `relic-<version>-linux-x86_64.tar.gz`, which contains a single `relic` file
- **macOS**: `relic-<version>-macos-arm64.zip` for Apple silicon or `-macos-x86_64.zip` for Intel,
  each with a `Relic.app` inside. It isn't signed, so the first time you open it, right-click it
  and choose Open.

Each release also has a `SHA256SUMS` file, and the same hashes are at the end of its notes. To
check a download, run `sha256sum -c SHA256SUMS --ignore-missing` (on macOS,
`shasum -a 256 -c SHA256SUMS`).

It starts without a file. Open one with File > Open (`Ctrl+O`) or File > Open Recent, or just
drop it on the window. The same executable also runs all the commands below (`relic info FILE`,
`Relic.exe decompile FILE`, and so on).

If you have Python 3.10 or newer, you can install the wheel from the release page instead:

```sh
python3 -m venv .venv
.venv/bin/pip install https://github.com/ljw097/relic/releases/download/v1.11.0/relic_re-1.11.0-py3-none-any.whl
.venv/bin/relic
```

Or run it from source:

```sh
git clone https://github.com/ljw097/relic && cd relic
python3 -m venv .venv
.venv/bin/pip install -e '.[dev]'
```

Analysis and decompilation work the same everywhere. A few features need extra tools:

- The debugger needs `gdb` (`sudo apt install gdb`). For ARM, MIPS and other foreign binaries,
  you'll also want `gdb-multiarch` and `qemu-user`.
- Patching by typing assembly (`Ctrl+Alt+A`) needs keystone, which is an optional extra:
  `pip install 'relic-re[asm]'`.

## Versioning

Releases follow [Semantic Versioning](https://semver.org). The public interface is the commands
and their options, the `--json` output, the scripting and plugin API
([docs/scripting.md](docs/scripting.md)) and project files. A MAJOR version can change those
incompatibly, a MINOR version adds to them (new features), and a PATCH version only fixes bugs.
Project files from older versions keep opening. The pseudocode and listing text aren't part of
the interface: they get better from release to release. Each release's changes are in
[docs/releases](docs/releases/).

## What it does

| | |
|---|---|
| ![Listing](docs/screenshots/listing.png) | ![Graph](docs/screenshots/graph.png) |
| The listing. String references show up as comments, and calls show the target's name | The CFG graph. Taken edges are green, not-taken ones red, and loop edges route around the side |
| ![Pseudocode](docs/screenshots/pseudocode.png) | ![Vulns](docs/screenshots/vulns.png) |
| Pseudocode. The jump table came back as a `switch` | The Vulns tab: a format string bug, a `gets()` call and a ret2win candidate |

(All the screenshots are of [`tests/src/vuln.c`](tests/src/vuln.c).)

**File formats.** ELF (executables, shared libraries, `.o` files and core dumps), PE, Mach-O
(including universal binaries), COFF objects, members of `.a` archives, Intel HEX and
S-records, and raw dumps. For raw firmware it can guess the load address for you
(`--base auto`).

**Architectures.** x86, x86-64, ARM/Thumb, AArch64, MIPS32 in both byte orders, MIPS64, RISC-V
and 32/64-bit PowerPC all go all the way to pseudocode. A handful of others can be disassembled.

**Analysis.** Functions and their control flow graphs, cross references, strings and jump
tables. It finds `main` in stripped binaries and tells you which compiler and libc built the
file. In statically linked, stripped binaries it recognizes libc and other library functions
from FLIRT-style byte signatures. You can build the signature files from the static libraries of
whatever toolchains you have installed (`relic sigs build --system`).

**Decompiler.** Besides the usual control flow recovery, it works out structs from the way memory
is accessed, and you can set types yourself with `Y`. It knows libc and Windows API prototypes,
handles floating point, and can import C headers. Parameters and their types come from what the
function and the functions it calls do with them, variadic functions get their `...`, and
switches gcc turned into lookup tables or computed `goto`s come back whole. The output is meant
to be C you can compile again: the test suite recompiles it and checks that it behaves like the
original, and in the benchmark below it does for 81 of 84 functions (Ghidra 75, angr 67).

**Automatic names.** In a stripped binary, functions get names when their code gives them away:
the name passed to an `assert()` (`table_insert`), a log message that starts with the function
name (`"shell_getc: ..."`), or a recognizable shape like `xmalloc`, `usage`, `fatal` or a `j_puts`
thunk. Variables get named after how they're used: `fd = open(path, ...)`, `len = strlen(str)`,
`FILE *fp`, `home = getenv("HOME")`, loop counters `i` and `j`, `lines = count_lines(...)`. Your
own names always win. `relic funcs` tells you why each name was given, and View > Automatic
names (or `--no-auto-names`) switches back to the generated ones.

**GUI.** Most of what your fingers know from IDA is there: names, comments, xrefs, search,
bookmarks, byte patching and undo, with IDA's shortcuts wherever I could manage it.

**Debugger.** It runs gdb (over GDB/MI) underneath, with a pwndbg-style interface on top. It can
run programs locally, connect to a gdbserver, run foreign binaries under qemu-user, or attach to a
running process. It shows registers, a stack telescope, the memory map and glibc heap chunks.

**Scripting.** There's a Python console in the GUI, `relic script` for batch jobs, and plugins.

**Pwn helpers.** checksec, dangerous calls, non-constant format strings, `scanf("%s")` without a
width, and ret2win candidates. IDA doesn't do these out of the box, so I added them.

**Binary diffing.** `relic diff OLD NEW` matches the functions of two builds the way BinDiff
does and tells you which ones changed, which were added and which were removed. It works on
stripped binaries too, which makes it the place to start when you want to know what a patch
fixed. With `--port` it carries your names, comments and variable names over to the new build.

### How far along it is compared to IDA

These numbers are my own rough estimates. Each one is the share of what IDA does in that area
that Relic does about as well. The total is a weighted average, weighted by how much each area
matters to me when I'm actually reversing something. Right now it comes to **about 94%**.

| Area (weight) | Progress | Notes |
|---|---|---|
| File formats (8) | 100% | Including Mach-O with Objective-C (`[obj msg:arg]` in the pseudocode) |
| Processors (8) | 100% | Decompiles x86/x64, ARM/Thumb, AArch64, MIPS32/64, RISC-V and PowerPC 32/64. Disassembles SPARC, SystemZ, M68K, SH, TriCore, eBPF and WebAssembly |
| Auto-analysis (14) | 100% | Finds 99.9% of the functions in stripped bash, and 99.96% even with `.eh_frame` removed; F1 0.995–1.000 on the benchmark builds of brotli, Lua and zstd. C++ classes from RTTI, virtual and indirect call targets, computed `goto` tables, data mixed into code. bash takes about 7 seconds |
| Library identification (8) | 100% | Names 83–94% of the original functions in stripped static test binaries, with no wrong names |
| Type system (10) | 99% | libc flags print as their constants (`PROT_READ \| PROT_WRITE`), header `#define` groups become enums. Structs passed and returned by value (from a header's prototypes) on x86-64 Linux and Windows, AArch64, 32-bit ARM (hard and soft float), RISC-V 32 and 64, PowerPC 32/64 (both byte orders) and MIPS (integer fields on o32 and n64): fields sharing a register, floats packed two to an SSE register, HFAs, structs straddling registers and the stack. Soft-float ARM's libgcc calls read as plain `double` / `float` arithmetic; MIPS floating point is decompiled (n64 fully, o32 while the floats come first). Not yet structs with floats on MIPS. Parameter types against debug info: 81% right in kind and size (angr 72%, Ghidra 41%) |
| Decompiler (20) | 70% | The output compiles again and computes what the program computes for 81 of 84 benchmark functions, more than Ghidra or angr. Gotos the structurer leaves are replaced by flag variables where that keeps the code readable (cat 195 → 163, gzip 362 → 228, grep 1087 → 645), or everywhere with `--gotos all`; what remains is in big state machines like gnulib's `quotearg`. Still keeps more variables than the source has (copies of one value now merge: 15% fewer locals at -O2). SSE/AVX shows as intrinsics, x87 works, `long double` included |
| Interactive UI (12) | 100% | |
| Scripting & extensions (8) | 100% | |
| Debugger (7) | 100% | Windows programs run under wine with Windows' own gdbserver.exe |
| Projects & collaboration (5) | 100% | Snapshots, version history, merging, Lumina-style name sharing |

What I count as 100% for each area, and what's still missing, is in [TODO.md](TODO.md). The
log of finished work is in [docs/history.md](docs/history.md). Both are in Korean.

### Compared with other open-source tools

Stripped builds of brotli, Lua and zstd (and Relic's test programs) at -O0 and -O2, x86-64 and
AArch64, against Ghidra, angr, RetDec, radare2 and LIEF. Method, every number and the caveats:
[docs/benchmarks.md](docs/benchmarks.md). In short: Relic finds the functions most accurately of
the code analysers, faster than angr and Ghidra, and its pseudocode is the most often valid C
and the most often *right* (run against the original), with the best types. Ghidra's decompiler
is faster per function, and angr's output keeps the data flow closest to the source.

![Function detection F1 by build: Relic 0.995–1.000 in every build; angr 0.89–0.97; Ghidra 0.98 at -O0 and 0.73–0.79 at -O2; radare2 0.73–0.90; LIEF 0.998 with .eh_frame and 0.018 without](docs/benchmarks/detection-f1.svg)

![Function detection time: Relic 7–14 s per build, angr 19–50 s, radare2 5–19 s, Ghidra 43–257 s](docs/benchmarks/detection-time.svg)

![Share of functions whose pseudocode is valid C: brotli Relic 82%, RetDec 82%, Ghidra 69%, angr 49%; zstd Relic 95%, RetDec 83%, Ghidra 69%, angr 41%; lua Relic 98–99%, Ghidra 95–97%, RetDec 92–97%, angr 88–91%; radare2 0%](docs/benchmarks/decompiler-valid-c.svg)

![Decompiler time per function: Ghidra 5–192 ms, Relic 95–333 ms, angr 151–2,007 ms](docs/benchmarks/decompiler-time.svg)

The decompilers' output is also compiled again and scored: does it compute what the program
computes (each function against the original on 40 inputs), how close are its control flow and
data flow to the source's, how many types match the debug info.

![Decompiler output quality: syntax validity Relic 94%, RetDec 89%, Ghidra 84%, angr 70%; behavioural equivalence Relic 96%, Ghidra 89%, angr 80%, RetDec 44%; control-flow similarity Relic 56%, Ghidra 54%, angr 53%, RetDec 51%; data-flow similarity angr 52%, Relic 48%, Ghidra 48%, RetDec 37%; types kind and size Relic 81%, angr 72%, Ghidra 41%, RetDec 17%; types exact Relic 48%, angr 31%, Ghidra 26%, RetDec 7%](docs/benchmarks/decompiler-quality.svg)

## CLI

Most things work without the GUI. The ones I use all the time:

```sh
relic info      ./chall              # headers, sections, libraries, compiler
relic checksec  ./chall              # NX, PIE, canary, RELRO
relic funcs     ./chall              # function list
relic disasm    ./chall main
relic decompile ./chall main
relic vulns     ./chall              # likely bugs
relic strings   ./chall -g bin/sh    # filter by substring, case-insensitive
relic xrefs     ./chall menu         # what references this address
relic classes   ./app                # C++ classes from RTTI: bases, vtables, virtual methods
```

Less frequent, but handy to know about:

```sh
relic decompile ./chall -a -o chall.c            # the whole binary as one C file
relic decompile ./chall main --gotos all         # no goto left (flag variables instead)
relic decompile ./chall main --header chall.h    # using struct declarations you wrote
relic cfg       ./chall classify | dot -Tsvg > cfg.svg
relic search    ./chall --bytes '48 8b ?? 05'    # --text, --imm 0x186a0, --insn 'call.*system'
relic patch     ./chall main+0x2f --invert       # flip the branch, write ./chall.patched
relic script    ./chall rename_all.py
relic sigs build /usr/lib/x86_64-linux-gnu/libc.a -o ~/.relic/sigs/glibc-x64.sig
relic project   ./chall commit -m "named the parser"
relic diff      ./chall ./chall_fixed            # which functions a patch changed (-f FUNC: how)
relic disasm    sc.bin --arch x64 --base 0x1000 -n 30   # a raw blob such as shellcode
```

Addresses can be written as `0x401000`, `401000`, `main` or `main+0x10`.
`relic <command> -h` lists the options.

### Examples

Build `tests/src/vuln.c` with `-no-pie -fno-stack-protector` and run:

```
$ relic vulns vuln64.out
[high  ] 0x4014d0 show_note            format-string   printf() called with a non-constant format string
[high  ] 0x40162e vuln                 dangerous-call  gets() never checks bounds: stack/heap overflow
[info  ] 0x401296 win                  win-function    win runs system("/bin/sh") - ret2win target?
[info  ] 0x4012a8 win                  dangerous-call  system() call
[info  ] 0x401511 del_note             dangerous-call  free() call (check for UAF / double free)
[info  ] 0x401531 del_note             dangerous-call  free() call (check for UAF / double free)
```

Build the same source with `-fstack-protector-strong -pie -O1` and decompile:

```
$ relic decompile vuln64_pie.out vuln
void vuln(void)
{
    char buf_58[72];  // ret-0x58
    // stack canary at ret-0x10 (check hidden)

    puts("name?");
    gets(buf_58);
    __printf_chk(1, "hello %s (%d)\n", buf_58, checksum(buf_58));
}
```

The number in a local's name is how far below the return address slot it starts. `buf_58` starts 0x58 bytes below it,
so 0x58 bytes of filler from the start of the buffer reach the return address. This build has a canary, though: it sits at
`ret-0x10`, right above the 72-byte (0x58 − 0x10) buffer, so a straight overwrite fails the canary check before `vuln` returns.
You'd need to leak the canary and write it back, or a build without one. For pwn, this offset is the bit I find most useful.

Structs are recovered from how memory is accessed. Below is the struct the elements of the global array `notes` point to; every function that uses the array shares the same definition:

```
$ relic decompile vuln64.out add_note
struct s_notes {  // recovered, 12 bytes
    char *f_0;
    int f_8;
};
...
        notes[i] = malloc(16);
        notes[i]->f_0 = malloc(size);
        notes[i]->f_8 = size;
```

Rename it in the GUI with `N` (say, `struct note { char *data; int size; }`) and every other function picks up the new names.

To find what a patch changed, diff the two builds. Here `chall_fixed` is the same source, stripped like `chall`, with
`gets` replaced by `fgets` and one function added:

```
$ relic diff chall chall_fixed
17 matched (16 identical, 1 changed), 1 added, 0 removed

similar         old         new  how      name
  92.0%      40160c      40160c  calls    sub_40160c

added:
      401708  sub_401708  (25 bytes)

$ relic diff chall chall_fixed -f sub_40160c -d
sub_40160c: 0x40160c -> 0x40160c, 92% alike (matched by calls)
--- old:sub_40160c @ 0x40160c
+++ new:sub_40160c @ 0x40160c
@@ -1,8 +1,8 @@
 void sub_40160c(void)
 {
-    char buf_48[64];  // ret-0x48
+    char line[64];  // ret-0x48
 
     puts("name?");
-    gets(buf_48);
-    printf("hello %s (%d)\n", buf_48, sub_401539(buf_48));
+    fgets(line, 64, stdin);
+    printf("hello %s (%d)\n", line, sub_401539(line));
 }
```

Functions are compared by their code with addresses taken out, so a function that only moved counts as identical.
They are matched by identical code first, then by name, then through the call graph (the callees and callers of
functions already matched), and last by similarity. Without `-d`, `-f` compares instructions instead of pseudocode,
and `--json` gives the whole result to a script. In the GUI, File > Compare with older build shows the same lists
with each function's diff (instructions or pseudocode); double-click a function to go to it.

When a new version of something you already reversed comes out, `--port` carries your work over. Each matched
function gets its name (yours, or the old build's symbol when the new build is stripped), the comments, bookmarks
and number formats on the instructions that didn't change, and its variable names and types (all of them if the
code is identical, only the arguments if it changed). Globals that unchanged instructions use get their old names
too. What the new build already has is kept unless you add `--overwrite`, and the result goes to the new build's
project file (`--no-save` only lists it). In the GUI it's File > Port from older build, and in a script
`port_from("old_build")`. Say you had named three functions and the `notes` array in `chall` and put three
comments in `read_name`, one of them on the `gets` call the fix replaced:

```
$ relic diff chall chall_fixed --port
0x40133b  add_note
0x401539  hash_string
0x40160c  read_name
0x4040a0  notes  (global)
ported 3 function name(s), 1 global(s), 2 comment(s), 1 on changed code not placed
saved chall_fixed.relic.json
```

## GUI

```sh
relic ./chall          # same as relic gui ./chall
```

The first time you open something:

1. Analysis runs in the background and jumps to `main` when it's done. It finds `main` even in stripped binaries.
2. Double-click a function in the list on the left to go there; double-clicking a `call` target follows it. `Esc` goes back.
3. `Space` is the graph, `Tab` is pseudocode, `Ctrl+H` is hex. The cursor follows you between views.
4. Name things with `N` and comment with `;` as you read, then `Ctrl+S`. It saves to `<binary>.relic.json` next to the binary.
   Only your edits (names, comments, types, patches) are saved; the analysis itself is redone each time you open the file.
5. For pwn, take a quick look at the Vulns and Checksec tabs at the bottom first.

### Shortcuts

If you've used IDA, these will feel familiar.

| Key | Action |
|---|---|
| `G` | Go to address / symbol |
| `Esc` / `Ctrl+Enter` | Back / forward |
| `Space` | Listing ↔ graph |
| `Tab`, `F5` | Listing ↔ pseudocode |
| `Ctrl+H` | Hex |
| `N` | Rename (in pseudocode: variables, structs and fields too) |
| `;` / `:` | Comment / repeatable comment (shows wherever the address is referenced) |
| `Y` | Set type (`char *`, `struct note *` …) |
| `X` | Xrefs |
| `U` / `C` / `D` / `A` / `*` | Undefine / code / data / string / array |
| `P` / `Ctrl+Delete` | Create / delete function |
| `H` / `R` / `B` | Show a number as hex↔decimal / char / binary |
| `Alt+B` / `Alt+T` / `Alt+I` / `Ctrl+Alt+I` | Search bytes / text / immediate / instruction (regex) |
| `Ctrl+Z` / `Ctrl+Shift+Z` | Undo / redo |
| `Alt+M` / `Ctrl+M` | Add bookmark / list bookmarks |
| `Ctrl+F` | Function list |
| `Ctrl+Shift+G` | Call graph of the current function |
| `Ctrl+Shift+S` | Structs window |
| `Ctrl+Shift+P` / `Alt+F7` | Python console / run a script file |
| `Shift+F5` | Signatures window |
| `Ctrl+Alt+P` / `Ctrl+Alt+N` / `Ctrl+Alt+J` / `Ctrl+Alt+A` | Patch bytes / NOP out / flip branch / patch by assembling |
| `F9` / `Shift+F9` / `Ctrl+F2` | Debugger run·continue / start and stop at `main` / stop |
| `F7` / `F8` / `Ctrl+F7` / `F4` | Step into / step over / step out / run to cursor |
| `F2` / `Ctrl+Alt+B` / `Ctrl+Alt+W` | Breakpoint / breakpoint on a function / watchpoint |
| `Ctrl+Shift+L` | Light / dark theme |
| `Ctrl+=` / `Ctrl+-` / `Ctrl+0` | Bigger / smaller / default font |
| `Ctrl+.` | Cancel a running analysis or search |

### Debugger

The Debug menu (`F9`) runs the open binary under gdb. Connecting to a remote gdbserver, running a foreign-architecture binary
under qemu-user, or attaching to a process that's already running are all picked in Debug ▸ Debugger target. The program's input and output go through the Console panel.
Windows executables open under wine on Linux, debugged through Windows' own `gdbserver.exe` (`sudo apt install wine gdb-mingw-w64-target`).

The panels will feel familiar if you've used pwndbg. Registers highlights what changed since the last stop and shows where pointers lead;
Stack is a telescope; there are also Backtrace, Vmmap, Memory, Breakpoints, Threads and Modules panels.
Double-click a value to follow it: code opens in the listing, anything else in Memory. If you've patched the binary, the debugger runs a temporary patched copy.

#### Try it: measuring the overflow offset in `vuln()`

This is how the screenshot at the top was taken. `tests/bins/vuln64.out` appears after you run the tests once
(it is built with `-no-pie -fno-stack-protector`, so there's no canary).

1. Open it with `relic tests/bins/vuln64.out` and put `5` in Debug ▸ Program arguments. With an argument, `main` calls `vuln()`.
2. Go to `vuln` and set a breakpoint with `F2`.
3. Press `F9` twice: it stops at the entry point first, then in `vuln`.
4. Put the cursor on the line right after `call gets` and press `F4`. When it waits for input, type `AAAAAAAABBBBBBBB` on the Console's stdin line.
5. The Stack panel shows `0x4141414141414141`, and a few lines below it the return address `main+0x3c`.
6. Type `$rbp-0x40` into the Memory tab to dump from the start of the buffer. The buffer starts at `rbp-0x40` and the return
   address sits right above the saved `rbp` (8 bytes), so the offset is 0x40 + 8 = 0x48, matching the pseudocode's `char buf_48[64]; // ret-0x48`.

The Console's `gdb>` line takes ordinary gdb commands like `x/8gx $rsp`.
Inside Docker, gdb needs the ptrace capability (`--cap-add=SYS_PTRACE`) to work properly.

## Scripting

The GUI's Python console (`Ctrl+Shift+P`), plugins and `relic script` all share the same functions:
`here()`, `goto()`, `rename()`, `comment()`, `functions()`, `xrefs_to()`, `decompile()`, `search()`, `patch()` and so on.
The full list is in [docs/scripting.md](docs/scripting.md).

A plugin is just a Python file with a `register(api)` function, placed in `~/.relic/plugins/` (or a directory listed in `RELIC_PLUGINS`):

```python
# ~/.relic/plugins/mark_gets.py
def register(api):
    def run(ns):
        for f in ns["functions"]():
            if "gets(" in ns["decompile"](f):
                ns["comment"](f.addr, "calls gets")
    api.add_action("Mark gets() callers", run, "Ctrl+Alt+G")     # shows up in the Plugins menu

    def deco(an, line):                                           # add comments and colors to listing lines
        if line.mnemonic == "call" and "gets" in line.operands:
            return {"comment": "unbounded read", "color": "#5a1e1e"}
    api.add_line_decorator(deco)
```

If a plugin throws, the GUI keeps going and the error is printed in the Python console.

You can also use it as a library:

```python
from relic.analysis import analyze

an = analyze("./chall")
print(an.checksec())
for v in an.vulns():
    print(v.severity, hex(v.addr), v.message)
```

## Code layout

```
relic/
  loader/      ELF / PE / Mach-O / COFF / core dumps / firmware → a common Binary model
  disasm.py    capstone wrapper
  analysis/    functions & CFGs, xrefs, strings, signatures, compiler identification, checksec, vulns, project files
  decompiler/  lifters → SSA & optimization → structuring → C output (design notes in docs/decompiler-plan.md)
  debugger/    the gdb/MI session
  gui/         PySide6 windows and views
  scripting.py the API shared by the console, plugins and relic script
  __main__.py  CLI
```

## Tests

```sh
.venv/bin/pytest -q
.venv/bin/ruff check .
```

The tests build their samples on the spot with gcc and cross compilers. They go as far as recompiling the decompiler's
output and checking it produces the same values as the original. Tests whose compiler is missing are skipped, and the GUI tests run with `QT_QPA_PLATFORM=offscreen`.

If you hit a bug or some odd-looking pseudocode, I'd be grateful for an issue with the binary attached.

## License

MIT
