"""Stage 3: stack frame reconstruction.

Works out each function's stack layout from its SSA IR: every stack address
is normalised to a signed offset from the frame base (the stack pointer on
entry, so the return address is at offset 0). Slots are classified as the
return address, saved registers, the stack canary, address-taken buffers or
plain locals, and buffers are sized by the distance to the next slot -- the
overflow-to-canary distance a pwnable needs.

This is analysis only; it does not rewrite the IR. `relic opt` prints the
frame summary alongside the listing.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .arch import ArchInfo
from .ir import (Assign, BinOp, CallStmt, Const, Expr, Intrinsic, IRFunction, Load, Phi, Reg, Return, Store, Var,
                 stmt_exprs, walk)

_CANARY_OFF = 0x28  # glibc thread-pointer offset of the stack guard


def _entry_part(e: Expr):
    """The entry value of a register, whole or its low part (`d8` of `v8`): Var version 0, else None."""
    from .ir import Cast
    if isinstance(e, Cast) and e.kind == "low":
        e = e.a
    return e if isinstance(e, Var) and e.version == 0 else None


def _callee_saved(arch: ArchInfo) -> set[str]:
    if arch.name.startswith("arm64"):
        # x19-x28, frame pointer x29, link register x30; the low halves of v8-v15 (d8-d15)
        return {f"x{k}" for k in range(19, 31)} | {f"v{k}" for k in range(8, 16)}
    if arch.name.startswith("arm"):
        # r4-r11 (r11 = frame pointer), link register; d8-d15 (s16-s31)
        return {f"r{k}" for k in range(4, 12)} | {"lr"} | {f"d{k}" for k in range(8, 16)}
    if arch.name.startswith("riscv"):
        # s0-s11 (s0 = frame pointer), the return address; fs0-fs11
        return {f"s{k}" for k in range(12)} | {"ra"} | {f"fs{k}" for k in range(12)}
    if arch.name.startswith("mips"):
        # s0-s7, fp, ra; f20-f31 (o32) / f24-f31 (n64)
        return {f"s{k}" for k in range(8)} | {"fp", "ra"} | {f"f{k}" for k in range(20 if arch.bits == 32 else 24, 32)}
    if arch.name.startswith("ppc"):
        # r14-r31 (r31 = frame pointer), f14-f31, cr2-cr4, lr (saved by the prologue)
        return {f"r{k}" for k in range(14, 32)} | {f"f{k}" for k in range(14, 32)} | {"lr"} | \
            {f"cr{n}_{b}" for n in (2, 3, 4) for b in ("lt", "gt", "eq", "so")}
    if arch.name == "x64-win":
        return {"rbp", "rbx", "rsi", "rdi", "r12", "r13", "r14", "r15", *(f"xmm{k}" for k in range(6, 16))}
    if arch.bits == 64:
        return {"rbp", "rbx", "r12", "r13", "r14", "r15"}
    return {"ebp", "ebx", "esi", "edi"}


@dataclass
class Slot:
    offset: int           # signed offset from the entry stack pointer
    size: int = 0         # bytes until the next slot (span of this slot)
    width: int = 0        # widest access seen, in bytes
    taken: bool = False   # its address escaped (passed by pointer)
    kind: str = "local"   # retaddr | saved | canary | buffer | local
    saved_reg: str = ""

    def name(self) -> str:
        if self.kind == "retaddr":
            return "retaddr"
        if self.kind == "saved":
            return f"saved_{self.saved_reg}" if self.saved_reg else "saved"
        if self.kind == "canary":
            return "canary"
        # above the return address: the caller's argument area (stack parameters, Win64 home
        # slots). A distinct prefix keeps +8 and -8 from sharing the name `var_8`
        if self.offset > 0 or self.offset == 0 and self.kind != "retaddr":
            return f"arg_{self.offset:x}"
        tag = "buf" if self.kind == "buffer" else "var"
        return f"{tag}_{abs(self.offset):x}"


@dataclass
class Frame:
    arch: ArchInfo
    spoff: dict[Var, int] = field(default_factory=dict)   # sp-derived var -> offset from entry sp
    slots: dict[int, Slot] = field(default_factory=dict)
    canary: int | None = None
    realigned: bool = False   # `and esp, -16` seen: offsets below it are approximate
    guards: frozenset = frozenset()   # addresses that hold the stack-protector value

    def offset_of(self, e: Expr) -> int | None:
        """Signed frame offset if `e` is a stack address, else None."""
        if isinstance(e, Var):
            return self.spoff.get(e)
        if isinstance(e, BinOp) and e.op == "&" and isinstance(e.b, Const) and e.b.signed < 0 \
                and (-e.b.signed) & (-e.b.signed - 1) == 0:
            # stack realignment (`and esp, -16`, 32-bit main): the padding it adds is unknown
            # (0..15 bytes); count it as none so the frame stays analysable
            base = self.offset_of(e.a)
            if base is not None:
                self.realigned = True
            return base
        if isinstance(e, BinOp) and e.op in ("+", "-"):
            if isinstance(e.b, Const):
                base = self.offset_of(e.a)
                if base is not None:
                    return base + (e.b.signed if e.op == "+" else -e.b.signed)
            if e.op == "+" and isinstance(e.a, Const):
                base = self.offset_of(e.b)
                if base is not None:
                    return base + e.a.signed
        return None

    def name_at(self, off: int) -> str | None:
        s = self.slots.get(off)
        return s.name() if s else None

    def locals(self) -> list[Slot]:
        """Slots below the saved registers, lowest address first (what a listing shows)."""
        return [s for _, s in sorted(self.slots.items()) if s.kind in ("local", "buffer", "canary")]

    def buffers(self) -> list[Slot]:
        return [s for s in self.locals() if s.kind == "buffer"]


def _is_canary(e: Expr, guards=frozenset(), defs=None, depth: int = 3) -> bool:
    """The stack-protector value: x86 reads it at fs/gs:[0x28 / 0x14] (fs_base starts as a Reg
    and becomes a Var in SSA), other targets from the global `__stack_chk_guard` (`guards` are
    its address and GOT slots) -- also through a few SSA definitions (`defs`), for a guard
    address kept in a callee-saved register across the function (MIPS PIC)."""
    for n in walk(e):
        if (isinstance(n, (Reg, Var)) and n.name in ("fs_base", "gs_base", "tp_base")) or \
                (isinstance(n, Const) and n.value in guards):
            return True
        if defs and depth and isinstance(n, Var) and n in defs and _is_canary(defs[n], guards, defs, depth - 1):
            return True
    return False


def _build_spoff(fn: IRFunction, arch: ArchInfo) -> dict[Var, int]:
    return build_frame(fn, arch).spoff


def build_frame(fn: IRFunction, arch: ArchInfo) -> Frame:
    """A frame with every stack-pointer-derived variable's offset (no slots yet)."""
    entry: dict[Var, int] = {}
    for s in fn.stmts():
        for top in stmt_exprs(s):
            for x in walk(top):
                if isinstance(x, Var) and x.name == arch.sp and x.version == 0:
                    entry[x] = 0
    phis = [s for s in fn.stmts() if isinstance(s, Assign) and isinstance(s.dst, Var) and isinstance(s.src, Phi)]
    banned: set[Var] = set()
    while True:
        spoff = dict(entry)
        frame = Frame(arch, spoff)
        changed = True
        while changed:
            changed = False
            for s in fn.stmts():
                if isinstance(s, Assign) and isinstance(s.dst, Var) and s.dst not in spoff and s.dst not in banned:
                    if isinstance(s.src, Phi):
                        # the stack pointer merged at a join (loop header): balanced paths agree.
                        # Optimistic -- a source still unknown (computed from this phi around the
                        # loop) is assumed to agree with the known ones; checked below
                        offs = {frame.offset_of(v) for _, v in s.src.sources} - {None}
                        off = offs.pop() if len(offs) == 1 else None
                    else:
                        off = frame.offset_of(s.src)
                    if off is not None:
                        spoff[s.dst] = off
                        changed = True
        # a pointer walking a stack buffer (`ldrb r1, [r0, #1]!` in a loop) is a phi whose
        # sources disagree once all are known: not a fixed stack address
        bad = {s.dst for s in phis if s.dst in spoff and
               any(frame.offset_of(v) not in (None, spoff[s.dst]) for _, v in s.src.sources)}
        if not bad:
            return frame
        banned |= bad


def _frame_bookkeeping(frame: Frame, value: Expr) -> bool:
    """The return address, or a pointer into the caller's frame (the incoming stack pointer)."""
    if isinstance(value, Load) and frame.offset_of(value.addr) == 0:
        return True
    off = frame.offset_of(value)
    return off is not None and off > 0


def analyze_frame(fn: IRFunction, arch: ArchInfo, guards=frozenset()) -> Frame:
    frame = build_frame(fn, arch)
    frame.guards = frozenset(guards)
    realign_entry = frame.realigned
    saved = _callee_saved(arch)
    defs = {s.dst: s.src for s in fn.stmts() if isinstance(s, Assign) and isinstance(s.dst, Var)}

    def slot(off: int) -> Slot:
        return frame.slots.setdefault(off, Slot(off))

    from .aggabi import STRUCT_COPY
    from .calls import RESULT_AT, STRUCT_RET
    extents: dict[int, int] = {}            # a struct passed by value from the stack: its size
    kinds: dict[int, set] = {}              # ... and which structs (several: a reused place)

    if arch.name.startswith(("x64", "x86")):
        # the return address `call` pushed; elsewhere it stays in a register (lr / ra) and the
        # entry stack pointer is the caller's frame (MIPS o32: the argument home slots)
        frame.slots[0] = Slot(0, size=arch.bits // 8, width=arch.bits // 8, kind="retaddr")
    # ARM `push {r3, r4, lr}`: an argument register pushed along with the link register only
    # keeps the stack 8-byte aligned
    lr_push = {s.addr for s in fn.stmts() if isinstance(s, Store) and isinstance(s.src, Var)
               and s.src.version == 0 and s.src.name == "lr"} if arch.name.startswith("arm-aapcs") else set()

    for s in fn.stmts():
        # dereferences: Load / Store addresses are real accesses (not address-taken)
        for top in stmt_exprs(s):
            for x in walk(top):
                if isinstance(x, Load):
                    off = frame.offset_of(x.addr)
                    if off is not None:
                        slot(off).width = max(slot(off).width, x.bits // 8)
        if isinstance(s, Store):
            off = frame.offset_of(s.dst)
            if off is not None:
                sl = slot(off)
                sl.width = max(sl.width, s.bits // 8)
                if _is_canary(s.src, frame.guards, defs):
                    sl.kind, frame.canary = "canary", off
                elif isinstance(_entry_part(s.src), Var) and sl.kind == "local" and (
                        _entry_part(s.src).name in saved or s.addr in lr_push):
                    sl.kind, sl.saved_reg = "saved", _entry_part(s.src).name
                elif realign_entry and sl.kind == "local" and _frame_bookkeeping(frame, s.src):
                    # realigning prologue: keeps a copy of the return address and of the
                    # incoming stack pointer (`push [ecx-4]`, `push ecx`)
                    sl.kind, sl.saved_reg = "saved", "frame"
        # escaping addresses: call arguments, stored pointers, returned pointers
        escaped: list[Expr] = []
        if isinstance(s, CallStmt):
            escaped += list(s.call.args)
        elif isinstance(s, Store):
            escaped.append(s.src)
        elif isinstance(s, Return) and s.value is not None:
            escaped.append(s.value)
        elif isinstance(s, Assign) and s.dst not in frame.spoff:
            escaped.append(s.src)
        for e in escaped:
            if isinstance(e, Intrinsic) and e.name.startswith(STRUCT_RET) and e.args:
                # where a callee writes the struct it returns (aggabi): when that is not where a
                # slot starts (gcc's `&var_98 + 4`), the bytes there are one object with the slot
                # it starts in
                off = frame.offset_of(e.args[0])
                if off is not None:
                    size, _, sname = e.name[len(STRUCT_RET):].partition(":")
                    sl = slot(off)
                    sl.taken = True
                    if any(o < off < o + x.width for o, x in frame.slots.items() if x.kind == "local"):
                        sl.width = max(sl.width, int(size))
                    # (a place reused for structs of several types: one buffer, see below)
                    extents[off] = max(extents.get(off, 0), int(size))
                    kinds.setdefault(off, set()).add(STRUCT_COPY + sname)
                continue
            if isinstance(e, Intrinsic) and e.name.startswith(RESULT_AT) and e.args:
                # where a callee writes its struct result (AArch64 x8): that many bytes, one object
                off = frame.offset_of(e.args[0])
                if off is not None:
                    slot(off).taken = True
                    extents[off] = max(extents.get(off, 0), int(e.name[len(RESULT_AT):]))
                    kinds.setdefault(off, set()).update({e.name, "(untyped)"})
                continue
            if isinstance(e, Intrinsic) and e.name.startswith(STRUCT_COPY) and e.args:
                # a struct passed by value from here (aggabi): its whole size is one object
                off = frame.offset_of(e.args[0])
                if off is not None:
                    slot(off).taken = True
                    extents[off] = max(extents.get(off, 0), e.bits // 8)
                    kinds.setdefault(off, set()).add(e.name)
                continue
            off = frame.offset_of(e)
            if off is not None:
                slot(off).taken = True

    # a place the compiler reuses for structs of different types, each passed by value from there:
    # the slots inside are parts of one buffer (with one type, the C writer shows that struct and
    # its fields instead)
    for off, size in extents.items():
        if len(kinds.get(off, ())) < 2 or off not in frame.slots:
            continue
        end = off + size
        while True:             # (a struct passed from a slot taken in: its bytes belong here too)
            inner = [o for o in frame.slots if off < o < end and frame.slots[o].kind == "local"]
            if not inner:
                break
            for o in inner:
                end = max(end, o + extents.get(o, 0))
                del frame.slots[o]
        sl = frame.slots.get(off)
        if sl is not None and sl.kind == "local":
            sl.width = max(sl.width, 1)
            if end - off > size:            # (wider than any struct put there: one byte buffer)
                sl.width, sl.taken, sl.kind = end - off, True, "buffer"

    # `buf[1]` read directly (an inlined loop over a char buffer, peeled): a byte slot that is
    # only loaded, right after an address-taken byte buffer, is part of that buffer
    stored = {frame.offset_of(s.dst) for s in fn.stmts() if isinstance(s, Store)}
    buf = None
    for off in sorted(frame.slots):
        sl = frame.slots[off]
        if buf is not None and sl.kind == "local" and not sl.taken and sl.width == 1 and off not in stored \
                and off - buf.offset < 16:
            del frame.slots[off]
            continue
        buf = sl if sl.kind == "local" and sl.taken and sl.width <= 1 else None
    # the high word of a double slot read on its own (RV32 copies a double through two core
    # registers), part of a slot read on its own (a struct's two ints stored as one word, a
    # register spilled whole and read back a byte at a time): part of that slot, not a variable
    # overlapping it
    wide = None
    for off in sorted(frame.slots):
        sl = frame.slots[off]
        if wide is not None and sl.kind == "local" and off < wide.offset + wide.width and \
                off + sl.width <= wide.offset + wide.width:
            del frame.slots[off]
            continue
        if wide is not None and sl.kind == "local" and off < wide.offset + wide.width and sl.width >= 2:
            # a word written across the end of another (gcc fills a `struct { float x, y, z; }`
            # with two overlapping 8-byte stores): one object, its bytes -- two variables would
            # lose what each write puts in the other
            wide.width = off + sl.width - wide.offset
            wide.taken, wide.kind = True, "buffer"
            del frame.slots[off]
            continue
        wide = sl if sl.kind == "local" and sl.width >= 2 or sl is wide else None
    # a local whose address is taken, then the locals right after it that are only ever written
    # (an array filled a word at a time and handed to a call): one object -- nothing else reads them
    # (a struct by value or a struct result's place (aggabi) is typed as that struct already)
    loaded, structs = set(), set()
    for st in fn.stmts():
        for top in stmt_exprs(st):
            for x in walk(top):
                if isinstance(x, Load):
                    off = frame.offset_of(x.addr)
                    if off is not None:
                        loaded.add(off)
                elif isinstance(x, Intrinsic) and x.name.startswith(("struct", "resultat:")) and x.args:
                    off = frame.offset_of(x.args[0])
                    if off is not None:
                        structs.add(off)
    for off in sorted(frame.slots):
        sl = frame.slots.get(off)
        if sl is None or sl.kind not in ("local", "buffer") or not sl.taken or off in structs:
            continue
        end = off + max(sl.width, 1)
        while True:
            nxt = frame.slots.get(end)
            if nxt is None or nxt.kind != "local" or nxt.taken or end in loaded or nxt.width < 1:
                break
            del frame.slots[end]
            end += nxt.width
        if end > off + max(sl.width, 1):
            sl.width = end - off
    # size each slot by the distance to the next slot above it; classify leftovers
    offs = sorted(frame.slots)
    for i, off in enumerate(offs):
        sl = frame.slots[off]
        sl.size = (offs[i + 1] - off) if i + 1 < len(offs) else sl.width
        # an address-taken slot larger than a single scalar access (or accessed as bytes)
        # is a buffer; a taken 4/8-byte scalar (e.g. &choice for scanf("%d", ...)) is not
        if sl.kind == "local" and sl.taken and (sl.size > sl.width or sl.width <= 1):
            sl.kind = "buffer"
    return frame


__all__ = ["Frame", "Slot", "analyze_frame"]
