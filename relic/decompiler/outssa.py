"""Leave SSA form: replace phi nodes by copies and coalesce variables.

Each phi `d = phi(p1: v1, p2: v2, ...)` gets a fresh temporary `t`: every
predecessor `pi` assigns `t = vi` just before its terminator and the phi
becomes `d = t`. Because `t` is fresh and only read at the top of the phi's
block, this is correct on critical edges and for parallel (swap) phis
without any edge splitting.

The copies are then removed again by coalescing: variables connected by a
copy are merged into one when their live ranges do not interfere (Chaitin
style, with the usual copy exception). What remains is a conventional IR
whose `Var`s are program variables rather than SSA values -- the input the
structurer and the C emitter want.

Merged variables are renamed `Var(name, 0, bits)`. A class that contains a
register's entry value (`rdi_0`) is named after the register, so the IR
interpreter still binds it to the register's value on entry; the other
classes are named `v1`, `v2`, ... in order of first definition.
"""
from __future__ import annotations

import copy

from .ir import (TERMINATORS, Assign, Const, Expr, IRFunction, Phi, Var, map_stmt, stmt_defs, stmt_exprs, transform,
                 walk)


def _vars(e: Expr):
    return (x for x in walk(e) if isinstance(x, Var))


def _uses(s) -> set[Var]:
    return {v for top in stmt_exprs(s) for v in _vars(top)}


class _UF:
    def __init__(self):
        self.parent: dict[Var, Var] = {}

    def find(self, v: Var) -> Var:
        p = self.parent.setdefault(v, v)
        if p != v:
            p = self.parent[v] = self.find(p)
        return p

    def union(self, a: Var, b: Var) -> Var:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra
        return ra


def _prune_dead(fn: IRFunction):
    """Drop phis and call results that no real statement ever reads.

    Plain dead-code elimination counts a phi's sources as uses, so a web of
    phis that only feed each other (registers a loop's calls clobber) stays
    alive. Here liveness starts from the non-phi statements and flows back
    through phis only.
    """
    phis: dict[Var, Assign] = {}
    useful: set[Var] = set()
    for s in fn.stmts():
        if isinstance(s, Assign) and isinstance(s.src, Phi):
            phis[s.dst] = s
        else:
            useful |= _uses(s)
    work = [v for v in useful if v in phis]
    while work:
        for v in _vars(phis[work.pop()].src):
            if v not in useful:
                useful.add(v)
                if v in phis:
                    work.append(v)
    for b in fn.blocks.values():
        kept = []
        for s in b.stmts:
            if isinstance(s, Assign) and isinstance(s.src, Phi) and s.dst not in useful:
                continue
            if hasattr(s, "defs") and not isinstance(s, Assign):
                s.defs = [(r, v) for r, v in s.defs if not isinstance(v, Var) or v in useful]
            kept.append(s)
        b.stmts = kept


def _insert_copies(fn: IRFunction) -> list[Assign]:
    """Replace phis by copies through fresh temporaries; return the new copy statements."""
    copies: list[Assign] = []
    counter = 0
    for b in fn.blocks.values():
        phis = [s for s in b.stmts if isinstance(s, Assign) and isinstance(s.src, Phi)]
        for ph in phis:
            counter += 1
            tmp = Var(f"phi.{counter}", 1, ph.dst.bits)
            for pred, val in dict(ph.src.sources).items():
                pb = fn.blocks.get(pred)
                if pb is None:
                    continue
                cp = Assign(pb.stmts[-1].addr if pb.stmts else pred, tmp, val)
                if pb.stmts and isinstance(pb.stmts[-1], TERMINATORS):
                    pb.stmts.insert(len(pb.stmts) - 1, cp)
                else:
                    pb.stmts.append(cp)
                copies.append(cp)
            ph.src = tmp
            copies.append(ph)
    return copies


def _low_copies(fn: IRFunction):
    """`x = zext64(low32(y))` (a 32-bit value moved between 64-bit registers) where nothing ever
    reads more of x than those 32 bits: the copy `x = y`, which coalescing can then merge (`sock2
    = sock` gone). The bits above are then y's, which nobody looks at."""
    from .ir import Cast
    full: set[Var] = set()          # variables some statement reads more than 32 bits of
    feeds: dict[Var, list[Var]] = {}            # x -> the y it is a copy or phi of

    def visit(e):
        if isinstance(e, Cast) and e.kind == "low" and e.bits <= 32 and isinstance(e.a, Var):
            return                                              # (only its low bits)
        if isinstance(e, Var):
            full.add(e)
            return
        from .ir import children
        for k in children(e):
            visit(k)
    cands, phis = [], []
    for s in fn.stmts():
        if isinstance(s, Assign) and isinstance(s.dst, Var):
            src = s.src
            if isinstance(src, Phi):
                for _, v in src.sources:
                    if isinstance(v, Var):
                        feeds.setdefault(s.dst, []).append(v)
                    elif _low_move(v, s.dst.bits) is not None:
                        phis.append(s)
                    else:
                        visit(v)
                continue
            if isinstance(src, Var):
                feeds.setdefault(s.dst, []).append(src)
                continue
            if _low_move(src, s.dst.bits) is not None:
                cands.append(s)
        for top in stmt_exprs(s):
            visit(top)
    # a variable copied (or phi'd) into one read in full is read in full
    work = list(full)
    while work:
        for y in feeds.get(work.pop(), ()):
            if y not in full:
                full.add(y)
                work.append(y)
    for s in cands:
        if s.dst not in full:
            s.src = s.src.a.a
    for s in phis:
        if s.dst not in full:
            s.src = Phi(tuple((p, _low_move(v, s.dst.bits) or v) for p, v in s.src.sources), s.src.bits)


def _low_move(e, bits: int):
    """y for `zext64(low32(y))` / `sext64(low32(y))` of a variable y as wide as the result."""
    from .ir import Cast
    if isinstance(e, Cast) and e.kind in ("zext", "sext") and e.bits == bits and isinstance(e.a, Cast) and \
            e.a.kind == "low" and e.a.bits == 32 and isinstance(e.a.a, Var) and e.a.a.bits == bits:
        return e.a.a
    return None


def _values(fn: IRFunction) -> dict[Var, Var]:
    """Variables defined once, by a copy of another defined once: the variable whose value they
    hold. Two such variables with the same value do not interfere even where both are live."""
    count: dict[Var, int] = {}
    src: dict[Var, Var] = {}
    for s in fn.stmts():
        for d in stmt_defs(s):
            if isinstance(d, Var):
                count[d] = count.get(d, 0) + 1
        if isinstance(s, Assign) and isinstance(s.dst, Var) and isinstance(s.src, Var):
            src[s.dst] = s.src
    val: dict[Var, Var] = {}

    def value(v: Var, depth: int = 0) -> Var:
        if v in val:
            return val[v]
        r = v
        if count.get(v, 0) == 1 and v in src and depth < 64:
            w = src[v]
            if count.get(w, 0) <= 1:            # (entry values are never defined: also fixed)
                r = value(w, depth + 1)
        val[v] = r
        return r
    for v in count:
        value(v)
    return val


def _interference(fn: IRFunction, only: set | None = None) -> dict[Var, set[Var]]:
    """Variables simultaneously live at some definition point (holding different values).
    `only`: the variables whose interference is wanted (copies may merge only them): pairs of
    others are left out. (Worked on integer ids: a big function's sets are millions of adds, and
    a Var hashes slowly.)"""
    values = _values(fn)
    ids: dict[Var, int] = {}
    var_of: list[Var] = []

    def num(v: Var) -> int:
        k = ids.get(v)
        if k is None:
            k = ids[v] = len(var_of)
            var_of.append(v)
        return k
    uses_of = {}
    defs_of = {}
    for b in fn.blocks.values():
        for s in b.stmts:
            uses_of[id(s)] = {num(v) for v in _uses(s)}
            defs_of[id(s)] = [num(d) for d in stmt_defs(s) if isinstance(d, Var)]
    val = [num(values.get(v, v)) for v in list(var_of)]
    while len(val) < len(var_of):                 # (values first numbered above)
        val.append(num(values.get(var_of[len(val)], var_of[len(val)])))
    want = None if only is None else {ids[v] for v in only if v in ids}
    succs = {a: [s for s in b.succs if s in fn.blocks] for a, b in fn.blocks.items()}
    gen: dict[int, set[int]] = {}
    kill: dict[int, set[int]] = {}
    for a, b in fn.blocks.items():
        g, k = set(), set()
        for s in b.stmts:
            g |= uses_of[id(s)] - k
            k.update(defs_of[id(s)])
        gen[a], kill[a] = g, k
    live_in = {a: set() for a in fn.blocks}
    changed = True
    while changed:
        changed = False
        for a in fn.blocks:
            out = set().union(*(live_in[s] for s in succs[a])) if succs[a] else set()
            new = gen[a] | (out - kill[a])
            if new != live_in[a]:
                live_in[a] = new
                changed = True

    from collections import defaultdict
    graph: dict[int, set[int]] = defaultdict(set)
    for a, b in fn.blocks.items():
        # copies earlier in the block: at a copy `d = x`, the variables a copy of the same value
        # set and nothing changed since hold what d gets (two phi temporaries filled from one
        # value at the end of a block do not interfere)
        same: dict[int, set[int]] = {}
        cur: dict[int, object] = {}
        for s in b.stmts:
            vx = None
            if isinstance(s, Assign) and isinstance(s.src, Var) and s.src in ids:
                vx = val[ids[s.src]]
            elif isinstance(s, Assign) and isinstance(s.src, Const):
                vx = ("const", s.src.value, s.src.bits)      # (the same constant: the same value)
            if vx is not None:
                hold = {v for v, w in cur.items() if w == vx}
                if hold:
                    same[id(s)] = hold
            for d in defs_of[id(s)]:
                cur.pop(d, None)
            if vx is not None:
                for d in defs_of[id(s)]:
                    cur[d] = vx
        live = set().union(*(live_in[s] for s in succs[a])) if succs[a] else set()
        for s in reversed(b.stmts):
            defs = defs_of[id(s)]
            skip = ids.get(s.src) if isinstance(s, Assign) and isinstance(s.src, Var) else None
            hold = same.get(id(s), ())
            for d in defs:
                if want is not None and d not in want:
                    continue
                vd = val[d]
                others = [v for v in (live & want if want is not None else live)
                          if v != d and v != skip and val[v] != vd and v not in hold]
                mine = graph[d]
                mine.update(others)
                for v in others:
                    graph[v].add(d)
                for d2 in defs:
                    if d2 != d and (want is None or d2 in want):
                        mine.add(d2)
                        graph[d2].add(d)
            live.difference_update(defs)
            live |= uses_of[id(s)]
        # values live on entry to the function (entry registers) all coexist
        if a == fn.addr:
            entry_live = live & want if want is not None else live
            for x in entry_live:
                graph[x].update(y for y in entry_live if y != x)
    return {var_of[k]: {var_of[x] for x in v} for k, v in graph.items()}


def out_of_ssa(fn: IRFunction) -> IRFunction:
    """Return a copy of SSA `fn` with phis removed and variables coalesced."""
    fn = copy.deepcopy(fn)
    _prune_dead(fn)
    _low_copies(fn)
    copies = _insert_copies(fn)
    # (only variables a copy connects can merge: interference between them is all that is asked)
    related = {v for cp in copies for v in (cp.dst, cp.src) if isinstance(v, Var)}
    related |= {v for s in fn.stmts() if isinstance(s, Assign) and isinstance(s.dst, Var) and isinstance(s.src, Var)
                for v in (s.dst, s.src)}
    graph = _interference(fn, related)
    uf = _UF()
    members: dict[Var, set[Var]] = {}
    nbrs: dict[Var, set[Var]] = {}

    def cls(v: Var) -> Var:
        r = uf.find(v)
        if r not in members:
            members[r] = {r}
            nbrs[r] = set(graph.get(r, ()))
        return r

    def entry(r: Var) -> str | None:
        names = {m.name for m in members[r] if m.version == 0}
        return names.pop() if len(names) == 1 else ("" if names else None)

    def try_merge(a: Var, b: Var):
        if not (isinstance(a, Var) and isinstance(b, Var)):
            return
        ra, rb = cls(a), cls(b)
        if ra == rb or a.bits != b.bits:
            return
        if nbrs[ra] & members[rb] or nbrs[rb] & members[ra]:
            return
        ea, eb = entry(ra), entry(rb)
        if ea is not None and eb is not None:
            return  # never merge two different entry registers
        r = uf.union(ra, rb)
        other = rb if r == ra else ra
        members[r] |= members.pop(other)
        nbrs[r] |= nbrs.pop(other)

    # phi copies first (they are what out-of-SSA introduced), then copies already in the IR
    for cp in copies:
        try_merge(cp.dst, cp.src)
    for s in list(fn.stmts()):
        if isinstance(s, Assign) and isinstance(s.dst, Var) and isinstance(s.src, Var):
            try_merge(s.dst, s.src)

    # name the classes
    names: dict[Var, Var] = {}
    counter = 0
    order: list[Var] = []
    for s in fn.stmts():
        for top in stmt_exprs(s):
            order += _vars(top)
        order += [d for d in stmt_defs(s) if isinstance(d, Var)]
    for v in order:
        r = cls(v)
        if r in names:
            continue
        e = entry(r)
        if e:
            names[r] = Var(e, 0, r.bits)
        else:
            counter += 1
            names[r] = Var(f"_v{counter}", 0, r.bits)      # (not `v1`: an AArch64 register)

    def rn(e: Expr) -> Expr:
        return transform(e, lambda x: names[cls(x)] if isinstance(x, Var) else x)

    for b in fn.blocks.values():
        kept = []
        for s in b.stmts:
            map_stmt(s, rn)
            if isinstance(s, Assign) and isinstance(s.dst, Var):
                s.dst = names[cls(s.dst)]
                if s.src == s.dst:
                    continue  # coalesced copy
                prev = kept[-1] if kept else None
                if isinstance(s.src, Var) and isinstance(prev, Assign) and prev.dst == s.src and prev.src == s.dst:
                    continue  # `a = b; b = a`: b holds that value already
            elif hasattr(s, "defs"):
                s.defs = [(r, names[cls(v)] if isinstance(v, Var) else v) for r, v in s.defs]
            kept.append(s)
        b.stmts = kept
    _drop_known_constants(fn)
    return fn


def _drop_known_constants(fn: IRFunction):
    """`x = C` where x holds C on every path already (merged copies of one constant: `total = 0`
    before a loop whose entry also set its accumulator to 0)."""
    preds: dict[int, list[int]] = {a: [] for a in fn.blocks}
    for a, b in fn.blocks.items():
        for t in b.succs:
            if t in preds:
                preds[t].append(a)

    def transfer(b, known: dict, drop: list | None = None) -> dict:
        known = dict(known)
        for s in b.stmts:
            if isinstance(s, Assign) and isinstance(s.dst, Var) and isinstance(s.src, Const):
                if known.get(s.dst) == s.src and drop is not None:
                    drop.append(s)
                known[s.dst] = s.src
                continue
            for d in stmt_defs(s):
                if isinstance(d, Var):
                    known.pop(d, None)
        return known
    out: dict[int, dict | None] = {a: None for a in fn.blocks}
    order = list(fn.blocks)

    def entry_of(a):
        if a == fn.addr or not preds[a]:
            return {}
        ins = [out[p] for p in preds[a] if out[p] is not None]
        if not ins:
            return None
        first = ins[0]
        return {k: v for k, v in first.items() if all(o.get(k) == v for o in ins[1:])}
    for _ in range(len(order) + 8):
        changed = False
        for a in order:
            inn = entry_of(a)
            if inn is None:
                continue
            new = transfer(fn.blocks[a], inn)
            if new != out[a]:
                out[a] = new
                changed = True
        if not changed:
            break
    else:
        return                                  # (no fixpoint: leave the code as it is)
    for a in order:
        inn = entry_of(a)
        if inn is None:
            continue
        drop: list = []
        transfer(fn.blocks[a], inn, drop)
        if drop:
            ids = {id(s) for s in drop}
            fn.blocks[a].stmts = [s for s in fn.blocks[a].stmts if id(s) not in ids]


__all__ = ["out_of_ssa"]
