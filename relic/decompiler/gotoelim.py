"""Goto elimination: the gotos structuring left, turned into structured code with flags.

The structurer (structure.py) emits a `goto` wherever an edge fits no structured pattern --
mostly a jump into the middle of another `if` or loop (a shared tail, a state machine). This
pass removes them afterwards with the transformations of Erosa and Hendren ("Taming control
flow", 1994), on the structured tree:

- **outward**: a goto inside an `if` branch, loop or switch case whose label is outside it
  becomes `goto_L = c; if (!goto_L) { rest }` (in a loop or case: `if (goto_L) break;`), and
  `if (goto_L) goto L` right after that construct;
- **inward**: a goto just before a construct that holds its label skips what lies between
  (`if (!goto_L) { ... }`) and enters the construct with its test extended (`goto_L || c` for
  the branch or loop that holds the label, the switch index forced to the label's case), with
  `if (goto_L) goto L` first in there;
- **backward**: a goto after a construct that holds its label wraps the statements from that
  construct to the goto in `do { ... goto_L = c; } while (goto_L);` (a `break` / `continue`
  inside them that belonged to an enclosing loop leaves through flags of its own), and enters
  it from the top;
- **siblings**: `if (c) goto L; A; L:` is `if (!c) { A } L:`, and `L: A; if (c) goto L;` is
  `do { A } while (c);`.

One flag per label, `goto_<label>`, 1 only between the jump and the label (it is cleared right
before the label). The flags are plain `int`s initialised to 0, declared by the C writer.
"""
from __future__ import annotations

from .ir import BinOp, Const, Ite, UnOp, Var
from .structure import Block, Case, If, Jump1, Loop, Ret, Seq, SetFlag, Switch

MAX_STEPS = 20000          # moves per function (a guard: each goto takes a few dozen at most)


def flag(name: str) -> Var:
    return Var(name, 0, 1)


def _not(c):
    if isinstance(c, UnOp) and c.op == "!":
        return c.a
    if isinstance(c, Const):
        return Const(0 if c.value else 1, 1)
    return UnOp("!", c, 1)


def _goto_cond(it):
    """The condition of a goto statement (a bare `goto L`, or `if (c) goto L`), and its target;
    None when `it` is not one."""
    if isinstance(it, Jump1) and it.kind == "goto":
        return Const(1, 1), it.addr
    if isinstance(it, If) and it.els is None and isinstance(it.then, Seq) and len(it.then.items) == 1:
        j = it.then.items[0]
        if isinstance(j, Jump1) and j.kind == "goto":
            return it.cond, j.addr
    return None


def _clone(node):
    """A copy of the tree's nodes (statements and expressions shared: the pass only rebuilds
    nodes and replaces their conditions, never changes those)."""
    import copy
    if isinstance(node, Seq):
        return Seq([_clone(it) for it in node.items], node.end)
    if isinstance(node, If):
        return If(node.addr, node.cond, _clone(node.then), _clone(node.els) if node.els is not None else None)
    if isinstance(node, Loop):
        return Loop(node.kind, node.cond, _clone(node.body), node.header)
    if isinstance(node, Switch):
        return Switch(node.addr, node.expr, [Case(c.addr, list(c.values), c.default, _clone(c.body))
                                             for c in node.cases])
    return copy.copy(node)          # (Block, Jump1, Ret, SetFlag: a copy keeps a goto's tag)


def _jump(g) -> Jump1:
    """The `goto` of a goto statement (bare, or the only statement of an `if`)."""
    return g if isinstance(g, Jump1) else g.then.items[0]


def _cgoto(cond, target, addr=0):
    if isinstance(cond, Const) and cond.value:
        return Jump1("goto", target)
    return If(addr, cond, Seq([Jump1("goto", target)]))


# ------------------------------------------------------------------ the tree
def _seq(node):
    """`node` as a sequence: nested sequences spliced in (their items are the statements)."""
    if node is None:
        return Seq([])
    if not isinstance(node, Seq):
        node = Seq([node])
    items = []
    for it in node.items:
        if isinstance(it, Seq):
            items += _seq(it).items
        else:
            items.append(it)
    node.items = items
    return node


def _normalize(node):
    """Every branch, loop body and case body a flat Seq (in place)."""
    if isinstance(node, Seq):
        _seq(node)
        for it in node.items:
            _normalize(it)
    elif isinstance(node, If):
        node.then = _seq(node.then)
        _normalize(node.then)
        if node.els is not None:
            node.els = _seq(node.els)
            _normalize(node.els)
    elif isinstance(node, Loop):
        node.body = _seq(node.body)
        _normalize(node.body)
    elif isinstance(node, Switch):
        for c in node.cases:
            c.body = _seq(c.body)
            _normalize(c.body)


def _children(node):
    """(Seq, how it hangs off `node`) for each sequence directly inside a compound statement."""
    if isinstance(node, If):
        out = [(node.then, "then")]
        if node.els is not None:
            out.append((node.els, "els"))
        return out
    if isinstance(node, Loop):
        return [(node.body, "body")]
    if isinstance(node, Switch):
        return [(c.body, c) for c in node.cases]
    return []


def _find(root: Seq, pred):
    """The way down to the first statement `pred` accepts: [(seq, index), ...] from the root,
    each step's statement holding the next sequence, and the compound / branch between."""
    def go(seq, path):
        for k, it in enumerate(seq.items):
            here = path + [(seq, k)]
            if pred(it):
                return here
            for sub, _how in _children(it):
                r = go(sub, here)
                if r is not None:
                    return r
        return None
    return go(root, [])


def _label_pred(target):
    def pred(it):
        if isinstance(it, Block) and not it.copy and it.addr == target:
            return True
        return isinstance(it, Loop) and it.kind == "while" and it.header == target
    return pred


def _branch_of(compound, seq):
    """Which part of `compound` the sequence `seq` is."""
    for sub, how in _children(compound):
        if sub is seq:
            return how
    raise AssertionError("not a child")


def _labels(root) -> set[int]:
    out = set()

    def go(node):
        if isinstance(node, Seq):
            for it in node.items:
                go(it)
        elif isinstance(node, Block) and not node.copy:
            out.add(node.addr)
        elif isinstance(node, Loop):
            if node.kind == "while" and node.header is not None:
                out.add(node.header)
            go(node.body)
        elif isinstance(node, If):
            go(node.then)
            go(node.els)
        elif isinstance(node, Switch):
            for c in node.cases:
                go(c.body)
    go(root)
    return out


def _gotos(root) -> list:
    out = []

    def go(node):
        if isinstance(node, Seq):
            for it in node.items:
                g = _goto_cond(it)
                if g is not None:
                    out.append(it)
                else:
                    go(it)
        elif isinstance(node, If):
            go(node.then)
            go(node.els)
        elif isinstance(node, Loop):
            go(node.body)
        elif isinstance(node, Switch):
            for c in node.cases:
                go(c.body)
    go(root)
    return out


def _has_label(node, labels) -> bool:
    if isinstance(node, Seq):
        return any(_has_label(it, labels) for it in node.items)
    if isinstance(node, Block):
        return not node.copy and node.addr in labels
    if isinstance(node, Loop):
        return node.header in labels or _has_label(node.body, labels)
    if isinstance(node, If):
        return _has_label(node.then, labels) or _has_label(node.els, labels)
    if isinstance(node, Switch):
        return any(_has_label(c.body, labels) for c in node.cases)
    return False


# ------------------------------------------------------------------ the pass
class GotoEliminator:
    def __init__(self, root: Seq, targets):
        self.root = root
        self.targets = set(targets)             # labels gotos jump to
        self.flags: list[str] = []
        self.used: set[int] = set()             # labels a flag now leads to
        self.n_esc = 0

    def flag_of(self, target: int) -> Var:
        name = f"goto_{target:x}"
        if name not in self.flags:
            self.flags.append(name)
        self.used.add(target)
        return flag(name)

    def run(self, per_goto: int | None = None) -> bool:
        """Remove every goto it can; whether all are gone. `per_goto`: a goto whose removal
        would leave the code nested more than this many levels deeper than it was stays."""
        _normalize(self.root)
        start = depth(self.root)
        steps = 0
        stuck: set[int] = set()
        tag = 0
        while True:
            pending = [g for g in _gotos(self.root) if id(g) not in stuck]
            if not pending:
                break
            g = pending[0]
            saved = None
            if per_goto is not None:
                tag += 1
                _jump(g).tag = tag
                saved = (_clone(self.root).items, list(self.flags), set(self.used), self.n_esc,
                         depth(self.root))
            ok = True
            while g is not None:
                steps += 1
                if steps > MAX_STEPS:
                    return False
                nxt = self.step(g)
                if nxt is False:
                    ok = False
                    break
                g = nxt
            if saved is not None and (not ok or depth(self.root) > start + per_goto and
                                      depth(self.root) > saved[4]):
                # too deep for this one: the tree as it was, the goto kept
                self.root.items, self.flags, self.used, self.n_esc = saved[0], saved[1], saved[2], saved[3]
                kept = next((x for x in _gotos(self.root) if getattr(_jump(x), "tag", None) == tag), None)
                if kept is not None:
                    stuck.add(id(kept))
            elif not ok:
                stuck.add(id(g))
        for target in self.used:                # cleared right where the jump lands
            path = _find(self.root, _label_pred(target))
            if path is not None:
                seq, k = path[-1]
                seq.items.insert(k, SetFlag(f"goto_{target:x}", Const(0, 1)))
        return not stuck

    def step(self, g):
        """Move goto `g` one step; the goto statement to move next (None: it is gone; False: it
        cannot be moved)."""
        cond, target = _goto_cond(g)
        gpath = _find(self.root, lambda it: it is g)
        lpath = _find(self.root, _label_pred(target))
        if gpath is None or lpath is None:
            return False
        # the deepest sequence both are in
        d = 0
        while d < len(gpath) and d < len(lpath) and gpath[d][0] is lpath[d][0] and gpath[d][1] == lpath[d][1]:
            d += 1
        if not (d < len(gpath) and d < len(lpath) and gpath[d][0] is lpath[d][0]):
            # in different branches / cases of one statement: out of it first
            return self.outward(g, cond, target, gpath) if len(gpath) > d and len(gpath) > 1 else False
        seq = gpath[d][0]
        gi, li = gpath[d][1], lpath[d][1]
        if len(gpath) > d + 1:
            return self.outward(g, cond, target, gpath)
        if len(lpath) == d + 1:                 # the label is in the same sequence
            return self.sibling(seq, gi, li, cond, target)
        if li > gi:
            return self.inward(seq, gi, li, cond, target, lpath[d + 1][0])
        return self.backward(seq, gi, li, cond, target)

    # -- the moves ------------------------------------------------------------
    def outward(self, g, cond, target, gpath):
        """Out of the compound statement holding the goto."""
        seq, k = gpath[-1]
        outer, ok = gpath[-2]
        compound = outer.items[ok]
        f = self.flag_of(target)
        rest = seq.items[k + 1:]
        head = seq.items[:k] + ([] if cond == f else [SetFlag(f.name, cond)])
        if isinstance(compound, If):
            seq.items = head + ([If(0, _not(f), Seq(rest))] if rest else [])
        elif isinstance(compound, (Loop, Switch)):
            seq.items = head + [If(0, f, Seq([Jump1("break")]))] + rest
        else:
            return False
        new = _cgoto(f, target)
        outer.items.insert(ok + 1, new)
        return new

    def sibling(self, seq, gi, li, cond, target):
        if li > gi:                             # forward: skip what lies between
            between = seq.items[gi + 1:li]
            if isinstance(cond, Const) and cond.value and not _has_label(Seq(between), self.targets):
                seq.items[gi:li] = []           # (unreachable: nothing jumps in there)
            else:
                seq.items[gi:li] = [If(0, _not(cond), Seq(between))] if between else []
            return None
        # backward: a loop around the label's statement up to the goto
        body = seq.items[li:gi]
        kind = "inf" if isinstance(cond, Const) and cond.value else "dowhile"
        loop = Loop(kind, None if kind == "inf" else cond, Seq(body))
        seq.items[li:gi + 1] = self.escapes(loop)
        return None

    def inward(self, seq, gi, li, cond, target, into):
        """Into the compound statement after the goto that holds the label."""
        f = self.flag_of(target)
        compound = seq.items[li]
        between = seq.items[gi + 1:li]
        head = [] if cond == f else [SetFlag(f.name, cond)]
        seq.items[gi:li] = head + ([If(0, _not(f), Seq(between))] if between else [])
        how = _branch_of(compound, into)
        new = _cgoto(f, target)
        if isinstance(compound, If):
            compound.cond = BinOp("||", f, compound.cond, 1) if how == "then" else \
                BinOp("&&", _not(f), compound.cond, 1)
        elif isinstance(compound, Loop):
            if compound.kind == "while":
                compound.cond = BinOp("||", f, compound.cond, 1)
        elif isinstance(compound, Switch):
            v = self.case_value(compound, how)
            if v is None:
                return False
            compound.expr = Ite(f, Const(v, compound.expr.bits), compound.expr, compound.expr.bits)
        else:
            return False
        into.items.insert(0, new)
        return new

    def case_value(self, sw: Switch, case: Case):
        if case.values:
            return case.values[0]
        if not case.default or any(not c.values and not c.default for c in sw.cases):
            return None
        vals = [v for c in sw.cases for v in c.values]
        return max(vals) + 1 if vals else 0

    def backward(self, seq, gi, li, cond, target):
        """The label is in a compound statement before the goto: a loop from there to the goto,
        entered again from its top while the flag is set."""
        f = self.flag_of(target)
        body = seq.items[li:gi] + ([] if cond == f else [SetFlag(f.name, cond)])
        loop = Loop("dowhile", f, Seq(body))
        new = _cgoto(f, target)
        loop.body.items.insert(0, new)
        seq.items[li:gi + 1] = self.escapes(loop)
        return new

    def escapes(self, loop: Loop) -> list:
        """A new loop around statements that may `break` / `continue` an enclosing loop (or
        `break` a switch): those leave the new loop through flags and do it again after it."""
        brk = cont = None

        def fix(node, in_loop: bool, in_switch: bool) -> set[str]:
            """Rewrite the escaping jumps in `node`; the flags it set (a `switch` holding one is
            left by a `break` of its own after it, up to the new loop)."""
            nonlocal brk, cont
            got: set[str] = set()
            if isinstance(node, Seq):
                k = 0
                while k < len(node.items):
                    it = node.items[k]
                    if isinstance(it, Jump1) and it.kind == "break" and not in_loop and not in_switch or \
                            isinstance(it, Jump1) and it.kind == "continue" and not in_loop:
                        if it.kind == "break":
                            if brk is None:
                                self.n_esc += 1
                                brk = f"break_{self.n_esc}"
                            name = brk
                        else:
                            if cont is None:
                                self.n_esc += 1
                                cont = f"continue_{self.n_esc}"
                            name = cont
                        node.items[k:k + 1] = [SetFlag(name, Const(1, 1)), Jump1("break")]
                        got.add(name)
                        k += 2
                        continue
                    sub = fix(it, in_loop, in_switch)
                    got |= sub
                    if isinstance(it, Switch) and sub:
                        # out of the switch too, by the flags its cases set
                        exits = [If(0, flag(n), Seq([Jump1("break")])) for n in sorted(sub)]
                        node.items[k + 1:k + 1] = exits
                        k += len(exits)
                    k += 1
            elif isinstance(node, If):
                got |= fix(node.then, in_loop, in_switch)
                if node.els is not None:
                    got |= fix(node.els, in_loop, in_switch)
            elif isinstance(node, Loop):
                got |= fix(node.body, True, in_switch)
            elif isinstance(node, Switch):
                for c in node.cases:
                    got |= fix(c.body, in_loop, True)
            return got
        fix(loop.body, False, False)
        out = [loop]
        for name, kind in ((brk, "break"), (cont, "continue")):
            if name is not None:
                self.flags.append(name)
                out = [SetFlag(name, Const(0, 1))] + out + [If(0, flag(name), Seq([Jump1(kind)]))]
        return out


# ------------------------------------------------------------------ tidying up
def _flag_value(c, known: dict):
    """`c` with the flags whose values are known put in: True / False, or the condition left."""
    if isinstance(c, Var) and c.name in known:
        return bool(known[c.name])
    if isinstance(c, Const) and c.bits == 1:
        return bool(c.value)
    if isinstance(c, UnOp) and c.op == "!":
        v = _flag_value(c.a, known)
        return (not v) if isinstance(v, bool) else _not(v)
    if isinstance(c, BinOp) and c.op in ("||", "&&"):
        a, b = _flag_value(c.a, known), _flag_value(c.b, known)
        absorbing, neutral = (True, False) if c.op == "||" else (False, True)
        if a is absorbing:
            return absorbing            # (b is not evaluated: as C does)
        if a is neutral:
            return b
        if b is neutral:
            return a
        if isinstance(b, bool):
            b = Const(int(b), 1)
        return c if a is c.a and b is c.b else BinOp(c.op, a, b, 1)
    return c


def _sets(node, out: set):
    """The flags `node` may set."""
    if isinstance(node, SetFlag):
        out.add(node.name)
    elif isinstance(node, Seq):
        for it in node.items:
            _sets(it, out)
    elif isinstance(node, If):
        _sets(node.then, out)
        _sets(node.els, out)
    elif isinstance(node, Loop):
        _sets(node.body, out)
    elif isinstance(node, Switch):
        for c in node.cases:
            _sets(c.body, out)
    return out


def _exits(it) -> bool:
    return isinstance(it, (Ret, Jump1))


def tidy(node, keep: set, known: dict | None = None):
    """Fold the flags whose values are known in straight-line code (`goto_L = 1;` then
    `if (!goto_L) { ... }`), and drop what follows a `break` / `continue` / `return` in a
    sequence -- unless a goto left (`keep`) lands in it."""
    known = dict(known or {})
    if isinstance(node, Seq):
        out = []
        for it in node.items:
            if isinstance(it, If):
                v = _flag_value(it.cond, known)
                if v is True or v is False:
                    side = it.then if v else it.els
                    if not v and _has_label(it.then, keep) or v and it.els is not None and _has_label(it.els, keep):
                        it.cond = Const(1 if v else 0, 1)
                    else:
                        if side is not None:
                            side = tidy(side, keep, known)
                            out += side.items
                            for n in _sets(side, set()):
                                known.pop(n, None)
                            if any(_exits(x) for x in side.items):
                                known = {}
                        continue
                else:
                    it.cond = v
            if isinstance(it, SetFlag):
                v = _flag_value(it.value, known)
                if isinstance(v, bool):
                    it.value, known[it.name] = Const(int(v), 1), int(v)
                else:
                    known.pop(it.name, None)
                out.append(it)
                continue
            if isinstance(it, If):
                it.then = tidy(it.then, keep, known)
                if it.els is not None:
                    it.els = tidy(it.els, keep, known)
            elif isinstance(it, Loop):
                it.body = tidy(it.body, keep, None)
            elif isinstance(it, Switch):
                for c in it.cases:
                    c.body = tidy(c.body, keep, None)
            for n in _sets(it, set()):
                known.pop(n, None)
            out.append(it)
            if _exits(it):
                # (the rest cannot run unless something jumps into it)
                rest = node.items[node.items.index(it) + 1:] if it in node.items else []
                if not any(_has_label(x, keep) for x in rest):
                    break
        node.items = out
        return node
    return node


MAX_DEEPER = 6      # levels goto removal may nest a function deeper (a goto past that stays)


def depth(node) -> int:
    """How deeply statements nest in `node`."""
    if isinstance(node, Seq):
        return max((depth(it) for it in node.items), default=0)
    if isinstance(node, If):
        return 1 + max(depth(node.then), depth(node.els) if node.els is not None else 0)
    if isinstance(node, Loop):
        return 1 + depth(node.body)
    if isinstance(node, Switch):
        return 1 + max((depth(c.body) for c in node.cases), default=0)
    return 0


def eliminate_gotos(tree, gotos, max_deeper: int | None = MAX_DEEPER) -> tuple[object, set[int], list[str]]:
    """The tree without its gotos (where they can be moved: a switch whose cases are not all
    known keeps the one into it), the goto targets left, and the flags introduced. A goto whose
    removal would nest the function more than `max_deeper` levels deeper than it was stays (a state
    machine such as gnulib's quotearg reads better with a few gotos than with a dozen loops
    around it; None: every goto goes)."""
    if not gotos:
        return tree, set(gotos), []
    root = tree if isinstance(tree, Seq) else Seq([tree])
    ge = GotoEliminator(root, gotos)
    ge.run(per_goto=max_deeper)
    left = {t for g in _gotos(root) for t in [_goto_cond(g)[1]]}
    tidy(root, left)
    used = _used_flags(root)
    _drop_sets(root, set(ge.flags) - used)
    return root, left, [f for f in dict.fromkeys(ge.flags) if f in used]


def _drop_sets(node, unused: set[str]):
    """Assignments to flags no condition reads: gone."""
    if not unused:
        return
    if isinstance(node, Seq):
        node.items = [it for it in node.items if not (isinstance(it, SetFlag) and it.name in unused)]
        for it in node.items:
            _drop_sets(it, unused)
    elif isinstance(node, If):
        _drop_sets(node.then, unused)
        _drop_sets(node.els, unused)
    elif isinstance(node, Loop):
        _drop_sets(node.body, unused)
    elif isinstance(node, Switch):
        for c in node.cases:
            _drop_sets(c.body, unused)


def _used_flags(node) -> set[str]:
    """The flags a condition still reads (one only ever set is not needed)."""
    out: set[str] = set()

    def conds(n):
        if isinstance(n, Seq):
            for it in n.items:
                conds(it)
        elif isinstance(n, If):
            yield_cond(n.cond)
            conds(n.then)
            conds(n.els)
        elif isinstance(n, Loop):
            yield_cond(n.cond)
            conds(n.body)
        elif isinstance(n, Switch):
            yield_cond(n.expr)
            for c in n.cases:
                conds(c.body)

    def yield_cond(c):
        if c is None:
            return
        from .ir import walk
        for x in walk(c):
            if isinstance(x, Var) and x.name.startswith(("goto_", "break_", "continue_")):
                out.add(x.name)
    conds(node)
    return out


__all__ = ["eliminate_gotos", "GotoEliminator"]
