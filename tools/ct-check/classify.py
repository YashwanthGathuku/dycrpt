#!/usr/bin/env python3
"""Sort memcheck's secret-dependent branches into checks and real branches.

With `overflow-checks` on, every checked `+`, `-` and `*` and every array
bounds check is a conditional jump. Memcheck reports each one whose operands
depend on a secret. A jump whose only purpose is to reach a panic is never taken
for valid data, so it always goes the same way and its timing reveals nothing.
Any other jump on a secret is a real leak.

For every reported conditional jump this reads the machine code at that
address and follows both ways out of it. If one of them reaches a call to a
panic function before any other branch, the jump is a check.

    classify.py BINARY VALGRIND_LOG [--base 0x108000]

Exit status 1 if any real branch or secret-dependent address remains.
"""

import argparse
import collections
import re
import subprocess
import sys

INSN = re.compile(r"^\s*([0-9a-f]+):\s+(\S+)\s*(.*)$")
TARGET = re.compile(r"^([0-9a-f]+) <")
REPORT = re.compile(r"^==\d+== (Conditional jump or move|Use of uninitialised value)")
FRAME = re.compile(r"^==\d+==\s+at 0x([0-9A-F]+): (.*)$")
PANIC = re.compile(r"panic|unwrap_failed|expect_failed|slice_.*_fail|index_.*_fail")


GOT_CALL = re.compile(r"\*0x[0-9a-f]+\(%rip\)\s+# ([0-9a-f]+) <")


def symbols(binary):
    """Function start address to demangled name."""
    out = subprocess.run(["nm", "-C", "--defined-only", binary],
                         capture_output=True, text=True, check=True).stdout
    return {int(a, 16): n for a, _, n in (l.split(" ", 2) for l in out.splitlines()
                                           if l.count(" ") >= 2)}


def got_targets(binary, names):
    """GOT slot to the name of the function it points at, from the relocations."""
    out = subprocess.run(["readelf", "-rW", binary],
                         capture_output=True, text=True, check=True).stdout
    slots = {}
    for line in out.splitlines():
        f = line.split()
        if len(f) >= 4 and f[2] == "R_X86_64_RELATIVE":
            slots[int(f[0], 16)] = names.get(int(f[3], 16), "")
        elif len(f) >= 5 and f[2] == "R_X86_64_GLOB_DAT":
            slots[int(f[0], 16)] = f[4]
    return slots


def disassemble(binary):
    out = subprocess.run(["objdump", "-d", "--no-show-raw-insn", "-C", binary],
                         capture_output=True, text=True, check=True).stdout
    slots = got_targets(binary, symbols(binary))
    order, code = [], {}
    for line in out.splitlines():
        m = INSN.match(line)
        if m:
            addr = int(m.group(1), 16)
            op, args = m.group(2), m.group(3)
            via_got = GOT_CALL.search(args) if op.startswith("call") else None
            if via_got:
                args += " -> " + slots.get(int(via_got.group(1), 16), "?")
            code[addr] = (op, args)
            order.append(addr)
    nxt = {a: b for a, b in zip(order, order[1:])}
    return code, nxt


def reaches_panic(addr, code, nxt, budget=12):
    """Straight-line code from addr calls a panic before any other branch."""
    for _ in range(budget):
        if addr not in code:
            return False
        op, args = code[addr]
        if op.startswith("call"):
            return bool(PANIC.search(args))
        if op.startswith("j") or op.startswith("ret") or op == "ud2":
            if op == "jmp":
                m = TARGET.match(args)
                if not m:
                    return False
                addr = int(m.group(1), 16)
                continue
            return op == "ud2"
        addr = nxt.get(addr)
    return False


def reports(log):
    """(kind, innermost address, innermost frame text) per distinct context."""
    lines, found = open(log).read().splitlines(), []
    for i, line in enumerate(lines):
        m = REPORT.match(line)
        if m:
            for frame in lines[i + 1:i + 4]:
                f = FRAME.match(frame)
                if f:
                    kind = "branch" if m.group(1).startswith("Conditional") else "address"
                    found.append((kind, int(f.group(1), 16), f.group(2)))
                    break
    return found


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("binary")
    parser.add_argument("log")
    parser.add_argument("--base", type=lambda x: int(x, 16), default=0x108000,
                        help="where Valgrind loaded the executable (amd64 PIE: 0x108000)")
    args = parser.parse_args()
    code, nxt = disassemble(args.binary)
    verdicts = collections.Counter()
    real = collections.Counter()
    for kind, vaddr, frame in reports(args.log):
        addr = vaddr - args.base
        if kind == "address":
            verdicts["secret-dependent address"] += 1
            real[("address", frame)] += 1
            continue
        op, operands = code.get(addr, ("?", ""))
        if not op.startswith("j") or op == "jmp":
            verdicts[f"not a jump ({op})"] += 1
            real[("unmatched " + op, frame)] += 1
            continue
        taken = TARGET.match(operands)
        if (taken and reaches_panic(int(taken.group(1), 16), code, nxt)) or \
                reaches_panic(nxt.get(addr), code, nxt):
            verdicts["check: one way leads to a panic"] += 1
        else:
            verdicts["REAL branch"] += 1
            real[("branch", frame)] += 1
    for verdict, n in verdicts.most_common():
        print(f"{n:6}  {verdict}")
    for (kind, frame), n in real.most_common(15):
        print(f"        {n:4} {kind}: {re.sub(r'<[^()]*>', '', frame)[:110]}")
    sys.exit(1 if real else 0)


if __name__ == "__main__":
    main()
