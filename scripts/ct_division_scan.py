#!/usr/bin/env python3
"""Find hardware division instructions in secret-handling code.

Integer division takes a variable number of cycles on most CPUs, so dividing
a secret leaks it through timing (KyberSlash, RUSTSEC-2025-0144). Compilers
replace division by a constant with a multiplication, but not at every
optimisation level and not on every target, so this reads the compiled code.

For each target and optimisation level the library is compiled to an object
file with line tables, disassembled, and every division instruction is mapped
to the source line it came from. Inlined code keeps its own file and line.

Exit status 1 if any division comes from a watched file.

    scripts/ct_division_scan.py                      # all targets, all levels
    scripts/ct_division_scan.py --targets x86_64-unknown-linux-gnu --levels 3
"""

import argparse
import collections
import glob
import json
import os
import re
import shutil
import subprocess
import sys

TARGETS = ["x86_64-unknown-linux-gnu", "aarch64-linux-android"]
LEVELS = ["0", "1", "2", "3", "s", "z"]
# Our own lattice code, and the ML-KEM crate whose decapsulation dycrpt uses.
WATCHED = ["src/primitives/mlkem_inc.rs", "ml-kem-0.3.2/src/"]
DEPENDENCIES = {"ml_kem"}
# Distributions often ship only versioned names, such as llvm-objdump-18.
OBJDUMP = os.environ.get("LLVM_OBJDUMP") or shutil.which("llvm-objdump") or next(
    (os.path.join(d, f) for d in os.environ.get("PATH", "").split(os.pathsep)
     if os.path.isdir(d) for f in sorted(os.listdir(d), reverse=True)
     if f.startswith("llvm-objdump-")), "llvm-objdump")

LINE = re.compile(r"^; (/\S+?):(\d+)(?::\d+)?\s*$")
# x86 integer division (not divss/divsd/divps) and AArch64 udiv/sdiv.
DIVISION = re.compile(r"\t(i?div[bwlq]?|[us]div)\t")


def build(root, target, level, features, target_dir):
    env = dict(
        os.environ,
        CARGO_TARGET_DIR=target_dir,
        CARGO_PROFILE_RELEASE_OPT_LEVEL=level,
        CARGO_PROFILE_RELEASE_DEBUG="line-tables-only",
        CARGO_PROFILE_RELEASE_LTO="off",
    )
    deps = os.path.join(target_dir, target, "release", "deps")
    for old in glob.glob(os.path.join(deps, "voicechat_crypto-*.o")):
        os.remove(old)
    # A cached build emits no object file, so always rebuild this crate.
    subprocess.run(["cargo", "clean", "--release", "--target", target, "-p", "voicechat_crypto"],
                   cwd=root, env=env, capture_output=True, check=True)
    cmd = ["cargo", "rustc", "--locked", "--release", "--lib", "--crate-type", "rlib",
           "--target", target]
    if features:
        cmd += ["--features", features]
    cmd += ["--message-format=json", "--", "--emit=obj"]
    done = subprocess.run(cmd, cwd=root, env=env, capture_output=True, text=True)
    if done.returncode != 0:
        sys.exit(f"build failed for {target} -O{level}:\n{done.stderr[-3000:]}")
    objects = glob.glob(os.path.join(deps, "voicechat_crypto-*.o"))
    if len(objects) != 1:
        sys.exit(f"expected one object file, found {objects}")
    # The dependency's own non-generic code is compiled into its rlib, not ours.
    for message in done.stdout.splitlines():
        artifact = json.loads(message)
        if artifact.get("reason") == "compiler-artifact" and \
                artifact["target"]["name"] in DEPENDENCIES:
            objects += [f for f in artifact["filenames"] if f.endswith(".rlib")]
    return objects


def divisions(obj):
    """(file, line, function, instruction) for every division in the object."""
    out = subprocess.run([OBJDUMP, "-d", "--no-show-raw-insn", "-l", obj],
                         capture_output=True, text=True, check=True).stdout
    where, function, found = ("?", 0), "?", []
    for text in out.splitlines():
        if text.endswith(">:"):
            function = text.split("<", 1)[1][:-2]
            where = ("?", 0)
        elif m := LINE.match(text):
            where = (m.group(1), int(m.group(2)))
        elif m := DIVISION.search(text):
            found.append((where[0], where[1], function, m.group(1)))
    return found


def short(path, root):
    """Path relative to the repository, or from the crate name for a dependency."""
    if path.startswith(root + "/"):
        return path[len(root) + 1:]
    registry = re.search(r"/registry/src/[^/]+/(.+)$", path)
    return registry.group(1) if registry else path


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--targets", nargs="+", default=TARGETS)
    parser.add_argument("--levels", nargs="+", default=LEVELS)
    parser.add_argument("--features", default="hybrid,header-encrypt")
    parser.add_argument("--watch", nargs="+", default=WATCHED)
    parser.add_argument("--target-dir", default=os.environ.get(
        "CARGO_TARGET_DIR", "target") + "-ctscan")
    parser.add_argument("--json", help="write the full result here")
    args = parser.parse_args()
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

    result, failed = [], False
    for target in args.targets:
        for level in args.levels:
            per_line = collections.Counter()
            for obj in build(root, target, level, args.features, args.target_dir):
                for path, line, function, insn in divisions(obj):
                    per_line[(short(path, root), line, insn)] += 1
            watched = {k: n for k, n in per_line.items()
                       if any(w in k[0] for w in args.watch)}
            failed |= bool(watched)
            result.append({
                "target": target, "opt_level": level,
                "divisions_total": sum(per_line.values()),
                "watched": [{"file": f, "line": l, "instruction": i, "count": n}
                            for (f, l, i), n in sorted(watched.items())],
            })
            mark = "FAIL" if watched else "ok  "
            print(f"{mark} {target:26} -O{level}  divisions: {sum(per_line.values()):4}"
                  f"  in watched code: {sum(watched.values())}", flush=True)
            for (f, l, i), n in sorted(watched.items()):
                print(f"       {i:6} x{n:<4} {f}:{l}", flush=True)
    if args.json:
        with open(args.json, "w") as handle:
            json.dump(result, handle, indent=2)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
