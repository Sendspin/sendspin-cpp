# Copyright 2026 Sendspin Contributors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Checks that the GF(2^255-19) arithmetic compiles to code with no conditional branches.

Compiles field_ops.cpp and src/crypto/cpace.cpp against a copy of src/crypto/field25519.h with
every loop fully unrolled, and with fp_pow inlined so the constant exponents of fp_inv and
fp_legendre_pow fold its exponent walk away (out_of_line.h), so any conditional branch left
depends on the data. Then, per function, from the disassembly:
- every function of field_ops.cpp, and cpace_elligator2() and every function of cpace.cpp it
  reaches, has no conditional branch, indirect jump or indirect call, and no call out of the
  object file (a libgcc helper, say) but memcpy, memset and memmove;
- ct_fp_pow(), the control, which runs fp_pow with a variable exponent, has a branch and a
  relocation to fp_mul, and the functions cpace_elligator2() reaches include fp_mul, so a
  disassembly, relocation or callee the parser stops reading fails;
- a checked function's relocation to a code section resolves to a function of the object;
- cpace_elligator2() and ct_fp_pow() are present.
-Og ignores the unroll pragma, so only -O2 and -Os are checked.

`python check_branches.py --target esp32|esp32s3|riscv|host --noise-include DIR`; `--cxx` names
the host compiler. Exits nonzero on a violation.
"""

from __future__ import annotations

import argparse
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SRC = HERE.parent.parent / "src"

TARGETS = {
    # The ESP32's LX6 has no set-on-less-than, so it branches on a comparison the S3 does not
    "esp32": ("xtensa-esp32-elf-", []),
    "esp32s3": ("xtensa-esp32s3-elf-", []),
    "riscv": ("riscv32-esp-elf-", ["-march=rv32imc_zicsr_zifencei", "-mabi=ilp32"]),
    "host": ("", []),
}
OPT_LEVELS = ("-O2", "-Os")

# Conditional branches and hardware loops, by objdump mnemonic (Xtensa narrow forms end in .n)
BRANCH = {
    "xtensa": re.compile(
        r"^(b(eq|ne|lt|ge|ltu|geu|eqz|nez|ltz|gez|eqi|nei|lti|gei|ltui|geui|any|none|all|nall"
        r"|bc|bs|bci|bsi|t|f)|loop|loopnez|loopgtz)(\.n|\.w18)?$"
    ),
    "riscv": re.compile(r"^(c\.)?b(eq|ne|lt|ge|ltu|geu|eqz|nez|lez|gez|ltz|gtz|gt|le|gtu|leu)$"),
    "x86": re.compile(r"^(j(?!mp)[a-z]+|loop[a-z]*)$"),
    "arm64": re.compile(r"^(bc?\.[a-z]+|cb[a-z]+|tbn?z)$"),
}
# Indirect jumps other than returns, and indirect calls: a jump or function table is a branch
# on its index. x86 marks both with a "*" operand.
INDIRECT = {
    "xtensa": {"jx", "callx0", "callx4", "callx8", "callx12"},
    "riscv": {"jr", "c.jr", "jalr", "c.jalr"},
    "arm64": {"br", "braa", "brab", "blr", "blraa", "blrab"},
}
# x86 prefixes objdump prints ahead of the mnemonic
X86_PREFIXES = {"bnd", "notrack", "cs", "ds", "es", "ss", "rep", "repz", "repnz"}

# Their branches follow addresses and the size, fixed here, never the bytes copied
COPIES = {"memcpy", "memset", "memmove"}
CONTROL = "ct_fp_pow("
ELLIGATOR = "sendspin::cpace_elligator2("
FP_MUL = "sendspin::field25519::fp_mul("
# A function's own section under -ffunction-sections, hot/cold placement included
FUNCTION_SECTION = re.compile(r"^\.text(?:\.(?:unlikely|hot|startup|exit))?\.(.+)$")


def run(cmd: list[str]) -> str:
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


def unrolled_header(dest: Path) -> None:
    """Copies field25519.h to dest with a full-unroll pragma ahead of every for loop."""
    text = (SRC / "crypto/field25519.h").read_text()
    text, loops = re.subn(r"^(\s*)for \(", r'\1_Pragma("GCC unroll 256") for (', text, flags=re.M)
    if loops == 0:
        sys.exit("field25519.h has no for loop to unroll; update check_branches.py")
    dest.write_text(text)


def architecture(objdump_out: str) -> str:
    fmt = re.search(r"file format (.+)$", objdump_out, flags=re.M).group(1)
    for key, arch in (("xtensa", "xtensa"), ("riscv", "riscv"), ("x86-64", "x86"),
                      ("x86_64", "x86"), ("aarch64", "arm64"), ("arm64", "arm64")):
        if key in fmt:
            return arch
    sys.exit(f"unsupported object format {fmt}")


def symbol_names(obj: Path, nm: str) -> dict[str, str]:
    """Maps each symbol the object defines, mangled or demangled, to its demangled name: Mach-O
    relocations name the mangled symbol, ELF ones (through objdump -C) the demangled one."""
    def listing(*flags: str) -> list[str]:
        lines = run([nm, "-p", "--defined-only", *flags, str(obj)]).splitlines()
        return [parts[2] for parts in (line.split(maxsplit=2) for line in lines)
                if len(parts) == 3]

    mangled, demangled = listing(), listing("-C")
    if len(mangled) != len(demangled):
        sys.exit(f"nm listed {obj.name} differently with and without -C")
    return dict(zip(mangled, demangled)) | {name: name for name in demangled}


def functions(obj: Path, objdump: str, nm: str) -> tuple[str, dict, dict]:
    """Returns the object's architecture, its symbol names (symbol_names()) and, per function,
    its conditional branches, indirect jumps and calls, the symbols its relocations name, and
    those of them not defined in the object."""
    defined = symbol_names(obj, nm)
    dump = run([objdump, "-d", "-r", "-C", "--no-show-raw-insn", str(obj)])
    arch = architecture(dump)
    funcs: dict[str, dict] = {}
    current = None
    previous = ("", [])
    for line in dump.splitlines():
        header = re.match(r"^[0-9a-f]+ <(.*)>:$", line)
        if header:
            name = header.group(1)
            if name.startswith(".L"):
                continue  # a local label (RISC-V keeps them for relaxation) inside the function
            current = None if name.startswith((".", "ltmp")) else funcs.setdefault(
                name, {"branches": [], "refs": set(), "external": set()})
            continue
        if current is None:
            continue
        reloc = re.match(r"^\s*[0-9a-f]+:\s+(R_\w+|\w+_RELOC_\w+)\s+(.+?)([+-]0x[0-9a-f]+)?$", line)
        if reloc:
            symbol = reloc.group(2).strip()
            current["refs"].add(symbol)
            # Mach-O symbols carry a leading underscore
            if (symbol not in defined and not symbol.startswith(".")
                    and symbol.removeprefix("_") not in COPIES
                    and symbol not in ("_GLOBAL_OFFSET_TABLE_", "*ABS*")):
                current["external"].add(symbol)
            continue
        insn = re.match(r"^\s*[0-9a-f]+:\s+(\S+)\s*(.*)$", line)
        if not insn:
            continue
        mnemonic, rest = insn.group(1), insn.group(2)
        while arch == "x86" and mnemonic in X86_PREFIXES and rest:
            mnemonic, _, rest = rest.partition(" ")
            rest = rest.strip()
        # objdump appends a "# target" or "; target" comment to some operands
        operands = [o.strip() for o in re.split(r"\s[#;]", rest)[0].split(",")]
        indirect = (mnemonic.startswith(("jmp", "call")) and rest.startswith("*") if arch == "x86"
                    else mnemonic in INDIRECT.get(arch, ()))
        # A RISC-V call or tail call is auipc then jalr or jr through the same register, to a
        # relocated symbol
        if (indirect and arch == "riscv" and previous[0] == "auipc"
                and previous[1][0] == operands[0]):
            indirect = False
        # An Xtensa hardware loop whose count was just set from an immediate runs a fixed count
        fixed_loop = (mnemonic == "loop" and previous[0] in ("movi", "movi.n")
                      and previous[1][0] == operands[0])
        if (BRANCH[arch].match(mnemonic) and not fixed_loop) or indirect:
            current["branches"].append(line.strip())
        previous = (mnemonic, operands)
    return arch, defined, funcs


def callee(ref: str, names: dict) -> str | None:
    """The demangled function a relocation names, by its symbol or by its function section."""
    section = FUNCTION_SECTION.match(ref)
    return names.get(ref) or (names.get(section.group(1)) if section else None)


def reachable(funcs: dict, names: dict, root: str) -> tuple[dict, set]:
    """The functions starting with `root` and every function of the object they reach through
    their relocations, and the code sections they reference that name no function."""
    found = {name for name in funcs if name.startswith(root)}
    pending = list(found)
    unresolved = set()
    while pending:
        for ref in funcs[pending.pop()]["refs"]:
            target = callee(ref, names)
            if target not in funcs:
                if ref.startswith(".text"):
                    unresolved.add(ref)
            elif target not in found:
                found.add(target)
                pending.append(target)
    return {name: funcs[name] for name in found}, unresolved


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--target", choices=TARGETS, required=True)
    parser.add_argument("--cxx", help="compiler for --target host (default c++)")
    parser.add_argument("--noise-include", required=True, help="noise-c include directory")
    parser.add_argument("--verbose", action="store_true", help="print each offending branch")
    args = parser.parse_args()

    prefix, target_flags = TARGETS[args.target]
    cxx = args.cxx or (f"{prefix}g++" if prefix else "c++")
    objdump, nm = (f"{prefix}objdump", f"{prefix}nm") if prefix else ("objdump", "nm")
    print(run([cxx, "--version"]).splitlines()[0])

    failures = []
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        (work / "crypto").mkdir()
        unrolled_header(work / "crypto/field25519.h")
        # cpace.cpp includes field25519.h by quotes, so it must sit beside the unrolled copy
        shutil.copy(SRC / "crypto/cpace.cpp", work / "crypto/cpace.cpp")
        sources = (HERE / "field_ops.cpp", work / "crypto/cpace.cpp")
        for opt in OPT_LEVELS:
            for source in sources:
                obj = work / f"{source.stem}{opt}.o"
                subprocess.run(
                    # No -mlongcalls: Xtensa calls stay direct call8, so callx is never legitimate
                    [cxx, "-std=gnu++20", opt, "-DNDEBUG", "-Wno-attributes",
                     # A canary check is a branch, on no value, and a call out
                     "-fno-stack-protector",
                     # A call to a file-local function can name its section rather than its
                     # symbol (GNU as on Xtensa); one section per function names it all the same
                     "-ffunction-sections", *target_flags,
                     "-include", str(HERE / "out_of_line.h"), "-I", str(work),
                     "-I", str(SRC / "crypto"), "-I", str(SRC), "-I", str(SRC.parent / "include"),
                     "-I", args.noise_include,
                     "-c", str(source), "-o", str(obj)],
                    check=True)
                arch, names, funcs = functions(obj, objdump, nm)
                if source.name == "field_ops.cpp":
                    checked, unresolved = funcs, set()
                    for f in funcs.values():
                        unresolved |= {ref for ref in f["refs"] if ref.startswith(".text")
                                       and callee(ref, names) not in funcs}
                else:
                    checked, unresolved = reachable(funcs, names, ELLIGATOR)
                    # fp_mul is out of line and the map calls it: the walk must find it
                    if not any(name.startswith(FP_MUL) for name in checked):
                        failures.append(f"{arch} {opt} {ELLIGATOR}...) reaches no {FP_MUL}...)")
                if unresolved:
                    failures.append(f"{arch} {opt} {source.name}: unresolved {sorted(unresolved)}")
                required = CONTROL if source.name == "field_ops.cpp" else ELLIGATOR
                if not any(name.startswith(required) for name in checked):
                    failures.append(f"{arch} {opt} {required}...) not emitted")
                for name, f in sorted(checked.items()):
                    count = len(f["branches"])
                    if name.startswith(CONTROL):
                        ok = count > 0 and any("fp_mul" in ref for ref in f["refs"])
                        rule = "control: >0, calls fp_mul"
                    else:
                        ok = count == 0
                        rule = "0"
                    ok = ok and not f["external"]
                    print(f"{arch} {opt} {'ok  ' if ok else 'FAIL'} {count:4} branches ({rule})"
                          f" {name}"
                          + (f" calls out to {sorted(f['external'])}" if f["external"] else ""))
                    if args.verbose and not ok:
                        print("\n".join(f"    {b}" for b in f["branches"]))
                    if not ok:
                        failures.append(f"{arch} {opt} {name}")

    if failures:
        print("\nConditional branches or outside calls in the field arithmetic:", *failures,
              sep="\n  ")
        return 1
    print("\nNo value-dependent branch in the field arithmetic.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
