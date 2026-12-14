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
every loop fully unrolled, so any conditional branch left depends on the data, then disassembles
each function:
- every function of field_ops.cpp, and cpace_elligator2() and the field functions of cpace.cpp,
  has no conditional branch and no call out of the object file (a libgcc helper, say) but
  memcpy, memset and memmove;
- fp_pow() branches on its public exponent by design, so it may have up to one conditional
  branch per exponent bit; out_of_line.h keeps fp_mul(), its only callee, out of it. It must have
  at least one, which shows the disassembly was read; a clone of it, made for a constant
  exponent, has none.

`python check_branches.py --target esp32|esp32s3|riscv|host --noise-include DIR`; `--cxx` names
the host compiler. Exits nonzero on a violation.
"""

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
# -Og ignores the unroll pragma, leaving each loop's counter branch in place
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
# x86 prefixes objdump prints ahead of the mnemonic
X86_PREFIXES = {"bnd", "notrack", "cs", "ds", "es", "ss", "rep", "repz", "repnz"}

# Their branches follow addresses and the size, fixed here, never the bytes copied
COPIES = {"memcpy", "memset", "memmove"}
EXPONENT_BITS = 256
FP_POW = ("sendspin::field25519::fp_pow(sendspin::field25519::Fp const&,"
          " sendspin::field25519::Fp const&)")
CPACE_CHECKED = ("sendspin::cpace_elligator2(", "sendspin::field25519::")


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


def functions(obj: Path, objdump: str, nm: str) -> tuple[str, dict]:
    """Returns the object's architecture and, per function, its conditional branches and the
    symbols it references that are not defined in the object (calls out)."""
    defined = set()  # mangled and demangled: Mach-O relocations name the mangled symbol
    for demangle in ([], ["-C"]):
        for line in run([nm, *demangle, "--defined-only", str(obj)]).splitlines():
            parts = line.split(maxsplit=2)
            if len(parts) == 3:
                defined.add(parts[2])
    dump = run([objdump, "-d", "-r", "-C", "--no-show-raw-insn", str(obj)])
    arch = architecture(dump)
    funcs: dict[str, dict] = {}
    current = None
    previous = ("", [])
    for line in dump.splitlines():
        header = re.match(r"^[0-9a-f]+ <(.*)>:$", line)
        if header:
            name = header.group(1)
            current = None if name.startswith((".", "ltmp")) else funcs.setdefault(
                name, {"branches": [], "external": set()})
            continue
        if current is None:
            continue
        reloc = re.match(r"^\s*[0-9a-f]+:\s+(R_\w+|\w+_RELOC_\w+)\s+(.+?)([+-]0x[0-9a-f]+)?$", line)
        if reloc:
            symbol = reloc.group(2).strip()
            if (symbol not in defined and symbol.removeprefix("_") not in COPIES and not symbol.startswith(".")
                    and symbol not in COPIES | {"_GLOBAL_OFFSET_TABLE_", "*ABS*"}):
                current["external"].add(symbol)
            continue
        insn = re.match(r"^\s*[0-9a-f]+:\s+(\S+)\s*(.*)$", line)
        if not insn:
            continue
        mnemonic, rest = insn.group(1), insn.group(2)
        while arch == "x86" and mnemonic in X86_PREFIXES and rest:
            mnemonic, _, rest = rest.partition(" ")
            rest = rest.strip()
        operands = [o.strip() for o in rest.split(",")]
        # An indirect x86 jump (a jump table) is a branch on its operand too
        indirect = arch == "x86" and mnemonic.startswith("jmp") and rest.startswith("*")
        # An Xtensa hardware loop whose count was just set from an immediate runs a fixed count
        fixed_loop = (mnemonic == "loop" and previous[0] in ("movi", "movi.n")
                      and previous[1][0] == operands[0])
        if (BRANCH[arch].match(mnemonic) and not fixed_loop) or indirect:
            current["branches"].append(line.strip())
        previous = (mnemonic, operands)
    return arch, funcs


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
                    [cxx, "-std=gnu++20", opt, "-DNDEBUG", "-Wno-attributes",
                     # A canary check is a branch, on no value, and a call out
                     "-fno-stack-protector", *target_flags,
                     "-include", str(HERE / "out_of_line.h"), "-I", str(work),
                     "-I", str(SRC / "crypto"), "-I", str(SRC), "-I", str(SRC.parent / "include"),
                     "-I", args.noise_include,
                     "-c", str(source), "-o", str(obj)],
                    check=True)
                arch, funcs = functions(obj, objdump, nm)
                checked = funcs if source.name == "field_ops.cpp" else {
                    name: f for name, f in funcs.items() if name.startswith(CPACE_CHECKED)}
                if not checked:
                    failures.append(f"{opt} {source.name}: no function to check")
                if source.name == "field_ops.cpp" and FP_POW not in checked:
                    failures.append(f"{arch} {opt} {FP_POW} not emitted")
                for name, f in sorted(checked.items()):
                    floor, limit = (1, EXPONENT_BITS) if name == FP_POW else (0, 0)
                    count = len(f["branches"])
                    ok = floor <= count <= limit and not f["external"]
                    print(f"{arch} {opt} {'ok  ' if ok else 'FAIL'} {count:4} branches"
                          f" ({floor}-{limit}) {name}"
                          + (f" calls out to {sorted(f['external'])}" if f["external"] else ""))
                    if args.verbose and not floor <= count <= limit:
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
