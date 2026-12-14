# Constant-time check

`check_branches.py` checks that the GF(2^255-19) arithmetic in `src/crypto/field25519.h`, which
CPace runs on a hash of the pairing code, compiles to code with no conditional branch, so a
compiler upgrade or an edit cannot bring back a timing leak the unit tests, which only check
results, would miss.

It compiles `field_ops.cpp` (one out-of-line instance of each field operation) and
`src/crypto/cpace.cpp` (for `cpace_elligator2()` and any field function emitted there) at -O2
and -Os, without the stack protector (its canary check is a branch on no value), against a copy of
`field25519.h` with a full-unroll pragma ahead of every loop, so any conditional branch left
depends on the data. -Og ignores the pragma, so it is not checked. Each function must have no
conditional branch and call nothing outside the object file but `memcpy`, `memset` and
`memmove`. `fp_pow()` branches on its public exponent by design: `out_of_line.h` keeps it and
`fp_mul()`, its only callee, out of line, and it may have one branch per exponent bit. It must
have at least one, the check's control that the disassembly was read; a clone of it for a
constant exponent must have none.

CI runs it for the ESP32, the ESP32-S3 and RISC-V with each ESP-IDF version's GCC in the
`esp-idf` job, and for x86-64 with GCC and clang in the `test` job.

## Running

In an ESP-IDF environment (`. $IDF_PATH/export.sh`), after building `tests/esp_idf` (which
fetches noise-c), from the repository root:

```bash
python tests/constant_time/check_branches.py --target esp32 --noise-include tests/esp_idf/managed_components/esphome__noise-c/include
```

`--target` is `esp32`, `esp32s3`, `riscv`, or `host` with `--cxx` naming the compiler (an
arm64 or x86-64 object). `--verbose` prints each offending branch.
