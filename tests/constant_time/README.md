# Constant-time check

`check_branches.py` checks that the GF(2^255-19) arithmetic in `src/crypto/field25519.h`, which
CPace runs on a hash of the pairing code, compiles to code with no conditional branch, so a
compiler upgrade or an edit cannot bring back a timing leak the unit tests, which only check
results, would miss.

How it compiles and reads the code, and the control that keeps a parsing failure from passing,
are in its docstring.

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
