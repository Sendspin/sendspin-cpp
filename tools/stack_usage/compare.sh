#!/bin/bash

# Measure the ESP task stacks of two commits and write what changed to WORK_DIR/report.md.
# Run in an ESP-IDF environment (. $IDF_PATH/export.sh):
#   tools/stack_usage/compare.sh BASE HEAD WORK_DIR
# Fails if a task of HEAD no longer fits its default stack size. Both commits are measured with
# this checkout's stack_usage.py and tables.

set -euo pipefail

if [ $# -ne 3 ]; then
    echo "Usage: $0 BASE HEAD WORK_DIR" >&2
    exit 2
fi

TOOL_DIR="$(cd "$(dirname "$0")" && pwd)"
BASE="$(git -C "$TOOL_DIR" rev-parse --verify "$1^{commit}")"
HEAD="$(git -C "$TOOL_DIR" rev-parse --verify "$2^{commit}")"
mkdir -p "$3"
WORK_DIR="$(cd "$3" && pwd)"
# ESP-IDF names a component after its directory. It is deleted for each commit, so it sits in a
# directory of its own: WORK_DIR may hold a checkout of that name.
COMPONENT="$WORK_DIR/stack-src/sendspin-cpp"
rm -f "$WORK_DIR/report.md"

for level in Os Og; do
    project="$WORK_DIR/$level"
    mkdir -p "$project/main"
    cat > "$project/CMakeLists.txt" << 'EOF'
cmake_minimum_required(VERSION 3.16)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
idf_build_set_property(COMPILE_OPTIONS "-fstack-usage" APPEND)
idf_build_set_property(COMPILE_OPTIONS "-fcallgraph-info=su" APPEND)
project(stack_usage)
EOF
    printf 'dependencies:\n  sendspin-cpp:\n    path: %s\n' "$COMPONENT" \
        > "$project/main/idf_component.yml"
    cat > "$project/sdkconfig.defaults" << 'EOF'
CONFIG_IDF_TARGET="esp32"
CONFIG_ESPTOOLPY_FLASHSIZE_4MB=y
CONFIG_PARTITION_TABLE_SINGLE_APP_LARGE=y
CONFIG_OPUS_FLOATING_POINT=y
EOF
done
echo "CONFIG_COMPILER_OPTIMIZATION_SIZE=y" >> "$WORK_DIR/Os/sdkconfig.defaults"

# No ccache: it may not restore the .ci files
run_idf() { # PROJECT LOG ACTION...
    idf.py --no-ccache -C "$1" "${@:3}" > "$2" 2>&1 || { tail -n 50 "$2"; return 1; }
}

if [ -e "$COMPONENT/.git" ]; then
    echo "$COMPONENT is a checkout, and would be deleted" >&2
    exit 2
fi

measure() { # NAME COMMIT
    rm -rf "$COMPONENT"
    mkdir -p "$COMPONENT"
    git -C "$TOOL_DIR/../.." archive "$2" | tar -x -m -C "$COMPONENT"
    local level
    for level in Os Og; do
        local project="$WORK_DIR/$level" out="$WORK_DIR/$1-$level.txt"
        echo "== $1 ($2) at -$level"
        cp "$COMPONENT"/tests/esp_idf/main/{main.cpp,CMakeLists.txt} "$project/main/"
        # The component manager keeps the locked versions when only this component's own
        # requirements change, so a different manifest starts over. The extra configure settles
        # the order of sdkconfig.h, which changes once the dependencies are fetched; without it
        # the second commit rebuilds all of ESP-IDF.
        if ! cmp -s "$COMPONENT/idf_component.yml" "$project/requirements.yml"; then
            rm -rf "$project/build" "$project/dependencies.lock"
            run_idf "$project" "$out.log" reconfigure
            cp "$COMPONENT/idf_component.yml" "$project/requirements.yml"
        fi
        # A commit's removed sources and changed Kconfig defaults must not linger
        rm -rf "$project/sdkconfig" "$project/build/esp-idf/sendspin-cpp"
        run_idf "$project" "$out.log" reconfigure build
        # The CELT-only encoder never runs SILK, which a floating-point build's graph reaches
        find "$project/build" -path '*silk/enc_API.c.ci' -delete
        PYTHONHASHSEED=0 python3 -u "$TOOL_DIR/stack_usage.py" "$project/build" \
            --path --frameless --cycles > "$out" 2>&1 || { cat "$out"; return 1; }
        grep -E '^[a-z_]+: [0-9]+ bytes' "$out"
    done
}

measure base "$BASE"
measure head "$HEAD"
python3 "$TOOL_DIR/report.py" "$WORK_DIR" --source "$COMPONENT"
