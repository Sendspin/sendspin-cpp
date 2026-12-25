#!/usr/bin/env python3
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

"""Markdown report of how the ESP task stacks of two commits differ, from compare.sh's results.

Reads {base,head}-{Os,Og}.txt from WORK_DIR and writes report.md there. The defaults and the
figures in README.md come from the head commit's tree (--source). Exits 1 when a task no longer
fits its default.
"""

import argparse
import difflib
import re
import sys
from pathlib import Path

LEVELS = ("Os", "Og")
# README.md, "Margin and rounding"
MARGIN = 384
# Row name in README.md's "Current figures", task in tasks.json, and stack size
ROWS = (
    ("httpd", "httpd", "DEFAULT_HTTPD_STACK_SIZE"),
    ("websocket client", "websocket_client", "DEFAULT_WEBSOCKET_STACK_SIZE"),
    ("protocol task", "protocol_task", "DEFAULT_PROTOCOL_TASK_STACK_SIZE"),
    ("sync task", "sync_task", "SYNC_TASK_STACK_SIZE"),
    ("source, PCM", "source_pcm", "DEFAULT_SOURCE_TASK_STACK_SIZE"),
    ("source, Opus", "source_task", "DEFAULT_OPUS_SOURCE_TASK_STACK_SIZE"),
    ("source, FLAC", "source_flac", "DEFAULT_FLAC_SOURCE_TASK_STACK_SIZE"),
    ("artwork", "artwork", "ARTWORK_THREAD_STACK_SIZE"),
    ("visualizer", "visualizer", "VISUALIZER_THREAD_STACK_SIZE"),
)

TOTAL_RE = re.compile(r"^(\w+): (\d+) bytes from ")
# A frame of --path: bytes, its qualifier, the function
FRAME_RE = re.compile(r"^ +(\d+) (?:objdump entry|\S+) +(.+)$")
# What a total leaves out: calls and frames the measurement cannot see or bound
EXTRA_GAP_RE = re.compile(r"^warning: (extra frame .* matches nothing)$")
EDGE_GAP_RE = re.compile(r"^warning: (edge (?:source|target) .* matches nothing)$")
TASK_GAP_RE = re.compile(r"^  warning: (no (?:frame|fixed size) for .*)$")
CYCLE_RE = re.compile(r"^  cycle (?:ON PATH|off path) +\d+ functions, (\d+ calls: .*)$")
DEFAULT_RE = re.compile(r"^static constexpr size_t (\w+_STACK_SIZE) = (\d+)U?;", re.MULTILINE)


def read_result(path):
    """The totals and deepest chains by task, the extra frames not found, and the other gaps."""
    totals, chains, extras, gaps = {}, {}, set(), set()
    chain, task = [], None
    for line in path.read_text().splitlines():
        if match := TOTAL_RE.match(line):
            # A root can match several functions (a compiler's clone): the deepest one counts
            task, total, chain = match[1], int(match[2]), []
            if total > totals.get(task, -1):
                totals[task], chains[task] = total, chain
        elif match := FRAME_RE.match(line):
            chain.append(f"{match[1]:>5} {match[2]}")
        elif match := EXTRA_GAP_RE.match(line):
            extras.add(match[1])
        elif match := EDGE_GAP_RE.match(line):
            gaps.add(match[1])
        elif match := TASK_GAP_RE.match(line):
            gaps.add(f"{task}: {match[1]}")
        elif match := CYCLE_RE.match(line):
            gaps.add(f"{task}: recursion charged one pass: {match[1]}")
    return totals, chains, extras, gaps


def by_level(found):
    """Lines naming each entry of {level: entries} and the levels it was found at."""
    return [f"{entry} (-{', -'.join(level for level in LEVELS if entry in found[level])})"
            for entry in sorted(set().union(*found.values()))]


def read_defaults(source):
    defaults = {}
    for name in ("include/sendspin/config.h", "src/sync_task.cpp", "src/artwork_role.cpp",
                 "src/visualizer_role.cpp"):
        text = re.sub(r"^ +", "", (source / name).read_text(), flags=re.MULTILINE)
        defaults.update((name, int(size)) for name, size in DEFAULT_RE.findall(text))
    return defaults


def read_readme_figures(source):
    """The -Os, -Og and default columns of README.md's "Current figures", by row name."""
    figures = {}
    for line in (source / "tools/stack_usage/README.md").read_text().splitlines():
        cells = [cell.strip() for cell in line.split("|")[1:-1]]
        if len(cells) == 7 and cells[3][:1].isdigit():
            figures[cells[0]] = [int(cell.split()[0].replace(",", "")) for cell in cells[3:6]]
    return figures


def change(before, after):
    if before is None:
        return "new"
    return "0" if before == after else f"{after - before:+,}"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("work_dir", type=Path)
    parser.add_argument("--source", type=Path, required=True, help="the head commit's tree")
    args = parser.parse_args()

    results = {(ref, level): read_result(args.work_dir / f"{ref}-{level}.txt")
               for ref in ("base", "head") for level in LEVELS}
    defaults = read_defaults(args.source)
    figures = read_readme_figures(args.source)

    table = ["| Task | -Os before | -Os after | -Og before | -Og after | Change (-Os / -Og) "
             "| Default | Room left |",
             "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |"]
    chain_diffs, too_deep, stale = {}, [], []
    changed = False
    for row, task, default_name in ROWS:
        before = [results["base", level][0].get(task) for level in LEVELS]
        after = [results["head", level][0].get(task) for level in LEVELS]
        if None in after:
            sys.exit(f"{task}: its root in tasks.json matches no function")
        changed |= before != after
        default = defaults[default_name]
        room = default - max(after) - MARGIN
        if room < 0:
            too_deep.append(f"- **{row}** no longer fits: `{default_name}` is {default:,} and it "
                            f"needs {default - room:,}.")
        if figures.get(row) != [*after, default]:
            stale.append(row)
        cells = [f"{size:,}" if size is not None else "-"
                 for pair in zip(before, after) for size in pair]
        changes = " / ".join(change(*pair) for pair in zip(before, after))
        table.append(f"| {row} | {' | '.join(cells)} | {changes} | {default:,} | {room:,} |")
        for level in LEVELS:
            old = results["base", level][1].get(task, [])
            new = results["head", level][1][task]
            if old != new:
                diff = "\n".join(list(difflib.unified_diff(old, new, n=len(old), lineterm=""))[3:])
                chain_diffs.setdefault(diff, []).append(f"{row} at -{level}")

    # Both commits are measured with the same tables, so an extra frame can be missing from both
    extras = by_level({level: results["head", level][2] for level in LEVELS})
    gaps = {ref: by_level({level: results[ref, level][3] - results[other, level][3]
                           for level in LEVELS})
            for ref, other in (("base", "head"), ("head", "base"))}

    report = ["### ESP task stacks", ""]
    report += too_deep + [""] if too_deep else []
    if changed or chain_diffs or too_deep:
        report += [*table, "",
                   "Bytes on esp32. Room left is the default minus the larger total and the "
                   f"{MARGIN}-byte margin. The sync, artwork and visualizer tasks also run the "
                   "application's callbacks, which no total counts.", ""]
    else:
        report += ["No task's deepest call chain changed, at -Os or -Og, and every total fits its "
                   "default.", ""]
    for diff, where in chain_diffs.items():
        report += [f"<details><summary>Deepest chain: {', '.join(where)}</summary>", "",
                   "```diff", diff, "```", "", "</details>", ""]
    if extras:
        report += ["The after figures are too low: `tools/stack_usage/tasks.json` adds a frame "
                   "that this build does not have:", "", "```text", *extras, "```", ""]
    for ref, meaning in (("base", "Gone with this change, and not fully counted in the before "
                          "figures"),
                         ("head", "New with this change, and not fully counted in the after "
                          "figures, so check them by hand")):
        if gaps[ref]:
            report += [f"{meaning} (see \"Keeping the tables current\" in "
                       "`tools/stack_usage/README.md`):", "",
                       "```text", *gaps[ref], "```", ""]
    if stale:
        report += ["\"Current figures\" in `tools/stack_usage/README.md` does not match this "
                   f"measurement for: {'; '.join(stale)}.", ""]
    (args.work_dir / "report.md").write_text("\n".join(report))
    print("\n".join(report))
    return 1 if too_deep else 0


if __name__ == "__main__":
    sys.exit(main())
