#!/usr/bin/env python3
"""Write the rclone option snapshot that rclone's Profile is checked against.

    python3 tools/rclone_options.py > tests/data/rclone-options.tsv

Run it with the rclone to be measured first on PATH (ADR-0042, "Re-measure
when"). It reads only rclone's own help:

- `rclone help`: every command name, walking or not;
- `rclone help flags`: the global options, every flag group except
  `Backend`, whose options the profile does not list;
- `rclone CMD --help`: the `Flags:` section of each walking subcommand,
  which holds the options local to it. `archive` takes an action word
  first, so its three actions' sections are merged under `archive`.

Each option line becomes one row: scope (`global` or the subcommand), the
short spelling or `-`, the long spelling, and the type rclone prints, or `-`
for a switch. `count` (`-v`) takes no value and is a switch here too.
`tests/test_rules_table.py` parses the file; nothing reads rclone at test
time, so CI needs no rclone.
"""

import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "src"))

from walk_blocker import search_rules as R  # noqa: E402

OPTION = re.compile(r"^\s+(?:-(\S), )?--([\w-]+)(?: (\S+))?\s{2,}")
ARCHIVE_ACTIONS = ("create", "extract", "list")


def run(*args):
    return subprocess.run(("rclone",) + args, check=True,
                          capture_output=True, text=True).stdout


def options(lines):
    for line in lines:
        m = OPTION.match(line)
        if m:
            short, long_, kind = m.groups()
            yield ("-" + short if short else "-", "--" + long_,
                   kind if kind and kind != "count" else "-")


def sections(text):
    """(heading, lines) per blank-line-separated block."""
    heading, body = None, []
    for line in text.splitlines():
        if not line.strip():
            if heading is not None:
                yield heading, body
            heading, body = None, []
        elif heading is None:
            heading = line
        else:
            body.append(line)
    if heading is not None:
        yield heading, body


def local_flags(*command):
    for heading, body in sections(run(*command, "--help")):
        if heading == "Flags:":
            return list(options(body))
    return []


def main():
    version = run("version").splitlines()[0]
    out = ["# rclone option snapshot, from %s, by tools/rclone_options.py"
           % version, "# kind\tscope\tshort\tlong\ttype"]
    in_commands = False
    for line in run("help").splitlines():
        if line.startswith("Available commands"):
            in_commands = True
        elif in_commands and not line.strip():
            break
        elif in_commands:
            out.append("command\t%s" % line.split()[0])
    for heading, body in sections(run("help", "flags")):
        if "(flag group " in heading and "(flag group Backend)" not in heading:
            for row in options(body):
                out.append("option\tglobal\t%s\t%s\t%s" % row)
    profile = R.PROFILE_BY_NAME["rclone"]
    for name in sorted(profile.subcommands):
        if name == "archive":
            rows = sorted({row for action in ARCHIVE_ACTIONS
                           for row in local_flags(name, action)})
        else:
            rows = local_flags(name)
        for row in rows:
            out.append("option\t%s\t%s\t%s\t%s" % ((name,) + row))
    sys.stdout.write("\n".join(out) + "\n")


if __name__ == "__main__":
    main()
