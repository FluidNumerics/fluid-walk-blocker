# ADR-0043: ncdu and dust are judged as du-shaped walks

**Status:** accepted, 2026-12-10
**Evidence:** held privately by Fluid Numerics, keyed ADR-0043 — see `docs/evidence.md`; the grammar is measured on the tools (ncdu 1.24.1, dust 1.2.6)

## Context

`ncdu` and `dust` were not in the table. A tool the table does not know is
reported only as `opaque_traversal`, while it sits in uninterruptible sleep,
and that verdict is never killed. At a reference deployment, `ncdu` runs over
large trees on an expensive mount stayed unkillable under
`action = "kill"` for that reason.

Both tools answer a size question by totalling every file below each root,
which is the walk `du` already has a profile for (ADR-0007): every directory
under each operand, and the cwd when there is none. Measured with `strace`
counting `getdents64` calls on a test tree, `dust` read the same directories
at `-d 0`, `-d 1` and unbounded, so its `-d`/`--depth` ("Depth to show")
prunes output, as `du -d` does. `ncdu` has no depth option at all.

Two parts of the grammar are not `du`'s:

- `ncdu -f FILE` imports an earlier export and reads no directory: zero
  `getdents64` calls, with or without a directory operand. The table had no
  way to say that a flag turns an always-walking tool into one that walks
  nothing.
- A refusal of a tool with no depth flag offered `rg --max-depth` and
  `find -exec TOOL`, which answer a content question. `du` escaped that only
  because its output-only depth flags select the size-question advice, and
  `ncdu` has none.

`gdu` and `dua` share the shape but were not on the measuring workstation.
They are left out of this record rather than modelled from their source:
`gdu` has four non-walking modes (`-f`, `--read-from-storage`,
`--show-disks`, `--web`) whose interaction with operands needs measuring,
and `dua` takes an optional subcommand before its paths, which the
`"subcommand"` root mode (ADR-0042) cannot express because it has no
fall-back when the subcommand is absent.

Alternatives considered:

- **Charge `ncdu -f` like any other call.** Rejected: under `--kill` an
  import from an expensive cwd that runs past the budget would be ended for
  a walk it never makes.
- **Treat ncdu's `-f` value as a root** (as fzf's `--walker-root`).
  Rejected: the value is a file, and the walk is of nothing, not of it.
- **Wrap neither tool in Layer 1**, as for rclone. Rejected: their argv is
  positional, which the shim already reads, so a refusal at the prompt is
  available and costs one new flag list.

## Decision

`ncdu` and `dust` get profiles in the table. Each path operand is a root,
and with no operand the cwd is the root. Neither has a depth bound.
`dust`'s `-d`/`--depth` is listed as an output-only depth flag. A device
bound is `ncdu -x`/`--one-file-system`, which `--cross-file-system` turns
back off (the last one wins, measured), and `dust -x`/`--limit-filesystem`.
Option lists are taken from each tool's `--help` and man page, and every
value option was checked on the tool to take exactly one word.

A new Profile field, `walkless_flags`, lists value-taking flags that select
a mode reading no directory. ncdu's is `-f`. When one appears, in any
spelling the table reads for a value flag, before `--`, the call is not a
traversal. The table, the agent hook, the reaper and the shim all read it.

A second field, `totals`, marks a tool that answers a size question: `du`,
`ncdu` and `dust`. A refusal of one says that a total cannot be known
without reading everything below it, and offers no content search.

Both tools are wrapped in Layer 1 by default.

## Consequences

- Under `action = "kill"`, an `ncdu` or `dust` past the traversal budget
  is a `runaway_traversal`, or an `orphan_traversal` when its parent is
  init, and is signaled. This holds for a root on an expensive mount and,
  through ADR-0040, for a scoped root. The reaper judges age, not
  activity, so an `ncdu` left open to browse a finished scan is signaled
  once it is older than `traversal_budget_s`. A site that runs `dust` as
  scheduled monitoring on the login node must move it to a batch job or
  `walk-job` first. A site that runs `ncdu` that way must run
  `ncdu -o FILE DIR` in the batch job, because bare `ncdu DIR` exits 1 with
  no terminal and walks nothing, and browse the result with
  `ncdu -f FILE`.
- `ncdu` scans only its last directory operand. Every operand is charged,
  so `ncdu /big /cheap` is refused for a walk of `/big` that ncdu would not
  make. That errs toward refusing, for a spelling nobody needs.
- `dust --files-from FILE` and `--files0-from FILE` walk the listed paths
  and ignore the operands. The list is not in argv, so the operands, or the
  cwd, are charged, and the charge can name a cheap root while the walk
  reads an expensive one. This is a known false allow in all three consumers,
  the same as `du --files0-from`.
- `ncdu -o -f DIR` names an output file called `-f`: the value of `-o` is
  stepped over, so the call is still a walk of DIR.
- `test_the_unwrapped_list_is_site_configuration` matches tool names as
  whole words, because `dust` and `ncdu` contain `du`.

## Re-measure when

A new release of either tool adds a depth option that bounds the walk, a
value-taking option, a mode that reads no directory, or a change to which
operands it scans. Run the tool under
`strace -f -e trace=getdents64` on a small tree, once per depth option and
once per mode flag, compare the directories read, and check each new value
option with an operand after it. Re-check `ncdu -x --cross-file-system` in
both orders on a directory holding a mount.

## Site config touched

- `[shim].unwrapped_tools`: a site may leave either tool unwrapped
- `[reaper].traversal_budget_s`: when a charged run becomes a finding
- `[reaper].action`: whether that finding is signalled
