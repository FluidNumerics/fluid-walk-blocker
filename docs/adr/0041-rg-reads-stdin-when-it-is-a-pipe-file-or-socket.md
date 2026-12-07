# ADR-0041: rg with no path walks the cwd unless stdin is a pipe, a file or a socket

**Status:** accepted, 2026-12-07
**Evidence:** held privately by Fluid Numerics, keyed ADR-0041 — see `docs/evidence.md`

## Context

`rg PATTERN` with no path operand took the table's cwd fallback whatever its
stdin was, in all three consumers. That was wrong about the tool. Measured on
ripgrep 15.x, with no path operand, rg:

| stdin | what rg does |
|---|---|
| a pipe or a FIFO | searches stdin, walks nothing |
| a socket | searches stdin, walks nothing |
| a regular file | searches stdin, walks nothing |
| `/dev/null` | walks the cwd, recursively and unbounded |
| fd 0 closed | walks the cwd, recursively and unbounded |
| a terminal | walks the cwd (rg's documented behavior) |

ADR-0040 made the misread matter. A long-running `tail -f log | rg error`
left in a project directory at least `[filesystems].unscoped_depth`
components below an expensive mount point is a known tool past the traversal
budget, so under `--kill` the reaper signalled a filter that walks nothing.
Below that depth the shim refused the same pipeline outright, and the misread
dates from before ADR-0040.

Two alternatives were on the table.

- **Mark rg `fallback_needs_tty`, as ugrep is (ADR-0011).** It removes the
  false positive and introduces a miss: `rg PATTERN </dev/null`, the shape
  of a cron job or a `nohup` run, is not at a terminal and still walks the
  whole cwd. A terminal test answers ugrep's question, not rg's.
- **Give rg no default root.** It removes the false positive by giving up
  `rg PATTERN` typed at a prompt in a directory on the expensive filesystem,
  which really walks that directory unbounded. That is the shape the layers
  exist to catch, the same reason ADR-0011 kept ugrep's fallback.

## Decision

A Profile may set `fallback_unless_readable_stdin`: its default-root fallback
applies unless stdin is a pipe or FIFO, a socket or a regular file. rg sets
it, and no other Profile does. Each consumer reads the one fact it can see:
the shim tests `/dev/stdin` with `-p`, `-S` and `-f`; the reaper reads the
file type from the same `stat` of `/proc/<pid>/fd/0` that ADR-0011 reads,
with a closed fd 0 read as not readable; and the agent hook reads a pipe into
the command. The table takes the fact as `stdin_is_readable`, False by
default, so an unknown stdin keeps the walk charged.

## Consequences

- `tail -f log | rg error` is allowed by the shim and the hook and is never a
  reaper finding, at any depth and any age.
- `rg PATTERN` at a prompt, on `/dev/null` or with fd 0 closed is judged as
  before.
- The reaper reads `stdin_readable` as None when `/proc/<pid>/fd/0` is behind
  the ptrace gate. The fallback is then charged against a cwd behind the same
  gate, which is unreadable, so nothing is invented (ADR-0011's argument).
- The hook sees only a pipe into the command, not a redirect from a file, so
  `rg PATTERN <file` is judged as a walk of the cwd there. That errs toward a
  refusal, and the shim and the reaper read the real file type.
- The shim's test of `/dev/stdin` runs only on rg's no-path branch, so the
  counted paths of ADR-0015 and ADR-0018 are unchanged.
- The test suite runs the shim with a pipe on stdin, so the table is asked
  with `stdin_is_readable=True` where the shim was fed a pipe, and the
  hand-written matrix runs rg rows on `/dev/null`
  (`test_rg_on_a_pipe_walks_nothing`,
  `test_rg_reading_a_pipe_is_not_a_traversal`).

## Re-measure when

A new rg major version is adopted on a node: run `rg PAT` with no path on
each stdin kind in the table above, in a directory holding a match one level
down, and check which ones search stdin.

## Site config touched

none
