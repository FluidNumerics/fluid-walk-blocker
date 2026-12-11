# ADR-0041: rg searching with no path walks the cwd unless stdin is a pipe, a file or a socket

**Status:** accepted, 2026-12-07
The Decision's file-type wording was amended when issue #295 was decided: a regular file on stdin counts as readable only when its stat size is above 0, and the shim adds `-s` to its `-f` test. The wording it replaced is recorded under "Superseded wording" below.
**Evidence:** n/a: measurements on the tool (rg 15.2.0 with no path on each kind of stdin); no site evidence

## Context

`rg PATTERN` with no path operand took the table's cwd fallback whatever its
stdin was, in all three consumers. That was wrong about the tool. Measured on
ripgrep 15.2.0, with no path operand, rg:

Measured in rg's search mode, with stdin not already used for the pattern
list. `rg --files` and `rg -f -` walk the cwd whatever stdin is.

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
applies unless the tool is in search mode with stdin unused and stdin is a
pipe or FIFO, a socket or a regular file whose stat size is above 0. For rg, search mode with stdin
unused means neither `--files` nor a pattern list read from stdin by `-f -`
(`stdin_pattern_flags`, in every spelling); either walks the cwd whatever
stdin is. rg sets it, and no other Profile does. Each consumer reads the one
fact it can see: the shim tests `/dev/stdin` with `-p`, `-S`, and `-f`
together with `-s`; the reaper reads the file type and the size from the
same `stat` of `/proc/<pid>/fd/0` that ADR-0011 reads, with a closed fd 0
read as not readable; and the agent hook
reads a pipe, a here-document or a here-string into the command. The table
takes the fact as `stdin_is_readable`, False by default, so an unknown stdin
keeps the walk charged, and it decides the search mode itself.

## Anonymous inodes and size-0 files (#295)

Measured on ripgrep 15.2.0, bash 5.1.8 and dash on Linux 5.14, with `rg
PAT` and no path, in a directory holding a match one level down:

| stdin | what rg does | bash `-p`/`-S`/`-f` | dash `-p`/`-S`/`-f` |
|---|---|---|---|
| a pipe | searches stdin | `-p` | `-p` |
| a socket | searches stdin | `-S` | `-S` |
| a regular file | searches stdin | `-f` | `-f` |
| a FIFO by name | searches stdin | `-p` | `-p` |
| `/dev/null`, `/dev/zero` | walks the cwd | none | none |
| a directory | walks the cwd | none | none |
| an epoll, eventfd or inotify fd | walks the cwd | `-f` | none |
| fd 0 closed | walks the cwd | none | none |

An epoll, eventfd or inotify fd is an anonymous inode: its file type is 0,
and its size is 0. rg reads file type 0 as none of the kinds it searches,
and so does the reaper's `S_ISREG`. bash's `-f` is true for file type 0, so
under bash as `/bin/sh` the shim allowed a walk that rg makes and the
reaper charges. dash's `-f` is false there.

Three ways to agree were weighed.

- **`-s` beside `-f`, chosen.** An anonymous inode's size is 0, so
  `[ -f /dev/stdin ] && [ -s /dev/stdin ]` is false for it under both
  shells, with no fork. A regular file whose size is 0 is false too: an
  empty file, and procfs and cgroupfs files, which rg reads and does not
  walk on; the reaper reads the size from the same `stat` so that the
  layers agree on it.
- **Read the link.** `readlink /proc/self/fd/0` names `pipe:`, `socket:`
  and `anon_inode:` descriptors without a `stat`. It was rejected: no shell
  the shim runs under has `readlink` built in, so it would be a second
  program before the decision on the guarded path, which ADR-0018 allows
  only the trusted `awk`, and a new `[trusted_binaries]` key; and a file
  named by a path, a FIFO, `/dev/null` or a directory, still needs a `stat`
  to tell apart.
- **Leave the shim as it was.** It keeps bash and dash disagreeing on the
  same fd, which is the defect.

## Consequences

- `tail -f log | rg error`, rg in search mode with stdin unused, is allowed by
  the shim and the hook and is never a reaper finding, at any depth and any
  age. `rg --files` and `rg -f -` are judged as walks of the cwd on every
  stdin.
- `rg PATTERN` at a prompt, on `/dev/null` or with fd 0 closed is judged as
  before.
- `rg PATTERN` on an anonymous inode (an epoll, eventfd or inotify fd) is
  judged a walk of the cwd by the shim under bash and dash and by the
  reaper, as rg makes one (#295).
- Accepted: `rg PATTERN < file` is judged a walk of the cwd by the shim and
  the reaper when the file's stat size is 0, although rg reads it and walks
  nothing. Such files are an empty file and procfs and cgroupfs files such
  as /proc/cpuinfo, /proc/self/status, /proc/version and
  /sys/fs/cgroup/cgroup.procs. (rg reads /proc/cpuinfo from stdin and
  prints 14 with no filename.) sysfs files such as
  /sys/kernel/uevent_seqnum report 4096 and are not affected. On an
  expensive cwd the shim refuses it, and the workaround is
  `rg PAT /proc/cpuinfo` or a pipe. The error is a refusal, never a miss.
- Changed in count, not in kind: the shim's `stat` of `/dev/stdin` waits
  on the server when stdin is a regular file on a stalled network mount
  (#290). `-s` adds a fourth `stat` of `/dev/stdin` (strace: 4 at this
  change, 3 before) after `-f`. Measured on a FUSE mount whose server was
  stopped, each of `-p`, `-S`, `-f` and `stat -L /dev/fd/0` waited until
  the connection was aborted; `-s` was not measured on a stalled mount, and
  each stat waits separately. The wait is only on rg's no-path branch,
  where rg's own `read` of the same stdin would wait on the same server, so
  it adds no hang that rg does not have.
- The reaper reads the size of fd 0 at each poll, while the shim reads it
  once at start. A stdin file truncated to size 0 while rg is still reading
  it is charged as a walk of the cwd from the next poll. A size-0
  pseudo-file that an ordinary user can open, such as /proc/cpuinfo,
  returns at once, so it does not extend rg's run.
- The reaper reads `stdin_readable` as None when `/proc/<pid>/fd/0` is behind
  the ptrace gate. The fallback is then charged against a cwd behind the same
  gate, which is unreadable, so nothing is invented (ADR-0011's argument).
- The hook counts a pipe, a here-document or a here-string as readable stdin.
  A `<` redirect, including from /dev/null, is judged as a walk of the cwd
  there, which errs toward a refusal; the shim and the reaper read the real
  file type. The hook does not model fd duplication or closure: after a pipe,
  a later `<&-` or `<&N` still counts as readable stdin, so `echo a | rg x <&-`
  gets no verdict, although rg walks the cwd there.
- The shim's test of `/dev/stdin` runs only on rg's no-path branch, so the
  counted paths of ADR-0015 and ADR-0018 are unchanged.
- The test suite runs the shim with a pipe on stdin, so the table is asked
  with `stdin_is_readable=True` where the shim was fed a pipe, and the
  hand-written matrix runs rg rows on `/dev/null`
  (`test_rg_on_a_pipe_walks_nothing`,
  `test_rg_reading_a_pipe_is_not_a_traversal`).

## Re-measure when

A new rg major version is adopted on a node: run `rg PAT` with no path on
each stdin kind in both tables above, in a directory holding a match one level
down, and check which ones search stdin.

## Site config touched

none

## Superseded wording

Amended when issue #295 was decided. The Decision above read:

> A Profile may set `fallback_unless_readable_stdin`: its default-root fallback
> applies unless the tool is in search mode with stdin unused and stdin is a
> pipe or FIFO, a socket or a regular file.

and:

> Each consumer reads the one
> fact it can see: the shim tests `/dev/stdin` with `-p`, `-S` and `-f`; the
> reaper reads the file type from the same `stat` of `/proc/<pid>/fd/0` that
> ADR-0011 reads, with a closed fd 0 read as not readable;

A regular file counted whatever its size, and the shim's `-f` alone was true
under bash for an anonymous inode.
