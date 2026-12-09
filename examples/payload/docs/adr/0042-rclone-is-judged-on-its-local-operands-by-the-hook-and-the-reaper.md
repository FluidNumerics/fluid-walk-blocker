# ADR-0042: rclone is judged on its local operands, by the hook and the reaper only

**Status:** accepted, 2026-12-09
**Evidence:** held privately by Fluid Numerics, keyed ADR-0042 — see `docs/evidence.md`; the grammar is measured on the tool (rclone 1.75.2)

## Context

rclone was not in the table, so a long-running rclone on a login node was
invisible to both layers. A process the table does not know is reported
only as `opaque_traversal`, and only while it sits in uninterruptible sleep;
a transfer waiting on the network sleeps interruptibly and is reported by
nothing.

The shape that made this a decision, seen at a reference deployment: a
list-driven `rclone check` comparing a sample of files on an expensive mount
against the same files behind an object-store remote, started by an
automated agent through a `bash -c` whose own parent had exited. It hung on
the remote side, held its threads open, and ran far past the traversal
budget until an operator ended it by hand. Nothing read its output.

rclone's subcommands that list or change a local tree (`sync`, `copy`,
`move`, `check`, `bisync`, the `ls` family, `size`, `tree`, `ncdu`,
`delete`, `purge` and the rest) put the same metadata load on an expensive
mount as `find`, and a transfer of that size belongs in a batch job, where
the scheduler bounds its wall clock.

Four alternatives were on the table:

- **A never-kill verdict for any rclone past an age limit.** It names the
  process and leaves the kill to an operator. Rejected: an operator who is
  not watching is how this one ran on, and a report nobody reads does not
  end it.
- **Charge only the calls that traverse**, leaving out `--files-from` and
  `--no-traverse`. Rejected: the motivating process used both, walked no
  tree, and was the one that needed ending. What makes a transfer of an
  expensive mount wrong on a login node is how long it runs there, not
  whether it lists directories.
- **A killable verdict for any rclone past an age limit**, whatever it names.
  Rejected: it ends remote-to-remote copies that put no load on this node.
- **Wrap rclone in Layer 1 as well.** Rejected for now: the shim's sh grammar
  has no subcommand mode, and a refusal at the prompt would stop interactive
  transfers that a batch job is not always the answer for.

## Decision

rclone gets a profile in the table with a new `root_mode`, `"subcommand"`.
The subcommand is the first positional, after any options, that names one
of rclone's commands; a word before it is the value of an option the table
does not list, and is skipped. A switch of the subcommand placed before it (`rclone -R lsf DIR`) is read as a switch; rclone instead takes the next word as its value and rejects the call (`unknown command`, exit 2), so the table's refusal of it costs nothing. Only the subcommands listed in the profile
walk. They include `touch`, whose `-R` touches every file under its operand;
`mount`, `nfsmount`, `serve`, `rcd`, `gui` and the subcommands that act on
one named entry (`mkdir`, `rcat`, `copyurl` and the like) walk nothing. A walking subcommand's operands are its roots, after the words
some of them take first (`hashsum`'s hash name, `checksum`'s hash name and
sum file, `archive`'s action, `dedupe`'s optional mode). There is no
fall-back to the cwd.

An operand whose first `:` comes before any `/` names a remote and is not a
root. `:local:PATH` is the local backend, and PATH is the root. Every local
operand is charged whatever the flags say, `--files-from` and
`--no-traverse` included. `-x` and `--one-file-system` are a device bound.
`--max-depth` is not a bound.

The profile has `layer1=False`: Layer 1 never wraps rclone, whatever a
site's `[shim].unwrapped_tools` lists, and rclone is not part of the
default that list replaces. The agent hook and the reaper judge it from the
table like any other tool. Under `--kill`, an rclone past the traversal
budget with a local root on an expensive mount is a `runaway_traversal`,
or an `orphan_traversal` when its parent is init, and is signalled.

## Consequences

- An rclone transfer of an expensive mount on the login node is ended once
  it passes the traversal budget, however legitimate. The redirect is
  `walk-job -- rclone ...`, which moves it to the scheduler. A site whose
  users run long transfers on the login node by design should raise
  `[reaper].traversal_budget_s` or run the reaper in `report` mode before
  deploying this.
- A remote-to-remote rclone is not a traversal at all, at any cwd, so it is
  neither a finding nor an `opaque_traversal`: a known tool is never opaque.
- `--max-depth` is a value flag and not a depth flag, unlike `find`'s
  `-maxdepth`. Its default, `-1`, means unlimited, and as a depth value it
  would read as malformed, which the table allows. So the hook refuses a
  shallow rclone listing at a mount root that it would allow from `find`.
  The reaper is unaffected, because it does not consult depth bounds.
- The option lists are rclone's own help, not typed by hand: the global
  options every flag group but Backend types with a value, and each walking
  subcommand's own typed options, in force only within it.
  `tests/data/rclone-options.tsv`, written by `tools/rclone_options.py`,
  holds that help, and a test holds the lists to it. Backend options
  (`--s3-...` and several hundred like it) are not listed. Before the
  subcommand, a backend option's value is skipped as an unknown word; after
  it, a backend option given its value as the next word has the value read
  as an operand, and a relative value is charged under the cwd. pflag does
  not abbreviate long options, so neither does the profile.
- `rclone touch FILE` is charged like `touch -R`, so a single-file touch at
  or near an expensive mount's root, or with a relative operand from such a
  cwd, is refused by the hook.
- A named remote whose configured type is `local` reads as a remote: its
  type lives in the user's rclone config, which neither layer reads.
- rclone has no shim, so `rclone` is never linked into the shim's
  directory and Layer 1 records nothing about it. Its rows live in
  `tests/argv_cases.py`'s `RCLONE_CASES`, kept out of `CASES`, which the
  shim judges too. They are asserted against the table, the hook and the
  reaper, and `test_rclone_is_never_wrapped_whatever_the_site_lists` pins
  the shim's side.

## Re-measure when

A new rclone release adds a command, a value-taking option, a recursive
switch on a non-walking subcommand, or a change to how it tells a remote
from a path. With that rclone first on PATH, run
`python3 tools/rclone_options.py > tests/data/rclone-options.tsv`, then copy
what `test_rclone_option_lists_match_the_snapshot` reports into the profile,
check each non-walking subcommand's `--help` for a recursive switch, and run
`rclone lsf` on each operand shape in `test_rclone_local_operand`.

## Site config touched

- `[shim].unwrapped_tools`: does not reach rclone
- `[reaper].traversal_budget_s`: when a charged rclone becomes a finding
- `[reaper].action`: whether that finding is signalled
