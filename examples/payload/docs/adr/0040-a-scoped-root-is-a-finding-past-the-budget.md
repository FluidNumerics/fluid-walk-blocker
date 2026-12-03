# ADR-0040: A scoped root is a reaper finding once its walk is past the traversal budget

**Status:** accepted, 2026-12-02
**Evidence:** held privately by Fluid Numerics, keyed ADR-0040 — see `docs/evidence.md`

## Context

Layer 1 lets a known tool walk unbounded from a root at least
`[filesystems].unscoped_depth` components below an expensive mount point,
because such a subtree is taken to be scoped work. The reaper inherited that
judgement: `traversal_roots()` asked `judge_root()` the shim's question, so a
root that deep was no hit, and a known tool walking it fell past every arm of
`classify()`. It could never be `runaway_traversal` or `orphan_traversal`,
and the `opaque_traversal` arm is closed to known tools, so it could never be
anything. Under `--kill` it was out of reach however long it ran.

The scope depth is a prediction made before a command runs: that a subtree
that deep is small enough to walk. The reaper already declines the other
prediction of that kind. It does not consult a depth bound, because "a
bounded walk doing that [running past budget] is still worth naming"
(`test_layer2_agrees_with_layer1_on_every_matrix_row`). A process past the
budget is evidence against either prediction, and the two were treated
differently.

At a reference deployment, a recursive content search from a root exactly
`unscoped_depth` below a parallel-filesystem mount ran for many hours in D
state, from a login session whose client had gone. Layer 1 allowed it, as
designed, and the reaper's D-streak counter tracked it without being able to
name it. A census of the node's process table at the time found that the
scope exemption hid that one process and no other.

The alternatives on the table:

- **Report scoped walks under a new verdict in `NEVER_KILL`, and promote it
  later on trail evidence.** Its strongest form: every killable verdict so
  far was earned by a report-only trail read against real traffic, and this
  one adds owners who were told their walk was allowed. Rejected because the
  verdict would not be new in kind: a known tool past the budget on an
  expensive mount is exactly what `runaway_traversal` and `orphan_traversal`
  already claim, and a site's choice of `[reaper].action` (ADR-0034,
  ADR-0037) is where "report before kill" is decided, not per verdict.
- **Raise `[filesystems].unscoped_depth` at the site.** Rejected: that key is
  Layer 1's too, so it would refuse, before they start, every unbounded walk
  in a project directory that finishes well within the budget, to reach the
  rare one that does not.
- **Gate on the login session having closed.** Closer to the shape seen, but
  a closed session does not show the output is unwanted, for the reason
  ADR-0028 gives for reparenting: `nohup CMD > file &` and a logout look the
  same. Not ruled out as a later, additional condition.

## Decision

The reaper judges a root with `judge_root(..., honor_scope=False)`. When no
other reason applies and the root lies inside an expensive mount, the hit is
the innermost expensive mount containing it, with the reason
`in_scoped_subtree`. A root on a cheap mount nested inside that expensive
mount, such as a tmpfs or a squashfuse image under it, is on the cheap
filesystem and is no hit: the reaper reads the cheap mount points from the
same mount table for this, by mount point and never by `stat()` on the root.
At one mount point, the last row in the table decides: a cheap mount stacked
over the expensive one is no hit, and an expensive mount stacked over a cheap
one is still a hit.
Every hit the shim makes keeps its own reason, and Layer 1 keeps the default,
so the shim and the agent hook are unchanged.

`classify()` treats a process whose every hit is `in_scoped_subtree` as having
no hit while it is within the budget, and as a known tool on an expensive
mount once it is past it: `runaway_traversal` with its parent alive,
`orphan_traversal` reparented to init. Such a process is never a member of a
`fanout_traversal` group.

## Consequences

- Under `--kill`, a known tool walking a scoped root is killed at the first
  poll after it passes `[reaper].traversal_budget_s`. Its owner was allowed to
  start it; the users' page says the budget applies to it as well.
- Fan-out has no budget, so counting scoped walks toward it would end young,
  scoped work at once. They are left out. A walk with one refused root and one
  scoped root is not scoped-only, and counts as it always did.
- A root the shim refuses names the finding ahead of a scoped one, so the
  trail's `reason` says `in_scoped_subtree` only when no other reason holds.
- A `find` with no path operand and an absolute path elsewhere in argv
  (`find -name x -newer /etc/hosts`) walks the cwd, but the operand scan
  cannot tell that path from an unmodelled leading option, so the walk is
  `unparsed_traversal` from a scoped cwd, as it was before this record and as
  it is from a cheap cwd. That verdict is never killed, so such a walk is
  reported and not budgeted.
- A scoped, orphaned walk past the budget with almost no CPU is
  `orphan_traversal`, not `orphan_idle`, whether it is blocked or sleeping.
  It is on an expensive mount, which `orphan_idle` excludes, as it already
  did for a root the shim refuses. Under `--kill` such a walk is now killed;
  before this record a sleeping one was `orphan_idle`, which is never killed.
- `test_layer2_agrees_with_layer1_on_every_matrix_row` still holds: Layer 2
  now reports a superset of what it did.
- Tests: `test_a_scoped_walk_past_budget_with_a_parent_is_a_runaway`,
  `test_a_scoped_walk_past_budget_and_orphaned_is_an_orphan_traversal`,
  `test_a_young_scoped_walk_is_left_alone`,
  `test_young_scoped_walks_are_not_a_fanout`,
  `test_scoped_walks_past_budget_are_runaways_not_a_fanout`,
  `test_a_refused_root_names_the_finding_ahead_of_a_scoped_one`,
  `test_a_scoped_walk_still_counts_toward_fanout_through_a_refused_root`,
  `test_a_walk_on_a_cheap_mount_nested_in_a_scoped_subtree_is_nothing`,
  `test_run_reads_the_cheap_mounts_from_the_mount_table`, and in the rule
  table `test_judge_root_honors_scope_by_default`,
  `test_judge_root_without_scope_keeps_every_other_reason`,
  `test_judge_root_without_scope_skips_a_root_on_a_nested_cheap_mount` and
  `test_the_last_row_at_a_mount_point_decides_its_class`.

## Re-measure when

n/a: structural. This record adds no number. It reads
`[filesystems].unscoped_depth` and `[reaper].traversal_budget_s`, which are
calibrated as they always were.

## Site config touched

- `[filesystems].unscoped_depth`, which the reaper already read through
  `judge_root()`: a root at least this many components below an expensive
  mount point is now a hit with the reason `in_scoped_subtree`, which
  `classify()` holds to `[reaper].traversal_budget_s` and leaves out of
  fan-out.
- `[reaper].traversal_budget_s`, now applied to scoped roots as well.
