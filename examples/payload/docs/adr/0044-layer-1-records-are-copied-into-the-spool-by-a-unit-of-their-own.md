# ADR-0044: Layer 1's records are copied into the spool by a unit of their own, and the whole-journal grant is withdrawn

**Status:** accepted, 2026-12-15
The Decision's sentence on a `MESSAGE` past the shim's bound was added when issue #329 was decided, replacing nothing. Nothing moved.
The Decision's sentence on a rotation that deletes a generation was added when issue #326 was decided, replacing nothing. Nothing moved.
The Decision's account of a run that fails or times out, with the Consequences bullet on a stalled journal, was amended when issue #328 was decided: the copy reads in batches and keeps every entry it read, so a backlog larger than one run's read is copied across runs. The wording it replaced is recorded under "Superseded wording" below.
**Narrows:** ADR-0026, "`[install].journal_readable` (default off) grants `[install].spool_group` read on the systemd journal."
**Evidence:** held privately by Fluid Numerics, keyed ADR-0044 — see `docs/evidence.md`

## Context

Layer 1 exists partly to be measured. ADR-0001 gives the shim an audited
escape hatch "because a block with no override gets routed around with
`\find` and then nothing is measurable", and the grimoire tells a user who
reaches for the hatch routinely that the table is missing their case. Both
assume a history: how often the shim refused, for whom, and how often the
hatch was used, over days and weeks.

Everything the shim reports goes to journald through `logger -t
walk-blocker` (ADR-0012), and the journal is the only place it lives.
journald's retention is a property of the node. Under the default
`SplitMode=uid` every active user has a journal file of their own, and
`SystemMaxFiles` caps the archived files for all of them together, so on a
busy login node file count, not disk, rotates the oldest entries away.
Measured at a reference deployment, the retained window was under a day,
and it was measured again months later with the same result. A refusal
from yesterday is gone. ADR-0030 and ADR-0031 re-assert the two standing
conditions so rotation cannot hide them, but a refusal and an override are
events, and an event cannot be re-asserted. The Layer 2 trail, by contrast,
lives in the spool, is bounded by bytes, and reaches back to the install,
so the two layers keep records over very different lengths of time.

ADR-0026 considered a filtered copy into the spool and rejected it "for
now, not refuted", on two grounds: a journal read on Layer 2's poll lets a
stalled journal stall the backstop, and a third writer into the spool needs
its own trust story. It granted the spool group read on the whole journal
instead, which made the window visible but did not lengthen it.

The alternatives:

**Raise journald's retention.** A site drop-in raising `SystemMaxFiles` or
setting `MaxRetentionSec`. Its strongest form is that it fixes the cause,
keeps every record in the one place journald already guards, and needs no
new writer. Rejected, as ADR-0030 rejected it for standing conditions: the
journal is shared by every tenant and its retention is the site's disk and
exposure decision, and under ADR-0026's grant a longer retention lets the
spool group read more of every user's and every service's history. It also
only moves the gap: a busy enough week outruns any finite setting.

**Do the copy in the relink, under the relink's bound.** Its strongest form
is that it needs no new unit, runs at the poll's cadence, and inherits the
relink's `timeout --kill-after`. Rejected: the relink is the reaper's
`ExecStartPre`, so a stalled journal would delay every poll by up to the
bound. That answers ADR-0026's first objection with a bound, not with
isolation, and the backstop's latency would then depend on journald.

**Do the copy from the reaper.** ADR-0026's own form of this proposal.
Rejected for ADR-0026's reason, which still holds.

**Forward the records off the node.** Its strongest form is retention
independent of the node and a reader set independent of the spool group.
Rejected: it sends other tenants' command lines and uids to a system this
tree neither ships nor checks, and the trail does not leave the node by
decision (ADR-0012, ADR-0025).

**Keep the whole-journal grant beside the copy.** Its strongest form is
that it costs nothing to keep, and a reader with it can still see journal
lines the copy filters out. Rejected: the grant's price was reading every
service's and every user's journal, paid only because the spool group had
no other way to read Layer 1. With the copy, the group reads exactly
walk-blocker's records, which is the data scope ADR-0025 chose for the
trail, and a grant wider than the reading needs is what ADR-0025 removed
from the spool.

## Decision

A oneshot unit of its own, `walk-blocker-journal-copy.service`, with its own
timer at `[timer].journal_copy_on_calendar` (required, no default,
ADR-0017), copies every journal entry with `SYSLOG_IDENTIFIER=walk-blocker`
into `<spool>/layer1-audit.jsonl`. It runs as root, reads from the position
it saved last time (`journalctl --after-cursor`), and runs under `timeout
--kill-after` with `[timer].journal_copy_timeout_s`. It shares no unit,
ordering or dependency with `walk-blocker.service`, so nothing it waits on
can delay a poll.

Each copied row carries the journal's trusted fields: `uid` from `_UID`,
`pid` from `_PID`, `ts` from `__REALTIME_TIMESTAMP`, and `cursor` from
`__CURSOR`, beside the shim's own record parsed from `MESSAGE` under
`record`. A `MESSAGE` that is not a JSON object is kept as a string under
`message`, with `unparsed: true`. A `MESSAGE` longer than the shim's own
bound, `SG_LOG_SIZE` (8 KiB), was not written by the shim, so it is cut to
that many bytes and kept the same way, with `message_truncated: true`. The saved position and its timestamp are
in `<spool>/layer1-copy.state`, replaced by rename only after the rows it
covers are written and synced. A run that finds the journal's oldest
retained entry newer than the saved position appends one `gap` row naming
both times before it copies. That entry is the oldest of the whole merged
journal, so the row detects rotation of the whole journal only: under
`SplitMode=uid` one user's file can rotate walk-blocker's records away while
another file still holds an older entry, and no `gap` row is written. The first run appends a `copy_started` row
naming the oldest entry it could read. The copy reads journalctl's output
as it arrives and writes it in batches, each followed by the saved
position. At `journal_copy_timeout_s` a run stops reading, writes the
entries it read and saves its position after the last of them, so the
next run reads on from there and a backlog larger than one run's read is
copied across runs. A run that fails keeps every entry it read before the
failure; one that fails or times out before any entry arrives saves
nothing.

The file is written as the trail is: relative to the spool's descriptor,
`O_NOFOLLOW`, only when the spool carries its marker (ADR-0025), `0640`,
with the group taken from the spool's setgid bit. It rotates to one `.1`
generation at `[reaper].audit_max_bytes`. Any account can log under the
tag, so a flood can rotate records out of both generations: a rotation
that deletes the older generation opens the new file with a `discarded`
row naming the earliest record `ts` in the first 256 KiB of that
generation and the latest in its last 256 KiB, so the loss is written
down, as a `gap` is. Its exit codes are `0` (copied,
or nothing new, or stopped at the time limit with what it read copied),
`2` (the journal could not be read, or the read timed out before any entry
arrived), and `4` (UNRECORDED: the spool failed its check or a write into
it failed; the position stays after the last batch written). `deploy.py` installs, removes and verifies
the unit pair with the others.

`[install].journal_readable` is withdrawn, and the build refuses a
`site.toml` that sets it. `deploy.py` keeps the removal half of ADR-0026 on
every install, not only on `--uninstall`: the gids a drop-in a previous
payload wrote records are revoked, and the drop-in is removed only after
every revoke has succeeded, so a node that had the grant loses it at the
upgrade and a failed revoke is retried. Exit `10` is retired.

## Consequences

- **Layer 1's history lasts as long as the trail's, not the journal's.**
  The copy has to run more often than the journal rotates, or the record
  between runs is lost. A loss that rotates the whole journal past the last
  run is written down as a `gap` row rather than read as silence; a loss
  confined to one user's file is not, so the cadence is chosen against the
  busiest user's file window, not the whole journal's. A `gap` says records
  in that interval may be missing, not that any were.
- **A stalled journal stalls only the copy.** The reaper's unit never
  waits on it. A copy that times out keeps what it read and leaves its
  position after it, and the next run covers the rest, or records a `gap`
  if the journal rotated past it first. A large backlog takes more runs,
  not a larger read: one run holds at most a batch of rows.
- **The authority for who logged a record is `_UID`, never the record.**
  Any account can run `logger -t walk-blocker` with any text, so a forged
  `refused` row is possible, in the copy as in the journal. Its `uid` is
  still the forger's, stamped by journald from the socket. A reader trusts
  the row's `uid` and treats the record's own fields as the caller's
  claim. Rows with `uid` 0 are root's: the relink's records, or the
  shim's in a root shell.
- **Rows can repeat after a crash.** A crash between the sync of
  the rows and the rename of the state file copies the same entries again
  on the next run. Each row carries its `cursor`, so a reader dedups on it.
- **The spool group reads less than before.** It loses every other
  service's and user's journal and keeps walk-blocker's records, which now
  reach back further. An ordinary user still reads their own Layer 1
  records in their own journal, for as long as the node keeps them
  (ADR-0025); the copy is closed to them by the spool's mode bits,
  unless a named ACL entry the deploy reports opens it.
- **A reader of Layer 1 reads the spool, not the journal.** Anything that
  tested journal-file ACLs to decide whether Layer 1 was visible
  (ADR-0026's "a reader proves access by reading") now reads
  `layer1-audit.jsonl`, and its `copy_started` and `gap` rows say what span
  the file covers.
- **A deploy of this payload revokes; nothing else does.** A node that had
  the grant keeps it until a payload built under this record is installed
  or uninstalled. A hand-set entry for a gid the drop-in names goes with
  the revoke; entries for any other gid are still neither checked nor
  removed (ADR-0026).
- **Two more units.** The deploy's install, uninstall and `--verify` each
  handle the pair, and the dry run names them.

## Re-measure when

The node's journal retention, its user count, or journald's `SplitMode=`
changes. Find the uid with the most archived journal files (`ls
/var/log/journal/*/`, counting `user-<uid>@` names), read the oldest entry
its files hold (`journalctl --file='/var/log/journal/*/user-<uid>[@.]*' -o
short-iso-precise | head -n 1`) against the current time, and set
`[timer].journal_copy_on_calendar` to fire at least twice within the
shortest such window measured. Any `gap` row in `layer1-audit.jsonl` after
the `copy_started` row says the cadence is too slow even for the whole
journal; its absence does not prove the busiest user's file kept up.

## Site config touched

- `[timer].journal_copy_on_calendar`: new, required
- `[timer].journal_copy_timeout_s`: new
- `[trusted_binaries].journalctl`: new; the copy runs as root, and every
  binary a root-run artifact calls is named in that table
- `[reaper].audit_max_bytes`: also bounds `layer1-audit.jsonl`
- `[install].journal_readable`: withdrawn; the build refuses it
- `[install].tmpfiles_dir`: still read, to remove a drop-in a previous
  payload wrote
- `[install].spool_group`: reads the copy

## Superseded wording

Amended when issue #328 was decided. The Decision above read:

> A run that fails or times out saves
> nothing, so the next run starts from the same position.

and

> Its exit codes are `0` (copied,
> or nothing new), `2` (the journal could not be read, or the read timed out;
> nothing saved), and `4` (UNRECORDED: the spool failed its check or a write
> into it failed; nothing saved).

The Consequences above read:

> - **A stalled journal stalls only the copy.** The reaper's unit never
>   waits on it. A copy that times out leaves its position where it was, and
>   the next run covers the interval, or records a `gap` if the journal
>   rotated past it first.

A backlog that took longer than `journal_copy_timeout_s` to read stalled
every run, since each one saved nothing and the next read the same backlog
again, until journald rotated it away.
