# What a site measures before filling `site.toml`

Every value in `site.toml` is compiled into the node artifacts (ADR-0013),
and most of them are not defaults to accept but measurements to take. This
page is the procedure for each: what to measure, how to measure it without
causing the incident the tool exists to prevent, and which key the result
lands in. It carries no figures and no site names (ADR-0014); the numbers
belong beside your own `site.toml`, outside this tree.

Start from `examples/site.example.toml`, a fictional site with every key
written out, and run `walk-blocker validate --site site.toml` after each
change. Validation is shape and consistency; it cannot tell a measured value
from a copied one.

## Census the login shells

Keys: `[hooks.bash]`, `[hooks.zsh]`, `[hooks.fish]` — `enabled`, `file`,
`package`, `gate`. Decision record: ADR-0008.

The shim reaches a remote command only if some startup file put the shim
directory on `PATH` before the command was exec'd, and which file fires for
`ssh host 'cmd'` differs per shell. Which shells matter is a property of the
site, not of the shells, so it is a census, taken twice.

1. **Registered login shells.** `getent passwd` lists every account's
   shell. Tally the distinct shells. A shell that is any account's
   registered login shell is exec'd directly by `ssh host 'cmd'`; no other
   shell's hook can cover it.
2. **Shells actually running.** A live process census on the login node
   (`ps -eo comm=` is enough) over a representative period, not one moment.
   This finds shells reached by nesting — typed by hand inside another
   shell — and shells present as a per-user install rather than a system
   package. Every `sh` process is typically `sh -c '<command>'` launched by
   other tooling, not a personal shell; it is noise here.

Then, per shell:

- A **registered login shell** is `gate = "required"`. Its absence at
  install is an anomaly; the install fails if the hook cannot be proven to
  fire under remote-command conditions.
- A **nested-only shell** is `gate = "best-effort"`. It is written and
  verified when its binary resolves, and its failure never gates the
  install. Do not promote it to soften a warning, and do not demote a
  required shell to make an install pass.
- `file` is the system startup file that fires for a non-interactive,
  non-login invocation — the shell's own documentation says which, and the
  distribution family may relocate it. `package` is the package that owns
  that file, so the installer can warn that it is a managed conffile. The
  installer verifies the file fires; this table only says where it is.
- Every hook names a `file` of its own. `validate` and `build` refuse two
  `[hooks.<shell>]` tables naming the same path: the fish drop-in is
  written whole and removed on uninstall, so a path it shared with an rc
  file would replace, then delete, that file, and two blocks in one file
  strip each other. A disabled hook counts too, because turning it on is
  one edit, and the next build would then install or uninstall over what
  this one wrote. The comparison is of the canonical spellings, which every
  `file` must already be; it does not resolve symlinks, because validation
  runs off the node.

Keep the census output beside `site.toml`. Re-run it when a shell is added
to the node's packages or a group of accounts changes its shell.

## Identify the ssh transports and scope naming

Key: `[reaper].origins`. Decision record: ADR-0003.

A finding records how its process arrived — a login session, a scheduler
step, a container — as a descriptive label read from the process's cgroup
leaf name. More than one inbound ssh transport may serve one node, and each
registers its sessions under its own scope-naming scheme.

1. On the node, `systemd-cgls` shows the tree under each user slice; for a
   given process, the last component of `/proc/<pid>/cgroup` is the leaf
   name the reaper sees. Collect the distinct leaf shapes over a period:
   seated sessions, seatless sessions, container scopes, the per-user
   manager service.
2. Identify what produced each shape. A second ssh transport that terminates
   the connection in its own daemon lands sessions under a different scope
   name from `sshd`; a container runtime has its own.
3. Add one `{pattern, label}` entry per naming scheme, in the order they
   should be tried. A leaf that matches nothing is `other`; an unreadable
   cgroup file is `unknown`. Both are legitimate, and a rising `other`
   count is the signal that the table is behind the site.

A transport whose login does not register a logind session never reaches a
session scope: the session shell and everything under it stay in the
transport daemon's own unit, and the generic `.service` row labels a
person's walk as a daemon's.

Key: `[reaper].login_units`. Decision record: ADR-0039.

1. For a finding labelled as a service whose owner is a person, read the
   leaf and argv of the process and each ancestor from `/proc`, and check
   `loginctl` for a session of that uid. A chain that stays in one service
   unit with a login shell in it is that shape. A login shell's `argv[0]`
   starts with `-`, or its argv is exactly `<shell> -l` or
   `<shell> --login` for a shell the reaper lists (ADR-0039).
2. Name the unit's bare leaf, such as `tailscaled.service`, in
   `login_units`, mapped to a label of its own. A process in the unit takes
   the label only when a login shell is among itself and its ancestors
   inside the unit; the daemon itself, and a chain with no login shell in
   it, fall through to `origins`. Choose a label apart from the generic service
   label, and apart from the session-scope label the same transport gets
   when its login does register a session: the two differ in where PSI can
   see them. The default is empty, which leaves every unit to `origins`.

The label is descriptive only; it never enters the kill decision. Match the
leaf name, never the full path — the path carries another user's session
id, and the audit log has to stay a document that can be shown to the
person whose process is in it (ADR-0012).

## Survey the mounts and decide per mount

Keys: `[filesystems].remote_fstypes`, `remote_proxy`,
`[[filesystems.mounts]]` with `path`, `class`, `maxdepth`, and the measured
`inodes_used`, `capacity_bytes`, `surveyed`. Decision record: ADR-0016.

A mount's class defaults from `/proc/mounts` fields alone: a type on the
remote list, a `host:` source, or a `_netdev`/`addr=` option makes it
expensive. That default fails toward refusal, and the refusal names
`walk-job`. Overrides loosen it, per mount, in a diff. Narrowing the type
list or turning `remote_proxy` off loosens every mount at once and is not
the fix for one small export.

1. Run `walk-blocker survey` on the node as an administrator (the payload
   ships it as `survey.py`; it needs only the node's `python3`). It takes a
   timeout-bounded `statvfs` per mount in a child process, so a wedged
   mount is reported `unmeasured` rather than hanging the survey, and it
   never writes a file.
2. Read the table: type, remoteness and why, the compiled default, capacity
   and inode count where measured. Network and parallel filesystems may
   report synthetic totals — a quota, a tiered capacity, a per-client view —
   so treat the figures as evidence to weigh, not a verdict. A mount point
   with a byte outside `[A-Za-z0-9._/-]` is shown with each such byte as
   `\ooo`. It, and one that is not in canonical form (`/` itself, or a `.`,
   `..` or empty component), gets no proposed entry, because `path` cannot
   name it yet (issue #184).
3. Decide per mount. A small remote export that is cheap to walk in full
   gets a `class = "cheap"` entry with a comment saying why. A remote mount
   that should keep its default gets no entry — delete the proposed one.
   A mount that deserves a deeper bounded walk gets `maxdepth`, but only
   after the measurement in the next section.
4. **A mount left on its default should be left there on purpose.** Keep
   the survey output beside `site.toml`: it is the record that the default
   was seen and chosen, not overlooked. The reconcile logs a line per mount
   that no override covers, so the choice stays visible on the node too.
5. **Keep the figures with the entry.** The survey proposes `inodes_used`,
   `capacity_bytes` and `surveyed` on every measured mount; paste them with
   the entry. In use, not capacity: a network filesystem's inode total is
   often a quota or a synthetic ceiling, and what a full walk visits is what
   is there. Nothing on the node reads them — they are shown on the
   payload's `docs/what-to-run-instead.md`, the page every refusal names,
   so a refused user sees what a full walk of that mount would visit and
   when that was last measured. A figure without `surveyed` fails
   `validate`: a measurement carries its date. Re-survey and update them
   when the reconcile or a user disputes what the page says.

Re-run the survey when the reconcile reports a mount you did not decide
on, when a filesystem is added or replaced, and when a site disputes a
default in either direction.

## Measure a depth allowance without causing the incident

Keys: `[filesystems].maxdepth_allowed`, `depth_allowance_max`,
`[[filesystems.mounts]].maxdepth`. Decision record: ADR-0007.

A per-mount `maxdepth` authorizes a bounded walk deeper than the global
ceiling on that mount alone. The natural first draft of the measurement —
an unbounded `find` per root to see how big things are — is the incident
this tree exists to prevent, run in the name of preventing it. The method
below is the bar; the figures it produces are yours.

1. **Pre-register the criteria.** Before any walk, write down what entry
   count and what wall time at the proposed depth would be acceptable, and
   make them stricter for a larger mount, not looser. A criterion chosen
   after seeing the result is not a criterion.
2. **Walk one root at a time, bounded and capped.** Each walk is
   depth-bounded at the depth under test, capped at an entry count so it
   aborts on the first cap hit, and paused between roots. Run it from a
   `[slurm].partition` node — never from the login node — with the
   filesystem watched from elsewhere so the run can be cancelled the
   moment it hurts anyone.
3. **Never run depth N+1 when depth N already fails the bar.** A walk at
   depth N+1 is a superset of the walk at depth N, so its entry count and
   wall time are at least as large by definition. Start from the depth the
   ceiling already permits; if that already exceeds the criteria, the
   question is answered without walking deeper. Measuring the thing must
   not cause the thing.
4. **Sample the shape.** A root that is trivial at depth N can be enormous
   at N+1 — "shallow and wide" means the width sits exactly at the level a
   raise would open. A capped sample of roots, aborting on the first cap
   hit, gives the shape of the risk before any full count.
5. **Measure the content-reading tool before `find`.** The allowance is
   tool-agnostic, and `rg --max-depth` is the content-reading tool the
   refusal text itself recommends. What a raise authorizes is not only a
   metadata walk but a multi-threaded read of every byte one level deeper,
   on the login node, with no wall-clock bound. Time that first.

Record the criteria, the roots sampled, the depth reached and the result
beside `site.toml`, and re-run the method before raising any allowance,
including when adding a mount that was not listed before. `validate`
enforces only that no `maxdepth` exceeds `depth_allowance_max`.

## Calibrate the stall thresholds

Keys: `[reaper].io_stall_fraction`, `cpu_stall_fraction`. Decision records:
ADR-0002, ADR-0009.

PSI totals are cumulative since boot. A threshold read off the cumulative
table ranks users by how long they have been logged in, and every finding
it produces is a finding forever. Calibrate from the differenced rate over
one poll window, never from a total.

1. Under **known load** — one unbounded recursive traversal running in one
   user's slice, which you start and can stop — read that slice's
   `io.pressure` `full` total at the start and the end of one poll
   interval and difference them. Do the same for every other user slice on
   the node at the same time.
2. The bar is the gap: the differenced fraction for the loaded slice
   against the highest differenced fraction any legitimate slice sustains
   over the same window. Set `io_stall_fraction` inside that gap. If there
   is no gap, the threshold cannot separate them at this poll interval and
   the record should say so rather than picking a number.
3. Repeat for `cpu.pressure` and `cpu_stall_fraction`.

The thresholds select which findings carry `stalling_slice: true`; they
never suppress a record and never gate a kill. A wedged walker shows zero
differenced I/O stall while it hurts everyone, which is why every poll
classifies the whole process table regardless. Re-calibrate when the
node's load class changes.

## Choose the timer slot against the live schedule

Keys: `[timer].on_calendar`, `randomized_delay_sec`, `accuracy_sec`,
`timeout_start_sec`. Decision record: ADR-0017.

This node is shared, and the reaper's poll is one more scheduled thing on
it. The slot in the example is fictional; copying it is the failure mode.

1. As root, `systemctl list-timers --all`. For every account on the node,
   `systemctl --user list-timers` (a per-user manager's timers are
   invisible from the system manager). Add the site's cron.
2. Pick a minute **and** a second that no calendar neighbor uses. A
   per-minute collector makes the second field the only separation left.
3. Note the monotonic timers (`OnUnitActiveSec` and relatives): they drift
   and cannot be dodged by a slot. Record which exist and accept the
   overlap knowingly.
4. Leave `randomized_delay_sec` at zero unless the schedule has no clear
   slot — jitter undoes a chosen one — and keep `accuracy_sec` tight so the
   timer fires where it was aimed rather than coalescing onto a neighbor.
5. `validate` computes the floor for `timeout_start_sec` from the relink
   and kill budgets and refuses a value below it, so systemd never cuts a
   poll off mid-kill. It also passes the expression to
   `systemd-analyze calendar` when that tool is present.

Re-survey the schedule when a timer or cron entry is added to the node.

## Name the trail's readers and the spool's ancestors

Keys: `[install].spool_group`, `[install].trusted_groups`. Decision record:
ADR-0025. Neither has a default: both are facts about this node's groups.

**`spool_group`** is the one group that may read the audit trail. The
spool is `root:<spool_group> 02750` and its files `0640`. By those mode bits
nobody outside the group reads them, including a user whose own process is
in a record. A named ACL entry on the spool, usually inherited from its
parent's default ACL, widens that; `deploy.py` reports each one in the dry
run, the install and `--verify`, and never removes it. Run `getfacl` on the
spool's parent before deploying if the reader set matters.

1. Decide who has to read the trail to make the `--kill` decision. That is
   the group's membership; `deploy.py` does not audit it, and `validate`
   refuses `root`.
2. `getent group <group>` on the node. It must resolve there, not only on
   the workstation that builds the payload; the deployer refuses a name
   that does not.

**`trusted_groups`** is empty unless a spool ancestor is group-writable,
and it is a list of service groups, never of people.

1. On each ancestor of `[install].spool_dir`, `stat -c '%U:%G %a'`. Every
   one must be root-owned. One that is group-writable by a service group —
   a log daemon's package upgrade can leave `/var/log` so — is a candidate;
   one that is other-writable is not, and no entry here makes it one.
2. For each candidate group, `getent group <group>` for its supplementary
   members, and `getent passwd` for accounts whose primary gid it is. Read
   `UID_MIN`, `UID_MAX` and `GID_MIN` from `/etc/login.defs`. List the group
   only if its gid is below `GID_MIN` and no member of either kind has a uid
   in `[UID_MIN, UID_MAX]`.
3. `python3 deploy.py --system --dry-run` as an ordinary user makes the same
   check and names any refusal. It sees what NSS enumerates and no more: a
   directory-service account that is not enumerable is not seen.

Re-measure when a package upgrade touches a spool ancestor, or a listed
group's membership changes.

## Decide the reaper's action

Key: `[reaper].action`, required. Decision records: ADR-0009, ADR-0034,
ADR-0037.

There is no default: a site states one value, and a `site.toml` without it
is refused. `report` records every finding and signals nothing. `kill`
makes the unit run `reaper.py --kill`: the reaper signals findings outside
`NEVER_KILL`, whoever owns the process, up to `max_kills` per poll and with
`kill_grace_s` between `SIGTERM` and `SIGKILL`. The value is compiled into
the service unit, so a redeploy carries it; there is nothing to edit on the
node and nothing there to drift back.

The example states `kill`. A site's first deployment usually states
`report`, and moves to `kill` only on evidence read from that trail:

1. Read the trail for several days of real traffic. Count distinct
   `(verdict, pid, starttime)` keys inside and outside `NEVER_KILL`; rows
   run several times findings.
2. The bar is that every finding outside `NEVER_KILL` is one a human would
   have killed. One that is not is a rule-table or threshold problem to fix
   first, not a loss to accept.
3. Recalibrate the stall thresholds under known load first (above), so
   `stalling_slice` on a kill record means what its reader thinks it means.
4. Decide how a user whose process was killed finds out, and set
   `[site].contact` (operating guide, §12).
5. Set `action = "kill"`, run `validate` and read the line it prints, then
   build and redeploy.

Keep the trail excerpt and the counts that justified the change beside
`site.toml`, outside this tree. Re-read them when the rule table or a
threshold changes, and when the node's traffic class changes.

## Choose when Layer 1's records are copied into the spool

Keys: `[timer].journal_copy_on_calendar`, `[timer].journal_copy_timeout_s`,
`[trusted_binaries].journalctl`, `[install].tmpfiles_dir`. Decision
records: ADR-0044, narrowing ADR-0026. `journal_copy_on_calendar` is
required and has no default.

Layer 1's own records (`refused`, `escape_hatch`, `uncovered_mount`, the
relink's reports) go to the journal, and journald files most of them under
the refused user's uid and keeps them only as long as the node's retention
allows. `walk-blocker-journal-copy.timer` copies every `walk-blocker` entry
into `<spool_dir>/layer1-audit.jsonl`, which the spool group reads by the
spool's mode bits, as it reads the trail; a named ACL entry on the spool,
which the deploy reports, can widen that. The group is granted nothing on
the journal itself. `[install].journal_readable`, which granted it the whole
journal, is withdrawn: `validate` refuses a `site.toml` that sets it,
`true` or `false`, and every deploy revokes the gids a drop-in an earlier
payload wrote under `tmpfiles_dir` records, and removes the drop-in only
once every revoke has succeeded; a drop-in that records no gid is left
alone.

1. Measure the retention on a busy day, as root, for the user with the
   most archived journal files, whose own file rotates fastest:

   ```sh
   ls /var/log/journal/*/ | sed -n 's/^user-\([0-9]*\)@.*/\1/p' | sort | uniq -c | sort -rn | head -n 1
   journalctl --file='/var/log/journal/*/user-<uid>[@.]*' -o short-iso-precise | head -n 1
   ```

   against the current time.
2. Set `journal_copy_on_calendar` to fire at least twice within that
   window, so entries are copied before journald rotates them away. The
   copy's `gap` row detects only rotation of the whole journal, not of one
   user's file (ADR-0044), so it cannot tell you this value is too slow
   for the busiest user. Choose its minute and second against the live schedule as for
   `[timer].on_calendar` (survey the node first), and clear of the reaper's
   slot; `validate` refuses the identical expression.
3. `journal_copy_timeout_s` bounds one run's read of the journal (default
   60). At that time the run stops reading, copies every entry it read and
   saves its position after them, and the next run reads on, so a backlog
   larger than one run's read is copied across runs.
4. `journalctl` is the binary the copy runs as root
   (`docs/node-requirements.md` lists what it must accept).
5. Delete any `journal_readable` line. Keep `tmpfiles_dir` at the value the
   previous payload was built with, so the deploy finds the drop-in to
   remove.
6. `python3 deploy.py --system --dry-run` shows the copy's two units and,
   where an earlier drop-in is present, the `setfacl -x` that revokes its
   grant.

Re-measure when journald's settings or the node's user count change. Any
`"event": "gap"` row after the `"event": "copy_started"` row in
`layer1-audit.jsonl` says a run read too late for the whole journal: the
copy fires too seldom, or runs failed and saved nothing.

## Decide whether the agent hook ships, and to which hosts

Keys: `[agent_hook].enabled`, `[agent_hook].login_hosts`,
`[agent_hook].managed_settings`. Decision record: ADR-0036. The table is
required, and `enabled` and `managed_settings` have no default.

Claude Code's Bash tool runs `find` and `grep` as shell functions, and its
Grep and Glob tools run a bundled ripgrep, so none of them reaches the shim.
The agent hook is a Claude Code plugin that applies the same rule table to
those calls before they run. It is advisory, like the shim.

1. Ask whether the site's users run Claude Code on the node, or reach it
   with `ssh` from a session that does. If neither, set `enabled = false`.
   The payload then carries no plugin.
2. `managed_settings` is the drop-in `deploy.py --system` writes as root to
   force-enable the plugin for every user. Claude Code reads every `*.json`
   in `/etc/claude-code/managed-settings.d/` on Linux, so a file there, named
   for walk-blocker, is the usual choice; `validate` refuses a name that
   does not end in `.json`. Name it even with the hook off: the install and
   the uninstall use it to remove a drop-in an earlier install wrote.
3. `login_hosts` lists the names a developer types after `ssh` to reach the
   node: each host name and each ssh alias in use, exactly, with no
   patterns. For those, the hook judges the remote half of `ssh HOST CMD`
   against `[[filesystems.mounts]]`, so only a mount listed there as
   `expensive` is judged remotely. List the node's expensive mounts there
   if remote judgement matters. Leave `login_hosts` empty to judge local
   walks only.
4. `python3 deploy.py --system --dry-run` shows the drop-in it would write.
   Where the plugin is published for developers' own machines is the site's
   decision; the payload's `agent/` directory is the plugin.

Re-measure when the users' tools change, when a login host or alias is
added, and when a Claude Code upgrade changes its hook contract (ADR-0036).

## Choose the re-assertion interval against the journal's retention

Key: `[timer].reassert_interval_s`. Decision records: ADR-0030 and
ADR-0031. Default 21600, bounded to `[3600, 604800]` by the schema.

Layer 1 reports two standing conditions when they change and then
re-asserts each, marked `"reasserted": true`, once per interval while it
stands: an uncovered expensive mount (ADR-0019, ADR-0030), and coverage
drift, a wrapped name linked since the install and not linked now
(ADR-0031). Each keeps its own clock; this one key sets both. The interval
exists so the condition
is still in the journal after journald has rotated the first line away, so
it is chosen against the shortest window the journal actually keeps on
this node, not against a preference for quiet.

1. Measure the retention the same way the runbook does (`operating.md`,
   §10, "Who can see what, and for how long"):

   ```sh
   systemd-analyze cat-config systemd/journald.conf | grep -E 'SplitMode|SystemMax|MaxRetention'
   journalctl --disk-usage
   journalctl -o short-iso-precise | head -n 1    # the oldest entry you can read
   ```

   Under `SplitMode=uid` the window that matters is the shortest one any
   reader's file holds, and with many active users it is usually set by
   `SystemMaxFiles`, not by disk.
2. Set the interval to at most half the shortest retained window, so at
   least one re-assertion is always inside it, and no lower than 3600.
   Repetition is the safe direction: a shorter interval costs one notice
   line per standing mount per interval, and a longer one can leave the
   journal holding no line at all for a condition that still holds.
3. The effective cadence is the interval rounded up to the next poll. A
   node with nothing uncovered writes nothing on the cadence.

Re-measure when `journald.conf` changes (`SplitMode`, `SystemMaxFiles`,
`SystemMaxUse`, `MaxRetentionSec`), or when the active-user population
grows: under `SplitMode=uid` more users means more files sharing the same
cap, and a shorter window.

## Measure the shim budgets from local disk

Decision record: ADR-0015. No `site.toml` key: the budgets are arguments to
the payload's `measure.sh` and live in the site's own evidence.

`measure.sh` times the fast path (an allowed command) and the guarded path
(a command that reaches a mount judgement) against absolute budgets, and
times the shim against itself so the guarded path's relative cost is
bounded. Run it from **local disk, never from the expensive mount**: the
measurement must not depend on the thing it is measuring the cost of
avoiding. Measure under representative load — a quiet machine reports on
the hour of the day, not on the code — and if the result moves between
runs, record the load with it before deciding anything. Repeat on each
deploy and whenever the node's load class changes.
