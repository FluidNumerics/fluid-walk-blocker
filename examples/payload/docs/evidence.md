# Where the evidence is

This tree carries decisions, not the evidence for them (ADR-0014). An ADR
here says what was decided, what was rejected and in what form, what follows,
and — where the decision rests on a measurement — what class of thing was
measured, at what class of deployment, and under what condition a site should
measure again. It does not say the number. The number describes a site, not
the tool; it is that site's operational information; and a second site that
reads it copies it instead of measuring.

The evidence exists. It was gathered at a reference deployment while the
predecessor was designed and reviewed, and every measured claim in the ADR
index rests on a record: the commands run, their output, the conditions they
ran under, and the reasoning from result to decision. It is held privately by
Fluid Numerics, keyed by ADR number. It is not in this repository, not in any
site's build of it, and not in the payload a site deploys.

## What is held, and how to ask

For each ADR that rests on a measurement, Fluid Numerics holds the commands
that were run, the results they produced, the conditions under which they ran
— load, time window, account, what else was on the machine — and the
reasoning that connected the result to the decision. Records are keyed by ADR
number and nothing else.

A site that needs a record asks Fluid Numerics, citing the ADR number. What is
released, and to whom, is decided per request under the terms the reference
deployment's owner set; the ADR number is the key, not an entitlement.

A site that measures for itself — and every "Re-measure when" section is an
invitation to — keeps its own record beside its own `site.toml`, outside this
tree, in the same shape: commands, results, conditions, reasoning, keyed by
the ADR it bears on.

## What is held, by ADR

| ADR | Class of evidence held |
|---|---|
| 0001 Two layers, only one enforces | The text-guard payload harness and the case it missed; a sample of unbounded traversals, by tool |
| 0002 Budget on per-user I/O pressure, not CPU | Per-slice `io.pressure` ranking; differenced-rate calibration over one window |
| 0003 Read PSI at the user slice; origin descriptive | Session-scope census by transport; slice-versus-scope readability probes |
| 0004 Root-owned deployment only | Ownership state after `cp -a` from a user checkout |
| 0005 `deploy.py` takes no path arguments | The root-write-sink × interpolation-context matrix, and the review rounds behind it |
| 0006 Source tree stays user-owned | The repeated review finding, and the snapshot-window measurement |
| 0007 No namespace index; per-mount ceiling is site config; walk-job is the general answer | Mount census (type, capacity, inodes); staged depth walks with pre-registered criteria; vendor catalog sizing; `du -d` traversal counts |
| 0008 Hook shells are a config list, required vs best-effort | Login-shell and live-process shell censuses; startup-file probes per shell |
| 0009 PSI corroborates, does not gate | Differenced PSI per uid against a live process table; counter-by-counter blindness table; full-table classification count; the trail reading behind the alerting split |
| 0010 `opaque_traversal` names unmodelled tools | The first trail reading, by verdict and tool |
| 0011 Layer 2 reads stdin from /proc | `ugrep` stdin behavior by version; fd/0 device probes; per-process `stat` cost |
| 0012 Audit trail root-writable-only, readable (narrowed by 0025: by one site-named group) | Audit directory mode as deployed, and who could read it |
| 0013 Site configuration is compiled at build time, not read at run time (narrowed by 0027: the uninstall refuses another configuration) | n/a: structural |
| 0014 The generic tree carries decisions, not site evidence | n/a: structural |
| 0015 Node code is POSIX `sh` or stdlib-only Python 3.9, and the shim is the `sh` part | `sh` versus `python3 -S` start cost; the budget history against load |
| 0016 A mount's class defaults from remoteness, is overridden per mount in site config, and is measured only out of band | n/a: design discussion |
| 0017 The reaper's timer slot is site configuration chosen against the live schedule of the target node | Timer census at a reference deployment: the neighbors, their accuracy and delay settings, and the slot chosen |
| 0018 The fork-free rule is the fast path's; the guarded path pays one documented fork to read the mount table | Guarded-path timing with the trusted `awk` against the pure-`sh` reader on a reference deployment's mount table; the clone and program counts under `strace` are tool facts and live in the test |
| 0019 The reconcile reports an uncovered mount when its state changes, not on every poll (narrowed by 0030: a standing mount is re-asserted on a slow cadence) | n/a: design discussion, prompted by the owner's reading of the first deployment plan |
| 0020 `opaque_traversal` names a process blocked at two consecutive polls, not one | A predecessor's report-only trail over several days at a reference deployment: distinct processes per verdict, and what the `opaque_traversal` rows were |
| 0021 Root is the authorization | n/a: structural |
| 0022 The generic tree is published, and the term half of the gate runs only where the terms are | The pre-publication audit of the object graph: what was scanned, the one finding and the object that carried it, and the collection request outstanding at publication |
| 0023 A record states what holds now, and narrowed wording moves below it | n/a: structural |
| 0024 A refusal is legible to a caller that reads neither stderr nor a pipeline's exit code | n/a: structural |
| 0025 The audit trail is readable by a site-named group, and a listed service group may hold a spool ancestor | The spool ancestors' owner, group and mode before and after the package upgrade that changed them, and the membership of the group it left holding write |
| 0026 A site may grant the spool group read on the whole journal, and the deployer proves the grant landed (narrowed by 0044: the grant is withdrawn) | journald's storage and split mode, the journal directories' and files' ACLs by class of entry, how many journal files the reader could open, and a root pull of the same window showing the refusals that reader could not see |
| 0027 The uninstall refuses an install that was not built from its own configuration (narrowed by 0029: the payload is checked against its own lock) | n/a: structural |
| 0028 An orphaned traversal is a finding only past the traversal budget (narrowed by 0034: `--kill` is the whole action) | The trail row naming a reparented known-tool walk shortly after it started, and the same process's age at a later firing |
| 0029 The dry run and the install check the payload against its own record | n/a: structural |
| 0030 The reconcile re-asserts a standing uncovered mount on a slow cadence, beside its change records (narrowed by 0031: coverage drift is standing too) | journald's split mode and rotation limits as configured, the journal's disk usage, and the oldest entry a reader could read, against how long an uncovered mount had been standing |
| 0031 Coverage drift is a standing condition, remembered as a high-water linked set (narrowed by 0033: `unknown` is logged at err) | n/a: structural; retention as ADR-0030 |
| 0032 The node has declared requirements, and a fault only below one is unsupported | n/a: upstream documentation and measurements on the tool; no site evidence |
| 0033 A coverage change the relink cannot judge is logged at err, above real drift | n/a: structural |
| 0034 The reaper's action is a site value compiled into the unit (narrowed by 0037: no default) | n/a: structural |
| 0035 The install dates PATH injection with a marker in the spool (narrowed by 0038: a disabled shell's hook counts when proven ours) | n/a: structural |
| 0036 An agent hook carries Layer 1's rule table to Claude Code, compiled like the shim, and it denies but never rewrites | n/a: structural; the bypass is a property of the tool |
| 0037 The reaper's action is a required site value with no default | n/a: structural |
| 0038 A disabled shell's hook counts toward the injection marker when its file proves it ours | n/a: structural |
| 0039 A login inside a service unit is labelled from site-named login units | The process tree of a login that stayed in the transport daemon's unit: each process's leaf cgroup, `argv[0]` and audit login uid, and the trail row that labelled it a service |
| 0040 A scoped root is a reaper finding once its walk is past the traversal budget | The process table of a known tool, recursive, rooted exactly `unscoped_depth` below a parallel-filesystem mount, hours past the budget in D state, its D-streak and its login session state; and a census of every known tool past the budget whose only hit was a scoped root |
| 0041 rg searching with no path walks the cwd unless stdin is a pipe, a file or a socket | n/a: measurements on the tool (rg with no path on each kind of stdin); no site evidence |
| 0042 rclone is judged on its local operands, by the hook and the reaper only | the process shape that motivated it: a list-driven rclone check hung on a remote far past the traversal budget under an orphaned shell; the grammar is measured on the tool (rclone 1.75.2) |
| 0043 ncdu and dust are judged as du-shaped walks | the process shape that motivated it: ncdu runs over large trees on an expensive mount, unkillable as `opaque_traversal`; the grammar is measured on the tools (ncdu 1.24.1, dust 1.2.6) |
| 0044 Layer 1's records are copied into the spool by a unit of their own, and the whole-journal grant is withdrawn | journald's split mode and rotation limits as configured, and the oldest entry the journal held against the current time, read on more than one date |

## What this file is not

- **It is not a pointer to where the records live.** No path, host, ticket
  system or document store is named here, and none should be added. The key
  is the ADR number and the route is to ask.
- **It is not a promise that a record exists for an n/a row.** A structural
  decision has no measurement behind it, and asking for one returns the ADR.
- **It is not a substitute for re-measuring.** A record from a reference
  deployment says what was true there, then. The "Re-measure when" section of
  each ADR says what a site should do instead of reading it.
