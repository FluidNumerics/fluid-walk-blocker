#!/usr/bin/env python3
"""Deploy walk-blocker from a built payload onto the node it was built for.

    python3 deploy.py --system           as root, install
    python3 deploy.py --system --dry-run make every check and PRINT the
                                         commands, writing nothing; needs no
                                         privilege, and says which checks it
                                         could not make as an ordinary user
    python3 deploy.py --uninstall        as root, reverse a --system install
    python3 deploy.py --uninstall --dry-run
                                         make the uninstall's checks and PRINT
                                         its commands, and what it would do to
                                         each hook file, writing nothing; needs
                                         no privilege, like the install's
    python3 deploy.py --verify          compare the installed files against
                                         the record they were built from
    python3 deploy.py --version

This file ships at the root of the payload `walk-blocker build` emits and
runs FROM there: the directory it sits in IS the payload. Stdlib-only,
Python 3.9, no PEP 723 header (ADR-0015): the node has no `uv`, and this is
the one command handed to an authorized root operator, so it has to work
with the interpreter that is actually there.

There are NO path flags (ADR-0005). Every location this script writes as
root is a literal stamped in by the build from site.toml (ADR-0013): the
lines marked `# GENERATED from` below. A different location is a site.toml
change, a rebuild and a redeploy -- a diff someone read -- never an
argument. argparse rejects `--prefix` outright.

Three things about this deployment are design, not habit:

1.  The payload lives under `[install].prefix` and its audit trail under
    `[install].spool_dir`, both on LOCAL disk, never under a home directory.
    A home directory may be on the filesystem under investigation, and a
    monitor that lives on what it monitors is unavailable exactly when it is
    needed.

2.  The timer slot is `[timer].on_calendar`, chosen at the site against the
    LIVE schedule of the target node -- root's `systemctl list-timers`,
    every account's `systemctl --user list-timers`, and the site's cron --
    never copied from a doc or another site. A per-minute collector leaves
    the second field as the only separation, which is why the slot carries
    one. Jitter and coalescing (`RandomizedDelaySec`, `AccuracySec`) are
    site config for the same reason: both would walk a chosen slot back
    into its neighbors.

3.  The unit's `ExecStartPre` (Layer 1's reconcile) is `-`-prefixed AND
    bounded by `timeout --kill-after`. Layer 2 exists because Layer 1 is
    bypassable, so Layer 1's upkeep must never be able to take Layer 2
    down -- neither by refusing (the `-`) nor by hanging (the bound).

Root-owned, gated on real authentication and nothing else: the operator is
already root, checked with `os.geteuid()` and not reimplemented. There is no
second authorization flag. Whoever holds root on the target node has the
authority this installs with, and a script that demanded a further ceremony
from them would be gainsaying a judgement that is not its to make (ADR-0021,
narrowing ADR-0004). The uninstall that writes is root alone for the same
reason it always was: reversing a control is the safer direction. Its dry
run, like the install's, writes nothing and so needs no privilege; a check
it could not make as an ordinary user is named rather than reported clean.
The uninstall is not gated on anything else, but it does refuse an install whose `site.toml` is not the
configuration this build was compiled from, since every path it would tear
down is this build's literal (ADR-0027). That guards against the wrong
payload, not against root.

This repository's own agent sessions never run any of this as root, in any
mode. That rule no longer has a flag holding it up, so it is stated as an
effect in CLAUDE.md rather than as a token to withhold.

The payload is read ONCE, into a root-only snapshot, before anything that
can block; the copies read the snapshot. The source directory itself stays
owned by whoever unpacked it -- that is the workflow, and refusing it was
considered and rejected (ADR-0006).

`--system` and `--system --dry-run` make the SAME checks, from the
same `preflight()`: the arguments are the compiled literals, the reader
group resolves and every listed service group is proven to hold no person
(ADR-0025), the eight root-write locations sit in a trusted chain (and the
hook files and the two drop-ins are plain root-owned regular files), the audit directory is
usable and not writable beyond root, the prefix is reachable by the users
Layer 1 exists for, the prefix is not somebody else's populated directory, and the parent the
payload snapshot is staged under is a directory in a trusted chain. The
contract is that reading the dry run is enough -- the real install must
not refuse what the dry run accepted. Where the dry run runs unprivileged
and may not make one of those stats it says "could not be checked as this
user" rather than reporting it clean; run as root, that same answer is a
refusal. A dry run stages nothing, so the staging parent is the one check
it does not make -- in the dry run and in the install alike.

Both also check the PAYLOAD against its own record (ADR-0029): every
`PAYLOAD_SOURCES` entry is there with its type, nothing extra sits in `shim/`
or `docs/`, every file hashes to its `site.lock.json` entry, and the lock
names this build's `SITE_SHA256` and version. The dry run checks the payload
directory it runs from; the install checks the root-only snapshot it copies
from, once the snapshot is taken and before its first `systemctl`. Either
refuses with exit 6. That catches a truncated or partial copy; it is no
control against the payload's owner, who can rewrite the files and the lock
together (ADR-0006).

There are two timers, and they share nothing. `walk-blocker.timer` runs the
relink and the reaper. `walk-blocker-journal-copy.timer` copies Layer 1's
journal records into the spool, at `[timer].journal_copy_on_calendar`, so a
stalled journal stalls the copy and never a poll (ADR-0044). The install,
the uninstall and `--verify` handle all four units.

Exit 10 is retired. It reported a journal grant (ADR-0026) that did not
land; the grant is withdrawn, and every install revokes one an earlier
payload made (ADR-0044).
"""

import argparse
import atexit
import collections
import errno
import grp
import hashlib
import json
import os
import pwd
import re
import shlex
import shutil
import stat
import struct
import subprocess
import sys
import tempfile

# Compiled site values (ADR-0013). Every line marked GENERATED is rewritten
# by `walk-blocker build`; the values in the tree are sentinels, and a
# payload carries the site's. `walk-blocker build --check` reports a stale
# or missing one. Nothing on the node reads configuration.
__version__ = '@@VERSION@@'  # GENERATED from VERSION
# One payload, one number: installer, reaper, shim and walk-job ship together
# and carry one version, because they are deployed as one and a per-file
# version would invite mixing them. A literal, NOT read at run time: this
# file is copied onto a node with nothing beside it to read the version from.

# The sha256 of the site.toml bytes this build was compiled from: the same
# digest the lock records as `site_sha256`. `--uninstall` compares the
# INSTALLED `<prefix>/site.toml` against it and refuses on a mismatch, so a
# payload built from some other configuration cannot tear this install down
# with paths it never wrote (ADR-0027). A literal for the same reason as the
# version: identity comes from the program already loaded, never from the
# payload's own lock, which is a user-owned file its owner can rewrite
# (ADR-0006). That lock IS read, for integrity and nothing else: the dry run
# reads the payload's, the install reads its root-only snapshot's, and both
# refuse unless the lock names this digest and every payload file hashes to
# its entry (ADR-0029). It catches a bad copy, not the payload's owner.
SITE_SHA256 = '@@SITE_SHA256@@'  # GENERATED from SITE_SHA256

# The payload IS the directory this file is in.
REPO = os.path.dirname(os.path.abspath(__file__))

# `[install]` -- all on local disk, never on the filesystem under
# investigation. Every one of these is a root-write sink. They were CLI
# flags in the predecessor, each grew its own validation as review found
# what an arbitrary value could do, and `--unit-dir` settled it: a flag
# whose every non-default value can only fail or do damage is not a flag
# with a validation gap (ADR-0005). What that removed is ARGUMENT-shape
# validation, which the schema now asserts at build. What it did not touch
# is FILESYSTEM-state validation -- whether the prefix's parent is
# user-writable on this node, whether a hook file is a symlink -- which no
# constant-folding can answer. Those checks all remain below.
#
# The tests move these constants; that is the whole seam, and it adds no
# CLI surface.
DEFAULT_PREFIX = '@@install.prefix@@'  # GENERATED from site.toml:install.prefix
DEFAULT_UNIT_DIR = '@@install.unit_dir@@'  # GENERATED from site.toml:install.unit_dir
DEFAULT_SPOOL_DIR = '@@install.spool_dir@@'  # GENERATED from site.toml:install.spool_dir
DEFAULT_AUDIT_FILENAME = '@@install.audit_filename@@'  # GENERATED from site.toml:install.audit_filename

# Who may read the trail, and which service groups may hold write on a spool
# ANCESTOR (ADR-0025). NAMES, compiled: a gid means a different group on a
# different node, so the numbers are read here, at deploy and in the dry run,
# from the node's own NSS -- never by the reaper or the shim, and never on a
# poll. That read is node state, like an `lstat`, not configuration
# (ADR-0013): nothing on the node chooses which groups these are.
DEFAULT_SPOOL_GROUP = '@@install.spool_group@@'  # GENERATED from site.toml:install.spool_group
TRUSTED_GROUPS = '@@install.trusted_groups@@'  # GENERATED from site.toml:install.trusted_groups

# Layer 1's records go to journald through logger(1), and with journald's
# default SplitMode=uid they land in the REFUSED user's own journal file,
# which a busy node may rotate away within a day. A unit of their own copies
# them into the spool (ADR-0044), where the spool group reads them as it
# reads the trail. A payload built before that could instead grant the spool
# group read on the WHOLE journal through a tmpfiles.d drop-in (ADR-0026).
# The grant is withdrawn: every install revokes the gids a drop-in records
# and removes the drop-in only once every revoke has succeeded (one that
# records no gid is left alone), so the directory is still compiled in.
DEFAULT_TMPFILES_DIR = '@@install.tmpfiles_dir@@'  # GENERATED from site.toml:install.tmpfiles_dir
JOURNAL_DROPIN = "walk-blocker-journal.conf"
# journald's two storage roots, persistent and volatile, where a revoke
# runs. Not site values: they are journald's.
JOURNAL_ROOTS = ("/var/log/journal", "/run/log/journal")

# Where "human" is defined. Not a site value and not an argument: it is the
# file `useradd` and `groupadd` allocate from, so the ranges it names are the
# node's own answer to which uids are people. A module constant, so a test
# moves it the way it moves the path constants; `resolve_trusted_groups()`
# also takes it as an argument.
LOGIN_DEFS = "/etc/login.defs"

# Where stage_payload() puts its snapshot. NOT tempfile's default, which
# comes from TMPDIR: an environment variable would decide the parent, so a
# TMPDIR pointing anywhere writable puts the root-owned 0700 snapshot under a
# parent whose owner can rename or replace it mid-copy. /tmp and /var/tmp are
# 1777 on an ordinary node, so "others can write the parent" is the common
# case, not the misconfigured one. Checked at use rather than assumed, and
# refused rather than fallen back to, since every fallback candidate is the
# thing being avoided.
STAGING_PARENT = '@@install.staging_parent@@'  # GENERATED from site.toml:install.staging_parent

# The snapshot's name, minus the leaf `mkdtemp` picks. Named because two
# places need it and they must not drift: the call that creates the directory,
# and the dry run, which reports the path it WOULD create and has no leaf to
# report. A literal in both would let the preview name a directory shaped
# unlike the one the install makes.
STAGING_PREFIX = "walk-blocker-stage."

# `[hooks.<shell>]` (ADR-0008). Each shell's system startup file is a
# root-write sink -- install.sh reads it, rewrites it 0644, and has the real
# shell source it AS ROOT to prove the hook fires -- so every one of them
# gets the same filesystem-state checks whether or not it is enabled: a
# disabled hook's file is still validated as a path, never written, and
# stripped only by the uninstall, only of a block that is walk-blocker's
# (issue #196). Which shells are enabled, and which are required, is a census
# result at the site, compiled in here and not decided by this file.
DEFAULT_BASHRC_FILE = '@@hooks.bash.file@@'  # GENERATED from site.toml:hooks.bash.file
HOOK_ENABLED_BASH = '@@hooks.bash.enabled@@'  # GENERATED from site.toml:hooks.bash.enabled
DEFAULT_ZSHENV_FILE = '@@hooks.zsh.file@@'  # GENERATED from site.toml:hooks.zsh.file
HOOK_ENABLED_ZSH = '@@hooks.zsh.enabled@@'  # GENERATED from site.toml:hooks.zsh.enabled
DEFAULT_FISH_CONF_FILE = '@@hooks.fish.file@@'  # GENERATED from site.toml:hooks.fish.file
HOOK_ENABLED_FISH = '@@hooks.fish.enabled@@'  # GENERATED from site.toml:hooks.fish.enabled

# `[timer]`. The slot is chosen against the live schedule of the target node
# (see the module docstring); the rest are the settings that would undo that
# choice if left to systemd's defaults, so they are decided at the site too.
TIMER_SLOT = '@@timer.on_calendar@@'  # GENERATED from site.toml:timer.on_calendar
TIMER_RANDOMIZED_DELAY_SEC = '@@timer.randomized_delay_sec@@'  # GENERATED from site.toml:timer.randomized_delay_sec
TIMER_ACCURACY_SEC = '@@timer.accuracy_sec@@'  # GENERATED from site.toml:timer.accuracy_sec
TIMER_PERSISTENT = '@@timer.persistent@@'  # GENERATED from site.toml:timer.persistent
# The service's start budget, and the two halves of the reconcile's bound.
# `timeout_start_sec` must clear the reconcile bound plus the reaper's own
# worst case (its kill budget); `walk-blocker validate` computes that floor
# at build, so the unit never cuts a poll off mid-kill.
TIMEOUT_START_SEC = '@@timer.timeout_start_sec@@'  # GENERATED from site.toml:timer.timeout_start_sec
RELINK_TIMEOUT_S = '@@timer.relink_timeout_s@@'  # GENERATED from site.toml:timer.relink_timeout_s
RELINK_KILL_AFTER_S = '@@timer.relink_kill_after_s@@'  # GENERATED from site.toml:timer.relink_kill_after_s
# The journal copy's own slot and read bound (ADR-0044). The slot is chosen
# against the node's journal retention as well as its schedule: it must fire
# at least twice within the shortest window measured. The bound is the
# copy's own: journal_copy.py stops reading when it is reached, keeps every
# entry it read and saves its position after them, so a backlog larger
# than one run's read is copied across runs. The unit's `timeout` sits past
# it by the two engine constants below, the first for the write and sync
# that follow the read, the second the grace before the copy is killed
# outright.
JOURNAL_COPY_SLOT = '@@timer.journal_copy_on_calendar@@'  # GENERATED from site.toml:timer.journal_copy_on_calendar
JOURNAL_COPY_TIMEOUT_S = '@@timer.journal_copy_timeout_s@@'  # GENERATED from site.toml:timer.journal_copy_timeout_s
JOURNAL_COPY_WRITE_S = 15
JOURNAL_COPY_KILL_AFTER_S = 10

# `[reaper].action`: the promotion decision, "report" or "kill", rendered
# into the service's ExecStart by render_units(). Compiled, never read back
# from the installed unit, so a redeploy carries the site's decision instead
# of reverting it to the default -- which is what a hand-edited unit did on
# every install before this (ADR-0034). The reaper reads only its argv.
REAPER_ACTION = '@@reaper.action@@'  # GENERATED from site.toml:reaper.action
REAPER_FLAGS = {"report": "--report", "kill": "--kill"}
REAPER_VERBS = {"report": "report", "kill": "report and stop"}

# `[trusted_binaries]`: absolute paths for everything the unit executes as
# root, so nothing resolves through a PATH a user controls.
TRUSTED_TIMEOUT = '@@trusted_binaries.timeout@@'  # GENERATED from site.toml:trusted_binaries.timeout
TRUSTED_SH = '@@trusted_binaries.sh@@'  # GENERATED from site.toml:trusted_binaries.sh
TRUSTED_PYTHON3 = '@@trusted_binaries.python3@@'  # GENERATED from site.toml:trusted_binaries.python3
TRUSTED_JOURNALCTL = '@@trusted_binaries.journalctl@@'  # GENERATED from site.toml:trusted_binaries.journalctl

# `[site]`: how the site names this node in the unit descriptions.
DISPLAY_NAME = '@@site.display_name@@'  # GENERATED from site.toml:site.display_name

# `[agent_hook]` (ADR-0036): the Claude Code plugin, installed as `agent/`
# under the prefix, and the managed-settings drop-in that force-enables it
# for every user of the node. The drop-in is a root-write sink like the hook
# files, so its path is compiled and checked whether or not the hook is on:
# with it off, --system and --uninstall remove a drop-in an earlier install
# wrote and write none.
AGENT_HOOK_ENABLED = '@@agent_hook.enabled@@'  # GENERATED from site.toml:agent_hook.enabled
DEFAULT_MANAGED_SETTINGS = '@@agent_hook.managed_settings@@'  # GENERATED from site.toml:agent_hook.managed_settings
# Where install.sh looks for the tools the shim wraps. The drop-in sends the
# Grep and Glob tools to the `rg` on PATH, so with the hook on, `rg` must be
# one of them: preflight() refuses an install where it does not resolve here.
TOOL_SEARCH_PATH = '@@install.tool_search_path@@'  # GENERATED from site.toml:install.tool_search_path[:]
AGENT_DIR = "agent"
# The plugin and the one-plugin marketplace `agent/` is, as the build names
# them in agent/.claude-plugin/ (a test pins the two spellings together).
AGENT_MARKETPLACE = "walk-blocker"
AGENT_PLUGIN_KEY = "walk-blocker@walk-blocker"

SERVICE_UNIT = "walk-blocker.service"
# install.sh --system's `verify_hooks || exit 4`: a required hook could not be
# proven to fire, over a payload that is installed and passed every trust
# check. Its refusals exit 3. Under `set -e` another failing command could in
# principle exit 4 too; reading that as a hook failure only re-arms a timer
# the post-install ownership check has already cleared, never a payload
# install.sh refused.
INSTALL_HOOKS_UNPROVEN = 4
# install.sh --uninstall --dry-run's two predictions (issue #219): 3, the
# writing helper would refuse on a hook file; 8, it would leave a file with
# an unclosed marker untouched and end 8 (issue #218). Any other non-zero
# status is no prediction at all -- a deployed helper from before the dry
# run existed answers 64 -- and the hook preview is then not checked.
UNINSTALL_PREVIEW_REFUSES = 3
UNINSTALL_PREVIEW_LEAVES = 8
TIMER_UNIT = "walk-blocker.timer"
# The journal copy's pair (ADR-0044). Its own units, with no ordering or
# dependency on the two above, so a stalled journal never delays a poll.
COPY_SERVICE_UNIT = "walk-blocker-journal-copy.service"
COPY_TIMER_UNIT = "walk-blocker-journal-copy.timer"

# Exactly what this installs under the prefix, and therefore exactly what it
# is entitled to chown, chmod and inspect. Anything recursive is aimed at
# these entries, never at the prefix directory itself: the prefix is a
# literal, which answers the operator-slip half of `chown -R root:root /`,
# but the prefix may already hold files this install did not create, and a
# recursive mode change over it would take them too.
PAYLOAD_MARKER = ".walk-blocker-payload"
INSTALLED_ENTRIES = ("reaper.py", "search_rules.py", "survey.py",
                     "journal_copy.py", "walk-job",
                     "shim", "docs", "README.md", "LICENSE", "site.toml",
                     "site.lock.json", PAYLOAD_MARKER) + (
                         (AGENT_DIR,) if AGENT_HOOK_ENABLED else ())

# Everything system_execute() copies out of the payload, as
# (payload-relative path, is-a-directory, installed mode). Listed rather
# than globbed so a stray file in the payload directory is not deployed, and
# so the snapshot and the install copy the same set by construction.
#
#   reaper.py       Layer 2, run by the unit
#   search_rules.py the rule table the reaper imports as a sibling
#   survey.py       the out-of-band mount survey (ADR-0016)
#   journal_copy.py Layer 1's journal records into the spool, run as root
#                   by the copy's own unit (ADR-0044); imports reaper.py's
#                   spool checks as a sibling
#   walk-job        the alternative every refusal names: install.sh links it
#                   into $PREFIX/bin, so an advertised alternative that is
#                   not on the node is a refusal with nothing behind it
#   shim/           guard.sh, install.sh, wrapped_names.sh -- the unit runs
#                   install.sh as root on every poll
#   docs/, README.md   the hook blocks point every user at $PREFIX/README.md
#                   to explain why their PATH changed, the README's reading
#                   order is a list of files under docs/, and every refusal
#                   names $PREFIX/docs/what-to-run-instead.md
#   site.toml, site.lock.json   the record of what was built, never an
#                   input to the guard's BEHAVIOR (ADR-0013): `cat` them to
#                   learn what is deployed, and `--verify` hashes the tree
#                   against the lock. That read decides nothing -- a lock it
#                   cannot parse is exit 4 and no verdict, which is exactly
#                   the answer the reaper's rejected reader could not have had
#   agent/          the Claude Code plugin (ADR-0036), only in a payload built
#                   with [agent_hook].enabled; the drop-in points Claude Code
#                   at it here
PAYLOAD_SOURCES = (
    ("reaper.py", False, "0755"),
    ("search_rules.py", False, "0644"),
    ("survey.py", False, "0644"),
    ("journal_copy.py", False, "0644"),
    # 0755, like reaper.py: install.sh links $PREFIX/bin/walk-job at this and
    # the link is on every user's PATH, so it has to be executable BY them.
    ("walk-job", False, "0755"),
    ("README.md", False, "0644"),
    ("LICENSE", False, "0644"),
    ("site.toml", False, "0644"),
    ("site.lock.json", False, "0644"),
    ("shim", True, None),
    ("docs", True, None),
) + (((AGENT_DIR, True, None),) if AGENT_HOOK_ENABLED else ())

# The members of a directory entry that are executed directly, with the mode
# each is installed at -- the same as the build gives them. `cp -a` keeps the
# SOURCE's mode bits and `a+rX` adds execute only where someone already has
# it, so without this a payload whose bits were lost in transit (an `scp`
# without `-p`) installs a 0644 guard.sh: every shim on PATH then points at a
# file no shell will run, and the shell quietly runs the real tool instead.
# Set after the recursive chmods, on the copy under the prefix; the snapshot
# it came from was already judged to hold regular files here (ADR-0029).
PAYLOAD_MEMBER_MODES = (
    ("shim/guard.sh", "0755"),
    ("shim/install.sh", "0755"),
    ("shim/measure.sh", "0755"),
) + (((AGENT_DIR + "/hooks/walk_blocker_hook.py", "0755"),)
     if AGENT_HOOK_ENABLED else ())

# The hook files, with the shell each belongs to and the module constant
# that says whether the site enabled it. Read through hook_table() rather
# than captured here, so a test that moves a constant is reflected.
_HOOK_ATTRS = (
    ("bashrc_file", "bash", "HOOK_ENABLED_BASH"),
    ("zshenv_file", "zsh", "HOOK_ENABLED_ZSH"),
    ("fish_conf_file", "fish", "HOOK_ENABLED_FISH"),
)


def hook_table():
    """(attr, shell, enabled) per hook shell, from the live constants --
    read through the module dict, so a test that moves a flag is seen."""
    live = globals()
    return tuple((attr, shell, bool(live[flag])) for attr, shell, flag in _HOOK_ATTRS)


def enabled_hook_files(args):
    """The hook files install.sh will actually write or strip on this site,
    for messages that tell an operator where to look."""
    return [getattr(args, attr) for attr, _shell, enabled in hook_table()
            if enabled]


def all_hook_files(args, fish=None):
    """Every hook file this build knows, enabled or not: what install.sh
    --uninstall visits (issue #196). `fish` True or False keeps only the
    drop-in, or only the shared files; None keeps all three."""
    return [getattr(args, attr) for attr, shell, _enabled in hook_table()
            if fish is None or (shell == "fish") == fish]


def default_paths():
    """The eight root-write locations as an args-shaped mapping.

    Read through a function rather than captured at import, so a test that
    moves a constant is reflected here.
    """
    return {
        "prefix": DEFAULT_PREFIX,
        "unit_dir": DEFAULT_UNIT_DIR,
        "tmpfiles_dir": DEFAULT_TMPFILES_DIR,
        "spool_dir": DEFAULT_SPOOL_DIR,
        "bashrc_file": DEFAULT_BASHRC_FILE,
        "zshenv_file": DEFAULT_ZSHENV_FILE,
        "fish_conf_file": DEFAULT_FISH_CONF_FILE,
        "managed_settings": DEFAULT_MANAGED_SETTINGS,
    }


def not_a_default(args):
    """Which of the eight paths in `args` is not the compiled literal, or None.

    The last line of defense rather than the first: main() offers no flags,
    so reaching this needs a caller inside the module. It stays because "the
    CLI does not accept it" and "the code cannot do it" are different
    guarantees, and the second is the one ADR-0005 claims.
    """
    for attr, expected in sorted(default_paths().items()):
        got = getattr(args, attr)
        if canonical_prefix(got) != canonical_prefix(expected):
            return ("deploy.py: refusing %s=%s: this installer takes no path "
                    "arguments and writes\n  only to %s, the literal compiled "
                    "from site.toml. See ADR-0005 and ADR-0013.\n"
                    % (attr, got, expected))
    return None


def audit_path(spool):
    """Layer 1's trail: the compiled filename under the spool. install.sh
    joins the same two literals, so the two files cannot disagree."""
    return os.path.join(spool, DEFAULT_AUDIT_FILENAME)


UNIT_SERVICE = """\
[Unit]
Description=walk-blocker on {display_name}: {verb} unbounded filesystem walks
Documentation=file://{prefix}/README.md

[Service]
Type=oneshot
# Reconcile Layer 1 first, so a tool installed today is wrapped today, a
# tool removed today stops being shadowed, a hook block a package upgrade
# took is reported, and the audit directory's mode and group are
# re-asserted.
#
# `-` and a bounded `timeout`, and neither is decoration. systemd runs
# ExecStart only after every ExecStartPre WITHOUT a `-` exits successfully,
# so without the `-` any of the refusals reachable from install.sh's relink
# arm -- an untrusted prefix chain, a non-root payload, a symlinked
# wrapped_names.sh -- stopped the reaper from running at all. That is an
# availability inversion: the layer that exists BECAUSE Layer 1 is
# bypassable was made to depend on Layer 1's symlink bookkeeping, and the
# reaper's absence looks exactly like "no findings".
#
# The `-` ignores a non-zero EXIT and not a hang, so the bound is explicit --
# and it is `--kill-after`, not a bare timeout: plain `timeout N cmd` sends
# TERM at the deadline and then waits for the child to actually exit, so a
# relink not currently able to act on TERM would still hang past N. Neither
# can save a relink wedged in an uninterruptible syscall; the mitigating
# fact is that install.sh's own I/O is kept off the filesystem under
# investigation by construction, since every path it touches is local.
#
# The refusal is not surfaced as a unit failure because that channel is
# spoken for: ExecStart's own exit 1 means a new actionable finding.
# install.sh still exits 3 by hand and reports the refusal to
# `journalctl -t walk-blocker`, so ignoring it here does not make it silent.
ExecStartPre=-{timeout} --kill-after={kill_after} {relink_timeout} {sh} {prefix}/shim/install.sh --relink
# NOT `-` prefixed, and that asymmetry is the point: the reaper's own exit
# status has to reach the unit.
ExecStart={python3} {prefix}/reaper.py {reaper_flags} --spool {spool}
# FIVE exit codes, and four of them fail the unit:
#
#   0  nothing new, or nothing new that anyone could act on
#   1  a new ACTIONABLE finding
#   2  BLIND: no user slice, or /proc unreadable. The tool cannot see.
#   3  under --kill only: a kill was attempted and the process is not
#      known to be gone. Recurs every poll it recurs; never latched.
#   4  UNRECORDED: the spool failed the reaper's check, or a write into it
#      failed. The findings are in this unit's journal and nowhere else;
#      no kill was sent. Recurs every poll it recurs.
#
# A non-zero exit already fails a Type=oneshot unit, and `SuccessExitStatus=`
# is ADDITIVE to a success set that always contains 0 -- so the next line
# restates the default. Kept because an alerting contract is worth saying
# out loud; it is not the lever, and exempting a code would mean listing it.
SuccessExitStatus=0
# Explicit, not systemd's default, because this unit is the one that will
# eventually run `--kill`, and that path's worst case is the reaper's kill
# budget plus the reconcile bound above. The site's value is checked against
# that floor at build (`walk-blocker validate`).
TimeoutStartSec={timeout_start}
"""

UNIT_TIMER = """\
[Unit]
Description=walk-blocker poll on {display_name}

[Timer]
# Chosen at the site against the node's live schedule (see deploy.py).
OnCalendar={slot}
# Jitter would walk the chosen slot back into its neighbors, and a
# deterministic timer makes the audit trail correlatable: "did the reaper
# run during that event?" is a question a smeared timer cannot answer.
RandomizedDelaySec={randomized_delay}
# AccuracySec exists so systemd can COALESCE a wakeup with its neighbors;
# on a node where the point of the slot is to NOT be simultaneous with the
# neighbors, the default would undo the choice above.
AccuracySec={accuracy}
Persistent={persistent}

[Install]
WantedBy=timers.target
"""


UNIT_COPY_SERVICE = """\
[Unit]
Description=walk-blocker on {display_name}: copy Layer 1's journal records into the spool
Documentation=file://{prefix}/README.md

[Service]
Type=oneshot
# Layer 1's records live in journald, which on a busy node may keep less
# than a day of them. This copies every `walk-blocker` entry after the last
# one it saved into {spool}/layer1-audit.jsonl, where the spool group reads
# it as it reads the trail (ADR-0044).
#
# A unit of its own, with no After=, Before=, Wants= or Requires= naming
# walk-blocker.service, and that is the point: a stalled journal stalls this
# copy and never a reaper poll. Copying from the reaper's ExecStartPre would
# have bounded that delay, not removed it.
#
# journal_copy.py bounds its own read with --timeout: at that time it stops
# reading, writes the entries it read and saves its position after them,
# and the next run reads on. The `timeout --kill-after` around it is the
# backstop for a copy that hangs anywhere else, in a write or a sync.
ExecStart={timeout} --kill-after={kill_after} {outer_timeout} {python3} {prefix}/journal_copy.py --spool {spool} --journalctl {journalctl} --timeout {read_timeout}
# THREE exit codes of the copy's own, and two of them fail the unit:
#
#   0  copied, or nothing new, or stopped at --timeout with the entries
#      it read copied and its position saved after them
#   2  the journal could not be read, or the read timed out before any
#      entry arrived. Entries read before a failure are copied and their
#      position saved; the next run starts after them, or records a `gap`
#      row if the journal rotated past them first.
#   4  UNRECORDED: the spool failed its check, or a write into it failed.
#      The position stays after the last batch written.
#
# `timeout` adds its own: 124 when it sent TERM, 137 when it killed.
SuccessExitStatus=0
TimeoutStartSec={timeout_start}
"""

UNIT_COPY_TIMER = """\
[Unit]
Description=walk-blocker journal copy on {display_name}

[Timer]
# Chosen at the site against the node's journal retention and its live
# schedule: at least twice within the shortest retention window measured,
# and never in the reaper's slot (ADR-0044). A `gap` row in the copy says
# a run read too late for the node: this fires too seldom, or runs failed
# and saved nothing.
OnCalendar={slot}
RandomizedDelaySec={randomized_delay}
AccuracySec={accuracy}
Persistent={persistent}

[Install]
WantedBy=timers.target
"""


def render_copy_units(prefix, spool):
    """(service text, timer text) for the journal copy (ADR-0044), from the
    compiled constants. ONE function for the preview, the install and
    --verify, as render_units() is for the reaper's pair."""
    read_timeout = JOURNAL_COPY_TIMEOUT_S
    outer = read_timeout + JOURNAL_COPY_WRITE_S
    service = UNIT_COPY_SERVICE.format(
        display_name=DISPLAY_NAME, prefix=prefix, spool=spool,
        timeout=TRUSTED_TIMEOUT, kill_after=JOURNAL_COPY_KILL_AFTER_S,
        outer_timeout=outer, python3=TRUSTED_PYTHON3,
        journalctl=TRUSTED_JOURNALCTL, read_timeout=read_timeout,
        timeout_start=outer + JOURNAL_COPY_KILL_AFTER_S + 5)
    timer = UNIT_COPY_TIMER.format(
        display_name=DISPLAY_NAME, slot=JOURNAL_COPY_SLOT,
        randomized_delay=TIMER_RANDOMIZED_DELAY_SEC, accuracy=TIMER_ACCURACY_SEC,
        persistent="true" if TIMER_PERSISTENT else "false")
    return service, timer


def all_units(prefix, spool):
    """[(unit name, text)] for all four units, the reaper's pair first. The
    install writes them, the uninstall removes them and --verify compares
    them, from this one list."""
    service, timer = render_units(prefix, spool)
    copy_service, copy_timer = render_copy_units(prefix, spool)
    return [(SERVICE_UNIT, service), (TIMER_UNIT, timer),
            (COPY_SERVICE_UNIT, copy_service), (COPY_TIMER_UNIT, copy_timer)]


def render_units(prefix, spool):
    """(service text, timer text) from the compiled constants. ONE function
    for both the preview and the install, so the preview cannot describe a
    unit the install then writes differently."""
    # Indexed here, not at import. The schema's enum is the only thing that
    # reaches REAPER_ACTION by a build; a payload edited past it is caught
    # as ADR-0029 says: the install's snapshot check runs before this is
    # reached and refuses (exit 6, before the first systemctl), and the
    # preview declines to render and refuses at its own lock check. An
    # owner who re-hashes the lock as well is the case ADR-0029 does not
    # claim to catch, and that owner gets a KeyError here.
    service = UNIT_SERVICE.format(
        display_name=DISPLAY_NAME, prefix=prefix, spool=spool,
        reaper_flags=REAPER_FLAGS[REAPER_ACTION], verb=REAPER_VERBS[REAPER_ACTION],
        timeout=TRUSTED_TIMEOUT, kill_after=RELINK_KILL_AFTER_S,
        relink_timeout=RELINK_TIMEOUT_S, sh=TRUSTED_SH, python3=TRUSTED_PYTHON3,
        timeout_start=TIMEOUT_START_SEC)
    timer = UNIT_TIMER.format(
        display_name=DISPLAY_NAME, slot=TIMER_SLOT,
        randomized_delay=TIMER_RANDOMIZED_DELAY_SEC, accuracy=TIMER_ACCURACY_SEC,
        persistent="true" if TIMER_PERSISTENT else "false")
    return service, timer


def _is_root():
    return os.geteuid() == 0


# The ways `unowned_by()` can refuse. The CODE is what a caller switches on;
# the reason is prose for the operator and nothing reads it. Splitting them
# is the point: before this, `_UNOWNED_CLASSES` matched the English, so
# rewording a message here moved a path into a different blocker class --
# and a different remedy -- in a function that never mentions it.
UNOWNED_UNINSPECTABLE = "uninspectable"
UNOWNED_FOREIGN_UID = "foreign_uid"
UNOWNED_SELF_SYMLINK = "self_symlink"
UNOWNED_ESCAPING_SYMLINK = "escaping_symlink"
UNOWNED_UNRESOLVABLE_SYMLINK = "unresolvable_symlink"
UNOWNED_PERMISSIVE_MODE = "permissive_mode"
UNOWNED_SETUID = "setuid_bit"

# Every code `unowned_by()` can emit. `_UNOWNED_CLASSES` must cover all of
# them; a test asserts it, and `_unowned()` refuses one that is missing.
UNOWNED_CODES = (
    UNOWNED_UNINSPECTABLE,
    UNOWNED_FOREIGN_UID,
    UNOWNED_SELF_SYMLINK,
    UNOWNED_ESCAPING_SYMLINK,
    UNOWNED_UNRESOLVABLE_SYMLINK,
    UNOWNED_PERMISSIVE_MODE,
    UNOWNED_SETUID,
)

# A named 3-tuple, so `sorted(set(...))` still works and a caller can say
# `offender.reason` instead of indexing into prose.
Unowned = collections.namedtuple("Unowned", "path code reason")


def _unowned(path, code, reason):
    """One constructor for every offender, so a code with no blocker class
    cannot reach a caller. Raising here is deliberate: an unclassifiable
    refusal is a bug in this file, not a state of the filesystem, and the
    install is refusing either way."""
    if code not in _UNOWNED_CLASSES:
        raise AssertionError(
            "unowned_by(): %r has no entry in _UNOWNED_CLASSES" % (code,))
    return Unowned(path, code, reason)


def unowned_by(root, uid=0):
    """Paths under `root` not owned by `uid`, or otherwise still reachable.

    ADR-0004 rests on one property: the deployed artifacts are out of reach
    of the account being monitored. `cp -a` preserving the source's
    ownership silently took that property away -- and one of the files it
    copies, shim/install.sh, is what the systemd unit runs AS ROOT on every
    poll. So the property is checked rather than assumed, the same way
    install.sh verifies the hook fires rather than reporting on having
    written it. Returns the offenders, sorted, not a bool: the operator has
    to be told which path.

    Three ways a check like this fails to mean anything:

    * **Failing open.** `os.walk` swallows a directory it cannot list unless
      asked. A tree it could not inspect must never come back clean.
    * **Symlinks.** `cp -a` copies a symlink as a symlink, `chown -R` uses
      lchown so only the link is reassigned, and `chmod -R` skips symlinks.
      A link whose target resolves outside `root` is an offender; systemd
      executes the target.
    * **The target of an in-tree link** still has to satisfy the same test,
      which it does: the walk reaches it separately.

    Each offender is an `Unowned(path, code, reason)`: callers classify on
    the code, and print the reason.
    """
    bad = []
    real_root = os.path.realpath(root)
    if not os.path.isdir(root) or os.path.islink(root):
        # `os.walk` yields nothing for a file, so a file passed silently --
        # which would have exempted every entry that goes in as a file.
        try:
            info = os.lstat(root)
        except OSError as exc:
            return [_unowned(root, UNOWNED_UNINSPECTABLE,
                             "could not be inspected: %s" % exc.strerror)]
        if info.st_uid != uid:
            return [_unowned(root, UNOWNED_FOREIGN_UID,
                             "owned by uid %d" % info.st_uid)]
        if stat.S_ISLNK(info.st_mode):
            return [_unowned(root, UNOWNED_SELF_SYMLINK,
                             "the installed entry is itself a symlink -> %s"
                             % os.path.realpath(root))]
        if info.st_mode & 0o022:
            return [_unowned(root, UNOWNED_PERMISSIVE_MODE,
                             "mode %04o is writable beyond its owner"
                             % (info.st_mode & 0o7777))]
        return []

    def note_walk_error(exc):
        # A directory that cannot be listed is an unverifiable subtree, not
        # an empty one.
        bad.append(_unowned(getattr(exc, "filename", root) or root,
                            UNOWNED_UNINSPECTABLE,
                            "could not be inspected: %s" % exc.strerror))

    for base, dirnames, filenames in os.walk(root, onerror=note_walk_error):
        for name in [""] + dirnames + filenames:
            path = os.path.join(base, name) if name else base
            try:
                info = os.lstat(path)
            except OSError as exc:
                bad.append(_unowned(path, UNOWNED_UNINSPECTABLE,
                                    "could not be inspected: %s"
                                    % exc.strerror))
                continue
            if info.st_uid != uid:
                bad.append(_unowned(path, UNOWNED_FOREIGN_UID,
                                    "owned by uid %d" % info.st_uid))
                continue
            if stat.S_ISLNK(info.st_mode):
                # The link's own mode is meaningless (lrwxrwxrwx always), and
                # chmod -R never touched it. What matters is where it points.
                try:
                    target = os.path.realpath(path)
                except OSError as exc:
                    bad.append(_unowned(path, UNOWNED_UNRESOLVABLE_SYMLINK,
                                        "target could not be resolved: %s"
                                        % exc.strerror))
                    continue
                if target != real_root and not target.startswith(
                        real_root + os.sep):
                    bad.append(_unowned(path, UNOWNED_ESCAPING_SYMLINK,
                                        "symlink escapes the prefix -> %s"
                                        % target))
                continue
            if info.st_mode & 0o022:
                bad.append(_unowned(path, UNOWNED_PERMISSIVE_MODE,
                                    "mode %04o is writable beyond its owner"
                                    % (info.st_mode & 0o7777)))
            elif info.st_mode & (stat.S_ISUID | stat.S_ISGID):
                # The copy no longer preserves ownership, so a setuid bit
                # carried over from the source would sit on a ROOT-owned
                # inode. Inert on the scripts this installs, but not a
                # property to leave unasserted in a tree root executes from.
                bad.append(_unowned(path, UNOWNED_SETUID,
                                    "mode %04o is setuid or setgid"
                                    % (info.st_mode & 0o7777)))
    return sorted(set(bad))


def _not_started(cmd, err, capture, check):
    """The result of a command `subprocess.run` could not start, numbered
    by the POSIX shell's convention (issue #194): 127 when it was not
    found, 126 when it was found but could not be run. Every start failure
    other than ENOENT is the second kind -- EACCES, a directory, ENOEXEC.
    Unlike bash, run() does not retry an ENOEXEC file as a shell script, so
    a shebang-less file is 126 here where bash would have run it.

    Under check=True with capture, the reason is the result's stderr, and
    run() prints it after `failed: <cmd>` as it would a failed command's.
    Everywhere else it goes to the terminal now: a check=False caller
    judges the status, as a shell script judges $?, and several (the
    uninstall's teardown, the units-down probe) do not relay a captured
    stderr, so a reason left in the result would be lost.
    """
    status = 127 if isinstance(err, FileNotFoundError) else 126
    reason = "%s: %s\n" % (cmd[0], err.strerror or err)
    if check and capture:
        return subprocess.CompletedProcess(cmd, status, "", reason)
    sys.stderr.write(reason)
    return subprocess.CompletedProcess(cmd, status, "" if capture else None,
                                       "" if capture else None)


def run(cmd, check=True, capture=True, dry_run=False, env=None):
    printable = " ".join(shlex.quote(c) for c in cmd)
    if dry_run:
        print("would run: %s" % printable)
        return subprocess.CompletedProcess(cmd, 0, "", "")
    try:
        result = subprocess.run(cmd, capture_output=capture, text=True, env=env)
    except OSError as err:
        result = _not_started(cmd, err, capture, check)
    if check and result.returncode != 0:
        sys.stderr.write("failed: %s\n" % printable)
        # Only what was captured: uncaptured, the command already wrote its
        # own stderr to the terminal, and result.stderr is None.
        if result.stderr:
            sys.stderr.write(result.stderr.rstrip("\n") + "\n")
        raise SystemExit(result.returncode)
    return result


def system_preview(args, env=None):
    # A LOCAL canonical spelling, not a rewrite of `args`: preflight() runs
    # not_a_default() on the values as given, exactly as the install does,
    # and a preview that canonicalized them first would report a value the
    # caller never passed.
    prefix = canonical_prefix(args.prefix)
    # No per-value notes here: the preview used to warn about arguments an
    # operator could pass. The preview and the install now read the same
    # literals, which is a stronger guarantee than agreeing about a value
    # each was handed separately.
    print(__doc__.strip())
    print()
    # --dry-run, and the flag is load-bearing: `install.sh --system` alone
    # now INSTALLS. A dry run that quietly installed Layer 1 from the
    # checkout would be the worst possible failure of this command.
    result = run([TRUSTED_SH, os.path.join(REPO, "shim", "install.sh"),
                  "--system", "--dry-run"],
                 check=False, env=env)
    # A failing child preview is a real answer, not noise. install.sh checks
    # FILESYSTEM state that a literal cannot make true by construction --
    # whether a hook file is a symlink on this node, for one -- so its
    # refusal means the install would refuse too. Swallowing its stderr and
    # returning 0 here would print a copy-pastable approved command
    # underneath a blocker.
    if result.returncode != 0:
        sys.stderr.write(result.stderr or "")
        sys.stderr.write(
            "deploy.py: the installer's own dry run refused (exit %d), so "
            "the install\n  would refuse too. Fix the condition above "
            "before deploying; no command is\n  advertised here because none "
            "would work.\n" % result.returncode)
        return 6
    # install.sh's standalone `--system` command is correct advice when
    # install.sh is run by hand and WRONG to relay here: run directly it
    # copies nothing, re-owns nothing, installs no Layer 2, and links every
    # shim back at this directory -- so its owner can later edit code every
    # account executes. Only deploy.py's own command is advertised. The
    # filter matches a COMMAND-shaped line, not any prose mentioning both;
    # the looser test once cut a sentence in half.
    #
    # Keyed on `--system`, NOT on the removed approval flag. Keying it on a
    # string this tree no longer emits would silently disable the filter and
    # leave its tests passing over an empty list -- which is what the old
    # predicate would have become the moment that flag was deleted.
    # `--relink` and `--version` are the modes that are safe to relay.
    for line in (result.stdout or "").splitlines():
        stripped = line.lstrip("# ").strip()
        if (stripped.startswith(("sh ", "sh\t"))
                and "install.sh" in stripped
                and "--system" in stripped
                and "--relink" not in stripped
                and "--version" not in stripped):
            print("#   (install.sh's standalone command is omitted here: run")
            print("#   directly it skips the copy, the chown and Layer 2, and")
            print("#   points the shims at this directory. Use deploy.py.)")
            continue
        # The same case for the timer: install.sh's "NOT enable" bullet is
        # true of install.sh alone and false of the run previewed here,
        # which enables the timer after install.sh unless it stops before
        # that (an install.sh failure, the ownership check). Relayed, it tells
        # the operator Layer 2 stays unarmed. Reworded in place, not dropped,
        # so the bullet list still says what happens to the timer. Keyed on
        # the unit name as well, so a prose line opening with "NOT enable"
        # about something else is not rewritten.
        if stripped.startswith("- NOT enable " + TIMER_UNIT):
            print("#   - enable and start %s: deploy.py does this after"
                  % TIMER_UNIT)
            print("#     install.sh, unless the deploy stops before then")
            print("#     (install.sh alone leaves it as it found it)")
            continue
        print(line)
    spool = canonical_prefix(args.spool_dir)
    print("# The payload is copied to %s, then reasserted as root-owned --" % prefix)
    print("# per installed entry, never recursively over the prefix itself:")
    for cmd in ownership_commands(prefix):
        print("#   %s" % " ".join(shlex.quote(c) for c in cmd))
    print("# The copies pass --no-preserve=ownership, so every destination inode")
    print("# is root-owned from creation rather than inheriting this directory's")
    print("# owner; the chown above is a reassertion, not the first line of")
    print("# defense. The install then refuses to write a unit or enable a timer")
    print("# over a payload it could not make root-owned -- the systemd unit")
    print("# runs shim/install.sh as root on every poll. See ADR-0004.")
    print()
    gid, _why = resolve_spool_group(DEFAULT_SPOOL_GROUP)
    print("# The audit directory is root:%s %05o -- writable by root alone,"
          % (DEFAULT_SPOOL_GROUP, SPOOL_DIR_MODE))
    print("# readable by that group by its mode bits -- and its files %04o,"
          % SPOOL_FILE_MODE)
    print("# taking the group from the setgid bit (ADR-0025). Created before")
    print("# install.sh runs, re-asserted by the relink on every poll:")
    print("#   mkdir %s   # only if absent; mkdir never follows a link"
          % shlex.quote(spool))
    print("#   then, on an fd opened O_NOFOLLOW|O_DIRECTORY and checked to be")
    print("#   root's directory: fchown 0:%s, fchmod %05o"
          % (gid if gid is not None else "<unresolved>", SPOOL_DIR_MODE))
    print("#   and write %s inside it, root:%s %04o: the relink and the"
          % (SPOOL_MARKER, DEFAULT_SPOOL_GROUP, SPOOL_FILE_MODE))
    print("#   reaper write only into a spool that carries it, and never")
    print("#   create it -- that is this installer's alone (ADR-0025).")
    print("# Not `install -d`: GNU install follows a symlinked leaf. By the")
    print("# mode bits nobody outside the group reads the trail -- including a")
    print("# user whose own process is in a record -- and a monitored account")
    print("# still cannot write it (ADR-0004). A named ACL entry, usually")
    print("# inherited from the parent's default ACL, can widen who reads; it")
    print("# is reported below and never removed (ADR-0025):")
    grant_lines = spool_read_grant_lines(spool, gid)
    for line in grant_lines or ["no named ACL entry grants read beyond the group"]:
        print("#   %s" % line)
    repairs = spool_mode_repairs(spool, gid)
    if repairs:
        print("# Spool state this install will REPAIR rather than refuse --")
        print("# read scope only, each through a no-follow open:")
        for path, mode, have_gid, want in repairs:
            print("#   %s: gid %d mode %04o -> gid %s mode %04o"
                  % (shlex.quote(path), have_gid, mode,
                     gid if gid is not None else "<unresolved>", want))
        print()
    print("# And the root-run reaper and the journal copy, as two system timers")
    print("# under %s. The four" % args.unit_dir)
    if REAPER_ACTION not in REAPER_FLAGS:
        # Only a payload edited past the schema reaches this: the stamped
        # action is not one this build maps, so there is no honest unit to
        # show. The plan still prints in full, and the payload check below
        # refuses this payload (exit 6) the way it refuses any edited one
        # (ADR-0029) -- a refusal, not a traceback.
        print("# units are NOT rendered: the stamped reaper.action %r is not a"
              % (REAPER_ACTION,))
        print("# value this build maps (%s). The payload was edited past its"
              % ", ".join(sorted(REAPER_FLAGS)))
        print("# build: the payload check below refuses it, unless its lock was")
        print("# rewritten with it, the case ADR-0029 does not claim to catch.")
    else:
        print("# units below are rendered from the same constants the install writes.")
        print("# The copy's pair shares no ordering or dependency with the reaper's,")
        print("# so a stalled journal never delays a poll (ADR-0044):")
        for name, text in all_units(prefix, spool):
            print("# --- %s ---" % os.path.join(args.unit_dir, name))
            print(text.rstrip("\n"))
    print()
    dropin = os.path.join(canonical_prefix(args.tmpfiles_dir), JOURNAL_DROPIN)
    print("# Layer 1's records are copied into %s"
          % os.path.join(spool, LAYER1_COPY_NAME))
    print("# by the copy's unit, so the %s group reads them there and is"
          % DEFAULT_SPOOL_GROUP)
    print("# granted nothing on the journal (ADR-0044). A drop-in an earlier")
    print("# deploy left at %s has its gids revoked under" % dropin)
    print("# each journal root, and then it is removed (ADR-0026).")
    print()
    agent_dropin = canonical_prefix(args.managed_settings)
    if AGENT_HOOK_ENABLED:
        print("# The Claude Code plugin is installed at %s and"
              % os.path.join(prefix, AGENT_DIR))
        print("# force-enabled for every user of this node by this managed-settings")
        print("# drop-in, which also sends the Grep and Glob tools' rg through")
        print("# PATH to the shim (ADR-0036). Written after the timer is armed:")
        print("# --- %s ---" % agent_dropin)
        print(render_agent_dropin(prefix).rstrip("\n"))
    else:
        print("# The Claude Code agent hook is NOT installed ([agent_hook].enabled")
        print("# is off). A drop-in of ours an earlier deploy left at")
        print("# %s is removed; a file there that is not ours is left." % agent_dropin)
    print()
    # Every check the install runs, from the same function -- so a preview
    # cannot advertise a command that is going to refuse. install.sh's own
    # refusal is already handled above on exactly this reasoning, and this
    # is the same reasoning applied to deploy.py's own checks: four of them
    # lived only in the install, and each let a misconfigured node preview
    # clean and then fail the install after the timer had been stopped --
    # the staging parent latest of all, between preflight() and the first
    # systemctl.
    #
    # `privileged` is asked, not assumed: this command is documented to be
    # run as root first, and is also perfectly runnable by the operator as
    # themselves. A root dry run can see everything the install will, so for
    # it "could not check" is the refusal it is for the install.
    privileged = _is_root()
    rc, checks = preflight(args, privileged=privileged)

    # The payload this would install, against its own record (ADR-0029). The
    # install makes the same check on its snapshot, which a dry run does not
    # take, so here it is made on the directory the snapshot would be copied
    # from: a truncated or partial copy refuses now rather than mid-install.
    #
    # Made even when preflight() refused (issue #113). It reads only the payload
    # directory, so none of preflight()'s destination checks is a
    # precondition for it, and stopping at the first refusal would leave a
    # bad copy to be discovered on the run after the first cause is fixed.
    # The install's order is unchanged -- it never snapshots past a preflight
    # refusal -- so this reports more without accepting anything the install
    # would refuse. Both refusals are exit 6, so the exit is the same either
    # way.
    blocked, payload_unknown = payload_blockers(REPO, privileged=privileged)
    if blocked:
        write_payload_refusal(REPO, blocked)
    if rc != 0 or blocked:
        sys.stderr.write(
            "deploy.py: the install would refuse too, so no command is "
            "advertised here.\n")
        return rc or 6

    unknown = [check for check in checks if check.state == CHECK_UNKNOWN]
    write_not_checked(unknown + payload_unknown)

    print("# Run as root, without --dry-run, to actually install:")
    # No path flags to forward, and that is the fix rather than a
    # simplification of it: keeping a forwarded flag list in sync with the
    # install was the bug. The payload path is still quoted, since a
    # directory with a space in it makes the line unrunnable.
    cmd = [TRUSTED_PYTHON3, os.path.join(REPO, "deploy.py"), "--system"]
    print("#   %s" % " ".join(shlex.quote(c) for c in cmd))
    return 0


def canonical_prefix(prefix):
    """Absolute, single-leading-slash, normalized form of a path.

    `os.path.normpath` preserves EXACTLY two leading slashes -- POSIX lets an
    implementation treat `//foo` as special -- so `//var/tmp` normalizes to
    itself and compares unequal to `/var/tmp`. That was enough to walk past
    every check below: the chain walker builds its path from a single `/`,
    so the prefix never matched its own target string and the sticky
    exemption meant for ancestors was granted to the prefix itself.
    `search_rules.clean_path` collapses these for the same reason.
    Canonicalize ONCE, early, and let every derived path inherit it.
    """
    return re.sub(r"/{2,}", "/",
                  os.path.normpath(os.path.abspath(prefix))) or "/"


def _untrusted(path, trusted_uids=(0,), sticky_is_enough=True,
               trusted_gids=()):
    """Why `path` is not a trusted directory for root to execute out of, or None.

    `sticky_is_enough` is the difference between an ancestor and the prefix
    itself. On an ancestor the sticky bit is sufficient: others may create
    entries in /tmp but cannot rename or delete the one we care about. On
    the PREFIX it is not, because the danger there is others creating
    entries -- any user could plant a payload marker to authorize a root
    `rm -rf` of a sibling.

    `trusted_gids` is ADR-0025's one loosening, and it is narrow on purpose:
    a GROUP write bit is accepted when the directory's group is one the site
    listed and `resolve_trusted_groups()` proved holds no human account. An
    OTHER write bit is never accepted on its strength, and the default is
    empty, so every caller but the spool chain's ancestors keeps ADR-0004's
    rule unchanged. A seam like `trusted_uids`, not a gid substitution.
    """
    try:
        info = os.lstat(path)
    except OSError as exc:
        return "could not be inspected: %s" % exc.strerror
    if stat.S_ISLNK(info.st_mode):
        return "is a symlink, so its target can be changed underneath us"
    if info.st_uid not in trusted_uids:
        return "owned by uid %d" % info.st_uid
    mode = info.st_mode & 0o7777
    if (info.st_mode & 0o022) == 0o020 and info.st_gid in trusted_gids:
        return _acl_write_beyond(path, trusted_gids)
    if info.st_mode & 0o022:
        if sticky_is_enough and (info.st_mode & stat.S_ISVTX):
            return None
        if info.st_mode & stat.S_ISVTX:
            # Factual only. Why sticky is not enough depends on the role this
            # path plays, so the caller appends that.
            return ("mode %04o is writable by group or other, sticky bit "
                    "notwithstanding" % mode)
        return ("mode %04o is writable by group or other, so its entries can "
                "be replaced" % mode)
    return None


def _acl_write_beyond(path, trusted_gids):
    """Why a group-write bit accepted on `trusted_gids`' strength is not
    enough, or None.

    On a directory with an access ACL the group bits are the MASK: the
    ceiling on every named entry as well as the owning group. A group-write
    bit then says only that some group-class entry may write, and a named
    user is one (ADR-0025). So read the ACL behind it: a named user with
    write, or a named group with write that is not itself listed, refuses.
    An ACL present but unreadable refuses too -- this is a trust decision.
    No ACL at all means the bits are the owning group's, and the listed
    group's proof stands. Reads the ACL, writes none (ADR-0012).
    """
    try:
        got = _acl_entries(path, _ACL_ACCESS)
    except AclUnreadable:
        return "carries an access ACL this cannot parse, so who may write is unknown"
    except OSError as exc:
        return "its access ACL could not be read: %s" % exc.strerror
    if got is None:
        return None
    entries, mask = got
    for tag, bits, ident in entries:
        effective = bits if mask is None else bits & mask
        if not effective & _ACL_WRITE:
            continue
        if tag == _ACL_USER:
            return ("is group-writable through an ACL that grants write to "
                    "uid %d, not only to a listed group" % ident)
        if tag == _ACL_GROUP and ident not in trusted_gids:
            return ("is group-writable through an ACL that grants write to "
                    "gid %d, which is not a listed group" % ident)
    return None


def untrusted_prefix_chain(prefix, trusted_uids=(0,), trusted_gids=()):
    """Every directory from `/` down to `prefix` that root should not trust.

    Checking the payload is not enough: if any ancestor of the prefix is
    writable by someone else, they can swap the whole directory out AFTER the
    ownership check passes and before -- or between -- the timer's
    `ExecStartPre`, which runs shim/install.sh as root. Ownership of the leaf
    says nothing about who can rename the path to it.

    Components that do not exist yet are fine: this install creates them, and
    their parent has already been judged. The sticky bit exempts a shared
    directory like /tmp, which is what it is for.

    `trusted_uids` is the seam, not a uid substitution: real ancestors like
    `/` are legitimately root-owned, so swapping root for the test user the
    way `unowned_by`'s tests do would flag the whole chain. Tests pass "root
    or me"; production passes the default, root alone.

    `trusted_gids` applies to STRICT ancestors only -- never to `prefix`
    itself, whatever it names (ADR-0025). Production passes it from one
    place, the spool entry of `validate_root_write_paths()`; the prefix,
    staging, unit and hook chains keep the empty default.
    """
    bad = []
    target = canonical_prefix(prefix)
    walked = os.sep
    deepest_existing = None
    for part in target.split(os.sep):
        if part:
            walked = os.path.join(walked, part)
        # lexists, not exists: exists() FOLLOWS symlinks, so a dangling link
        # component read as "missing" and never reached _untrusted()'s
        # symlink rejection. A root-owned link into a monitored user's
        # directory is a link whose target that user can create after this
        # check -- and `install -d` plus the copies follow it straight out
        # of the trusted prefix.
        if not os.path.lexists(walked):
            # The rest does not exist yet, so this install creates it. The
            # sticky bit does NOT make that safe: it protects existing
            # entries and does not reserve a missing NAME, so another user
            # can create `walked` between this check and `install -d` -- as
            # a symlink, at which point the copies write outside the prefix
            # entirely. A to-be-created prefix therefore demands a parent
            # nobody else can write at all.
            if deepest_existing is not None:
                why = _untrusted(deepest_existing, trusted_uids,
                                 sticky_is_enough=False,
                                 trusted_gids=trusted_gids)
                if why:
                    bad.append((deepest_existing,
                                "%s, and %s does not exist yet, so the name "
                                "can be taken before it is created"
                                % (why, walked)))
            break
        why = _untrusted(walked, trusted_uids,
                         sticky_is_enough=(walked != target),
                         trusted_gids=(trusted_gids if walked != target
                                       else ()))
        if why:
            # Keyed off the message, not a second stat: `walked` may be a
            # dangling symlink now that lexists() lets those through, and
            # os.stat would follow it and raise.
            if walked == target and "sticky bit notwithstanding" in why:
                why += (" -- and this is the prefix itself, where the risk is "
                        "others CREATING entries in it")
            bad.append((walked, why))
        deepest_existing = walked
    return bad


# --------------------------------------------------------------------------
# groups: who reads the trail, and which service groups may hold a spool
# ancestor (ADR-0025)
# --------------------------------------------------------------------------

# The three values "human" is decided from. All three or nothing: a default
# for a missing one would be this script guessing the node's allocation
# policy, and the guess is the thing the check exists to replace.
LOGIN_DEFS_KEYS = ("UID_MIN", "UID_MAX", "GID_MIN")

# What the member check can and cannot see, said the same way by every
# refusal that rests on it. It is a claim about what NSS enumerated at the
# moment this ran, and the refusal has to say so rather than let "no human
# member" read as a property of the group for all time.
MEMBER_CHECK_LIMIT = (
    "  What the member check claims: no account NSS enumerates at deploy "
    "time -- the\n  group's `gr_mem`, and every account `getpwall()` lists "
    "with it as primary group --\n  has a uid in [UID_MIN, UID_MAX] from "
    "%s, and the group's gid is below\n  GID_MIN. What it does not: a "
    "directory-service account NSS does not enumerate is\n  not seen, and "
    "membership can change after this runs. GID_MIN narrows that gap\n  "
    "without closing it (ADR-0025).\n")


def _login_defs_number(text):
    """`text` read the way shadow-utils reads a login.defs number: C
    `strtol` with base 0, so `0x` is hex and a leading `0` is octal. Python's
    `int(text, 0)` rejects `010` outright, which would turn an octal value
    into "missing" -- failing closed, but for the wrong reason."""
    lowered = text.lower()
    if lowered.startswith("0x"):
        return int(text[2:], 16)
    if len(text) > 1 and text.startswith("0"):
        return int(text[1:], 8)
    return int(text, 10)


def read_login_defs(path):
    """{key: int} for whichever of LOGIN_DEFS_KEYS `path` sets.

    The last assignment wins, as it does for the tools that allocate from
    this file. A value that does not parse REMOVES the key rather than
    keeping an earlier one: the file's own final word is unreadable, so the
    key is treated as unset and the caller fails closed. Raises OSError when
    the file cannot be read.
    """
    found = {}
    with open(path) as handle:
        for line in handle:
            fields = line.split("#", 1)[0].split()
            if len(fields) < 2 or fields[0] not in LOGIN_DEFS_KEYS:
                continue
            try:
                found[fields[0]] = _login_defs_number(fields[1])
            except ValueError:
                found.pop(fields[0], None)
    return found


def resolve_spool_group(name, getgrnam=None):
    """(gid, None) for the reader group, or (None, reason).

    The reader group is NOT member-checked: its members are the people who
    read the trail, and who they are is the site's decision. It only has to
    exist, because the spool is created with it and a name that does not
    resolve would leave the trail with no reader group at all.
    """
    getgrnam = grp.getgrnam if getgrnam is None else getgrnam
    try:
        return getgrnam(name).gr_gid, None
    except KeyError:
        return None, "it does not resolve to a group on this node"


def resolve_trusted_groups(names, login_defs=None, getgrnam=None,
                           getpwnam=None, getpwall=None):
    """(accepted gids, [(name, reason), ...]) for `[install].trusted_groups`.

    A listed group's write bit is accepted on a spool ANCESTOR only when
    this proves the group holds no person (ADR-0025). "Person" is a uid in
    [UID_MIN, UID_MAX] from login.defs -- the range `useradd` allocates
    ordinary accounts from -- and a group is refused when:

    * it does not resolve;
    * its gid is at or above GID_MIN, the range `groupadd` allocates to
      ordinary groups: a service group is allocated below it;
    * a name in its `gr_mem` does not resolve, since whether an account
      nobody can look up is a person cannot be decided;
    * a supplementary member (`gr_mem`) has a human uid;
    * an account whose PRIMARY gid it is has a human uid -- `gr_mem` does
      not list those, which is the easy half of the check to forget.

    Every reason is collected, not the first, so one run names everything.
    An empty `names` reads nothing at all: a site that lists no group does
    not depend on login.defs being parseable.

    PermissionError propagates, so the caller can tell "this user may not
    read the file" (a check an unprivileged dry run could not make) from
    "the file says nothing usable" (a refusal). Any other OSError is a
    refusal of every name: without the file there is no definition of
    human, and guessing one is the thing this replaces.

    The login.defs path and the three NSS functions are arguments, and the
    seam: `None` means the node's own.
    """
    names = tuple(names)
    if not names:
        return (), []
    login_defs = LOGIN_DEFS if login_defs is None else login_defs
    getgrnam = grp.getgrnam if getgrnam is None else getgrnam
    getpwnam = pwd.getpwnam if getpwnam is None else getpwnam
    getpwall = pwd.getpwall if getpwall is None else getpwall
    try:
        defs = read_login_defs(login_defs)
    except PermissionError:
        raise
    except OSError as exc:
        return (), [(name, "cannot decide who is a person: %s could not be "
                           "read (%s)" % (login_defs, exc.strerror))
                    for name in names]
    missing = [key for key in LOGIN_DEFS_KEYS if key not in defs]
    if missing:
        return (), [(name, "cannot decide who is a person: %s sets no "
                           "usable %s, and a default would be a guess about "
                           "this node" % (login_defs, " or ".join(missing)))
                    for name in names]
    uid_min, uid_max, gid_min = (defs["UID_MIN"], defs["UID_MAX"],
                                 defs["GID_MIN"])

    def human(uid):
        # BOTH bounds. `nobody` sits above UID_MAX on the distributions this
        # runs on, and counting it as a person would refuse every service
        # group that happens to list it.
        return uid_min <= uid <= uid_max

    accepted, refusals = [], []
    accounts = None
    for name in names:
        try:
            group = getgrnam(name)
        except KeyError:
            refusals.append((name, "does not resolve to a group on this node"))
            continue
        why = []
        if group.gr_gid >= gid_min:
            why.append("gid %d is at or above GID_MIN %d, the range ordinary "
                       "groups are allocated from" % (group.gr_gid, gid_min))
        for member in group.gr_mem:
            try:
                account = getpwnam(member)
            except KeyError:
                why.append("member %r does not resolve, so whether it is a "
                           "person cannot be decided" % member)
                continue
            if human(account.pw_uid):
                why.append("member %r has uid %d, inside [UID_MIN %d, "
                           "UID_MAX %d]" % (member, account.pw_uid, uid_min,
                                            uid_max))
        if accounts is None:
            accounts = list(getpwall())
        for account in accounts:
            if account.pw_gid == group.gr_gid and human(account.pw_uid):
                why.append("account %r has it as its primary group and uid "
                           "%d, inside [UID_MIN %d, UID_MAX %d]"
                           % (account.pw_name, account.pw_uid, uid_min,
                              uid_max))
        if why:
            refusals.extend((name, reason) for reason in why)
        else:
            accepted.append(group.gr_gid)
    return tuple(accepted), refusals


def write_spool_group_refusal(name, reason, out=None):
    """The reader group does not resolve. Its own heading, so it is not
    read as a path refusal: nothing about the filesystem is wrong yet."""
    out = sys.stderr if out is None else out
    out.write(
        "deploy.py: refusing spool_group=%s: %s.\n"
        "  The spool is created with this group as its one reader group, so "
        "without it\n  the trail would have none. Who is in the group is the "
        "site's decision and is\n  not audited here; the human-member check "
        "applies to trusted_groups, not to\n  this group.\n" % (name, reason))
    out.write(MEMBER_CHECK_LIMIT % LOGIN_DEFS)


def write_trusted_groups_refusal(refusals, out=None):
    """A listed service group that could not be proven free of people."""
    out = sys.stderr if out is None else out
    out.write(
        "deploy.py: refusing trusted_groups: a listed group's write bit on "
        "a spool ancestor\n  is accepted only for a group proven to hold no "
        "person, and these were not:\n")
    for name, reason in refusals:
        out.write("  %s: %s\n" % (name, reason))
    out.write(MEMBER_CHECK_LIMIT % LOGIN_DEFS)


def ownership_commands(prefix):
    """The ownership and mode commands the install issues after the copy, in
    the order it issues them: recursive per installed entry, then one exact
    mode per directly-executed member of a directory entry.

    One source for both the preview and the execution. They drifted once in
    the predecessor: the preview printed `chown -R root:root $prefix` while
    the execution had been scoped to INSTALLED_ENTRIES, so the preview
    advertised exactly the foot-gun the implementation avoids.
    """
    commands = []
    for entry in INSTALLED_ENTRIES:
        target = os.path.join(prefix, entry)
        commands.append(["chown", "-R", "root:root", target])
        # `a-s` before the rest: mode bits copied from the source can include
        # setuid, and on a now-root-owned inode that is setuid ROOT. Inert on
        # the scripts this installs -- Linux ignores it on interpreted files
        # -- but cheaper to remove than to reason about.
        commands.append(["chmod", "-R", "a-s", target])
        # `a+rX,go-w` SETS the mode rather than only removing bits. `go-w`
        # alone preserved whatever the source had: a payload unpacked under
        # `umask 077` arrives at 0700, unowned_by() accepts it (root-owned,
        # not group/other writable), the hook verifies pass because they run
        # as root -- and then every user has a shim on PATH that none of
        # them can execute. `+X` adds execute only where it already exists
        # or on directories, so search_rules.py does not become one -- and
        # guard.sh does not become one either when the source lost its bit,
        # which is what PAYLOAD_MEMBER_MODES is for.
        commands.append(["chmod", "-R", "a+rX,go-w", target])
    for relative, mode in PAYLOAD_MEMBER_MODES:
        commands.append(["chmod", mode, os.path.join(prefix, relative)])
    return commands


def untraversable_for_users(prefix):
    """Ancestors of `prefix` that an ordinary user cannot traverse.

    Trusted is not the same as reachable. A prefix under root's home is
    root-owned, not group/other-writable, and passes every check in
    validate_root_write_paths() -- and the root-run hook verifies pass too,
    because root can traverse it. Ordinary users cannot, so their shells put
    an unreachable directory on PATH and Layer 1 is silently absent for
    everyone it exists for. The same shape as a 0700 payload, one level up.

    Applies to the prefix and to the SPOOL's ancestors. The trail's readers
    are the members of `[install].spool_group` -- ordinary accounts, among
    them whoever has to decide `--kill` -- and a group's read bit on the
    spool is worth nothing to someone who cannot traverse the directories
    above it, so every ancestor still needs `o+x` (ADR-0025). The spool
    itself is `02750` by decision and is not judged here. The unit
    directory stays out: it is the distribution's 0755 and this installer
    does not own it.
    """
    bad = []
    walked = os.sep
    for part in canonical_prefix(prefix).split(os.sep):
        if part:
            walked = os.path.join(walked, part)
        if not os.path.lexists(walked):
            break
        try:
            mode = os.stat(walked).st_mode
        except OSError as exc:
            bad.append((walked, "could not be inspected: %s" % exc.strerror))
            continue
        if not mode & 0o001:
            bad.append((walked, "mode %04o has no o+x, so no ordinary user "
                                "can traverse it" % (mode & 0o7777)))
    return bad


# What `unowned_by()` can report, mapped to a class that has a TRUE head and
# a remedy that works. Keyed on the CODE, never on the prose: two codes can
# share a class (both symlink shapes want the same remedy) but a rewritten
# sentence must not move one. A code with no entry is a bug `_unowned()`
# raises on; a code from somewhere else falls to "unclassified", which
# still refuses.
_UNOWNED_CLASSES = {
    UNOWNED_FOREIGN_UID: "ownership",
    UNOWNED_PERMISSIVE_MODE: "permissive",
    UNOWNED_SETUID: "setuid",
    UNOWNED_SELF_SYMLINK: "symlink",
    UNOWNED_ESCAPING_SYMLINK: "symlink",
    UNOWNED_UNINSPECTABLE: "unreadable",
    UNOWNED_UNRESOLVABLE_SYMLINK: "unreadable",
}


def _classify_unowned(code):
    return _UNOWNED_CLASSES.get(code, "unclassified")


# The spool's own mode and its files' (ADR-0025). The directory is setgid so
# every file created in it takes the reader group without anybody choosing
# it per write: a per-write `chgrp` would put an NSS lookup into Layer 2 on
# every poll, and the reaper resolves no names by design.
SPOOL_DIR_MODE = 0o2750
SPOOL_FILE_MODE = 0o640

# The files in the spool that THIS INSTALLER writes, or whose writer it
# installs, by NAME. Their mode and group are the installer's to assert,
# exactly as the spool directory's own are; nothing else in the directory is
# -- a file somebody else put there is not this installer's to widen to a
# group, and not its to narrow either.
#
# A spool carrying a DEFAULT ACL suppresses the umask at file creation, so a
# file written there can land group-writable whatever umask the writer ran
# under. The writers set their own modes, so this is the second line of
# defense -- but an older build's file keeps whatever it was given. The
# `.tmp`, the `.1` rotation and the relink's `.new` are on the list for that
# reason: each can be orphaned at the wrong mode.
# The spool's identity (ADR-0025), named in the style of PAYLOAD_MARKER. A
# root-owned regular file INSIDE the spool, written by this installer and by
# nothing else: the relink and the root reaper write into a spool, or chmod
# and chgrp it, only when it carries one. It travels with the real spool
# when somebody renames the spool aside, and a root-owned directory renamed
# into the spool's name does not have it -- which is what stops a group that
# can write a spool ancestor from pointing root's writes at a sibling. The
# relink never creates it; this installer creates it, on a fresh spool and
# on one that predates it. install.sh and reaper.py carry the same literal,
# and a test pins that the three agree.
SPOOL_MARKER = ".walk-blocker-spool"

# The relink's report-on-change memory in the spool (ADR-0019). install.sh
# carries the same literal as UNCOVERED_NAME, and a test pins that they agree.
UNCOVERED_NAME = "uncovered-mounts.state"

# The relink's memory of what has been linked since the install (ADR-0031):
# coverage drift as a standing condition. install.sh carries the same
# literal as LINKED_NAME, and a test pins that they agree.
LINKED_NAME = "linked-names.state"

# The marker that dates PATH injection (ADR-0035). install.sh carries the
# same literal as FIRST_HOOK_NAME, and a test pins that they agree.
FIRST_HOOK_NAME = "first-hook.state"

# The journal copy and its saved position (ADR-0044). journal_copy.py
# carries the same literals as COPY_NAME and STATE_NAME, and a test pins
# that they agree.
LAYER1_COPY_NAME = "layer1-audit.jsonl"
LAYER1_COPY_STATE_NAME = "layer1-copy.state"

INSTALLER_OWNED_SPOOL_NAMES = (
    SPOOL_MARKER,                   # the spool's identity, above
    "reaper-state.json",            # Layer 2's latch
    "reaper-state.json.tmp",        # ...and the latch's write-and-rename
    "reaper-audit.jsonl",           # Layer 2's trail
    "reaper-audit.jsonl.1",         # ...and its one rotation
    UNCOVERED_NAME,                 # the relink's memory (ADR-0019)
    UNCOVERED_NAME + ".new",        # ...and its write-and-rename
    LINKED_NAME,                    # the linked-set memory (ADR-0031)
    LINKED_NAME + ".new",           # ...and its write-and-rename
    FIRST_HOOK_NAME,                # the injection marker (ADR-0035)
    FIRST_HOOK_NAME + ".new",       # ...and its write-and-rename
    LAYER1_COPY_NAME,               # Layer 1's copy (ADR-0044)
    LAYER1_COPY_NAME + ".1",        # ...and its one rotation
    LAYER1_COPY_STATE_NAME,         # ...its saved position
    LAYER1_COPY_STATE_NAME + ".tmp",  # ...and that position's write-and-rename
)


def installer_owned_spool_files(spool):
    """Every installer-owned name under `spool`, Layer 1's audit file first.

    Refusing to install because one of these is wrong turns the state this
    code exists to correct into a refusal to correct it, for the identical
    reason audit_dir_blockers() excludes the spool's own mode from the
    traversal check.
    """
    if not spool or spool == os.sep:
        return ()
    return tuple(os.path.join(spool, name) for name in
                 (DEFAULT_AUDIT_FILENAME,) + INSTALLER_OWNED_SPOOL_NAMES)


def _spool_dir_repairable(info, uid):
    """Whether the spool directory's state is one the install REPAIRS.

    Read scope only: the right owner, no group or other write, no setuid --
    so what is wrong is the group, the read bits, or a missing setgid, and
    `fchown` plus `fchmod` fixes it. Anything writable beyond its owner, or
    setuid, is a refusal instead (`audit_dir_blockers()`), because repairing
    it would hide that somebody could have rewritten the trail.
    """
    return (stat.S_ISDIR(info.st_mode) and info.st_uid == uid
            and not info.st_mode & (0o022 | stat.S_ISUID))


def _spool_file_repairable(info, uid):
    """The same question for an installer-owned file: a regular file with
    the right owner and no setuid or setgid bit. Its group, read bits and
    group or other WRITE are all this installer's to set. Setid on a file is
    still a refusal, and a link or a non-regular entry keeps its class."""
    return (stat.S_ISREG(info.st_mode) and info.st_uid == uid
            and not info.st_mode & (stat.S_ISUID | stat.S_ISGID))


def spool_mode_repairs(spool, gid=None, uid=0):
    """(path, mode, gid, wanted mode) for spool state the install repairs.

    ONE function, called by audit_dir_blockers() to decide what not to refuse
    over and by both install and preview to decide what to advertise -- so a
    path cannot be a blocker in the preview and a repair in the install. Not
    a keyword argument on audit_dir_blockers(): a caller that forgets the
    keyword gets the regression back silently.

    The repairs are READ SCOPE (ADR-0025): the spool directory at `0755` or
    `0750`, or with a group other than `gid`, becomes `02750` with the
    group; an installer-owned file at `0644`, or group-writable, or with the
    wrong group, becomes `0640` with the group. With `gid` None the group is
    not compared, which is all audit_dir_blockers() needs.

    lstat throughout, and a symlink is never a repair: the repair opens with
    O_NOFOLLOW and would refuse it anyway, and `symlink` is its own refusal
    class. `uid` is the owner the install asserts -- root, and a seam.
    """
    repairs = []
    try:
        info = os.lstat(spool)
    except OSError:
        return repairs
    if not _spool_dir_repairable(info, uid):
        return repairs
    mode = stat.S_IMODE(info.st_mode)
    if mode != SPOOL_DIR_MODE or (gid is not None and info.st_gid != gid):
        repairs.append((spool, mode, info.st_gid, SPOOL_DIR_MODE))
    for path in installer_owned_spool_files(spool):
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if not _spool_file_repairable(info, uid):
            continue
        mode = stat.S_IMODE(info.st_mode)
        if mode != SPOOL_FILE_MODE or (gid is not None and info.st_gid != gid):
            repairs.append((path, mode, info.st_gid, SPOOL_FILE_MODE))
    return repairs


class SpoolRefused(Exception):
    """The spool is not the directory this install may write into."""


def _open_spool_dir(spool, uid):
    """An fd on the spool, opened WITHOUT following a link and proven to be
    a directory owned by `uid`. Everything root writes into the spool goes
    through this fd, so a name swapped after the check cannot redirect it:
    the fd holds the inode, not the path."""
    try:
        fd = os.open(spool, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
                     | os.O_CLOEXEC)
    except OSError as exc:
        # ELOOP for a symlink, ENOTDIR for anything else that is not a
        # directory: either way there is no directory here to write into.
        raise SpoolRefused("%s could not be opened as a directory without "
                           "following a link: %s" % (spool, exc.strerror))
    info = os.fstat(fd)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid:
        os.close(fd)
        raise SpoolRefused("%s is not a directory owned by uid %d (uid %d, "
                           "mode %06o)" % (spool, uid, info.st_uid,
                                           info.st_mode))
    return fd


def repair_spool(spool, gid, uid=0, dry_run=False, out=None):
    """The one-time read-scope sweep, after preflight has judged the spool
    and the previous units are down (#74).

    Only what spool_mode_repairs() lists, and each entry is re-judged on the
    fd it is repaired through: an entry that changed between the listing and
    the open is skipped rather than repaired, and create_spool(), which runs
    later in system_execute(), judges it as whatever it now is. Every entry is opened relative to the
    spool's fd, O_NOFOLLOW and O_NONBLOCK -- a link is refused by the open,
    and a fifo planted under a trail's name cannot hang the install.
    """
    out = sys.stdout if out is None else out
    repairs = spool_mode_repairs(spool, gid, uid=uid)
    if dry_run:
        for path, mode, have_gid, want in repairs:
            out.write("would repair: %s from gid %d mode %04o to gid %d mode "
                      "%04o, through a no-follow open\n"
                      % (path, have_gid, mode, gid, want))
        return
    if not repairs:
        return
    try:
        fd = _open_spool_dir(spool, uid)
    except SpoolRefused:
        # Nothing is written; audit_dir_blockers() is what names it.
        return
    try:
        if _spool_dir_repairable(os.fstat(fd), uid):
            os.fchown(fd, uid, gid)
            os.fchmod(fd, SPOOL_DIR_MODE)
        wanted = set(os.path.basename(p) for p in
                     installer_owned_spool_files(spool))
        for name in os.listdir(fd):
            if name not in wanted:
                continue
            try:
                entry = os.open(name, os.O_RDONLY | os.O_NOFOLLOW
                                | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
            except OSError:
                continue
            try:
                if _spool_file_repairable(os.fstat(entry), uid):
                    os.fchown(entry, uid, gid)
                    os.fchmod(entry, SPOOL_FILE_MODE)
            finally:
                os.close(entry)
    finally:
        os.close(fd)


def create_spool(spool, gid, uid=0):
    """Create the spool if it is absent, then assert `root:<gid> 02750`.

    NOT `install -d`. GNU `install -d` follows a symlinked leaf, so a link
    planted at the spool's name would have root create or chmod whatever it
    points at. `mkdir` does not follow: an entry that appeared first makes
    it fail with EEXIST, and the no-follow open below then judges that entry
    as what it is. The mode and group are set on the fd, never on the path.

    Raises SpoolRefused when the entry at the name is not a directory owned
    by `uid`; nothing has been written to it.
    """
    if not os.path.lexists(spool):
        previous_umask = os.umask(0o022)
        try:
            parent = os.path.dirname(spool)
            if parent and not os.path.isdir(parent):
                os.makedirs(parent, 0o755)
            try:
                os.mkdir(spool, 0o700)
            except FileExistsError:
                pass
        finally:
            os.umask(previous_umask)
    fd = _open_spool_dir(spool, uid)
    try:
        # Group first, then mode: the order that is right whichever way the
        # kernel treats a setgid directory on a group change.
        os.fchown(fd, uid, gid)
        os.fchmod(fd, SPOOL_DIR_MODE)
        write_spool_marker(fd, gid, uid)
    finally:
        os.close(fd)


def write_spool_marker(fd, gid, uid=0):
    """Create or re-assert SPOOL_MARKER inside the spool whose fd is `fd`.

    Relative to the fd and O_NOFOLLOW, so a link at the marker's name is
    refused rather than followed, and fstat-ed, so a fifo or a file somebody
    else owns under that name refuses too (SpoolRefused). This is the
    migration for a spool that predates the marker, as well as the first
    creation: the entry at the spool's name has just been proven to be a
    directory owned by `uid`, which is the only judgement this installer can
    make of an existing spool, and the operator reading the dry run is the
    other half of it.
    """
    try:
        entry = os.open(SPOOL_MARKER, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW
                        | os.O_NONBLOCK | os.O_CLOEXEC, SPOOL_FILE_MODE,
                        dir_fd=fd)
    except OSError as exc:
        raise SpoolRefused("the spool marker %s could not be written without "
                           "following a link: %s" % (SPOOL_MARKER, exc.strerror))
    try:
        info = os.fstat(entry)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != uid:
            raise SpoolRefused("the spool marker %s is not a regular file owned "
                               "by uid %d" % (SPOOL_MARKER, uid))
        os.fchown(entry, uid, gid)
        os.fchmod(entry, SPOOL_FILE_MODE)
        os.ftruncate(entry, 0)
        os.write(entry, ("walk-blocker spool, written by deploy.py %s\n"
                         % __version__).encode("ascii"))
    finally:
        os.close(entry)


# `stat`'s type predicates, in the order a spool is plausibly wrong: named
# so the refusal says what the thing IS rather than only what it is not.
_FILE_KINDS = (
    (stat.S_ISREG, "a regular file"),
    (stat.S_ISFIFO, "a fifo"),
    (stat.S_ISSOCK, "a socket"),
    (stat.S_ISCHR, "a character device"),
    (stat.S_ISBLK, "a block device"),
)


def _not_a_directory_reason(path):
    """Why `path` cannot serve as the audit directory, given that it exists
    and is not one. lstat, so a symlink is described as the link it is
    rather than as whatever it happens to resolve to."""
    try:
        info = os.lstat(path)
    except OSError as exc:
        return "could not be inspected: %s" % exc.strerror
    if stat.S_ISLNK(info.st_mode):
        target = os.path.realpath(path)
        if not os.path.exists(path):
            # Not "it would create the target": the install creates the
            # spool with `mkdir`, which fails on an existing link, and opens
            # it O_NOFOLLOW, which refuses one. The blocker is the same;
            # what it costs is the install, mid-run.
            return ("is a dangling symlink -> %s, and the install never "
                    "follows a link at the spool's name, so it would abort "
                    "after the timer had been stopped" % target)
        return "is a symlink -> %s, which is not a directory" % target
    for predicate, name in _FILE_KINDS:
        if predicate(info.st_mode):
            return "is %s, not a directory" % name
    return "is not a directory (mode %06o)" % info.st_mode


def audit_dir_blockers(spool):
    """Filesystem state that would make the audit trail unusable, or unsafe.

    Shared by the preview and the install ON PURPOSE: a check that lives in
    only one of the two re-creates the preview describing a command the
    install then refuses, and two checks that agree today are not a
    guarantee -- one function both call is.

    Returns (cls, path, reason) triples, empty when there is nothing wrong.
    `cls` is what write_audit_dir_refusal() selects wording and remedy from
    -- carried in the data rather than re-derived from the path, because
    `unowned_by()` walks UNDER its root and can name a child of the spool.

    THE MODE IS A REFUSAL GROUND IN ONE DIRECTION ONLY (ADR-0025):

    * Wrong READ SCOPE -- `0755` or `0750`, the wrong group, a `0644`
      trail -- is not a blocker. The install sets `root:<spool_group>
      02750` and `0640` through a no-follow open, and the relink re-asserts
      the directory every poll, so finding it wrong is finding the thing
      about to be fixed (`spool_mode_repairs()` is the list). That is why
      the traversal check runs over the spool's ANCESTORS and not the
      spool: an ancestor is somebody else's directory and nothing here will
      fix it, while the spool's own mode is this installer's to set.
    * Too PERMISSIVE -- group- or other-writable, setuid, or setgid on
      anything but the spool directory itself -- IS a blocker, because
      ADR-0004's property is that the trail is not writable by the account
      being monitored, and a 0777 directory plainly is. The spool's own
      setgid bit is the decision, not a finding: it is how every file in it
      takes the reader group.

    One class per reason `unowned_by()` can give, because they do not share
    a remedy: a `chown` does nothing for a mode, and a `chmod` does nothing
    for a symlink that leaves the tree.
    """
    if not spool or spool == os.sep:
        # Early, and NOT falling through: untraversable_for_users('') and
        # unowned_by('/') would each answer a question nobody asked.
        return [("degenerate", spool, "is not a usable spool for the "
                                      "reaper's state files")]
    # ANCESTORS ONLY -- see above. Canonical to canonical:
    # `untraversable_for_users()` emits components built from
    # `canonical_prefix()`, and a raw spelling of the same directory would
    # let the leaf survive the filter and bring the regression back
    # SILENTLY, because the symptom is a refusal that looks correct.
    spool_canon = canonical_prefix(spool)
    bad = [("traversal", path, reason)
           for path, reason in untraversable_for_users(spool)
           if path != spool_canon]
    # THE SPOOL'S OWN TYPE, before either arm below is asked what is in it.
    # Both arms look straight past a spool that exists as a non-directory:
    # the traversal arm drops the leaf on purpose (its mode is this
    # installer's to assert) and the ownership arm never runs unless the
    # leaf is a directory. So a spool that is a regular file, a fifo, or a
    # link to either previewed CLEAN, and the spool's creation then failed
    # mid-install -- after the timer had already been disabled and stopped.
    #
    # A dangling symlink is in this class deliberately rather than treated
    # as absent. The `install -d` this used to be followed it and would have
    # created the TARGET, somewhere this installer never judged; the
    # no-follow create refuses it instead, which is the same abort one step
    # later than this check. A symlink to a real DIRECTORY is not here,
    # because `unowned_by()` below already reports it as the `symlink`
    # class, with its own head and its own reason.
    if os.path.lexists(spool_canon) and not os.path.isdir(spool_canon):
        bad.append(("not-a-directory", spool_canon,
                    _not_a_directory_reason(spool_canon)))
    if os.path.isdir(spool):
        # A file this installer is about to chmod is not a reason to refuse
        # to run the installer. `permissive` only: every other class
        # (ownership, symlink, setuid, unreadable) still blocks on these
        # paths, because `chmod go-w` does not fix any of them.
        repairable = set(path for path, _mode, _gid, _want
                         in spool_mode_repairs(spool))
        for path, code, reason in unowned_by(spool):
            cls = _classify_unowned(code)
            if cls == "permissive" and path in repairable:
                continue
            if code == UNOWNED_SETUID and _is_spools_own_setgid(path,
                                                                spool_canon):
                continue
            bad.append((cls, path, reason))
        # An installer-owned NAME that is a link is refused even when the
        # link stays inside the spool, which `unowned_by()` accepts. Every
        # writer opens these names O_NOFOLLOW, so such a link is not a
        # redirect -- it is a trail that can never be written, and an
        # install that left it would report into nothing on every poll.
        for path in installer_owned_spool_files(spool):
            if os.path.islink(path) and not any(
                    bad_path == path for _c, bad_path, _r in bad):
                bad.append(("symlink", path, "an installer-owned name is a "
                            "symlink -> %s, which every writer refuses to "
                            "follow" % os.path.realpath(path)))
    return bad


def _is_spools_own_setgid(path, spool_canon):
    """Whether a setid finding is exactly the spool directory's own setgid
    bit -- setgid, a directory, the spool itself, and no setuid with it."""
    if canonical_prefix(path) != spool_canon:
        return False
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return (stat.S_ISDIR(info.st_mode) and info.st_mode & stat.S_ISGID
            and not info.st_mode & stat.S_ISUID)


# Per class: the sentence that says what went wrong, and the command that
# fixes it. `None` means there is no one correct command -- printing a
# plausible-looking one anyway runs clean and fixes nothing.
_REFUSAL_HEADS = {
    "degenerate": "%r is not a usable spool for the reaper's state files",
    "not-a-directory": "it already exists and is not a directory, so "
                       "creating the spool would fail and abort the install "
                       "mid-way -- after the timer has already been "
                       "disabled and stopped",
    "traversal": "an ancestor of it cannot be traversed by an ordinary user, "
                 "so the audit trail would be unreadable by the account "
                 "that has to decide --kill",
    "ownership": "it is not root's alone, so its owner could replace the "
                 "audit trail",
    "permissive": "it is writable beyond root, so the account being "
                  "monitored could rewrite its own audit trail -- the one "
                  "property ADR-0004 rests on",
    "setuid": "it carries a setuid or setgid bit -- setgid anywhere but on "
              "the spool directory itself -- which has no business on a "
              "trail root writes and one group only reads",
    "symlink": "it is reached through a symlink, so what root owns is the "
               "link and not what the reaper actually writes to -- neither "
               "chown nor chmod reaches through it",
    "unreadable": "it could not be inspected, and an unverifiable subtree is "
                  "not an empty one",
    "unclassified": "it was refused by the ownership check for a reason this "
                    "message does not recognize, which is itself worth "
                    "reporting rather than swallowing",
}

_REFUSAL_REMEDIES = {
    "ownership": "chown root:root",
    "permissive": "chmod go-w",
    # a-s, matching ownership_commands()'s `chmod -R a-s`: the remedy handed
    # to an operator should be the one the installer would have run.
    "setuid": "chmod a-s",
}


def write_audit_dir_refusal(spool, bad, out=sys.stderr):
    """The one message for audit_dir_blockers(), so both callers say it the
    same way. Per CLASS, not one sentence for all of them, and not one
    remedy: a single generic remedy names a command that does not touch the
    problem for most of the things `unowned_by()` can report."""
    seen = []
    for cls, _path, _reason in bad:
        if cls not in seen:
            seen.append(cls)
    for cls in seen:
        head = _REFUSAL_HEADS[cls]
        if cls == "degenerate":
            out.write("deploy.py: refusing spool_dir=%s: %s.\n"
                      % (spool, head % spool))
            continue
        out.write("deploy.py: refusing spool_dir=%s: %s:\n" % (spool, head))
        offenders = [(path, reason) for bcls, path, reason in bad
                     if bcls == cls]
        for path, reason in offenders:
            out.write("  %s: %s\n" % (path, reason))
        remedy = _REFUSAL_REMEDIES.get(cls)
        if remedy:
            # The OFFENDING paths, never the spool: unowned_by() walks under
            # its root, so an offender is often a file inside the directory
            # and acting on the directory alone would leave it as it was.
            out.write("  fix with: %s %s\n"
                      % (remedy,
                         " ".join(shlex.quote(p) for p, _ in offenders)))
        # Every other class prints no `fix with:` line, deliberately. For
        # `traversal` the offender is an ancestor this installer does not own
        # and which one to widen is the operator's call; for `symlink`,
        # `unreadable` and `unclassified` there is no command that would be
        # right. `not-a-directory` is the sharpest case: the only command
        # that would "fix" it is `rm`, aimed by this script at a path
        # somebody put a file at on purpose, and an installer that
        # fabricates that line has advertised deleting a stranger's data.


# Which of the eight paths is a directory and which is a file. Only that
# distinction survives from the predecessor's five-column table: the shape
# checks it also carried (absolute, unit-embeddable, shell-safe) are now
# properties of the literals, asserted by the schema at build and by one
# test over the compiled values.
PATH_KINDS = (
    ("prefix",         "dir"),
    ("spool_dir",      "dir"),
    ("unit_dir",       "dir"),
    ("tmpfiles_dir",   "dir"),
    ("bashrc_file",    "file"),
    ("zshenv_file",    "file"),
    ("fish_conf_file", "file"),
    # Its directory's chain here; the leaf, like the journal drop-in's, in
    # preflight() and the uninstall: it is not sourced, and a hook file's
    # leaf checks and wording are not its.
    ("managed_settings", "dropin"),
)


def validate_root_write_paths(args, attrs=None, spool_trusted_gids=(),
                              out=None):
    """Check the filesystem STATE of every root-write path in `args`.

    Shared by install and uninstall, which is the point: the predecessor's
    uninstall validated only the prefix, so a hook file reached
    `strip_block()` unchecked. That function READS the file and replaces it
    with a root-created 0644 regular file -- so a planted symlink had its
    target's contents copied into a world-readable file.

    Whether the prefix's parent is user-writable on this node, or a hook file
    is a symlink under a dotfile manager, is a fact about the machine at
    install time. A literal path is not a trusted path.

    `spool_trusted_gids` reaches ONE chain, the spool's, and only its strict
    ancestors (ADR-0025): a listed, human-free service group may hold write
    on a directory above the spool. Every other entry here is judged with
    root alone, which is what makes the loosening a narrowing rather than a
    new default -- a caller that passed it everywhere would accept a
    group-writable directory above the code root executes.

    Refusals go to `out`, resolved at call time as `preflight()` resolves
    its own, so a caller that captures preflight's channel captures these too.

    Returns 0, or 6 to be returned by the caller.
    """
    out = sys.stderr if out is None else out
    for attr, kind in PATH_KINDS:
        if attrs is not None and attr not in attrs:
            continue
        path = canonical_prefix(getattr(args, attr))
        setattr(args, attr, path)

        target = path if kind == "dir" else os.path.dirname(path)
        chain = untrusted_prefix_chain(
            target, trusted_gids=(spool_trusted_gids if attr == "spool_dir"
                                  else ()))
        if chain:
            out.write("deploy.py: refusing %s (%s): the path is not "
                      "trusted end to end.\n" % (attr, target))
            for bad_path, reason in chain:
                out.write("  %s: %s\n" % (bad_path, reason))
            return 6

        # A trusted parent still leaves the final component free to be a
        # symlink, and for a FILE that is the leak this validator claims to
        # prevent: strip_block() reads through the link, then the block is
        # written back as a 0644 regular file -- publishing a mode-0600
        # target's contents to every user on the node. No attacker is
        # needed: a system rc under a dotfile manager is a symlink in the
        # ordinary case.
        if kind == "file":
            bad = irregular_target(path)
            if bad is not None:
                out.write(
                    "deploy.py: refusing %s %s: %s. This file is read and then "
                    "rewritten 0644;\n  through a link that publishes the "
                    "target's contents.\n" % (attr, path, bad))
                return 6
            # ...and the leaf's OWNERSHIP, mirroring install.sh. This file is
            # read and rewritten, and install.sh's verify functions then have
            # the real shell source it AS ROOT to prove the hook fires -- so
            # a user-owned or group-writable one lets its owner choose what
            # runs during the deploy. The trust chain above covers the
            # directory; this covers the leaf. Only when it already exists;
            # one this install creates is root's by construction.
            if os.path.exists(path):
                offenders = unowned_by(path)
                if offenders:
                    out.write(
                        "deploy.py: refusing %s %s: %s. It is sourced as "
                        "root to verify\n  the hook fires, so its owner "
                        "would be choosing what runs during the deploy.\n"
                        % (attr, path, offenders[0].reason))
                    return 6
    return 0


# --------------------------------------------------------------------------
# preflight: every filesystem-state check, made once, by both callers
# --------------------------------------------------------------------------

# A check's three answers. The third is what earns this a vocabulary rather
# than a bool. The PREVIEW runs as whoever reads it, and a stat that user is
# not permitted to make is not evidence that the path is fine: reported as
# `ok` it is exactly the defect ADR-0005's contract forbids -- read the
# preview, then run the approved command, and the approved command must not
# refuse what the preview accepted -- and reported as `blocked` it is a
# refusal invented out of the reader's own uid. It is neither, and the only
# honest thing to print is that nobody looked.
CHECK_OK = "ok"
CHECK_BLOCKED = "blocked"
CHECK_UNKNOWN = "unknown"


class Check(object):
    """One preflight check's answer, and the path it is about."""

    __slots__ = ("name", "subject", "state", "reason")

    def __init__(self, name, subject, state, reason=None):
        self.name = name
        self.subject = subject
        self.state = state
        self.reason = reason

    def __repr__(self):
        return "Check(%r, %r, %r, %r)" % (self.name, self.subject,
                                          self.state, self.reason)


def unstattable_as_me(path):
    """(component, reason) for the first component of `path` this process is
    not PERMITTED to inspect, or None.

    Not "does it exist" and not "is it fit": whether the answer is available
    to THIS uid at all. ENOENT is an answer -- every check below already
    models a component that does not exist yet -- and a real I/O error is a
    fault that must stay a blocker rather than be excused as unchecked. Only
    EACCES and EPERM mean "ask someone with more privilege".

    Component by component from `/`, because a directory without `x` hides
    its children from `stat` while remaining perfectly stattable itself: the
    deepest component this user can reach is where the answer runs out.
    lstat, so a symlink is not followed out of the chain being judged.
    """
    walked = os.sep
    for part in canonical_prefix(path).split(os.sep):
        if part:
            walked = os.path.join(walked, part)
        try:
            os.lstat(walked)
        except OSError as exc:
            if exc.errno in (errno.EACCES, errno.EPERM):
                return (walked, exc.strerror)
            return None
    return None


def prefix_is_foreign(prefix):
    """Whether `prefix` is a populated directory this install did not create.

    Raises OSError when it cannot be read, which the caller turns into
    `unknown` or a refusal: `os.listdir` needs `r` where `stat` needs
    nothing, so this is the one check whose permission answer only arrives
    when it is attempted.
    """
    if not os.path.isdir(prefix) or os.path.exists(
            os.path.join(prefix, PAYLOAD_MARKER)):
        return False
    return bool(os.listdir(prefix))


def write_unreachable_prefix_refusal(prefix, blocked, out=None):
    """Trusted is not reachable, said once so both callers say it the same
    way -- the whole point of the preflight being one function."""
    out = sys.stderr if out is None else out
    out.write(
        "deploy.py: refusing prefix=%s: the users Layer 1 is for cannot "
        "reach it.\n" % prefix)
    for path, reason in blocked:
        out.write("  %s: %s\n" % (path, reason))
    out.write(
        "  install.sh's hook verifies would still pass, because they run\n"
        "  as root -- so this would install cleanly and leave Layer 1\n"
        "  absent for every monitored account.\n")


def write_foreign_prefix_refusal(prefix, out=None):
    """Somebody else's directory, said once, for the same reason."""
    out = sys.stderr if out is None else out
    out.write(
        "deploy.py: refusing prefix=%s: it already has contents and no %s "
        "marker,\n  so it is not a directory this install created. "
        "Installing would `rm -rf` and chown paths that\n  belong to "
        "something else. Use a dedicated directory.\n"
        % (prefix, PAYLOAD_MARKER))


def write_untrusted_staging_refusal(parent, chain, out=None):
    """Said once, so `stage_payload()` and the preflight say it the same
    way. The install still makes this check itself, right where it creates
    the directory; this is how the PREVIEW reaches the same sentence."""
    out = sys.stderr if out is None else out
    out.write(
        "deploy.py: refusing to stage the payload under %s: the path is "
        "not trusted\n  end to end, and a snapshot under a parent someone "
        "else can write is not a\n  snapshot.\n" % parent)
    for path, reason in chain:
        out.write("  %s: %s\n" % (path, reason))


def write_unusable_staging_refusal(parent, reason, out=None):
    """Nowhere to put the snapshot. `tempfile.mkdtemp(dir=...)` needs the
    parent to exist already and raises uncaught if it does not -- after
    every check has passed, which is the shape of refusal this preflight
    exists to move earlier. Refused rather than created: the parent's safety
    comes from something else having made it, and creating it here would be
    this script choosing the ownership and mode of the directory that is
    supposed to protect bytes nothing has verified yet."""
    out = sys.stderr if out is None else out
    out.write(
        "deploy.py: refusing to stage the payload under %s: it %s, so the "
        "root-only\n  snapshot the install makes before its first "
        "`systemctl` has nowhere to go.\n" % (parent, reason))


def write_not_checked(unknowns, before="deploying", out=None):
    """The dry run's NOT CHECKED block, said once for both dry runs. Never
    silently: a check nobody could make is not a check that passed, and the
    whole contract of a dry run is that reading it is enough."""
    if not unknowns:
        return
    out = sys.stdout if out is None else out
    out.write("\n# NOT CHECKED. This dry run is running as a user who may not\n"
              "# inspect these paths, so the following were not made -- which\n"
              "# is not the same as made and passed. Re-run the dry run as\n"
              "# root to make them before %s:\n" % before)
    for check in unknowns:
        out.write("#   %s (%s): could not be checked as this user -- %s\n"
                  % (check.subject, check.name, check.reason))
    out.write("\n")


def write_unknown_refusal(unknowns, out=None, action="install"):
    """A check root itself could not make. Returns 6, to be returned on.

    Unreachable in practice -- root is not subject to the permission bits
    `unstattable_as_me()` reads -- which is why it is written down rather
    than assumed away. The preview's honest "could not check as this user"
    has no counterpart with privilege: a check that could not be made is not
    a check that passed, and proceeding here would install over exactly the
    state nobody verified.
    """
    out = sys.stderr if out is None else out
    out.write(
        "deploy.py: refusing to %s: a check could not be made even as "
        "root, and a\n  check that could not be made is not a check that "
        "passed:\n" % action)
    for check in unknowns:
        out.write("  %s (%s): %s\n" % (check.subject, check.name,
                                       check.reason))
    return 6


def preflight(args, privileged, out=None):
    """Every check `system_execute()` makes before its first `systemctl`, in
    the order it makes them -- run from ONE place, by both callers.

    `audit_dir_blockers()` makes the argument for one of these checks and it
    generalizes to all of them: a check that lives in only one of the
    preview and the install re-creates the preview describing a command the
    install then refuses, and two checks that agree today are not a
    guarantee -- one function both call is. Four of these lived in only one
    caller, and each was its own report of the same symptom: an install that
    refuses after the timer has been disabled and stopped. The last of them,
    the staging parent, is also the only one a dry run does not make, because
    `stage_payload()` does not make it either -- a dry run creates no
    snapshot, so it has no parent to judge.

    The payload's own check against its record is NOT here, because its
    subject differs by caller: `system_preview()` runs `payload_blockers()`
    on the payload directory right after this returns, and `stage_payload()`
    runs it on the snapshot it just took (ADR-0029). Checking the payload
    directory here, for the install, would be a second read of user-owned
    bytes after the one the snapshot makes (ADR-0006).

    `privileged` is a fact about the CALLER, not a mode. The install runs as
    root and can inspect everything; the preview runs as whoever reads it. A
    check whose stat this process may not make comes back `unknown`, which
    the preview REPORTS -- never as clean, and never as a blocker
    manufactured out of the reader's uid -- and which the install refuses.

    Nothing here writes to the spool. The install's one asymmetry with the
    preview is that it sets the read scope of the spool and its own files,
    and it does that in `system_execute()`, after these checks and after the
    previous units are down (#74); the preview advertises the identical list
    from the identical function. The spool is judged here as the install
    will leave it: `audit_dir_blockers()` does not refuse over a path
    `spool_mode_repairs()` lists.

    The groups come first (ADR-0025): the reader group must resolve, and
    every listed service group must be proven free of people, before the
    spool chain can be judged with their gids. On success the two answers
    are left on `args` as `spool_gid` and `spool_trusted_gids`, for the
    install's own spool writes.

    Returns `(rc, checks)`: rc 0 to proceed, 6 to refuse, with any refusal
    already written to `out` by the same writer the other caller uses --
    which is what keeps the two head lines identical rather than similar.
    """
    # Resolved at CALL time, never frozen into a default: a default argument
    # captures the `sys.stderr` that existed at import, so a caller that
    # replaces the stream -- the suite does, and so does anything that wraps
    # this -- would have its refusals written somewhere it cannot see them.
    out = sys.stderr if out is None else out
    checks = []

    def unknown_so_far():
        return [check for check in checks if check.state == CHECK_UNKNOWN]

    # 0. The arguments, before anything reads a filesystem and before
    #    anything canonicalizes them, so a value is judged as given. Not a
    #    filesystem check -- it is ADR-0005's second guarantee, that the code
    #    will not write elsewhere even when a caller inside the module asks
    #    -- but it is a thing the install refuses on before its first
    #    command, so the preview refuses on it too.
    why = not_a_default(args)
    if why:
        out.write(why)
        checks.append(Check("arguments", None, CHECK_BLOCKED, why))
        return 6, checks
    checks.append(Check("arguments", None, CHECK_OK))

    # 0b. The groups (ADR-0025), before any path is judged, because the
    #     spool chain's verdict depends on which gids are trusted. NSS and
    #     login.defs are readable by anyone on an ordinary node, so this is
    #     the SAME check in the dry run as in the install -- not an unknown
    #     -- and a listed group with a person in it refuses both the same way.
    #     Node state read at deploy, like an lstat; never on a poll.
    spool_gid, why = resolve_spool_group(DEFAULT_SPOOL_GROUP)
    if spool_gid is None:
        write_spool_group_refusal(DEFAULT_SPOOL_GROUP, why, out=out)
        checks.append(Check("spool_group", DEFAULT_SPOOL_GROUP,
                            CHECK_BLOCKED, why))
        return 6, checks
    checks.append(Check("spool_group", DEFAULT_SPOOL_GROUP, CHECK_OK))
    groups_unknown = False
    try:
        trusted_gids, refusals = resolve_trusted_groups(TRUSTED_GROUPS)
    except PermissionError as exc:
        checks.append(Check("trusted_groups", LOGIN_DEFS, CHECK_UNKNOWN,
                            "%s: %s" % (LOGIN_DEFS, exc.strerror)))
        if privileged:
            return write_unknown_refusal(unknown_so_far(), out=out), checks
        # Which gids are trusted is unknown, so the spool chain -- the one
        # chain that depends on them -- is not judged below and is reported
        # unknown instead. Judging it with root alone would refuse a tree
        # the install might accept: a blocker made out of the reader's uid.
        trusted_gids, refusals, groups_unknown = (), [], True
    if refusals:
        write_trusted_groups_refusal(refusals, out=out)
        checks.append(Check("trusted_groups", None, CHECK_BLOCKED))
        return 6, checks
    if TRUSTED_GROUPS and not groups_unknown:
        checks.append(Check("trusted_groups", None, CHECK_OK))
    args.spool_gid = spool_gid
    args.spool_trusted_gids = trusted_gids

    # 1. The eight root-write locations: a trusted chain end to end, and for
    #    the three hook FILES the leaf's type and ownership as well. Scoped
    #    to the paths this process can actually inspect, so an unprivileged
    #    preview still checks the ones it can see rather than giving up on
    #    all eight.
    inspectable = []
    for attr, _kind in PATH_KINDS:
        if attr == "spool_dir" and groups_unknown:
            checks.append(Check("paths", getattr(args, attr), CHECK_UNKNOWN,
                                "its chain depends on trusted_groups, which "
                                "could not be resolved as this user"))
            continue
        blind = unstattable_as_me(getattr(args, attr))
        if blind is None:
            inspectable.append(attr)
        else:
            checks.append(Check("paths", getattr(args, attr), CHECK_UNKNOWN,
                                "%s: %s" % blind))
    if privileged and unknown_so_far():
        return write_unknown_refusal(unknown_so_far(), out=out), checks
    if validate_root_write_paths(args, attrs=inspectable,
                                 spool_trusted_gids=trusted_gids,
                                 out=out) != 0:
        checks.append(Check("paths", None, CHECK_BLOCKED))
        return 6, checks
    checks.append(Check("paths", None, CHECK_OK))

    # 1b. The journal drop-in's leaf (ADR-0026). The grant is withdrawn
    #     (ADR-0044), but a deploy reads a drop-in an earlier one wrote for
    #     the gids it granted, then removes it, so a link there aims root's
    #     removal at its target, and a file someone else owns chooses which
    #     gids get revoked. The same leaf checks as a hook file.
    if "tmpfiles_dir" in inspectable:
        dropin = journal_dropin_path(args)
        bad = dropin_blocker(dropin, out=out)
        if bad is not None:
            checks.append(Check("journal_dropin", dropin, CHECK_BLOCKED, bad))
            return 6, checks
        checks.append(Check("journal_dropin", dropin, CHECK_OK))

    # 1c. The agent hook's drop-in (ADR-0036), on or off: the install writes
    #     it or removes one of ours, so its leaf takes the journal drop-in's
    #     checks, and with the hook on a file there that is not ours refuses.
    if "managed_settings" in inspectable:
        dropin = canonical_prefix(args.managed_settings)
        bad = agent_dropin_blocker(dropin, out=out)
        if bad is not None:
            checks.append(Check("agent_dropin", dropin, CHECK_BLOCKED, bad))
            return 6, checks
        checks.append(Check("agent_dropin", dropin, CHECK_OK))

    # 1d. The agent hook's `rg` (ADR-0036). The drop-in turns off Claude
    #     Code's bundled ripgrep for every user, so their Grep and Glob run
    #     the `rg` on PATH, and install.sh links a shim for it only where it
    #     resolves in [install].tool_search_path. Without one those tools
    #     would find nothing for anyone, so the install refuses instead.
    if AGENT_HOOK_ENABLED:
        rg, blind = agent_rg_on_tool_path(canonical_prefix(args.prefix))
        if blind is not None:
            checks.append(Check("agent_rg", TOOL_SEARCH_PATH, CHECK_UNKNOWN, blind))
            if privileged:
                return write_unknown_refusal(unknown_so_far(), out=out), checks
        elif rg is None:
            write_agent_rg_refusal(out=out)
            checks.append(Check("agent_rg", TOOL_SEARCH_PATH, CHECK_BLOCKED,
                                "rg does not resolve"))
            return 6, checks
        else:
            checks.append(Check("agent_rg", rg, CHECK_OK))

    # Canonical from here: validate_root_write_paths() rewrites each
    # attribute it was given, and canonical_prefix() is idempotent for the
    # rest, so this spelling is the one every check and message below uses.
    spool = canonical_prefix(args.spool_dir)
    prefix = canonical_prefix(args.prefix)

    # 2. The audit directory, judged as the install will leave it and
    #    without writing: audit_dir_blockers() does not refuse over a path
    #    spool_mode_repairs() lists, and system_execute() makes those
    #    repairs only after the previous timer is down (#74).
    blind = unstattable_as_me(spool)
    if blind is not None:
        checks.append(Check("spool", spool, CHECK_UNKNOWN, "%s: %s" % blind))
        if privileged:
            return write_unknown_refusal(unknown_so_far(), out=out), checks
    else:
        bad_spool = audit_dir_blockers(spool)
        if bad_spool:
            write_audit_dir_refusal(spool, bad_spool, out=out)
            checks.append(Check("spool", spool, CHECK_BLOCKED))
            return 6, checks
        checks.append(Check("spool", spool, CHECK_OK))

    # 3. The prefix: reachable by the ordinary users Layer 1 exists for...
    blind = unstattable_as_me(prefix)
    if blind is not None:
        for name in ("prefix_reach", "prefix_contents"):
            checks.append(Check(name, prefix, CHECK_UNKNOWN, "%s: %s" % blind))
        if privileged:
            return write_unknown_refusal(unknown_so_far(), out=out), checks
        return 0, checks
    blocked = untraversable_for_users(prefix)
    if blocked:
        write_unreachable_prefix_refusal(prefix, blocked, out=out)
        checks.append(Check("prefix_reach", prefix, CHECK_BLOCKED))
        return 6, checks
    checks.append(Check("prefix_reach", prefix, CHECK_OK))

    # 4. ...and not already somebody else's populated directory.
    try:
        foreign = prefix_is_foreign(prefix)
    except OSError as exc:
        checks.append(Check("prefix_contents", prefix, CHECK_UNKNOWN,
                            "%s: %s" % (prefix, exc.strerror)))
        if privileged:
            return write_unknown_refusal(unknown_so_far(), out=out), checks
        return 0, checks
    if foreign:
        write_foreign_prefix_refusal(prefix, out=out)
        checks.append(Check("prefix_contents", prefix, CHECK_BLOCKED))
        return 6, checks
    checks.append(Check("prefix_contents", prefix, CHECK_OK))

    # 5. The staging parent, LAST because that is where the install makes
    #    it: `stage_payload()` refuses on this chain between this function
    #    returning and the first `systemctl`, and it was the one
    #    pre-command refusal the preview could not reach. It keeps its own
    #    call, through the same writer -- belt and braces, the same order
    #    the spool repair argues for.
    #
    #    Skipped for a dry run, which is not a softening: `stage_payload()`
    #    returns before this check having created nothing, so a dry run
    #    refusing here would refuse to PLAN over a condition it never
    #    touches, and the plan it prints is the same either way.
    if not args.dry_run:
        blind = unstattable_as_me(STAGING_PARENT)
        if blind is not None:
            checks.append(Check("staging", STAGING_PARENT, CHECK_UNKNOWN,
                                "%s: %s" % blind))
            if privileged:
                return write_unknown_refusal(unknown_so_far(), out=out), checks
            return 0, checks
        # Missing is a BLOCKER, not an unknown: ENOENT is an answer
        # (`unstattable_as_me()` says so), and it is the errno
        # `tempfile.mkdtemp(dir=...)` would raise uncaught. Writability is
        # deliberately not asked -- root's cannot be tested without writing,
        # and the preview's own would be a blocker manufactured out of the
        # reader's uid, which is what the third state exists to avoid.
        if not os.path.isdir(STAGING_PARENT):
            why = ("is not a directory" if os.path.lexists(STAGING_PARENT)
                   else "does not exist")
            write_unusable_staging_refusal(STAGING_PARENT, why, out=out)
            checks.append(Check("staging", STAGING_PARENT, CHECK_BLOCKED, why))
            return 6, checks
        chain = untrusted_prefix_chain(STAGING_PARENT)
        if chain:
            write_untrusted_staging_refusal(STAGING_PARENT, chain, out=out)
            checks.append(Check("staging", STAGING_PARENT, CHECK_BLOCKED))
            return 6, checks
        checks.append(Check("staging", STAGING_PARENT, CHECK_OK))
    return 0, checks


def _payload_file_digest(path):
    """The sha256 of the regular file at `path`, or None when it is not one.

    Not `_sha256_file()`, which `--verify` uses: that follows a link and
    blocks opening a FIFO. O_NOFOLLOW for a link swapped in after the
    caller's lstat; O_NONBLOCK so a FIFO cannot hang the open, and the fstat
    then refuses it. Chunked for 3.9 (ADR-0015). Raises OSError.
    """
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        digest = hashlib.sha256()
        while True:
            chunk = os.read(fd, _VERIFY_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
        return digest.hexdigest()
    finally:
        os.close(fd)


def _irregular_kind(info):
    """What a non-regular lstat result is, for a refusal line."""
    if stat.S_ISLNK(info.st_mode):
        return "a symlink"
    if stat.S_ISDIR(info.st_mode):
        return "a directory"
    for predicate, name in _FILE_KINDS:
        if predicate(info.st_mode):
            return name
    return "of mode %06o" % info.st_mode


def payload_blockers(root, privileged):
    """`(blocked, unknown)` for the payload under `root`, judged against the
    `site.lock.json` beside it (ADR-0029).

    `blocked` is a list of lines, one per thing that differs -- `missing:`,
    `extra:`, `wrong type:`, `differs:`, `unreadable:`, or the record itself
    -- and any of them refuses, exit 6. `unknown` is a list of Checks for
    what this process was not PERMITTED to read; `privileged` turns each of
    those into a blocker instead, exactly as preflight() does.

    An INTEGRITY read, not configuration (ADR-0013): no value in the lock
    reaches a path, a threshold or any branch but this refusal, and the lock
    is never an identity -- it must name the `SITE_SHA256` and `__version__`
    compiled into this program, which is where identity comes from. Called
    on the payload directory by the dry run and on the root-only snapshot by
    the install, never on the payload directory by the install (ADR-0006).
    It catches a bad copy; the payload's owner can rewrite the files, the
    lock and deploy.py together, and nothing here pretends otherwise.

    Every name is lstat'ed before it is opened, so a link is reported rather
    than followed and a FIFO is reported rather than opened. Modes are not
    compared: the install sets them.
    """
    blocked, unknown = [], []

    def cannot_read(rel, exc):
        if exc.errno in (errno.EACCES, errno.EPERM) and not privileged:
            unknown.append(Check("payload", os.path.join(root, rel),
                                 CHECK_UNKNOWN, "%s: %s" % (rel, exc.strerror)))
        else:
            blocked.append("unreadable: %s (%s)" % (rel, exc.strerror))

    # 1. Each entry's type, by lstat, before anything is opened.
    fit = set()
    for rel, is_dir, _mode in PAYLOAD_SOURCES:
        try:
            info = os.lstat(os.path.join(root, rel))
        except FileNotFoundError:
            blocked.append("missing: %s" % rel)
            continue
        except OSError as exc:
            cannot_read(rel, exc)
            continue
        if is_dir and stat.S_ISDIR(info.st_mode):
            fit.add(rel)
        elif not is_dir and stat.S_ISREG(info.st_mode):
            fit.add(rel)
        else:
            blocked.append("wrong type: %s is %s, not a %s"
                           % (rel, _irregular_kind(info),
                              "directory" if is_dir else "regular file"))

    # 2. The record. Opened only once it is known to be a regular file, so
    #    read_installed_lock()'s plain open cannot block on a FIFO; probed
    #    first so a permission answer is told apart from a record that will
    #    not parse. Without it nothing below can be judged, and step 1 has
    #    already said why it is unfit.
    if "site.lock.json" not in fit:
        return blocked, unknown
    try:
        _payload_file_digest(os.path.join(root, "site.lock.json"))
    except OSError as exc:
        cannot_read("site.lock.json", exc)
        return blocked, unknown
    lock = read_installed_lock(root)
    if lock is None:
        blocked.append("site.lock.json is not a record this can read, or it "
                       "names a path outside the payload: it cannot vouch "
                       "for the payload")
        return blocked, unknown
    if lock.get("site_sha256") != SITE_SHA256:
        blocked.append("differs: site.lock.json records site_sha256 %s, and "
                       "this build was compiled from %s"
                       % (lock.get("site_sha256"), SITE_SHA256))
    if lock["files"].get("site.toml") != SITE_SHA256:
        blocked.append("differs: site.lock.json's site.toml entry is not "
                       "this build's SITE_SHA256")
    if lock.get("version") != __version__:
        blocked.append("differs: site.lock.json records version %s, and this "
                       "build is %s" % (lock.get("version"), __version__))

    # 3. Every file against its entry. site.lock.json cannot hash itself, and
    #    entries outside PAYLOAD_SOURCES -- deploy.py, which runs from here
    #    and is never installed -- are not this check's.
    expected, _not_installed = expected_from_lock(lock)

    def judge(rel, walked=False):
        try:
            digest = _payload_file_digest(os.path.join(root, rel))
        except OSError as exc:
            cannot_read(rel, exc)
            return
        if digest is None:
            blocked.append("wrong type: %s is not a regular file" % rel)
        elif rel not in expected:
            blocked.append(("extra: %s (no site.lock.json entry, and `cp -a` "
                            "would install it)" if walked else
                            "unrecorded: %s (no site.lock.json entry)") % rel)
        elif digest != expected[rel]:
            blocked.append("differs: %s does not hash to its site.lock.json "
                           "entry" % rel)

    for rel, is_dir, _mode in PAYLOAD_SOURCES:
        if is_dir or rel == "site.lock.json" or rel not in fit:
            continue
        judge(rel)

    # 4. The directory entries, walked by lstat on every name: `cp -a`
    #    copies whatever is there, so an extra file is installed, and a link
    #    or a FIFO is installed as one.
    seen, unwalked = set(), []
    for rel, is_dir, _mode in PAYLOAD_SOURCES:
        if not is_dir or rel not in fit:
            if is_dir:
                unwalked.append(rel)
            continue
        pending = [rel]
        while pending:
            here = pending.pop()
            try:
                names = sorted(os.listdir(os.path.join(root, here)))
            except OSError as exc:
                cannot_read(here, exc)
                unwalked.append(here)
                continue
            for name in names:
                child = here + "/" + name
                try:
                    info = os.lstat(os.path.join(root, child))
                except OSError as exc:
                    cannot_read(child, exc)
                    unwalked.append(child)
                    continue
                if stat.S_ISDIR(info.st_mode):
                    pending.append(child)
                elif stat.S_ISREG(info.st_mode):
                    seen.add(child)
                    judge(child, walked=True)
                else:
                    # Not followed, so whatever the record lists below it
                    # is accounted for by this line rather than listed as
                    # missing one entry at a time.
                    blocked.append("wrong type: %s is %s"
                                   % (child, _irregular_kind(info)))
                    seen.add(child)
                    unwalked.append(child)
    for rel in sorted(expected):
        if rel in seen or not any(rel.startswith(d + "/")
                                  for d, is_dir, _m in PAYLOAD_SOURCES
                                  if is_dir):
            continue
        if any(rel == u or rel.startswith(u + "/") for u in unwalked):
            continue
        blocked.append("missing: %s" % rel)
    return blocked, unknown


def write_payload_refusal(root, blocked, snapshot=None, out=None):
    """Said once, so the dry run and the install say it the same way. The
    install names its snapshot too, since that is what it judged and the
    snapshot is removed at exit."""
    out = sys.stderr if out is None else out
    out.write("deploy.py: refusing the payload at %s: it does not match its "
              "own site.lock.json\n  (ADR-0029). A copy that was interrupted "
              "or truncated looks like this.\n" % root)
    if snapshot is not None:
        out.write("  Judged on the root-only snapshot of it, %s:\n" % snapshot)
    for line in blocked[:20]:
        out.write("  %s\n" % line)
    if len(blocked) > 20:
        out.write("  ... and %d more\n" % (len(blocked) - 20))
    out.write("  Copy the payload again from the build, preserving it whole "
              "(`tar -p`, not a\n  partial `scp`), and re-run. Nothing has "
              "been touched.\n")


def stage_payload(env=None, dry_run=False):
    """Snapshot the payload into a root-only directory and return its path.

    The destination is root-owned from creation and verified, but that
    authenticates the destination's METADATA, not the bytes that arrived --
    and the payload directory's owner can rewrite a source file after the
    operator started deploy.py and have the new bytes copied and then
    executed as root. Same late-read problem uninstall_helper() closes on
    the teardown side.

    Reading everything ONCE, as early as anything is read, narrows the
    window to the interval between Python loading deploy.py and this
    function FINISHING. Not microseconds, and not atomic: this spawns
    subprocesses per source and the directory copies are recursive walks,
    so an entry not yet reached can be rewritten while an earlier one is
    being read. What it buys is collapsing that window from the length of a
    `systemctl stop` down to one small copy, and making the executed bytes
    the copied bytes.

    Requiring a root-owned SOURCE tree to remove the window entirely was
    considered and REJECTED (ADR-0006): the payload is unpacked by a
    sysadmin into a folder that account owns, and the installation places
    the components under root control. The residual window is the same
    exposure the operator already accepts -- deploy.py's own bytes come out
    of the same user-owned directory, read by the same root process, one
    moment earlier. Do not re-open this as a hardening patch.

    0700 and owned by root, since it holds bytes not yet verified -- until
    `payload_blockers()` has judged the SNAPSHOT against its own record,
    which happens here, after the copies and before the caller's first
    `systemctl` (ADR-0029). Any difference, including a source the copy
    could not find, is exit 6 with nothing touched. A file entry that is not
    a regular file is refused before the snapshot is created, by lstat,
    since `install` would block opening a FIFO there. The snapshot is what is
    hashed, never the payload directory: that would be a second, later read
    of user-owned bytes.
    """
    if dry_run:
        # A dry run must not create anything, so it has no snapshot and no
        # leaf: `mkdtemp` picks that, and picking it here would either create
        # the directory or invent a name the install will not use. What it
        # returns instead is the PLANNED path -- the compiled parent, the
        # real prefix, and the leaf as the pattern it is.
        #
        # Returning REPO here instead was the older answer, and it was wrong
        # in the one way that matters: the caller reads this to build the
        # copy commands it prints, so every one of them named the payload
        # directory while the install copies from the snapshot. The preview
        # became a second account of the install rather than the install's
        # own plan, and an operator is told to check it before deploying.
        return os.path.join(STAGING_PARENT, STAGING_PREFIX + "XXXXXXXX")
    # preflight() has already refused on this, through this same writer, so
    # in the install's own sequence this is the second look. Kept: the check
    # belongs where the root-only directory is created, and a guard held
    # only somewhere else is a guard that moves the next time the call order
    # does.
    chain = untrusted_prefix_chain(STAGING_PARENT)
    if chain:
        write_untrusted_staging_refusal(STAGING_PARENT, chain)
        raise SystemExit(6)
    # Each FILE entry's type, by lstat, before anything is created or copied
    # (issue #108). `install` opens its source, so a FIFO there blocks the
    # copy until something writes to it, and the snapshot check below never
    # runs; a symlink there is followed and its target's bytes copied. Both
    # are refused with the dry run's own line. A metadata read, not a second
    # read of the bytes, so ADR-0006's "read once" is untouched. Directory
    # entries need no such look: `cp -a` recreates a FIFO, a link or a
    # device inside them as one, without opening it, and the snapshot check
    # names it. An entry lstat cannot read -- missing, or behind a directory
    # it cannot search -- is left to that check too: the copy fails on the
    # same path.
    irregular = []
    for relative, is_dir, _mode in PAYLOAD_SOURCES:
        if is_dir:
            continue
        try:
            info = os.lstat(os.path.join(REPO, relative))
        except OSError:
            continue
        if not stat.S_ISREG(info.st_mode):
            irregular.append("wrong type: %s is %s, not a regular file"
                             % (relative, _irregular_kind(info)))
    if irregular:
        write_payload_refusal(REPO, irregular)
        raise SystemExit(6)
    staging = tempfile.mkdtemp(prefix=STAGING_PREFIX, dir=STAGING_PARENT)
    os.chmod(staging, 0o700)
    # atexit rather than a try/finally around the rest of system_execute():
    # every refusal there returns rather than raising, so a finally would
    # have to wrap the whole function, and this leaves the 0700 root-owned
    # snapshot cleaned up on every ordinary exit including SystemExit. A
    # kill -9 leaves it behind under STAGING_PARENT -- litter rather than a
    # disclosure: 0700 and root-owned, so nothing else can traverse it.
    atexit.register(shutil.rmtree, staging, True)
    # GENERATED into the snapshot, not copied out of REPO: the marker's
    # content is this build's version, and staging it here keeps the install
    # a flat sequence of `install` commands with no side-writes of its own
    # -- which is also what makes the whole sequence visible to --dry-run
    # and to the tests, both of which observe run().
    with open(os.path.join(staging, PAYLOAD_MARKER), "w") as fh:
        fh.write("%s\n" % __version__)
    for relative, is_dir, _mode in PAYLOAD_SOURCES:
        source = os.path.join(REPO, relative)
        target = os.path.join(staging, relative)
        run(["install", "-d", "-m", "0700", os.path.dirname(target)],
            dry_run=dry_run, env=env)
        # check=False, and the failure relayed rather than raised: a source
        # the copy cannot find is a payload that does not match its record,
        # and the check below says so with the exit the dry run predicted
        # (6), where raising here would pass the copy's own status through.
        if is_dir:
            copy = ["cp", "-a", "--no-preserve=ownership", source, target]
        else:
            copy = ["install", "-m", "0600", source, target]
        copied = run(copy, check=False, dry_run=dry_run, env=env)
        if copied.returncode != 0:
            sys.stderr.write("failed: %s\n" % " ".join(shlex.quote(c)
                                                       for c in copy))
            if copied.stderr:
                sys.stderr.write(copied.stderr.rstrip("\n") + "\n")
    # The snapshot against its own record, as root: a check root could not
    # make is a refusal like any other here.
    blocked, _unknown = payload_blockers(staging, privileged=True)
    if blocked:
        write_payload_refusal(REPO, blocked, snapshot=staging)
        raise SystemExit(6)
    return staging


def uninstall_helper(prefix):
    """(path, None) for a helper safe to run as root, or (None, reason).

    The teardown runs the DEPLOYED copy of install.sh, which the install made
    root-owned and verified, and refuses rather than falling back to the
    payload directory -- a fallback is the very path being closed:
    deploy.py's bytes are fixed once Python has loaded it, while install.sh
    would be opened later and sources wrapped_names.sh later still, so the
    directory's owner can replace either in between. Both files are checked,
    because install.sh sources wrapped_names.sh into its own shell.
    """
    directory = os.path.join(prefix, "shim")
    helper = os.path.join(directory, "install.sh")
    for path in (helper, os.path.join(directory, "wrapped_names.sh")):
        bad = irregular_target(path)
        if bad is not None:
            return (None, "%s %s" % (path, bad))
        if not os.path.exists(path):
            return (None, "%s does not exist" % path)
        offenders = unowned_by(path)
        if offenders:
            return (None, "%s: %s" % (offenders[0].path,
                                      offenders[0].reason))
    chain = untrusted_prefix_chain(directory)
    if chain:
        return (None, "%s: %s" % chain[0])
    return (helper, None)


def installed_config_refusal(prefix):
    """(None, digest) when `<prefix>/site.toml` is the configuration this
    build was compiled from, else (reason, digest-or-None).

    The file is hashed, never parsed: nothing in it reaches a path, a
    threshold or a branch other than this one refusal (ADR-0027). Each way it
    can fail to vouch for the install refuses, because an install that cannot
    show its configuration cannot be shown to be the one this payload would
    undo. The installed file is 0644 under a 0755 prefix, so none of this
    needs root, and the uninstall's dry run makes it as whoever runs it.

    The third outcome is a raised PermissionError: this process was not
    PERMITTED to look (EACCES or EPERM, on the way to the file or opening
    it). That is not an answer about the install, so it is not returned as
    one. The caller decides: the unprivileged dry run reports it as not
    checked, and a privileged caller refuses on it as on any other reason.
    """
    path = os.path.join(prefix, "site.toml")
    blind = unstattable_as_me(path)
    if blind is not None:
        raise PermissionError(errno.EACCES, blind[1], blind[0])
    bad = irregular_target(path)
    if bad is not None:
        return ("%s %s" % (path, bad), None)
    if not os.path.exists(path):
        return ("%s does not exist: the install did not finish, or the "
                "file was removed" % path, None)
    offenders = unowned_by(path)
    if offenders:
        return ("%s: %s" % (offenders[0].path, offenders[0].reason), None)
    try:
        # O_NOFOLLOW for a link swapped in after the lstat; O_NONBLOCK so a
        # FIFO swapped in cannot hang the open, and the fstat refuses it.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except PermissionError:
        raise
    except OSError as err:
        return ("%s cannot be read (%s)" % (path, err.strerror), None)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return ("%s is not a regular file" % path, None)
        digest = hashlib.sha256()
        while True:
            chunk = os.read(fd, _VERIFY_CHUNK)
            if not chunk:
                break
            digest.update(chunk)
    except PermissionError:
        raise
    except OSError as err:
        # Never a match: an unreadable file vouches for nothing.
        return ("%s cannot be read (%s)" % (path, err.strerror), None)
    finally:
        os.close(fd)
    installed = digest.hexdigest()
    if installed != SITE_SHA256:
        return ("its site.toml is not the configuration this payload was "
                "built from", installed)
    return (None, installed)


def write_installed_config_refusal(prefix, reason, installed, out=None):
    """Said once, so the message names every digest there is -- the
    installed one only when there is one -- and the recovery that fits: a
    rebuild when there is an installed digest to rebuild, and a re-install
    when there is none, since no build can match a file that is
    not there or cannot be read."""
    out = sys.stderr if out is None else out
    out.write("deploy.py: refusing to uninstall prefix=%s: %s.\n"
              % (prefix, reason))
    if installed is not None:
        out.write("  installed site.toml  sha256 %s\n" % installed)
    out.write("  this payload's       sha256 %s\n" % SITE_SHA256)
    out.write(
        "  A payload tears down the unit_dir, journal drop-in and hook files\n"
        "  compiled into it, which are the install's only when it was built\n"
        "  from the same configuration. Nothing has been touched.\n")
    if installed is None:
        out.write(
            "  With no installed configuration to vouch for the install, no\n"
            "  build can match it. Re-run the install from the payload that\n"
            "  wrote this prefix, or from a build of the site's reviewed\n"
            "  configuration: the install rewrites site.toml and is never\n"
            "  refused. Then uninstall from that same payload.\n")
    else:
        out.write(
            "  Uninstall with a build of the installed configuration instead:\n"
            "  `walk-blocker provenance --sha256 <installed> --repo SITE_REPO`\n"
            "  names the reviewed commit to rebuild, or build from a copy of\n"
            "  %s, whose digest matches by construction.\n"
            % os.path.join(prefix, "site.toml"))
    out.write("  See docs/operating.md section 14.\n")


def irregular_target(path):
    """Why `path` is unfit to be rewritten in place, or None if it is fit.

    lstat, not stat: the point is to catch the link itself, including a
    dangling one, which `os.path.isfile` reports as absent and a later
    `open(..., "w")` would happily create as a regular file at the link's
    target instead of at `path`.
    """
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return None  # Does not exist yet; it will be created as a regular file.
    except OSError as err:
        return "cannot be examined (%s)" % err.strerror
    if stat.S_ISLNK(info.st_mode):
        return "is a symlink"
    if not stat.S_ISREG(info.st_mode):
        return "is not a regular file"
    # NOT ownership: that goes through unowned_by() at the call site, which
    # is the seam the tests move. Keeping this type-only also keeps it usable
    # on a path that legitimately is not root-owned yet.
    return None


def write_unit(path, text):
    """Create or replace a unit file as 0644, refusing to follow a symlink.

    A plain `open(path, "w")` creates with 0666 & ~umask, so under a root
    shell with `umask 000` the unit systemd executes as root is one any user
    could edit. `fchmod` as well as the `os.open` mode, because O_CREAT's
    mode is ignored when the file already exists. And O_NOFOLLOW, so a unit
    pre-created as a symlink in a writable unit directory is an error rather
    than a silent truncation of whatever it points at.
    """
    # In place, not a fresh inode plus rename. O_TRUNC does not revoke a
    # write descriptor another user already holds -- but holding one needs
    # this directory to have been writable, which untrusted_prefix_chain()
    # refuses. Narrow enough not to buy a temp-file dance; recorded as
    # PARTIAL rather than silently over-built.
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o644), "w") as handle:
        os.fchmod(handle.fileno(), 0o644)
        # Owner as well as mode. fchmod alone leaves an EXISTING unit file
        # with whatever owner it had, and an ordinary owner can chmod their
        # own 0644 file afterwards and edit a service systemd runs as root.
        #
        # EPERM is tolerated only for a non-root caller, which in practice
        # means a test: system_execute() refuses to run without root, and a
        # root process that cannot chown its own new file has a real problem
        # worth raising.
        try:
            os.fchown(handle.fileno(), 0, 0)
        except PermissionError:
            if os.geteuid() == 0:
                raise
        handle.write(text)


# --------------------------------------------------------------------------
# the agent hook's managed-settings drop-in (ADR-0036)
# --------------------------------------------------------------------------

AGENT_DROPIN_WHAT = "the agent hook's managed-settings drop-in"


def render_agent_dropin(prefix):
    """The managed-settings drop-in that force-enables the plugin installed
    at `<prefix>/agent`. ONE function for the preview and the install.

    Three Claude Code settings keys, verified against Claude Code 2.1.312
    and re-read in 2.1.316, which merges every `*.json` in
    `/etc/claude-code/managed-settings.d/` over the managed settings file on
    Linux:

    * `extraKnownMarketplaces`: `agent/` as a marketplace of source
      `directory`, whose `path` must hold `.claude-plugin/marketplace.json`;
    * `enabledPlugins`: the plugin from that marketplace, on;
    * `env`: `USE_BUILTIN_RIPGREP=0`, so the Grep and Glob tools resolve `rg`
      through PATH, which on the node reaches the shim. The variable is
      undocumented, read from the Claude Code binary (ADR-0036).

    JSON has no comment, so the drop-in is recognized as this installer's by
    its marketplace entry (`agent_dropin_is_ours`).
    """
    settings = {
        "extraKnownMarketplaces": {
            AGENT_MARKETPLACE: {"source": {"source": "directory",
                                           "path": os.path.join(prefix, AGENT_DIR)}},
        },
        "enabledPlugins": {AGENT_PLUGIN_KEY: True},
        "env": {"USE_BUILTIN_RIPGREP": "0"},
    }
    return json.dumps(settings, indent=2, sort_keys=True) + "\n"


def agent_dropin_is_ours(path):
    """Whether the file at `path` is a drop-in this installer wrote: a JSON
    object naming our marketplace. False for an absent file. A read of node
    state, like dropin_gids(), never configuration: its one consequence is
    whether the file is replaced or removed, and preflight() has already
    refused a link or a foreign owner here."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return False
    with os.fdopen(fd, encoding="utf-8", errors="replace") as handle:
        try:
            data = json.loads(handle.read())
        except ValueError:
            return False
    if not isinstance(data, dict):
        return False
    known = data.get("extraKnownMarketplaces")
    return isinstance(known, dict) and AGENT_MARKETPLACE in known


def agent_dropin_blocker(path, out=None):
    """dropin_blocker() for the agent drop-in, and one refusal of its own:
    with the hook on, a file there that is not ours would be overwritten,
    and it is somebody else's managed settings. With the hook off nothing is
    written, and such a file is left alone (agent_step)."""
    bad = dropin_blocker(path, out=out, what=AGENT_DROPIN_WHAT)
    if bad is None and AGENT_HOOK_ENABLED and os.path.lexists(path) \
            and not agent_dropin_is_ours(path):
        bad = "it is not a drop-in walk-blocker wrote, and it would be overwritten"
        (sys.stderr if out is None else out).write(
            "deploy.py: refusing %s %s: %s.\n  Move it, or name another path "
            "in [agent_hook].managed_settings.\n" % (AGENT_DROPIN_WHAT, path, bad))
    return bad


def agent_rg_on_tool_path(prefix):
    """(path, None) for the `rg` the shim would wrap, found as install.sh
    finds a tool: the first non-directory of that name with an execute bit
    in [install].tool_search_path, skipping the shim's own `<prefix>/bin`.
    (None, None) when there is none, and (None, reason) when a candidate
    could not be checked as this user."""
    shim_bin = os.path.join(prefix, "bin")
    for directory in TOOL_SEARCH_PATH.split(":"):
        if not directory or directory == shim_bin:
            continue
        candidate = os.path.join(directory, "rg")
        try:
            info = os.stat(candidate)
        except PermissionError as exc:
            return None, "%s: %s" % (candidate, exc.strerror)
        except OSError:
            continue
        if not stat.S_ISDIR(info.st_mode) and info.st_mode & 0o111:
            return candidate, None
    return None, None


def write_agent_rg_refusal(out=None):
    """The hook is on, and the node has no `rg` for the shim to wrap."""
    out = sys.stderr if out is None else out
    out.write(
        "deploy.py: refusing [agent_hook].enabled: rg does not resolve in "
        "[install].tool_search_path\n  (%s).\n  The managed-settings drop-in "
        "sets USE_BUILTIN_RIPGREP=0, so every user's Claude\n  Code Grep and "
        "Glob tools run the rg on PATH, and the shim wraps one only where\n"
        "  it resolves there: without it they would find nothing. Install "
        "ripgrep, or\n  turn [agent_hook].enabled off (ADR-0036).\n"
        % TOOL_SEARCH_PATH)


def agent_step(args, env=None):
    """Write the drop-in when the hook is on; remove one of ours when it is
    off. A file there that is not ours is never removed."""
    path = canonical_prefix(args.managed_settings)
    if AGENT_HOOK_ENABLED:
        if args.dry_run:
            print("would write: %s" % path)
            return
        parent = os.path.dirname(path)
        created = not os.path.isdir(parent)
        previous_umask = os.umask(0o022)
        try:
            os.makedirs(parent, exist_ok=True)
        finally:
            os.umask(previous_umask)
        if created:
            os.chmod(parent, 0o755)
        write_unit(path, render_agent_dropin(canonical_prefix(args.prefix)))
    elif agent_dropin_is_ours(path):
        run(["rm", "-f", path], dry_run=args.dry_run, env=env)


# --------------------------------------------------------------------------
# the withdrawn journal grant (ADR-0026, ADR-0044), and the ACL reader the
# spool's report uses
# --------------------------------------------------------------------------

# The on-disk POSIX ACL layout (linux/posix_acl_xattr.h): a u32 version, then
# (u16 tag, u16 perm, u32 id) entries. Read here rather than via getfacl so
# the check forks nothing and resolves no names.
_ACL_ACCESS = "system.posix_acl_access"
_ACL_DEFAULT = "system.posix_acl_default"
_ACL_XATTR_VERSION = 2
_ACL_USER = 0x02
_ACL_GROUP_OBJ = 0x04
_ACL_GROUP = 0x08
_ACL_MASK = 0x10
_ACL_READ = 4
_ACL_WRITE = 2
_ACL_EXECUTE = 1
_DROPIN_GID = re.compile(r"group:([0-9]+):")


def journal_dropin_path(args):
    return os.path.join(canonical_prefix(args.tmpfiles_dir), JOURNAL_DROPIN)


def dropin_blocker(path, out=None, what="the journal drop-in"):
    """Why the drop-in at `path` is unfit to read and rewrite, written to
    `out`, or None. The hook-file leaf checks: not a link, not irregular,
    root's if it exists. `what` names it in the refusal; the agent hook's
    managed-settings drop-in takes the same checks (ADR-0036)."""
    bad = irregular_target(path)
    if bad is None and os.path.lexists(path):
        offenders = unowned_by(path)
        if offenders:
            bad = offenders[0].reason
    if bad is not None:
        (sys.stderr if out is None else out).write(
            "deploy.py: refusing %s %s: %s.\n" % (what, path, bad))
    return bad


def dropin_gids(path):
    """The gids an existing drop-in grants; empty when there is none.
    preflight() has already refused a link or a foreign owner here, and the
    open does not follow one regardless."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return set()
    with os.fdopen(fd, encoding="utf-8", errors="replace") as handle:
        return {int(g) for g in _DROPIN_GID.findall(handle.read())}


class AclUnreadable(ValueError):
    """An ACL xattr is present but is not the layout this reader knows. A
    caller deciding trust refuses on it; a caller reporting names it."""


def _acl_entries(path, name):
    """([(tag, perm, id), ...], mask perm or None) from one ACL xattr, or
    None when the path carries no such xattr.

    Raises AclUnreadable on a header or length this reader does not know,
    rather than guessing at entries it cannot parse."""
    try:
        raw = os.getxattr(path, name, follow_symlinks=False)
    except OSError as exc:
        if exc.errno in (errno.ENODATA, errno.ENOTSUP):
            return None
        raise
    if (len(raw) < 4 or (len(raw) - 4) % 8
            or struct.unpack("<I", raw[:4])[0] != _ACL_XATTR_VERSION):
        raise AclUnreadable("%s on %s is not a POSIX ACL this reader knows"
                            % (name, path))
    entries = list(struct.iter_unpack("<HHI", raw[4:]))
    mask = None
    for tag, bits, _ident in entries:
        if tag == _ACL_MASK:
            mask = bits
    return entries, mask


# --------------------------------------------------------------------------
# who else reads the spool (ADR-0025)
# --------------------------------------------------------------------------

SEARCH_YES = "yes"
SEARCH_NO = "no"
# The conditions _spool_search() answers with when membership decides, each
# worded for the report line that follows "can read N file(s) in the spool".
IF_A_GROUP_SEARCHES = "only if a group it is in can search the spool"
UNLESS_ONLY_DENYING_GROUPS = ("unless it is in a group named on the spool "
                              "and in none that can search it")
BUT_A_DENIED_MEMBER = ("for every member but one whose own entry on the "
                       "spool denies it search")
IF_ANOTHER_WAY = "only for a member that can search the spool another way"


def _spool_search(info, got, kind, ident):
    """Whether `kind` `ident` can search the spool directory: SEARCH_YES,
    SEARCH_NO, or, when it turns on group membership, the condition it turns
    on (IF_A_GROUP_SEARCHES and the rest above).

    `info` is the directory's lstat, `got` its access ACL as _acl_entries()
    returns it, or None for mode bits alone. POSIX ACL evaluation: the owner
    entry, then a named user entry, decide outright; otherwise every
    group-class entry the process matches is tried and one with search is
    enough; a match with none denies; only no match falls to `other`. The
    mask caps every named entry and the owning group. A named entry for the
    owning group's own gid is a second group-class entry for the same
    members, so either one with search is enough.

    Membership is never resolved. NSS answers it only partly, and a wrong
    "no" would hide a reader who can read; the condition is the answer
    instead, and the caller reports it said (issue #143). SEARCH_NO is
    returned only where no membership changes it.
    """
    mode = info.st_mode
    owner_x = bool(mode & 0o100)
    other_x = bool(mode & 0o001)
    users, groups = {}, {}
    if got is None:
        groups[info.st_gid] = bool(mode & 0o010)
    else:
        entries, mask = got
        for tag, bits, entry_id in entries:
            effective = bits if mask is None else bits & mask
            search = bool(effective & _ACL_EXECUTE)
            if tag == _ACL_USER:
                users[entry_id] = search
            elif tag == _ACL_GROUP:
                groups[entry_id] = groups.get(entry_id, False) or search
            elif tag == _ACL_GROUP_OBJ:
                groups[info.st_gid] = groups.get(info.st_gid, False) or search
    if kind == "user":
        if ident == 0:
            return SEARCH_YES
        if ident == info.st_uid:
            return SEARCH_YES if owner_x else SEARCH_NO
        if ident in users:
            return SEARCH_YES if users[ident] else SEARCH_NO
        # Group class, then other: which applies is membership.
        if all(groups.values()) and other_x:
            return SEARCH_YES
        if not any(groups.values()) and not other_x:
            return SEARCH_NO
        return UNLESS_ONLY_DENYING_GROUPS if other_x else IF_A_GROUP_SEARCHES
    # A named group: any member that is not the owner and has no named user
    # entry is in the group class, so its entry decides for that member --
    # unless the member also matches another group-class entry, or is
    # itself a named user, whose own entry decides first. Membership again.
    if groups.get(ident):
        return SEARCH_YES if all(users.values()) else BUT_A_DENIED_MEMBER
    if (ident not in groups and other_x and all(groups.values())
            and all(users.values())):
        return SEARCH_YES
    others = [x for g, x in groups.items() if g != ident] + list(users.values())
    if any(others) or (ident not in groups and other_x):
        return IF_ANOTHER_WAY
    return SEARCH_NO


def spool_read_grants(spool, spool_gid):
    """(grants, unread, conditional) for the named ACL entries that let an
    account outside `spool_gid` read the spool or an installer-owned file in
    it.

    grants: [(path, "access"|"default", "user"|"group", id)]. An access
    entry counts after the mask, which is what the kernel grants; a default
    entry counts as stored, since it is what a new file inherits before any
    mode caps it. The spool group's own named entry is not an extra reader.

    A named read entry on a file reaches nothing on its own: the spool has no
    `other` search bit, so path resolution stops at the directory (issue
    #143). A file entry counts only where the same principal can search the
    spool (_spool_search()). Where it plainly cannot, the entry is no reader
    and is left out. Where it turns on group membership, it goes in
    conditional instead: [(path, "user"|"group", id, condition)], said with
    that condition rather than as a grant or as nothing. The inherited route
    -- a parent's default ACL landing on the spool and on its files alike --
    gives the spool the search entry too, and reads as a grant as before.

    unread: [(path, why)] for a path whose ACL this process could not read --
    as an ordinary user, the files behind a 02750 spool. Said, not skipped:
    an unread path is not a path with no grant. When the spool's own access
    ACL is unread, a file entry is taken as a grant: nothing here can say
    the principal cannot search.

    Reported, never stripped. The mode bits are this installer's to assert;
    a named entry is somebody's decision (ADR-0012), usually inherited from
    a parent's default ACL, and who else reads the trail is the site's call.
    """
    grants, unread, conditional = [], [], []
    spool_info = spool_acl = None
    paths = [(spool, (("access", _ACL_ACCESS), ("default", _ACL_DEFAULT)))]
    paths += [(f, (("access", _ACL_ACCESS),))
              for f in installer_owned_spool_files(spool)]
    for path, names in paths:
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            continue
        except OSError as exc:
            unread.append((path, exc.strerror))
            continue
        if stat.S_ISLNK(info.st_mode):
            continue
        for which, name in names:
            try:
                got = _acl_entries(path, name)
            except (OSError, AclUnreadable) as exc:
                unread.append((path, getattr(exc, "strerror", None) or str(exc)))
                break
            if path == spool and which == "access":
                spool_info, spool_acl = info, got
            if got is None:
                continue
            entries, mask = got
            for tag, bits, ident in entries:
                if tag == _ACL_USER:
                    kind = "user"
                elif tag == _ACL_GROUP and ident != spool_gid:
                    kind = "group"
                else:
                    continue
                if which == "access" and mask is not None:
                    bits &= mask
                if not bits & _ACL_READ:
                    continue
                search = SEARCH_YES
                if path != spool and spool_info is not None:
                    search = _spool_search(spool_info, spool_acl, kind, ident)
                if search == SEARCH_YES:
                    grants.append((path, which, kind, ident))
                elif search != SEARCH_NO:
                    conditional.append((path, kind, ident, search))
    return grants, unread, conditional


def _account_name(kind, ident):
    try:
        if kind == "user":
            return pwd.getpwuid(ident).pw_name
        return grp.getgrgid(ident).gr_name
    except KeyError:
        return "%s %d" % ("uid" if kind == "user" else "gid", ident)


def spool_gid_or_none(spool):
    """The spool's own group, which is the one its named entries are
    compared against; the compiled group's gid when the spool is absent."""
    try:
        return os.lstat(spool).st_gid
    except OSError:
        return resolve_spool_group(DEFAULT_SPOOL_GROUP)[0]


def spool_read_grant_lines(spool, spool_gid):
    """One line per extra reader and per unread path, for the preview, the
    install's closing text and --verify. Empty when the mode bits are the
    whole story."""
    grants, unread, conditional = spool_read_grants(spool, spool_gid)
    readers = collections.OrderedDict()
    for path, which, kind, ident in grants:
        readers.setdefault((kind, ident), []).append((path, which))
    lines = []
    for (kind, ident), where in readers.items():
        on_dir = sorted({w for p, w in where if p == spool})
        files = len({p for p, w in where if p != spool})
        parts = []
        if on_dir:
            parts.append("the spool (%s ACL)" % " and ".join(on_dir))
        if files:
            parts.append("%d file(s) in it" % files)
        lines.append("%s %s can read %s"
                     % (kind, _account_name(kind, ident), ", ".join(parts)))
    maybe = collections.OrderedDict()
    for path, kind, ident, condition in conditional:
        maybe.setdefault((kind, ident, condition), set()).add(path)
    for (kind, ident, condition), files in maybe.items():
        lines.append("%s %s can read %d file(s) in the spool %s"
                     % (kind, _account_name(kind, ident), len(files),
                        condition))
    for path, why in unread:
        lines.append("could not read the ACL on %s: %s" % (path, why))
    return lines


def journal_revoke_command(gids, root):
    """setfacl, physical walk: a link under the journal is not followed out
    of it by a root-run recursive change."""
    spec = ",".join("group:%d,default:group:%d" % (g, g) for g in sorted(gids))
    return ["setfacl", "-R", "-P", "-x", spec, root]


def journal_step(args, env=None):
    """Take back the journal grant a payload built before ADR-0044 made.
    Returns 0; a failed command ends the run through run()'s SystemExit.

    Runs on every install. The drop-in records which gids it granted, so
    those are what get revoked, whatever today's spool group is: a node that
    had the grant loses it at the upgrade (ADR-0044). The drop-in is removed
    after the revokes, so a failed one is retried by the next install. With
    no gid recorded there is nothing to take back and nothing runs. The
    revoke removes every ACL entry for a recorded gid, whoever set it; an
    entry for any other gid, set by hand, is neither checked nor removed
    (ADR-0026).
    """
    dropin = journal_dropin_path(args)
    granted = dropin_gids(dropin)
    if not granted:
        return 0
    for root in JOURNAL_ROOTS:
        if os.path.isdir(root) and not os.path.islink(root):
            run(journal_revoke_command(granted, root),
                dry_run=args.dry_run, env=env)
    # Last: run() raised above on a failed revoke, so the drop-in, the only
    # record of these gids, survives for the next install to retry.
    run(["rm", "-f", dropin], dry_run=args.dry_run, env=env)
    return 0


def _units_are_down(env):
    """0, or 7 with the reason written, when any unit may still fire: the
    reaper's pair, or the journal copy's, which runs journal_copy.py out of
    the same prefix as root (ADR-0044).

    Both `systemctl disable --now` and `stop` run with check=False because a
    first install has nothing to stop, so their status cannot distinguish
    that from a real failure. Nor can `is-active --quiet`'s exit code: a bus
    error is also non-zero, which would read as "inactive" and replace the
    payload under a live timer. The state WORD is read instead, and anything
    unrecognized aborts -- indeterminate is not inactive.

    Inactive is not disabled. A partial `disable --now` failure leaves the
    unit stopped with its enablement symlink intact -- armed again at the
    next boot, over whatever this run leaves behind -- while both is-active
    probes read `inactive`. `show --property=UnitFileState --value` rather
    than `is-enabled`: on some systemd versions `is-enabled` for a unit with
    no file prints nothing to stdout and puts the error on stderr, which
    read as "undetermined" on the ordinary first-install case. `show
    --value` always exits 0 and reports "" for a unit with no file, beside
    the same state words for one that exists. The returncode is judged
    first regardless: a broken bus connection ALSO produces empty stdout,
    and that is not the same fact as "no unit file".
    """
    for unit in (TIMER_UNIT, SERVICE_UNIT, COPY_TIMER_UNIT, COPY_SERVICE_UNIT):
        probe = run(["systemctl", "is-active", unit], check=False, env=env)
        state = (probe.stdout or "").strip()
        if state in ("inactive", "failed", "unknown", "not-found"):
            continue
        sys.stderr.write(
            "deploy.py: cannot confirm %s is inactive (systemctl said %r); "
            "refusing to touch the payload underneath it.\n"
            % (unit, state or "<nothing>"))
        sys.stderr.write(
            "  Stop and disable it by hand and re-run. It runs code from\n"
            "  the prefix as root, over whatever is on disk.\n")
        return 7
    for timer in (TIMER_UNIT, COPY_TIMER_UNIT):
        enabled = run(["systemctl", "show", timer,
                       "--property=UnitFileState", "--value"],
                      check=False, env=env)
        state = (enabled.stdout or "").strip()
        if enabled.returncode != 0 or state not in ("", "disabled", "static",
                                                    "masked"):
            sys.stderr.write(
                "deploy.py: %s is stopped but still %s; refusing to touch "
                "the payload it is armed to run.\n"
                % (timer, state or "in an undetermined enablement state"))
            sys.stderr.write(
                "  `systemctl disable --now %s` by hand and re-run. A\n"
                "  stopped-but-enabled timer restarts at the next boot.\n"
                % timer)
            return 7
    return 0


def _remove_installed_entries(args, env):
    """Take back what this run copied: every INSTALLED_ENTRIES path under
    the prefix, and nothing else -- the same bound the recursive mutations
    keep. True when every removal succeeded.

    `check=False`, so one failed removal does not stop the rest of a refusal
    half-way; `rm -rf` of an entry the failed step never reached exits 0, so
    a non-zero status is a removal that did not happen. Each one is named
    here and the caller is told, so a refusal does not claim a removal it
    did not make (issue #221). The caller's exit status is unchanged."""
    removed = True
    for entry in INSTALLED_ENTRIES:
        target = os.path.join(args.prefix, entry)
        result = run(["rm", "-rf", target],
                     check=False, dry_run=args.dry_run, env=env)
        if result.returncode != 0:
            removed = False
            sys.stderr.write(
                "deploy.py: could not remove %s (rm exited %d); it is still "
                "under the root-only prefix. Remove it by hand.\n"
                % (target, result.returncode))
    return removed


def _write_offenders(offenders):
    """The first ten `unowned_by()` offenders, one per line, on stderr."""
    for path, _code, why in sorted(set(offenders))[:10]:
        sys.stderr.write("  %s: %s\n" % (path, why))


def system_execute(args, env=None):
    # A dry run writes nothing, so it needs no privilege -- and deciding
    # whether to deploy should not require becoming root first. The root
    # gate is on the writing, which is where it belongs now that there is
    # no second flag in front of it (ADR-0021).
    if not args.dry_run and not _is_root():
        sys.stderr.write("deploy.py: --system must run as root\n")
        return 3

    if args.dry_run:
        # Everything a reader needs before the command list: what this is,
        # the installer's own dry run, the rendered units, and -- when this
        # user could not make a check -- which ones, rather than a clean
        # bill of health nobody earned. A non-zero here means the install
        # would refuse too, so the commands are not advertised underneath.
        rc = system_preview(args, env=env)
        if rc != 0:
            return rc
        print()
        print("# The commands, in the order they would run. The payload is")
        print("# copied from the snapshot the install takes under")
        print("# %s, not from this directory (ADR-0006)." % STAGING_PARENT)
        print("# That snapshot does not exist yet and its last component is")
        print("# chosen when it is created, so the %sXXXXXXXX below is a"
              % STAGING_PREFIX)
        print("# pattern -- the only part of these commands a dry run cannot")
        print("# know. Everything else is what will run:")

    # Every check, from the function the dry run calls: an install that
    # refuses something the dry run accepted is a guardrail that fails
    # exactly when it is being installed, half-applied, on a shared node.
    # `privileged` is asked rather than asserted, because a dry run reaches
    # here as an ordinary user: for a check that user cannot make, "could
    # not check" is the honest answer and system_preview() above has already
    # said so. On the writing path _is_root() is True or we returned 3.
    rc, _checks = preflight(args, privileged=_is_root())
    if rc != 0:
        return rc

    spool = args.spool_dir
    marker = os.path.join(args.prefix, PAYLOAD_MARKER)

    # Snapshot the payload HERE: after the checks, which are pure Python and
    # cannot block, and before the first `systemctl`, which can (ADR-0006).
    # Not earlier: every refusal above returns without issuing a single
    # command or making a single root write, and there are tests pinning
    # that. Not later: placed just
    # before the copies it would leave the window as wide as a `systemctl
    # stop --now` takes.
    # One source for both runs. A dry run gets the planned path rather than a
    # different one, so the command list it prints is the command list the
    # install issues -- the same sequence, not a second account of it.
    source_root = stage_payload(env=env, dry_run=args.dry_run)

    # Disarm first. On a redeploy the timer from the previous install is
    # still active, firing ExecStartPre on every slot -- so between the
    # `rm -rf` below and a refusal further down, root would execute a payload
    # this run has already rejected. DISABLE, not just stop: `stop` leaves
    # the enablement symlink in place, so a refusal further down would leave
    # the previous timer armed again at the next reboot. The enable at the
    # end re-arms only once validation has passed.
    run(["systemctl", "disable", "--now", TIMER_UNIT],
        check=False, dry_run=args.dry_run, env=env)
    run(["systemctl", "stop", SERVICE_UNIT],
        check=False, dry_run=args.dry_run, env=env)
    # The journal copy's pair too: its service runs journal_copy.py out of
    # the prefix as root, and the copy below replaces it (ADR-0044).
    run(["systemctl", "disable", "--now", COPY_TIMER_UNIT],
        check=False, dry_run=args.dry_run, env=env)
    run(["systemctl", "stop", COPY_SERVICE_UNIT],
        check=False, dry_run=args.dry_run, env=env)
    if not args.dry_run and _units_are_down(env) != 0:
        return 7

    # The spool's read scope, repaired only now: after every refusal
    # preflight makes and after the previous units are down (#74). Refusals
    # below this point (ownership, spool creation, install.sh) come once the
    # payload is being replaced and can follow this repair; the spool they
    # leave is the ADR-0025 state, not a half-repair. Repaired during preflight,
    # a refused install still re-grouped and re-moded the spool, and the old
    # timer, still firing, could undo part of it first -- an old relink's
    # `install -d -m 0755` keeps the setgid bit, leaving 2755. These are this
    # installer's own directory and files; the preview lists the identical
    # repairs from spool_mode_repairs(). Through fds, never paths: no root
    # write into the spool follows a link (ADR-0025).
    repair_spool(spool, args.spool_gid, dry_run=args.dry_run)

    # 0700 while the payload is being assembled, widened to 0755 only once
    # every check below has passed. `cp -a --no-preserve=ownership` preserves
    # SOURCE MODE BITS, so a setuid file from the source becomes a root-owned
    # setuid file on the destination the moment it is written. unowned_by()
    # detects that, but detection is not neutralization: it exists on disk
    # in between. An inaccessible prefix means no other account can reach it
    # during that window.
    run(["install", "-d", "-m", "0700", args.prefix],
        dry_run=args.dry_run, env=env)
    # The marker FIRST, and it carries the version: `cat
    # $PREFIX/.walk-blocker-payload` answers "what is installed here?" with
    # no privilege and no execution, and still answers on a payload too
    # broken to run its own --version -- which is only true while it is
    # installed before the code it describes.
    if args.dry_run:
        # The one payload entry GENERATED rather than copied, so there is no
        # REPO path to name here. Printing the content is the honest
        # substitute for a source path a dry run deliberately never creates.
        print("would write: %s (walk-blocker %s)" % (marker, __version__))
    else:
        run(["install", "-m", "0644",
             os.path.join(source_root, PAYLOAD_MARKER), marker], env=env)
    for relative, is_dir, mode in PAYLOAD_SOURCES:
        source = os.path.join(source_root, relative)
        target = os.path.join(args.prefix, relative)
        if is_dir:
            # check=True: a directory that survives a failed `rm -rf` makes
            # `cp -a` copy INTO it, as target/<basename>, leaving the old
            # entries live with the new copy nested beneath them (issue
            # #221). A missing target is not a failure -- `rm -rf` exits 0
            # -- so a first install is unaffected; anything else ends the
            # run with rm's own status, as every other failed command does.
            run(["rm", "-rf", target], dry_run=args.dry_run, env=env)
            # --no-preserve=ownership, so every destination inode is
            # root-owned from CREATION. Plain `cp -a` as root chowns each new
            # file to the source's owner, which opens a window the
            # reassertion below cannot close: an already-open descriptor
            # keeps its access across a later chown or chmod. The chown and
            # the check stay as the second and third lines of defense.
            run(["cp", "-a", "--no-preserve=ownership", source, target],
                dry_run=args.dry_run, env=env)
        else:
            run(["install", "-m", mode, source, target],
                dry_run=args.dry_run, env=env)

    # Before the recursive mutations, not after. GNU `chmod -R` DEREFERENCES
    # a symlink named as its command-line operand, so a payload whose `shim`
    # or `docs` is a link would have these commands rewrite modes throughout
    # the target instead. unowned_by() catches escaping links, but it runs
    # after this, and the prefix's 0700 does not contain a root operation
    # that walks out through the link.
    if not args.dry_run:
        linked = [entry for entry in INSTALLED_ENTRIES
                  if os.path.islink(os.path.join(args.prefix, entry))]
        if linked:
            sys.stderr.write(
                "deploy.py: refusing to install: these copied entries are "
                "symlinks, and a recursive chmod would follow them out of "
                "%s:\n" % args.prefix)
            for entry in linked:
                sys.stderr.write("  %s -> %s\n" % (
                    entry, os.path.realpath(os.path.join(args.prefix, entry))))
            _remove_installed_entries(args, env)
            return 5

    # Reassert root, then prove it before anything is wired up. Scoped to
    # the entries this installs, NOT to the prefix: the install knows exactly
    # what it put there, so it mutates exactly that.
    for cmd in ownership_commands(args.prefix):
        run(cmd, dry_run=args.dry_run, env=env)

    if not args.dry_run:
        # The whole prefix, not just the installed entries. Scoping the
        # MUTATIONS is what bounds the blast radius; scoping the CHECK as
        # well would stop it examining the prefix DIRECTORY, whose owner can
        # replace shim/ after the check and have the timer run it as root.
        # Reading has no blast radius, so it covers everything in there.
        offenders = unowned_by(args.prefix)
        if offenders:
            sys.stderr.write(
                "deploy.py: %s is not root-owned after install; refusing to "
                "wire it up.\n" % args.prefix)
            _write_offenders(offenders)
            # Remove what this run wrote, rather than leaving a rejected
            # payload on disk for someone to widen later. Bounded to the
            # entries this install creates.
            removed = _remove_installed_entries(args, env)
            sys.stderr.write(
                "  Nothing was enabled, the units are left stopped AND\n"
                "  disabled, %s, and\n"
                "  %s stays 0700. See ADR-0004: artifacts the monitored\n"
                "  account can write are not a backstop against that account.\n"
                % ("the payload this run wrote has been removed" if removed
                   else "the entries named above were NOT removed",
                   args.prefix))
            return 5

    # Checks passed, so the payload may now be readable by the users it is
    # for. Everything above ran while the prefix was root-only.
    run(["chmod", "0755", args.prefix], dry_run=args.dry_run, env=env)

    # The audit directory, explicitly and BEFORE install.sh. Left to whichever
    # of install.sh or the reaper's first write got there first, its mode was
    # an artifact of ordering and umask; it is a recorded decision instead:
    # root:<spool_group> 02750 (ADR-0025). Ordering is load-bearing:
    # install.sh re-asserts the same mode and group on every poll, so putting
    # this after that call would make it dead code the day anyone reordered.
    #
    # Not `install -d`, which follows a symlinked leaf -- a spool ancestor a
    # listed service group can write is exactly where a link could be
    # planted. `create_spool()` makes it with `mkdir` and sets the mode on a
    # no-follow fd.
    if args.dry_run:
        print("would create if absent, then assert through a no-follow fd: "
              "%s 0:%d %05o" % (spool, args.spool_gid, SPOOL_DIR_MODE))
        print("would write the spool marker through the same fd: %s 0:%d %04o"
              % (os.path.join(spool, SPOOL_MARKER), args.spool_gid,
                 SPOOL_FILE_MODE))
    else:
        try:
            create_spool(spool, args.spool_gid)
        except (SpoolRefused, OSError) as exc:
            sys.stderr.write(
                "deploy.py: could not create the audit directory %s: %s\n"
                "  It passed its checks moments ago, so something changed it "
                "since. Nothing\n  was written into it. No systemd unit was "
                "written and no timer enabled; the\n  payload under %s is in "
                "place. Re-run once the spool is a root-owned\n  directory "
                "again.\n" % (spool, exc, args.prefix))
            return 5

    # No path flags: install.sh carries the same literals, stamped from the
    # same site.toml by the same build. From the DEPLOYED copy, which is the
    # only place install.sh will run a writing install from.
    shim_cmd = [TRUSTED_SH, os.path.join(args.prefix, "shim", "install.sh"),
                "--system"]
    installed = run(shim_cmd, check=False, capture=False,
                    dry_run=args.dry_run, env=env)
    hooks_unproven = installed.returncode == INSTALL_HOOKS_UNPROVEN
    if installed.returncode != 0 and not hooks_unproven:
        # A refusal or a failure of install.sh's own. The timer was disabled
        # above and stays that way: root must not keep executing a payload
        # this run did not accept. Say so, since nothing else will.
        sys.stderr.write(
            "failed: %s\n"
            "  The reaper's timer (%s) was disabled at the start of this\n"
            "  install and is STILL DISABLED: Layer 2 is not running. Fix the\n"
            "  cause above and re-run this install. Re-enabling the timer by\n"
            "  hand would run a payload this install did not accept.\n"
            % (" ".join(shlex.quote(c) for c in shim_cmd), TIMER_UNIT))
        raise SystemExit(installed.returncode)

    # Re-assert AFTER install.sh, because it creates $prefix/bin -- the
    # directory that actually holds the shims -- and the earlier check ran
    # before that existed.
    if not args.dry_run:
        offenders = unowned_by(args.prefix)
        if offenders:
            sys.stderr.write(
                "deploy.py: %s failed the ownership check AFTER install.sh "
                "ran.\n" % args.prefix)
            _write_offenders(offenders)
            sys.stderr.write(
                "  No systemd unit was written and no timer enabled, but the\n"
                "  hook blocks (%s) and the shim farm ARE in place.\n"
                % ", ".join(enabled_hook_files(args)))
            # The uninstall applies this same ownership test to site.toml
            # and refuses before any teardown when it fails (exit 6,
            # ADR-0027), so advising it here would name a step that cannot
            # succeed. Decided from the offender list, not by reading the
            # file: the record keeps its one consequence.
            config = os.path.join(args.prefix, "site.toml")
            if any(o[0] == config for o in offenders):
                sys.stderr.write(
                    "  `python3 deploy.py --uninstall` would refuse this\n"
                    "  install while %s fails this check. Fix the cause\n"
                    "  above and re-run this install, which rewrites it;\n"
                    "  then uninstall from this payload if it is not wanted.\n"
                    % config)
            else:
                sys.stderr.write(
                    "  Run `python3 deploy.py --uninstall` to reverse them.\n")
            return 9

    units = all_units(args.prefix, spool)
    if args.dry_run:
        for name, _text in units:
            print("would write: %s" % os.path.join(args.unit_dir, name))
    else:
        # os.makedirs applies the caller's umask to EVERY component it
        # creates, and the chmod covers only the leaf; both are needed.
        # Only chmod what this call CREATES: an existing trusted directory
        # may be 0700 or 0750 deliberately and may hold unrelated files --
        # widening it would expose someone else's contents as a side effect
        # of deploying. Do not rewrite what you did not put there.
        created = not os.path.isdir(args.unit_dir)
        previous_umask = os.umask(0o022)
        try:
            os.makedirs(args.unit_dir, exist_ok=True)
        finally:
            os.umask(previous_umask)
        if created:
            os.chmod(args.unit_dir, 0o755)
        for name, text in units:
            write_unit(os.path.join(args.unit_dir, name), text)

    try:
        run(["systemctl", "daemon-reload"], dry_run=args.dry_run, env=env)
        run(["systemctl", "enable", "--now", TIMER_UNIT],
            dry_run=args.dry_run, env=env)
    except SystemExit:
        # Issue #145. run() has reported the command; the hook failure would
        # otherwise go unreported by this script, because the notice below
        # is never reached. The command's status still wins over 4: exit 4
        # promises Layer 2 is running, and here it is not known to be. Not
        # "NOT armed": enable --now can enable the timer and fail to start it.
        if hooks_unproven:
            sys.stderr.write(
                "\ndeploy.py: Layer 1 NOT proven, and Layer 2 not known to be"
                " armed.\n"
                "  install.sh could not prove a required hook fires, and the\n"
                "  systemctl command above failed, so %s is not known\n"
                "  to be enabled or running: neither layer can be relied on.\n"
                "  The required hook is written but unproven; no best-effort\n"
                "  hook was written. Fix both causes above, then re-run this\n"
                "  install.\n" % TIMER_UNIT)
        raise

    # Told BEFORE the journal step, not after: journal_step() can end the run
    # through run()'s SystemExit, and this notice is the only thing that says
    # the timer is armed over a Layer 1 that is not proven.
    if hooks_unproven:
        sys.stderr.write(
            "\ndeploy.py: installed with Layer 1 NOT proven. install.sh could\n"
            "  not prove a required hook fires (above). The payload passed\n"
            "  every ownership and trust check, so the units are written and\n"
            "  %s is enabled: Layer 2 is running. Layer 1's upkeep\n"
            "  must never take Layer 2 down. install.sh stopped at that\n"
            "  proof, so a best-effort hook, which it writes after the\n"
            "  required ones, was not written either. Fix the hook, then\n"
            "  re-run this install; until then, sessions that do not source\n"
            "  the hook are unguarded by Layer 1.\n" % TIMER_UNIT)

    # After the timer is armed, like the journal step below: the agent hook
    # is Layer 1, and its upkeep must not cost the node Layer 2. With the
    # hook off, a plugin an earlier install copied is taken back as well,
    # after the drop-in, so no drop-in is left naming a plugin that is gone.
    # A failure here is reported and ranked, and does not end the run: the
    # journal step's revoke still runs.
    agent_rc = 0
    try:
        agent_step(args, env=env)
        if not AGENT_HOOK_ENABLED:
            run(["rm", "-rf", os.path.join(args.prefix, AGENT_DIR)],
                dry_run=args.dry_run, env=env)
    except SystemExit as exc:
        # run() has already written the failed command and its stderr.
        agent_rc = exc.code if isinstance(exc.code, int) and exc.code else 1
    except OSError as exc:
        sys.stderr.write("deploy.py: the agent hook's drop-in at %s could not "
                         "be written: %s\n"
                         % (canonical_prefix(args.managed_settings), exc))
        agent_rc = 1
    if agent_rc:
        sys.stderr.write(
            "deploy.py: the agent hook is not installed as configured (above).\n"
            "  The timer is armed and Layer 2 is running. Fix the cause, then\n"
            "  re-run this install.\n")

    # The journal copy's timer, after the reaper's is armed and on its own:
    # the copy is about how long Layer 1's records last, and a failure in
    # arming it must not cost the node Layer 2 (ADR-0044). Its unit files
    # were written with the reaper's and loaded by the same daemon-reload.
    copy_rc = 0
    try:
        run(["systemctl", "enable", "--now", COPY_TIMER_UNIT],
            dry_run=args.dry_run, env=env)
    except SystemExit as exc:
        # run() has already written the failed command and its stderr.
        copy_rc = exc.code if isinstance(exc.code, int) and exc.code else 1
        sys.stderr.write(
            "deploy.py: %s is not known to be armed (above). The\n"
            "  reaper's timer is armed and Layer 2 is running; Layer 1's\n"
            "  records are not being copied into the spool, so they last only\n"
            "  as long as the journal keeps them. Fix the cause, then re-run\n"
            "  this install.\n" % COPY_TIMER_UNIT)

    # Last, after the timers are armed: take back a journal grant an
    # earlier payload made (ADR-0044). A failure in it must not cost the
    # node Layer 2, and run() reports it.
    try:
        rc = journal_step(args, env=env)
    except SystemExit:
        # run() has already written the failed command and its stderr, so
        # the revoke's failure is reported; under an earlier failure it does
        # not get the exit status as well (worst case wins, below).
        if not hooks_unproven and not agent_rc and not copy_rc:
            raise
        rc = 0
    # Worst case wins. When more than one step fails, the exit status is the
    # most severe and the rest are reported on stderr only: a hook-proof
    # failure (4) outranks the agent hook's step (its command's status, or
    # 1), which outranks the copy's timer (its command's status, or 1),
    # which outranks the revoke (its command's status). Swapping these
    # returns would let a later step hide an earlier Layer 1 failure.
    if hooks_unproven:
        return INSTALL_HOOKS_UNPROVEN
    if agent_rc:
        return agent_rc
    if copy_rc:
        return copy_rc
    if rc != 0:
        return rc

    if REAPER_ACTION == "kill":
        print("\ninstalled, and the reaper signals findings outside NEVER_KILL,")
        print("up to [reaper].max_kills per poll (reaper.action = kill). There")
        print("are TWO audit trails, and the record of every kill needs both:")
    else:
        print("\ninstalled, report-only. There are TWO audit trails, and the")
        print("evidence for --kill needs both:")
    print("  tail %s" % os.path.join(spool, "reaper-audit.jsonl"))
    print("      # Layer 2: what the reaper found, written as root, readable")
    print("      # by root and the %s group (ADR-0025)" % DEFAULT_SPOOL_GROUP)
    grant_lines = spool_read_grant_lines(spool, spool_gid_or_none(spool))
    if grant_lines:
        print("      # and, through named ACL entries this install leaves alone:")
        for line in grant_lines:
            print("      #   %s" % line)
    print("  tail %s" % os.path.join(spool, LAYER1_COPY_NAME))
    print("      # Layer 1: refusals, escape-hatch overrides and the reconcile's")
    print("      # own reports, copied from the journal by %s"
          % COPY_TIMER_UNIT)
    print("      # and readable like the trail (ADR-0044). Trust each row's uid,")
    print("      # which journald stamped; the record is the caller's claim.")
    print("      # Its copy_started and gap rows say what span it covers.")
    print("      # An ordinary user cannot write %s," % audit_path(spool))
    print("      # so the shim's fallback file holds none of this.")
    print("What is installed, without executing anything:")
    print("  cat %s" % marker)
    print("  cat %s" % os.path.join(args.prefix, "site.lock.json"))
    return 0


def system_uninstall(args, env=None):
    # The uninstall that WRITES is root alone. Its dry run writes nothing, so
    # it needs no privilege, for the reason ADR-0021 gives the install's: an
    # operator diagnosing a node should be able to read what an uninstall
    # would undo without becoming root first (issue #53).
    if not args.dry_run and not _is_root():
        sys.stderr.write("deploy.py: --uninstall must run as root\n")
        return 3
    # A fact about the CALLER, as in preflight(): a check this process was
    # not permitted to make is reported by an unprivileged dry run and
    # refused by anyone with privilege. On the writing path it is True.
    privileged = _is_root()
    unknown = []

    def refuse_unknown():
        return write_unknown_refusal(unknown, action="uninstall")

    # install.sh derives BIN=$PREFIX/bin and removes every shim link in it,
    # so a careless prefix once deleted system binaries as root. That whole
    # class is answered by the prefix being a literal.
    args.prefix = canonical_prefix(args.prefix)

    # Every hook file too, not just the prefix: this teardown reads or
    # removes all three and deletes unit files, so each needs the same
    # checks the install path applies. A disabled hook's file is validated
    # all the same: install.sh --uninstall visits it too, and strips a block
    # it finds there (issue #196). The spool
    # is excluded because uninstall does not touch it. Scoped to the paths
    # this process may inspect, as preflight() scopes the install's.
    inspectable = []
    for attr in ("prefix", "unit_dir", "tmpfiles_dir", "bashrc_file",
                 "zshenv_file", "fish_conf_file", "managed_settings"):
        blind = unstattable_as_me(getattr(args, attr))
        if blind is None:
            inspectable.append(attr)
        else:
            unknown.append(Check("paths", getattr(args, attr), CHECK_UNKNOWN,
                                 "%s: %s" % blind))
    if privileged and unknown:
        return refuse_unknown()
    if validate_root_write_paths(args, attrs=inspectable) != 0:
        return 6
    dropin = journal_dropin_path(args)
    blind = unstattable_as_me(dropin)
    if blind is not None:
        unknown.append(Check("journal_dropin", dropin, CHECK_UNKNOWN,
                             "%s: %s" % blind))
        if privileged:
            return refuse_unknown()
    elif dropin_blocker(dropin) is not None:
        return 6
    # The agent hook's drop-in: removed when it is ours, whatever the
    # compiled flag says now, so its leaf takes the same checks.
    agent_dropin = canonical_prefix(args.managed_settings)
    agent_blind = unstattable_as_me(agent_dropin)
    if agent_blind is not None:
        unknown.append(Check("agent_dropin", agent_dropin, CHECK_UNKNOWN,
                             "%s: %s" % agent_blind))
        if privileged:
            return refuse_unknown()
    elif dropin_blocker(agent_dropin, what=AGENT_DROPIN_WHAT) is not None:
        return 6

    # Same rule as the install: a teardown pointed elsewhere would `rm -f`
    # and `systemctl disable` against paths this installer never wrote.
    why = not_a_default(args)
    if why:
        sys.stderr.write(why)
        return 6

    # And it has to be OUR install. Without the marker a lookalike directory
    # passes every check above, and install.sh then removes what sits in its
    # bin/. An lstat with its errno split, not os.path.exists(), which answers
    # False for "not permitted to look" as well as for "not there".
    marker = os.path.join(args.prefix, PAYLOAD_MARKER)
    blind = unstattable_as_me(marker)
    if blind is not None:
        unknown.append(Check("marker", marker, CHECK_UNKNOWN, "%s: %s" % blind))
        if privileged:
            return refuse_unknown()
    elif not os.path.lexists(marker):
        sys.stderr.write(
            "deploy.py: refusing prefix=%s: no %s marker, so this is not a\n"
            "  directory walk-blocker installed. Uninstalling would `rm -f`\n"
            "  wrapped tool names out of %s/bin, which here would be\n"
            "  somebody else's binaries.\n"
            % (args.prefix, PAYLOAD_MARKER, args.prefix))
        return 6

    # And it has to be the install THIS payload describes. The marker says
    # walk-blocker is here; it does not say which configuration, and every
    # other path this teardown touches -- the unit_dir, the drop-in, the hook
    # files -- is this build's literal, right only if the install was built
    # from the same site.toml. Checked in the dry run too, so the preview
    # reaches the same answer; and before the first command, like every
    # refusal above (ADR-0027).
    config = os.path.join(args.prefix, "site.toml")
    try:
        reason, installed = installed_config_refusal(args.prefix)
    except PermissionError as exc:
        if privileged:
            write_installed_config_refusal(
                args.prefix, "%s cannot be read (%s)" % (config, exc.strerror),
                None)
            return 6
        unknown.append(Check("configuration, ADR-0027", config, CHECK_UNKNOWN,
                             "%s: %s" % (exc.filename or config,
                                         exc.strerror)))
        reason = None
    if reason is not None:
        write_installed_config_refusal(args.prefix, reason, installed)
        return 6

    # The gids an earlier deploy granted, read BEFORE the first command so
    # that a drop-in root cannot read refuses with nothing touched.
    try:
        granted = dropin_gids(dropin)
    except PermissionError as exc:
        if privileged:
            sys.stderr.write("deploy.py: refusing to uninstall: the journal "
                             "drop-in %s cannot be read (%s).\n"
                             % (dropin, exc.strerror))
            return 6
        unknown.append(Check("journal_dropin", dropin, CHECK_UNKNOWN,
                             "%s: %s" % (dropin, exc.strerror)))
        granted = set()

    # The DEPLOYED helper, verified, and no fallback to this directory. The
    # marker check above has already established that the prefix is one
    # walk-blocker installed. An unprivileged dry run that may not look at
    # the helper names it as not checked and prints the command it would
    # run; with privilege, not being able to look is the refusal below.
    #
    # Checked here, before the first command, like every refusal above
    # (issue #110), so a refusal leaves the timer and the service as they
    # were. It is still EXECUTED late, after the units are down, so the unit
    # teardown now sits between this check and install.sh opening the two
    # files. uninstall_helper() has verified both root-owned, in a chain only
    # root can write, so only root can change either of them in between.
    helper_dir = os.path.join(args.prefix, "shim")
    blind = None
    if not privileged:
        for name in ("install.sh", "wrapped_names.sh"):
            blind = unstattable_as_me(os.path.join(helper_dir, name))
            if blind is not None:
                break
    if blind is not None:
        unknown.append(Check("teardown_helper",
                             os.path.join(helper_dir, "install.sh"),
                             CHECK_UNKNOWN, "%s: %s" % blind))
        helper, why = os.path.join(helper_dir, "install.sh"), None
    else:
        helper, why = uninstall_helper(args.prefix)
    if helper is None:
        # Every hook file this build knows, enabled or not, because that is
        # what install.sh --uninstall visits (issue #196): a hook the site
        # disabled after an install wrote it still carries that install's
        # block. Worded so that it holds for a file that was never ours.
        # The drop-in's condition follows install.sh: an enabled one is
        # removed outright, a disabled one only when it carries the header.
        shared = all_hook_files(args, fish=False)
        fish = all_hook_files(args, fish=True)
        fish_on = any(enabled for _a, shell, enabled in hook_table()
                      if shell == "fish")
        hook_steps = (
            "  strip the block between the walk-blocker markers in\n"
            "  %s, where present;\n"
            "  remove the fish drop-in %s\n"
            "  %s;\n"
            % (", ".join(shared), fish[0],
               "outright (the whole file is walk-blocker's)" if fish_on
               else "if its first line is walk-blocker's generated header"))
        sys.stderr.write(
            "deploy.py: refusing to run the teardown helper: %s\n" % why)
        sys.stderr.write(
            "  This would have to come from the payload directory instead, and\n"
            "  a file read this late can be replaced by its owner after you\n"
            "  started. Nothing has been touched: the timer and the service\n"
            "  are as they were. Put a root-owned install.sh and\n"
            "  wrapped_names.sh back under %s, in a chain only root\n"
            "  can write, and run the uninstall again. Or, by hand, as root:\n"
            "  `systemctl disable --now %s %s`, `systemctl stop %s %s`,\n"
            "  remove those four unit files from %s and\n"
            "  `systemctl daemon-reload`;\n"
            "%s"
            "  then remove %s, the relink's two memories,\n"
            "  %s and %s, and the injection marker, %s.\n"
            % (helper_dir, TIMER_UNIT, COPY_TIMER_UNIT, SERVICE_UNIT,
               COPY_SERVICE_UNIT, args.unit_dir,
               hook_steps,
               os.path.join(args.prefix, "bin"),
               os.path.join(args.spool_dir, UNCOVERED_NAME),
               os.path.join(args.spool_dir, LINKED_NAME),
               os.path.join(args.spool_dir, FIRST_HOOK_NAME)))
        if agent_blind is None and agent_dropin_is_ours(agent_dropin):
            sys.stderr.write("  Remove the agent hook's drop-in, %s.\n"
                             % agent_dropin)
        if granted:
            sys.stderr.write(
                "  Then revoke the journal read the drop-in %s granted\n"
                "  (ADR-0026), under each of these roots that exists and is\n"
                "  not a symlink, then remove the drop-in, in this order and\n"
                "  stopping at the first failure:\n" % dropin)
            for root in JOURNAL_ROOTS:
                sys.stderr.write("    `%s`\n" % " ".join(
                    shlex.quote(c) for c in journal_revoke_command(granted,
                                                                   root)))
            sys.stderr.write("    `rm -f %s`\n" % shlex.quote(dropin))
        return 5

    # The dry run's hook preview (issue #219): the deployed helper's own
    # `--uninstall --dry-run`, which decides each hook file through the very
    # functions its writing run acts with, so the preview cannot say other
    # than the teardown does. Run for real, as the caller -- it writes
    # nothing and needs no privilege -- and only once uninstall_helper() has
    # proven the file root-owned in a chain only root can write, exactly as
    # for the run it previews. Made here, with the checks before the first
    # command, so a predicted refusal is this dry run's refusal (exit 6).
    hook_preview = None
    if args.dry_run:
        if blind is not None:
            hook_preview = [
                "# hook preview: NOT CHECKED -- the teardown helper could not",
                "# be checked as this user, so it was not run; re-run the dry",
                "# run as root to see which hook files the uninstall changes."]
        else:
            preview = run([TRUSTED_SH, helper, "--uninstall", "--dry-run"],
                          check=False, env=env)
            if preview.returncode == UNINSTALL_PREVIEW_REFUSES:
                sys.stdout.write(preview.stdout or "")
                sys.stderr.write(preview.stderr or "")
                sys.stderr.write(
                    "deploy.py: install.sh's own uninstall dry run refused "
                    "(exit 3): the writing\n  helper would refuse or fail on "
                    "a hook file named above, and does so only\n  after the "
                    "systemd units are removed, so an uninstall that got that "
                    "far\n  would end 8 with Layer 1 still installed. Fix the "
                    "condition above\n  before uninstalling.\n")
                return 6
            if preview.returncode in (0, UNINSTALL_PREVIEW_LEAVES):
                hook_preview = (preview.stdout or "").splitlines()
                if preview.returncode == UNINSTALL_PREVIEW_LEAVES:
                    hook_preview += [
                        "# A file above has an unclosed BEGIN marker: the "
                        "uninstall leaves it",
                        "# untouched, completes the rest of the teardown, "
                        "and exits 8 (issue #218)."]
            elif preview.returncode in (126, 127):
                # The shell's numbers for a command it could not run, as
                # run() reports a start failure (issue #194): no answer
                # from the helper at all, so nothing about its release.
                hook_preview = [
                    "# hook preview: NOT CHECKED -- the deployed install.sh "
                    "could not be run",
                    "# (exit %d); its reason is on stderr above."
                    % preview.returncode]
            else:
                hook_preview = [
                    "# hook preview: NOT CHECKED -- the deployed install.sh "
                    "exited %d to" % preview.returncode,
                    "# `--uninstall --dry-run`, a status that dry run does "
                    "not define. One from",
                    "# a release before issue #219 has no uninstall dry run "
                    "and exits 64;",
                    "# redeploy to see which hook files the uninstall "
                    "changes."]
            if hook_preview is not None and preview.returncode not in (
                    0, UNINSTALL_PREVIEW_LEAVES) and preview.stderr:
                sys.stderr.write(preview.stderr)

    run(["systemctl", "disable", "--now", TIMER_UNIT],
        check=False, dry_run=args.dry_run, env=env)
    # Disabling the timer does not stop a service instance already running,
    # and that instance's ExecStartPre is `install.sh --relink` -- which would
    # recreate the shim links this uninstall is about to remove, after it
    # removes them, while still reporting success.
    run(["systemctl", "stop", SERVICE_UNIT],
        check=False, dry_run=args.dry_run, env=env)
    # And the journal copy's pair (ADR-0044), which runs journal_copy.py out
    # of the prefix as root.
    run(["systemctl", "disable", "--now", COPY_TIMER_UNIT],
        check=False, dry_run=args.dry_run, env=env)
    run(["systemctl", "stop", COPY_SERVICE_UNIT],
        check=False, dry_run=args.dry_run, env=env)
    # EVERY unit, exactly as the install path does: a live timer sitting
    # there ready to fire `install.sh --relink` would rebuild the farm this
    # function is about to remove.
    if not args.dry_run and _units_are_down(env) != 0:
        return 7
    # Statuses aggregated, not discarded. `rm -f` already succeeds for an
    # absent file, so a failure here means something real -- a read-only
    # filesystem, say -- and printing "removed" over it claims an outcome
    # this did not achieve.
    failures = []
    for name in (SERVICE_UNIT, TIMER_UNIT, COPY_SERVICE_UNIT, COPY_TIMER_UNIT):
        target = os.path.join(args.unit_dir, name)
        if run(["rm", "-f", target], check=False,
               dry_run=args.dry_run, env=env).returncode != 0:
            failures.append("could not remove %s" % target)
    if run(["systemctl", "daemon-reload"], check=False,
           dry_run=args.dry_run, env=env).returncode != 0:
        failures.append("systemctl daemon-reload failed; systemd may still "
                        "have the removed units loaded")
    # The agent hook's drop-in, whatever the compiled flag says now, and only
    # when it is ours (ADR-0036). With it gone no Claude Code session on the
    # node loads the plugin; the plugin's files stay with the payload.
    if agent_blind is None and agent_dropin_is_ours(agent_dropin):
        if run(["rm", "-f", agent_dropin], check=False,
               dry_run=args.dry_run, env=env).returncode != 0:
            failures.append("could not remove %s" % agent_dropin)
    # The drop-in records which gids an earlier payload granted, and those
    # are what get revoked (ADR-0044). It is removed only after every
    # revoke has succeeded, so a failed one can be retried.
    if granted:
        revoked = True
        for root in JOURNAL_ROOTS:
            if os.path.isdir(root) and not os.path.islink(root):
                if run(journal_revoke_command(granted, root), check=False,
                       dry_run=args.dry_run, env=env).returncode != 0:
                    revoked = False
                    failures.append("could not revoke the journal ACL under "
                                    "%s; %s is left in place to record the "
                                    "gids" % (root, dropin))
        if revoked and run(["rm", "-f", dropin], check=False,
                           dry_run=args.dry_run, env=env).returncode != 0:
            failures.append("could not remove %s" % dropin)
    removal = run([TRUSTED_SH, helper, "--uninstall"],
                  capture=False, check=False, dry_run=args.dry_run, env=env)
    for line in hook_preview or ():
        print(line)

    # check=False so that a partial removal still gets past the unit teardown
    # above -- but the status is REPORTED, not discarded. install.sh can fail
    # while stripping a hook block or unlinking the shims, and printing
    # "removed" over that tells an operator Layer 1 is gone when it may
    # still be on every user's PATH. Same defect as an audit log claiming a
    # kill it did not achieve.
    if removal.returncode != 0:
        sys.stderr.write(
            "deploy.py: the systemd units were removed, but "
            "shim/install.sh --uninstall exited %d.\n" % removal.returncode)
        sys.stderr.write(
            "  Layer 1 may still be installed: check the hook files (%s)\n"
            "  and for shims under %s/bin, before assuming the guard is gone.\n"
            % (", ".join(all_hook_files(args)), args.prefix))
        return 8

    if failures:
        sys.stderr.write("deploy.py: the uninstall did not fully succeed:\n")
        for failure in failures:
            sys.stderr.write("  %s\n" % failure)
        return 8

    write_not_checked(unknown, before="uninstalling")
    if args.dry_run:
        # Issue #109: a dry run removed nothing, and since issue #53 any
        # account can reach this line, so it must not say otherwise.
        print("\ndry run: nothing was changed. The commands above would "
              "uninstall walk-blocker;\nthe audit trail under %s would be "
              "left in place." % args.spool_dir)
        return 0
    print("\nremoved. the audit trail under %s is left in place." % args.spool_dir)
    return 0


# The maze on the README, printed by --help and --version so the payload
# on a node introduces itself the way the repository does.
BANNER = """\
  ╶─┬─────────┬─────┬─────┬───┬─────────────┬───────┐
  🯇╮│  ╭┈┈┈┈┈╮│  ╭┈╮│     │   │        ╭┈┈┈╮│       │
  ╷┊│ ╷┊┌───╴┊│ ╷┊╷┊│ ╷ ╶─┘ ╷ ╵ ┌─┬───┐┊┌─┐┊└───┐ ╷ │
  │┊│ │┊│╭┈┈┈╯│ │┊│┊│ │     │   │ │╭┈╮│┊│ │╰┈┈┈╮│ │ │
  │┊└─┤┊│┊╶─┬─┘ │┊│┊│ └─────┴───┘ │┊╷┊╵┊│ └───╴┊│ │ │
  │╰┈╮│┊│╰┈╮│   │┊│┊│             │┊│╰┈╯│╭┈┈┈┈┈╯│ │ │
  ├─╴┊│┊└─┐┊└─┬─┘┊│┊├─────────────┤┊├───┤┊╶─┬───┴─┘ │
  │╭┈╯│╰┈╮│╰┈╮│╭┈╯│┊│FluidNumerics│┊│   │╰┈╮│       │
  │┊╶─┤ ╷┊└─┐┊╵┊┌─┘┊│             │┊│ ╶─┼─╴┊│ ╷ ┌─╴ │
  │╰┈╮│ │╰┈╮│╰┈╯│╭┈╯│ WALKBLOCKER │┊│   │╭┈╯│ │ │   │
  ├─╴┊├─┴─╴┊├───┤┊╶─┤             │┊│ ╷ │┊╶─┤ │ └─┐ │
  │╭┈╯│╭┈┈┈╯│   │╰┈╮│ stops slow  │┊│ │ │╰┈╮│ │   │ │
  │┊╶─┤┊╶───┤ ╶─┴─╴┊│ filesystem  │┊└─┤ └─┐┊├─┴─╴ │ │
  │╰┈╮│╰┈┈┈╮│╭┈┈┈┈┈╯│ traversals  │╰┈╮│   │┊│     │ │
  ├─┐┊└───╴┊│┊╶─┬───┴───┬─────────┘ ╷┊│ ╷ ╵┊│ ╶───┴─┤
  │ │╰┈┈┈┈┈╯│╰┈╮│╭┈┈┈┈┈╮│           │┊│ │╭┈╯│       │
  │ └───┬───┼─╴┊│┊┌───┐┊└───┬───────┤┊└─┤┊┌─┘ ╶───┐ │
  │     │   │╭┈╯│┊│   │╰┈┈┈╮│╭┈┈┈┈┈╮│╰┈╮│┊│       │ │
  │ ╷ ╶─┘ ╷ ╵┊╶─┘┊│ ╶─┴───╴┊╵┊┌───╴┊└─╴┊│┊└───────┘ ╵
  │ │     │  ╰┈┈┈╯│        ╰┈╯│    ╰┈┈┈╯│╰┈┈┈┈┈┈┈┈┈┈🯈
  └─┴─────┴───────┴───────────┴─────────┴───────────╴
"""


# --------------------------------------------------------------------------
# --verify: does the install still match the record it was built from?
# --------------------------------------------------------------------------
#
# 0 match, 1 drift, 4 cannot verify. Not 2: argparse owns 2 in this file, and
# 1 is the house idiom for a finding (`build --check`, the reaper's actionable
# exit). Drift outranks cannot-verify, because "something definitely differs"
# is true whatever the unreadable bytes hold -- and the report lists the
# unreadable paths either way, so 1 is never read as "everything else is fine".
VERIFY_OK, VERIFY_DRIFT, VERIFY_UNKNOWN = 0, 1, 4

_VERIFY_CHUNK = 65536


def _sha256_file(path):
    """The file's digest, or None if it cannot be read.

    Chunked deliberately: `hashlib.file_digest` is 3.11 and up, and node code
    runs on a login node's Python, which is 3.9 at the floor (ADR-0015).
    """
    try:
        digest = hashlib.sha256()
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(_VERIFY_CHUNK)
                if not chunk:
                    break
                digest.update(chunk)
        return digest.hexdigest()
    except OSError:
        return None


def expected_from_lock(lock):
    """({installed relative path: digest}, {built but not installed}).

    Derived from PAYLOAD_SOURCES rather than from the lock, because the two
    sets are NOT the same: `deploy.py` is built into the payload and hashed
    into the lock, and is never installed -- it is this program, run from the
    staged copy. Walking the lock naively reports it missing forever.
    """
    files = lock["files"]
    expected, covered = {}, set()
    for rel, is_dir, _mode in PAYLOAD_SOURCES:
        if is_dir:
            prefix = rel + "/"
            for key in files:
                if key.startswith(prefix):
                    expected[key] = files[key]
                    covered.add(key)
        elif rel in files:
            expected[rel] = files[rel]
            covered.add(rel)
    return expected, set(files) - covered


def present_under(prefix):
    """Relative paths on disk under the DIRECTORY entries of the payload.

    Only those: the prefix's own root may hold files this install did not
    create, including the `bin/` symlink farm the reconcile rebuilds, so
    walking it would report a neighbor's file as drift.
    """
    found = set()
    for rel, is_dir, _mode in PAYLOAD_SOURCES:
        if not is_dir:
            continue
        root = os.path.join(prefix, rel)
        for base, _dirs, names in os.walk(root):
            for name in names:
                full = os.path.join(base, name)
                found.add(os.path.relpath(full, prefix).replace(os.sep, "/"))
    return found


def verify_lines(prefix, lock):
    """(sorted report lines, checked, unknown) for an installed tree."""
    expected, _not_installed = expected_from_lock(lock)
    lines, checked, unknown = [], 0, 0

    for rel in sorted(expected):
        path = os.path.join(prefix, rel)
        if not os.path.exists(path):
            lines.append("missing: %s" % rel)
            continue
        digest = _sha256_file(path)
        if digest is None:
            lines.append("unchecked: %s (could not be read as this user)" % rel)
            unknown += 1
            continue
        checked += 1
        if digest != expected[rel]:
            lines.append("differs: %s" % rel)

    for rel in sorted(present_under(prefix) - set(expected)):
        lines.append("extra: %s" % rel)

    # The marker is written before anything else, so it is the one check that
    # survives an install that stopped half way.
    marker = os.path.join(prefix, PAYLOAD_MARKER)
    stamped = None
    if os.path.exists(marker):
        try:
            with open(marker) as handle:
                stamped = handle.read().strip()
        except OSError:
            stamped = None
    if stamped is not None and stamped != lock.get("version"):
        lines.append("differs: %s (says %s, the record says %s)"
                     % (PAYLOAD_MARKER, stamped, lock.get("version")))

    # The lock's one internal relation. A hand edit that updated a file's
    # digest and forgot this leaves the record disagreeing with itself.
    site_digest = lock["files"].get("site.toml")
    if site_digest is not None and lock.get("site_sha256") != site_digest:
        lines.append("differs: site.lock.json (site_sha256 disagrees with its "
                     "own site.toml entry)")

    return lines, checked, unknown


def names_only_payload_paths(lock):
    """Every path in the record stays inside the payload.

    This matters because the whole point of the mode is to read a record that
    may have been tampered with, so the record cannot be assumed well formed.
    An entry like `shim/../../../etc/hostname` passes a plain prefix test,
    leaves the prefix when joined, and would have this mode hash and report a
    file that is no part of the payload -- as whatever user ran it, and this
    mode is meant to be run by unprivileged ones.
    """
    for rel in lock["files"]:
        if not rel or rel.startswith("/") or os.path.isabs(rel):
            return False
        if os.path.normpath(rel).split("/")[0] in ("..", ""):
            return False
        if ".." in rel.split("/"):
            return False
    return True


def read_installed_lock(prefix):
    """The installed record, or None when it cannot be trusted to be one."""
    try:
        with open(os.path.join(prefix, "site.lock.json")) as handle:
            lock = json.load(handle)
    except (OSError, ValueError):
        return None
    if not isinstance(lock, dict) or not isinstance(lock.get("files"), dict):
        return None
    if not all(isinstance(rel, str) for rel in lock["files"]):
        return None
    if not names_only_payload_paths(lock):
        return None
    return lock


def unit_lines(prefix, spool, unit_dir):
    """One line per unit this build writes, saying whether the file under
    `unit_dir` is the one this build renders. Reported, not judged: unit
    files are not in the lock, and a unit an operator overrode with a
    drop-in is still this file. All four, so a node that lost the journal
    copy's pair is visible without root (ADR-0044)."""
    lines = []
    for name, text in all_units(prefix, spool):
        path = os.path.join(unit_dir, name)
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            lines.append("%s: ABSENT" % path)
            continue
        except OSError as exc:
            lines.append("%s: could not be read (%s)"
                         % (path, exc.strerror or exc))
            continue
        with os.fdopen(fd, encoding="utf-8", errors="replace") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                lines.append("%s: not a regular file" % path)
                continue
            have = fh.read()
        lines.append("%s: %s" % (path, "as this build renders it"
                                 if have == text else "DIFFERS from what "
                                 "this build renders"))
    return lines


def system_verify(args, out=None):
    """Compare the installed tree against the record it was built from.

    Reads the record; takes no behavior from it. Nothing here decides, writes,
    repairs or changes an exit code elsewhere, so ADR-0013's rule that the node
    has no configuration parser is untouched in the part that matters: the
    reaper's rejected JSON reader was rejected because its parse failure had no
    right answer, since an empty mount list reads as a clean bill of health.
    Here, refusing to answer IS the right answer, and it is exit 4.

    Deliberately never checks for root. Every installed file is world-readable
    by decision (ADR-0012), and on a shared node the people whose PATH this
    tool changed should be able to check that the guard refusing their command
    is the guard that was reviewed.
    """
    out = sys.stdout if out is None else out
    prefix = args.prefix

    if not os.path.isdir(prefix):
        out.write("walk-blocker verify: %s is not a directory; nothing is "
                  "installed here.\n" % prefix)
        return VERIFY_UNKNOWN

    lock = read_installed_lock(prefix)
    if lock is None:
        out.write("walk-blocker verify: %s/site.lock.json is missing, or is not "
                  "a record this can read,\n" % prefix)
        out.write("  or it names a path that is no part of the payload. "
                  "Without a record it can\n")
        out.write("  trust there is nothing to compare against, which is not "
                  "the same as a clean install.\n")
        return VERIFY_UNKNOWN

    lines, checked, unknown = verify_lines(prefix, lock)

    out.write("walk-blocker verify: %s\n" % prefix)
    out.write("  built by walk-blocker %s, schema %s, payload %s\n"
              % (lock.get("walk_blocker_version"), lock.get("schema_version"),
                 lock.get("version")))
    out.write("  site_sha256 %s\n" % lock.get("site_sha256"))
    out.write("  contents only: modes and ownership are asserted at install, "
              "not here.\n")
    out.write("  a record beside what it describes cannot detect an edit to "
              "both; see the runbook.\n")
    spool = getattr(args, "spool_dir", None)
    if spool:
        # Reported, not judged: no line here changes the exit code.
        grant_lines = spool_read_grant_lines(spool, spool_gid_or_none(spool))
        if grant_lines:
            out.write("  beyond the %s group, the spool's ACLs say:\n"
                      % DEFAULT_SPOOL_GROUP)
            for line in grant_lines:
                out.write("    %s\n" % line)
        else:
            out.write("  no named ACL entry grants read on the spool beyond "
                      "the %s group.\n" % DEFAULT_SPOOL_GROUP)
    unit_dir = getattr(args, "unit_dir", None)
    if spool and unit_dir and REAPER_ACTION in REAPER_FLAGS:
        # Reported, not judged, like the ACL lines above.
        out.write("  the systemd units, beside what this build renders:\n")
        for line in unit_lines(prefix, spool, unit_dir):
            out.write("    %s\n" % line)
    out.write("\n")
    for line in lines:
        out.write(line + "\n")
    if lines:
        out.write("\n")
    out.write("%d file(s) checked, %d finding(s), %d could not be read.\n"
              % (checked, len([l for l in lines if not l.startswith("unchecked:")]),
                 unknown))

    if any(not line.startswith("unchecked:") for line in lines):
        return VERIFY_DRIFT
    if unknown:
        return VERIFY_UNKNOWN
    return VERIFY_OK


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    parser = argparse.ArgumentParser(
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description=BANNER + "\n\n" + __doc__.splitlines()[0])
    # Outside the required mode group on purpose: argparse's version action
    # exits during parsing, before the group is enforced, so `--version`
    # answers on its own. Not a path argument and not a mode -- ADR-0005 is
    # about where this installer can be POINTED, and this points nowhere.
    parser.add_argument("--version", action="version",
                        version="%s\nwalk-blocker %s" % (BANNER, __version__))
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--system", action="store_true",
                      help="system-wide install (root-owned)")
    mode.add_argument("--uninstall", action="store_true",
                      help="reverse a --system install (root-owned)")
    # A mode, not a path argument: it points nowhere, reads the same compiled
    # prefix as everything else here, and needs no privilege.
    mode.add_argument("--verify", action="store_true",
                      help="compare the installed files against the record "
                           "they were built from; writes nothing")
    parser.add_argument("--dry-run", action="store_true",
                        help="with --system or --uninstall: make every check "
                             "and print the commands without running any of "
                             "them; writes nothing and needs no privilege")
    args = parser.parse_args(argv)

    # The eight locations are deliberately NOT options. argparse rejects
    # `--prefix` with "unrecognized arguments" and exit 2, which is the
    # point: the guarantee is that this command cannot be pointed somewhere
    # else, not that it validates being pointed somewhere else.
    for attr, value in sorted(default_paths().items()):
        setattr(args, attr, value)

    if args.verify:
        # Rejected rather than ignored. `--verify --dry-run` reads as a
        # safer verify, and there is no such thing: a caller who believes
        # the plain one writes something has misunderstood what to run.
        if args.dry_run:
            parser.error("--verify writes nothing, so a dry run is the same run")
        return system_verify(args)
    if args.uninstall:
        return system_uninstall(args)
    return system_execute(args)


if __name__ == "__main__":
    sys.exit(main())
