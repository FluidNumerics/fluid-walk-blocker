"""deploy.py's orchestration: the root+approval gate, what it hands to
install.sh and systemd, and the literals it reads instead of arguments.

install.sh's own correctness (the hooks, the symlink farm, verification) is
tests/test_install.py's job. Here we check that deploy.py asks for the right
things in the right order, refuses the same things in preview and in
execute, and writes correct unit files -- so systemctl calls are recorded
rather than actually run (no real systemd in CI), matching how `_is_root` is
monkeypatched rather than requiring real root.

The module under test is the STAMPED deployer (see `_deploy_helpers`): the
in-tree `node/deploy.py` with a fictional site's values compiled in,
imported from a scratch directory the way the payload lays it out. Every
path a test moves a constant to is under tmp; every literal the shape tests
read is the example site's (ADR-0014).
"""

import argparse
import contextlib
import errno
import functools
import grp
import hashlib
import io
import json
import os
import py_compile
import re
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import types

import pytest

from _deploy_helpers import (EXAMPLE_SITE, REQUIRED_SOURCES, ROOT,
                             example_site_sha256, load_stamped_deploy,
                             site_values, source_text,
                             stamped_text, write_stamped_deploy)
from _install_helpers import Layout, stamped_install
from _node_helpers import load_module
import walk_blocker
from walk_blocker import build, stamp

VALUES = site_values()
deploy = load_stamped_deploy(VALUES)

# The machine id the autouse fixture writes, and so the one directory under
# each journal root the grant covers (ADR-0026).
JOURNAL_MACHINE = "0123456789abcdef0123456789abcdef"


def _old_dropin(gid):
    """The journal drop-in a payload built before ADR-0044 wrote, as it
    wrote it: the record of which gid it granted. No build writes one now;
    every install removes it and revokes that gid."""
    lines = [
        "# walk-blocker: the spool group reads the journal (ADR-0026).",
        "# Written by deploy.py. Removed by it, with the grant revoked, when",
        "# [install].journal_readable is turned off or on --uninstall.",
    ]
    for root in ("/var/log/journal", "/run/log/journal"):
        lines += [
            "a+ %s - - - - d:group:%d:r-x,group:%d:r-x" % (root, gid, gid),
            "a+ %s/%%m - - - - d:group:%d:r-x,group:%d:r-x" % (root, gid, gid),
            "a+ %s/%%m/*.journal* - - - - group:%d:r--" % (root, gid),
        ]
    return "\n".join(lines) + "\n"

# The test user's primary group: what the suite's spools are chgrp'd to.
SPOOL_GROUP = grp.getgrgid(os.getgid()).gr_name

# The interpreter the node actually has (ADR-0015), where this machine has
# one; the test interpreter otherwise, so the check still runs.
NODE_PYTHON = "/usr/bin/python3" if os.path.exists("/usr/bin/python3") else sys.executable

PATH_FLAGS = ("--prefix", "--unit-dir", "--spool-dir", "--audit",
              "--bashrc-file", "--zshenv-file", "--fish-conf-file")


def runs_installer(cmd):
    """A command that runs install.sh, as against one that only names it:
    the install also sets install.sh's mode with a `chmod`."""
    return cmd[0] != "chmod" and any("install.sh" in arg for arg in cmd)


def recording_run(calls, active_units=(), enabled_units=(), installer_rc=0):
    """A `run` stub that records commands and models systemd honestly.

    Both state queries are answered with the state WORD, because that is
    what deploy.py reads. For `is-active`, a non-zero exit can also mean a
    bus error, so the exit code alone cannot distinguish "not running" from
    "could not tell". Defaults model the common case: nothing running,
    nothing enabled. Pass `active_units` for a unit that refused to stop,
    `enabled_units` for one whose `disable` left the enablement symlink
    behind -- the shape that used to slip past an is-active-only check.
    `installer_rc` is what `install.sh --system` exits with.
    """
    def fake_run(cmd, check=True, capture=True, dry_run=False, env=None):
        calls.append(cmd)
        returncode, stdout = 0, ""
        if cmd[-1] == "--system" and runs_installer(cmd):
            returncode = installer_rc
        if cmd[:2] == ["systemctl", "is-active"]:
            if cmd[-1] in active_units:
                returncode, stdout = 0, "active\n"
            else:
                returncode, stdout = 3, "inactive\n"
        elif cmd[:2] == ["systemctl", "show"]:
            if cmd[2] in enabled_units:
                returncode, stdout = 0, "enabled\n"
            else:
                returncode, stdout = 0, "disabled\n"
        return subprocess.CompletedProcess(cmd, returncode, stdout, "")
    return fake_run


def pass_uninstall_checks(monkeypatch, prefix):
    """Satisfy the uninstall guards: trusted chain, and a marked directory.

    The chain is stubbed for the same reason as on the install path -- a tmp
    tree's ancestors are user-owned -- but the marker is a real file, since
    that check is about what is on disk.
    """
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda p, trusted_uids=(0,), trusted_gids=(): [])
    monkeypatch.setattr(deploy, "unowned_by", lambda root, uid=0: [])
    os.makedirs(prefix, exist_ok=True)
    open(os.path.join(prefix, deploy.PAYLOAD_MARKER), "w").close()
    # The configuration the module was stamped from, installed as the build
    # would install it: the uninstall hashes it against SITE_SHA256.
    shutil.copyfile(EXAMPLE_SITE, os.path.join(prefix, "site.toml"))
    # The teardown runs the DEPLOYED helper, so it has to be there.
    staged = os.path.join(prefix, "shim")
    os.makedirs(staged, exist_ok=True)
    for name in ("install.sh", "wrapped_names.sh"):
        open(os.path.join(staged, name), "w").close()


def pass_payload_checks(monkeypatch):
    """Stub the payload's check against its own record (ADR-0029) to a pass.

    The module under test is loaded from a scratch directory holding only
    `deploy.py`, so REPO is a payload with nothing in it, and a recorded
    `run` copies nothing into the snapshot either: the real check would
    refuse both, correctly. Its own tests build a real payload instead. A
    function on the module, never an environment variable (ADR-0013).
    """
    monkeypatch.setattr(deploy, "payload_blockers",
                        lambda root, privileged: ([], []))


def pass_prefix_checks(monkeypatch):
    """Stub the path-trust checks to their post-install answers.

    Ownership is driven by real uids, and a test running as an ordinary user
    in a tmp directory can satisfy neither the chain nor `unowned_by`: every
    ancestor of `tmp_path` is owned by the test user, which is exactly what
    the chain check is for. Each has its own tests below.

    WHAT THIS STUB HIDES: with it in place no test can exercise the REAL
    traversability check through `system_execute`/`system_preview`. Use
    `pass_ownership_checks()` with the `traversable_root` fixture when the
    caller-level behavior of the real check is what is under test.
    """
    monkeypatch.setattr(deploy, "unowned_by", lambda root, uid=0: [])
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda prefix, trusted_uids=(0,), trusted_gids=(): [])
    # pytest's tmp_path parent is 0700, so it is genuinely not traversable
    # by other users -- the check is right and the fixture is not the shape
    # it judges.
    monkeypatch.setattr(deploy, "untraversable_for_users", lambda prefix: [])
    pass_payload_checks(monkeypatch)
    # not_a_default() is deliberately NOT stubbed: the autouse _test_paths
    # fixture moves the constants to this tmp tree, so the real check runs
    # and passes for the right reason.


def pass_ownership_checks(monkeypatch):
    """`pass_prefix_checks()` MINUS the traversability stub. Ownership
    cannot be satisfied by an unprivileged test, so those two stay stubbed;
    traversability can be, given a tree whose ancestors really are
    traversable (`traversable_root`), and leaving it real is the point."""
    monkeypatch.setattr(deploy, "unowned_by", lambda root, uid=0: [])
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda prefix, trusted_uids=(0,), trusted_gids=(): [])
    pass_payload_checks(monkeypatch)


def unowned_by_here(tree):
    """`deploy.unowned_by` driven against the running user's own uid. The
    check exists to prove root ownership, which a test cannot create; what
    it can prove is the logic -- symlink escape, unreadable subtree, loose
    mode -- without privilege. Same dependency-injection reasoning ADR-0004
    records for `_is_root`."""
    return deploy.unowned_by(str(tree), uid=os.getuid())


@pytest.fixture(autouse=True)
def _test_paths(tmp_path, monkeypatch):
    """Point the compiled locations at this test's tmp tree.

    deploy.py has no path flags, so THIS is the entire test seam: the code
    reads module constants and the tests move them (ADR-0005). Autouse,
    because a test that forgot them would try to install into the example
    site's literal prefix for real.
    """
    _point_at_tmp(deploy, tmp_path, monkeypatch)


def _point_at_tmp(module, tmp_path, monkeypatch):
    """The autouse fixture's moves, applied to `module`: the suite's own
    stamped deployer, or one loaded from a copy of a built payload."""
    deploy = module
    monkeypatch.setattr(deploy, "DEFAULT_PREFIX", str(tmp_path / "prefix"))
    monkeypatch.setattr(deploy, "DEFAULT_UNIT_DIR", str(tmp_path / "unit-dir"))
    monkeypatch.setattr(deploy, "DEFAULT_TMPFILES_DIR", str(tmp_path / "tmpfiles-dir"))
    # journald's roots are module constants, not site values, and a test
    # must neither read the machine's real journal nor revoke an ACL on it.
    monkeypatch.setattr(deploy, "JOURNAL_ROOTS", (str(tmp_path / "journal"),))
    monkeypatch.setattr(deploy, "DEFAULT_SPOOL_DIR", str(tmp_path / "var-log"))
    monkeypatch.setattr(deploy, "DEFAULT_BASHRC_FILE", str(tmp_path / "bashrc"))
    monkeypatch.setattr(deploy, "DEFAULT_ZSHENV_FILE", str(tmp_path / "zshenv"))
    monkeypatch.setattr(deploy, "DEFAULT_FISH_CONF_FILE",
                        str(tmp_path / "fish-conf.fish"))
    monkeypatch.setattr(deploy, "DEFAULT_MANAGED_SETTINGS",
                        str(tmp_path / "managed-settings.d" / "walk-blocker.json"))
    # With the agent hook on, the install refuses unless `rg` resolves in
    # the compiled tool search path (ADR-0036). The suite gives it one here,
    # so no test depends on whether the machine running it has ripgrep.
    toolbin = tmp_path / "toolbin"
    toolbin.mkdir(exist_ok=True)
    (toolbin / "rg").write_text("#!/bin/sh\nexit 0\n")
    (toolbin / "rg").chmod(0o755)
    monkeypatch.setattr(deploy, "TOOL_SEARCH_PATH", str(toolbin))
    # stage_payload() stages under STAGING_PARENT, which is not writable by
    # a test in production. Same seam as the six above.
    staging_parent = tmp_path / "run"
    staging_parent.mkdir(exist_ok=True)
    monkeypatch.setattr(deploy, "STAGING_PARENT", str(staging_parent))
    # The reader group (ADR-0025) must resolve on the machine running the
    # suite, so it is the test user's own primary group -- the one a non-root
    # `fchown` may always name -- and the listed service groups are none.
    monkeypatch.setattr(deploy, "DEFAULT_SPOOL_GROUP", SPOOL_GROUP)
    monkeypatch.setattr(deploy, "TRUSTED_GROUPS", ())
    # The spool's owner is root in production and a function argument
    # everywhere, like `unowned_by`'s `uid=`: a test cannot create a
    # root-owned directory, so the spool writers are driven against the
    # test user's own uid. The logic under test -- no-follow opens, the
    # fstat, the group and mode -- is the same.
    for name in ("create_spool", "repair_spool", "spool_mode_repairs"):
        monkeypatch.setattr(deploy, name,
                            functools.partial(getattr(deploy, name), uid=os.getuid()))


@pytest.fixture
def traversable_root():
    """A tree an ordinary user really can traverse, unlike `tmp_path`.

    pytest hands out `tmp_path` under a 0700 per-user directory, so the real
    `untraversable_for_users()` flags its ancestors and is right to. This
    needs `o+x` on EVERY ancestor -- a directory under `/tmp` has that.
    `dir="/tmp"` is PINNED rather than left to `tempfile`'s default: with no
    `dir=` the parent comes from TMPDIR, which is the exact defect
    `STAGING_PARENT` exists to avoid. The precondition is still asserted,
    because pinning the parent does not prove the parent is traversable.
    """
    root = tempfile.mkdtemp(prefix="walk-blocker-caller-", dir="/tmp")
    try:
        os.chmod(root, 0o755)
        assert not deploy.untraversable_for_users(root), (
            "this fixture's whole purpose is a traversable chain; %s is not one"
            % root)
        yield root
    finally:
        shutil.rmtree(root, ignore_errors=True)


def _args(tmp_path, **overrides):
    """An args namespace as main() would build it -- from the constants.
    Reading deploy.default_paths() rather than restating the paths is what
    stops the fixture above and this helper from drifting apart: a test that
    overrides one value is visibly disagreeing with the installer, which is
    exactly what not_a_default() is there to catch."""
    ns = argparse.Namespace(dry_run=False, **deploy.default_paths())
    for key, value in overrides.items():
        setattr(ns, key, value)
    return ns


def _move_constants(monkeypatch, root, spool=None):
    """Point every compiled location under `root` (a `traversable_root`),
    the way the autouse fixture does for tmp_path."""
    for attr, value in (("PREFIX", "prefix"), ("UNIT_DIR", "unit-dir"),
                        ("TMPFILES_DIR", "tmpfiles-dir"),
                        ("BASHRC_FILE", "bashrc"), ("ZSHENV_FILE", "zshenv"),
                        ("FISH_CONF_FILE", "fish.conf"),
                        ("MANAGED_SETTINGS", "managed-settings.d/walk-blocker.json")):
        monkeypatch.setattr(deploy, "DEFAULT_" + attr, os.path.join(root, value))
    monkeypatch.setattr(deploy, "DEFAULT_SPOOL_DIR",
                        spool or os.path.join(root, "var-log"))
    staging = os.path.join(root, "run")
    os.makedirs(staging, exist_ok=True)
    monkeypatch.setattr(deploy, "STAGING_PARENT", staging)


def _previewed_command(out):
    """The constructed root command from a dry run's output."""
    return next(l for l in out.splitlines()
                if "--system" in l
                and os.path.join(deploy.REPO, "deploy.py") in l)


# --------------------------------------------------------------------------
# the stamped module
# --------------------------------------------------------------------------

def test_the_stamped_constants_are_carried_into_the_module(monkeypatch):
    """Every marker line resolves to the site's value, in the type the
    build emits: a bool stays a bool and an int an int, so `Persistent=`
    and the timeout arithmetic read the value and not its spelling. The
    autouse fixture is undone first, or this asserts things about
    tmp_path."""
    monkeypatch.undo()
    for name, key in (("DEFAULT_PREFIX", "install.prefix"),
                      ("DEFAULT_UNIT_DIR", "install.unit_dir"),
                      ("DEFAULT_SPOOL_DIR", "install.spool_dir"),
                      ("DEFAULT_AUDIT_FILENAME", "install.audit_filename"),
                      ("STAGING_PARENT", "install.staging_parent"),
                      ("DEFAULT_BASHRC_FILE", "hooks.bash.file"),
                      ("DEFAULT_ZSHENV_FILE", "hooks.zsh.file"),
                      ("DEFAULT_FISH_CONF_FILE", "hooks.fish.file"),
                      ("TIMER_SLOT", "timer.on_calendar"),
                      ("TIMER_ACCURACY_SEC", "timer.accuracy_sec"),
                      ("TRUSTED_TIMEOUT", "trusted_binaries.timeout"),
                      ("TRUSTED_SH", "trusted_binaries.sh"),
                      ("TRUSTED_PYTHON3", "trusted_binaries.python3"),
                      ("DISPLAY_NAME", "site.display_name")):
        assert getattr(deploy, name) == VALUES["site.toml:" + key], name
        assert isinstance(getattr(deploy, name), str), name
    for name, key in (("TIMER_RANDOMIZED_DELAY_SEC", "timer.randomized_delay_sec"),
                      ("TIMEOUT_START_SEC", "timer.timeout_start_sec"),
                      ("RELINK_TIMEOUT_S", "timer.relink_timeout_s"),
                      ("RELINK_KILL_AFTER_S", "timer.relink_kill_after_s")):
        assert getattr(deploy, name) == VALUES["site.toml:" + key], name
        assert type(getattr(deploy, name)) is int, name
    for name, key in (("HOOK_ENABLED_BASH", "hooks.bash.enabled"),
                      ("HOOK_ENABLED_ZSH", "hooks.zsh.enabled"),
                      ("HOOK_ENABLED_FISH", "hooks.fish.enabled"),
                      ("TIMER_PERSISTENT", "timer.persistent")):
        assert getattr(deploy, name) is VALUES["site.toml:" + key], name
    assert deploy.__version__ == walk_blocker.__version__


def test_the_in_tree_file_carries_sentinels_not_a_sites_values():
    """The tree is generic. Every marker line in `node/deploy.py` holds a
    placeholder the build replaces, so no location or slot in the tree can
    be mistaken for a site's, and a payload that was never stamped is
    unmistakable."""
    for marker in stamp.find_markers(source_text()):
        assert marker.value.startswith("'@@") and marker.value.endswith("@@'"), (
            marker.name, marker.value)


def test_the_consumers_row_matches_the_markers_in_the_file():
    """Three spellings of one set: the `CONSUMERS` row the build enforces,
    the `REQUIRED_SOURCES` this suite pins, and the markers actually in the
    file. A source in one and not the others is a literal nobody stamps or
    nobody checks."""
    in_file = set(m.source for m in stamp.find_markers(source_text()))
    assert in_file == set(REQUIRED_SOURCES)
    assert set(stamp.CONSUMERS["deploy.py"]) == set(REQUIRED_SOURCES)
    assert "deploy.py" in build.EXECUTABLE


def test_deploy_and_install_sh_are_stamped_from_the_same_keys():
    """The install <-> install.sh pair. Both files carry the spool, the
    audit filename and every hook file as literals, stamped from the same
    keys by the same build -- so the relink cannot re-assert a mode on one
    directory while the install asserts it on another, which is the
    divergence a hand-maintained default in each file allowed."""
    shared = {"site.toml:install.prefix", "site.toml:install.spool_dir",
              "site.toml:install.audit_filename",
              "site.toml:hooks.bash.file", "site.toml:hooks.bash.enabled",
              "site.toml:hooks.zsh.file", "site.toml:hooks.zsh.enabled",
              "site.toml:hooks.fish.file", "site.toml:hooks.fish.enabled"}
    assert shared <= set(stamp.CONSUMERS["deploy.py"])
    assert shared <= set(stamp.CONSUMERS["shim/install.sh"])


def test_a_stale_marker_is_reported_by_check_text():
    """`--check` is the oracle (ADR-0013): a payload stamped for one prefix
    and checked against a site that now says another is stale, by name."""
    text = stamped_text(VALUES)
    moved = dict(VALUES)
    moved["site.toml:install.prefix"] = "/opt/elsewhere/walk-blocker"
    findings = stamp.check_text(text, moved, "py", REQUIRED_SOURCES)
    assert len(findings) == 1, findings
    assert findings[0].startswith("stale: ") and "DEFAULT_PREFIX" in findings[0]
    assert "site.toml:install.prefix" in findings[0]


def test_a_missing_marker_is_louder_than_a_stale_one():
    """A marker that is renamed or deleted stops being stamped and stops
    being checked at the same instant, which is the one failure the gate
    must never report as success."""
    lines = [l for l in stamped_text(VALUES).splitlines(True)
             if "GENERATED from site.toml:timer.on_calendar" not in l]
    findings = stamp.check_text("".join(lines), VALUES, "py", REQUIRED_SOURCES)
    assert findings == ["missing: no `# GENERATED from site.toml:timer.on_calendar` marker"]


def test_deploy_is_runnable_by_the_nodes_own_interpreter(tmp_path):
    """No PEP 723 header and no `uv run` shebang: neither exists on the
    node, and this script runs there. Byte-compiled under the node's own
    interpreter, so a construct the workstation's Python accepts and the
    node's does not is caught here (ADR-0015)."""
    header = source_text()[:400]
    assert header.startswith("#!/usr/bin/env python3\n")
    assert "uv run" not in header
    assert "/// script" not in header
    proc = subprocess.run([NODE_PYTHON, "-m", "py_compile",
                           os.path.join(deploy.REPO, "deploy.py")],
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    py_compile.compile(os.path.join(deploy.REPO, "deploy.py"), doraise=True,
                       cfile=str(tmp_path / "deploy.pyc"))


def test_version_answers_without_a_mode():
    """`--version` is neither a mode nor a path: it answers on its own, on
    the node's interpreter, and names the payload's one version."""
    proc = subprocess.run([NODE_PYTHON, os.path.join(deploy.REPO, "deploy.py"),
                           "--version"], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip().splitlines()[-1] == "walk-blocker %s" % walk_blocker.__version__


@pytest.fixture(scope="module")
def built_payload(tmp_path_factory):
    out = tmp_path_factory.mktemp("build") / "payload"
    o, e = io.StringIO(), io.StringIO()
    code = build.build(EXAMPLE_SITE, str(out), out=o, err=e)
    assert code == 0, e.getvalue()
    return out


def test_the_built_payload_ships_deploy_py_executable_and_stamped(built_payload):
    """The build's own product: `deploy.py` at the payload root, 0755, byte-
    compiling under the node's interpreter, current for the site it was
    built from, and answering `--version` from the payload directory."""
    path = built_payload / "deploy.py"
    assert stat.S_IMODE(os.lstat(str(path)).st_mode) == 0o755
    text = path.read_text()
    assert "@@" not in text
    site = walk_blocker.config.load_site(EXAMPLE_SITE)
    values = stamp.SiteValues(site, walk_blocker.__version__,
                              example_site_sha256())
    assert stamp.check_text(text, values, "py", stamp.CONSUMERS["deploy.py"]) == []
    # The constant the uninstall compares against is the digest the lock
    # records, so a rebuild found by `provenance` matches by construction.
    lock = json.loads((built_payload / "site.lock.json").read_text())
    assert "SITE_SHA256 = %r" % lock["site_sha256"] in text
    proc = subprocess.run([NODE_PYTHON, str(path), "--version"],
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout.strip().splitlines()[-1] == "walk-blocker %s" % walk_blocker.__version__
    compiled = subprocess.run([NODE_PYTHON, "-m", "py_compile", str(path)],
                              capture_output=True, text=True)
    assert compiled.returncode == 0, compiled.stderr


# --------------------------------------------------------------------------
# the gate
# --------------------------------------------------------------------------

def test_deploy_system_preview_does_not_execute(tmp_path, monkeypatch):
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))
    args = _args(tmp_path)
    rc = deploy.system_preview(args)
    assert rc == 0
    assert not os.path.exists(args.prefix)
    assert not os.path.exists(args.bashrc_file)
    assert not os.path.exists(args.unit_dir)
    assert not os.path.exists(args.spool_dir)


def test_preview_names_a_command_that_can_actually_run(
        tmp_path, capsys, monkeypatch):
    """The preview is the one instruction handed to a root operator on a
    node with no `uv`. `sh deploy.py` is not a command; the interpreter
    named is the compiled one the unit itself runs under."""
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))
    deploy.system_preview(_args(tmp_path))
    out = capsys.readouterr().out

    assert "%s %s --system" % (
        deploy.TRUSTED_PYTHON3, os.path.join(deploy.REPO, "deploy.py")) in out
    assert "sh %s" % os.path.join(deploy.REPO, "deploy.py") not in out


def test_the_preview_runs_the_payloads_own_installer_preview(tmp_path, monkeypatch):
    """From the payload directory, with no path flags, through the trusted
    shell: install.sh carries the same literals and needs to be told
    nothing."""
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    assert deploy.system_preview(_args(tmp_path)) == 0
    assert calls == [[deploy.TRUSTED_SH,
                      os.path.join(deploy.REPO, "shim", "install.sh"),
                      "--system", "--dry-run"]]


def test_deploy_system_refuses_without_root(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: False)
    args = _args(tmp_path)
    rc = deploy.system_execute(args)
    assert rc == 3
    assert not os.path.exists(args.prefix)
    assert not os.path.exists(args.unit_dir)


def test_deploy_system_uninstall_requires_root_only(tmp_path, monkeypatch,
                                                    capsys):
    """Reversing a control is the safer direction. The uninstall that WRITES
    needs proof of root, which since ADR-0021 is the whole of the install's
    gate too."""
    args = _args(tmp_path)

    monkeypatch.setattr(deploy, "_is_root", lambda: False)
    assert deploy.system_uninstall(args) == 3

    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_uninstall_checks(monkeypatch, args.prefix)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    assert deploy.system_uninstall(args) == 0
    assert any(c[:3] == ["systemctl", "disable", "--now"] for c in calls)
    assert any("--uninstall" in c for c in calls)
    # The writing run still says it removed; only the dry run may not
    # (issue #109).
    out = capsys.readouterr().out
    assert "\nremoved. " in out and "dry run" not in out, out


def test_the_uninstall_dry_run_needs_no_root_and_writes_nothing(
        tmp_path, monkeypatch, capsys):
    """Issue #53: a dry uninstall writes nothing, so it needs no privilege,
    for the reason ADR-0021 gave the install's dry run. Every command is a
    dry run, and nothing on disk changes. The writing uninstall is still
    exit 3 without root. This fails before the fix with 3."""
    monkeypatch.setattr(deploy, "_is_root", lambda: False)
    args = _args(tmp_path, dry_run=True)
    pass_uninstall_checks(monkeypatch, args.prefix)
    before = sorted(os.walk(str(tmp_path)))
    dry = []

    def dry_only(cmd, check=True, capture=True, dry_run=False, env=None):
        dry.append((cmd, dry_run))
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(deploy, "run", dry_only)
    assert deploy.system_uninstall(args) == 0
    # Every command is a dry run but one: the helper's own hook preview
    # (issue #219), which is itself a dry run and writes nothing.
    real = [cmd for cmd, was_dry in dry if not was_dry]
    assert real == [[deploy.TRUSTED_SH,
                     os.path.join(args.prefix, "shim", "install.sh"),
                     "--uninstall", "--dry-run"]], dry
    assert len(dry) > 1, dry
    assert sorted(os.walk(str(tmp_path))) == before, "a dry run wrote"
    out = capsys.readouterr().out
    assert "NOT CHECKED" not in out
    # Issue #109: it used to end "removed.", over a removal that never ran.
    assert "removed" not in out, out
    assert "dry run: nothing was changed" in out, out

    assert deploy.system_uninstall(_args(tmp_path)) == 3


def _locked_prefix(tmp_path, monkeypatch):
    """A prefix under a parent this user may not search: the stat every
    uninstall check starts with answers EACCES."""
    locked = tmp_path / "locked"
    prefix = str(locked / "prefix")
    monkeypatch.setattr(deploy, "DEFAULT_PREFIX", prefix)
    pass_uninstall_checks(monkeypatch, prefix)
    os.chmod(str(locked), 0)
    return locked


@pytest.mark.skipif(os.getuid() == 0, reason="root is not denied a stat")
def test_an_uninstall_dry_run_names_what_it_could_not_check(
        tmp_path, monkeypatch, capsys):
    """Unprivileged, EACCES is not an answer about the install: it is named
    under NOT CHECKED, the ADR-0027 configuration check among them, and the
    dry run goes on and exits 0. With privilege the same answer refuses,
    exit 6, with nothing run."""
    locked = _locked_prefix(tmp_path, monkeypatch)
    try:
        monkeypatch.setattr(deploy, "_is_root", lambda: False)
        monkeypatch.setattr(deploy, "run", recording_run([]))
        assert deploy.system_uninstall(_args(tmp_path, dry_run=True)) == 0
        out = capsys.readouterr().out
        assert "NOT CHECKED" in out, out
        block = out.split("NOT CHECKED", 1)[1]
        assert "site.toml (configuration, ADR-0027): could not be checked " \
            "as this user" in block, block
        assert deploy.PAYLOAD_MARKER in block, block

        calls = []
        monkeypatch.setattr(deploy, "_is_root", lambda: True)
        monkeypatch.setattr(deploy, "run", recording_run(calls))
        assert deploy.system_uninstall(_args(tmp_path, dry_run=True)) == 6
        assert calls == [], calls
        assert "could not be made even as root" in capsys.readouterr().err
    finally:
        os.chmod(str(locked), 0o700)


# --------------------------------------------------------------------------
# the uninstall dry run's hook preview (issue #219)
# --------------------------------------------------------------------------

UNINSTALL_PREVIEW_BEGIN = "# >>> walk-blocker >>>"
UNINSTALL_PREVIEW_END = "# <<< walk-blocker <<<"


def _stage_real_helper(tmp_path, stat_body=None):
    """The deployed helper as a REAL stamped install.sh under the prefix,
    for a fictional site whose hook files are the ones this module's
    constants name, and a closed PATH for it to run on. Returns
    `(layout, env)`. `stat_body` replaces the stand-in `stat`, which
    otherwise answers root 0755 for every path, the post-install state a
    tmp tree cannot have."""
    import _install_helpers as H
    layout = stamped_install(tmp_path)
    assert str(layout.bashrc) == deploy.DEFAULT_BASHRC_FILE
    assert str(layout.prefix) == deploy.DEFAULT_PREFIX
    H.populate_bin(layout.toolbin, stat_body=stat_body or H.STAT_ROOT_755)
    return layout, H.sandbox_env(layout, layout.toolbin)


def _uninstall_dry_run(tmp_path, monkeypatch, env):
    monkeypatch.setattr(deploy, "_is_root", lambda: False)
    args = _args(tmp_path, dry_run=True)
    return deploy.system_uninstall(args, env=env)


def test_the_uninstall_dry_run_previews_each_hook_file(
        tmp_path, monkeypatch, capsys):
    """End to end through the deployed helper: each hook file the build
    knows, with what the teardown would do to it. The unclosed marker is
    predicted, and the dry run still exits 0: the teardown completes
    around it, and a dry run never claims the units were removed."""
    pass_uninstall_checks(monkeypatch, deploy.DEFAULT_PREFIX)
    layout, env = _stage_real_helper(tmp_path)
    layout.bashrc.write_text("%s\nx\n%s\n# stock\n"
                             % (UNINSTALL_PREVIEW_BEGIN, UNINSTALL_PREVIEW_END))
    layout.zshenv.write_text("# stock\n%s\nx\n" % UNINSTALL_PREVIEW_BEGIN)
    before = sorted(os.walk(str(tmp_path)))
    contents = [p.read_bytes() for p in (layout.bashrc, layout.zshenv)]

    assert _uninstall_dry_run(tmp_path, monkeypatch, env) == 0
    out = capsys.readouterr().out
    assert sorted(os.walk(str(tmp_path))) == before, "a dry run wrote"
    assert [p.read_bytes() for p in (layout.bashrc, layout.zshenv)] == contents
    assert ("#   hook: hooks.bash.file %s (enabled): strip walk-blocker's "
            "block" % layout.bashrc) in out, out
    assert ("#   hook: hooks.zsh.file %s (enabled): leave untouched, and "
            "exit 8" % layout.zshenv) in out, out
    assert ("#   hook: hooks.fish.file %s (enabled): leave alone: the file "
            "is absent" % layout.fishconf) in out, out
    assert "exits 8 (issue #218)" in out, out
    # After the command the real run executes, which is still printed.
    teardown = out.index("would run: %s %s --uninstall"
                         % (deploy.TRUSTED_SH, layout.script))
    assert teardown < out.index("#   hook: "), out
    assert "dry run: nothing was changed" in out, out


@pytest.mark.skipif(os.getuid() == 0, reason="root reads every file")
def test_the_uninstall_dry_run_names_a_hook_file_it_could_not_read(
        tmp_path, monkeypatch, capsys):
    pass_uninstall_checks(monkeypatch, deploy.DEFAULT_PREFIX)
    layout, env = _stage_real_helper(tmp_path)
    layout.bashrc.write_text("%s\nx\n%s\n" % (UNINSTALL_PREVIEW_BEGIN,
                                              UNINSTALL_PREVIEW_END))
    os.chmod(str(layout.bashrc), 0)
    try:
        assert _uninstall_dry_run(tmp_path, monkeypatch, env) == 0
    finally:
        os.chmod(str(layout.bashrc), 0o644)
    out = capsys.readouterr().out
    assert ("#   hook: hooks.bash.file %s (enabled): NOT CHECKED: it is not "
            "readable to this account" % layout.bashrc) in out, out


def test_the_uninstall_dry_run_refuses_where_the_helper_would(
        tmp_path, monkeypatch, capsys):
    """A refusal predicted by the helper is this dry run's refusal, 6, like
    the install's dry run when install.sh's refuses -- not a clean preview
    with a note in it. Nothing after the check is printed as a command."""
    pass_uninstall_checks(monkeypatch, deploy.DEFAULT_PREFIX)
    owned = ('#!/bin/sh\ncase "$3" in\n  %s) printf "1000 644\\n" ;;\n'
             '  *) printf "0 755\\n" ;;\nesac\n'
             % os.path.join(str(tmp_path), "bashrc"))
    layout, env = _stage_real_helper(tmp_path, stat_body=owned)
    layout.bashrc.write_text("%s\nx\n%s\n" % (UNINSTALL_PREVIEW_BEGIN,
                                              UNINSTALL_PREVIEW_END))

    assert _uninstall_dry_run(tmp_path, monkeypatch, env) == 6
    captured = capsys.readouterr()
    assert "owned by uid 1000, not root" in captured.out, captured
    assert "uninstall dry run refused (exit 3)" in captured.err, captured
    assert "would run" not in captured.out, captured
    assert "dry run: nothing was changed" not in captured.out, captured


@pytest.mark.skipif(os.getuid() == 0, reason="root searches a mode-0 directory")
@pytest.mark.parametrize("hook", ["bash", "fish"])
@pytest.mark.parametrize("open_untrusted, want", [(True, 6), (False, 0)])
def test_the_uninstall_dry_run_agrees_with_the_helper_under_a_hidden_path(
        tmp_path, monkeypatch, capsys, hook, open_untrusted, want):
    """`open/locked/sub/<hook file>`, `locked` unsearchable to this account,
    for the bash hook and the ENABLED fish drop-in. deploy.py cannot stat
    the hook path, so it names it NOT CHECKED and keeps it out of its own
    path checks; the helper's preview walks the part of the chain this
    account can see, predicting the writing deploy.py, which walks every
    hook file's chain, the enabled drop-in's included. An untrusted `open`
    is then a refusal through the helper (6, root's answer too), and a
    trusted one is NOT CHECKED in both places (0)."""
    import _install_helpers as H
    opn = tmp_path / "open"
    locked = opn / "locked"
    (locked / "sub").mkdir(parents=True)
    path = locked / "sub" / ("bashrc" if hook == "bash" else "walk.fish")
    if hook == "bash":
        path.write_text("%s\nx\n%s\n" % (UNINSTALL_PREVIEW_BEGIN,
                                         UNINSTALL_PREVIEW_END))
        monkeypatch.setattr(deploy, "DEFAULT_BASHRC_FILE", str(path))
        layout = Layout(tmp_path, bashrc=path)
    else:
        path.write_text("# walk-blocker -- generated by install.sh, do not "
                        "edit by hand.\n")
        monkeypatch.setattr(deploy, "DEFAULT_FISH_CONF_FILE", str(path))
        layout = Layout(tmp_path, fishconf=path)
    pass_uninstall_checks(monkeypatch, deploy.DEFAULT_PREFIX)
    stamped_install(tmp_path, layout=layout)
    assert layout.values["site.toml:hooks.%s.enabled" % hook] is True
    stat_body = ('#!/bin/sh\ncase "$3" in\n'
                 '  %s) printf "%s\\n" ;;\n'
                 '  %s) printf "0 0\\n" ;;\n'
                 '  %s/*) exec %s "$@" ;;\n'
                 '  *) printf "0 755\\n" ;;\nesac\n'
                 % (opn, "1000 777" if open_untrusted else "0 755",
                    locked, locked, H.REAL_STAT))
    H.populate_bin(layout.toolbin, stat_body=stat_body)
    env = H.sandbox_env(layout, layout.toolbin)
    os.chmod(str(locked), 0)
    try:
        rc = _uninstall_dry_run(tmp_path, monkeypatch, env)
    finally:
        os.chmod(str(locked), 0o755)
    captured = capsys.readouterr()
    assert rc == want, captured
    if open_untrusted:
        assert "owned by uid 1000, not root" in captured.out, captured
        assert ("#   hook: hooks.%s.file %s (enabled): refuse, exit 3"
                % (hook, path)) in captured.out, captured
        assert "uninstall dry run refused (exit 3)" in captured.err, captured
    else:
        assert ("#   hook: hooks.%s.file %s (enabled): NOT CHECKED: a "
                "directory above it cannot be searched by this account"
                % (hook, path)) in captured.out, captured
        assert ("%s (paths): could not be checked as this user" % path
                in captured.out), captured


@pytest.mark.parametrize("rc", [64, 2, 1])
def test_a_helper_with_no_uninstall_dry_run_is_named_not_checked(
        tmp_path, monkeypatch, capsys, rc):
    """A deployed helper from before issue #219 answers 64. That is no
    prediction either way, so it is said, and the dry run carries on."""
    monkeypatch.setattr(deploy, "_is_root", lambda: False)
    args = _args(tmp_path, dry_run=True)
    pass_uninstall_checks(monkeypatch, args.prefix)

    def fake_run(cmd, check=True, capture=True, dry_run=False, env=None):
        if dry_run:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, rc, "", "")

    monkeypatch.setattr(deploy, "run", fake_run)
    assert deploy.system_uninstall(args) == 0
    out = capsys.readouterr().out
    assert "hook preview: NOT CHECKED" in out, out
    assert "exited %d" % rc in out, out


@pytest.mark.parametrize("rc", [126, 127])
def test_a_helper_that_could_not_be_run_is_not_blamed_on_its_release(
        tmp_path, monkeypatch, capsys, rc):
    """126 and 127 are the shell's numbers for a command it could not run
    (issue #194), not an answer from an older helper; the NOT CHECKED text
    says which, and relays the reason."""
    monkeypatch.setattr(deploy, "_is_root", lambda: False)
    args = _args(tmp_path, dry_run=True)
    pass_uninstall_checks(monkeypatch, args.prefix)

    def fake_run(cmd, check=True, capture=True, dry_run=False, env=None):
        if dry_run:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, rc, "", "sh: cannot run\n")

    monkeypatch.setattr(deploy, "run", fake_run)
    assert deploy.system_uninstall(args) == 0
    captured = capsys.readouterr()
    assert "hook preview: NOT CHECKED" in captured.out, captured
    assert "could not be run" in captured.out, captured
    assert "(exit %d)" % rc in captured.out, captured
    assert "release before issue #219" not in captured.out, captured
    assert "sh: cannot run" in captured.err, captured

@pytest.mark.skipif(os.getuid() == 0, reason="root is not denied a stat")
def test_a_helper_this_account_cannot_inspect_is_not_run(
        tmp_path, monkeypatch, capsys):
    """Run only once uninstall_helper() has proven it, as the writing run
    does. A helper this account may not even stat is not proven, so it is
    not run, and the hook preview is named as not checked."""
    monkeypatch.setattr(deploy, "_is_root", lambda: False)
    args = _args(tmp_path, dry_run=True)
    pass_uninstall_checks(monkeypatch, args.prefix)
    shim = os.path.join(args.prefix, "shim")
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    os.chmod(shim, 0)
    try:
        assert deploy.system_uninstall(args) == 0
    finally:
        os.chmod(shim, 0o755)
    assert ["--uninstall", "--dry-run"] not in [c[-2:] for c in calls], calls
    out = capsys.readouterr().out
    assert "hook preview: NOT CHECKED" in out, out


def test_the_cli_refuses_the_path_flags_it_used_to_accept():
    """The guarantee is that the command cannot be pointed elsewhere, not
    that it validates being pointed elsewhere. argparse exits 2."""
    for flag in PATH_FLAGS:
        proc = subprocess.run(
            [sys.executable, os.path.join(deploy.REPO, "deploy.py"),
             "--system", flag, "/tmp/somewhere"],
            capture_output=True, text=True)
        assert proc.returncode == 2, flag
        assert "unrecognized arguments" in proc.stderr, flag
        assert flag in proc.stderr, flag


def test_the_preview_runs_unprivileged_for_real_and_writes_nothing(
        traversable_root):
    """The preview path, end to end, as this unprivileged user: a stamped
    deployer beside a stamped installer, both for a fictional site laid out
    under a traversable root. It prints the whole plan, prints the rendered
    units, leaves the tree exactly as it found it -- and REFUSES, because a
    tree this account owns is not a chain root can be asked to install into
    and the install would refuse it. No stub anywhere: this is the run an
    operator does first, and what it must never do is advertise a command
    that is going to fail after the timer has been stopped.

    A passing end-to-end preview cannot be built without privilege: every
    ancestor an unprivileged test can create is owned by the test user, and
    that is precisely what `untrusted_prefix_chain()` exists to refuse. The
    advertised command's own shape is pinned by
    `test_the_previewed_command_is_the_command_that_installs`.
    """
    payload = os.path.join(traversable_root, "payload")
    layout = Layout(traversable_root,
                    prefix=os.path.join(traversable_root, "prefix"),
                    bashrc=os.path.join(traversable_root, "bashrc"),
                    zshenv=os.path.join(traversable_root, "zshenv"),
                    fishconf=os.path.join(traversable_root, "fish-conf.fish"),
                    spool=os.path.join(traversable_root, "var-log"),
                    toolbin=os.path.join(traversable_root, "usrbin"),
                    mount_table=os.path.join(traversable_root, "mounts"))
    stamped_install(traversable_root, dest=os.path.join(payload, "shim"),
                    layout=layout)
    values = site_values(**{
        "install.prefix": str(layout.prefix),
        "install.spool_dir": str(layout.spool),
        "install.spool_group": SPOOL_GROUP,
        "install.unit_dir": os.path.join(traversable_root, "unit-dir"),
        "install.staging_parent": os.path.join(traversable_root, "run"),
        "hooks.bash.file": str(layout.bashrc),
        "hooks.zsh.file": str(layout.zshenv),
        "hooks.fish.file": str(layout.fishconf),
    })
    script = write_stamped_deploy(values, payload)

    def snapshot():
        seen = set()
        for base, dirs, files in os.walk(traversable_root):
            for name in dirs + files:
                seen.add(os.path.join(base, name))
        return seen

    before = snapshot()
    proc = subprocess.run([NODE_PYTHON, script, "--system", "--dry-run"],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 6, proc.stdout + proc.stderr
    assert snapshot() == before, "a preview must leave the tree untouched"
    assert not os.path.exists(str(layout.prefix))
    assert not os.path.exists(str(layout.spool))

    out = proc.stdout
    # The whole plan is still printed: a refusal at the end is a refusal
    # with the reader told what was going to happen, not a bare exit.
    assert "System-wide install of walk-blocker Layer 1" in out
    assert not [l for l in out.splitlines()
                if l.lstrip("# ").strip().startswith("sh ")
                and "install.sh" in l and "--system" in l
                and "--relink" not in l and "--version" not in l]
    assert "OnCalendar=%s" % VALUES["site.toml:timer.on_calendar"] in out
    assert "ExecStart=%s %s/reaper.py %s --spool %s" % (
        deploy.TRUSTED_PYTHON3, layout.prefix,
        deploy.REAPER_FLAGS[VALUES["site.toml:reaper.action"]],
        layout.spool) in out
    # ...and no command is advertised under it.
    assert _previewed_lines(out, script) == [], out
    assert "the path is not trusted end to end" in proc.stderr, proc.stderr
    assert "would refuse too" in proc.stderr, proc.stderr


def test_the_preview_refuses_an_unmapped_action_without_a_traceback(
        traversable_root):
    """A stamped `REAPER_ACTION` outside the schema's enum can only come
    from a payload edited by hand past the build. The preview's job is still
    to print the plan and REFUSE at its payload check (exit 6, ADR-0029),
    not to die in a KeyError before that check is reached -- review round 1
    on this PR found it did. The units are not rendered, because there is
    no honest unit to show for a value this build does not map."""
    payload = os.path.join(traversable_root, "payload")
    layout = Layout(traversable_root,
                    prefix=os.path.join(traversable_root, "prefix"),
                    bashrc=os.path.join(traversable_root, "bashrc"),
                    zshenv=os.path.join(traversable_root, "zshenv"),
                    fishconf=os.path.join(traversable_root, "fish-conf.fish"),
                    spool=os.path.join(traversable_root, "var-log"),
                    toolbin=os.path.join(traversable_root, "usrbin"),
                    mount_table=os.path.join(traversable_root, "mounts"))
    stamped_install(traversable_root, dest=os.path.join(payload, "shim"),
                    layout=layout)
    values = site_values(**{
        "install.prefix": str(layout.prefix),
        "install.spool_dir": str(layout.spool),
        "install.spool_group": SPOOL_GROUP,
        "install.unit_dir": os.path.join(traversable_root, "unit-dir"),
        "install.staging_parent": os.path.join(traversable_root, "run"),
        "hooks.bash.file": str(layout.bashrc),
        "hooks.zsh.file": str(layout.zshenv),
        "hooks.fish.file": str(layout.fishconf),
        "reaper.action": "maim",
    })
    script = write_stamped_deploy(values, payload)

    proc = subprocess.run([NODE_PYTHON, script, "--system", "--dry-run"],
                          capture_output=True, text=True, timeout=60)
    assert proc.returncode == 6, proc.stdout + proc.stderr
    assert "Traceback" not in proc.stderr, proc.stderr
    assert "KeyError" not in proc.stderr, proc.stderr
    out = proc.stdout
    assert "System-wide install of walk-blocker Layer 1" in out
    # The whole note, not its first line: review round 2 narrowed what it
    # claims (the payload check refuses the edit unless the lock was
    # rewritten with it, ADR-0029), and the top-up round found that change
    # had no oracle -- the first line alone pinned nothing it said.
    assert (
        "# units are NOT rendered: the stamped reaper.action 'maim' is not a\n"
        "# value this build maps (kill, report). The payload was edited past its\n"
        "# build: the payload check below refuses it, unless its lock was\n"
        "# rewritten with it, the case ADR-0029 does not claim to catch.\n"
    ) in out, out
    assert "ExecStart=" not in out and "OnCalendar=" not in out, out
    assert _previewed_lines(out, script) == [], out


def _previewed_lines(out, script):
    return [l for l in out.splitlines()
            if "--system" in l and script in l]


# --------------------------------------------------------------------------
# unowned_by
# --------------------------------------------------------------------------

def test_unowned_by_accepts_a_tree_owned_by_the_expected_uid(tmp_path):
    tree = tmp_path / "payload"
    (tree / "shim").mkdir(parents=True)
    (tree / "shim" / "guard.sh").write_text("#!/bin/sh\n")
    (tree / "shim" / "guard.sh").chmod(0o755)
    (tree / "reaper.py").write_text("x\n")
    (tree / "reaper.py").chmod(0o644)

    assert unowned_by_here(tree) == []


def test_unowned_by_fails_closed_on_a_subtree_it_cannot_inspect(tmp_path):
    """A tree it could not read must never come back clean: `os.walk`
    swallows an unlistable directory unless you pass onerror."""
    tree = tmp_path / "payload"
    (tree / "hidden").mkdir(parents=True)
    (tree / "hidden" / "install.sh").write_text("#!/bin/sh\n")
    (tree / "hidden").chmod(0o000)
    try:
        offenders = unowned_by_here(tree)
        assert offenders, "an uninspectable subtree reported no offenders"
        assert any("could not be inspected" in o.reason for o in offenders), \
            offenders
    finally:
        (tree / "hidden").chmod(0o755)


def test_unowned_by_rejects_a_symlink_pointing_out_of_the_prefix(tmp_path):
    """`cp -a` copies a symlink as a symlink, `chown -R` reassigns only the
    link, and `chmod -R` skips links -- so a root-owned link to a
    user-writable file passed, and systemd executes the target."""
    outside = tmp_path / "elsewhere"
    outside.mkdir()
    (outside / "target.sh").write_text("#!/bin/sh\necho surprise\n")

    tree = tmp_path / "payload"
    (tree / "shim").mkdir(parents=True)
    escaping = tree / "shim" / "install.sh"
    escaping.symlink_to(outside / "target.sh")

    offenders = unowned_by_here(tree)
    assert [o for o in offenders
            if o.path == str(escaping)
            and o.code == deploy.UNOWNED_ESCAPING_SYMLINK], offenders


def test_unowned_by_allows_a_symlink_that_stays_inside_the_prefix(tmp_path):
    """install.sh's own symlink farm points at $prefix/shim/guard.sh. An
    in-tree link is fine: the walk reaches its target separately."""
    tree = tmp_path / "payload"
    (tree / "shim").mkdir(parents=True)
    guard = tree / "shim" / "guard.sh"
    guard.write_text("#!/bin/sh\n")
    guard.chmod(0o755)
    (tree / "bin").mkdir()
    (tree / "bin" / "find").symlink_to(guard)

    assert unowned_by_here(tree) == []


def test_unowned_by_flags_a_foreign_owner_and_a_writable_mode(tmp_path):
    tree = tmp_path / "payload"
    (tree / "shim").mkdir(parents=True)
    guard = tree / "shim" / "guard.sh"
    guard.write_text("#!/bin/sh\n")

    foreign = deploy.unowned_by(str(tree), uid=os.getuid() + 1)
    assert [o.path for o in foreign if o.path == str(guard)], foreign
    assert all(o.code == deploy.UNOWNED_FOREIGN_UID for o in foreign), foreign

    guard.chmod(0o775)
    writable = unowned_by_here(tree)
    assert [o for o in writable
            if o.path == str(guard)
            and o.code == deploy.UNOWNED_PERMISSIVE_MODE], writable


def test_unowned_by_flags_setuid_in_a_tree_root_executes_from(tmp_path):
    tree = tmp_path / "payload"
    tree.mkdir()
    odd = tree / "helper"
    odd.write_text("#!/bin/sh\n")
    odd.chmod(0o4755)
    assert [o for o in unowned_by_here(tree)
            if o.code == deploy.UNOWNED_SETUID], unowned_by_here(tree)


def test_unowned_by_checks_an_installed_file_not_only_a_directory(tmp_path):
    """`os.walk` yields nothing for a file, so the entries that go in as
    files would have passed unexamined."""
    lone = tmp_path / "reaper.py"
    lone.write_text("x\n")
    lone.chmod(0o644)
    assert unowned_by_here(lone) == []

    lone.chmod(0o666)
    assert [o for o in unowned_by_here(lone)
            if o.code == deploy.UNOWNED_PERMISSIVE_MODE], "a loose mode passed"

    assert deploy.unowned_by(str(lone), uid=os.getuid() + 1), \
        "a foreign owner passed"


# --------------------------------------------------------------------------
# ownership, staging and the install order
# --------------------------------------------------------------------------

def test_preview_prints_exactly_the_ownership_commands_execution_runs(
        tmp_path, monkeypatch, capsys):
    """These drifted once in the predecessor: the preview advertised a
    recursive chown of the prefix after execution had been scoped to the
    installed entries, so it documented the foot-gun the code avoids."""
    args = _args(tmp_path)
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))

    deploy.system_preview(args)
    previewed = capsys.readouterr().out

    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    assert deploy.system_execute(args) == 0

    # Under the prefix only: the prefix itself is widened to 0755 once every
    # check has passed, which is a step of its own and not one of these.
    executed = [c for c in calls if c[0] in ("chown", "chmod")
                and c[-1].startswith(args.prefix + "/")]
    assert executed == deploy.ownership_commands(args.prefix), executed
    for cmd in executed:
        assert " ".join(cmd) in previewed, "not in the preview: %s" % cmd
    assert "chown -R root:root %s\n" % args.prefix not in previewed


def test_recursive_mutations_are_aimed_at_the_installed_entries_not_the_prefix(
        tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 0

    recursive = [c for c in calls if c[:2] in (["chown", "-R"], ["chmod", "-R"])]
    assert recursive, calls
    for cmd in recursive:
        target = cmd[-1]
        assert target != args.prefix, "aimed at the prefix itself: %s" % cmd
        assert os.path.basename(target) in deploy.INSTALLED_ENTRIES, cmd
    for entry in deploy.INSTALLED_ENTRIES:
        assert any(c[-1] == os.path.join(args.prefix, entry)
                   for c in recursive), entry


def _installs_of(calls, args, name):
    target = os.path.join(args.prefix, name)
    return [c for c in calls if c[0] == "install" and c[-1] == target]


def test_the_readme_is_installed_where_the_hook_blocks_point(tmp_path,
                                                             monkeypatch):
    """The hook blocks tell every user to read $PREFIX/README.md. 0644,
    since it is read and never executed; in INSTALLED_ENTRIES so the
    ownership pass covers it and a rejected install removes it."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 0

    installs = _installs_of(calls, args, "README.md")
    assert len(installs) == 1, calls
    assert "0644" in installs[0], installs[0]
    assert installs[0][-2].endswith("README.md")
    assert "README.md" in deploy.INSTALLED_ENTRIES


def test_walk_job_is_installed_executable(tmp_path, monkeypatch):
    """The command every Layer 1 refusal advertises has to be ON the node,
    and executable by the users install.sh links it for -- not only by the
    root that installed it."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 0

    installs = _installs_of(calls, args, "walk-job")
    assert len(installs) == 1, calls
    assert "0755" in installs[0], installs[0]
    assert installs[0][-2].endswith("walk-job")
    assert "walk-job" in deploy.INSTALLED_ENTRIES


def test_the_site_record_and_the_survey_are_installed_readable(tmp_path,
                                                               monkeypatch):
    """site.toml and site.lock.json are the record of what was built --
    `cat` them to learn what is deployed (ADR-0013) -- and survey.py is run
    by an admin through the interpreter, so none of the three is
    executable. All in INSTALLED_ENTRIES, so the ownership pass covers them
    and a rejected install removes them."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 0

    for name in ("site.toml", "site.lock.json", "survey.py", "search_rules.py"):
        installs = _installs_of(calls, args, name)
        assert len(installs) == 1, (name, calls)
        assert installs[0][:3] == ["install", "-m", "0644"], installs[0]
        assert installs[0][-2].endswith(name)
        assert name in deploy.INSTALLED_ENTRIES
    assert _installs_of(calls, args, "reaper.py")[0][:3] == ["install", "-m", "0755"]


def test_every_payload_source_is_an_installed_entry_and_vice_versa():
    """What is copied is what is owned, chmodded and removed on refusal.
    The marker is the one installed entry that is not a payload source: it
    is generated into the snapshot."""
    sources = set(rel for rel, _d, _m in deploy.PAYLOAD_SOURCES)
    assert sources | {deploy.PAYLOAD_MARKER} == set(deploy.INSTALLED_ENTRIES)
    for rel, is_dir, _mode in deploy.PAYLOAD_SOURCES:
        real = os.path.join(ROOT, "examples", "payload", rel)
        assert os.path.isdir(real) == is_dir, rel


def test_the_copy_does_not_preserve_the_payloads_ownership(tmp_path, monkeypatch):
    """`cp -a` as root chowns each new file to the SOURCE's owner, and an
    already-open descriptor keeps its access across a later chown."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    assert deploy.system_execute(_args(tmp_path)) == 0
    copies = [c for c in calls if c[0] == "cp"]
    assert copies, calls
    for cmd in copies:
        assert "--no-preserve=ownership" in cmd, cmd


def test_the_payload_is_staged_root_only_and_widened_only_when_clean(
        tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 0

    staged = next(c for c in calls if c[:2] == ["install", "-d"])
    assert "0700" in staged, staged
    widen = next(i for i, c in enumerate(calls)
                 if c[:2] == ["chmod", "0755"] and c[-1] == args.prefix)
    installer = next(i for i, c in enumerate(calls)
                     if runs_installer(c))
    assert widen < installer, "widened before the guard is wired up, not after"

    strips = [c for c in calls if c[:2] == ["chmod", "-R"] and "a-s" in c]
    assert len(strips) == len(deploy.INSTALLED_ENTRIES), strips


def test_the_payload_is_made_readable_not_merely_unwritable(tmp_path,
                                                             monkeypatch):
    """`chmod -R go-w` only REMOVES bits. A payload unpacked under `umask
    077` arrives at 0700, passes unowned_by, passes a root-run verify --
    and then every user has a shim on PATH that none of them can execute."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 0

    modes = [c for c in calls if c[:2] == ["chmod", "-R"]]
    assert modes, calls
    for entry in deploy.INSTALLED_ENTRIES:
        target = os.path.join(args.prefix, entry)
        adds = [c for c in modes
                if c[-1] == target and any("a+rX" in a for a in c)]
        assert adds, "no mode is SET for %s, only removed: %s" % (entry, modes)


def test_a_symlinked_installed_entry_is_rejected_before_any_chmod(
        tmp_path, monkeypatch):
    """GNU `chmod -R` DEREFERENCES a symlink named as its operand, so a
    payload whose `shim` or `docs` is a link would have these commands
    rewrite modes throughout the target instead."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    args = _args(tmp_path)
    victim = tmp_path / "victim"
    victim.mkdir()
    os.makedirs(args.prefix, exist_ok=True)
    open(os.path.join(args.prefix, deploy.PAYLOAD_MARKER), "w").close()
    os.symlink(str(victim), os.path.join(args.prefix, "shim"))

    assert deploy.system_execute(args) == 5
    assert not any(c[:2] == ["chmod", "-R"] for c in calls), \
        "no recursive chmod may run once an entry is a symlink"
    assert not any(c[:2] == ["chown", "-R"] for c in calls), calls
    assert [c for c in calls if c[:2] == ["rm", "-rf"]], calls


def test_a_rejected_payload_is_removed_not_left_on_disk(tmp_path, monkeypatch):
    pass_payload_checks(monkeypatch)
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda p, trusted_uids=(0,), trusted_gids=(): [])
    monkeypatch.setattr(deploy, "untraversable_for_users", lambda prefix: [])
    monkeypatch.setattr(
        deploy, "unowned_by",
        lambda root, uid=0: [deploy.Unowned("%s/shim/guard.sh" % root,
                                            deploy.UNOWNED_FOREIGN_UID,
                                            "owned by uid 1000")])
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 5

    removed = [c[-1] for c in calls if c[:2] == ["rm", "-rf"]]
    for entry in deploy.INSTALLED_ENTRIES:
        assert os.path.join(args.prefix, entry) in removed, entry
    assert not any(c == ["chmod", "0755", args.prefix] for c in calls), \
        "a rejected prefix must stay root-only"


def _failing_rm(tmp_path, status):
    """A stand-in `rm` that fails with `status`, as one blocked by an
    immutable or busy entry would: the directory survives."""
    path = tmp_path / "failing-rm"
    path.write_text("#!/bin/sh\necho 'rm: cannot remove' >&2\nexit %d\n"
                    % status)
    path.chmod(0o755)
    return str(path)


@pytest.mark.parametrize("make_rm, status", [
    (lambda tmp_path: _failing_rm(tmp_path, 1), 1),
    (lambda tmp_path: str(tmp_path / "no-such-rm"), 127),
])
def test_a_failed_rm_before_a_directory_copy_ends_the_install(
        tmp_path, monkeypatch, capsys, make_rm, status):
    """Issue #221: a directory that survives its `rm -rf` would have `cp -a`
    copy INTO it, nesting the new payload under the old. The real run() is
    handed a failing or missing `rm` for that step; the install ends with
    rm's own status and no `cp` runs. Mutation: put check=False back, and
    `cp` runs and the install exits 0."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    real_run = deploy.run
    calls = []
    inner = recording_run(calls)
    rm = make_rm(tmp_path)

    def fake_run(cmd, check=True, capture=True, dry_run=False, env=None):
        if cmd[:2] == ["rm", "-rf"]:
            calls.append(cmd)
            return real_run([rm] + cmd[1:], check=check, capture=capture,
                            dry_run=dry_run, env=env)
        return inner(cmd, check=check, capture=capture, dry_run=dry_run,
                     env=env)
    monkeypatch.setattr(deploy, "run", fake_run)
    args = _args(tmp_path)
    with contextlib.redirect_stdout(io.StringIO()), \
            pytest.raises(SystemExit) as exc:
        deploy.system_execute(args)
    assert exc.value.code == status
    assert [c for c in calls if c[:2] == ["rm", "-rf"]], calls
    # The snapshot's own copies run earlier; none may land in the prefix.
    into_prefix = [c for c in calls if c[0] == "cp"
                   and c[-1].startswith(args.prefix + os.sep)]
    assert not into_prefix, into_prefix
    assert "failed: %s -rf " % rm in capsys.readouterr().err


def test_the_dry_run_still_lists_each_rm_before_its_copy(tmp_path, monkeypatch):
    """The dry run prints the same `rm -rf`, then `cp -a`, for every
    directory entry: check=True changes what a failure does, not the plan
    (issue #221)."""
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "system_preview", lambda args, env=None: 0)
    args = _args(tmp_path)
    args.dry_run = True
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert deploy.system_execute(args) == 0
    lines = out.getvalue().splitlines()
    for relative, is_dir, _mode in deploy.PAYLOAD_SOURCES:
        if not is_dir:
            continue
        target = os.path.join(args.prefix, relative)
        rm = lines.index("would run: rm -rf %s" % shlex.quote(target))
        assert lines[rm + 1].startswith("would run: cp -a ") \
            and lines[rm + 1].endswith(" " + shlex.quote(target)), lines[rm + 1]


def test_a_refusal_does_not_claim_a_removal_that_failed(
        tmp_path, monkeypatch, capsys):
    """Issue #221, second site: the ownership refusal said the payload had
    been removed whatever `rm -rf` returned. A failed removal is named and
    the message says so; the status stays 5. Mutation: ignore the status in
    _remove_installed_entries(), and "has been removed" is printed."""
    pass_payload_checks(monkeypatch)
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda p, trusted_uids=(0,), trusted_gids=(): [])
    monkeypatch.setattr(deploy, "untraversable_for_users", lambda prefix: [])
    monkeypatch.setattr(
        deploy, "unowned_by",
        lambda root, uid=0: [deploy.Unowned("%s/shim/guard.sh" % root,
                                            deploy.UNOWNED_FOREIGN_UID,
                                            "owned by uid 1000")])
    inner = recording_run([])
    stuck = None

    def fake_run(cmd, check=True, capture=True, dry_run=False, env=None):
        result = inner(cmd, check=check, capture=capture, dry_run=dry_run,
                       env=env)
        # Only the refusal's removal fails: the pre-copy one has passed.
        if cmd[:2] == ["rm", "-rf"] and cmd[-1] == stuck:
            return subprocess.CompletedProcess(cmd, 1, "", "")
        return result
    monkeypatch.setattr(deploy, "run", fake_run)

    args = _args(tmp_path)
    stuck = os.path.join(args.prefix, deploy.INSTALLED_ENTRIES[-1])
    with contextlib.redirect_stdout(io.StringIO()):
        assert deploy.system_execute(args) == 5
    err = capsys.readouterr().err
    assert "could not remove %s (rm exited 1)" % stuck in err, err
    assert "has been removed" not in err, err
    assert "NOT removed" in err, err


def test_deploy_refuses_to_wire_up_a_payload_it_could_not_make_root_owned(
        tmp_path, monkeypatch):
    """The whole of ADR-0004 rests on this, so a failure stops the install
    rather than being reported after the timer is already enabled."""
    pass_payload_checks(monkeypatch)
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda prefix, trusted_uids=(0,), trusted_gids=(): [])
    monkeypatch.setattr(deploy, "untraversable_for_users", lambda prefix: [])
    monkeypatch.setattr(
        deploy, "unowned_by",
        lambda root, uid=0: [deploy.Unowned("%s/shim/guard.sh" % root,
                                            deploy.UNOWNED_FOREIGN_UID,
                                            "owned by uid 1000")])

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 5

    assert not any(runs_installer(c) for c in calls), calls
    assert not any(c[:2] == ["systemctl", "enable"] for c in calls), calls
    assert not any(c[:2] == ["systemctl", "daemon-reload"] for c in calls), calls
    assert [c for c in calls if c[:2] == ["systemctl", "stop"]], \
        "the previous install's timer must be disarmed before the payload moves"
    assert not os.path.exists(os.path.join(args.unit_dir, deploy.TIMER_UNIT))


def test_deploy_reasserts_root_ownership_before_anything_runs_it(
        tmp_path, monkeypatch):
    """The unit runs install.sh as root on every poll, so the chown has to
    land before install.sh is invoked, not merely somewhere in the
    sequence."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    pass_prefix_checks(monkeypatch)

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 0

    def index_of(predicate):
        return next(i for i, c in enumerate(calls) if predicate(c))

    chown = index_of(lambda c: c[:2] == ["chown", "-R"] and "root:root" in c)
    chmod = index_of(lambda c: c[:2] == ["chmod", "-R"] and any("go-w" in a for a in c))
    installer = index_of(lambda c: runs_installer(c))
    # Copies INTO THE PREFIX: the spool's `install -d` deliberately lands
    # after the chown, and holds no payload.
    last_copy = max(i for i, c in enumerate(calls)
                    if c[0] in ("cp", "install")
                    and any(a.startswith(args.prefix) for a in c))

    assert last_copy < chown < installer, calls
    assert chmod < installer, calls


def test_the_ownership_check_covers_the_prefix_directory_itself(tmp_path,
                                                                monkeypatch):
    """Scoping the check to the installed entries would stop it examining
    the prefix DIRECTORY, whose owner can replace shim/ after the check and
    have the timer run it as root. The mutations stay scoped; the check
    does not."""
    pass_payload_checks(monkeypatch)
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda prefix, trusted_uids=(0,), trusted_gids=(): [])
    monkeypatch.setattr(deploy, "untraversable_for_users", lambda prefix: [])
    checked = []
    monkeypatch.setattr(
        deploy, "unowned_by",
        lambda root, uid=0: checked.append(root) or [])
    monkeypatch.setattr(deploy, "run", recording_run([]))

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 0
    assert args.prefix in checked, checked


def test_the_ownership_check_runs_again_after_the_installer(tmp_path,
                                                            monkeypatch):
    """install.sh creates $prefix/bin -- the directory that holds the shims
    -- after the first assertion."""
    pass_payload_checks(monkeypatch)
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda p, trusted_uids=(0,), trusted_gids=(): [])
    monkeypatch.setattr(deploy, "untraversable_for_users", lambda prefix: [])
    checked = []
    calls = []
    monkeypatch.setattr(
        deploy, "unowned_by",
        lambda root, uid=0: checked.append(len(calls)) or [])
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    assert deploy.system_execute(_args(tmp_path)) == 0
    installer = next(i for i, c in enumerate(calls)
                     if runs_installer(c))
    assert len(checked) >= 2, "the check runs once, before install.sh"
    assert any(at > installer for at in checked), \
        "no ownership check after install.sh created $prefix/bin"


def test_deploy_system_executes_when_root_and_approved(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    pass_prefix_checks(monkeypatch)

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 0

    assert any(c[0] == "install" and args.prefix in c for c in calls), calls
    assert any(
        runs_installer(c)
        and "--system" in c and "--dry-run" not in c
        for c in calls), calls
    assert any(c[:2] == ["systemctl", "daemon-reload"] for c in calls)
    assert any(c[:3] == ["systemctl", "enable", "--now"] for c in calls)

    service_path = os.path.join(args.unit_dir, deploy.SERVICE_UNIT)
    timer_path = os.path.join(args.unit_dir, deploy.TIMER_UNIT)
    assert os.path.exists(service_path)
    assert os.path.exists(timer_path)

    service_text = open(service_path).read()
    exec_start = next(
        line for line in service_text.splitlines()
        if line.startswith("ExecStart="))
    # The flag the site stated (ADR-0037), and nothing retired.
    assert "/reaper.py %s --spool " % deploy.REAPER_FLAGS[deploy.REAPER_ACTION] in exec_start
    assert "--kill-others" not in exec_start
    assert args.prefix in service_text
    assert "$HOME" not in service_text and "~" not in service_text

    timer_text = open(timer_path).read()
    assert "OnCalendar=%s" % deploy.TIMER_SLOT in timer_text
    assert "RandomizedDelaySec=%d" % deploy.TIMER_RANDOMIZED_DELAY_SEC in timer_text


def test_execute_runs_the_deployed_installer_without_path_flags(
        tmp_path, monkeypatch):
    """The install <-> install.sh pair: install.sh carries the same literals
    from the same build, so deploy.py hands it a mode and nothing else --
    from the DEPLOYED copy, through the trusted shell, on both arms."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 0
    installer = next(c for c in calls if runs_installer(c))
    assert installer == [deploy.TRUSTED_SH,
                         os.path.join(args.prefix, "shim", "install.sh"),
                         "--system"], installer

    pass_uninstall_checks(monkeypatch, args.prefix)
    calls.clear()
    assert deploy.system_uninstall(args) == 0
    teardown = next(c for c in calls if runs_installer(c))
    assert teardown == [deploy.TRUSTED_SH,
                        os.path.join(args.prefix, "shim", "install.sh"),
                        "--uninstall"], teardown


def test_a_hook_proof_failure_still_arms_the_reaper(
        tmp_path, monkeypatch, capsys):
    """#76. install.sh exits 4 when a required hook cannot be proven to fire,
    over a payload that is installed and passed every trust check. The units
    are written and the timer re-enabled -- Layer 1's upkeep must never take
    Layer 2 down -- and the deploy still exits 4, saying which layer runs.
    Mutation: raise on any nonzero install.sh exit, as before, and no enable
    is issued."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls, installer_rc=4))
    args = _args(tmp_path)
    assert deploy.system_execute(args) == deploy.INSTALL_HOOKS_UNPROVEN == 4
    enable = ["systemctl", "enable", "--now", deploy.TIMER_UNIT]
    assert enable in calls, calls
    # systemd must re-read the units this deploy just wrote before it can
    # enable them.
    assert ["systemctl", "daemon-reload"] in calls, calls
    assert calls.index(["systemctl", "daemon-reload"]) < calls.index(enable)
    assert os.path.exists(os.path.join(args.unit_dir, deploy.TIMER_UNIT))
    err = capsys.readouterr().err
    assert "Layer 2 is running" in err and "NOT proven" in err, err
    # install.sh exits at the proof, before it writes a best-effort hook;
    # "installed" alone would say otherwise.
    assert "best-effort hook" in err and "not written" in err, err
    assert "None" not in err.splitlines(), err


def _failing_systemctl(calls, failing, installer_rc):
    """recording_run, except that `failing` exits 5 and, like the real run(),
    raises SystemExit with that status under check=True."""
    inner = recording_run(calls, installer_rc=installer_rc)

    def fake_run(cmd, check=True, capture=True, dry_run=False, env=None):
        result = inner(cmd, check=check, capture=capture, dry_run=dry_run,
                       env=env)
        if cmd[:len(failing)] == failing:
            sys.stderr.write("failed: %s\n" % " ".join(cmd))
            if check:
                raise SystemExit(5)
            return subprocess.CompletedProcess(cmd, 5, "", "")
        return result
    return fake_run


@pytest.mark.parametrize("failing", [
    ["systemctl", "daemon-reload"],
    ["systemctl", "enable", "--now"],
])
def test_a_systemctl_failure_after_a_hook_proof_failure_says_both(
        tmp_path, monkeypatch, capsys, failing):
    """Issue #145, ruled: the command's own status wins over 4, because 4
    promises Layer 2 is running and a failed daemon-reload or enable means
    it is not known to be. The hook failure is still reported by deploy.py,
    not left to install.sh's stderr. Mutations: drop the notice, and "NOT
    proven" is missing; return 4 instead of re-raising, and no SystemExit."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run",
                        _failing_systemctl(calls, failing, installer_rc=4))
    with contextlib.redirect_stdout(io.StringIO()), \
            pytest.raises(SystemExit) as exc:
        deploy.system_execute(_args(tmp_path))
    assert exc.value.code == 5
    err = capsys.readouterr().err
    assert "Layer 1 NOT proven, and Layer 2 not known to be armed" in err, err
    # Neither claim may be stronger than a failed command proves: enable --now
    # can enable the timer and fail only to start it.
    assert "Layer 2 is running" not in err, err
    assert "NOT armed" not in err, err
    # Every claim the notice makes, whitespace flattened so a re-wrap is free.
    flat = " ".join(err.split())
    for claim in ("could not prove a required hook fires",
                  "%s is not known to be enabled or running" % deploy.TIMER_UNIT,
                  "neither layer can be relied on",
                  "The required hook is written but unproven",
                  "no best-effort hook was written"):
        assert claim in flat, (claim, err)
    # The notice follows run()'s own report of the command, not the reverse.
    assert err.index("failed: " + " ".join(failing)) \
        < err.index("NOT proven"), err


def test_a_systemctl_failure_with_the_hooks_proven_names_no_hook(
        tmp_path, monkeypatch, capsys):
    """The other half of #145: only an unproven hook adds the notice. With the
    hooks proven, a failed enable exits with its own status and says nothing
    about Layer 1."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", _failing_systemctl(
        [], ["systemctl", "enable", "--now"], installer_rc=0))
    with contextlib.redirect_stdout(io.StringIO()), \
            pytest.raises(SystemExit) as exc:
        deploy.system_execute(_args(tmp_path))
    assert exc.value.code == 5
    assert "NOT proven" not in capsys.readouterr().err


def _not_executable(tmp_path):
    path = tmp_path / "not-executable"
    path.write_text("#!/bin/sh\nexit 0\n")
    path.chmod(0o644)
    return str(path)


@pytest.mark.parametrize("make, status", [
    (lambda tmp_path: str(tmp_path / "no-such-command"), 127),
    (_not_executable, 126),
])
def test_a_command_that_cannot_start_exits_with_the_shell_s_status(
        tmp_path, capsys, make, status):
    """Issue #194, ruled: a command run() cannot start is reported like one
    that failed, `failed: <cmd>` and the reason on stderr, and exits the
    shell's status for it: 127 not found, 126 not executable. Mutation:
    drop the `except OSError`, and the OSError escapes pytest.raises."""
    cmd = [make(tmp_path), "--flag"]
    with pytest.raises(SystemExit) as exc:
        deploy.run(cmd)
    assert exc.value.code == status
    err = capsys.readouterr().err
    assert err.startswith("failed: %s --flag\n%s: " % (cmd[0], cmd[0])), err
    assert "Traceback" not in err, err


def test_an_uncaptured_command_that_cannot_start_reports_in_the_terminal_order(
        tmp_path, capsys):
    """check=True, capture=False: an uncaptured command that fails writes
    its own stderr to the terminal before run() prints `failed:`, so the
    reason of one that could not start takes the same place, once.
    Mutation: carry the reason in the result whenever check=True, and it
    prints after `failed:` instead."""
    missing = str(tmp_path / "no-such-command")
    with pytest.raises(SystemExit) as exc:
        deploy.run([missing], capture=False)
    assert exc.value.code == 127
    err = capsys.readouterr().err
    assert err == "%s: No such file or directory\nfailed: %s\n" % (
        missing, missing), err


def test_a_command_that_cannot_start_does_not_exit_under_check_false(
        tmp_path, capsys):
    """check=False callers (the uninstall's teardown, the units-down probe,
    the snapshot copy) judge the status themselves, as a shell script would
    judge $?; raising would skip the teardown after it. Captured or not, the
    reason is on the terminal and not in the result, because several of
    those callers never relay a captured stderr."""
    missing = str(tmp_path / "no-such-command")
    captured = deploy.run([missing], check=False)
    assert captured.returncode == 127
    assert captured.stderr == ""
    assert capsys.readouterr().err.startswith(missing + ": ")
    uncaptured = deploy.run([missing], check=False, capture=False)
    assert uncaptured.returncode == 127
    assert capsys.readouterr().err.startswith(missing + ": ")


def test_the_units_down_probe_shows_why_systemctl_did_not_answer(
        tmp_path, monkeypatch, capsys):
    """A captured check=False caller that does not relay stderr: the
    units-down probe. The reason reaches the terminal from run() itself,
    once, and the probe still refuses with 7. Mutation: carry the reason in
    the result's stderr under check=False, and it is lost here."""
    empty = tmp_path / "empty-bin"
    empty.mkdir()
    env = dict(os.environ, PATH=str(empty))
    assert deploy._units_are_down(env) == 7
    err = capsys.readouterr().err
    assert err.count("systemctl: No such file or directory") == 1, err
    assert "cannot confirm" in err, err


def test_a_snapshot_copy_that_cannot_start_names_the_reason_once(
        tmp_path, monkeypatch, capsys):
    """The snapshot's directory copy is check=False and relays a captured
    stderr itself. With `cp` missing from PATH, the reason is printed once
    (by run(), not again by the relay), then the copy's `failed:` line, and
    the payload check refuses with 6 (issue #194)."""
    module = _damage_and_stage(lambda payload: None, tmp_path, monkeypatch)
    bin_dir = tmp_path / "only-install"
    bin_dir.mkdir()
    (bin_dir / "install").symlink_to(shutil.which("install"))
    env = dict(os.environ, PATH=str(bin_dir))
    with pytest.raises(SystemExit) as exc:
        module.stage_payload(env=env, dry_run=False)
    assert exc.value.code == 6
    err = capsys.readouterr().err
    assert err.count("cp: No such file or directory") == \
        err.count("failed: cp -a"), err
    assert err.count("failed: cp -a") >= 1, err
    assert err.index("cp: No such file or directory") \
        < err.index("failed: cp -a"), err


def test_a_systemctl_that_cannot_start_still_gets_the_hook_notice(
        tmp_path, monkeypatch, capsys):
    """Issue #194, found by review of issue #145's fix: the `except
    SystemExit` around daemon-reload prints "Layer 1 NOT proven", and an
    OSError skipped it. Here the real run() is handed a systemctl that does
    not exist, and the handler fires on its 127."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    real_run = deploy.run
    inner = recording_run([], installer_rc=4)
    missing = str(tmp_path / "no-such-systemctl")

    def fake_run(cmd, check=True, capture=True, dry_run=False, env=None):
        if cmd == ["systemctl", "daemon-reload"]:
            return real_run([missing] + cmd[1:], check=check, capture=capture,
                            dry_run=dry_run, env=env)
        return inner(cmd, check=check, capture=capture, dry_run=dry_run,
                     env=env)
    monkeypatch.setattr(deploy, "run", fake_run)
    with contextlib.redirect_stdout(io.StringIO()), \
            pytest.raises(SystemExit) as exc:
        deploy.system_execute(_args(tmp_path))
    assert exc.value.code == 127
    err = capsys.readouterr().err
    assert err.index("failed: %s daemon-reload" % missing) \
        < err.index("Layer 1 NOT proven"), err


def test_a_journal_abort_does_not_hide_the_hook_notice(
        tmp_path, monkeypatch, capsys):
    """journal_step() runs run() with check=True, which raises SystemExit
    when the revoke of an earlier grant fails. The timer is already armed by then, so the
    operator must already have been told Layer 1 is not proven: the notice
    is the only thing that says so. And the abort does not take the exit
    status either: worst case wins, so it is 4 (issue #97, D2), with the
    journal's failure left on stderr by run() itself.
    Mutation: let the SystemExit propagate, and the deploy exits 11."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls, installer_rc=4))

    def aborting_journal_step(args, env=None):
        sys.stderr.write("failed: setfacl -R -P -x\n")
        raise SystemExit(11)

    monkeypatch.setattr(deploy, "journal_step", aborting_journal_step)
    assert deploy.system_execute(_args(tmp_path)) \
        == deploy.INSTALL_HOOKS_UNPROVEN == 4
    assert ["systemctl", "enable", "--now", deploy.TIMER_UNIT] in calls, calls
    err = capsys.readouterr().err
    assert "NOT proven" in err
    assert "failed: setfacl -R -P -x" in err, err


def test_a_journal_abort_without_a_hook_failure_keeps_its_own_status(
        tmp_path, monkeypatch):
    """The other half of D2: only an unproven hook outranks the journal
    step. With the hooks proven, its SystemExit is the deploy's status, as
    before. Mutation: swallow the SystemExit unconditionally, and this
    returns instead of raising."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))

    def aborting_journal_step(args, env=None):
        raise SystemExit(11)

    monkeypatch.setattr(deploy, "journal_step", aborting_journal_step)
    with contextlib.redirect_stdout(io.StringIO()), \
            pytest.raises(SystemExit) as exc:
        deploy.system_execute(_args(tmp_path))
    assert exc.value.code == 11


def test_a_hook_proof_failure_outranks_a_copy_timer_that_did_not_arm(
        tmp_path, monkeypatch):
    """Issue #97: worst case wins. When install.sh cannot prove a required
    hook (4) and the journal copy's timer cannot be armed, the deploy exits
    4, the more severe, and the copy's failure is reported on stderr only.
    Mutation: return copy_rc before hooks_unproven, and this exits 5."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    inner = recording_run(calls, installer_rc=4)

    def failing_copy_enable(cmd, **kw):
        if cmd == ["systemctl", "enable", "--now", deploy.COPY_TIMER_UNIT]:
            calls.append(cmd)
            raise SystemExit(5)
        return inner(cmd, **kw)

    monkeypatch.setattr(deploy, "run", failing_copy_enable)
    err = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(err):
        assert deploy.system_execute(_args(tmp_path)) \
            == deploy.INSTALL_HOOKS_UNPROVEN == 4
    assert "NOT proven" in err.getvalue()
    assert "%s is not known to be armed" % deploy.COPY_TIMER_UNIT \
        in err.getvalue(), err.getvalue()
    assert ["systemctl", "enable", "--now", deploy.TIMER_UNIT] in calls


def test_a_hook_proof_failure_does_not_bypass_the_ownership_gate(
        tmp_path, monkeypatch, capsys):
    """ADR-0008 and the runbook say exit 4 comes only after the post-install
    ownership check clears. When that check refuses, the deploy exits 9,
    writes no unit and enables no timer, whatever install.sh exited with."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []

    def unowned_after_install(root, uid=0):
        # The same check runs once BEFORE install.sh (exit 5, and it removes
        # the payload); only the run after it is under test here.
        ran = any(runs_installer(c) for c in calls)
        return [(root, "owner", "owned by uid 1000")] if ran else []

    monkeypatch.setattr(deploy, "unowned_by", unowned_after_install)
    monkeypatch.setattr(deploy, "run", recording_run(calls, installer_rc=4))
    args = _args(tmp_path)
    assert deploy.system_execute(args) == 9
    assert not [c for c in calls if c[:2] == ["systemctl", "enable"]], calls
    assert not os.path.exists(os.path.join(args.unit_dir, deploy.TIMER_UNIT))


def _exit_9_text(tmp_path, monkeypatch, capsys, offender):
    """stderr of a deploy whose post-install ownership check names
    `offender(prefix)`."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []

    def unowned_after_install(root, uid=0):
        ran = any(runs_installer(c) for c in calls)
        return [(offender(root), "owner", "owned by uid 1000")] if ran else []

    monkeypatch.setattr(deploy, "unowned_by", unowned_after_install)
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    assert deploy.system_execute(_args(tmp_path)) == 9
    return capsys.readouterr().err


def test_exit_9_does_not_advise_an_uninstall_that_would_refuse(
        tmp_path, monkeypatch, capsys):
    """The uninstall refuses with exit 6 when <prefix>/site.toml fails the
    ownership test (ADR-0027), so exit 9 naming that file must name the
    re-install instead (issue #101)."""
    err = _exit_9_text(tmp_path, monkeypatch, capsys,
                       lambda root: os.path.join(root, "site.toml"))
    assert "would refuse" in err and "re-run this install" in err, err
    assert "to reverse them" not in err, err


def test_exit_9_advises_the_uninstall_when_site_toml_is_not_the_offender(
        tmp_path, monkeypatch, capsys):
    err = _exit_9_text(tmp_path, monkeypatch, capsys,
                       lambda root: os.path.join(root, "bin"))
    assert "`python3 deploy.py --uninstall` to reverse them" in err, err
    assert "would refuse" not in err, err


# 3 is install.sh's own refusal; the rest are what a script under `set -e`
# passes through from a failing command: 1 generic, 5 and 64 near the hook
# proof's 4, 127 a missing program, 137 a killed one. Only exactly 4 is the
# hook proof; a test over 3 alone cannot tell `== 4` from `>= 4`.
@pytest.mark.parametrize("installer_rc", [1, 3, 5, 64, 127, 137])
def test_any_other_installer_failure_leaves_the_timer_off_and_says_so(
        tmp_path, monkeypatch, capsys, installer_rc):
    """A refusal of install.sh's own (exit 3) or any other failure keeps the
    timer disabled, as before -- root must not keep executing a payload this
    run did not accept -- but the operator is now told it is disabled."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run",
                        recording_run(calls, installer_rc=installer_rc))
    with pytest.raises(SystemExit) as exc:
        deploy.system_execute(_args(tmp_path))
    assert exc.value.code == installer_rc
    assert not [c for c in calls if c[:2] == ["systemctl", "enable"]], calls
    err = capsys.readouterr().err
    assert "STILL DISABLED" in err and deploy.TIMER_UNIT in err, err


def test_a_failed_uncaptured_command_prints_no_stray_none(capsys):
    """run(capture=False) has no stderr to print: the command already wrote
    its own to the terminal. It used to print result.stderr regardless, and
    the operator saw a line reading `None`."""
    with pytest.raises(SystemExit) as exc:
        deploy.run([sys.executable, "-c", "import sys; sys.exit(7)"],
                   capture=False)
    assert exc.value.code == 7
    err = capsys.readouterr().err
    assert err.startswith("failed: ") and "None" not in err.splitlines(), err


def test_a_failed_captured_command_prints_its_stderr_once(capsys):
    """The other half of the `None` fix: when stderr WAS captured it is still
    shown, once, on a line of its own. The command's stderr here has no
    trailing newline, the only input on which the normalization shows."""
    with pytest.raises(SystemExit) as exc:
        deploy.run([sys.executable, "-c",
                    # Built at run time: the echoed command line must not
                    # contain the marker the assertion counts.
                    "import sys; sys.stderr.write('bo' + 'om'); sys.exit(7)"])
    assert exc.value.code == 7
    err = capsys.readouterr().err
    assert err.count("boom") == 1 and err.endswith("boom\n"), err


def test_the_post_install_message_names_both_trails_and_the_record(
        tmp_path, monkeypatch, capsys):
    """Two audit trails, and the evidence for --kill needs both; plus the
    two files that say what is installed without executing anything."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))

    # The report branch of the message; the kill branch is pinned by
    # test_the_preview_and_the_install_agree_on_a_promoted_unit.
    monkeypatch.setattr(deploy, "REAPER_ACTION", "report")
    args = _args(tmp_path)
    assert deploy.system_execute(args) == 0
    out = capsys.readouterr().out
    assert "tail %s" % os.path.join(args.spool_dir, "reaper-audit.jsonl") in out
    assert "tail %s" % os.path.join(args.spool_dir, deploy.LAYER1_COPY_NAME) in out
    assert "cat %s" % os.path.join(args.prefix, deploy.PAYLOAD_MARKER) in out
    assert "cat %s" % os.path.join(args.prefix, "site.lock.json") in out
    assert "report-only" in out


# --------------------------------------------------------------------------
# the trust chain and traversability
# --------------------------------------------------------------------------

def test_untraversable_prefix_is_refused_even_though_it_is_trusted(tmp_path):
    """Trusted is not the same as reachable: a root-owned prefix under a
    0700 ancestor passes every validator, and every user's shell then
    carries an unreachable directory on PATH."""
    closed = tmp_path / "rootlike"
    (closed / "walk-blocker").mkdir(parents=True)
    closed.chmod(0o700)
    try:
        blocked = deploy.untraversable_for_users(str(closed / "walk-blocker"))
        assert [(p, why) for p, why in blocked
                if p == str(closed) and "no o+x" in why], blocked
    finally:
        closed.chmod(0o755)

    closed.chmod(0o711)
    try:
        blocked = deploy.untraversable_for_users(str(closed / "walk-blocker"))
        assert str(closed) not in [p for p, _ in blocked], blocked
    finally:
        closed.chmod(0o755)


def test_untraversable_check_covers_the_prefix_and_the_spool(
        tmp_path, monkeypatch):
    """Both, and the unit directory neither: the trail must be readable by
    the account that decides --kill (ADR-0012), and the unit directory is
    the distribution's."""
    pass_payload_checks(monkeypatch)
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    monkeypatch.setattr(deploy, "unowned_by", lambda root, uid=0: [])
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda prefix, trusted_uids=(0,), trusted_gids=(): [])
    checked = []
    monkeypatch.setattr(
        deploy, "untraversable_for_users",
        lambda prefix: checked.append(prefix) or [])
    monkeypatch.setattr(deploy, "run", recording_run([]))

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 0
    assert checked == [args.spool_dir, args.prefix], checked


def test_untrusted_prefix_chain_accepts_a_chain_owned_all_the_way_down(tmp_path):
    prefix = tmp_path / "a" / "b" / "walk-blocker"
    prefix.mkdir(parents=True)
    for d in (tmp_path / "a", tmp_path / "a" / "b", prefix):
        d.chmod(0o755)
    assert deploy.untrusted_prefix_chain(str(prefix), trusted_uids=(0, os.getuid())) == []


def test_untrusted_prefix_chain_flags_a_writable_ancestor(tmp_path):
    loose = tmp_path / "loose"
    prefix = loose / "walk-blocker"
    prefix.mkdir(parents=True)
    loose.chmod(0o777)
    try:
        chain = deploy.untrusted_prefix_chain(str(prefix), trusted_uids=(0, os.getuid()))
        assert [(p, why) for p, why in chain
                if p == str(loose) and "writable by group or other" in why], chain
    finally:
        loose.chmod(0o755)


def test_untrusted_prefix_chain_exempts_a_sticky_shared_directory(tmp_path):
    shared = tmp_path / "shared"
    prefix = shared / "walk-blocker"
    prefix.mkdir(parents=True)
    shared.chmod(0o1777)
    try:
        chain = deploy.untrusted_prefix_chain(str(prefix), trusted_uids=(0, os.getuid()))
        assert [p for p, _ in chain] == [], chain
    finally:
        shared.chmod(0o755)


def test_untrusted_prefix_chain_flags_a_symlinked_ancestor(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real)
    chain = deploy.untrusted_prefix_chain(
        str(link / "walk-blocker"), trusted_uids=(0, os.getuid()))
    assert [(p, why) for p, why in chain
            if p == str(link) and "symlink" in why], chain


def test_untrusted_prefix_chain_ignores_components_not_yet_created(tmp_path):
    assert deploy.untrusted_prefix_chain(
        str(tmp_path / "not" / "yet" / "there"),
        trusted_uids=(0, os.getuid())) == []


def test_untrusted_prefix_chain_denies_the_sticky_exemption_to_the_prefix(
        tmp_path):
    """Sticky is enough for an ancestor but not for the prefix, where the
    risk is others CREATING entries in it -- planting a marker to authorize
    a root `rm -rf` of a sibling."""
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o1777)
    try:
        as_prefix = deploy.untrusted_prefix_chain(
            str(shared), trusted_uids=(0, os.getuid()))
        assert [(p, why) for p, why in as_prefix
                if p == str(shared) and "the prefix itself" in why], as_prefix

        (shared / "walk-blocker").mkdir()
        as_ancestor = deploy.untrusted_prefix_chain(
            str(shared / "walk-blocker"), trusted_uids=(0, os.getuid()))
        assert as_ancestor == [], as_ancestor
    finally:
        shared.chmod(0o755)


def test_untrusted_prefix_chain_rejects_a_dangling_symlink_component(tmp_path):
    """`os.path.exists()` FOLLOWS symlinks, so a dangling link read as
    "missing" and never reached the lstat-based rejection."""
    link = tmp_path / "prefix"
    link.symlink_to(tmp_path / "target-does-not-exist-yet")
    assert not os.path.exists(str(link))
    assert os.path.lexists(str(link))

    chain = deploy.untrusted_prefix_chain(str(link),
                                          trusted_uids=(0, os.getuid()))
    assert [(p, why) for p, why in chain
            if p == str(link) and "symlink" in why], chain


def test_untrusted_prefix_chain_refuses_a_missing_prefix_under_a_shared_parent(
        tmp_path):
    """The sticky bit protects existing entries; it does not reserve a
    missing NAME."""
    shared = tmp_path / "shared"
    shared.mkdir()
    shared.chmod(0o1777)
    try:
        chain = deploy.untrusted_prefix_chain(
            str(shared / "not-yet"), trusted_uids=(0, os.getuid()))
        assert [(p, why) for p, why in chain
                if p == str(shared) and "does not exist yet" in why], chain

        (shared / "not-yet").mkdir()
        assert deploy.untrusted_prefix_chain(
            str(shared / "not-yet"), trusted_uids=(0, os.getuid())) == []
    finally:
        shared.chmod(0o755)


def test_a_doubled_leading_slash_cannot_dodge_the_prefix_checks(tmp_path):
    """`os.path.normpath` preserves EXACTLY two leading slashes."""
    assert deploy.canonical_prefix("//var/tmp") == "/var/tmp"
    assert deploy.canonical_prefix("///var/tmp") == "/var/tmp"
    assert deploy.canonical_prefix("/usr//local//lib/x") == "/usr/local/lib/x"

    plain = deploy.untrusted_prefix_chain("/var/tmp")
    doubled = deploy.untrusted_prefix_chain("//var/tmp")
    assert plain, "the single-slash spelling should already be refused"
    assert [why for _, why in doubled], \
        "the doubled spelling must be refused identically"
    assert [p for p, _ in doubled] == [p for p, _ in plain]


def test_the_canonical_prefix_is_what_every_command_acts_on(
        tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    doubled = "/" + str(tmp_path / "prefix")
    args = _args(tmp_path, prefix=doubled)
    assert deploy.system_execute(args) == 0

    assert args.prefix == str(tmp_path / "prefix"), args.prefix
    for cmd in calls:
        for arg in cmd:
            assert "//" not in arg, cmd

    service = open(os.path.join(args.unit_dir, deploy.SERVICE_UNIT)).read()
    assert "//" not in service.replace("file://", ""), service


def test_deploy_refuses_an_untrusted_path_before_touching_anything(
        tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    monkeypatch.setattr(
        deploy, "untrusted_prefix_chain",
        lambda prefix, trusted_uids=(0,), trusted_gids=(): [("/tmp", "mode 0777 is writable by group or "
                                        "other without the sticky bit")])
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 6
    assert calls == [], "nothing may run before the path is judged"
    assert not os.path.exists(os.path.join(args.unit_dir, deploy.TIMER_UNIT))


def test_the_spool_and_unit_dir_get_the_prefix_treatment(tmp_path, monkeypatch):
    """Both are root-write sinks beside the prefix: the spool is where the
    root-run reaper writes, and the unit directory is where root writes a
    unit it then executes. Moved through the CONSTANTS, so the real chain
    check is what refuses rather than not_a_default()."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    monkeypatch.setattr(deploy, "unowned_by", lambda root, uid=0: [])
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    loose = tmp_path / "loose"
    loose.mkdir()
    loose.chmod(0o777)
    try:
        real = deploy.untrusted_prefix_chain
        monkeypatch.setattr(
            deploy, "untrusted_prefix_chain",
            lambda path, trusted_uids=(0,), trusted_gids=(): real(
                path, trusted_uids=(0, os.getuid()), trusted_gids=trusted_gids))

        monkeypatch.setattr(deploy, "DEFAULT_SPOOL_DIR", str(loose / "spool"))
        assert deploy.system_execute(_args(tmp_path)) == 6
        monkeypatch.setattr(deploy, "DEFAULT_SPOOL_DIR", str(tmp_path / "var-log"))
        monkeypatch.setattr(deploy, "DEFAULT_UNIT_DIR", str(loose / "units"))
        assert deploy.system_execute(_args(tmp_path)) == 6
        assert calls == [], "nothing may run before the paths are judged"
    finally:
        loose.chmod(0o755)


# --------------------------------------------------------------------------
# the marker
# --------------------------------------------------------------------------

def test_deploy_refuses_a_populated_directory_that_is_not_its_own(
        tmp_path, monkeypatch):
    pass_payload_checks(monkeypatch)
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda prefix, trusted_uids=(0,), trusted_gids=(): [])
    monkeypatch.setattr(deploy, "untraversable_for_users", lambda prefix: [])
    monkeypatch.setattr(deploy, "unowned_by", lambda root, uid=0: [])
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    shared = tmp_path / "usr-local-lookalike"
    (shared / "docs").mkdir(parents=True)          # somebody else's docs
    # The CONSTANT moves, not the namespace: an override would be refused
    # by not_a_default() and this test would pass for the wrong reason.
    monkeypatch.setattr(deploy, "DEFAULT_PREFIX", str(shared))
    args = _args(tmp_path)

    assert deploy.system_execute(args) == 6
    assert not any(c[0] == "rm" for c in calls), calls

    (shared / deploy.PAYLOAD_MARKER).write_text("")
    calls.clear()
    assert deploy.system_execute(args) == 0
    assert any(c[0] == "rm" for c in calls)


def test_deploy_marks_the_directory_as_its_own(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 0

    marker = os.path.join(args.prefix, deploy.PAYLOAD_MARKER)
    installs = [i for i, c in enumerate(calls) if c[0] == "install"]
    marker_at = next(i for i, c in enumerate(calls) if marker in c)
    removals = [i for i, c in enumerate(calls) if c[0] == "rm"]
    assert marker_at < min(removals), \
        "the marker must be written before anything is deleted"
    assert min(installs) < marker_at


def test_the_payload_marker_carries_the_version(tmp_path, monkeypatch):
    """`cat $PREFIX/.walk-blocker-payload` answers "what is installed
    here?" with no privilege and no execution. Generated into the snapshot,
    so every filesystem effect of an install stays inside run()."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    args = _args(tmp_path)
    assert deploy.system_execute(args) == 0

    staged = next(c[3] for c in calls
                  if c[:2] == ["install", "-m"]
                  and c[-1].endswith(deploy.PAYLOAD_MARKER))
    with open(staged) as fh:
        assert fh.read().strip() == deploy.__version__ == walk_blocker.__version__


def test_the_marker_is_installed_before_the_code_it_describes(
        tmp_path, monkeypatch):
    """The marker is the answer that survives a payload interrupted
    mid-install, which is only true while it is installed FIRST. The
    DESTINATION is matched exactly: the staging copy installs the same
    basenames first."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    args = _args(tmp_path)
    assert deploy.system_execute(args) == 0

    def index_of(name):
        target = os.path.join(args.prefix, name)
        return next(i for i, c in enumerate(calls)
                    if c[0] == "install" and c[-1] == target)

    assert index_of(deploy.PAYLOAD_MARKER) < index_of("reaper.py")
    assert index_of("reaper.py") < index_of("search_rules.py")


def test_the_dry_run_names_the_version_and_writes_nothing(
        tmp_path, monkeypatch):
    """The marker is the ONE install line that does not go through run() on
    the dry-run path, so both halves are pinned: the line is printed with
    the version, and no marker install reaches run()."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    args = _args(tmp_path, dry_run=True)

    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    rc = deploy.system_execute(args)
    monkeypatch.undo()
    assert rc == 0, out.getvalue()

    marker = os.path.join(args.prefix, deploy.PAYLOAD_MARKER)
    assert "would write: %s (walk-blocker %s)" % (
        marker, deploy.__version__) in out.getvalue(), out.getvalue()
    assert not [c for c in calls
                if c[0] == "install" and c[-1].endswith(deploy.PAYLOAD_MARKER)]


# --------------------------------------------------------------------------
# the snapshot
# --------------------------------------------------------------------------

def test_the_install_copies_from_a_snapshot_not_the_payload_directory(
        tmp_path, monkeypatch):
    """The destination is root-owned from creation and verified, but that
    authenticates the destination's METADATA, not the bytes that arrived."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    args = _args(tmp_path)

    assert deploy.system_execute(args) == 0

    into_prefix = [c for c in calls if c[0] in ("install", "cp")
                   and c[-1].startswith(args.prefix)]
    assert into_prefix, calls
    from_repo = [c for c in into_prefix
                 if any(a.startswith(deploy.REPO) for a in c[:-1])]
    assert from_repo == [], from_repo

    staged = next(i for i, c in enumerate(calls)
                  if c[0] == "cp" and "walk-blocker-stage." in " ".join(c))
    created = next(i for i, c in enumerate(calls)
                   if c[0] == "install" and c[-1] == args.prefix)
    assert staged < created, calls[:6]


def test_the_snapshot_is_taken_after_the_checks_and_before_the_first_systemctl(
        tmp_path, monkeypatch):
    """ADR-0006's timing half: after everything that can refuse (pure
    Python, none of it blocking) and before anything that can block."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    assert deploy.system_execute(_args(tmp_path)) == 0

    first_systemctl = next(i for i, c in enumerate(calls) if c[0] == "systemctl")
    # Commands whose TARGET is under the staging parent: the snapshot being
    # taken. The snapshot path also appears later as the SOURCE of every
    # copy into the prefix, which is the other half of the same design.
    staging = [i for i, c in enumerate(calls)
               if c[-1].startswith(deploy.STAGING_PARENT + os.sep)]
    assert staging, calls
    assert max(staging) < first_systemctl, calls[:first_systemctl + 1]
    assert all(c[0] in ("install", "cp") for c in calls[:first_systemctl]), \
        "nothing but the snapshot runs before systemd is touched"


def test_the_snapshot_covers_every_payload_source(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    args = _args(tmp_path)
    assert deploy.system_execute(args) == 0

    staged = {arg for c in calls for arg in c if "walk-blocker-stage." in arg}
    for relative, _is_dir, _mode in deploy.PAYLOAD_SOURCES:
        assert any(p.endswith("/" + relative) for p in staged), relative


def test_a_dry_run_creates_no_snapshot(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))
    before = set(os.listdir("/tmp"))
    args = _args(tmp_path, dry_run=True)
    assert deploy.system_execute(args) == 0
    new = {n for n in set(os.listdir("/tmp")) - before
           if n.startswith("walk-blocker-stage.")}
    assert new == set(), new
    assert os.listdir(deploy.STAGING_PARENT) == []

    # The planned path, not the payload directory and not a real snapshot:
    # under the pinned parent, shaped like the one the install creates, and
    # still nothing on disk after asking for it.
    planned = deploy.stage_payload(dry_run=True)
    assert planned.startswith(deploy.STAGING_PARENT + os.sep), planned
    assert os.path.basename(planned).startswith(deploy.STAGING_PREFIX), planned
    assert planned != deploy.REPO
    assert not os.path.exists(planned), planned
    assert os.listdir(deploy.STAGING_PARENT) == []


def _payload_copies(calls, prefix):
    """The commands that put payload sources INTO THE PREFIX, with the
    snapshot's random leaf normalized away.

    Keyed on the destination, because the real install also copies REPO into
    the snapshot and a dry run has no counterpart for that -- those are the
    staging half, and `test_the_snapshot_covers_every_payload_source` is what
    holds them. What belongs here is the half both legs perform.

    TWO EXCLUSIONS, both deliberate, because an exclusion nobody can see is
    where the next divergence hides:

    - `install -d`, which creates the prefix and names no source;
    - the payload MARKER, which is generated rather than copied and is the
      one install line that deliberately does not reach `run()` on the dry
      path. `test_the_dry_run_names_the_version_and_writes_nothing` pins both
      halves of that exception; it is not this test's to re-litigate.

    `mkdtemp` picks the leaf, so the two legs cannot be compared literally:
    the install has a real one, a dry run has none to have. Normalizing it is
    what leaves everything else -- which file, from where, to where, with
    which mode -- compared exactly."""
    out = []
    for cmd in calls:
        if cmd[0] not in ("install", "cp") or cmd[:2] == ["install", "-d"]:
            continue
        if not cmd[-1].startswith(prefix):
            continue
        if cmd[-1].endswith(deploy.PAYLOAD_MARKER):
            continue
        out.append([re.sub(r"walk-blocker-stage\.[^/]*",
                           "walk-blocker-stage.<leaf>", arg) for arg in cmd])
    return out


def test_the_dry_run_copies_from_where_the_install_copies_from(tmp_path,
                                                               monkeypatch):
    """The preview is the install's own plan, not a second account of it.

    A dry run creates no snapshot, so it has no leaf to name -- but naming
    the payload directory instead made the previewed command sequence differ
    from the executed one in every copy, which is the one thing an operator
    reads it to check (#54). The leaf is normalized on both sides; nothing
    else is.

    This fails on the commit before the fix, with REPO on the left and the
    snapshot on the right."""
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    prefix = _args(tmp_path).prefix

    dry_calls = []
    monkeypatch.setattr(deploy, "run", recording_run(dry_calls))
    assert deploy.system_execute(_args(tmp_path, dry_run=True)) == 0

    real_calls = []
    monkeypatch.setattr(deploy, "run", recording_run(real_calls))
    assert deploy.system_execute(_args(tmp_path)) == 0

    previewed = _payload_copies(dry_calls, prefix)
    executed = _payload_copies(real_calls, prefix)
    assert executed, "the real install copied nothing -- the test proves nothing"
    assert previewed == executed


def test_the_source_tree_is_not_required_to_be_root_owned(tmp_path,
                                                          monkeypatch):
    """ADR-0006: a sysadmin unpacks the payload into a folder xe owns and
    runs this as root. Refusing a non-root-owned source was proposed three
    times and rejected each time; this pins the decision. REPO here really
    is user-owned, so a check on the source would fire."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))
    assert os.stat(deploy.REPO).st_uid != 0 or os.getuid() == 0, \
        "this test means nothing if the payload directory is already root's"
    assert deploy.system_execute(_args(tmp_path)) == 0


def test_the_snapshot_parent_is_pinned_not_taken_from_tmpdir(monkeypatch):
    """tempfile's default parent comes from TMPDIR, so an environment
    variable would decide where the root-owned 0700 snapshot lived."""
    monkeypatch.undo()
    assert deploy.STAGING_PARENT == VALUES["site.toml:install.staging_parent"]
    source = source_text()
    body = source[source.index("def stage_payload("):]
    body = body[:body.index("\ndef ")]
    assert "dir=STAGING_PARENT" in body, "mkdtemp must be given the parent"
    assert "untrusted_prefix_chain(STAGING_PARENT)" in body, \
        "the pinned parent is checked, not assumed"


def test_an_untrusted_snapshot_parent_is_refused_not_worked_around(
        tmp_path, monkeypatch):
    monkeypatch.setattr(
        deploy, "untrusted_prefix_chain",
        lambda p, trusted_uids=(0,), trusted_gids=(): [(p, "owned by uid 1000")])
    monkeypatch.setattr(deploy, "run", recording_run([]))
    try:
        deploy.stage_payload()
    except SystemExit as exit_code:
        assert exit_code.code == 6
    else:
        raise AssertionError("an untrusted staging parent must be refused")


# --------------------------------------------------------------------------
# the payload against its own record (ADR-0029)
# --------------------------------------------------------------------------

EXAMPLE_PAYLOAD = os.path.join(ROOT, "examples", "payload")


def _payload_copy(tmp_path):
    """A copy of the committed example payload: `build --check` holds it
    current, and its lock and its deploy.py come from one build."""
    payload = str(tmp_path / "payload")
    shutil.copytree(EXAMPLE_PAYLOAD, payload, symlinks=True)
    return payload


def _payload_deploy(payload, tmp_path, monkeypatch):
    """That payload's own deploy.py, imported so REPO IS the payload, with
    the autouse fixture's moves applied to it."""
    module = load_module(os.path.join(payload, "deploy.py"), "payload_deploy")
    assert module.REPO == payload
    _point_at_tmp(module, tmp_path, monkeypatch)
    return module


def _truncate(path, size=64):
    with open(path, "r+b") as fh:
        fh.truncate(size)


def _rewrite_lock(payload, **fields):
    path = os.path.join(payload, "site.lock.json")
    with open(path) as fh:
        lock = json.load(fh)
    lock.update(fields)
    with open(path, "w") as fh:
        json.dump(lock, fh)


def _preview_payload(module, monkeypatch, capsys, root=False,
                     preflight=lambda args, privileged, out=None: (0, [])):
    """system_preview() over the module's own payload, with preflight passed
    and every command recorded rather than run: what is under test is the
    payload check alone."""
    monkeypatch.setattr(module, "_is_root", lambda: root)
    monkeypatch.setattr(module, "preflight", preflight)
    monkeypatch.setattr(module, "run", recording_run([]))
    args = argparse.Namespace(dry_run=True, **module.default_paths())
    rc = module.system_preview(args)
    out, err = capsys.readouterr()
    return rc, out, err


def test_the_example_payload_matches_its_own_record(tmp_path, monkeypatch):
    """The control for every case below: the payload as built passes, so a
    refusal there is the damage the case did and nothing else."""
    module = _payload_deploy(_payload_copy(tmp_path), tmp_path, monkeypatch)
    assert module.payload_blockers(module.REPO, privileged=False) == ([], [])
    assert module.payload_blockers(module.REPO, privileged=True) == ([], [])


def test_a_regular_file_where_a_directory_entry_should_be_is_named_as_one(
        tmp_path, monkeypatch):
    """The wrong-type line names what the entry IS. `_irregular_kind()` is
    shared by the dry run's check and the install's lstat refusal, and once
    answered "not a regular file" for anything but a link or a directory, so
    this line read "is not a regular file, not a directory"."""
    payload = _payload_copy(tmp_path)
    shutil.rmtree(os.path.join(payload, "shim"))
    with open(os.path.join(payload, "shim"), "w") as handle:
        handle.write("not a directory\n")
    module = _payload_deploy(payload, tmp_path, monkeypatch)
    blocked, _unknown = module.payload_blockers(module.REPO, privileged=False)
    assert "wrong type: shim is a regular file, not a directory" in blocked, \
        blocked


@pytest.mark.parametrize("mode, kind", [
    (stat.S_IFLNK | 0o777, "a symlink"),
    (stat.S_IFDIR | 0o755, "a directory"),
    (stat.S_IFREG | 0o644, "a regular file"),
    (stat.S_IFIFO | 0o644, "a fifo"),
    (stat.S_IFSOCK | 0o755, "a socket"),
    (stat.S_IFCHR | 0o666, "a character device"),
    (stat.S_IFBLK | 0o660, "a block device"),
    # A file-type field no predicate claims: the mode is all that is left
    # to name it by.
    (0o030644, "of mode 030644"),
], ids=["link", "dir", "reg", "fifo", "sock", "chr", "blk", "unknown"])
def test_the_wrong_type_line_names_every_kind(mode, kind):
    """Every name `_irregular_kind()` can give, pinned one by one: the dry
    run's check and the install's lstat refusal both print it, and only the
    fifo, link and regular-file cases can be built on disk by an ordinary
    user. Fed an lstat-shaped result, since a device node needs root."""
    info = types.SimpleNamespace(st_mode=mode)
    assert deploy._irregular_kind(info) == kind


def test_the_dry_run_refuses_a_truncated_payload(tmp_path, monkeypatch,
                                                 capsys):
    """Issue #84's oracle. A copy cut short, the way an interrupted scp or
    rsync leaves one, used to preview clean -- rc 0 and a root command to
    paste -- and surface only during the root install. The dry run now
    hashes the payload against its lock and refuses with the install's exit,
    advertising nothing. This fails before the fix with 0 and the command."""
    payload = _payload_copy(tmp_path)
    _truncate(os.path.join(payload, "shim", "guard.sh"))
    module = _payload_deploy(payload, tmp_path, monkeypatch)
    rc, out, err = _preview_payload(module, monkeypatch, capsys)
    assert rc == 6, (out, err)
    assert "shim/guard.sh" in err, err
    assert "differs: shim/guard.sh" in err, err
    assert "Run as root" not in out, out


def test_the_dry_run_names_a_truncated_payload_when_preflight_refuses_too(
        tmp_path, monkeypatch, capsys):
    """Issue #113. A preflight refusal used to end the dry run before the
    payload check, so a truncated copy was reported only on the run after
    the first cause was fixed. Both are named in one run now, still exit 6
    and still with no command advertised. Before the fix the preflight line
    is there and `differs: shim/guard.sh` is not."""
    payload = _payload_copy(tmp_path)
    _truncate(os.path.join(payload, "shim", "guard.sh"))
    module = _payload_deploy(payload, tmp_path, monkeypatch)

    def refusing_preflight(args, privileged, out=None):
        sys.stderr.write("deploy.py: refusing: a preflight check refused\n")
        return 6, [module.Check("arguments", None, module.CHECK_BLOCKED,
                                "a preflight check refused")]

    rc, out, err = _preview_payload(module, monkeypatch, capsys,
                                    preflight=refusing_preflight)
    assert rc == 6, (out, err)
    assert "a preflight check refused" in err, err
    assert "differs: shim/guard.sh" in err, err
    assert err.count("so no command is advertised here") == 1, err
    assert "Run as root" not in out, out


def _damage_missing(payload):
    os.unlink(os.path.join(payload, "reaper.py"))
    return "missing: reaper.py"


def _damage_symlinked_docs(payload):
    os.rename(os.path.join(payload, "docs"), os.path.join(payload, "docs.real"))
    os.symlink("docs.real", os.path.join(payload, "docs"))
    return "wrong type: docs is a symlink"


def _damage_extra_in_shim(payload):
    with open(os.path.join(payload, "shim", "stray.sh"), "w") as fh:
        fh.write("echo stray\n")
    return "extra: shim/stray.sh"


def _damage_unparseable_lock(payload):
    with open(os.path.join(payload, "site.lock.json"), "w") as fh:
        fh.write("{ not json")
    return "cannot vouch for the payload"


def _damage_foreign_site_sha256(payload):
    _rewrite_lock(payload, site_sha256="0" * 64)
    return "records site_sha256 " + "0" * 64


def _damage_foreign_version(payload):
    _rewrite_lock(payload, version="0.0.0-another-build")
    return "records version 0.0.0-another-build"


def _damage_symlinked_file(payload):
    os.unlink(os.path.join(payload, "shim", "wrapped_names.sh"))
    os.symlink("guard.sh", os.path.join(payload, "shim", "wrapped_names.sh"))
    return "wrong type: shim/wrapped_names.sh is a symlink"


PAYLOAD_DAMAGE = {
    "missing-file": _damage_missing,
    "symlinked-docs": _damage_symlinked_docs,
    "extra-in-shim": _damage_extra_in_shim,
    "unparseable-lock": _damage_unparseable_lock,
    "foreign-site-sha256": _damage_foreign_site_sha256,
    "foreign-version": _damage_foreign_version,
    "symlinked-file-in-shim": _damage_symlinked_file,
}


@pytest.mark.parametrize("damage", sorted(PAYLOAD_DAMAGE))
def test_the_dry_run_refuses_a_payload_its_record_does_not_vouch_for(
        damage, tmp_path, monkeypatch, capsys):
    """Each way a staged payload can fail to be the build: a missing entry,
    a directory entry that is a link (which the install's `cp -a` copies as
    a link), a link or a file `cp -a` would install that the record does
    not list, a lock that will not parse, and a lock from another build --
    another configuration, or another version. All refuse with 6 and name
    what differs; none advertises the command."""
    payload = _payload_copy(tmp_path)
    expected = PAYLOAD_DAMAGE[damage](payload)
    module = _payload_deploy(payload, tmp_path, monkeypatch)
    rc, out, err = _preview_payload(module, monkeypatch, capsys)
    assert rc == 6, (out, err)
    assert expected in err, err
    assert "Run as root" not in out, out


def test_a_fifo_in_the_payload_is_refused_not_opened(tmp_path):
    """A FIFO where reaper.py should be. `_sha256_file()` would block on its
    open forever; the check lstats first and opens O_NONBLOCK. Run in a
    subprocess under a timeout, so a regression fails rather than hangs."""
    payload = _payload_copy(tmp_path)
    os.unlink(os.path.join(payload, "reaper.py"))
    os.mkfifo(os.path.join(payload, "reaper.py"))
    script = (
        "import importlib.util, sys\n"
        "spec = importlib.util.spec_from_file_location('d', sys.argv[1])\n"
        "d = importlib.util.module_from_spec(spec)\n"
        "spec.loader.exec_module(d)\n"
        "blocked, unknown = d.payload_blockers(d.REPO, privileged=False)\n"
        "print('\\n'.join(blocked))\n")
    proc = subprocess.run(
        [sys.executable, "-c", script, os.path.join(payload, "deploy.py")],
        capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stderr
    assert ("wrong type: reaper.py is a fifo, not a regular file"
            in proc.stdout), proc.stdout


@pytest.mark.skipif(os.getuid() == 0, reason="root reads a mode-000 file")
def test_an_unreadable_payload_file_is_unchecked_as_a_user_and_refused_as_root(
        tmp_path, monkeypatch, capsys):
    """EACCES is not an answer about the payload. Unprivileged, it is named
    under NOT CHECKED and the dry run goes on, rc 0, command advertised; with
    privilege the same answer is a refusal, 6."""
    payload = _payload_copy(tmp_path)
    survey = os.path.join(payload, "survey.py")
    os.chmod(survey, 0)
    try:
        module = _payload_deploy(payload, tmp_path, monkeypatch)
        rc, out, err = _preview_payload(module, monkeypatch, capsys)
        assert rc == 0, (out, err)
        block = out.split("NOT CHECKED", 1)[1]
        assert "%s (payload): could not be checked as this user" % survey \
            in block, block
        assert "Run as root" in out

        rc, out, err = _preview_payload(module, monkeypatch, capsys, root=True)
        assert rc == 6, (out, err)
        assert "unreadable: survey.py" in err, err
        assert "Run as root" not in out
    finally:
        os.chmod(survey, 0o644)


def _damage_and_stage(damage, tmp_path, monkeypatch):
    """A damaged payload's own deploy.py, about to snapshot it with the
    real `install` and `cp`."""
    payload = _payload_copy(tmp_path)
    damage(payload)
    module = _payload_deploy(payload, tmp_path, monkeypatch)
    monkeypatch.setattr(module, "untrusted_prefix_chain",
                        lambda p, trusted_uids=(0,), trusted_gids=(): [])
    return module


STAGE_DAMAGE = {
    # Before the fix: the snapshot passed and the install went on to exit 0.
    "truncated": lambda payload: _truncate(
        os.path.join(payload, "shim", "guard.sh")),
    # Before the fix: exit 5, after disarming the timer and emptying the
    # prefix.
    "symlinked-docs": _damage_symlinked_docs,
    # Before the fix: exit 1, passed through from `install`.
    "missing-file": _damage_missing,
}


@pytest.mark.parametrize("damage", sorted(STAGE_DAMAGE))
def test_the_install_refuses_a_snapshot_its_record_does_not_vouch_for(
        damage, tmp_path, monkeypatch, capsys):
    """The install's half of ADR-0029: the SNAPSHOT is judged, after the
    real copies and before anything else, and refused with the dry run's
    exit. Before the fix: no exit for the truncated file and the linked
    directory, and exit 1 for the missing file."""
    module = _damage_and_stage(STAGE_DAMAGE[damage], tmp_path, monkeypatch)
    with pytest.raises(SystemExit) as exc:
        module.stage_payload(dry_run=False)
    assert exc.value.code == 6
    err = capsys.readouterr().err
    assert "does not match its own site.lock.json" in err, err
    assert module.STAGING_PARENT in err, "the snapshot judged is named"


def test_a_refused_snapshot_is_refused_before_the_first_systemctl(
        tmp_path, monkeypatch, capsys):
    """Through system_execute(): the payload check refuses before the timer
    is disarmed, so a bad copy costs the node nothing. Copies are real, and
    every other command is recorded. Before the fix the truncated file was
    installed, timer and all."""
    module = _damage_and_stage(STAGE_DAMAGE["truncated"], tmp_path,
                               monkeypatch)
    monkeypatch.setattr(module, "_is_root", lambda: True)
    monkeypatch.setattr(module, "preflight",
                        lambda args, privileged, out=None: (0, []))
    real_run, calls = module.run, []
    fake = recording_run(calls)

    def copies_for_real(cmd, check=True, capture=True, dry_run=False,
                        env=None):
        if cmd[0] in ("install", "cp"):
            calls.append(cmd)
            return real_run(cmd, check=check, capture=capture,
                            dry_run=dry_run, env=env)
        return fake(cmd, check=check, capture=capture, dry_run=dry_run,
                    env=env)

    monkeypatch.setattr(module, "run", copies_for_real)
    args = argparse.Namespace(dry_run=False, **module.default_paths())
    # What the real preflight leaves on `args`, so that without the check
    # this runs on to a finished install rather than to an AttributeError.
    args.spool_gid, args.spool_trusted_gids = os.getgid(), ()
    with pytest.raises(SystemExit) as exc:
        module.system_execute(args)
    assert exc.value.code == 6
    assert calls and not [c for c in calls if c[0] == "systemctl"], calls
    assert not os.path.exists(args.prefix)
    assert "differs: shim/guard.sh" in capsys.readouterr().err


def _fifo_for_reaper(payload):
    os.unlink(os.path.join(payload, "reaper.py"))
    os.mkfifo(os.path.join(payload, "reaper.py"))
    return "wrong type: reaper.py is a fifo, not a regular file"


def _symlink_for_reaper(payload):
    os.rename(os.path.join(payload, "reaper.py"),
              os.path.join(payload, "reaper.real"))
    os.symlink("reaper.real", os.path.join(payload, "reaper.py"))
    return "wrong type: reaper.py is a symlink, not a regular file"


@pytest.mark.parametrize("damage", [_fifo_for_reaper, _symlink_for_reaper],
                         ids=["fifo", "symlink"])
def test_a_file_entry_that_is_not_a_regular_file_is_refused_before_any_copy(
        damage, tmp_path, monkeypatch, capsys):
    """Issue #108. `install` opens its source, so a FIFO where reaper.py
    should be hung the install's copy before the snapshot check could name
    it, and a symlink there was followed. Both are now refused by lstat with
    the dry run's line, exit 6, before the snapshot is created, before any
    copy and before any systemctl. Through system_execute(), with the copies
    real; under an alarm, so a regression fails rather than hangs the suite.
    Before the fix the FIFO case trips the alarm."""
    found = []
    module = _damage_and_stage(lambda p: found.append(damage(p)), tmp_path,
                               monkeypatch)
    expected = found[0]
    monkeypatch.setattr(module, "_is_root", lambda: True)
    monkeypatch.setattr(module, "preflight",
                        lambda args, privileged, out=None: (0, []))
    real_run, calls = module.run, []
    fake = recording_run(calls)

    def copies_for_real(cmd, check=True, capture=True, dry_run=False,
                        env=None):
        if cmd[0] in ("install", "cp"):
            calls.append(cmd)
            return real_run(cmd, check=check, capture=capture,
                            dry_run=dry_run, env=env)
        return fake(cmd, check=check, capture=capture, dry_run=dry_run,
                    env=env)

    def hung(_signum, _frame):
        raise AssertionError("the install's copy blocked on the payload")

    monkeypatch.setattr(module, "run", copies_for_real)
    args = argparse.Namespace(dry_run=False, **module.default_paths())
    args.spool_gid, args.spool_trusted_gids = os.getgid(), ()
    previous = signal.signal(signal.SIGALRM, hung)
    signal.alarm(20)
    try:
        with pytest.raises(SystemExit) as exc:
            module.system_execute(args)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)
    assert exc.value.code == 6
    assert calls == [], calls
    assert os.listdir(module.STAGING_PARENT) == []
    err = capsys.readouterr().err
    assert expected in err, err
    assert "does not match its own site.lock.json" in err, err


def test_a_staged_guard_that_lost_its_execute_bit_is_installed_executable(
        tmp_path, monkeypatch):
    """`cp -a` keeps the source's mode and `a+rX` adds execute only where
    someone has it, so a payload copied without its modes (an `scp` without
    `-p`) installed a 0644 guard.sh behind every shim on PATH, and the shell
    ran the real tool instead. The copies and every chmod are real; chown and
    systemctl are recorded, since a test cannot make a file root's."""
    payload = _payload_copy(tmp_path)
    for rel, _mode in deploy.PAYLOAD_MEMBER_MODES:
        os.chmod(os.path.join(payload, *rel.split("/")), 0o644)
    module = _payload_deploy(payload, tmp_path, monkeypatch)
    monkeypatch.setattr(module, "untrusted_prefix_chain",
                        lambda p, trusted_uids=(0,), trusted_gids=(): [])
    monkeypatch.setattr(module, "unowned_by", lambda root, uid=0: [])
    monkeypatch.setattr(module, "_is_root", lambda: True)
    monkeypatch.setattr(module, "preflight",
                        lambda args, privileged, out=None: (0, []))
    real_run, calls = module.run, []
    fake = recording_run(calls)

    def copies_for_real(cmd, check=True, capture=True, dry_run=False,
                        env=None):
        if cmd[0] in ("install", "cp", "rm", "chmod"):
            calls.append(cmd)
            return real_run(cmd, check=check, capture=capture,
                            dry_run=dry_run, env=env)
        return fake(cmd, check=check, capture=capture, dry_run=dry_run,
                    env=env)

    monkeypatch.setattr(module, "run", copies_for_real)
    args = argparse.Namespace(dry_run=False, **module.default_paths())
    args.spool_gid, args.spool_trusted_gids = os.getgid(), ()
    assert module.system_execute(args) == 0
    for rel, mode in deploy.PAYLOAD_MEMBER_MODES:
        installed = os.path.join(args.prefix, *rel.split("/"))
        got = stat.S_IMODE(os.stat(installed).st_mode)
        assert got == int(mode, 8), "%s installed %04o" % (rel, got)


def test_the_directly_executed_members_are_the_ones_the_build_makes_0755():
    """deploy.py restates the build's list because the node cannot import
    the build; this keeps the two from drifting apart."""
    dirs = [rel for rel, is_dir, _mode in deploy.PAYLOAD_SOURCES if is_dir]
    built = sorted(rel for rel in build.EXECUTABLE
                   if any(rel.startswith(d + "/") for d in dirs))
    assert sorted(rel for rel, _ in deploy.PAYLOAD_MEMBER_MODES) == built
    assert set(mode for _rel, mode in deploy.PAYLOAD_MEMBER_MODES) == \
        {"%04o" % build.MODE_EXEC}


# --------------------------------------------------------------------------
# systemd state
# --------------------------------------------------------------------------

def test_the_previous_timer_is_disarmed_before_the_payload_moves(
        tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 0

    stops = [i for i, c in enumerate(calls)
             if c[:2] == ["systemctl", "stop"]
             or c[:3] == ["systemctl", "disable", "--now"]]
    # Scoped to the PREFIX: the staging snapshot also uses cp/install, but
    # writes to a private root-only directory, not to anything the running
    # timer executes.
    first_mutation = min(i for i, c in enumerate(calls)
                         if c[0] in ("rm", "cp", "install")
                         and c[-1].startswith(args.prefix))
    enables = [i for i, c in enumerate(calls)
               if c[:2] == ["systemctl", "enable"]]
    assert stops, calls
    assert max(stops) < first_mutation, "disarm has to precede the rm -rf"
    assert any(c[:3] == ["systemctl", "disable", "--now"] for c in calls), \
        "stop alone leaves it enabled, so it re-arms at the next reboot"
    assert min(enables) > max(stops), "re-armed only after validation"


def test_deploy_aborts_when_a_unit_refuses_to_stop(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run",
                        recording_run(calls, active_units=(deploy.TIMER_UNIT,)))

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 7
    assert not any(c[0] in ("rm", "cp") and c[-1].startswith(args.prefix)
                   for c in calls), \
        "the payload must not move while a unit is still active"
    assert not os.path.exists(os.path.join(args.unit_dir, deploy.TIMER_UNIT))


def test_deploy_refuses_a_timer_that_stopped_but_stayed_enabled(tmp_path,
                                                                monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(
        deploy, "run",
        recording_run(calls, enabled_units=(deploy.TIMER_UNIT,)))

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 7
    assert not any(c[0] in ("rm", "cp") and c[-1].startswith(args.prefix)
                   for c in calls), \
        "the payload must not move while the timer is still armed"


def test_deploy_proceeds_when_the_timer_was_never_installed(tmp_path,
                                                             monkeypatch):
    """A from-scratch node has no timer at all -- the ordinary first-install
    case -- and `show --value` answers "" for it, exit 0."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []

    def never_installed(cmd, check=True, capture=True, dry_run=False,
                        env=None):
        calls.append(cmd)
        if cmd[:2] == ["systemctl", "is-active"]:
            return subprocess.CompletedProcess(cmd, 3, "inactive\n", "")
        if cmd[:2] == ["systemctl", "show"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(deploy, "run", never_installed)

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 0
    assert any(c[0] == "cp" and c[-1].startswith(args.prefix) for c in calls), \
        "the payload should have been installed, not refused"


def _query_fails(calls):
    def query_fails(cmd, check=True, capture=True, dry_run=False, env=None):
        calls.append(cmd)
        if cmd[:2] == ["systemctl", "is-active"]:
            return subprocess.CompletedProcess(cmd, 3, "inactive\n", "")
        if cmd[:2] == ["systemctl", "show"]:
            return subprocess.CompletedProcess(
                cmd, 1, "", "Failed to connect to bus: No such file "
                          "or directory\n")
        return subprocess.CompletedProcess(cmd, 0, "", "")
    return query_fails


def test_deploy_refuses_when_the_enablement_query_itself_fails(tmp_path,
                                                                monkeypatch):
    """Empty stdout is the SAME shape whether the timer has no unit file
    (safe) or the query itself failed. The returncode tells them apart."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", _query_fails(calls))

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 7
    assert not any(c[0] in ("rm", "cp") and c[-1].startswith(args.prefix)
                   for c in calls), \
        "the payload must not move when enablement could not be determined"


def test_uninstall_refuses_when_the_enablement_query_itself_fails(tmp_path,
                                                                   monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    args = _args(tmp_path)
    pass_uninstall_checks(monkeypatch, args.prefix)
    calls = []
    monkeypatch.setattr(deploy, "run", _query_fails(calls))
    assert deploy.system_uninstall(args) == 7
    assert not any(runs_installer(c) for c in calls), \
        "nothing may be torn down while enablement could not be determined"


def test_uninstall_stops_the_service_not_just_the_timer(tmp_path, monkeypatch):
    """A running service instance's ExecStartPre is `install.sh --relink`,
    which would recreate the shims this uninstall just removed."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    args = _args(tmp_path)
    pass_uninstall_checks(monkeypatch, args.prefix)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    assert deploy.system_uninstall(args) == 0
    stops = [c for c in calls if c[:2] == ["systemctl", "stop"]]
    assert any(deploy.SERVICE_UNIT in c for c in stops), calls
    probe = next(i for i, c in enumerate(calls)
                 if c[:2] == ["systemctl", "is-active"])
    removal = next(i for i, c in enumerate(calls)
                   if runs_installer(c))
    assert probe < removal, "confirm it is stopped before removing the shims"


def test_uninstall_verifies_the_timer_not_only_the_service(tmp_path,
                                                           monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    args = _args(tmp_path)
    pass_uninstall_checks(monkeypatch, args.prefix)

    calls = []
    monkeypatch.setattr(
        deploy, "run",
        recording_run(calls, active_units=(deploy.TIMER_UNIT,)))
    assert deploy.system_uninstall(args) == 7
    assert not any(runs_installer(c) for c in calls), \
        "nothing may be removed while the timer is live"

    calls.clear()
    monkeypatch.setattr(
        deploy, "run",
        recording_run(calls, enabled_units=(deploy.TIMER_UNIT,)))
    assert deploy.system_uninstall(args) == 7, \
        "stopped-but-enabled still leaves a loadable unit"

    calls.clear()
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    assert deploy.system_uninstall(args) == 0
    assert any(runs_installer(c) for c in calls)


# --------------------------------------------------------------------------
# uninstall
# --------------------------------------------------------------------------

def test_uninstall_runs_the_deployed_helper_not_the_payload_directory(
        tmp_path, monkeypatch):
    """deploy.py's bytes are fixed once loaded, but install.sh is opened
    later and sources wrapped_names.sh later still, so the directory's owner
    can replace either after the root operator started."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    args = _args(tmp_path)
    pass_uninstall_checks(monkeypatch, args.prefix)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    assert deploy.system_uninstall(args) == 0

    installer = next(arg for c in calls for arg in c if "install.sh" in arg)
    assert installer.startswith(args.prefix), installer
    assert not installer.startswith(deploy.REPO), installer


def test_uninstall_refuses_rather_than_falling_back_to_the_payload_directory(
        tmp_path, monkeypatch, capsys):
    """A fallback would reopen exactly the path being closed, so a missing
    deployed helper is a refusal -- with the manual steps, naming every
    hook file the build knows (issue #196)."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    args = _args(tmp_path)
    pass_uninstall_checks(monkeypatch, args.prefix)
    os.unlink(os.path.join(args.prefix, "shim", "install.sh"))
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    assert deploy.system_uninstall(args) == 5
    assert not [arg for c in calls for arg in c if "install.sh" in arg]
    err = capsys.readouterr().err
    for path in deploy.all_hook_files(args):
        assert path in err, (path, err)
    assert os.path.join(args.prefix, "bin") in err
    assert "rm -f" not in err, err
    assert "setfacl" not in err, err


@pytest.mark.parametrize("fish, zsh, bash", [
    (True, True, True),
    (False, True, True),
    (True, False, False),
    (False, True, False),
    (False, False, False),
])
def test_a_refused_uninstall_helper_names_every_hook_the_build_knows(
        tmp_path, monkeypatch, capsys, fish, zsh, bash):
    """Issue #196, reversing issue #142's narrowing for this message: the
    hand route follows install.sh --uninstall, which visits every hook file
    the build knows, enabled or not. So both steps appear whatever the table
    enables, and each is worded to hold for a file that was never ours: the
    marker step "where present", the drop-in only with its header."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    monkeypatch.setattr(deploy, "HOOK_ENABLED_FISH", fish)
    monkeypatch.setattr(deploy, "HOOK_ENABLED_ZSH", zsh)
    monkeypatch.setattr(deploy, "HOOK_ENABLED_BASH", bash)
    args = _args(tmp_path)
    pass_uninstall_checks(monkeypatch, args.prefix)
    os.unlink(os.path.join(args.prefix, "shim", "install.sh"))
    monkeypatch.setattr(deploy, "run", recording_run([]))

    assert deploy.system_uninstall(args) == 5
    err = capsys.readouterr().err
    assert "fish drop-in" in err, err
    assert args.fish_conf_file in err, err
    # The drop-in's condition is install.sh's: outright when the hook is
    # enabled, only with its generated header when it is not.
    assert ("generated header" in err) == (not fish), err
    assert ("outright" in err) == fish, err
    assert "walk-blocker markers" in err, err
    assert "enables none" not in err, err
    assert "none on this site" not in err, err
    # The marker step names exactly the shared files, never the fish
    # drop-in, which is removed whole rather than stripped.
    strip = " ".join(err.split("walk-blocker markers in", 1)[1]
                     .split(";", 1)[0].split())
    named = [f.strip() for f in strip.rsplit(", where present", 1)[0]
             .split(",")]
    assert named == [args.bashrc_file, args.zshenv_file], err
    # Each hook path ends its own line, so a stamped path cannot push its
    # step past 80 columns.
    lines = err.splitlines()
    assert "  %s, where present;" % ", ".join(named) in lines, err
    assert "  remove the fish drop-in %s" % args.fish_conf_file in lines, err


def test_a_refused_uninstall_helper_leaves_the_units_as_they_were(
        tmp_path, monkeypatch, capsys):
    """Issue #110. The helper was checked after `systemctl disable --now`
    and `systemctl stop`, so its refusal (exit 5) left Layer 2 down and
    Layer 1 installed. It is now checked before the first command, like
    every other uninstall refusal: exit 5, no command at all, and the text
    no longer says the units are stopped. Before the fix both systemctl
    calls are recorded."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    args = _args(tmp_path)
    pass_uninstall_checks(monkeypatch, args.prefix)
    os.unlink(os.path.join(args.prefix, "shim", "wrapped_names.sh"))
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    assert deploy.system_uninstall(args) == 5
    assert calls == [], calls
    err = capsys.readouterr().err
    assert "refusing to run the teardown helper" in err, err
    assert "Nothing has been touched" in err, err
    assert "already stopped" not in err, err


def test_a_refused_uninstall_helper_names_the_spool_memory(
        tmp_path, monkeypatch, capsys):
    """The hand route stands in for install.sh --uninstall, which also
    removes the relink's memory from the spool; the route says so."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    args = _args(tmp_path)
    pass_uninstall_checks(monkeypatch, args.prefix)
    os.unlink(os.path.join(args.prefix, "shim", "install.sh"))
    monkeypatch.setattr(deploy, "run", recording_run([]))

    assert deploy.system_uninstall(args) == 5
    err = capsys.readouterr().err
    assert os.path.join(args.spool_dir, deploy.UNCOVERED_NAME) in err, err
    # And the linked-set memory beside it (ADR-0031).
    assert os.path.join(args.spool_dir, deploy.LINKED_NAME) in err, err
    # And the injection marker (ADR-0035).
    assert os.path.join(args.spool_dir, deploy.FIRST_HOOK_NAME) in err, err


def test_deploy_and_install_name_the_same_spool_memory():
    """The hand route names the file install.sh --uninstall removes."""
    with open(os.path.join(ROOT, "node", "shim", "install.sh")) as fh:
        text = fh.read()
    assert "\nUNCOVERED_NAME=%s\n" % deploy.UNCOVERED_NAME in text


def test_deploy_and_install_name_the_same_linked_memory():
    """ADR-0031's memory: one literal in install.sh, one in deploy.py, and
    both it and its write-and-rename are installer-owned spool names, so
    the deploy repairs and checks them like the rest."""
    with open(os.path.join(ROOT, "node", "shim", "install.sh")) as fh:
        text = fh.read()
    assert "\nLINKED_NAME=%s\n" % deploy.LINKED_NAME in text
    assert deploy.LINKED_NAME in deploy.INSTALLER_OWNED_SPOOL_NAMES
    assert deploy.LINKED_NAME + ".new" in deploy.INSTALLER_OWNED_SPOOL_NAMES


def test_deploy_and_install_name_the_same_injection_marker():
    """ADR-0035's marker: one literal in install.sh, one in deploy.py, and
    both it and its write-and-rename are installer-owned spool names."""
    with open(os.path.join(ROOT, "node", "shim", "install.sh")) as fh:
        text = fh.read()
    assert "\nFIRST_HOOK_NAME=%s\n" % deploy.FIRST_HOOK_NAME in text
    assert deploy.FIRST_HOOK_NAME in deploy.INSTALLER_OWNED_SPOOL_NAMES
    assert deploy.FIRST_HOOK_NAME + ".new" in deploy.INSTALLER_OWNED_SPOOL_NAMES


def test_a_refused_uninstall_helper_gives_the_journal_revoke_commands(
        tmp_path, monkeypatch, capsys):
    """An earlier deploy's drop-in records a journal grant. The refusal
    names the drop-in and the setfacl that revokes the grant under every
    journal root, the same command the teardown itself would run."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    args = _args(tmp_path)
    pass_uninstall_checks(monkeypatch, args.prefix)
    os.unlink(os.path.join(args.prefix, "shim", "install.sh"))
    os.makedirs(args.tmpfiles_dir)
    with open(_dropin(args), "w") as fh:
        fh.write(_old_dropin(31337))
    monkeypatch.setattr(deploy, "JOURNAL_ROOTS",
                        (str(tmp_path / "j1"), str(tmp_path / "j2")))
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    assert deploy.system_uninstall(args) == 5
    assert calls == [], calls
    err = capsys.readouterr().err
    assert _dropin(args) in err, err
    for root in deploy.JOURNAL_ROOTS:
        # The command written out, not rebuilt from journal_revoke_command(),
        # so a change to that function's flags is caught here too.
        command = ("setfacl -R -P -x group:31337,default:group:31337 %s"
                   % root)
        assert "`%s`" % command in err, (command, err)
    rm = "`rm -f %s`" % _dropin(args)
    assert rm in err, err
    assert err.rindex("`setfacl") < err.index(rm), err


def test_the_printed_journal_revoke_is_quoted_for_a_shell(
        tmp_path, monkeypatch, capsys):
    """The refusal's setfacl is for root to paste: a root with a space in it
    must come out as one shell word."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    monkeypatch.setattr(deploy, "JOURNAL_ROOTS", ("/var/log/a journal",))
    args = _args(tmp_path)
    pass_uninstall_checks(monkeypatch, args.prefix)
    os.unlink(os.path.join(args.prefix, "shim", "install.sh"))
    os.makedirs(args.tmpfiles_dir)
    with open(_dropin(args), "w") as fh:
        fh.write(_old_dropin(31337))
    monkeypatch.setattr(deploy, "run", recording_run([]))

    assert deploy.system_uninstall(args) == 5
    err = capsys.readouterr().err
    assert ("`setfacl -R -P -x group:31337,default:group:31337 "
            "'/var/log/a journal'`") in err, err


def test_the_uninstall_helper_must_be_root_owned_and_not_a_symlink(tmp_path,
                                                                   monkeypatch):
    """Both files, because install.sh SOURCES wrapped_names.sh into its own
    shell -- so a swap of either is root execution."""
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda p, trusted_uids=(0,), trusted_gids=(): [])
    staged = tmp_path / "prefix" / "shim"
    staged.mkdir(parents=True)
    for name in ("install.sh", "wrapped_names.sh"):
        (staged / name).write_text("")
    prefix = str(tmp_path / "prefix")

    monkeypatch.setattr(
        deploy, "unowned_by",
        lambda root, uid=0: [deploy.Unowned(root, deploy.UNOWNED_FOREIGN_UID,
                                            "owned by uid %d" % os.getuid())])
    assert deploy.uninstall_helper(prefix)[0] is None

    monkeypatch.setattr(deploy, "unowned_by", lambda root, uid=0: [])
    helper, why = deploy.uninstall_helper(prefix)
    assert why is None, why
    assert helper == str(staged / "install.sh")

    (staged / "install.sh").unlink()
    os.symlink(str(tmp_path / "elsewhere.sh"), str(staged / "install.sh"))
    assert deploy.uninstall_helper(prefix)[0] is None

    (staged / "install.sh").unlink()
    (staged / "install.sh").write_text("")
    (staged / "wrapped_names.sh").unlink()
    os.symlink(str(tmp_path / "other.sh"), str(staged / "wrapped_names.sh"))
    assert deploy.uninstall_helper(prefix)[0] is None


def _uninstall_with_a_planted_link(tmp_path, monkeypatch, attr):
    """Plant a symlink to a 0600 secret where the hook file named by `attr`
    would be, under a directory others can write, and run the uninstall.
    Returns (rc, calls, secret, link)."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    shared = tmp_path / "shared"
    shared.mkdir()
    secret = tmp_path / "secret"
    secret.write_text("SECRET\n")
    secret.chmod(0o600)
    link = shared / "hookfile"
    link.symlink_to(secret)

    prefix = tmp_path / "p"
    prefix.mkdir()
    (prefix / deploy.PAYLOAD_MARKER).write_text("")

    real = deploy.untrusted_prefix_chain
    monkeypatch.setattr(
        deploy, "untrusted_prefix_chain",
        lambda path, trusted_uids=(0,), trusted_gids=(): real(
            path, trusted_uids=(0, os.getuid()), trusted_gids=trusted_gids))
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    shared.chmod(0o777)          # the precondition: others can plant the link
    try:
        args = _args(tmp_path, prefix=str(prefix), **{attr: str(link)})
        rc = deploy.system_uninstall(args)
    finally:
        shared.chmod(0o755)
    return rc, calls, secret, link


@pytest.mark.parametrize("attr", ["bashrc_file", "zshenv_file", "fish_conf_file"])
def test_uninstall_validates_every_hook_file_it_writes_not_only_the_prefix(
        tmp_path, monkeypatch, attr):
    """`strip_block()` READS the hook file and replaces it with a
    root-created 0644 regular file, so a symlink planted in a writable
    directory had its target's contents copied out world-readable. Every
    hook file, fish's drop-in included: it is `rm -f`'d on uninstall
    regardless of its gate."""
    rc, calls, secret, link = _uninstall_with_a_planted_link(tmp_path, monkeypatch, attr)
    assert rc == 6
    assert not any(runs_installer(c) for c in calls), calls
    assert secret.stat().st_mode & 0o777 == 0o600
    assert os.path.islink(str(link)), "the link must be untouched"


def test_a_disabled_hooks_file_is_still_validated_as_a_path(tmp_path, monkeypatch):
    """Disabled means never written; it does not mean unchecked. The
    uninstall still visits a disabled hook's file and strips a block of ours
    from it (issue #196), so its path gets the same checks as any other."""
    monkeypatch.setattr(deploy, "HOOK_ENABLED_FISH", False)
    assert [shell for _a, shell, enabled in deploy.hook_table() if enabled] == \
        ["bash", "zsh"]
    rc, calls, secret, link = _uninstall_with_a_planted_link(
        tmp_path, monkeypatch, "fish_conf_file")
    assert rc == 6
    assert calls == [], calls
    assert os.path.islink(str(link))

    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda p, trusted_uids=(0,), trusted_gids=(): [])
    fifo = tmp_path / "fifo"
    os.mkfifo(str(fifo))
    assert deploy.validate_root_write_paths(
        _args(tmp_path, fish_conf_file=str(fifo)), attrs=("fish_conf_file",)) == 6


def test_a_disabled_hook_is_named_where_the_operator_is_told_to_look(
        tmp_path, monkeypatch, capsys):
    """Issue #196: install.sh --uninstall visits every hook file the build
    knows, enabled or not, so the manual steps name a disabled hook's file
    too -- a block an earlier install wrote there is still there to strip.
    The install-side list, enabled_hook_files(), stays enabled-only."""
    monkeypatch.setattr(deploy, "HOOK_ENABLED_ZSH", False)
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    args = _args(tmp_path)
    assert deploy.enabled_hook_files(args) == [args.bashrc_file, args.fish_conf_file]
    assert deploy.all_hook_files(args) == [
        args.bashrc_file, args.zshenv_file, args.fish_conf_file]
    pass_uninstall_checks(monkeypatch, args.prefix)
    os.unlink(os.path.join(args.prefix, "shim", "install.sh"))
    monkeypatch.setattr(deploy, "run", recording_run([]))
    assert deploy.system_uninstall(args) == 5
    err = capsys.readouterr().err
    for path in deploy.all_hook_files(args):
        assert path in err, (path, err)


def test_a_failed_uninstall_helper_names_every_hook_file(
        tmp_path, monkeypatch, capsys):
    """Exit 8's "check the hook files" names all three, enabled or not:
    a partial install.sh --uninstall may have left a block in any file it
    visits (issue #196)."""
    monkeypatch.setattr(deploy, "HOOK_ENABLED_ZSH", False)
    monkeypatch.setattr(deploy, "HOOK_ENABLED_FISH", False)
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    args = _args(tmp_path)
    pass_uninstall_checks(monkeypatch, args.prefix)

    def helper_fails(cmd, check=True, capture=True, dry_run=False, env=None):
        if cmd[:2] == ["systemctl", "is-active"]:
            return subprocess.CompletedProcess(cmd, 3, "inactive\n", "")
        if cmd[:2] == ["systemctl", "show"]:
            return subprocess.CompletedProcess(cmd, 0, "disabled\n", "")
        if any("install.sh" in arg for arg in cmd):
            return subprocess.CompletedProcess(cmd, 3, "", "")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(deploy, "run", helper_fails)
    assert deploy.system_uninstall(args) == 8
    err = capsys.readouterr().err
    assert "Layer 1 may still be installed" in err, err
    for path in deploy.all_hook_files(args):
        assert path in err, (path, err)


def test_uninstall_reports_a_teardown_it_did_not_achieve(tmp_path,
                                                          monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    args = _args(tmp_path)
    pass_uninstall_checks(monkeypatch, args.prefix)

    calls = []

    def rm_fails(cmd, check=True, capture=True, dry_run=False, env=None):
        calls.append(cmd)
        if cmd[:2] == ["systemctl", "is-active"]:
            return subprocess.CompletedProcess(cmd, 3, "inactive\n", "")
        if cmd[:2] == ["systemctl", "show"]:
            return subprocess.CompletedProcess(cmd, 0, "disabled\n", "")
        if cmd[0] == "rm":
            return subprocess.CompletedProcess(cmd, 1, "", "read-only fs")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    monkeypatch.setattr(deploy, "run", rm_fails)
    assert deploy.system_uninstall(args) == 8

    monkeypatch.setattr(deploy, "run", recording_run([]))
    assert deploy.system_uninstall(args) == 0, "a clean teardown still reports 0"


def test_uninstall_refuses_an_unmarked_directory(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda p, trusted_uids=(0,), trusted_gids=(): [])
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    shared = tmp_path / "usr-local-lookalike"
    (shared / "bin").mkdir(parents=True)
    monkeypatch.setattr(deploy, "DEFAULT_PREFIX", str(shared))
    assert deploy.system_uninstall(_args(tmp_path)) == 6
    assert not any(runs_installer(c) for c in calls), calls


# The installed configuration must be this payload's (ADR-0027). Every case
# refuses with 6 before the first command, so the assertion is on `calls`
# being empty, not merely on install.sh being absent from it.

def _uninstall_with_installed_site(tmp_path, monkeypatch, write_site,
                                   **overrides):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    args = _args(tmp_path, **overrides)
    pass_uninstall_checks(monkeypatch, args.prefix)
    site = os.path.join(args.prefix, "site.toml")
    os.unlink(site)
    write_site(site)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    return deploy.system_uninstall(args), calls


def _other_config(site):
    with open(EXAMPLE_SITE, "rb") as fh:
        data = fh.read()
    with open(site, "wb") as fh:
        fh.write(data + b"# a comment is a different configuration\n")


def test_uninstall_proceeds_when_the_installed_config_is_this_payloads(
        tmp_path, monkeypatch):
    """The fixture installs the file the module was stamped from, and its
    empty marker names no version: VERSION is deliberately not compared."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    args = _args(tmp_path)
    pass_uninstall_checks(monkeypatch, args.prefix)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    assert deploy.system_uninstall(args) == 0
    assert any(runs_installer(c) for c in calls)


def test_uninstall_refuses_an_install_of_another_configuration(
        tmp_path, monkeypatch, capsys):
    code, calls = _uninstall_with_installed_site(
        tmp_path, monkeypatch, _other_config)
    assert code == 6
    assert calls == [], "nothing may run before the refusal"
    err = capsys.readouterr().err
    with open(os.path.join(_args(tmp_path).prefix, "site.toml"), "rb") as fh:
        installed = hashlib.sha256(fh.read()).hexdigest()
    assert installed in err and deploy.SITE_SHA256 in err, err
    assert "walk-blocker provenance --sha256" in err, err
    assert "Re-run the install" not in err, err


@pytest.mark.parametrize("dry_run", [False, True], ids=["run", "preview"])
def test_uninstall_preview_refuses_another_configuration_too(
        tmp_path, monkeypatch, capsys, dry_run):
    """The dry run reaches the same answer, and names the same recovery, as
    the run it previews."""
    code, calls = _uninstall_with_installed_site(
        tmp_path, monkeypatch, _other_config, dry_run=dry_run)
    assert code == 6
    assert calls == []
    assert "walk-blocker provenance --sha256" in capsys.readouterr().err


@pytest.mark.parametrize("dry_run", [False, True], ids=["run", "preview"])
def test_uninstall_refuses_when_the_installed_config_is_absent(
        tmp_path, monkeypatch, capsys, dry_run):
    """The marker lands first, so an install that stopped half way can be
    marked with no configuration beside it. No build can match a file that
    is not there, so the recovery named is the re-install, never a rebuild
    of a digest that does not exist."""
    code, calls = _uninstall_with_installed_site(
        tmp_path, monkeypatch, lambda site: None, dry_run=dry_run)
    assert (code, calls) == (6, [])
    err = capsys.readouterr().err
    assert "does not exist" in err, err
    assert "installed site.toml  sha256" not in err, "no digest to print"
    assert "Re-run the install" in err, err
    assert "provenance" not in err, err


def test_uninstall_refuses_a_symlinked_installed_config(tmp_path, monkeypatch):
    """Even to a file with the right bytes: the link is not what the install
    wrote."""
    def link(site):
        target = str(tmp_path / "elsewhere.toml")
        shutil.copyfile(EXAMPLE_SITE, target)
        os.symlink(target, site)
    code, calls = _uninstall_with_installed_site(tmp_path, monkeypatch, link)
    assert (code, calls) == (6, [])


def test_uninstall_refuses_an_installed_config_that_is_not_a_regular_file(
        tmp_path, monkeypatch):
    code, calls = _uninstall_with_installed_site(tmp_path, monkeypatch,
                                                 os.mkfifo)
    assert (code, calls) == (6, [])


def test_uninstall_refuses_an_installed_config_owned_by_someone_else(
        tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    args = _args(tmp_path)
    pass_uninstall_checks(monkeypatch, args.prefix)
    site = os.path.join(args.prefix, "site.toml")

    def unowned(root, uid=0):
        if root == site:
            return [deploy.Unowned(site, "owner", "owned by uid 1000")]
        return []
    monkeypatch.setattr(deploy, "unowned_by", unowned)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    assert deploy.system_uninstall(args) == 6
    assert calls == []


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a mode-0 file")
def test_uninstall_refuses_an_unreadable_installed_config(tmp_path,
                                                          monkeypatch):
    """Never a match: a file this cannot read vouches for nothing."""
    def unreadable(site):
        shutil.copyfile(EXAMPLE_SITE, site)
        os.chmod(site, 0)
    code, calls = _uninstall_with_installed_site(tmp_path, monkeypatch,
                                                 unreadable)
    assert (code, calls) == (6, [])


def test_uninstall_refuses_a_symlinked_prefix(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    link = tmp_path / "x"
    link.symlink_to(tmp_path / "real")
    (tmp_path / "real").mkdir()
    open(str(link / deploy.PAYLOAD_MARKER), "w").close()

    chain = deploy.untrusted_prefix_chain(str(link),
                                          trusted_uids=(0, os.getuid()))
    assert [why for _, why in chain if "symlink" in why], chain

    assert deploy.system_uninstall(_args(tmp_path, prefix=str(link))) == 6
    assert not any(runs_installer(c) for c in calls), calls


def test_uninstall_does_not_claim_removal_it_did_not_achieve(
        tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    args = _args(tmp_path)
    pass_uninstall_checks(monkeypatch, args.prefix)

    calls = []

    def failing_run(cmd, check=True, capture=True, dry_run=False, env=None):
        calls.append(cmd)
        if cmd[:2] == ["systemctl", "is-active"]:
            return subprocess.CompletedProcess(cmd, 3, "inactive\n", "")
        if cmd[:2] == ["systemctl", "show"]:
            return subprocess.CompletedProcess(cmd, 0, "disabled\n", "")
        rc = 1 if runs_installer(cmd) else 0
        return subprocess.CompletedProcess(cmd, rc, "", "")

    monkeypatch.setattr(deploy, "run", failing_run)
    assert deploy.system_uninstall(args) == 8
    assert any(runs_installer(c) for c in calls), calls


def test_uninstall_refuses_a_prefix_that_would_delete_system_binaries(
        tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    assert deploy.system_uninstall(_args(tmp_path, prefix="/")) == 6
    assert calls == [], "nothing may run before the prefix is judged"


# --------------------------------------------------------------------------
# unit files
# --------------------------------------------------------------------------

def exec_lines(prefix):
    """The rendered service's directives starting with `prefix`, as
    (directive, value) pairs."""
    service, _timer = deploy.render_units("/PFX", "/SPOOL")
    return [tuple(line.split("=", 1)) for line in service.splitlines()
            if line.startswith(prefix)]


def timer_lines():
    _service, timer = deploy.render_units("/PFX", "/SPOOL")
    return dict(tuple(line.split("=", 1)) for line in timer.splitlines()
                if "=" in line and not line.startswith(("#", "[")))


def test_unit_files_are_0644_regardless_of_the_root_shells_umask(tmp_path,
                                                                  monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))

    old = os.umask(0)
    try:
        args = _args(tmp_path)
        assert deploy.system_execute(args) == 0
        for name in (deploy.SERVICE_UNIT, deploy.TIMER_UNIT):
            mode = os.stat(os.path.join(args.unit_dir, name)).st_mode & 0o777
            assert mode == 0o644, "%s is %o under umask 000" % (name, mode)
    finally:
        os.umask(old)


def test_created_unit_dir_intermediates_are_not_world_writable(tmp_path,
                                                               monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))

    old = os.umask(0)
    try:
        monkeypatch.setattr(deploy, "DEFAULT_UNIT_DIR",
                            str(tmp_path / "new" / "units"))
        args = _args(tmp_path)
        assert deploy.system_execute(args) == 0
        for path in (tmp_path / "new", tmp_path / "new" / "units"):
            mode = path.stat().st_mode & 0o777
            assert not mode & 0o022, "%s is %o" % (path, mode)
    finally:
        os.umask(old)


def test_write_unit_reasserts_ownership_not_only_mode(tmp_path, monkeypatch):
    unit = tmp_path / deploy.SERVICE_UNIT
    unit.write_text("stale\n")

    chowned = []
    real_fchown = os.fchown
    monkeypatch.setattr(
        os, "fchown",
        lambda fd, uid, gid: chowned.append((uid, gid)))
    deploy.write_unit(str(unit), "[Unit]\n")
    assert chowned == [(0, 0)], chowned
    assert unit.read_text() == "[Unit]\n"
    assert unit.stat().st_mode & 0o777 == 0o644

    monkeypatch.setattr(os, "fchown", real_fchown)
    deploy.write_unit(str(unit), "[Unit]\n")          # no raise as ourselves

    def refuse(fd, uid, gid):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(os, "fchown", refuse)
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    try:
        deploy.write_unit(str(unit), "[Unit]\n")
        raise AssertionError("root must not swallow a failed fchown")
    except PermissionError:
        pass


def test_a_unit_path_that_is_a_symlink_is_not_followed(tmp_path):
    target = tmp_path / "precious"
    target.write_text("do not truncate me\n")
    link = tmp_path / deploy.SERVICE_UNIT
    link.symlink_to(target)

    with pytest.raises(OSError):
        deploy.write_unit(str(link), "[Unit]\n")
    assert target.read_text() == "do not truncate me\n"


def test_the_reaper_ships_the_action_the_site_states():
    """`[reaper].action` has no default (ADR-0037): the example states
    `kill`, and so this suite's payload carries `--kill` because the site
    said so, not because anything fell back to it. Checked against
    ExecStart specifically: `--kill-after` on the unrelated ExecStartPre
    legitimately puts `--kill` elsewhere in the unit."""
    assert deploy.REAPER_ACTION == VALUES["site.toml:reaper.action"] == "kill"
    _directive, command = exec_lines("ExecStart=")[0]
    assert "--kill" in command.split()
    assert "--report" not in command


@pytest.mark.parametrize("action, flags, verb", [
    ("report", ["--report"], "report"),
    ("kill", ["--kill"], "report and stop"),
])
def test_the_compiled_action_is_all_that_puts_kill_in_execstart(
        monkeypatch, action, flags, verb):
    """`[reaper].action` is stamped as REAPER_ACTION and is the whole of
    what decides the reaper's flags: `kill` renders `--kill` and nothing
    else, `report` renders no `--kill` at all, and the retired
    `--kill-others` is rendered by neither (ADR-0034). The Description says
    the same thing in words, so `systemctl status` reads right too."""
    monkeypatch.setattr(deploy, "REAPER_ACTION", action)
    _directive, command = exec_lines("ExecStart=")[0]
    words = command.split()
    assert words[2:] == flags + ["--spool", "/SPOOL"], command
    assert ("--kill" in words) == (action == "kill")
    assert "--kill-others" not in command
    _d, description = exec_lines("Description=")[0]
    assert description.endswith(": %s unbounded filesystem walks" % verb), description


def test_the_action_tables_are_exactly_the_schema_enum():
    """deploy.py's two tables and the schema's enum are one closed set: a
    value the schema accepts cannot reach render_units() unmapped, and no
    mapping exists for a value the schema refuses."""
    from walk_blocker import config
    props = config.load_schema()["properties"]["reaper"]["properties"]
    enum = set(props["action"]["enum"])
    assert set(deploy.REAPER_FLAGS) == enum == set(deploy.REAPER_VERBS)
    # ADR-0037: a site states the action; the schema offers no fallback.
    assert "default" not in props["action"]


def test_the_preview_and_the_install_agree_on_a_promoted_unit(
        tmp_path, monkeypatch, capsys):
    """The dry run is where an operator reads the ExecStart a promotion
    writes, before it is written; both come from render_units() (ADR-0034),
    and the post-install message says which mode landed."""
    monkeypatch.setattr(deploy, "REAPER_ACTION", "kill")
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))
    args = _args(tmp_path)
    assert deploy.system_preview(args) == 0
    previewed = capsys.readouterr().out
    line = "ExecStart=%s %s/reaper.py --kill --spool %s" % (
        deploy.TRUSTED_PYTHON3, args.prefix, args.spool_dir)
    assert line in previewed.splitlines(), previewed

    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    assert deploy.system_execute(args) == 0
    out = capsys.readouterr().out
    written = open(os.path.join(args.unit_dir, deploy.SERVICE_UNIT)).read()
    assert line in written.splitlines(), written
    assert ("installed, and the reaper signals findings outside NEVER_KILL,\n"
            "up to [reaper].max_kills per poll (reaper.action = kill).") in out, out
    assert "report-only" not in out


def test_layer_2_does_not_depend_on_layer_1_housekeeping():
    """The availability inversion: without the `-`, any refusal reachable
    from install.sh's relink arm stopped the reaper -- the layer that exists
    BECAUSE Layer 1 is bypassable made to depend on Layer 1's bookkeeping."""
    pre = exec_lines("ExecStartPre=")
    assert len(pre) == 1, pre
    _directive, command = pre[0]
    assert command.startswith("-"), (
        "a Layer 1 refusal must not suppress ExecStart: %r" % command)


def test_a_hung_relink_cannot_eat_the_units_start_timeout():
    """The `-` ignores a non-zero EXIT, not a hang: so the bound is
    explicit -- the compiled `timeout` binary, `--kill-after` from
    `[timer].relink_kill_after_s`, the duration from
    `[timer].relink_timeout_s`, the compiled shell, and the deployed
    installer with no path flags. systemd does not search PATH, so every
    command token is absolute."""
    _directive, command = exec_lines("ExecStartPre=")[0]
    words = command.lstrip("-").split()
    assert words[0] == deploy.TRUSTED_TIMEOUT and words[0].startswith("/"), command
    assert words[1] == "--kill-after=%d" % deploy.RELINK_KILL_AFTER_S, command
    assert words[2] == str(deploy.RELINK_TIMEOUT_S) and int(words[2]) > 0, command
    assert words[3] == deploy.TRUSTED_SH and words[3].startswith("/"), command
    assert words[4] == "/PFX/shim/install.sh", command
    assert words[5:] == ["--relink"], command


def test_the_kill_after_grace_period_is_positive_and_bounded():
    """`--kill-after` only helps if it is neither 0 nor large enough to
    itself threaten the service's start budget alongside the initial wait."""
    _directive, command = exec_lines("ExecStartPre=")[0]
    words = command.lstrip("-").split()
    grace = int(words[1].split("=", 1)[1])
    duration = int(words[2])
    assert 0 < grace, words[1]
    timeout_start = int(dict(exec_lines("TimeoutStartSec="))["TimeoutStartSec"])
    assert timeout_start == deploy.TIMEOUT_START_SEC
    assert duration + grace < timeout_start, (
        "timeout plus kill-after must stay clear of TimeoutStartSec: %r" % command)


def test_the_reapers_own_exit_status_still_reaches_the_unit():
    """The asymmetry is the point: exactly one Exec* directive tolerates
    failure, and it is the housekeeping one."""
    start = exec_lines("ExecStart=")
    assert len(start) == 1, start
    _directive, command = start[0]
    assert not command.startswith("-"), (
        "the finding alarm dies if the reaper's exit status is ignored")
    words = command.split()
    assert words[0] == deploy.TRUSTED_PYTHON3
    assert words[1] == "/PFX/reaper.py"
    assert words[2:] == [deploy.REAPER_FLAGS[deploy.REAPER_ACTION],
                         "--spool", "/SPOOL"], command
    assert ("SuccessExitStatus", "0") in exec_lines("SuccessExitStatus=")

    tolerant = [d for d, c in exec_lines("Exec") if c.startswith("-")]
    assert tolerant == ["ExecStartPre"], tolerant


def test_the_timer_carries_the_stamped_slot_and_settings(monkeypatch):
    """The slot is site config chosen against the live schedule, and the
    jitter and coalescing settings are what would undo it; all four come
    from the compiled constants, and a change to any of them is carried."""
    lines = timer_lines()
    assert lines["OnCalendar"] == deploy.TIMER_SLOT == VALUES["site.toml:timer.on_calendar"]
    assert lines["RandomizedDelaySec"] == str(deploy.TIMER_RANDOMIZED_DELAY_SEC)
    assert lines["AccuracySec"] == deploy.TIMER_ACCURACY_SEC
    assert lines["Persistent"] == "false"
    assert lines["WantedBy"] == "timers.target"

    monkeypatch.setattr(deploy, "TIMER_SLOT", "*:03,33:15")
    monkeypatch.setattr(deploy, "TIMER_RANDOMIZED_DELAY_SEC", 5)
    monkeypatch.setattr(deploy, "TIMER_ACCURACY_SEC", "500ms")
    monkeypatch.setattr(deploy, "TIMER_PERSISTENT", True)
    lines = timer_lines()
    assert lines["OnCalendar"] == "*:03,33:15"
    assert lines["RandomizedDelaySec"] == "5"
    assert lines["AccuracySec"] == "500ms"
    assert lines["Persistent"] == "true"


def test_the_unit_descriptions_carry_the_sites_display_name():
    service, timer = deploy.render_units("/PFX", "/SPOOL")
    for text in (service, timer):
        description = next(l for l in text.splitlines() if l.startswith("Description="))
        assert deploy.DISPLAY_NAME in description, description
        assert VALUES["site.toml:site.display_name"] in description


def test_the_payload_does_not_live_on_the_filesystem_it_watches():
    """A home directory may be on the filesystem under investigation."""
    service, timer = deploy.render_units("/PFX", "/SPOOL")
    for text in (service, timer):
        assert "$HOME" not in text
        assert "~" not in text
    assert "never under a home directory" in deploy.__doc__


def test_the_preview_prints_the_rendered_units_the_install_writes(
        tmp_path, monkeypatch, capsys):
    """Preview <-> execute parity on the units: the preview prints the two
    unit files rendered from the same constants and paths the install
    writes, line for line, with the site's values in them."""
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))
    args = _args(tmp_path)
    assert deploy.system_preview(args) == 0
    previewed = capsys.readouterr().out

    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    assert deploy.system_execute(args) == 0
    for name in (deploy.SERVICE_UNIT, deploy.TIMER_UNIT):
        path = os.path.join(args.unit_dir, name)
        written = open(path).read()
        assert "# --- %s ---" % path in previewed
        for line in written.rstrip("\n").splitlines():
            assert line in previewed.splitlines(), line
    assert "OnCalendar=%s" % VALUES["site.toml:timer.on_calendar"] in previewed
    assert "TimeoutStartSec=%d" % VALUES["site.toml:timer.timeout_start_sec"] in previewed
    assert "ExecStart=%s %s/reaper.py %s --spool %s" % (
        VALUES["site.toml:trusted_binaries.python3"], args.prefix,
        deploy.REAPER_FLAGS[VALUES["site.toml:reaper.action"]],
        args.spool_dir) in previewed


# --------------------------------------------------------------------------
# hook files as root-write sinks
# --------------------------------------------------------------------------

def test_a_symlinked_bashrc_file_is_refused_before_it_is_read(tmp_path,
                                                              monkeypatch):
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda p, trusted_uids=(0,), trusted_gids=(): [])
    secret = tmp_path / "secret"
    secret.write_text("PRIVATE\n")
    secret.chmod(0o600)
    link = tmp_path / "bashrc-link"
    os.symlink(str(secret), str(link))

    args = _args(tmp_path, bashrc_file=str(link))
    assert deploy.validate_root_write_paths(
        args, attrs=("bashrc_file",)) == 6
    assert secret.read_text() == "PRIVATE\n"
    assert stat.S_IMODE(os.stat(str(secret)).st_mode) == 0o600


def test_a_dangling_bashrc_symlink_is_refused_too(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda p, trusted_uids=(0,), trusted_gids=(): [])
    link = tmp_path / "dangling"
    os.symlink(str(tmp_path / "nope"), str(link))
    args = _args(tmp_path, bashrc_file=str(link))
    assert deploy.validate_root_write_paths(args, attrs=("bashrc_file",)) == 6


def test_a_bashrc_that_is_not_a_regular_file_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda p, trusted_uids=(0,), trusted_gids=(): [])
    fifo = tmp_path / "fifo"
    os.mkfifo(str(fifo))
    args = _args(tmp_path, bashrc_file=str(fifo))
    assert deploy.validate_root_write_paths(args, attrs=("bashrc_file",)) == 6


def test_a_regular_or_absent_bashrc_file_is_accepted(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda p, trusted_uids=(0,), trusted_gids=(): [])
    monkeypatch.setattr(deploy, "unowned_by", lambda root, uid=0: [])
    plain = tmp_path / "bashrc"
    plain.write_text("# existing\n")
    assert deploy.validate_root_write_paths(
        _args(tmp_path, bashrc_file=str(plain)), attrs=("bashrc_file",)) == 0
    assert deploy.validate_root_write_paths(
        _args(tmp_path, bashrc_file=str(tmp_path / "not-yet")),
        attrs=("bashrc_file",)) == 0


def test_a_bashrc_file_owned_by_someone_else_is_refused(tmp_path, monkeypatch):
    """`prepend_block` PRESERVES the existing contents, and install.sh's
    verify then has the shell source the whole file AS ROOT -- so a
    user-owned or group-writable hook file lets its owner choose what runs
    during the deploy."""
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda p, trusted_uids=(0,), trusted_gids=(): [])
    bashrc = tmp_path / "bashrc"
    bashrc.write_text("# somebody else's\n")

    args = _args(tmp_path, bashrc_file=str(bashrc))
    assert deploy.validate_root_write_paths(
        args, attrs=("bashrc_file",)) == 6

    monkeypatch.setattr(deploy, "unowned_by", lambda root, uid=0: [])
    assert deploy.validate_root_write_paths(
        _args(tmp_path, bashrc_file=str(bashrc)),
        attrs=("bashrc_file",)) == 0


def test_an_absent_bashrc_file_needs_no_owner(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda p, trusted_uids=(0,), trusted_gids=(): [])
    calls = []
    monkeypatch.setattr(deploy, "unowned_by",
                        lambda root, uid=0: calls.append(root) or [])
    args = _args(tmp_path, bashrc_file=str(tmp_path / "not-yet"))
    assert deploy.validate_root_write_paths(args, attrs=("bashrc_file",)) == 0
    assert calls == [], "an absent file should not be ownership-checked"


def test_irregular_target_ignores_a_directory_kind(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda p, trusted_uids=(0,), trusted_gids=(): [])
    unit_dir = tmp_path / "units"
    unit_dir.mkdir()
    assert deploy.validate_root_write_paths(
        _args(tmp_path, unit_dir=str(unit_dir)), attrs=("unit_dir",)) == 0


def test_validate_covers_every_compiled_location():
    """PATH_KINDS and default_paths() name the same eight locations, so a
    location added to one and not the other -- the install <-> uninstall
    divergence shape -- fails here."""
    assert sorted(attr for attr, _kind in deploy.PATH_KINDS) == \
        sorted(deploy.default_paths())
    assert dict(deploy.PATH_KINDS) == {
        "prefix": "dir", "spool_dir": "dir", "unit_dir": "dir",
        "tmpfiles_dir": "dir",
        "bashrc_file": "file", "zshenv_file": "file", "fish_conf_file": "file",
        "managed_settings": "dropin"}


# --------------------------------------------------------------------------
# the literals
# --------------------------------------------------------------------------

def test_a_non_default_unit_dir_is_refused_by_execute(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    args = _args(tmp_path, unit_dir=str(tmp_path / "elsewhere"))
    assert deploy.system_execute(args) == 6
    assert calls == [], "refused before anything ran"
    assert not os.path.exists(args.prefix)


def test_a_non_default_unit_dir_is_refused_by_uninstall(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    prefix = str(tmp_path / "prefix")
    pass_uninstall_checks(monkeypatch, prefix)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    args = _args(tmp_path, prefix=prefix, unit_dir=str(tmp_path / "elsewhere"))
    assert deploy.system_uninstall(args) == 6
    assert calls == []


UNIT_UNSAFE = ' \t\n"\'\\%$'          # systemd word-splits, expands % and ${}
SHELL_UNSAFE = ';&|<>()[]{}`*?!#~ $"\'\\'  # sourced by every login shell


def test_the_installer_paths_are_shaped_for_every_sink_they_reach(monkeypatch):
    """One assertion per property the deleted validators used to check,
    over the COMPILED literals -- the schema asserts the same at build, and
    this is the half that would catch the schema and the generator
    drifting. The autouse fixture is undone first."""
    monkeypatch.undo()
    paths = deploy.default_paths()
    assert sorted(paths) == ["bashrc_file", "fish_conf_file", "managed_settings",
                             "prefix", "spool_dir", "tmpfiles_dir", "unit_dir",
                             "zshenv_file"]

    for attr, value in sorted(paths.items()):
        assert os.path.isabs(value), attr
        assert value == deploy.canonical_prefix(value), \
            "%s is not in canonical form" % attr
        assert len([p for p in value.split(os.sep) if p]) >= 2, attr

    for attr in ("prefix", "spool_dir", "unit_dir"):
        assert not (set(paths[attr]) & set(UNIT_UNSAFE)), \
            "%s cannot go in a systemd unit line" % attr
    for attr in ("prefix", "spool_dir"):
        assert not (set(paths[attr]) & set(SHELL_UNSAFE)), \
            "%s is not safe to interpolate into a sourced shell block" % attr
    assert not (set(deploy.DEFAULT_AUDIT_FILENAME) & set(SHELL_UNSAFE + "/"))
    assert paths["spool_dir"].count(os.sep) >= 2
    for name in ("TRUSTED_TIMEOUT", "TRUSTED_SH", "TRUSTED_PYTHON3"):
        value = getattr(deploy, name)
        assert os.path.isabs(value) and not (set(value) & set(UNIT_UNSAFE)), name


def test_not_a_default_refuses_each_of_the_eight_paths(tmp_path):
    for attr in deploy.default_paths():
        args = _args(tmp_path, **{attr: str(tmp_path / "elsewhere")})
        why = deploy.not_a_default(args)
        assert why is not None, attr
        assert attr in why, why
    assert deploy.not_a_default(_args(tmp_path)) is None


def test_a_non_default_path_is_refused_before_anything_runs(tmp_path,
                                                            monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    prefix = str(tmp_path / "prefix")
    pass_prefix_checks(monkeypatch)
    pass_uninstall_checks(monkeypatch, prefix)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    for func in (deploy.system_execute, deploy.system_uninstall):
        calls.clear()
        args = _args(tmp_path, unit_dir=str(tmp_path / "elsewhere"))
        assert func(args) == 6, func.__name__
        assert calls == [], "%s ran commands before refusing" % func.__name__


def test_the_previewed_command_is_the_command_that_installs(tmp_path, capsys,
                                                            monkeypatch):
    """Every advertised install command is deploy.py's and carries no path
    flags, and none advertises install.sh."""
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))
    deploy.system_preview(_args(tmp_path))
    out = capsys.readouterr().out

    advertised = [ln for ln in out.splitlines()
                  if ln.startswith("#   ") and "deploy.py" in ln
                  and "--system" in ln]
    assert advertised, out
    for line in advertised:
        assert line.strip().endswith("deploy.py --system"), line
        for flag in PATH_FLAGS:
            assert flag not in line, (flag, line)
    assert not [ln for ln in out.splitlines()
                if ln.lstrip("# ").strip().startswith("sh ")
                and "install.sh" in ln and "--system" in ln
                and "--relink" not in ln and "--version" not in ln], out


def test_the_preview_does_not_relay_the_standalone_installer_command(
        tmp_path, capsys, monkeypatch):
    """The child must actually EMIT the command for this to test anything.

    `recording_run` answers every call with empty stdout, so this assertion
    used to hold over zero relayed lines whatever the filter did -- vacuous
    before this flag was removed and still vacuous after it, for a second
    reason. The fixture below is the shape the filter exists to catch, plus
    a `--relink` line that must SURVIVE, so the test fails both when the
    filter stops stripping and when it strips too much.
    """
    pass_prefix_checks(monkeypatch)
    child = (
        "# System-wide install of walk-blocker Layer 1.\n"
        "#   sh /payload/shim/install.sh --system\n"
        "#   sh /payload/shim/install.sh --relink\n"
        "# trailer\n")
    monkeypatch.setattr(
        deploy, "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, child, ""))
    deploy.system_preview(_args(tmp_path))
    out = capsys.readouterr().out

    offered = [l for l in out.splitlines()
               if l.lstrip("# ").strip().startswith("sh ")
               and "install.sh" in l and "--system" in l
               and "--relink" not in l and "--version" not in l]
    assert offered == [], offered
    # The reconcile command is not the standalone install and must not be
    # collateral: a filter that took it too would hide the one install.sh
    # command an operator may legitimately run by hand.
    assert "sh /payload/shim/install.sh --relink" in out, out
    assert "standalone command is omitted" in out
    assert _previewed_command(out)


def test_the_relay_filter_strips_a_command_but_not_prose(tmp_path, capsys,
                                                         monkeypatch):
    """The filter matches a command-shaped line only; the looser version
    once replaced a sentence in the middle of install.sh's own explanation."""
    pass_prefix_checks(monkeypatch)
    child = (
        "# preamble\n"
        "#   sh /somewhere/install.sh --system\n"
        "# NOT install.sh run with --system directly, because ...\n"
        "# trailer\n")
    monkeypatch.setattr(
        deploy, "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, child, ""))
    deploy.system_preview(_args(tmp_path))
    out = capsys.readouterr().out

    assert "sh /somewhere/install.sh" not in out
    assert "standalone command is omitted" in out
    assert ("# NOT install.sh run with --system directly, because ..."
            in out)
    assert "# trailer" in out


def test_the_preview_does_not_claim_the_timer_stays_unarmed(tmp_path, capsys,
                                                           monkeypatch):
    """install.sh's dry run says it will NOT enable the timer, which is true
    of install.sh alone and false of deploy.py, which enables it after.
    Relayed verbatim it told the operator Layer 2 stays unarmed (issue #201).

    The fixture line is checked against install.sh's own template first, so
    a reworded bullet there fails here rather than leaving the filter
    matching a line the child no longer prints.
    """
    template = "#   - NOT enable $SG_TIMER_UNIT: install.sh --system leaves it"
    with open(os.path.join(ROOT, "node", "shim", "install.sh")) as fh:
        assert template in fh.read()
    pass_prefix_checks(monkeypatch)
    child = (
        "# preamble\n"
        "#   - NOT enable %s: install.sh --system leaves it as it found it\n"
        "# NOT enable anything else, prose that must survive\n"
        "# trailer\n" % deploy.TIMER_UNIT)
    monkeypatch.setattr(
        deploy, "run",
        lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, child, ""))
    deploy.system_preview(_args(tmp_path))
    out = capsys.readouterr().out

    assert "NOT enable %s" % deploy.TIMER_UNIT not in out, out
    assert "install.sh --system leaves it" not in out, out
    assert ("#   - enable and start %s: deploy.py does this after"
            % deploy.TIMER_UNIT) in out, out
    assert "# NOT enable anything else, prose that must survive" in out
    assert "# trailer" in out


def test_a_refusing_child_preview_is_relayed_not_swallowed(tmp_path, capsys,
                                                           monkeypatch):
    """install.sh checks filesystem state a literal cannot make true, so its
    refusal means the install would refuse too; no command is advertised."""
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(
        deploy, "run",
        lambda cmd, **kw: subprocess.CompletedProcess(
            cmd, 3, "", "install.sh: refusing hooks.bash.file: it is a symlink.\n"))
    assert deploy.system_preview(_args(tmp_path)) == 6
    captured = capsys.readouterr()
    assert "it is a symlink" in captured.err
    assert "would refuse too" in captured.err
    assert not [l for l in captured.out.splitlines()
                if l.startswith("#   ") and "deploy.py" in l
                and "--system" in l]


# --------------------------------------------------------------------------
# the audit directory: one direction of refusal (ADR-0012)
# --------------------------------------------------------------------------

def _record_spool_creation(monkeypatch, calls):
    """Log `create_spool()` into the same list `recording_run` fills, so a
    test can see where in the command sequence the spool is made. It is not
    a command -- it is fds -- which is why it needs its own marker."""
    real = deploy.create_spool

    def create(spool, gid, **kw):
        calls.append(["<create_spool>", spool, str(gid)])
        return real(spool, gid, **kw)
    monkeypatch.setattr(deploy, "create_spool", create)


def test_the_audit_directory_is_created_02750_with_its_group_before_the_installer_runs(
        tmp_path, monkeypatch):
    """ADR-0025: root:<spool_group> 02750, made before install.sh runs, and
    through `create_spool()` -- never `install -d`, which follows a symlinked
    leaf. Mutation: drop the fchmod, or go back to `install -d -m 0755`, and
    the mode or the call list says so."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    _record_spool_creation(monkeypatch, calls)
    pass_prefix_checks(monkeypatch)

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 0

    created = [i for i, c in enumerate(calls)
               if c[0] == "<create_spool>" and c[1] == args.spool_dir]
    assert len(created) == 1, calls
    assert not [c for c in calls if c[:2] == ["install", "-d"]
                and c[-1] == args.spool_dir], calls
    installer = next(i for i, c in enumerate(calls)
                     if runs_installer(c))
    assert created[0] < installer, calls

    info = os.lstat(args.spool_dir)
    assert stat.S_IMODE(info.st_mode) == 0o2750, oct(info.st_mode)
    assert info.st_gid == os.getgid()


def test_the_spool_mode_still_refuses_the_write_adr_0004_forbids(
        tmp_path, monkeypatch):
    """The mode changed; the invariant did not. An append needs `w`, and
    neither group nor other has it. What changed is who READS: the group
    has r-x, other has nothing (ADR-0025)."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    monkeypatch.setattr(deploy, "run", recording_run([]))
    pass_prefix_checks(monkeypatch)

    args = _args(tmp_path)
    assert deploy.system_execute(args) == 0

    bits = stat.S_IMODE(os.lstat(args.spool_dir).st_mode)
    assert not bits & 0o022, "group/other must never gain w: %04o" % bits
    assert bits & 0o050 == 0o050, "the reader group keeps r-x: %04o" % bits
    assert not bits & 0o007, "other reads nothing: %04o" % bits
    assert bits & stat.S_ISGID, "files take the group from setgid: %04o" % bits


def test_an_audit_directory_owned_by_someone_else_refuses_before_any_command(
        tmp_path, monkeypatch):
    """The mode is ours to assert; the OWNER is not ours to take."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda prefix, trusted_uids=(0,), trusted_gids=(): [])
    monkeypatch.setattr(deploy, "untraversable_for_users", lambda prefix: [])
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    args = _args(tmp_path)
    os.makedirs(args.spool_dir, exist_ok=True)
    monkeypatch.setattr(
        deploy, "unowned_by",
        lambda root, uid=0: [deploy.Unowned(root, deploy.UNOWNED_FOREIGN_UID,
                                            "owned by uid 1000")]
        if root == args.spool_dir else [])

    assert deploy.system_execute(args) == 6
    assert calls == [], calls


def test_an_untraversable_audit_ancestor_refuses_before_any_command(
        tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    monkeypatch.setattr(deploy, "unowned_by", lambda root, uid=0: [])
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda prefix, trusted_uids=(0,), trusted_gids=(): [])
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    args = _args(tmp_path)
    ancestor = os.path.dirname(args.spool_dir)
    monkeypatch.setattr(
        deploy, "untraversable_for_users",
        lambda prefix: [(ancestor, "mode 0700 has no o+x")] if prefix == args.spool_dir
        else [])

    assert deploy.system_execute(args) == 6
    assert calls == [], calls


def test_the_preview_names_the_audit_directory_it_will_create(
        tmp_path, capsys, monkeypatch):
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))
    args = _args(tmp_path)
    deploy.system_preview(args)
    out = capsys.readouterr().out
    assert "mkdir %s" % args.spool_dir in out, out
    assert "fchmod 02750" in out, out
    assert "fchown 0:%d" % os.getgid() in out, out
    assert "Not `install -d`" in out, out
    assert "install -d -m 0755 %s" % args.spool_dir not in out, out


def _spool_with(tmp_path, monkeypatch, name, mode):
    """A spool holding one file at `mode`, with the real ownership check
    driven at this user's uid rather than root's, scoped to the SPOOL."""
    real = deploy.unowned_by
    args = _args(tmp_path)
    spool = args.spool_dir
    os.makedirs(spool, exist_ok=True)
    victim = os.path.join(spool, name)
    with open(victim, "w") as fh:
        fh.write("{}\n")
    os.chmod(victim, mode)
    monkeypatch.setattr(
        deploy, "unowned_by",
        lambda root, uid=None: real(root, uid=os.getuid())
        if os.path.abspath(root) == spool else [])
    return args, victim


def test_a_group_writable_state_file_is_repaired_not_refused(
        tmp_path, monkeypatch):
    """A spool carrying a default ACL suppresses the umask at file creation,
    so the reaper's state file can land group-writable and the install
    would stop over a mode it is about to assert."""
    args, victim = _spool_with(tmp_path, monkeypatch, "reaper-state.json", 0o664)

    assert [r[0] for r in deploy.spool_mode_repairs(args.spool_dir)
            if r[0] != args.spool_dir] == [victim]
    permissive = [b for b in deploy.audit_dir_blockers(args.spool_dir)
                  if b[0] == "permissive"]
    assert permissive == [], permissive


def test_the_exemption_does_not_cover_a_file_this_install_never_wrote(
        tmp_path, monkeypatch):
    """The narrowness IS the property."""
    args, victim = _spool_with(tmp_path, monkeypatch, "someone-elses.json", 0o664)

    assert [r for r in deploy.spool_mode_repairs(args.spool_dir)
            if r[0] != args.spool_dir] == []
    permissive = [b for b in deploy.audit_dir_blockers(args.spool_dir)
                  if b[0] == "permissive"]
    assert [b[1] for b in permissive] == [victim]


def test_the_install_actually_tightens_what_it_declined_to_refuse(
        tmp_path, monkeypatch):
    args, victim = _spool_with(tmp_path, monkeypatch, "reaper-state.json", 0o664)
    pass_payload_checks(monkeypatch)
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda prefix, trusted_uids=(0,), trusted_gids=(): [])
    monkeypatch.setattr(deploy, "untraversable_for_users", lambda prefix: [])
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    assert deploy.system_execute(args) == 0
    # Through an fd, so there is no command to find in `calls`: the proof
    # is the file itself.
    info = os.lstat(victim)
    assert stat.S_IMODE(info.st_mode) == 0o640, oct(info.st_mode)
    assert info.st_gid == os.getgid()
    assert not [c for c in calls if c[:1] == ["chmod"] and victim in c], calls


def test_a_refused_install_leaves_the_spool_exactly_as_it_found_it(
        tmp_path, monkeypatch):
    """#74. The repair used to run inside preflight, before the refusals
    after it and before the old timer was disabled, so a refused install had
    already re-grouped and re-moded the spool. Here a spool that needs
    repair meets a refusal after the spool step (a prefix the users cannot
    reach). Nothing on it may change, and no command may run. Mutation:
    call repair_spool() from preflight again and the file comes out 0640."""
    args, victim = _spool_with(tmp_path, monkeypatch, "reaper-state.json", 0o664)
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda prefix, trusted_uids=(0,), trusted_gids=(): [])
    closed = deploy.canonical_prefix(args.prefix)
    monkeypatch.setattr(
        deploy, "untraversable_for_users",
        lambda path: [(os.path.dirname(closed), "no o+x")]
        if deploy.canonical_prefix(path) == closed else [])
    before = [(os.lstat(p).st_mode, os.lstat(p).st_gid)
              for p in (args.spool_dir, victim)]
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    assert deploy.system_execute(args) == 6
    assert calls == [], calls
    after = [(os.lstat(p).st_mode, os.lstat(p).st_gid)
             for p in (args.spool_dir, victim)]
    assert after == before, (before, after)


def test_the_spool_is_repaired_only_after_the_old_timer_is_down(
        tmp_path, monkeypatch):
    """The other half of #74: the old units, still firing, could undo part
    of the repair before the disable. The repair lands after it."""
    args, _victim = _spool_with(tmp_path, monkeypatch, "reaper-state.json", 0o664)
    pass_payload_checks(monkeypatch)
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda prefix, trusted_uids=(0,), trusted_gids=(): [])
    monkeypatch.setattr(deploy, "untraversable_for_users", lambda prefix: [])
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    real = deploy.repair_spool

    def recorded(spool, gid, **kw):
        calls.append(["<repair_spool>"])
        return real(spool, gid, **kw)

    monkeypatch.setattr(deploy, "repair_spool", recorded)
    assert deploy.system_execute(args) == 0
    disable = calls.index(["systemctl", "disable", "--now", deploy.TIMER_UNIT])
    assert calls.index(["<repair_spool>"]) > disable, calls


def test_the_preview_advertises_the_chmod_the_install_will_run(
        tmp_path, monkeypatch):
    args, victim = _spool_with(tmp_path, monkeypatch, "reaper-state.json", 0o664)
    pass_payload_checks(monkeypatch)
    monkeypatch.setattr(deploy, "untraversable_for_users", lambda prefix: [])
    # The preview validates the root-write paths now, exactly as the install
    # does, and a tmp tree's ancestors are this user's -- the same stub the
    # install-side sibling of this test has carried all along.
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda prefix, trusted_uids=(0,), trusted_gids=(): [])
    monkeypatch.setattr(deploy, "run", recording_run([]))

    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    rc = deploy.system_preview(args)
    monkeypatch.undo()
    assert rc == 0, out.getvalue()
    assert "%s: gid %d mode 0664 -> gid %d mode 0640" % (
        victim, os.getgid(), os.getgid()) in out.getvalue(), out.getvalue()


def test_an_orphaned_state_temp_file_is_repaired_not_refused(
        tmp_path, monkeypatch):
    args, victim = _spool_with(
        tmp_path, monkeypatch, "reaper-state.json.tmp", 0o664)

    assert [r[0] for r in deploy.spool_mode_repairs(args.spool_dir)
            if r[0] != args.spool_dir] == [victim]
    permissive = [b for b in deploy.audit_dir_blockers(args.spool_dir)
                  if b[0] == "permissive"]
    assert permissive == [], permissive


def test_layer_1s_trail_is_installer_owned_under_its_compiled_name(
        tmp_path, monkeypatch):
    """The audit filename is a literal from `[install].audit_filename`, and
    the installer-owned list uses that literal rather than a spelling of
    its own -- so a site that renames the trail still gets it tightened."""
    args, victim = _spool_with(
        tmp_path, monkeypatch, deploy.DEFAULT_AUDIT_FILENAME, 0o664)
    assert [r[0] for r in deploy.spool_mode_repairs(args.spool_dir)
            if r[0] != args.spool_dir] == [victim]
    assert deploy.audit_path(args.spool_dir) == victim


def test_the_preview_refuses_where_the_install_would(tmp_path, monkeypatch):
    """Both callers go through `audit_dir_blockers()`, so the preview
    refuses on exactly the condition the install refuses on."""
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda prefix, trusted_uids=(0,), trusted_gids=(): [])
    monkeypatch.setattr(deploy, "untraversable_for_users",
                        lambda prefix: [])
    args = _args(tmp_path)
    os.makedirs(args.spool_dir, exist_ok=True)
    monkeypatch.setattr(
        deploy, "unowned_by",
        lambda root, uid=0: [deploy.Unowned(root, deploy.UNOWNED_FOREIGN_UID,
                                            "owned by uid 1000")]
        if root == args.spool_dir else [])

    assert deploy.audit_dir_blockers(args.spool_dir), "fixture must be blocked"

    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    assert deploy.system_execute(args) == 6
    assert calls == [], calls

    assert deploy.system_preview(args) == 6


def test_the_preview_and_the_install_agree_on_a_degenerate_spool(
        tmp_path, monkeypatch):
    """A spool of `/` is not a usable spool, and both callers say so. Moved
    through the CONSTANT: setting `args.spool_dir` directly would make
    not_a_default() refuse first and prove nothing."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    pass_prefix_checks(monkeypatch)

    monkeypatch.setattr(deploy, "DEFAULT_SPOOL_DIR", "/")
    args = _args(tmp_path)
    assert args.spool_dir == "/"

    assert [cls for cls, _p, _r in deploy.audit_dir_blockers("/")] == ["degenerate"]
    assert deploy.system_execute(args) == 6
    assert calls == [], calls
    assert deploy.system_preview(args) == 6


def test_a_relative_spool_is_a_degenerate_blocker(tmp_path):
    bad = deploy.audit_dir_blockers("")
    assert [cls for cls, _p, _r in bad] == ["degenerate"], bad


def test_an_ancestor_blocker_does_not_advertise_a_chmod_of_the_spool(tmp_path):
    """For an ancestor blocker there is no single correct command, so none
    is printed: a plausible one runs clean and fixes nothing."""
    spool = str(tmp_path / "var-log")
    buf = io.StringIO()
    deploy.write_audit_dir_refusal(
        spool,
        [("traversal", str(tmp_path), "mode 0700 has no o+x, so no ordinary "
                                      "user can traverse it")],
        out=buf)
    text = buf.getvalue()
    assert "%s: mode 0700" % tmp_path in text, text
    assert "fix with:" not in text, text
    assert "chmod 0755 %s" % spool not in text, text


def test_an_ownership_blocker_names_the_offending_path_not_the_directory(
        tmp_path):
    spool = str(tmp_path / "var-log")
    child = os.path.join(spool, "reaper-audit.jsonl")
    buf = io.StringIO()
    deploy.write_audit_dir_refusal(
        spool, [("ownership", child, "owned by uid 1000")], out=buf)
    text = buf.getvalue()
    assert "chown root:root %s" % child in text, text


# One exemplar per class: the CODE `unowned_by()` would emit, and the prose
# it would carry. Exemplars rather than real filesystem state: the suite runs
# NON-ROOT, so every path under tmp_path reports a foreign uid first and the
# other branches are unreachable from a real directory. The last row is a
# code from nowhere -- what a future edit that forgets the class map looks
# like from here.
_UNOWNED_EXEMPLARS = (
    ("ownership", deploy.UNOWNED_FOREIGN_UID, "owned by uid 1000",
     "chown root:root"),
    ("permissive", deploy.UNOWNED_PERMISSIVE_MODE,
     "mode 0777 is writable beyond its owner", "chmod go-w"),
    ("setuid", deploy.UNOWNED_SETUID, "mode 2755 is setuid or setgid",
     "chmod a-s"),
    ("symlink", deploy.UNOWNED_ESCAPING_SYMLINK,
     "symlink escapes the prefix -> /elsewhere", None),
    ("unreadable", deploy.UNOWNED_UNINSPECTABLE,
     "could not be inspected: Permission denied", None),
    ("unclassified", "a_code_from_a_later_edit",
     "a reason no future edit told this message about", None),
)


def test_every_code_unowned_by_can_emit_has_a_blocker_class():
    """The codes are the contract between `unowned_by()` and the refusal.
    One with no class would print the `unclassified` head -- true, but
    uninformative -- for a condition this file knows the name of."""
    for code in deploy.UNOWNED_CODES:
        cls = deploy._classify_unowned(code)
        assert cls != "unclassified", code
        assert cls in deploy._REFUSAL_HEADS, (code, cls)
    assert set(deploy.UNOWNED_CODES) == set(deploy._UNOWNED_CLASSES), \
        "UNOWNED_CODES and _UNOWNED_CLASSES have drifted apart"


def test_unowned_refuses_to_construct_an_offender_with_no_class():
    """Construction-time, not call-site: a code added to `unowned_by()` and
    forgotten in the class map cannot reach a caller silently."""
    with pytest.raises(AssertionError):
        deploy._unowned("/p", "a_code_from_a_later_edit", "why")


@pytest.mark.parametrize("cls,code,reason,_remedy", _UNOWNED_EXEMPLARS)
def test_a_reworded_reason_cannot_change_the_blocker_class(
        cls, code, reason, _remedy, tmp_path, monkeypatch):
    """The point of the code. `audit_dir_blockers()` must reach the same
    class whatever the prose says -- including prose that reads like some
    OTHER class's, which is exactly what a careless reword produces."""
    monkeypatch.setattr(deploy, "untraversable_for_users", lambda prefix: [])
    args = _args(tmp_path)
    os.makedirs(args.spool_dir, exist_ok=True)
    offender = os.path.join(args.spool_dir, "offending-entry")
    misleading = "owned by uid 1000, is setuid or setgid, could not be "\
                 "inspected, symlink escapes the prefix"
    for prose in (reason, misleading):
        monkeypatch.setattr(
            deploy, "unowned_by",
            lambda root, uid=0, _p=prose: [deploy.Unowned(offender, code, _p)]
            if root == args.spool_dir else [])
        assert deploy.audit_dir_blockers(args.spool_dir) == [
            (cls, offender, prose)], (code, prose)


@pytest.mark.parametrize("cls,code,reason,remedy", _UNOWNED_EXEMPLARS)
def test_every_ownership_reason_gets_a_true_head_and_a_remedy_that_works(
        cls, code, reason, remedy, tmp_path):
    assert deploy._classify_unowned(code) == cls, code

    spool = str(tmp_path / "var-log")
    offender = os.path.join(spool, "offending-entry")
    buf = io.StringIO()
    deploy.write_audit_dir_refusal(spool, [(cls, offender, reason)], out=buf)
    text = buf.getvalue()

    assert reason in text, text
    assert offender in text, text
    if remedy is None:
        assert "fix with:" not in text, (
            "%s has no single correct command; printing one anyway is the "
            "defect: %s" % (cls, text))
    else:
        assert "fix with: %s %s" % (remedy, offender) in text, text
        assert "fix with: %s %s\n" % (remedy, spool) not in text, text


@pytest.mark.parametrize("cls,code,reason,_remedy", _UNOWNED_EXEMPLARS)
def test_both_callers_refuse_on_every_ownership_reason(
        cls, code, reason, _remedy, tmp_path, monkeypatch):
    """The class x caller matrix: every class against both callers."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda prefix, trusted_uids=(0,), trusted_gids=(): [])
    monkeypatch.setattr(deploy, "untraversable_for_users", lambda prefix: [])
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    args = _args(tmp_path)
    os.makedirs(args.spool_dir, exist_ok=True)
    offender = os.path.join(args.spool_dir, "offending-entry")
    monkeypatch.setattr(
        deploy, "unowned_by",
        lambda root, uid=0: [deploy.Unowned(offender, code, reason)]
        if root == args.spool_dir else [])

    assert deploy.audit_dir_blockers(args.spool_dir) == [(cls, offender, reason)]
    assert deploy.system_execute(args) == 6, cls
    assert calls == [], calls
    assert deploy.system_preview(args) == 6, cls


def test_the_traversal_class_refuses_in_the_preview_too(
        tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    monkeypatch.setattr(deploy, "unowned_by", lambda root, uid=0: [])
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda prefix, trusted_uids=(0,), trusted_gids=(): [])
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    args = _args(tmp_path)
    monkeypatch.setattr(
        deploy, "untraversable_for_users",
        lambda prefix: [(os.path.dirname(args.spool_dir), "mode 0700 has no o+x")]
        if prefix == args.spool_dir else [])

    assert deploy.system_execute(args) == 6
    assert calls == [], calls
    assert deploy.system_preview(args) == 6


def test_the_refusal_head_says_which_problem_it_is(tmp_path):
    spool = str(tmp_path / "var-log")
    heads = {}
    for cls in ("traversal", "ownership", "permissive", "setuid",
                "symlink", "unreadable", "unclassified"):
        buf = io.StringIO()
        deploy.write_audit_dir_refusal(spool, [(cls, "/p", "r")], out=buf)
        heads[cls] = buf.getvalue()

    assert "cannot be traversed" in heads["traversal"]
    assert "not root's alone" in heads["ownership"]
    assert "writable beyond root" in heads["permissive"]
    assert "setuid or setgid" in heads["setuid"]
    assert "through a symlink" in heads["symlink"]
    assert "could not be inspected" in heads["unreadable"]
    assert "does not recognize" in heads["unclassified"]
    assert len(set(heads.values())) == len(heads), heads


def test_a_0750_spool_is_not_a_blocker_because_it_is_what_gets_fixed(tmp_path):
    """The REAL `untraversable_for_users`: the spool's own mode is what
    `create_spool()` asserts (02750, ADR-0025), so refusing on it is refusing
    to run the fix."""
    spool = tmp_path / "var-log"
    spool.mkdir()
    spool.chmod(0o750)
    tmp_path.chmod(0o755)

    offenders = [path for cls, path, _r in deploy.audit_dir_blockers(str(spool))
                 if cls == "traversal"]
    assert str(spool) not in offenders, offenders


def test_an_untraversable_ancestor_is_still_a_blocker(tmp_path):
    spool = tmp_path / "var-log"
    spool.mkdir()
    spool.chmod(0o755)
    tmp_path.chmod(0o750)          # the ANCESTOR, not the leaf
    try:
        classes = [cls for cls, _p, _r in deploy.audit_dir_blockers(str(spool))]
        assert "traversal" in classes, deploy.audit_dir_blockers(str(spool))
    finally:
        tmp_path.chmod(0o755)


_SPOOL_SPELLINGS = (
    ("canonical", lambda d: d),
    ("doubled leading slash", lambda d: "/" + d),
    ("dot component", lambda d: d.replace("/var-log", "/./var-log")),
    ("dotdot round trip", lambda d: d + "/../" + os.path.basename(d)),
)


@pytest.mark.parametrize("label,spell", _SPOOL_SPELLINGS)
def test_the_leaf_filter_survives_every_spelling_of_the_spool(
        label, spell, tmp_path):
    """The filter compares a canonical path against the caller's spelling;
    a raw comparison would let the leaf survive and bring the regression
    back silently. None of these spellings is reachable while ADR-0005
    holds, which is exactly why they are pinned."""
    spool = tmp_path / "var-log"
    spool.mkdir()
    spool.chmod(0o750)
    offenders = [path for cls, path, _r in deploy.audit_dir_blockers(spell(str(spool)))
                 if cls == "traversal"]
    for form in (str(spool), deploy.canonical_prefix(str(spool))):
        assert form not in offenders, (label, offenders)


def test_the_leaf_filter_is_path_identity_not_a_substring_test(tmp_path):
    outer = tmp_path / "var-log"
    outer.mkdir()
    spool = outer / "inner" / "var-log"
    spool.mkdir(parents=True)
    spool.chmod(0o755)
    outer.chmod(0o750)                      # the ANCESTOR, sharing a basename
    try:
        offenders = [path for cls, path, _r in deploy.audit_dir_blockers(str(spool))
                     if cls == "traversal"]
        assert str(outer) in offenders, offenders
        assert str(spool) not in offenders, offenders
    finally:
        outer.chmod(0o755)


def test_the_install_reaches_the_real_traversability_check(
        traversable_root, monkeypatch):
    """`system_execute()` end to end with the REAL check, against a tree
    whose ancestors really are traversable, with the spool at 0750. It must
    proceed: that state is the one the install exists to correct."""
    pass_ownership_checks(monkeypatch)
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    spool = os.path.join(traversable_root, "var-log")
    os.makedirs(spool)
    os.chmod(spool, 0o750)
    _move_constants(monkeypatch, traversable_root, spool=spool)

    assert deploy.audit_dir_blockers(deploy.DEFAULT_SPOOL_DIR) == []
    assert deploy.system_execute(_args(traversable_root)) == 0
    assert calls, "a proceeding install runs commands"


def test_the_install_still_refuses_a_really_untraversable_ancestor(
        traversable_root, monkeypatch):
    pass_ownership_checks(monkeypatch)
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    middle = os.path.join(traversable_root, "closed")
    spool = os.path.join(middle, "var-log")
    os.makedirs(spool)
    os.chmod(spool, 0o755)
    os.chmod(middle, 0o750)         # the ANCESTOR, not the leaf
    try:
        _move_constants(monkeypatch, traversable_root, spool=spool)
        assert deploy.system_execute(_args(traversable_root)) == 6
        assert calls == [], calls
    finally:
        os.chmod(middle, 0o755)


def test_the_preview_reaches_the_real_traversability_check(
        traversable_root, monkeypatch):
    pass_ownership_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))
    spool = os.path.join(traversable_root, "var-log")
    os.makedirs(spool)
    os.chmod(spool, 0o750)
    _move_constants(monkeypatch, traversable_root, spool=spool)
    assert deploy.system_preview(_args(traversable_root)) == 0


def test_the_preview_still_refuses_a_really_untraversable_ancestor(
        traversable_root, monkeypatch):
    pass_ownership_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))
    middle = os.path.join(traversable_root, "closed")
    spool = os.path.join(middle, "var-log")
    os.makedirs(spool)
    os.chmod(spool, 0o755)
    os.chmod(middle, 0o750)         # the ANCESTOR, not the leaf
    try:
        _move_constants(monkeypatch, traversable_root, spool=spool)
        assert deploy.system_preview(_args(traversable_root)) == 6
    finally:
        os.chmod(middle, 0o755)


# --------------------------------------------------------------------------
# the preflight both callers run
#
# Three defects of one shape: a check that lived only in `system_execute()`,
# so a node in that state previewed clean and the install refused -- after
# the timer had already been disabled and stopped. The fix is one function
# both callers use, so the tests below are all of the form "and the OTHER
# caller says the same thing".
# --------------------------------------------------------------------------

def _spool_as_regular_file(path):
    with open(path, "w") as fh:
        fh.write("not a directory\n")


def _spool_as_symlink_to_file(path):
    target = path + ".target"
    with open(target, "w") as fh:
        fh.write("not a directory\n")
    os.symlink(target, path)


def _spool_as_dangling_symlink(path):
    os.symlink(path + ".never-created", path)


def _spool_as_fifo(path):
    os.mkfifo(path)


# label, planter, the fragment the refusal has to name. A dangling symlink is
# on this list deliberately, though not for the reason first written here:
# measured, GNU coreutils 8.32, `install -d` on a dangling link does NOT
# create the target -- it exits 1 with "cannot change permissions of ..." and
# creates nothing. That is worse, not better: unblocked, the install would
# fail there, after the timer had already been disabled and stopped.
_NON_DIRECTORY_SPOOLS = (
    ("a regular file", _spool_as_regular_file, "is a regular file"),
    ("a symlink to a file", _spool_as_symlink_to_file, "which is not a directory"),
    ("a dangling symlink", _spool_as_dangling_symlink, "dangling symlink"),
    ("a fifo", _spool_as_fifo, "is a fifo"),
)


@pytest.mark.parametrize("label,plant,fragment", _NON_DIRECTORY_SPOOLS)
def test_a_spool_that_exists_and_is_not_a_directory_is_a_blocker(
        label, plant, fragment, tmp_path):
    """Both arms of `audit_dir_blockers()` looked straight past this: the
    traversal arm drops the leaf on purpose and the ownership arm is gated
    on `isdir`. So the spool's own TYPE is checked in its own right."""
    spool = str(tmp_path / "var-log")
    plant(spool)

    bad = deploy.audit_dir_blockers(spool)
    named = [(cls, path) for cls, path, _r in bad if cls == "not-a-directory"]
    assert named == [("not-a-directory", deploy.canonical_prefix(spool))], (label, bad)
    reason = [r for cls, _p, r in bad if cls == "not-a-directory"][0]
    assert fragment in reason, (label, reason)


@pytest.mark.parametrize("label,plant,_fragment", _NON_DIRECTORY_SPOOLS)
def test_both_callers_refuse_a_spool_that_is_not_a_directory(
        label, plant, _fragment, tmp_path, monkeypatch):
    """The preview used to print the approved command over this, and
    `install.sh`'s `assert_audit_dir` then failed on `install -d` -- after
    the timer had been stopped."""
    pass_prefix_checks(monkeypatch)
    args = _args(tmp_path)
    plant(args.spool_dir)

    monkeypatch.setattr(deploy, "run", recording_run([]))
    assert deploy.system_preview(args) == 6, label

    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    assert deploy.system_execute(args) == 6, label
    assert calls == [], calls


def test_a_non_directory_spool_is_offered_no_fabricated_remedy(tmp_path):
    """The only command that would "fix" this is an `rm` aimed by the
    installer at a path somebody put a file at on purpose."""
    spool = str(tmp_path / "var-log")
    buf = io.StringIO()
    deploy.write_audit_dir_refusal(
        spool, [("not-a-directory", spool, "is a regular file, not a directory")],
        out=buf)
    text = buf.getvalue()
    assert "is a regular file, not a directory" in text, text
    assert "fix with:" not in text, text
    assert "rm " not in text, text


def test_a_spool_that_is_a_symlink_to_a_directory_stays_the_symlink_class(
        tmp_path, monkeypatch):
    """Not double-reported: `unowned_by()` already names this one, with its
    own head and the reason that chown and chmod do not reach through it."""
    real = tmp_path / "elsewhere"
    real.mkdir()
    spool = str(tmp_path / "var-log")
    os.symlink(str(real), spool)
    original = deploy.unowned_by
    monkeypatch.setattr(deploy, "unowned_by",
                        lambda root, uid=0: original(root, uid=os.getuid()))

    classes = [cls for cls, _p, _r in deploy.audit_dir_blockers(spool)]
    assert "symlink" in classes, classes
    assert "not-a-directory" not in classes, classes


def test_the_preview_refuses_a_prefix_the_users_cannot_reach(
        traversable_root, monkeypatch):
    """`untraversable_for_users(prefix)` ran only in the install, so a
    prefix under an ancestor with no `o+x` previewed clean and every
    monitored account would have got an unreachable directory on PATH."""
    pass_ownership_checks(monkeypatch)
    closed = os.path.join(traversable_root, "closed")
    prefix = os.path.join(closed, "prefix")
    os.makedirs(prefix)
    os.chmod(closed, 0o750)                 # the ANCESTOR, not the prefix
    try:
        _move_constants(monkeypatch, traversable_root)
        monkeypatch.setattr(deploy, "DEFAULT_PREFIX", prefix)
        monkeypatch.setattr(deploy, "run", recording_run([]))
        assert deploy.system_preview(_args(traversable_root)) == 6

        monkeypatch.setattr(deploy, "_is_root", lambda: True)
        calls = []
        monkeypatch.setattr(deploy, "run", recording_run(calls))
        assert deploy.system_execute(_args(traversable_root)) == 6
        assert calls == [], calls
    finally:
        os.chmod(closed, 0o755)


def test_the_preview_refuses_a_symlinked_hook_file(tmp_path, monkeypatch):
    """`validate_root_write_paths()` ran only in the install and the
    uninstall. A system rc under a dotfile manager is a symlink in the
    ORDINARY case, so this previewed clean on a perfectly normal node."""
    pass_prefix_checks(monkeypatch)
    args = _args(tmp_path)
    target = tmp_path / "real-bashrc"
    target.write_text("# a hook file under a dotfile manager\n")
    os.symlink(str(target), args.bashrc_file)

    monkeypatch.setattr(deploy, "run", recording_run([]))
    assert deploy.system_preview(args) == 6

    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    assert deploy.system_execute(args) == 6
    assert calls == [], calls


@pytest.mark.parametrize("arm", ["symlinked", "foreign-owned"])
def test_a_path_refusal_goes_to_preflights_out_and_not_to_stderr(
        tmp_path, monkeypatch, capsys, arm):
    """`preflight()` reports through `out` so a caller can capture the whole
    preview. The root-write path refusals were the exception, written straight
    to `sys.stderr`: a caller holding `out` saw every refusal but these.

    One case per hook-file arm of `validate_root_write_paths()`: a link
    (`irregular_target`) and a file this test's user owns (`unowned_by`,
    left real for that case). The chain arm is pinned by
    `test_an_accepted_trusted_gid_reaches_the_spool_chain_and_only_it`."""
    real_unowned_by = deploy.unowned_by
    pass_prefix_checks(monkeypatch)
    args = _args(tmp_path)
    if arm == "symlinked":
        target = tmp_path / "real-bashrc"
        target.write_text("# a hook file under a dotfile manager\n")
        os.symlink(str(target), args.bashrc_file)
        expected = "is a symlink"
    else:
        # A regular file owned by the unprivileged test user, not by root.
        with open(args.bashrc_file, "w") as handle:
            handle.write("# somebody else's\n")
        monkeypatch.setattr(deploy, "unowned_by", real_unowned_by)
        expected = "It is sourced as root"

    out = io.StringIO()
    rc, _checks = deploy.preflight(args, privileged=True, out=out)
    assert rc == 6
    assert "refusing bashrc_file" in out.getvalue(), out.getvalue()
    assert expected in out.getvalue(), out.getvalue()
    captured = capsys.readouterr()
    assert captured.err == "" and captured.out == "", captured


def test_the_preview_refuses_a_populated_prefix_that_is_not_its_own(
        tmp_path, monkeypatch):
    """The last of the install's pre-`systemctl` checks, reachable from the
    preview for the same reason as the other three."""
    pass_prefix_checks(monkeypatch)
    args = _args(tmp_path)
    os.makedirs(args.prefix)
    open(os.path.join(args.prefix, "somebody-elses-file"), "w").close()

    monkeypatch.setattr(deploy, "run", recording_run([]))
    assert deploy.system_preview(args) == 6

    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    assert deploy.system_execute(args) == 6
    assert calls == [], calls


def _stage_under(monkeypatch, parent):
    """Point STAGING_PARENT somewhere this test controls, past the autouse
    fixture. Returns the path, as a string, the way the compiled literal is."""
    monkeypatch.setattr(deploy, "STAGING_PARENT", str(parent))
    return str(parent)


def _only_the_staging_parent_is_untrusted(monkeypatch):
    """Make the chain check answer by SUBJECT rather than for everything.

    `pass_prefix_checks()` stubs `untrusted_prefix_chain` globally, which is
    what lets the six root-write locations pass under tmp. So this REPLACES
    that stub rather than adding a second one: same signature, answering for
    the staging parent alone and clean for every other path -- the shape the
    prefix-traversal parity case already uses.
    """
    def by_subject(prefix, trusted_uids=(0,), trusted_gids=()):
        if deploy.canonical_prefix(prefix) == deploy.canonical_prefix(
                deploy.STAGING_PARENT):
            return [(deploy.STAGING_PARENT,
                     "is group-writable, so the snapshot's parent is not "
                     "root's alone")]
        return []
    monkeypatch.setattr(deploy, "untrusted_prefix_chain", by_subject)


def test_the_preview_refuses_an_untrusted_staging_parent(tmp_path, monkeypatch):
    """The refusal `stage_payload()` makes between preflight() returning and
    the first `systemctl`. The preview never reached it, so a node whose
    staging parent anyone can write previewed clean and then refused with
    the install already under way."""
    pass_prefix_checks(monkeypatch)
    _only_the_staging_parent_is_untrusted(monkeypatch)
    args = _args(tmp_path)

    monkeypatch.setattr(deploy, "run", recording_run([]))
    assert deploy.system_preview(args) == 6

    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    assert deploy.system_execute(args) == 6
    assert calls == [], calls


def test_the_preview_refuses_a_staging_parent_that_is_not_there(
        tmp_path, monkeypatch):
    """`tempfile.mkdtemp(dir=...)` raises ENOENT uncaught, after every check
    has passed. ENOENT is an ANSWER here, so it is a blocker rather than an
    unknown -- and one the preview can give before anyone runs anything."""
    pass_prefix_checks(monkeypatch)
    missing = _stage_under(monkeypatch, tmp_path / "run-that-is-not-there")
    assert not os.path.exists(missing)
    args = _args(tmp_path)

    monkeypatch.setattr(deploy, "run", recording_run([]))
    assert deploy.system_preview(args) == 6

    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    assert deploy.system_execute(args) == 6
    assert calls == [], calls


def test_a_dry_run_still_plans_over_a_staging_parent_it_never_uses(
        tmp_path, monkeypatch, capsys):
    """The one check a dry run does not make, because `stage_payload()` does
    not make it either: it returns before the check, having created nothing.
    A dry run that refused here would refuse to PLAN an install over a
    condition it never touches."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    _only_the_staging_parent_is_untrusted(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))

    assert deploy.system_execute(_args(tmp_path, dry_run=True)) == 0
    assert calls, "a dry run prints a plan; it does not refuse"
    assert "refusing to stage" not in capsys.readouterr().err


_PARITY_CASES = ("a spool that is not a directory",
                 "a prefix the users cannot reach",
                 "a hook file that is a symlink",
                 "a staging parent that is not trusted")


@pytest.mark.parametrize("case", _PARITY_CASES)
def test_the_preview_and_the_install_refuse_with_the_same_head_line(
        case, tmp_path, monkeypatch, capsys):
    """Not "both return 6" -- the same SENTENCE, because both callers reach
    the same writer through the same function. Two writers that agree today
    are what this whole change exists to stop relying on."""
    pass_prefix_checks(monkeypatch)
    args = _args(tmp_path)
    if case == "a spool that is not a directory":
        _spool_as_regular_file(args.spool_dir)
    elif case == "a prefix the users cannot reach":
        monkeypatch.setattr(
            deploy, "untraversable_for_users",
            lambda prefix: [(os.path.dirname(prefix), "mode 0700 has no o+x, "
                             "so no ordinary user can traverse it")]
            if prefix == deploy.canonical_prefix(args.prefix) else [])
    elif case == "a staging parent that is not trusted":
        _only_the_staging_parent_is_untrusted(monkeypatch)
    else:
        target = tmp_path / "real-bashrc"
        target.write_text("# under a dotfile manager\n")
        os.symlink(str(target), args.bashrc_file)

    monkeypatch.setattr(deploy, "run", recording_run([]))
    assert deploy.system_preview(args) == 6, case
    previewed = capsys.readouterr().err.splitlines()

    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    assert deploy.system_execute(args) == 6, case
    executed = capsys.readouterr().err.splitlines()

    assert previewed, case
    assert previewed[0] == executed[0], (case, previewed[0], executed[0])
    assert "deploy.py: refusing" in previewed[0], previewed[0]


# --------------------------------------------------------------------------
# the third state: what an unprivileged preview could not look at
# --------------------------------------------------------------------------

def _blinded(tmp_path, monkeypatch):
    """A prefix under an ancestor this user may not traverse OR stat into,
    which is what a preview run by someone other than root can meet on a
    real node. Returns the blind ancestor, for the caller to restore."""
    blind = tmp_path / "blind"
    (blind / "prefix").mkdir(parents=True)
    monkeypatch.setattr(deploy, "DEFAULT_PREFIX", str(blind / "prefix"))
    blind.chmod(0o000)
    return blind


def test_unstattable_as_me_separates_not_allowed_from_not_there(tmp_path):
    """ENOENT is an ANSWER -- every check models a path that does not exist
    yet -- and only EACCES/EPERM mean the answer is unavailable to this uid."""
    assert deploy.unstattable_as_me(str(tmp_path / "never-created")) is None
    assert deploy.unstattable_as_me(str(tmp_path)) is None

    if os.geteuid() == 0:
        pytest.skip("root is not subject to the bits this reads")
    blind = tmp_path / "blind"
    (blind / "prefix").mkdir(parents=True)
    blind.chmod(0o000)
    try:
        found = deploy.unstattable_as_me(str(blind / "prefix"))
        assert found is not None
        assert found[0] == str(blind / "prefix"), found
    finally:
        blind.chmod(0o755)


def test_the_preview_says_it_could_not_check_rather_than_clean(
        tmp_path, monkeypatch, capsys):
    """Neither of the two easy answers. Reporting it clean is the defect
    this whole change is about; reporting it blocked would be a refusal
    manufactured out of the reader's own uid."""
    if os.geteuid() == 0:
        pytest.skip("root can stat anything, which is the point")
    pass_prefix_checks(monkeypatch)
    blind = _blinded(tmp_path, monkeypatch)
    try:
        monkeypatch.setattr(deploy, "run", recording_run([]))
        args = _args(tmp_path)
        assert deploy.system_preview(args) == 0
        out = capsys.readouterr().out
    finally:
        blind.chmod(0o755)

    assert "NOT CHECKED" in out, out
    assert "could not be checked as this user" in out, out
    assert args.prefix in out, out
    # Still advertised: "I could not look" is not "I found something".
    assert _previewed_command(out)


def test_an_unprivileged_preview_invents_no_blocker_from_its_own_blindness(
        tmp_path, monkeypatch):
    if os.geteuid() == 0:
        pytest.skip("root can stat anything, which is the point")
    pass_prefix_checks(monkeypatch)
    blind = _blinded(tmp_path, monkeypatch)
    try:
        rc, checks = deploy.preflight(_args(tmp_path), privileged=False)
    finally:
        blind.chmod(0o755)

    assert rc == 0
    states = dict((check.name, check.state) for check in checks)
    assert deploy.CHECK_BLOCKED not in states.values(), checks
    assert states["prefix_reach"] == deploy.CHECK_UNKNOWN, checks
    assert states["prefix_contents"] == deploy.CHECK_UNKNOWN, checks
    assert states["spool"] == deploy.CHECK_OK, checks


def test_a_check_root_could_not_make_is_a_refusal_not_a_pass(
        tmp_path, monkeypatch, capsys):
    """`unknown` is an answer about the READER's privileges, and root has
    none of that excuse. Unreachable as real root, which is why it is
    asserted rather than assumed away."""
    if os.geteuid() == 0:
        pytest.skip("root can stat anything, which is the point")
    pass_prefix_checks(monkeypatch)
    blind = _blinded(tmp_path, monkeypatch)
    try:
        rc, checks = deploy.preflight(_args(tmp_path), privileged=True)
    finally:
        blind.chmod(0o755)

    assert rc == 6
    assert any(check.state == deploy.CHECK_UNKNOWN for check in checks), checks
    assert "could not be made even as root" in capsys.readouterr().err


def test_the_offender_listing_is_capped_at_ten_distinct_lines(capsys):
    """Twelve distinct offenders and three duplicates: ten lines, sorted,
    duplicates collapsed first. The cap that keeps a refusal readable is now
    the helper's rather than each caller's, so it is pinned here once."""
    offenders = [("/p/%02d" % i, "code", "why %d" % i) for i in range(12)]
    deploy._write_offenders(offenders + offenders[:3])
    lines = capsys.readouterr().err.splitlines()
    assert lines == ["  /p/%02d: why %d" % (i, i) for i in range(10)], lines


# --------------------------------------------------------------------------
# --verify: the install against the record it was built from
# --------------------------------------------------------------------------

def _simulate_install(payload, prefix):
    """Copy exactly what an install copies, reading the table rather than
    restating it: a payload entry nobody added to PAYLOAD_SOURCES must show up
    as a test failure, not as a second list that quietly agrees with itself."""
    os.makedirs(prefix, exist_ok=True)
    for rel, is_dir, _mode in deploy.PAYLOAD_SOURCES:
        src, dst = os.path.join(payload, rel), os.path.join(prefix, rel)
        if is_dir:
            shutil.copytree(src, dst)
        else:
            shutil.copy2(src, dst)
    with open(os.path.join(prefix, deploy.PAYLOAD_MARKER), "w") as handle:
        handle.write(walk_blocker.__version__ + "\n")
    return prefix


@pytest.fixture
def installed(built_payload, tmp_path):
    """A prefix holding what an install would have put there. `built_payload`
    is the fixture this module already defines for the build's own product."""
    return _simulate_install(str(built_payload), str(tmp_path / "installed"))


def _verify(prefix, spool=None):
    class _Args(object):
        pass
    args = _Args()
    args.prefix = prefix
    if spool is not None:
        args.spool_dir = spool
    out = io.StringIO()
    return deploy.system_verify(args, out=out), out.getvalue()


def test_a_clean_install_verifies(installed):
    code, out = _verify(installed)
    assert code == deploy.VERIFY_OK, out
    assert "0 finding(s)" in out


def test_an_edited_installed_file_differs(installed):
    """The oracle for the whole mode."""
    with open(os.path.join(installed, "shim", "guard.sh"), "a") as handle:
        handle.write("\n# edited in place\n")
    code, out = _verify(installed)
    assert code == deploy.VERIFY_DRIFT, out
    assert "differs: shim/guard.sh" in out


def test_a_removed_installed_file_is_missing(installed):
    os.remove(os.path.join(installed, "LICENSE"))
    code, out = _verify(installed)
    assert code == deploy.VERIFY_DRIFT, out
    assert "missing: LICENSE" in out


def test_an_added_file_under_an_installed_directory_is_extra(installed):
    with open(os.path.join(installed, "docs", "stray.md"), "w") as handle:
        handle.write("not from the payload\n")
    code, out = _verify(installed)
    assert code == deploy.VERIFY_DRIFT, out
    assert "extra: docs/stray.md" in out


def test_a_file_at_the_prefix_root_that_the_install_did_not_create_is_not_drift(installed):
    """The prefix may already hold files this install did not create, and the
    reconcile builds `bin/` there on every poll. Walking the root would report
    a neighbor's file, and the symlink farm, as drift."""
    os.makedirs(os.path.join(installed, "bin"), exist_ok=True)
    with open(os.path.join(installed, "bin", "find"), "w") as handle:
        handle.write("#!/bin/sh\n")
    with open(os.path.join(installed, "unrelated"), "w") as handle:
        handle.write("somebody else's file\n")
    code, out = _verify(installed)
    assert code == deploy.VERIFY_OK, out


def test_the_installer_is_built_but_not_installed_and_is_not_reported_missing(installed):
    """`deploy.py` is hashed into the lock and never installed -- it is this
    program, run from the staged copy. A verifier that walks the lock naively
    reports it missing on every run, forever."""
    assert not os.path.exists(os.path.join(installed, "deploy.py"))
    code, out = _verify(installed)
    assert code == deploy.VERIFY_OK, out
    assert "deploy.py" not in out


def test_the_built_but_not_installed_set_is_exactly_the_installer(built_payload):
    """Pinned so that a future payload file nobody adds to PAYLOAD_SOURCES is a
    test failure rather than a silent hole in verification."""
    with open(os.path.join(str(built_payload), "site.lock.json")) as handle:
        lock = json.load(handle)
    _expected, not_installed = deploy.expected_from_lock(lock)
    assert not_installed == {"deploy.py"}


def test_verify_checks_every_installed_file(installed, built_payload):
    with open(os.path.join(str(built_payload), "site.lock.json")) as handle:
        lock = json.load(handle)
    code, out = _verify(installed)
    assert code == deploy.VERIFY_OK
    assert "%d file(s) checked" % (len(lock["files"]) - 1) in out


@pytest.mark.parametrize("broken", ["missing", "truncated", "a-list", "no-files-key"])
def test_a_record_that_cannot_be_read_is_cannot_verify_not_clean(installed, broken):
    """Exit 1 means drift. A missing record is not drift and must never read as
    clean either: there is nothing to compare against."""
    lock = os.path.join(installed, "site.lock.json")
    if broken == "missing":
        os.remove(lock)
    else:
        with open(lock, "w") as handle:
            handle.write({"truncated": "{", "a-list": "[]",
                          "no-files-key": '{"version": "0.1.0"}'}[broken])
    code, out = _verify(installed)
    assert code == deploy.VERIFY_UNKNOWN, out
    assert "differs:" not in out and "missing:" not in out


def test_a_prefix_that_does_not_exist_is_cannot_verify(tmp_path):
    code, out = _verify(str(tmp_path / "nothing-installed-here"))
    assert code == deploy.VERIFY_UNKNOWN, out


def test_the_marker_disagreeing_with_the_record_is_drift(installed):
    """The marker is written before anything else, so it is the one check that
    survives an install that stopped half way."""
    with open(os.path.join(installed, deploy.PAYLOAD_MARKER), "w") as handle:
        handle.write("9.9.9\n")
    code, out = _verify(installed)
    assert code == deploy.VERIFY_DRIFT, out
    assert deploy.PAYLOAD_MARKER in out


def test_a_record_that_disagrees_with_itself_is_drift(installed):
    """site_sha256 and the site.toml entry are the lock's one internal
    relation. A hand edit that updated one and forgot the other is caught."""
    path = os.path.join(installed, "site.lock.json")
    with open(path) as handle:
        lock = json.load(handle)
    lock["site_sha256"] = "0" * 64
    with open(path, "w") as handle:
        json.dump(lock, handle)
    code, out = _verify(installed)
    assert code == deploy.VERIFY_DRIFT, out
    assert "site_sha256 disagrees" in out


def test_verify_writes_nothing(installed):
    """It is a reporter. Not a repair, not a chmod, not a re-copy."""
    def snapshot():
        seen = {}
        for base, _dirs, names in os.walk(installed):
            for name in names:
                full = os.path.join(base, name)
                st = os.lstat(full)
                seen[full] = (st.st_size, st.st_mtime_ns, st.st_mode)
        return seen
    before = snapshot()
    _verify(installed)
    assert snapshot() == before


def test_verify_needs_no_privilege(installed, monkeypatch):
    """Every installed file is world-readable by decision (ADR-0012), and on a
    shared node the people whose PATH this changed should be able to check the
    guard that refuses their command."""
    monkeypatch.setattr(deploy, "_is_root", lambda: False)
    code, _out = _verify(installed)
    assert code == deploy.VERIFY_OK


def test_verify_refuses_a_dry_run():
    """Accepting it silently on a read-only mode teaches an operator that
    `--verify` alone writes something. It does not, so there is no safer
    spelling of it to reach for."""
    with pytest.raises(SystemExit) as caught:
        deploy.main(["--verify", "--dry-run"])
    assert caught.value.code == 2


def test_verify_is_a_mode_and_excludes_the_others():
    for argv in (["--verify", "--system"], ["--verify", "--uninstall"]):
        with pytest.raises(SystemExit) as caught:
            deploy.main(argv)
        assert caught.value.code == 2, argv


def test_verify_takes_no_path_arguments():
    """ADR-0005: this installer cannot be pointed somewhere else, and the new
    mode gains no exception."""
    for flag in PATH_FLAGS:
        with pytest.raises(SystemExit) as caught:
            deploy.main(["--verify", flag, "/tmp"])
        assert caught.value.code == 2, flag


def test_the_docstring_names_every_option_the_parser_accepts():
    """The usage block reads as a complete reference, and its first line is
    what argparse prints as the description, so an option missing from it is
    one a reader is told does not exist. `--verify` was added without it once.

    The offered set is read from `--help` rather than restated here: a list
    that repeats the parser agrees with itself and catches nothing."""
    out = io.StringIO()
    with pytest.raises(SystemExit):
        with contextlib.redirect_stdout(out):
            deploy.main(["--help"])
    offered = set(re.findall(r"--[a-z][a-z-]+", out.getvalue()))
    assert "--verify" in offered, "the parser stopped accepting --verify"

    # `--help` is argparse's own. `--dry-run` used to be exempt here because
    # it was undocumented; it is the inspection path now, so it is not.
    exempt = {"--help"}
    for flag in sorted(offered - exempt):
        assert flag in deploy.__doc__, "%s is accepted but undocumented" % flag


@pytest.mark.parametrize("escape", [
    "shim/../../../../etc/hostname",
    "../outside",
    "/etc/hostname",
    "docs/../../..",
])
def test_a_record_naming_a_path_outside_the_payload_is_refused(installed, escape):
    """The mode exists to read a record that may have been tampered with, so
    the record cannot be assumed well formed. A path like this passes a plain
    prefix test, leaves the prefix when joined, and would have an unprivileged
    caller hash and report a file that is no part of the payload.

    Refusing the whole record rather than skipping the entry is deliberate: if
    it names something outside the payload, no per-file verdict taken from it
    is worth printing."""
    path = os.path.join(installed, "site.lock.json")
    with open(path) as handle:
        lock = json.load(handle)
    lock["files"][escape] = "0" * 64
    with open(path, "w") as handle:
        json.dump(lock, handle)
    code, out = _verify(installed)
    assert code == deploy.VERIFY_UNKNOWN, out
    assert "differs:" not in out and "missing:" not in out
    assert "no part of the payload" in out


def test_a_record_whose_keys_are_not_strings_is_refused(installed):
    path = os.path.join(installed, "site.lock.json")
    with open(path, "w") as handle:
        handle.write('{"version": "0.1.0", "files": {"1": 2}}')
    with open(path) as handle:
        raw = json.load(handle)
    raw["files"] = {"ok": 1}
    with open(path, "w") as handle:
        json.dump(raw, handle)
    # a non-string VALUE is only ever unequal, which is drift, not a refusal;
    # a non-string KEY cannot survive JSON, so the guard is about types we can
    # actually receive. This pins that the refusal does not overreach.
    code, _out = _verify(installed)
    assert code in (deploy.VERIFY_DRIFT, deploy.VERIFY_UNKNOWN)


# --------------------------------------------------------------------------
# ADR-0025: the spool chain's one loosening, and the groups it rests on
# --------------------------------------------------------------------------
#
# The chain tests drive the REAL `untrusted_prefix_chain()` with the test
# user trusted as an owner (`trusted_uids=(0, me)`), because every ancestor
# of a tmp tree is the test user's. What is under test is the GROUP rule, and
# every one of these has a case the seam must reject: a test that passed only
# because the CI user owns everything would pass with the rule deleted.

ME = (0, os.getuid())


def _group_writable(path, mode=0o775):
    os.makedirs(path, exist_ok=True)
    os.chmod(path, mode)
    assert os.lstat(path).st_gid == os.getgid()
    return path


def test_a_group_writable_spool_ancestor_with_a_trusted_gid_passes(tmp_path):
    """The loosening, and its converse in the same test: the identical
    directory refuses the moment its gid is not trusted."""
    ancestor = _group_writable(str(tmp_path / "log"))
    spool = os.path.join(ancestor, "walk-blocker")
    os.mkdir(spool, 0o750)
    assert deploy.untrusted_prefix_chain(
        spool, trusted_uids=ME, trusted_gids=(os.getgid(),)) == []
    refused = deploy.untrusted_prefix_chain(spool, trusted_uids=ME)
    assert [p for p, _why in refused] == [ancestor], refused


def test_a_group_writable_ancestor_with_an_untrusted_gid_refuses_with_todays_message(
        tmp_path):
    ancestor = _group_writable(str(tmp_path / "log"))
    spool = os.path.join(ancestor, "walk-blocker")
    os.mkdir(spool, 0o750)
    refused = deploy.untrusted_prefix_chain(
        spool, trusted_uids=ME, trusted_gids=(os.getgid() + 1,))
    assert refused == [(ancestor, "mode 0775 is writable by group or other, "
                                  "so its entries can be replaced")], refused


def test_an_other_writable_ancestor_refuses_whatever_gid_is_trusted(tmp_path):
    """Other-write is never accepted on a group's strength. Mutation: test
    `st_mode & 0o020` instead of `== 0o020` and this passes the 0777."""
    ancestor = _group_writable(str(tmp_path / "log"), mode=0o777)
    spool = os.path.join(ancestor, "walk-blocker")
    os.mkdir(spool, 0o750)
    refused = deploy.untrusted_prefix_chain(
        spool, trusted_uids=ME, trusted_gids=(os.getgid(),))
    assert [p for p, _why in refused] == [ancestor], refused


def test_the_spool_itself_is_never_loosened_only_its_strict_ancestors(tmp_path):
    """A group-writable SPOOL refuses even with its gid trusted: the listed
    group may hold an ancestor, never the directory the trail is in."""
    spool = _group_writable(str(tmp_path / "walk-blocker"))
    refused = deploy.untrusted_prefix_chain(
        spool, trusted_uids=ME, trusted_gids=(os.getgid(),))
    assert [p for p, _why in refused] == [spool], refused


def _acl_or_skip(*args):
    """setfacl, or skip naming why: a tmpfs or overlay without ACL support
    rejects the call, and that is the environment, not the code."""
    if shutil.which("setfacl") is None:
        pytest.skip("setfacl not installed")
    done = subprocess.run(["setfacl"] + list(args), capture_output=True, text=True)
    if done.returncode != 0:
        pytest.skip("filesystem rejected the ACL: %s" % done.stderr.strip())


def test_a_trusted_gid_does_not_cover_a_named_user_with_write_behind_the_mask(
        tmp_path):
    """#73. With an access ACL the group bits are the mask, so g+w says only
    that SOME group-class entry writes -- here a named user. The listed
    group's proof covers the group, not that user. Mutation: return None
    straight from the trusted-gid branch and this passes the ancestor."""
    ancestor = _group_writable(str(tmp_path / "log"))
    _acl_or_skip("-m", "u:%d:rwx,g::r-x" % os.getuid(), ancestor)
    assert os.lstat(ancestor).st_mode & 0o020, "the mask shows as g+w"
    spool = os.path.join(ancestor, "walk-blocker")
    os.mkdir(spool, 0o750)
    refused = deploy.untrusted_prefix_chain(
        spool, trusted_uids=ME, trusted_gids=(os.getgid(),))
    assert [p for p, _why in refused] == [ancestor], refused
    assert "uid %d" % os.getuid() in refused[0][1], refused


def test_a_named_group_with_write_must_itself_be_listed(tmp_path):
    ancestor = _group_writable(str(tmp_path / "log"))
    other = os.getgid() + 1
    _acl_or_skip("-m", "g:%d:rwx,g::r-x" % other, ancestor)
    spool = os.path.join(ancestor, "walk-blocker")
    os.mkdir(spool, 0o750)
    refused = deploy.untrusted_prefix_chain(
        spool, trusted_uids=ME, trusted_gids=(os.getgid(),))
    assert [p for p, _why in refused] == [ancestor], refused
    assert deploy.untrusted_prefix_chain(
        spool, trusted_uids=ME, trusted_gids=(os.getgid(), other)) == []


def test_read_only_named_entries_leave_the_loosening_intact(tmp_path):
    """The converse, and the reason "refuse any ACL" is wrong: /var/log
    routinely grants named READ. A named r-x with the owning group rwx is
    exactly the ancestor ADR-0025 accepts."""
    ancestor = _group_writable(str(tmp_path / "log"))
    _acl_or_skip("-m", "u:%d:r-x,g::rwx" % os.getuid(), ancestor)
    spool = os.path.join(ancestor, "walk-blocker")
    os.mkdir(spool, 0o750)
    assert deploy.untrusted_prefix_chain(
        spool, trusted_uids=ME, trusted_gids=(os.getgid(),)) == []


def test_an_access_acl_this_cannot_parse_refuses_the_loosening(
        tmp_path, monkeypatch):
    """A trust decision fails closed: an xattr with an unknown version is
    not read as "no named entries"."""
    ancestor = _group_writable(str(tmp_path / "log"))
    spool = os.path.join(ancestor, "walk-blocker")
    os.mkdir(spool, 0o750)
    real = os.getxattr

    def odd(path, name, follow_symlinks=True):
        if path == ancestor and name == deploy._ACL_ACCESS:
            return b"\x09\x00\x00\x00"
        return real(path, name, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(deploy.os, "getxattr", odd)
    refused = deploy.untrusted_prefix_chain(
        spool, trusted_uids=ME, trusted_gids=(os.getgid(),))
    assert [p for p, _why in refused] == [ancestor], refused
    assert "cannot parse" in refused[0][1], refused


def _trusting_me(monkeypatch):
    real = deploy.untrusted_prefix_chain
    monkeypatch.setattr(
        deploy, "untrusted_prefix_chain",
        lambda path, trusted_uids=(0,), trusted_gids=(): real(
            path, trusted_uids=ME, trusted_gids=trusted_gids))


@pytest.mark.parametrize("attr", ["prefix", "unit_dir", "bashrc_file"])
def test_the_same_directory_refuses_on_every_chain_but_the_spools(
        tmp_path, monkeypatch, attr):
    """One group-writable directory, trusted gid and all: under the spool it
    passes, under the prefix, the unit directory or a hook file it refuses.
    Mutation: pass `spool_trusted_gids` from every PATH_KINDS entry in
    validate_root_write_paths() and the non-spool cases pass."""
    _trusting_me(monkeypatch)
    shared = _group_writable(str(tmp_path / "shared"))
    spool_args = _args(tmp_path, spool_dir=os.path.join(shared, "spool"))
    assert deploy.validate_root_write_paths(
        spool_args, attrs=("spool_dir",),
        spool_trusted_gids=(os.getgid(),)) == 0
    # One level down, so `shared` is a STRICT ancestor on every chain -- a
    # hook file directly in it would make `shared` the judged leaf, which is
    # refused for the leaf rule's reason rather than this test's.
    sub = os.path.join(shared, "sub")
    os.mkdir(sub, 0o755)
    below = os.path.join(sub, "file" if attr.endswith("_file") else "dir")
    other_args = _args(tmp_path, **{attr: below})
    err = io.StringIO()
    monkeypatch.setattr(sys, "stderr", err)
    rc = deploy.validate_root_write_paths(
        other_args, attrs=(attr,), spool_trusted_gids=(os.getgid(),))
    monkeypatch.undo()
    assert rc == 6, err.getvalue()
    assert shared in err.getvalue(), err.getvalue()


def test_the_staging_chain_is_not_loosened_either(tmp_path, monkeypatch):
    """The staging parent is judged in preflight() and again where the
    snapshot is made, both with root alone, whatever the site lists."""
    _trusting_me(monkeypatch)
    monkeypatch.setattr(deploy, "untraversable_for_users", lambda prefix: [])
    monkeypatch.setattr(deploy, "unowned_by", lambda root, uid=0: [])
    shared = _group_writable(str(tmp_path / "shared"))
    staging = os.path.join(shared, "run")
    os.makedirs(staging)
    monkeypatch.setattr(deploy, "STAGING_PARENT", staging)
    _stub_groups(monkeypatch, tmp_path, {"svc-log": _Group(os.getgid(), [])},
                 trusted=("svc-log",))
    err = io.StringIO()
    rc, checks = deploy.preflight(_args(tmp_path), privileged=True, out=err)
    assert rc == 6, err.getvalue()
    assert "refusing to stage the payload" in err.getvalue(), err.getvalue()


# --- the human-member check ------------------------------------------------

class _Group(object):
    def __init__(self, gid, members, name=None):
        self.gr_gid = gid
        self.gr_mem = list(members)
        self.gr_name = name


class _Account(object):
    def __init__(self, name, uid, gid):
        self.pw_name = name
        self.pw_uid = uid
        self.pw_gid = gid


LOGIN_DEFS_TEXT = "# fictional\nUID_MIN 1000\nUID_MAX 60000\nGID_MIN 1000\n"

# Fictional accounts. `nobody` is the one real-shaped name, above UID_MAX as
# it is on the distributions this runs on.
ACCOUNTS = {
    "svc-d": _Account("svc-d", 105, 110),
    "nobody": _Account("nobody", 65534, 65534),
    "user-a": _Account("user-a", 1500, 1500),
    "user-b": _Account("user-b", 1501, 110),
}


def _login_defs(tmp_path, text=LOGIN_DEFS_TEXT):
    path = tmp_path / "login.defs"
    path.write_text(text)
    return str(path)


def _resolve(tmp_path, groups, names, accounts=None, text=LOGIN_DEFS_TEXT):
    accounts = ACCOUNTS if accounts is None else accounts

    def getgrnam(name):
        return groups[name]

    def getpwnam(name):
        return accounts[name]

    return deploy.resolve_trusted_groups(
        names, login_defs=_login_defs(tmp_path, text), getgrnam=getgrnam,
        getpwnam=getpwnam, getpwall=lambda: list(accounts.values()))


def test_a_service_group_with_no_person_is_accepted(tmp_path):
    gids, refusals = _resolve(tmp_path, {"svc-log": _Group(110, ["svc-d"])},
                              ["svc-log"],
                              accounts={"svc-d": ACCOUNTS["svc-d"]})
    assert (gids, refusals) == ((110,), [])


def test_a_supplementary_human_member_refuses(tmp_path):
    gids, refusals = _resolve(tmp_path, {"svc-log": _Group(110, ["user-a"])},
                              ["svc-log"],
                              accounts={"user-a": ACCOUNTS["user-a"]})
    assert gids == ()
    assert [n for n, _r in refusals] == ["svc-log"]
    assert "member 'user-a' has uid 1500" in refusals[0][1], refusals


def test_a_primary_gid_human_member_refuses(tmp_path):
    """`gr_mem` does not list accounts whose PRIMARY group it is. Mutation:
    drop the getpwall() pass and this group is accepted."""
    gids, refusals = _resolve(tmp_path, {"svc-log": _Group(110, [])},
                              ["svc-log"])
    assert gids == ()
    assert any("'user-b' has it as its primary group" in r for _n, r in refusals), refusals


def test_an_unresolvable_member_name_refuses(tmp_path):
    gids, refusals = _resolve(tmp_path, {"svc-log": _Group(110, ["ghost"])},
                              ["svc-log"],
                              accounts={"svc-d": ACCOUNTS["svc-d"]})
    assert gids == ()
    assert "member 'ghost' does not resolve" in refusals[0][1], refusals


def test_nobody_above_uid_max_is_not_a_person(tmp_path):
    """Mutation: drop the UID_MAX bound in `human()` and `nobody` refuses
    the group."""
    gids, refusals = _resolve(tmp_path, {"svc-log": _Group(110, ["nobody"])},
                              ["svc-log"],
                              accounts={"nobody": ACCOUNTS["nobody"]})
    assert (gids, refusals) == ((110,), [])


@pytest.mark.parametrize("missing", ["UID_MIN", "UID_MAX", "GID_MIN"])
def test_a_missing_login_defs_bound_fails_closed(tmp_path, missing):
    """No default: a guess about the node's allocation policy is what the
    check replaces. Mutation: default UID_MIN or UID_MAX to 1000/60000 and
    the service group is accepted."""
    text = "".join(l + "\n" for l in LOGIN_DEFS_TEXT.splitlines()
                   if not l.startswith(missing))
    gids, refusals = _resolve(tmp_path, {"svc-log": _Group(110, [])},
                              ["svc-log"],
                              accounts={"svc-d": ACCOUNTS["svc-d"]}, text=text)
    assert gids == ()
    assert missing in refusals[0][1], refusals


def test_an_unparsable_last_word_fails_closed_and_octal_reads_like_strtol(tmp_path):
    text = LOGIN_DEFS_TEXT + "UID_MAX sixty\n"
    gids, refusals = _resolve(tmp_path, {"svc-log": _Group(110, [])},
                              ["svc-log"], accounts={}, text=text)
    assert gids == () and "UID_MAX" in refusals[0][1], refusals
    defs = deploy.read_login_defs(_login_defs(tmp_path, "UID_MIN 01750\nUID_MAX 0xEA60\n"))
    assert defs == {"UID_MIN": 1000, "UID_MAX": 60000}


def test_a_gid_at_or_above_gid_min_refuses(tmp_path):
    gids, refusals = _resolve(tmp_path, {"svc-log": _Group(1000, [])},
                              ["svc-log"], accounts={})
    assert gids == ()
    assert "at or above GID_MIN 1000" in refusals[0][1], refusals


def test_a_listed_group_that_does_not_resolve_refuses(tmp_path):
    gids, refusals = _resolve(tmp_path, {}, ["svc-log"], accounts={})
    assert gids == () and "does not resolve" in refusals[0][1], refusals


def test_no_listed_group_reads_nothing_at_all(tmp_path):
    assert deploy.resolve_trusted_groups(
        (), login_defs=str(tmp_path / "absent")) == ((), [])


def test_the_refusal_states_what_the_member_check_cannot_see():
    out = io.StringIO()
    deploy.write_trusted_groups_refusal([("svc-log", "a reason")], out=out)
    text = out.getvalue()
    assert "refusing trusted_groups" in text
    assert "does not enumerate" in text and "not seen" in text, text
    assert "GID_MIN narrows that gap" in text, text
    out = io.StringIO()
    deploy.write_spool_group_refusal("wbread", "it does not resolve", out=out)
    assert "does not enumerate" in out.getvalue(), out.getvalue()


# --- the dry run makes the same check --------------------------------------

def _stub_groups(monkeypatch, tmp_path, groups, trusted, accounts=None):
    """Put fictional groups in front of the node's NSS for deploy.py alone,
    falling through to the real lookup for any other name -- the reader
    group is the test user's real primary group."""
    accounts = ACCOUNTS if accounts is None else accounts
    real_getgrnam = deploy.grp.getgrnam
    monkeypatch.setattr(deploy.grp, "getgrnam",
                        lambda name: groups[name] if name in groups
                        else real_getgrnam(name))
    monkeypatch.setattr(deploy.pwd, "getpwnam", lambda name: accounts[name])
    monkeypatch.setattr(deploy.pwd, "getpwall", lambda: list(accounts.values()))
    # GID_MIN above the test user's own gid, which is what a group-writable
    # tmp directory really carries -- whatever that gid is on the machine
    # running the suite.
    monkeypatch.setattr(deploy, "LOGIN_DEFS", _login_defs(
        tmp_path, "UID_MIN 1000\nUID_MAX 60000\nGID_MIN %d\n"
        % max(1000, os.getgid() + 1)))
    monkeypatch.setattr(deploy, "TRUSTED_GROUPS", tuple(trusted))


def test_the_dry_run_makes_the_member_check_and_refuses_as_the_install_does(
        tmp_path, monkeypatch):
    """As an ordinary user: NSS and login.defs are readable by anyone, so
    the dry run does not report the check as unknown -- it makes it, and
    refuses with the install's own words. Mutation: skip the groups step
    when not privileged and the dry run returns 0."""
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))
    _stub_groups(monkeypatch, tmp_path, {"svc-log": _Group(110, ["user-a"])},
                 trusted=("svc-log",))

    def refusal(dry_run, root):
        monkeypatch.setattr(deploy, "_is_root", lambda: root)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            rc = deploy.system_execute(_args(tmp_path, dry_run=dry_run))
        return rc, [l for l in err.getvalue().splitlines()
                    if l.startswith("deploy.py: refusing trusted_groups")]

    dry = refusal(dry_run=True, root=False)
    real = refusal(dry_run=False, root=True)
    assert dry[0] == real[0] == 6, (dry, real)
    assert dry[1] == real[1] and dry[1], (dry, real)


def test_a_reader_group_that_does_not_resolve_refuses_both_callers(
        tmp_path, monkeypatch):
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))
    monkeypatch.setattr(deploy, "DEFAULT_SPOOL_GROUP", "no-such-group-wbtest")
    for dry_run, root in ((True, False), (False, True)):
        monkeypatch.setattr(deploy, "_is_root", lambda root=root: root)
        err = io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(io.StringIO()):
            rc = deploy.system_execute(_args(tmp_path, dry_run=dry_run))
        assert rc == 6, err.getvalue()
        assert "refusing spool_group=no-such-group-wbtest" in err.getvalue()


def test_an_accepted_trusted_gid_reaches_the_spool_chain_and_only_it(
        tmp_path, monkeypatch):
    """End to end through preflight(): a group-writable spool ancestor whose
    gid a clean listed group holds is accepted; take the group off the list
    and the same tree refuses."""
    _trusting_me(monkeypatch)
    monkeypatch.setattr(deploy, "untraversable_for_users", lambda prefix: [])
    monkeypatch.setattr(deploy, "unowned_by", lambda root, uid=0: [])
    shared = _group_writable(str(tmp_path / "log"))
    monkeypatch.setattr(deploy, "DEFAULT_SPOOL_DIR", os.path.join(shared, "wb"))
    _stub_groups(monkeypatch, tmp_path,
                 {"svc-log": _Group(os.getgid(), ["svc-d"])}, trusted=("svc-log",),
                 accounts={"svc-d": ACCOUNTS["svc-d"]})
    rc, _checks = deploy.preflight(_args(tmp_path), privileged=True, out=io.StringIO())
    assert rc == 0
    monkeypatch.setattr(deploy, "TRUSTED_GROUPS", ())
    err = io.StringIO()
    rc, _checks = deploy.preflight(_args(tmp_path), privileged=True, out=err)
    assert rc == 6 and shared in err.getvalue(), err.getvalue()


# --- the migration ---------------------------------------------------------

def _old_spool(tmp_path, mode=0o755, files=("reaper-audit.jsonl", "reaper-state.json"),
               file_mode=0o644):
    spool = str(tmp_path / "var-log")
    os.makedirs(spool, exist_ok=True)
    os.chmod(spool, mode)
    for name in files:
        path = os.path.join(spool, name)
        with open(path, "w") as fh:
            fh.write("{}\n")
        os.chmod(path, file_mode)
    return spool


def _real_spool_checks(monkeypatch):
    """The prefix-side checks stubbed as usual, the SPOOL's ownership check
    real and driven at this user's uid."""
    real = deploy.unowned_by
    monkeypatch.setattr(deploy, "untrusted_prefix_chain",
                        lambda prefix, trusted_uids=(0,), trusted_gids=(): [])
    monkeypatch.setattr(deploy, "untraversable_for_users", lambda prefix: [])
    monkeypatch.setattr(
        deploy, "unowned_by",
        lambda root, uid=0: real(root, uid=os.getuid())
        if os.path.abspath(root) == os.path.abspath(deploy.DEFAULT_SPOOL_DIR) else [])


def test_an_old_0755_spool_with_0644_files_previews_as_repairs_and_installs_as_02750(
        tmp_path, monkeypatch):
    """The state every node that installed before ADR-0025 is in. The
    preview lists repairs and still advertises the install; the install
    leaves 02750, the reader group and 0640 files. Mutation: make
    spool_mode_repairs() return nothing, and the files stay 0644."""
    spool = _old_spool(tmp_path)
    _real_spool_checks(monkeypatch)
    pass_payload_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert deploy.system_preview(_args(tmp_path)) == 0
    assert "will REPAIR rather than refuse" in out.getvalue(), out.getvalue()
    for name in (spool, os.path.join(spool, "reaper-audit.jsonl")):
        assert "%s: gid %d mode" % (name, os.getgid()) in out.getvalue()

    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    with contextlib.redirect_stdout(io.StringIO()):
        assert deploy.system_execute(_args(tmp_path)) == 0
    info = os.lstat(spool)
    assert stat.S_IMODE(info.st_mode) == 0o2750 and info.st_gid == os.getgid()
    for name in ("reaper-audit.jsonl", "reaper-state.json"):
        info = os.lstat(os.path.join(spool, name))
        assert stat.S_IMODE(info.st_mode) == 0o640, (name, oct(info.st_mode))
        assert info.st_gid == os.getgid()


def test_a_group_writable_spool_still_refuses(tmp_path, monkeypatch):
    _old_spool(tmp_path, mode=0o775)
    _real_spool_checks(monkeypatch)
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        assert deploy.system_execute(_args(tmp_path)) == 6
    assert "writable beyond root" in err.getvalue(), err.getvalue()
    assert calls == [], calls


def test_setgid_on_a_spool_file_still_refuses(tmp_path, monkeypatch):
    spool = _old_spool(tmp_path, files=("reaper-state.json",), file_mode=0o2644)
    assert os.lstat(os.path.join(spool, "reaper-state.json")).st_mode & stat.S_ISGID
    _real_spool_checks(monkeypatch)
    bad = deploy.audit_dir_blockers(spool)
    assert [(c, os.path.basename(p)) for c, p, _r in bad] == [
        ("setuid", "reaper-state.json")], bad
    assert [r for r in deploy.spool_mode_repairs(spool)
            if r[0] != spool] == [], "a setid file is not a repair"


def test_setgid_on_the_spool_directory_is_the_decision_not_a_finding(
        tmp_path, monkeypatch):
    """Mutation: drop `_is_spools_own_setgid()` from audit_dir_blockers()
    and every installed spool refuses its own reinstall."""
    spool = _old_spool(tmp_path, mode=0o2750, files=())
    _real_spool_checks(monkeypatch)
    assert deploy.audit_dir_blockers(spool) == []
    os.chmod(spool, 0o4750)
    assert [c for c, _p, _r in deploy.audit_dir_blockers(spool)] == ["setuid"]


# --- no root write into the spool follows a link --------------------------

def test_the_sweep_and_the_create_follow_no_link(tmp_path, monkeypatch):
    """The spool swapped for a directory of links named like the trail and
    the state, each at a sentinel: the sweep skips every one, and the
    blockers refuse them by name. Mutation: `os.chmod(path, 0o640)` on the
    listed paths instead of the no-follow fd, and the sentinel's mode moves."""
    spool = str(tmp_path / "var-log")
    os.makedirs(spool)
    os.chmod(spool, 0o755)
    sentinel = tmp_path / "sentinel"
    sentinel.write_text("not the walk-blocker's\n")
    sentinel.chmod(0o600)
    for name in ("reaper-audit.jsonl", "reaper-state.json",
                 "uncovered-mounts.state.new", deploy.DEFAULT_AUDIT_FILENAME):
        os.symlink(str(sentinel), os.path.join(spool, name))
    before = (sentinel.read_bytes(), stat.S_IMODE(sentinel.stat().st_mode))

    deploy.repair_spool(spool, os.getgid())
    deploy.create_spool(spool, os.getgid())
    assert (sentinel.read_bytes(), stat.S_IMODE(sentinel.stat().st_mode)) == before
    _real_spool_checks(monkeypatch)
    monkeypatch.setattr(deploy, "DEFAULT_SPOOL_DIR", spool)
    refused = [os.path.basename(p) for c, p, _r in deploy.audit_dir_blockers(spool)
               if c == "symlink"]
    assert sorted(refused) == sorted(["reaper-audit.jsonl", "reaper-state.json",
                                      "uncovered-mounts.state.new",
                                      deploy.DEFAULT_AUDIT_FILENAME]), refused


def test_a_spool_that_is_a_link_to_a_directory_is_not_created_through(tmp_path):
    """`create_spool()` refuses a link at the spool's name and leaves the
    target's mode and group as they were. Mutation: `install -d -m 2750`
    (or `os.chmod` on the path) and the target becomes 2750."""
    target = tmp_path / "elsewhere"
    target.mkdir()
    target.chmod(0o755)
    spool = str(tmp_path / "var-log")
    os.symlink(str(target), spool)
    with pytest.raises(deploy.SpoolRefused):
        deploy.create_spool(spool, os.getgid())
    assert stat.S_IMODE(target.stat().st_mode) == 0o755
    deploy.repair_spool(spool, os.getgid())
    assert stat.S_IMODE(target.stat().st_mode) == 0o755


def test_an_unreadable_login_defs_is_unknown_to_the_dry_run_and_a_refusal_as_root(
        tmp_path, monkeypatch):
    """A check the reader may not make is reported as not made -- and the
    spool chain, which depends on its answer, is not judged with a guess.
    Root that cannot read it refuses. Mutation: judge the spool chain with
    root alone instead, and the dry run refuses a group-writable ancestor
    the install might accept."""
    _trusting_me(monkeypatch)
    monkeypatch.setattr(deploy, "untraversable_for_users", lambda prefix: [])
    monkeypatch.setattr(deploy, "unowned_by", lambda root, uid=0: [])
    shared = _group_writable(str(tmp_path / "log"))
    monkeypatch.setattr(deploy, "DEFAULT_SPOOL_DIR", os.path.join(shared, "wb"))
    monkeypatch.setattr(deploy, "TRUSTED_GROUPS", ("svc-log",))

    def unreadable(_names, **_kw):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(deploy, "resolve_trusted_groups", unreadable)
    with contextlib.redirect_stderr(io.StringIO()):
        rc, checks = deploy.preflight(_args(tmp_path, dry_run=True),
                                      privileged=False, out=io.StringIO())
    assert rc == 0
    unknown = [(c.name, c.subject) for c in checks if c.state == deploy.CHECK_UNKNOWN]
    assert ("paths", os.path.join(shared, "wb")) in unknown, unknown
    assert ("trusted_groups", deploy.LOGIN_DEFS) in unknown, unknown
    out = io.StringIO()
    rc, _checks = deploy.preflight(_args(tmp_path), privileged=True, out=out)
    assert rc == 6 and "could not be made even as root" in out.getvalue()


# --- the spool marker (ADR-0025) ------------------------------------------

def test_create_spool_writes_the_marker_root_reads_for(tmp_path):
    spool = str(tmp_path / "var-log")
    deploy.create_spool(spool, os.getgid())
    marker = os.path.join(spool, deploy.SPOOL_MARKER)
    info = os.lstat(marker)
    assert stat.S_ISREG(info.st_mode)
    assert stat.S_IMODE(info.st_mode) == 0o640 and info.st_gid == os.getgid()
    assert deploy.SPOOL_MARKER in deploy.INSTALLER_OWNED_SPOOL_NAMES


def test_a_spool_that_predates_the_marker_gets_one_from_the_install(
        tmp_path, monkeypatch):
    """The migration: an existing, owned spool with a trail and no marker.
    Mutation: drop write_spool_marker() from create_spool() and the relink
    and the root reaper refuse every node's first poll after the upgrade."""
    spool = _old_spool(tmp_path)
    assert not os.path.exists(os.path.join(spool, deploy.SPOOL_MARKER))
    _real_spool_checks(monkeypatch)
    pass_payload_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    with contextlib.redirect_stdout(io.StringIO()):
        assert deploy.system_execute(_args(tmp_path)) == 0
    assert os.path.isfile(os.path.join(spool, deploy.SPOOL_MARKER))


def test_a_marker_name_that_is_a_link_is_refused_not_followed(tmp_path):
    spool = str(tmp_path / "var-log")
    os.makedirs(spool)
    sentinel = tmp_path / "sentinel"
    sentinel.write_text("not the walk-blocker's\n")
    sentinel.chmod(0o600)
    os.symlink(str(sentinel), os.path.join(spool, deploy.SPOOL_MARKER))
    with pytest.raises(deploy.SpoolRefused):
        deploy.create_spool(spool, os.getgid())
    assert sentinel.read_text() == "not the walk-blocker's\n"
    assert stat.S_IMODE(sentinel.stat().st_mode) == 0o600


# --------------------------------------------------------------------------
# the withdrawn journal grant (ADR-0026, ADR-0044), and the copy's units
# --------------------------------------------------------------------------

def _journal_tree(tmp_path, machine=JOURNAL_MACHINE):
    """One journal root as JOURNAL_ROOTS names it, with a machine directory
    holding a live and an archived file, 0640 as journald writes them."""
    root = tmp_path / "journal"
    machine_dir = root / machine
    machine_dir.mkdir(parents=True)
    for name in ("system.journal", "user-1@0001-0002.journal~"):
        path = machine_dir / name
        path.write_bytes(b"")
        path.chmod(0o640)
    return str(root), str(machine_dir)


def _setfacl(*args):
    subprocess.run(["setfacl"] + list(args), check=True)


needs_acl = pytest.mark.skipif(shutil.which("setfacl") is None,
                               reason="setfacl not installed")


def _dropin(args):
    return os.path.join(args.tmpfiles_dir, deploy.JOURNAL_DROPIN)


def _write_old_dropin(args, gid):
    os.makedirs(args.tmpfiles_dir, exist_ok=True)
    with open(_dropin(args), "w") as fh:
        fh.write(_old_dropin(gid))


def _preview(tmp_path, monkeypatch):
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert deploy.system_execute(_args(tmp_path, dry_run=True)) == 0
    return out.getvalue()


def test_the_grant_is_gone_from_the_deployer():
    """ADR-0044: nothing that writes or checks a grant is left to call."""
    for name in ("JOURNAL_READABLE", "render_journal_dropin",
                 "journal_grant_gaps", "journal_certain_failure",
                 "MACHINE_ID_FILE"):
        assert not hasattr(deploy, name), name


def test_every_install_revokes_what_an_old_dropin_recorded(
        tmp_path, monkeypatch):
    """The gids come from the drop-in, so a node that had the grant loses it
    at the upgrade, and a spool group changed since is revoked too."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    root, _machine = _journal_tree(tmp_path)
    args = _args(tmp_path)
    _write_old_dropin(args, 31337)
    with contextlib.redirect_stdout(io.StringIO()):
        assert deploy.system_execute(args) == 0
    assert ["rm", "-f", _dropin(args)] in calls
    assert deploy.journal_revoke_command({31337}, root) in calls
    assert not any(c[0] == "systemd-tmpfiles" for c in calls)
    enable_at = calls.index(["systemctl", "enable", "--now", deploy.TIMER_UNIT])
    assert calls.index(["rm", "-f", _dropin(args)]) > enable_at, \
        "Layer 2 is armed before the revoke is tried"


def test_todays_spool_gid_is_revoked_too(tmp_path, monkeypatch):
    """Before ADR-0044 a redeploy kept the grant for today's gid. Now that
    gid is revoked like any other the drop-in names."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    root, _machine = _journal_tree(tmp_path)
    args = _args(tmp_path)
    # The gid the suite's preflight resolves the spool group to.
    _write_old_dropin(args, os.getgid())
    with contextlib.redirect_stdout(io.StringIO()):
        assert deploy.system_execute(args) == 0
    assert [c for c in calls if c[0] == "setfacl"] == \
        [deploy.journal_revoke_command({os.getgid()}, root)]


def test_with_no_dropin_nothing_touches_the_journal(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    _journal_tree(tmp_path)
    with contextlib.redirect_stdout(io.StringIO()):
        assert deploy.system_execute(_args(tmp_path)) == 0
    assert not any(c[0] in ("setfacl", "systemd-tmpfiles") for c in calls)
    assert not any(deploy.JOURNAL_DROPIN in " ".join(c) for c in calls)
    assert not os.path.exists(_dropin(_args(tmp_path)))


def test_a_symlinked_journal_root_is_not_revoked_under(tmp_path, monkeypatch):
    """A root-run recursive setfacl through a link would change the ACLs of
    whatever the link names."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    os.symlink(str(elsewhere), str(tmp_path / "journal"))
    args = _args(tmp_path)
    _write_old_dropin(args, 31337)
    with contextlib.redirect_stdout(io.StringIO()):
        assert deploy.system_execute(args) == 0
    assert ["rm", "-f", _dropin(args)] in calls
    assert not any(c[0] == "setfacl" for c in calls), calls


def test_a_dry_run_names_the_revoke_and_the_copy_and_writes_nothing(
        tmp_path, monkeypatch):
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    root, _machine = _journal_tree(tmp_path)
    args = _args(tmp_path, dry_run=True)
    _write_old_dropin(args, 31337)
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert deploy.system_execute(args) == 0
    text = out.getvalue()
    assert "granted nothing on the journal (ADR-0044)" in text
    assert os.path.exists(_dropin(args)), "a dry run removes nothing"
    assert deploy.journal_revoke_command({31337}, root) in calls
    for name in (deploy.COPY_SERVICE_UNIT, deploy.COPY_TIMER_UNIT):
        assert "# --- %s ---" % os.path.join(args.unit_dir, name) in text
        assert "would write: %s" % os.path.join(args.unit_dir, name) in text
    assert not os.path.exists(args.unit_dir)


@pytest.mark.parametrize("dry_run", [False, True])
def test_a_symlinked_dropin_is_refused_before_anything_runs(
        tmp_path, monkeypatch, dry_run):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    args = _args(tmp_path, dry_run=dry_run)
    os.makedirs(args.tmpfiles_dir)
    target = tmp_path / "elsewhere.conf"
    target.write_text("group:1:\n")
    os.symlink(str(target), _dropin(args))
    err = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(err):
        assert deploy.system_execute(args) == 6
    assert "journal drop-in" in err.getvalue()
    assert not any(c[:2] == ["systemctl", "disable"] for c in calls), \
        "refused before the timer was touched"
    assert target.read_text() == "group:1:\n"


@pytest.mark.parametrize("dry_run", [False, True])
def test_a_dropin_someone_else_owns_is_refused(tmp_path, monkeypatch, dry_run):
    """The ownership half of the leaf check: the drop-in's gids decide what a
    deploy revokes, so a file its owner can edit chooses that."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    args = _args(tmp_path, dry_run=dry_run)
    _write_old_dropin(args, 31337)
    dropin = _dropin(args)
    monkeypatch.setattr(
        deploy, "unowned_by",
        lambda root, uid=0: [deploy._unowned(root, deploy.UNOWNED_FOREIGN_UID,
                                             "owned by uid 1000, not root")]
        if root == dropin else [])
    err = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(err):
        assert deploy.system_execute(args) == 6
    assert "journal drop-in" in err.getvalue() and "uid 1000" in err.getvalue()
    assert not any(c[:2] == ["systemctl", "disable"] for c in calls)


def test_uninstall_removes_the_dropin_and_revokes_its_gids(
        tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    prefix = str(tmp_path / "prefix")
    pass_uninstall_checks(monkeypatch, prefix)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    root, _machine = _journal_tree(tmp_path)
    args = _args(tmp_path, prefix=prefix)
    _write_old_dropin(args, 31337)
    with contextlib.redirect_stdout(io.StringIO()):
        deploy.system_uninstall(args)
    assert ["rm", "-f", _dropin(args)] in calls
    assert deploy.journal_revoke_command({31337}, root) in calls


@needs_acl
def test_the_revoke_takes_back_what_the_old_dropin_granted(tmp_path):
    """End to end on a tree this user owns: the entries the old drop-in
    made, access and default, are gone after the command the deploy runs.
    Runs unprivileged: an owner may set ACLs on their own files."""
    root, machine_dir = _journal_tree(tmp_path)
    gid = os.getgid()
    _setfacl("-m", "g:%d:r-x,d:g:%d:r-x" % (gid, gid), root, machine_dir)
    for name in os.listdir(machine_dir):
        _setfacl("-m", "g:%d:r--" % gid, os.path.join(machine_dir, name))
    subprocess.run(deploy.journal_revoke_command({gid}, root), check=True)
    listing = subprocess.run(["getfacl", "-R", "-p", "-n", root],
                             capture_output=True, text=True).stdout
    assert "group:%d:" % gid not in listing, listing


def test_the_copy_units_share_nothing_with_the_reapers():
    """ADR-0044: no ordering or dependency on walk-blocker.service, so a
    stalled journal never delays a poll; and the copy runs bounded, from the
    prefix, with the compiled journalctl."""
    service, timer = deploy.render_copy_units("/p", "/s")
    for word in ("After=", "Before=", "Wants=", "Requires=", "BindsTo=",
                 "PartOf="):
        assert not any(l.startswith(word) for l in service.splitlines()), word
    assert deploy.SERVICE_UNIT not in [l.split("=", 1)[-1]
                                       for l in service.splitlines()]
    start = [l for l in service.splitlines() if l.startswith("ExecStart=")]
    assert start == [
        "ExecStart=%s --kill-after=%d %d %s /p/journal_copy.py --spool /s "
        "--journalctl %s --timeout %d" % (
            deploy.TRUSTED_TIMEOUT, deploy.JOURNAL_COPY_KILL_AFTER_S,
            deploy.JOURNAL_COPY_TIMEOUT_S + deploy.JOURNAL_COPY_WRITE_S,
            deploy.TRUSTED_PYTHON3, deploy.TRUSTED_JOURNALCTL,
            deploy.JOURNAL_COPY_TIMEOUT_S)]
    assert "OnCalendar=%s" % deploy.JOURNAL_COPY_SLOT in timer.splitlines()
    assert deploy.JOURNAL_COPY_SLOT != deploy.TIMER_SLOT
    budget = int(next(l for l in service.splitlines()
                      if l.startswith("TimeoutStartSec=")).split("=")[1])
    assert budget > deploy.JOURNAL_COPY_TIMEOUT_S + \
        deploy.JOURNAL_COPY_WRITE_S + deploy.JOURNAL_COPY_KILL_AFTER_S, \
        "systemd never cuts the copy off before its own timeout does"


def test_an_install_writes_and_arms_the_copys_pair(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    args = _args(tmp_path)
    with contextlib.redirect_stdout(io.StringIO()):
        assert deploy.system_execute(args) == 0
    service, timer = deploy.render_copy_units(args.prefix, args.spool_dir)
    with open(os.path.join(args.unit_dir, deploy.COPY_SERVICE_UNIT)) as fh:
        assert fh.read() == service
    with open(os.path.join(args.unit_dir, deploy.COPY_TIMER_UNIT)) as fh:
        assert fh.read() == timer
    reaper_at = calls.index(["systemctl", "enable", "--now", deploy.TIMER_UNIT])
    copy_at = calls.index(["systemctl", "enable", "--now",
                           deploy.COPY_TIMER_UNIT])
    assert copy_at > reaper_at, "Layer 2 is armed first"
    disarm = calls.index(["systemctl", "disable", "--now",
                          deploy.COPY_TIMER_UNIT])
    first_copy = calls.index(["install", "-d", "-m", "0700", args.prefix])
    assert disarm < first_copy, "the copy is disarmed before its code is replaced"
    target = os.path.join(args.prefix, "journal_copy.py")
    assert any(c[:3] == ["install", "-m", "0644"] and c[-1] == target
               for c in calls), "journal_copy.py is installed beside reaper.py"


def test_a_live_copy_timer_stops_the_install(tmp_path, monkeypatch):
    """It runs journal_copy.py from the prefix as root, so the payload is
    not replaced underneath it."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(
        calls, enabled_units=(deploy.COPY_TIMER_UNIT,)))
    args = _args(tmp_path)
    err = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(err):
        assert deploy.system_execute(args) == 7
    assert deploy.COPY_TIMER_UNIT in err.getvalue()
    assert ["install", "-d", "-m", "0700", args.prefix] not in calls


def _failing_setfacl(calls, only_root=None):
    """setfacl fails; with only_root, only the revoke under that root does,
    and every other setfacl is recorded and succeeds."""
    inner = recording_run(calls)

    def fake(cmd, check=True, capture=True, dry_run=False, env=None):
        if cmd[0] == "setfacl" and only_root not in (None, cmd[-1]):
            return inner(cmd, check=check, capture=capture, dry_run=dry_run,
                         env=env)
        if cmd[0] == "setfacl":
            calls.append(cmd)
            if check:
                raise SystemExit(1)
            return subprocess.CompletedProcess(cmd, 1, "", "denied")
        return inner(cmd, check=check, capture=capture, dry_run=dry_run,
                     env=env)
    return fake


def test_a_failed_revoke_on_install_leaves_the_dropin_to_retry(
        tmp_path, monkeypatch):
    """R1.3: the drop-in is the only record of the granted gids. Removed
    before a revoke that then failed, the next install would find nothing
    to revoke and the grant would stay. Mutation: remove it first."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", _failing_setfacl(calls))
    _journal_tree(tmp_path)
    args = _args(tmp_path)
    _write_old_dropin(args, 31337)
    with contextlib.redirect_stdout(io.StringIO()), \
            pytest.raises(SystemExit) as exc:
        deploy.system_execute(args)
    assert exc.value.code != 0
    assert any(c[0] == "setfacl" for c in calls)
    assert ["rm", "-f", _dropin(args)] not in calls
    assert deploy.dropin_gids(_dropin(args)) == {31337}


def test_a_failed_revoke_on_uninstall_leaves_the_dropin_and_exits_8(
        tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    prefix = str(tmp_path / "prefix")
    pass_uninstall_checks(monkeypatch, prefix)
    calls = []
    monkeypatch.setattr(deploy, "run", _failing_setfacl(calls))
    _journal_tree(tmp_path)
    args = _args(tmp_path, prefix=prefix)
    _write_old_dropin(args, 31337)
    err = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(err):
        assert deploy.system_uninstall(args) == 8
    assert ["rm", "-f", _dropin(args)] not in calls
    assert os.path.exists(_dropin(args))
    assert "could not revoke the journal ACL" in err.getvalue()


def _two_journal_roots(tmp_path, monkeypatch):
    """Two roots, as JOURNAL_ROOTS has on a node: a removal of the drop-in
    after the first root's revoke shows only when the second one fails."""
    first, _ = _journal_tree(tmp_path)
    second = tmp_path / "journal-volatile"
    second.mkdir()
    monkeypatch.setattr(deploy, "JOURNAL_ROOTS", (first, str(second)))
    return first, str(second)


def test_a_failed_second_revoke_on_install_leaves_the_dropin(
        tmp_path, monkeypatch):
    """Mutation: remove the drop-in inside the root loop."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    first, second = _two_journal_roots(tmp_path, monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", _failing_setfacl(calls, second))
    args = _args(tmp_path)
    _write_old_dropin(args, 31337)
    with contextlib.redirect_stdout(io.StringIO()), \
            pytest.raises(SystemExit) as exc:
        deploy.system_execute(args)
    assert exc.value.code != 0
    assert [c[-1] for c in calls if c[0] == "setfacl"] == [first, second]
    assert ["rm", "-f", _dropin(args)] not in calls
    assert deploy.dropin_gids(_dropin(args)) == {31337}


def test_a_failed_second_revoke_on_uninstall_leaves_the_dropin(
        tmp_path, monkeypatch):
    """Mutation: remove the drop-in inside the root loop."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    prefix = str(tmp_path / "prefix")
    pass_uninstall_checks(monkeypatch, prefix)
    first, second = _two_journal_roots(tmp_path, monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", _failing_setfacl(calls, second))
    args = _args(tmp_path, prefix=prefix)
    _write_old_dropin(args, 31337)
    with contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(io.StringIO()):
        assert deploy.system_uninstall(args) == 8
    assert [c[-1] for c in calls if c[0] == "setfacl"] == [first, second]
    assert ["rm", "-f", _dropin(args)] not in calls
    assert os.path.exists(_dropin(args))


def test_a_live_copy_service_stops_the_install(tmp_path, monkeypatch):
    """R1.4: the copy's service runs journal_copy.py out of the prefix as
    root, so one still activating keeps the payload where it is. Mutation:
    drop COPY_SERVICE_UNIT from the units-down check."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    inner = recording_run(calls)

    def activating(cmd, **kw):
        if cmd == ["systemctl", "is-active", deploy.COPY_SERVICE_UNIT]:
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 3, "activating\n", "")
        return inner(cmd, **kw)

    monkeypatch.setattr(deploy, "run", activating)
    args = _args(tmp_path)
    err = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(err):
        assert deploy.system_execute(args) == 7
    assert deploy.COPY_SERVICE_UNIT in err.getvalue()
    assert ["install", "-d", "-m", "0700", args.prefix] not in calls


def test_a_copy_timer_that_will_not_arm_is_ranked_not_raised(
        tmp_path, monkeypatch):
    """Layer 2 is already armed; the revoke still runs; the copy's command
    status is the exit."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    inner = recording_run(calls)

    def failing(cmd, **kw):
        if cmd == ["systemctl", "enable", "--now", deploy.COPY_TIMER_UNIT]:
            raise SystemExit(5)
        return inner(cmd, **kw)

    monkeypatch.setattr(deploy, "run", failing)
    journal = []
    monkeypatch.setattr(deploy, "journal_step",
                        lambda args, env=None: journal.append(args) or 0)
    err = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(err):
        assert deploy.system_execute(_args(tmp_path)) == 5
    assert len(journal) == 1, "the revoke was skipped"
    assert "Layer 2 is running" in err.getvalue()


def test_uninstall_takes_down_and_removes_the_copys_pair(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    prefix = str(tmp_path / "prefix")
    pass_uninstall_checks(monkeypatch, prefix)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    args = _args(tmp_path, prefix=prefix)
    with contextlib.redirect_stdout(io.StringIO()):
        deploy.system_uninstall(args)
    assert ["systemctl", "disable", "--now", deploy.COPY_TIMER_UNIT] in calls
    assert ["systemctl", "stop", deploy.COPY_SERVICE_UNIT] in calls
    for name in (deploy.COPY_SERVICE_UNIT, deploy.COPY_TIMER_UNIT):
        assert ["rm", "-f", os.path.join(args.unit_dir, name)] in calls
    helper_at = next(i for i, c in enumerate(calls) if c[-1] == "--uninstall")
    assert calls.index(["systemctl", "stop", deploy.COPY_SERVICE_UNIT]) \
        < helper_at


def test_verify_reports_each_unit_beside_its_rendering(tmp_path):
    args = _args(tmp_path)
    os.makedirs(args.unit_dir)
    units = dict(deploy.all_units(args.prefix, args.spool_dir))
    with open(os.path.join(args.unit_dir, deploy.SERVICE_UNIT), "w") as fh:
        fh.write(units[deploy.SERVICE_UNIT])
    with open(os.path.join(args.unit_dir, deploy.COPY_TIMER_UNIT), "w") as fh:
        fh.write(units[deploy.COPY_TIMER_UNIT] + "# edited\n")
    lines = dict(line.rsplit(": ", 1) for line in
                 deploy.unit_lines(args.prefix, args.spool_dir, args.unit_dir))
    path = lambda name: os.path.join(args.unit_dir, name)
    assert lines[path(deploy.SERVICE_UNIT)] == "as this build renders it"
    assert lines[path(deploy.TIMER_UNIT)] == "ABSENT"
    assert lines[path(deploy.COPY_SERVICE_UNIT)] == "ABSENT"
    assert lines[path(deploy.COPY_TIMER_UNIT)] == \
        "DIFFERS from what this build renders"


def test_the_copys_spool_names_agree_with_journal_copy_py():
    with open(os.path.join(ROOT, "node", "journal_copy.py")) as fh:
        text = fh.read()
    assert '\nCOPY_NAME = "%s"\n' % deploy.LAYER1_COPY_NAME in text
    assert '\nSTATE_NAME = "%s"\n' % deploy.LAYER1_COPY_STATE_NAME in text
    for name in (deploy.LAYER1_COPY_NAME, deploy.LAYER1_COPY_NAME + ".1",
                 deploy.LAYER1_COPY_STATE_NAME,
                 deploy.LAYER1_COPY_STATE_NAME + ".tmp"):
        assert name in deploy.INSTALLER_OWNED_SPOOL_NAMES, name


# --------------------------------------------------------------------------
# who else reads the spool: reported, never stripped (#80, ADR-0025)
# --------------------------------------------------------------------------

def _acl_spool(tmp_path):
    spool = str(tmp_path / "spool")
    os.mkdir(spool)
    os.chmod(spool, 0o2750)
    return spool


def test_a_named_reader_on_the_spool_is_reported_in_access_and_default(
        tmp_path):
    """The deployed-node shape: a named user inherited from the parent's
    default ACL, as both an access and a default entry. The spool group's
    own named entry is not an extra reader. Mutation: drop the _ACL_USER
    branch and the grant list is empty."""
    spool = _acl_spool(tmp_path)
    me, gid = os.getuid(), os.getgid()
    _acl_or_skip("-m", "u:%d:r-x,g:%d:r-x" % (me, gid), spool)
    _acl_or_skip("-d", "-m", "u:%d:r-x" % me, spool)
    grants, unread, _conditional = deploy.spool_read_grants(spool, gid)
    assert unread == []
    assert sorted(grants) == [(spool, "access", "user", me),
                              (spool, "default", "user", me)], grants


def test_a_named_entry_the_mask_holds_to_nothing_is_not_a_reader(tmp_path):
    """An access entry counts after the mask, which is what the kernel
    grants. Mutation: skip the `bits &= mask` and this reports a reader who
    cannot read."""
    spool = _acl_spool(tmp_path)
    _acl_or_skip("-n", "-m", "u:%d:r-x,m::---" % os.getuid(), spool)
    grants, _unread, _conditional = deploy.spool_read_grants(
        spool, os.getgid())
    assert grants == [], grants


def test_a_named_reader_on_the_trail_file_is_reported(tmp_path):
    spool = _acl_spool(tmp_path)
    trail = os.path.join(spool, "reaper-audit.jsonl")
    with open(trail, "w") as fh:
        fh.write("{}\n")
    os.chmod(trail, 0o640)
    _acl_or_skip("-m", "u:%d:r--" % os.getuid(), trail)
    grants, _unread, _conditional = deploy.spool_read_grants(
        spool, os.getgid())
    assert (trail, "access", "user", os.getuid()) in grants, grants
    lines = deploy.spool_read_grant_lines(spool, os.getgid())
    assert len(lines) == 1 and "1 file(s) in it" in lines[0], lines


# Ids nobody on a test host holds: setfacl takes a number as it stands, and
# the principal must be neither the owner of the spool nor its group.
OTHER_UID = 4242424
OTHER_GID = 4242425


def _trail(spool):
    trail = os.path.join(spool, "reaper-audit.jsonl")
    with open(trail, "w") as fh:
        fh.write("{}\n")
    os.chmod(trail, 0o640)
    return trail


def test_a_file_entry_without_search_on_the_spool_is_said_with_its_condition(
        tmp_path):
    """Issue #143: a named read entry on the trail, and none on the spool.
    The spool has no `other` search bit, so the account reads the file only
    if a group it is in can search the spool -- which this cannot know
    without resolving membership. Not a plain grant, and not nothing either.
    Mutation: drop the _spool_search() call and it is reported as a reader."""
    spool = _acl_spool(tmp_path)
    trail = _trail(spool)
    latch = os.path.join(spool, "reaper-state.json")
    with open(latch, "w") as fh:
        fh.write("{}\n")
    _acl_or_skip("-m", "u:%d:r--" % OTHER_UID, trail)
    _acl_or_skip("-m", "u:%d:r--" % OTHER_UID, latch)
    grants, unread, conditional = deploy.spool_read_grants(spool, os.getgid())
    assert (grants, unread) == ([], []), (grants, unread)
    assert sorted(conditional) == sorted(
        (path, "user", OTHER_UID, deploy.IF_A_GROUP_SEARCHES)
        for path in (trail, latch)), conditional
    lines = deploy.spool_read_grant_lines(spool, os.getgid())
    assert lines == ["user uid %d can read 2 file(s) in the spool only if a "
                     "group it is in can search the spool" % OTHER_UID], lines


def test_a_file_entry_with_search_on_the_spool_is_a_reader(tmp_path):
    """The same entry, with a named search entry on the spool for the same
    account: the kernel lets it through, so the report names it plainly."""
    spool = _acl_spool(tmp_path)
    trail = _trail(spool)
    _acl_or_skip("-m", "u:%d:--x" % OTHER_UID, spool)
    _acl_or_skip("-m", "u:%d:r--" % OTHER_UID, trail)
    grants, _unread, conditional = deploy.spool_read_grants(spool, os.getgid())
    assert grants == [(trail, "access", "user", OTHER_UID)], grants
    assert conditional == [], conditional
    lines = deploy.spool_read_grant_lines(spool, os.getgid())
    assert lines == ["user uid %d can read 1 file(s) in it" % OTHER_UID], lines


@pytest.mark.parametrize("spool_acl, mode", [
    ("u:%d:r--" % OTHER_UID, 0o2750),  # a named user entry decides outright
    (None, 0o2700),                    # nobody but the owner searches
])
def test_a_file_entry_that_cannot_reach_its_file_is_no_reader(
        tmp_path, spool_acl, mode):
    """A named user entry on the spool without search denies that account
    whatever its groups; a spool nobody else can search denies everyone. In
    both, the file entry reads nothing and the report leaves it out.
    Mutation: return a condition for every case and it is said instead."""
    spool = _acl_spool(tmp_path)
    trail = _trail(spool)
    os.chmod(spool, mode)
    if spool_acl:
        _acl_or_skip("-m", spool_acl, spool)
    _acl_or_skip("-m", "u:%d:r--" % OTHER_UID, trail)
    grants, unread, conditional = deploy.spool_read_grants(spool, os.getgid())
    assert unread == [] and conditional == [], (unread, conditional)
    # The spool's own read entry is a grant on the spool, as before.
    assert [g for g in grants if g[0] == trail] == [], grants


@pytest.mark.parametrize("spool_acl, mode, expect", [
    ("g:%d:r-x" % OTHER_GID, 0o2750, "grant"),
    ("g:%d:r--" % OTHER_GID, 0o2750, "conditional"),  # via the owning group
    ("g:%d:r--" % OTHER_GID, 0o2700, "none"),
    (None, 0o2751, "grant"),        # owning group and `other` both search
    (None, 0o2701, "conditional"),  # `other` only: a member of the owning
                                    # group is denied
])
def test_a_named_group_on_a_file_counts_by_the_spools_search(
        tmp_path, spool_acl, mode, expect):
    """A named group's members reach the file through the group's own entry
    on the spool, or through another entry that membership decides, or not
    at all. Mutation: treat a group entry without search as SEARCH_NO
    whatever else is on the spool and the second case drops out."""
    spool = _acl_spool(tmp_path)
    trail = _trail(spool)
    os.chmod(spool, mode)
    if spool_acl:
        _acl_or_skip("-m", spool_acl, spool)
        if mode == 0o2700:
            _acl_or_skip("-m", "m::r--", spool)
    _acl_or_skip("-m", "g:%d:r--" % OTHER_GID, trail)
    grants, _unread, conditional = deploy.spool_read_grants(spool, os.getgid())
    entry = (trail, "access", "group", OTHER_GID)
    assert (entry in grants) == (expect == "grant"), grants
    assert (((trail, "group", OTHER_GID, deploy.IF_ANOTHER_WAY) in conditional)
            == (expect == "conditional")), conditional
    if expect == "conditional":
        lines = deploy.spool_read_grant_lines(spool, os.getgid())
        assert ("group gid %d can read 1 file(s) in the spool only for a "
                "member that can search the spool another way" % OTHER_GID
                in lines), lines


def test_a_user_that_searches_by_other_is_said_with_that_condition(
        tmp_path):
    """A spool that `other` can search and the owning group cannot: the
    account reads the file unless it is in that group, the reverse of the
    usual condition, and the line says so. Mutation: word every user
    condition as IF_A_GROUP_SEARCHES and the line is wrong."""
    spool = _acl_spool(tmp_path)
    trail = _trail(spool)
    os.chmod(spool, 0o2701)
    _acl_or_skip("-m", "u:%d:r--" % OTHER_UID, trail)
    _grants, _unread, conditional = deploy.spool_read_grants(
        spool, os.getgid())
    assert conditional == [(trail, "user", OTHER_UID,
                            deploy.UNLESS_ONLY_DENYING_GROUPS)], conditional
    lines = deploy.spool_read_grant_lines(spool, os.getgid())
    assert lines == ["user uid %d can read 1 file(s) in the spool unless it "
                     "is in a group named on the spool and in none that can "
                     "search it" % OTHER_UID], lines


def test_a_named_entry_for_the_owning_gid_does_not_hide_its_group_entry(
        tmp_path):
    """`group::r-x` and `group:<owning gid>:---` both match a member of the
    owning group, and either one with search is enough (acl(5)). Mutation:
    let the later entry replace the earlier one and the account is dropped
    as no reader."""
    spool = _acl_spool(tmp_path)
    trail = _trail(spool)
    _acl_or_skip("-m", "g::r-x,g:%d:---,m::r-x" % os.getgid(), spool)
    _acl_or_skip("-m", "u:%d:r--" % OTHER_UID, trail)
    _grants, _unread, conditional = deploy.spool_read_grants(
        spool, os.getgid())
    assert conditional == [(trail, "user", OTHER_UID,
                            deploy.IF_A_GROUP_SEARCHES)], conditional


def test_a_named_group_with_search_is_conditional_beside_a_denied_user(
        tmp_path):
    """The group's own entry searches, but a member with a named user entry
    on the spool that lacks search is decided by that entry first. Mutation:
    answer SEARCH_YES whenever the group's entry searches and it is a plain
    grant."""
    spool = _acl_spool(tmp_path)
    trail = _trail(spool)
    _acl_or_skip("-m", "g:%d:r-x,u:%d:---" % (OTHER_GID, OTHER_UID), spool)
    _acl_or_skip("-m", "g:%d:r--" % OTHER_GID, trail)
    grants, _unread, conditional = deploy.spool_read_grants(
        spool, os.getgid())
    assert [g for g in grants if g[0] == trail] == [], grants
    assert conditional == [(trail, "group", OTHER_GID,
                            deploy.BUT_A_DENIED_MEMBER)], conditional
    lines = deploy.spool_read_grant_lines(spool, os.getgid())
    assert ("group gid %d can read 1 file(s) in the spool for every member "
            "but one whose own entry on the spool denies it search"
            % OTHER_GID) in lines, lines


def test_an_unread_spool_acl_leaves_a_file_entry_a_grant(
        tmp_path, monkeypatch):
    """Nothing can say the account cannot search a spool whose ACL went
    unread, so its file entry is a grant, beside the unread line. Mutation:
    answer SEARCH_NO when the spool's ACL is unread and the entry drops."""
    spool = _acl_spool(tmp_path)
    trail = _trail(spool)
    _acl_or_skip("-m", "u:%d:r--" % OTHER_UID, trail)
    real = os.getxattr

    def odd(path, name, follow_symlinks=True):
        if path == spool:
            return b"\x02\x00\x00\x00\x01"
        return real(path, name, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(deploy.os, "getxattr", odd)
    grants, unread, conditional = deploy.spool_read_grants(spool, os.getgid())
    assert [u[0] for u in unread] == [spool], unread
    assert grants == [(trail, "access", "user", OTHER_UID)], grants
    assert conditional == [], conditional


_SPOOL_GID = 100
_OTHER_GROUP = 200


@pytest.mark.parametrize("mode, entries, mask, kind, ident, expect", [
    # The mask caps a named user's search.
    (0o2750, [(0x02, 5, OTHER_UID)], 4, "user", OTHER_UID, "no"),
    (0o2750, [(0x02, 5, OTHER_UID)], 5, "user", OTHER_UID, "yes"),
    # root searches whatever the bits say.
    (0o2600, [], None, "user", 0, "yes"),
    # One group-class entry searching is not all of them.
    (0o2751, [(0x04, 5, None), (0x08, 0, _OTHER_GROUP)], None,
     "user", OTHER_UID, "UNLESS_ONLY_DENYING_GROUPS"),
    # A group with no entry reaches by `other`, but a member that is a
    # named user denied search does not.
    (0o2751, [(0x04, 5, None), (0x02, 0, OTHER_UID)], None,
     "group", OTHER_GID, "IF_ANOTHER_WAY"),
    # A group whose own entry denies can still have a member that searches
    # by its named user entry.
    (0o2700, [(0x04, 0, None), (0x08, 0, OTHER_GID), (0x02, 1, OTHER_UID)],
     None, "group", OTHER_GID, "IF_ANOTHER_WAY"),
])
def test_spool_search_rules_the_acl_tests_do_not_reach(
        mode, entries, mask, kind, ident, expect):
    """Shapes a test spool cannot take as an ordinary user (a root-owned
    spool, a mode root alone could read) or that pin one rule each:
    the mask, root, all() over the group class, and named users counted
    beside a group. Mutation: drop any one of those and its row fails."""
    info = types.SimpleNamespace(st_mode=0o040000 | mode, st_uid=1,
                                 st_gid=_SPOOL_GID)
    got = ([(tag, bits, _SPOOL_GID if tag == 0x04 else ident_)
            for tag, bits, ident_ in entries], mask)
    answer = deploy._spool_search(info, got, kind, ident)
    assert answer == getattr(deploy, expect, expect), answer


def test_the_inherited_route_is_reported_as_before(tmp_path):
    """The usual shape: a parent's default ACL lands on the spool and on the
    trail alike, so the account that reads the trail can search the spool
    too, and both are grants. The fix for issue #143 must not move this."""
    parent = tmp_path / "parent"
    parent.mkdir()
    _acl_or_skip("-d", "-m", "u:%d:r-x" % OTHER_UID, str(parent))
    spool = str(parent / "spool")
    os.mkdir(spool)
    os.chmod(spool, 0o2750)
    trail = _trail(spool)
    grants, unread, conditional = deploy.spool_read_grants(spool, os.getgid())
    assert unread == [] and conditional == [], (unread, conditional)
    assert (spool, "access", "user", OTHER_UID) in grants, grants
    assert (spool, "default", "user", OTHER_UID) in grants, grants
    assert (trail, "access", "user", OTHER_UID) in grants, grants


def test_an_acl_the_report_cannot_parse_is_named_not_skipped(
        tmp_path, monkeypatch):
    """Unread is not the same as no grant, so it gets its own line."""
    spool = _acl_spool(tmp_path)
    real = os.getxattr

    def odd(path, name, follow_symlinks=True):
        if path == spool:
            return b"\x02\x00\x00\x00\x01"
        return real(path, name, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(deploy.os, "getxattr", odd)
    lines = deploy.spool_read_grant_lines(spool, os.getgid())
    assert lines and lines[0].startswith("could not read the ACL on %s" % spool)


def test_verify_reports_extra_readers_without_changing_its_exit(
        installed, tmp_path):
    spool = _acl_spool(tmp_path)
    clean_code, clean_out = _verify(installed, spool=spool)
    assert "no named ACL entry grants read" in clean_out
    _acl_or_skip("-m", "u:%d:r-x" % os.getuid(), spool)
    code, out = _verify(installed, spool=spool)
    assert code == clean_code
    assert "can read the spool (access ACL)" in out, out


def test_the_dry_run_prints_the_grant_report_or_says_there_is_none(
        tmp_path, monkeypatch):
    """The preview is one of the three places the report lives. Mutation:
    delete the loop over `grant_lines` and neither sentence appears."""
    monkeypatch.setattr(deploy, "spool_read_grant_lines", lambda s, g: [])
    assert ("no named ACL entry grants read beyond the group"
            in _preview(tmp_path, monkeypatch))
    monkeypatch.setattr(deploy, "spool_read_grant_lines",
                        lambda s, g: ["user audrey can read the spool (access ACL)"])
    text = _preview(tmp_path, monkeypatch)
    assert "user audrey can read the spool (access ACL)" in text
    assert "no named ACL entry grants read" not in text


def test_the_post_install_message_lists_extra_readers_and_is_silent_otherwise(
        tmp_path, monkeypatch, capsys):
    """The closing text names the extra readers, and says nothing about ACLs
    when there are none. Mutation: guard the block with `if False` and the
    named reader never reaches the operator."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))
    monkeypatch.setattr(deploy, "spool_read_grant_lines", lambda s, g: [])
    assert deploy.system_execute(_args(tmp_path)) == 0
    assert "named ACL entries" not in capsys.readouterr().out
    monkeypatch.setattr(deploy, "spool_read_grant_lines",
                        lambda s, g: ["user audrey can read the spool (access ACL)"])
    assert deploy.system_execute(_args(tmp_path)) == 0
    out = capsys.readouterr().out
    assert "through named ACL entries this install leaves alone" in out
    assert "user audrey can read the spool (access ACL)" in out



# --------------------------------------------------------------------------
# the agent hook's managed-settings drop-in (ADR-0036)
# --------------------------------------------------------------------------

def _agent_dropin(args):
    return args.managed_settings


def _agent_hook(monkeypatch, on=True):
    monkeypatch.setattr(deploy, "AGENT_HOOK_ENABLED", on)


def test_the_agent_dropin_enables_the_installed_plugin_and_the_path_rg():
    """The three settings keys, and the plugin key the build's manifests
    name: the marketplace is agent/ under the prefix, as a `directory`."""
    from walk_blocker.render import agent as render_agent
    data = json.loads(deploy.render_agent_dropin("/opt/x/wb"))
    assert data == {
        "extraKnownMarketplaces": {"walk-blocker": {"source": {
            "source": "directory", "path": "/opt/x/wb/agent"}}},
        "enabledPlugins": {"walk-blocker@walk-blocker": True},
        "env": {"USE_BUILTIN_RIPGREP": "0"},
    }
    assert deploy.AGENT_PLUGIN_KEY == render_agent.plugin_key()
    assert deploy.AGENT_MARKETPLACE == render_agent.MARKETPLACE_NAME
    assert deploy.AGENT_DIR == render_agent.AGENT_DIR


def test_an_install_with_the_hook_on_writes_the_dropin_after_the_timer(
        tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    _agent_hook(monkeypatch)
    order = []
    real_write = deploy.write_unit
    monkeypatch.setattr(deploy, "write_unit", lambda p, t: (
        order.append((p, len(calls))), real_write(p, t)))
    args = _args(tmp_path)
    with contextlib.redirect_stdout(io.StringIO()):
        assert deploy.system_execute(args) == 0
    dropin = _agent_dropin(args)
    assert open(dropin).read() == deploy.render_agent_dropin(args.prefix)
    assert stat.S_IMODE(os.stat(dropin).st_mode) == 0o644
    assert stat.S_IMODE(os.stat(os.path.dirname(dropin)).st_mode) == 0o755
    enable_at = next(i for i, c in enumerate(calls)
                     if c[:3] == ["systemctl", "enable", "--now"])
    written_at = dict(order)[dropin]
    assert written_at > enable_at, "Layer 2 is armed before Layer 1's upkeep"
    # Copied with the rest of the payload, and not taken back afterwards.
    assert ["cp", "-a", "--no-preserve=ownership"] == next(
        c[:3] for c in calls if c[0] == "cp" and c[-1].endswith("/agent"))
    assert not any(c[:2] == ["rm", "-rf"] and c[2].endswith("/agent")
                   for c in calls[enable_at:])


def _hook_off_deploy(tmp_path, monkeypatch):
    """A deployer STAMPED with [agent_hook].enabled false, as a real build
    with the hook off is: its entry lists carry no agent/, so its copy loop
    neither copies nor removes one. Monkeypatching the flag on the suite's
    own module leaves agent/ in those lists, and then the copy loop's own
    `rm -rf` stands in for the removal under test. The autouse fixture's
    moves and the path-trust stubs are applied to it."""
    off = load_stamped_deploy(site_values(**{"agent_hook.enabled": False}),
                              str(tmp_path / "off"))
    assert off.AGENT_HOOK_ENABLED is False
    _point_at_tmp(off, tmp_path, monkeypatch)
    monkeypatch.setattr(off, "_is_root", lambda: True)
    monkeypatch.setattr(off, "unowned_by", lambda root, uid=0: [])
    monkeypatch.setattr(off, "untrusted_prefix_chain",
                        lambda prefix, trusted_uids=(0,), trusted_gids=(): [])
    monkeypatch.setattr(off, "untraversable_for_users", lambda prefix: [])
    monkeypatch.setattr(off, "payload_blockers", lambda root, privileged: ([], []))
    return off


def test_turning_the_hook_off_removes_our_dropin_and_the_plugin(
        tmp_path, monkeypatch):
    off = _hook_off_deploy(tmp_path, monkeypatch)
    calls = []
    monkeypatch.setattr(off, "run", recording_run(calls))
    args = argparse.Namespace(dry_run=False, **off.default_paths())
    os.makedirs(os.path.dirname(_agent_dropin(args)))
    with open(_agent_dropin(args), "w") as fh:
        fh.write(off.render_agent_dropin(args.prefix))
    with contextlib.redirect_stdout(io.StringIO()):
        assert off.system_execute(args) == 0
    assert ["rm", "-f", _agent_dropin(args)] in calls
    agent = os.path.join(args.prefix, "agent")
    assert not any(c[0] == "cp" and c[-1] == agent for c in calls)
    removals = [i for i, c in enumerate(calls) if c == ["rm", "-rf", agent]]
    enable_at = next(i for i, c in enumerate(calls)
                     if c[:3] == ["systemctl", "enable", "--now"])
    assert len(removals) == 1 and removals[0] > enable_at, calls


def _failing_agent_step(failure):
    def agent_step(args, env=None):
        raise failure
    return agent_step


@pytest.mark.parametrize("failure,status", [
    (SystemExit(3), 3), (OSError(errno.EROFS, "Read-only file system"), 1)])
@pytest.mark.parametrize("installer_rc", [0, 4])
def test_a_failed_agent_step_still_runs_the_journal_step(
        tmp_path, monkeypatch, failure, status, installer_rc):
    """The agent step runs after the timer is armed, and a failure in it
    is ranked, not raised: the journal step's revoke still runs, and a
    required hook's failed proof (4) still outranks it."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([], installer_rc=installer_rc))
    monkeypatch.setattr(deploy, "agent_step", _failing_agent_step(failure))
    journal = []
    monkeypatch.setattr(deploy, "journal_step",
                        lambda args, env=None: journal.append(args) or 0)
    err = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(err):
        assert deploy.system_execute(_args(tmp_path)) == (
            4 if installer_rc == 4 else status)
    assert len(journal) == 1, "the journal step was skipped"
    assert "the agent hook is not installed as configured" in err.getvalue()


def test_a_failed_agent_step_outranks_a_failed_journal_step(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))
    monkeypatch.setattr(deploy, "agent_step", _failing_agent_step(SystemExit(3)))

    def journal_step(args, env=None):
        raise SystemExit(9)
    monkeypatch.setattr(deploy, "journal_step", journal_step)
    with contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(io.StringIO()):
        assert deploy.system_execute(_args(tmp_path)) == 3


def test_with_the_hook_off_the_dropin_goes_before_the_plugin(tmp_path, monkeypatch):
    """A drop-in is never left naming a plugin directory that is gone."""
    off = _hook_off_deploy(tmp_path, monkeypatch)
    calls = []
    monkeypatch.setattr(off, "run", recording_run(calls))
    args = argparse.Namespace(dry_run=False, **off.default_paths())
    os.makedirs(os.path.dirname(_agent_dropin(args)))
    with open(_agent_dropin(args), "w") as fh:
        fh.write(off.render_agent_dropin(args.prefix))
    with contextlib.redirect_stdout(io.StringIO()):
        assert off.system_execute(args) == 0
    assert calls.index(["rm", "-f", _agent_dropin(args)]) \
        < calls.index(["rm", "-rf", os.path.join(args.prefix, "agent")])


def test_with_the_hook_off_a_file_that_is_not_ours_is_left(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    args = _args(tmp_path)
    os.makedirs(os.path.dirname(_agent_dropin(args)))
    with open(_agent_dropin(args), "w") as fh:
        fh.write('{"permissions": {}}\n')
    _agent_hook(monkeypatch, on=False)
    with contextlib.redirect_stdout(io.StringIO()):
        assert deploy.system_execute(args) == 0
    assert not any(_agent_dropin(args) in c for c in calls)
    assert open(_agent_dropin(args)).read() == '{"permissions": {}}\n'


@pytest.mark.parametrize("dry_run", [False, True])
def test_with_the_hook_on_a_file_that_is_not_ours_is_refused(
        tmp_path, monkeypatch, dry_run):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    _agent_hook(monkeypatch)
    args = _args(tmp_path, dry_run=dry_run)
    os.makedirs(os.path.dirname(_agent_dropin(args)))
    with open(_agent_dropin(args), "w") as fh:
        fh.write('{"permissions": {}}\n')
    err = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(err):
        assert deploy.system_execute(args) == 6
    assert "not a drop-in walk-blocker wrote" in err.getvalue()
    assert not any(c[:2] == ["systemctl", "disable"] for c in calls)


def _no_rg(tmp_path, monkeypatch, shape=None):
    """A tool search path whose one directory holds no usable `rg`: none at
    all, a directory of that name, or a file without an execute bit."""
    toolbin = tmp_path / "toolbin-without-rg"
    toolbin.mkdir()
    if shape == "directory":
        (toolbin / "rg").mkdir()
    elif shape == "not-executable":
        (toolbin / "rg").write_text("#!/bin/sh\n")
        (toolbin / "rg").chmod(0o644)
    monkeypatch.setattr(deploy, "TOOL_SEARCH_PATH", str(toolbin))


@pytest.mark.parametrize("shape", [None, "directory", "not-executable"])
@pytest.mark.parametrize("dry_run", [False, True])
def test_with_the_hook_on_an_install_without_rg_is_refused(
        tmp_path, monkeypatch, dry_run, shape):
    """The drop-in sends every user's Grep and Glob to the `rg` on PATH, and
    install.sh links one only where it resolves in the tool search path:
    without it those tools would find nothing, so the install refuses."""
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    _agent_hook(monkeypatch)
    _no_rg(tmp_path, monkeypatch, shape)
    args = _args(tmp_path, dry_run=dry_run)
    err = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(err):
        assert deploy.system_execute(args) == 6
    assert ("refusing [agent_hook].enabled: rg does not resolve in "
            "[install].tool_search_path") in err.getvalue()
    assert not any(c[:2] == ["systemctl", "disable"] for c in calls)
    assert not os.path.exists(_agent_dropin(args))


def test_the_shims_own_bin_is_not_an_rg(tmp_path, monkeypatch):
    """A link install.sh left in `<prefix>/bin` is the shim, not a tool, and
    install.sh skips that directory when it looks; so does the check."""
    args = _args(tmp_path)
    shim_bin = os.path.join(args.prefix, "bin")
    os.makedirs(shim_bin)
    with open(os.path.join(shim_bin, "rg"), "w") as fh:
        fh.write("#!/bin/sh\n")
    os.chmod(os.path.join(shim_bin, "rg"), 0o755)
    monkeypatch.setattr(deploy, "TOOL_SEARCH_PATH", shim_bin)
    assert deploy.agent_rg_on_tool_path(args.prefix) == (None, None)


def test_with_the_hook_off_rg_is_not_required(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    monkeypatch.setattr(deploy, "run", recording_run([]))
    _agent_hook(monkeypatch, on=False)
    _no_rg(tmp_path, monkeypatch)
    with contextlib.redirect_stdout(io.StringIO()):
        assert deploy.system_execute(_args(tmp_path)) == 0


@pytest.mark.parametrize("on", [True, False])
@pytest.mark.parametrize("dry_run", [False, True])
def test_a_symlinked_agent_dropin_is_refused_before_anything_runs(
        tmp_path, monkeypatch, dry_run, on):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    _agent_hook(monkeypatch, on=on)
    args = _args(tmp_path, dry_run=dry_run)
    os.makedirs(os.path.dirname(_agent_dropin(args)))
    target = tmp_path / "elsewhere.json"
    target.write_text("{}\n")
    os.symlink(str(target), _agent_dropin(args))
    err = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(err):
        assert deploy.system_execute(args) == 6
    assert "managed-settings drop-in" in err.getvalue()
    assert "is a symlink" in err.getvalue()
    assert not any(c[:2] == ["systemctl", "disable"] for c in calls)
    assert target.read_text() == "{}\n"


def test_an_agent_dropin_someone_else_owns_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    args = _args(tmp_path)
    dropin = _agent_dropin(args)
    os.makedirs(os.path.dirname(dropin))
    with open(dropin, "w") as fh:
        fh.write(deploy.render_agent_dropin(args.prefix))
    monkeypatch.setattr(
        deploy, "unowned_by",
        lambda root, uid=0: [deploy._unowned(root, deploy.UNOWNED_FOREIGN_UID,
                                             "owned by uid 1000, not root")]
        if root == dropin else [])
    err = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), \
            contextlib.redirect_stderr(err):
        assert deploy.system_execute(args) == 6
    assert "owned by uid 1000" in err.getvalue()
    assert calls == []


@pytest.mark.parametrize("on", [True, False])
def test_the_dry_run_predicts_the_agent_dropin(tmp_path, monkeypatch, on):
    pass_prefix_checks(monkeypatch)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    _agent_hook(monkeypatch, on=on)
    args = _args(tmp_path, dry_run=True)
    if not on:
        os.makedirs(os.path.dirname(_agent_dropin(args)))
        with open(_agent_dropin(args), "w") as fh:
            fh.write(deploy.render_agent_dropin(args.prefix))
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        assert deploy.system_execute(args) == 0
    text = out.getvalue()
    if on:
        assert not os.path.exists(os.path.dirname(_agent_dropin(args)))
        assert "would write: %s" % _agent_dropin(args) in text
        assert '"USE_BUILTIN_RIPGREP": "0"' in text
    else:
        assert "agent hook is NOT installed" in text
        assert ["rm", "-f", _agent_dropin(args)] in calls
        assert os.path.exists(_agent_dropin(args)), "a dry run removes nothing"


@pytest.mark.parametrize("on", [True, False])
def test_uninstall_removes_our_agent_dropin_whatever_the_flag(
        tmp_path, monkeypatch, on):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    prefix = str(tmp_path / "prefix")
    pass_uninstall_checks(monkeypatch, prefix)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    _agent_hook(monkeypatch, on=on)
    args = _args(tmp_path, prefix=prefix)
    os.makedirs(os.path.dirname(_agent_dropin(args)))
    with open(_agent_dropin(args), "w") as fh:
        fh.write(deploy.render_agent_dropin(prefix))
    with contextlib.redirect_stdout(io.StringIO()):
        deploy.system_uninstall(args)
    assert ["rm", "-f", _agent_dropin(args)] in calls


def test_uninstall_leaves_a_file_that_is_not_ours(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    prefix = str(tmp_path / "prefix")
    pass_uninstall_checks(monkeypatch, prefix)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    args = _args(tmp_path, prefix=prefix)
    os.makedirs(os.path.dirname(_agent_dropin(args)))
    with open(_agent_dropin(args), "w") as fh:
        fh.write("{}\n")
    with contextlib.redirect_stdout(io.StringIO()):
        deploy.system_uninstall(args)
    assert not any(_agent_dropin(args) in c for c in calls)


def test_uninstall_refuses_a_symlinked_agent_dropin(tmp_path, monkeypatch):
    monkeypatch.setattr(deploy, "_is_root", lambda: True)
    prefix = str(tmp_path / "prefix")
    pass_uninstall_checks(monkeypatch, prefix)
    calls = []
    monkeypatch.setattr(deploy, "run", recording_run(calls))
    args = _args(tmp_path, prefix=prefix)
    os.makedirs(os.path.dirname(_agent_dropin(args)))
    os.symlink(str(tmp_path / "elsewhere.json"), _agent_dropin(args))
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        assert deploy.system_uninstall(args) == 6
    assert "managed-settings drop-in" in err.getvalue()
    assert calls == []


def test_a_build_with_the_hook_off_installs_no_plugin(tmp_path):
    """The entry lists are compiled with the flag, so a disabled build
    neither copies nor chowns an agent/ it does not carry."""
    off = load_stamped_deploy(site_values(**{"agent_hook.enabled": False}),
                              str(tmp_path / "off"))
    assert off.AGENT_HOOK_ENABLED is False
    assert "agent" not in off.INSTALLED_ENTRIES
    assert "agent" not in [rel for rel, _d, _m in off.PAYLOAD_SOURCES]
    assert not any(rel.startswith("agent/") for rel, _m in off.PAYLOAD_MEMBER_MODES)
    assert deploy.AGENT_HOOK_ENABLED is True
    assert "agent" in deploy.INSTALLED_ENTRIES
    assert ("agent/hooks/walk_blocker_hook.py", "0755") in deploy.PAYLOAD_MEMBER_MODES
