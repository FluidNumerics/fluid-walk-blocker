"""The shell installer, driven as a STAMPED copy in a sandbox.

install.sh writes real files (hook blocks, an audit log directory, a symlink
farm) at locations that are literals stamped in by the build (ADR-0013), so
every case here stamps a copy whose locations sit under tmp_path -- through
`_install_helpers.stamped_install()`, the one sanctioned way -- and reads back
what was actually written. Root is faked via a stub `id` on PATH, never an
environment override (ADR-0004). No test may reach a real journal: the copy's
audit sink is neutralized in both of its forms.
"""

import json
import os
import re
import shutil
import stat
import subprocess

import pytest

from conftest import ROOT
from walk_blocker import __version__, stamp
from walk_blocker import search_rules as R

import _install_helpers as H
from _install_helpers import (
    BASH_STUB_IGNORES_HOOK, BASH_STUB_SOURCES_HOOK, FIXTURE_MOUNTS,
    FIXTURE_POLICY, INSTALL_SH, Layout, NO_LOGGER, SH, STAT_ROOT_755,
    STOCK_BASHRC, TEST_LOGGER, TOOL_STUB, ZSH_STUB_IGNORES_HOOK,
    populate_bin, relink_with_a_recording_logger, run_install, site_values,
    stage_walk_job, stamped_install, sandbox_env, write_stub,
)

BEGIN = "# >>> walk-blocker >>>"
END = "# <<< walk-blocker <<<"
ORIG = ".walk-blocker.orig"


def stat_stub_uid_for(path_glob, uid_mode):
    """A `stat` stand-in reporting `uid_mode` for paths matching `path_glob`
    and root/0755 for everything else, since a test cannot create a
    root-owned tree."""
    return ('#!/bin/sh\ncase "$3" in\n'
            '  %s) printf "%s\\n" ;;\n'
            '  *) printf "0 755\\n" ;;\n'
            'esac\n' % (path_glob, uid_mode))


# --------------------------------------------------------------------------
# the markers: what the build must stamp
# --------------------------------------------------------------------------

def test_every_marker_is_a_sentinel_in_tree_and_is_stamped_by_the_fixture(tmp_path):
    """The in-tree file carries a sentinel on every marker line, so a copy
    that was never stamped cannot be mistaken for a built one; and the
    fixture's `site_values()` supplies exactly the sources the markers name,
    so a marker added to one and not the other fails here rather than in a
    build nobody ran. `check_text` with every source required is the same
    oracle `walk-blocker build --check` uses."""
    text = open(INSTALL_SH).read()
    markers = stamp.find_markers(text)
    assert markers, "install.sh carries no markers"
    for m in markers:
        assert m.value.startswith("'@@") and m.value.endswith("@@'"), (
            "line %d: %s is %s, not a sentinel" % (m.lineno, m.name, m.value))
    sources = sorted(m.source for m in markers)
    assert "VERSION" in sources
    assert "site.toml:derived.mount_overrides" in sources

    layout = Layout(tmp_path)
    values = site_values(layout)
    stamped = stamp.stamp_text(text, values, "sh")
    assert stamp.check_text(stamped, values, "sh", required=sources) == []
    assert "@@" not in stamped, "a sentinel survived stamping"
    assert set(m.key for m in markers) == set(values), (
        "the fixture supplies a source no marker reads, or misses one")


def test_the_stamped_copy_is_dash_clean(tmp_path):
    """`sh -n` under the node's shell over a stamped copy (ADR-0015)."""
    layout = stamped_install(tmp_path)
    result = subprocess.run([SH, "-n", str(layout.script)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


# --------------------------------------------------------------------------
# the symlink farm
# --------------------------------------------------------------------------

def test_only_tools_that_exist_are_shimmed(tmp_path):
    """A shim named `ag` where ag is absent makes `command -v ag` succeed and
    silently changes how other people's scripts probe for tools."""
    result, layout = run_install(tmp_path, ["--relink"], tools=("find", "grep"))
    assert result.returncode == 0, result.stderr
    linked = layout.shims()
    assert linked == {"find", "grep"}
    for absent in ("fd", "rg", "bfs", "tree"):
        assert absent not in linked


def test_unwrapped_tools_are_never_shimmed_even_when_present(tmp_path):
    """`[shim].unwrapped_tools` (fzf and sk in the fixture site) genuinely
    resolve on the tool path here -- real stub binaries, not an absence --
    and still must not be linked: they are reached through keybindings and
    editor plugins, where a refusal is an invisible no-op."""
    result, layout = run_install(tmp_path, ["--relink"], tools=("find", "grep", "fzf", "sk"))
    assert result.returncode == 0, result.stderr
    assert layout.shims() == {"find", "grep"}


def test_a_tool_that_appears_later_gets_wrapped_on_the_next_reconcile(tmp_path):
    """The reaper's timer reruns --relink, so a tool installed today is
    wrapped today."""
    _r, layout = run_install(tmp_path, ["--relink"], tools=("find",))
    assert layout.shims() == {"find"}
    _r2, layout = run_install(tmp_path, ["--relink"], tools=("find", "rg"), layout=layout)
    assert layout.shims() == {"find", "rg"}


def test_link_farm_uses_the_stamped_tool_path_not_the_callers_PATH(tmp_path):
    """Which tools get wrapped must not depend on who ran the installer.
    `link_farm` walks `[install].tool_search_path`, never the caller's $PATH.

    Two assertions, not one: either half passing alone would still be
    consistent with this reading $PATH after all, just with the stamped path
    layered on top rather than replacing it."""
    tool_dir = tmp_path / "toolpath"
    tool_dir.mkdir()
    # `find`: only on the stamped tool path, absent from the caller's PATH.
    write_stub(tool_dir / "find", TOOL_STUB)
    # `grep`: only on the caller's PATH (the sandbox bin). Must NOT be wrapped.
    result, layout = run_install(
        tmp_path, ["--relink"], tools=("grep",),
        **{"install.tool_search_path": [str(tool_dir)]})
    assert result.returncode == 0, result.stdout + result.stderr
    linked = layout.shims()
    assert "find" in linked, "present on the stamped tool path; must be wrapped"
    assert "grep" not in linked, "present only on the caller's PATH; must not be wrapped"


def test_a_name_dropped_from_the_TABLE_stops_being_shadowed(tmp_path):
    """The link loop walks the table, so a name the TABLE stops carrying is
    never visited at all and its symlink would survive every future
    reconcile -- a shim on every user's PATH under a name the dispatcher no
    longer knows. Driven with a stale link planted by hand."""
    layout = Layout(tmp_path)
    layout.bin.mkdir(parents=True)
    os.symlink("/nonexistent/guard.sh", str(layout.bin / "updatedb"))
    result, layout = run_install(tmp_path, ["--relink"], tools=("find", "grep"), layout=layout)
    assert result.returncode == 0, result.stderr
    assert layout.shims() == {"find", "grep"}
    assert "updatedb" in result.stdout, (
        "removing a shim from every user's PATH is not a silent act")


def test_uninstall_removes_a_shim_for_a_name_no_longer_in_the_table(tmp_path):
    """Same defect on the teardown path, where it also ate the directory:
    `rmdir` fails on a non-empty directory and the uninstall arm sends that
    into `|| true`, so it reported success while leaving both behind."""
    layout = Layout(tmp_path)
    layout.bin.mkdir(parents=True)
    for name in ("find", "updatedb"):
        os.symlink("/nonexistent/guard.sh", str(layout.bin / name))
    result, layout = run_install(tmp_path, ["--uninstall"], tools=("find", "grep"),
                                 layout=layout, fake_uid=0)
    assert result.returncode == 0, result.stderr
    assert not layout.bin.exists(), "the shim directory outlived the uninstall"


def test_a_tool_that_disappears_stops_being_shadowed(tmp_path):
    _r, layout = run_install(tmp_path, ["--relink"], tools=("find", "rg"))
    _r, layout = run_install(tmp_path, ["--relink"], tools=("find",), layout=layout)
    assert "rg" not in os.listdir(str(layout.bin)), (
        "a dangling shim for a removed tool would answer `command -v` for a "
        "binary that is no longer there")


def test_the_alternative_every_refusal_names_is_actually_linked(tmp_path):
    """guard.sh's refusal ends with `walk-job -- <tool> ...`, and nothing on
    the node provides walk-job but this installer. The advertised name is
    read out of the rendered guard.sh rather than written here, so the two
    cannot drift apart: rename the tool in one place and this fails."""
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0)
    assert result.returncode == 0, result.stderr
    guard = (layout.shim_dir / "guard.sh").read_text()
    advice = [line for line in guard.splitlines() if "-- %s ..." in line]
    assert len(advice) == 1, advice
    advertised = advice[0].split("'", 1)[1].split()[0]
    link = layout.bin / advertised
    assert os.path.islink(str(link)), (
        "%s is advertised by every refusal and is not on PATH after an install: %s"
        % (advertised, sorted(os.listdir(str(layout.bin)))))
    assert os.path.realpath(str(link)) == str(layout.prefix / advertised)


def test_the_walk_job_link_survives_every_relink(tmp_path):
    """The sweep removes any link the name list does not claim. walk-job is
    not in the wrapped-name table, so an unclaimed link would be created and
    then deleted on the same run -- or created at install and swept at the
    first poll."""
    layout = None
    for _ in range(2):
        result, layout = run_install(tmp_path, ["--relink"], tools=("find", "grep"), layout=layout)
        assert result.returncode == 0, result.stderr
        assert os.path.islink(str(layout.bin / "walk-job")), sorted(os.listdir(str(layout.bin)))
    swept = [line for line in result.stdout.splitlines()
             if "no longer wrapped" in line or "not linked" in line]
    assert not any("walk-job" in line for line in swept), swept


def test_the_uninstall_takes_the_walk_job_link_with_it(tmp_path):
    """An empty keep-list sweeps the directory, so walk-job goes the way the
    shims do -- and the `rmdir` that follows only succeeds if nothing is
    left. The payload itself is left for deploy.py."""
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0)
    assert result.returncode == 0, result.stderr
    assert os.path.islink(str(layout.bin / "walk-job"))
    result, layout = run_install(tmp_path, ["--uninstall"], layout=layout, fake_uid=0)
    assert result.returncode == 0, result.stderr
    assert not layout.bin.exists()
    assert (layout.prefix / "walk-job").exists()


def test_an_install_refuses_a_prefix_with_no_walk_job(tmp_path):
    """Same treatment as a missing guard.sh: the installer is about to put
    this file on every user's PATH, and the answer to a prefix without it is
    to rerun deploy.py rather than to link a name at nothing."""
    result, layout = run_install(tmp_path, ["--system"],
                                 fake_uid=0, walk_job=False)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "walk-job" in result.stderr
    assert not layout.bin.exists(), "the farm was built before the payload was checked"


def test_a_user_owned_walk_job_is_refused(tmp_path):
    """The link goes on every user's PATH and every refusal tells them to run
    it, so its owner could choose what they all execute. Checked exactly as
    guard.sh is."""
    result, layout = run_install(
        tmp_path, ["--system"], fake_uid=0,
        stat_body=stat_stub_uid_for("*/walk-job", "1000 755"))
    assert result.returncode == 3, result.stdout + result.stderr
    assert "walk-job is owned by" in result.stderr
    assert not layout.bin.exists(), "the farm was built anyway"


# --------------------------------------------------------------------------
# the reconcile's reports
# --------------------------------------------------------------------------

def test_relink_reports_a_hook_a_package_update_removed(tmp_path):
    """A shell's system rc file is typically its package's protected
    configuration, so a routine upgrade of that package is the likeliest
    thing to remove Layer 1's hook (ADR-0008). Layer 1 would go on working in
    interactive shells and be absent for `ssh host 'cmd'`, the incident
    shape. The report names the STAMPED package and no package manager: which
    one a site runs is not this tree's to know."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)          # a stock file with no block
    result, layout = run_install(tmp_path, ["--relink"], tools=("find", "grep"), layout=layout)
    assert result.returncode == 0, (
        "a Layer 1 diagnosis must not fail ExecStartPre and take Layer 2 down with it:\n"
        + result.stderr)
    assert "block-missing" in result.stderr
    assert "bash package" in result.stderr, (
        "the message has to name the likely cause: the stamped package")
    assert "upgrade" in result.stderr
    for manager in ("dpkg", "apt", "rpm", "yum", "dnf", "conffile"):
        assert manager not in result.stderr.lower(), manager


def test_relink_reports_a_bashrc_that_is_not_there_at_all(tmp_path):
    """The other shape, and it must not be mistaken for a healthy one."""
    layout = Layout(tmp_path, bashrc=tmp_path / "no-such-bashrc")
    result, _l = run_install(tmp_path, ["--relink"], tools=("find", "grep"), layout=layout)
    assert result.returncode == 0, result.stderr
    assert "file-absent" in result.stderr


def test_relink_reports_a_zshenv_hook_a_package_update_removed(tmp_path):
    """Mirrors the bash case on the zsh file, naming the zsh package."""
    layout = Layout(tmp_path)
    layout.zshenv.write_text("# a stock zshenv, no block\n")
    result, _l = run_install(tmp_path, ["--relink"], tools=("find", "grep"), layout=layout)
    assert result.returncode == 0, result.stderr
    assert "block-missing" in result.stderr
    assert "zsh package" in result.stderr


def test_relink_reports_a_zshenv_that_is_not_there_at_all(tmp_path):
    layout = Layout(tmp_path, zshenv=tmp_path / "no-such-zshenv")
    result, _l = run_install(tmp_path, ["--relink"], tools=("find", "grep"), layout=layout)
    assert result.returncode == 0, result.stderr
    assert "file-absent" in result.stderr


def test_relink_does_not_hang_on_a_fifo_bashrc(tmp_path):
    """The `-f` test is load-bearing: reading a FIFO blocks forever, which
    here would hang ExecStartPre and stop the reaper on every poll. Reported
    as its own state, too -- "absent" and "something that is not a regular
    file is at that path" mean different things to whoever reads the journal.

    A healthy zshenv sits beside the fifo so the assertions stay about the
    fifo; fish is left absent so its report stays out of them."""
    layout = Layout(tmp_path)
    os.mkfifo(str(layout.bashrc))
    layout.zshenv.write_text("%s\nPATH=%s:$PATH\n%s\n" % (BEGIN, layout.bin, END))
    result, _l = run_install(tmp_path, ["--relink"], tools=("find", "grep"),
                             layout=layout, fish_absent=True, timeout=20)
    assert result.returncode == 0, result.stderr
    assert "not-a-regular-file" in result.stderr
    assert "file-absent" not in result.stderr


def test_relink_is_silent_when_the_hook_is_intact(tmp_path):
    """Healthy is silent: a check that fires on a healthy node teaches
    everyone to ignore it. Install first, so the block and the farm are both
    real, then relink from the DEPLOYED copy, which is what the timer runs."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    installed, layout = run_install(tmp_path, ["--system"],
                                    fake_uid=0, layout=layout)
    assert installed.returncode == 0, installed.stderr
    assert "verified" in installed.stdout
    result, _l = run_install(tmp_path, ["--relink"], fake_uid=0, layout=layout,
                             script=layout.script)
    assert result.returncode == 0, result.stderr
    assert "hook" not in result.stderr.lower(), (
        "the healthy path must say nothing about the hook: %r" % result.stderr)


def test_a_present_block_that_does_not_fire_is_reported_as_not_firing(tmp_path):
    """The markers being there is necessary, not sufficient: the shell has to
    actually source the file. This is the `not-firing` state, and it must not
    be misdiagnosed as the block being missing."""
    layout = Layout(tmp_path)
    for f in (layout.bashrc, layout.zshenv):
        f.write_text("%s\nPATH=%s:$PATH\n%s\n" % (BEGIN, layout.bin, END))
    result, _l = run_install(tmp_path, ["--relink"], tools=("find", "grep"),
                             layout=layout, bash_ignores_bashrc=True)
    assert result.returncode == 0, result.stderr
    assert "bash PATH hook not-firing" in result.stderr
    assert "block-missing" not in result.stderr, (
        "the markers ARE present; saying otherwise misdiagnoses it")


def test_relink_reports_fish_hook_state_only_when_fish_is_present(tmp_path):
    """A best-effort hook is checked only when its shell resolves; otherwise
    a node without fish would report file-absent on every poll forever."""
    result, _l = run_install(tmp_path, ["--relink"], tools=("find", "grep"), fish_absent=True)
    assert result.returncode == 0, result.stderr
    # Not a blanket "fish" not in output: tmp_path is named after this test.
    assert "fish PATH hook" not in result.stderr


def test_the_relink_refusal_reaches_the_audit_sink(tmp_path):
    """The positive control for the sink isolation, and the reason it is
    needed: every other test asserts that NO record is emitted, and "no
    records" reads identically whether the sink is neutralized or the
    reporting is simply broken.

    A DETERMINISTIC refusal: an unprivileged relink skips the root-only
    checks, so the prefix is made unwritable and `install -d $PREFIX/bin`
    fails under `set -e`."""
    layout = Layout(tmp_path)
    layout.prefix.mkdir(mode=0o500)
    result, records = relink_with_a_recording_logger(tmp_path, layout)
    assert result.returncode != 0, "the refusal this test reports on did not happen:\n" + result.stdout
    refused = [r for r in records if r["action"] == "relink_refused"]
    assert refused, "a refusal the unit ignores must still reach the audit sink:\n" + result.stderr
    assert refused[0]["state"] == "exit-%d" % result.returncode
    assert refused[0]["layer"] == "shim"
    recorded = (tmp_path / "logger-calls.txt").read_text()
    assert "-t walk-blocker" in recorded, recorded


def test_a_tool_that_stops_being_wrapped_reaches_the_audit_trail(tmp_path):
    """A tool that stops being wrapped is a coverage change, invisible by
    definition -- one that STARTS being wrapped shows up as a wrapped tool,
    one that stops shows up as nothing at all, on an unattended poll."""
    layout = Layout(tmp_path)
    layout.bin.mkdir(parents=True)
    # A name the table no longer carries, and a name whose tool is gone: the
    # sweep path and the link-farm path, which count the same way.
    for name in ("updatedb", "du"):
        os.symlink("/nonexistent/guard.sh", str(layout.bin / name))
    result, records = relink_with_a_recording_logger(tmp_path, layout)
    assert result.returncode == 0, result.stderr
    changes = [r for r in records if r["action"] == "coverage_change"]
    assert changes, "an unlink reached nothing: %s" % records
    assert changes[0]["state"] == "unwrapped-2", changes
    # Counts, not names: a swept entry is a filename read off a directory,
    # and sg_report has no way to escape one for JSON.
    assert "updatedb" not in json.dumps(changes[0])


def test_the_unwrapped_count_is_not_glob_expanded(tmp_path):
    """install.sh does not `set -f` the way guard.sh does, so counting by
    re-splitting the swept list would glob-expand a swept entry named `*`
    against the working directory. Counted one entry at a time instead."""
    layout = Layout(tmp_path)
    layout.bin.mkdir(parents=True)
    for name in ("*", "updatedb"):
        os.symlink("/nonexistent/guard.sh", str(layout.bin / name))
    result, records = relink_with_a_recording_logger(tmp_path, layout)
    assert result.returncode == 0, result.stderr
    changes = [r for r in records if r["action"] == "coverage_change"]
    assert changes, records
    assert changes[0]["state"] == "unwrapped-2", "the count was glob-expanded: %s" % changes
    assert not (layout.bin / "*").exists(), "the odd name was not removed"


def test_a_relink_that_changes_nothing_reports_no_coverage_change(tmp_path):
    """Silent when healthy, like every other report here."""
    layout = Layout(tmp_path)
    first, _records = relink_with_a_recording_logger(tmp_path, layout)
    assert first.returncode == 0, first.stderr
    second, records = relink_with_a_recording_logger(tmp_path, layout)
    assert second.returncode == 0, second.stderr
    assert [r for r in records if r["action"] == "coverage_change"] == [], (
        "a steady state must be silent: %s" % records)


# --------------------------------------------------------------------------
# the mount table (ADR-0016, tier three)
# --------------------------------------------------------------------------

def uncovered(records):
    return sorted((r["mount"], r["fstype"], r["state"])
                  for r in records if r["action"] == "uncovered_mount")


def test_the_relink_reports_a_remote_mount_no_override_covers(tmp_path):
    """`/archive` is an NFS export with no `[[filesystems.mounts]]` entry, so
    it is guarded on its tier-one default and the reconcile says so, by
    name, with the class the shim will apply."""
    layout = Layout(tmp_path)
    result, records = relink_with_a_recording_logger(tmp_path, layout)
    assert result.returncode == 0, result.stderr
    assert ("/archive", "nfs4", "expensive") in uncovered(records), records


def test_an_overridden_mount_is_not_reported(tmp_path):
    """Both overridden mounts are quiet -- the expensive one with a depth and
    the cheap one -- and covering `/archive` too makes the report empty."""
    layout = Layout(tmp_path)
    _result, records = relink_with_a_recording_logger(tmp_path, layout)
    mounts = [m for m, _fs, _c in uncovered(records)]
    assert "/home" not in mounts, records
    assert "/opt/site-tools" not in mounts, records

    covered = H.make_policy(mounts=dict(FIXTURE_POLICY.mounts, **{"/archive": ("expensive", 3)}))
    layout2 = Layout(tmp_path / "covered")
    dest = layout2.tmp_path / "copy"
    stamped_install(tmp_path, dest=dest, layout=layout2, policy=covered,
                    **{"derived.mount_overrides": H.render_shim_module.mount_overrides(covered)})
    result, records = relink_with_a_recording_logger(tmp_path, layout2, script=layout2.script)
    assert result.returncode == 0, result.stderr
    assert uncovered(records) == [], records


def test_a_local_mount_on_its_cheap_default_is_not_reported(tmp_path):
    """A cheap-by-default local mount cannot produce a false refusal, and one
    line per pseudo-filesystem per poll would bury the line this record
    exists to surface."""
    layout = Layout(tmp_path)
    _result, records = relink_with_a_recording_logger(tmp_path, layout)
    mounts = [m for m, _fs, _c in uncovered(records)]
    assert "/" not in mounts and "/run" not in mounts, records


def test_the_mount_report_agrees_with_the_rule_table(tmp_path):
    """The installer carries its own `sh` copy of the tier-one default, so
    the set it reports is derived here from `classify_mount()` and compared:
    every uncovered row the table calls expensive, and nothing else. A table
    with every branch in it -- listed type, remote by source, remote by
    option, local unknown, an unknown remote type -- so a divergence in any
    one shows."""
    table = (
        "/dev/sda1 / ext4 rw 0 0\n"
        "fast /scratch wekafs rw 0 0\n"                  # listed type
        "srv:/exp /mnt/exp unknownfs rw 0 0\n"           # remote by source, unknown type
        "//srv/share /mnt/smb cifs rw,_netdev 0 0\n"     # remote by option
        "gw /mnt/gw fuse.gateway rw,addr=192.0.2.5 0 0\n"  # remote by option, fuse type
        "tmpfs /run tmpfs rw 0 0\n"                      # local unknown -> cheap
        "fast /home wekafs rw 0 0\n"                     # overridden
        "nas:/tools /opt/site-tools/ nfs4 rw 0 0\n"      # overridden, trailing slash
    )
    expected = []
    for line in table.splitlines():
        src, mnt, fs, opts = line.split()[:4]
        mnt = mnt[:-1] if mnt != "/" and mnt.endswith("/") else mnt
        if mnt in FIXTURE_POLICY.mounts:
            continue
        if R.classify_mount((src, mnt, fs, opts), FIXTURE_POLICY) == "expensive":
            expected.append((mnt, fs, "expensive"))
    assert expected, "the fixture table exercises nothing"

    layout = Layout(tmp_path)
    layout.mount_table.write_text(table)
    result, records = relink_with_a_recording_logger(tmp_path, layout)
    assert result.returncode == 0, result.stderr
    assert uncovered(records) == sorted(expected)


def test_an_escaped_mount_point_is_skipped_and_an_odd_one_is_unrepresentable(tmp_path):
    """The shim's reader skips an octal-escaped mount point, so the report
    does too; and a mount point sg_report cannot put in JSON safely is
    recorded as such rather than dropped or interpolated raw."""
    layout = Layout(tmp_path)
    layout.mount_table.write_text(
        FIXTURE_MOUNTS
        + "nas:/a /mnt/with\\040space nfs4 rw 0 0\n"
        + "nas:/b /mnt/q\"uote nfs4 rw 0 0\n")
    result, records = relink_with_a_recording_logger(tmp_path, layout)
    assert result.returncode == 0, result.stderr
    got = uncovered(records)
    assert not any("space" in m for m, _f, _c in got), got
    assert ("unrepresentable", "nfs4", "expensive") in got, got
    for r in records:
        json.dumps(r)   # every record parsed already; none was malformed


def test_a_long_mount_point_is_cut_and_marked_so_the_record_stays_whole(tmp_path):
    """logger cuts a message at --size, so the record is bounded before it
    gets there, and asks for a size the bounded record fits (issue #114)."""
    layout = Layout(tmp_path)
    long_mount = "/mnt" + "/" + "m" * 200 + ("/" + "n" * 200) * 14
    layout.mount_table.write_text(
        FIXTURE_MOUNTS + "nas:/c %s nfs4 rw 0 0\n" % long_mount)
    result, records = relink_with_a_recording_logger(tmp_path, layout)
    assert result.returncode == 0, result.stderr
    cut = [r for r in records
           if r["action"] == "uncovered_mount" and r["mount"].startswith("/mnt/m")]
    assert len(cut) == 1, records
    assert cut[0]["mount_truncated"] is True
    assert cut[0]["mount"] == long_mount[:1024]
    assert "fstype_truncated" not in cut[0]
    archive = [r for r in records if r.get("mount") == "/archive"]
    assert archive and "mount_truncated" not in archive[0], records
    calls = (layout.tmp_path / "logger-calls.txt").read_text().splitlines()
    assert calls and all(c.startswith("--size 8192 ") for c in calls), calls


@pytest.mark.parametrize("over", [0, 1])
def test_a_mount_and_type_are_cut_only_past_their_bounds(tmp_path, over):
    """A mount of exactly 1024 bytes and a type of exactly 128 are whole and
    unmarked; one byte more of either is cut back to the bound and marked."""
    layout = Layout(tmp_path)
    mount = "/mnt/q" + "q" * (1024 - len("/mnt/q") + over)
    fstype = "fuse." + "t" * (128 - len("fuse.") + over)
    layout.mount_table.write_text(
        FIXTURE_MOUNTS + "srv:/q %s %s rw 0 0\n" % (mount, fstype))
    result, records = relink_with_a_recording_logger(tmp_path, layout)
    assert result.returncode == 0, result.stderr
    got = [r for r in records
           if r["action"] == "uncovered_mount" and r["mount"].startswith("/mnt/q")]
    assert len(got) == 1, records
    assert got[0]["mount"] == mount[:1024]
    assert got[0]["fstype"] == fstype[:128]
    if over:
        assert got[0]["mount_truncated"] is True
        assert got[0]["fstype_truncated"] is True
    else:
        assert "mount_truncated" not in got[0]
        assert "fstype_truncated" not in got[0]


def test_the_mount_report_never_fails_the_relink(tmp_path):
    """An unreadable table is a judgement the shim also cannot make; the
    reconcile says nothing and finishes."""
    layout = stamped_install(tmp_path, dest=tmp_path / "copy")
    layout.mount_table.unlink()
    result, records = relink_with_a_recording_logger(tmp_path, layout, script=layout.script)
    assert result.returncode == 0, result.stderr
    assert uncovered(records) == []


# --------------------------------------------------------------------------
# the shells the node uses
# --------------------------------------------------------------------------

def test_the_install_tests_run_under_the_shells_the_node_uses():
    """Makes the shell under test visible rather than assumed. install.sh's
    shebang is `#!/bin/sh`, which is dash on the node and bash on many
    workstations; where dash is absent this SKIPS with the reason, because a
    green run on the wrong shell is the kind of silence that reads as
    coverage."""
    if not shutil.which("dash"):
        pytest.skip("dash is not installed, so these tests are exercising %r and NOT "
                    "the /bin/sh the node runs. Install it to close the gap." % SH)
    assert SH == shutil.which("dash"), "dash is installed but the harness is using %r" % SH


@pytest.mark.parametrize("shell", ["dash", "bash"])
def test_an_approved_install_runs_the_same_under_both_shells(tmp_path, shell):
    """CI drives every shell tool under both dash and bash invoked as sh
    (ADR-0015). A construct that passes on one and fails on the other is the
    failure this exists to catch, so the whole install runs under each."""
    if not shutil.which(shell):
        pytest.skip("%s is not installed" % shell)
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    result, layout = run_install(tmp_path, ["--system"],
                                 fake_uid=0, layout=layout, shell=shutil.which(shell))
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.count("verified") == 3, result.stdout
    assert layout.shims() == {"find", "grep", "du"}


def test_the_exit_trap_preserves_the_status_under_dash(tmp_path):
    """`exit` inside an EXIT trap must not re-enter the trap and must not
    rewrite the status -- POSIX says so, bash and dash both implement it, and
    the repo's own history says to check rather than trust that."""
    layout = Layout(tmp_path, prefix=tmp_path / "locked")
    layout.prefix.mkdir(mode=0o500)
    result, records = relink_with_a_recording_logger(tmp_path, layout)
    assert result.returncode == 1, "the trap rewrote or swallowed the status under %s: %s" % (SH, result.stderr)
    assert [r for r in records if r["action"] == "relink_refused"], (
        "the trap did not report under %s: %s" % (SH, records))


def test_no_test_stamps_the_installer_without_neutralizing_the_sink():
    """A safety argument that call sites must remember is one the next call
    site forgets, so this makes the rule checkable: `stamped_install()` in
    the helper is the only place the installer's text is stamped, and the
    only place the logger fallback is renamed."""
    helper = open(os.path.join(ROOT, "tests", "_install_helpers.py")).read()
    this = open(os.path.join(ROOT, "tests", "test_install.py")).read()
    needle = "stamp.stamp_" + "text("
    assert helper.count(needle) == 1, "the helper stamps in more than one place"
    assert this.count(needle) == 1, (
        "a test stamps the installer itself; only the marker test may, and it never runs the result")
    assert "copy" + "tree(" not in this
    assert "SG_LOGGER=" in open(INSTALL_SH).read(), (
        "install.sh no longer has the constant the fixture stamps")
    assert "command -v logger" in open(INSTALL_SH).read(), (
        "install.sh no longer has the fallback the fixture renames")


# --------------------------------------------------------------------------
# --version
# --------------------------------------------------------------------------

def test_version_prints_the_stamped_version_and_needs_no_payload(tmp_path):
    """Answers on a node where the install is broken, which is when it is
    asked: no payload, no PATH, no root."""
    layout = stamped_install(tmp_path, dest=tmp_path / "alone")
    (layout.tmp_path / "alone" / "guard.sh").unlink()
    (layout.tmp_path / "alone" / "wrapped_names.sh").unlink()
    result = subprocess.run([SH, str(layout.script), "--version"],
                            capture_output=True, text=True, env={"PATH": ""})
    assert result.returncode == 0, result.stderr
    assert result.stdout.endswith("\nwalk-blocker %s\n" % __version__), result.stdout


def test_version_reflects_a_different_stamped_value(tmp_path):
    layout = stamped_install(tmp_path, VERSION="9.8.7")
    result = subprocess.run([SH, str(layout.script), "--version"], capture_output=True, text=True)
    assert result.stdout.endswith("\nwalk-blocker 9.8.7\n"), result.stdout


def test_dry_run_is_refused_in_the_modes_that_cannot_honor_it(tmp_path):
    """Refused, not ignored, and this is the whole point of the pair.

    `--dry-run` is parsed before the mode is known, so it is syntactically
    accepted everywhere -- but only the `--system` and `--uninstall` arms
    read it. `--relink` rebuilds the shim farm unconditionally, as root.
    Accepting the flag there and writing anyway is worse than refusing,
    because the caller believes they asked for a dry run and got one.
    `--uninstall` gained its dry run with issue #219; see the tests of
    uninstall_preview() below.

    Before ADR-0021 this argv did not parse at all: `--dry-run` did not exist
    in this script, so it fell to the unknown-argument arm. Removing the
    approval flag introduced the flag -- and the silent ignore with it.
    """
    layout = stamped_install(tmp_path)
    result = subprocess.run(
        [SH, str(layout.script), "--relink", "--dry-run"],
        capture_output=True, text=True)
    assert result.returncode == 64, (result.stdout, result.stderr)
    assert "--dry-run applies to --system and --uninstall only" in result.stderr
    assert "--relink has no dry run" in result.stderr


def test_dry_run_is_still_honored_by_the_system_arm(tmp_path):
    """The other half: the refusal above must not have taken the real one."""
    result, layout = run_install(tmp_path, ["--system", "--dry-run"])
    assert result.returncode == 0, result.stderr
    assert not layout.bashrc.exists()
    assert not layout.bin.exists()


def test_an_unknown_argument_and_a_missing_mode_are_usage_errors(tmp_path):
    layout = stamped_install(tmp_path)
    for argv in (["--prefix", "/x"], []):
        result = subprocess.run([SH, str(layout.script)] + argv, capture_output=True, text=True)
        assert result.returncode == 64, argv
    assert "unknown argument --prefix" in subprocess.run(
        [SH, str(layout.script), "--prefix", "/x"], capture_output=True, text=True).stderr


# --------------------------------------------------------------------------
# the system arm
# --------------------------------------------------------------------------

def test_system_mode_prints_and_does_not_execute(tmp_path):
    result, layout = run_install(tmp_path, ["--system", "--dry-run"])
    assert result.returncode == 0
    assert "As root" in result.stdout
    assert str(layout.bashrc) in result.stdout
    assert str(layout.zshenv) in result.stdout
    assert str(layout.fishconf) in result.stdout
    assert not layout.bashrc.exists(), "a --system dry run must touch nothing"
    assert not layout.bin.exists()


def test_system_mode_refuses_without_root(tmp_path):
    result, layout = run_install(tmp_path, ["--system"], fake_uid=1000)
    assert result.returncode == 3
    assert "must run as root" in result.stderr
    assert not layout.bashrc.exists()


def test_system_mode_self_executes_when_root_and_approved(tmp_path):
    """`ssh host 'cmd'` runs a non-interactive shell; a stock system bashrc's
    guard returns before anything useful runs, so the block goes above it."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0, layout=layout)
    assert result.returncode == 0, result.stderr
    assert "verified" in result.stdout
    assert layout.shims() == {"find", "grep", "du"}
    walk_link = layout.bin / "walk-job"
    assert os.path.islink(str(walk_link))
    assert os.path.realpath(str(walk_link)) == str(layout.prefix / "walk-job")

    text = layout.bashrc.read_text()
    assert "export EDITOR=vim" in text, "the original file's content must survive"
    assert "WALK_BLOCKER_AUDIT=" in text
    assert "WALK_BLOCKER_SHIM_DIR=" in text
    # Look for the guard AFTER the block: the block's own comment describes
    # the guard shape to explain itself.
    end_marker = text.index(END)
    guard_at = text.index("*) return;;", end_marker)
    block_at = text.index("WALK_BLOCKER_SHIM_DIR=")
    assert block_at < end_marker < guard_at, "below the guard, the block never fires over ssh"


def test_the_block_exports_the_stamped_shim_dir_and_audit_path(tmp_path):
    """Sourcing the block in a fresh shell yields the two exported values the
    shim reads, and puts the shim directory first on PATH exactly once."""
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0)
    assert result.returncode == 0, result.stderr
    probe = tmp_path / "probe.sh"
    probe.write_text('. "%s"\n. "%s"\nprintf \'%%s\\n%%s\\n%%s\\n\' "$WALK_BLOCKER_SHIM_DIR" '
                     '"$WALK_BLOCKER_AUDIT" "$PATH"\n' % (layout.bashrc, layout.bashrc))
    run = subprocess.run([SH, str(probe)], capture_output=True, text=True,
                         env={"PATH": "/usr/bin:/bin"})
    assert run.returncode == 0, run.stderr
    shim_dir, audit, path = run.stdout.splitlines()
    assert shim_dir == str(layout.bin)
    assert audit == str(layout.audit)
    assert path == "%s:/usr/bin:/bin" % layout.bin, "prepended once, idempotently"


def test_system_mode_installing_twice_does_not_stack_blocks(tmp_path):
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    run_install(tmp_path, ["--system"], fake_uid=0, layout=layout)
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0, layout=layout)
    assert result.returncode == 0, result.stderr
    assert layout.bashrc.read_text().count("WALK_BLOCKER_SHIM_DIR=") == 1
    assert layout.zshenv.read_text().count("WALK_BLOCKER_SHIM_DIR=") == 1


def test_system_uninstall_leaves_the_hook_files_as_it_found_them(tmp_path):
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    layout.zshenv.write_text("# a stock zshenv\n")
    run_install(tmp_path, ["--system"], fake_uid=0, layout=layout)
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout)
    assert result.returncode == 0, result.stderr
    assert layout.bashrc.read_text() == STOCK_BASHRC
    assert layout.zshenv.read_text() == "# a stock zshenv\n"
    assert not layout.fishconf.exists()


def test_a_first_install_backs_up_the_pre_install_hook_files(tmp_path):
    """A `.walk-blocker.orig` beside each shared file, matching what was
    there before walk-blocker ever touched it, is what a human can fall back
    to. `--uninstall` restores by STRIPPING the block, not from this file."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    layout.zshenv.write_text("# a stock zshenv\n")
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0, layout=layout)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (layout.bashrc.parent / (layout.bashrc.name + ORIG)).read_text() == STOCK_BASHRC
    assert (layout.zshenv.parent / (layout.zshenv.name + ORIG)).read_text() == "# a stock zshenv\n"
    # The drop-in is generated in full; there is nothing to back up.
    assert not (layout.fishconf.parent / (layout.fishconf.name + ORIG)).exists()


def test_a_second_install_does_not_clobber_the_original_backup(tmp_path):
    """The backup is the state before walk-blocker ever touched the file --
    not the state before its most recent install."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    layout.zshenv.write_text("# a stock zshenv\n")
    run_install(tmp_path, ["--system"], fake_uid=0, layout=layout)
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0, layout=layout)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (layout.bashrc.parent / (layout.bashrc.name + ORIG)).read_text() == STOCK_BASHRC
    assert (layout.zshenv.parent / (layout.zshenv.name + ORIG)).read_text() == "# a stock zshenv\n"


def test_no_backup_is_left_when_the_hook_file_did_not_exist(tmp_path):
    """A `.orig` snapshot of a file that was never there would misreport
    that it existed and was empty."""
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0)
    assert result.returncode == 0, result.stdout + result.stderr
    assert not (layout.bashrc.parent / (layout.bashrc.name + ORIG)).exists()
    assert not (layout.zshenv.parent / (layout.zshenv.name + ORIG)).exists()


def test_system_uninstall_refuses_without_root(tmp_path):
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    run_install(tmp_path, ["--system"], fake_uid=0, layout=layout)
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=1000, layout=layout)
    assert result.returncode == 3
    assert "must run as root" in result.stderr
    assert layout.bashrc.read_text() != STOCK_BASHRC, "install must still be in place"


def test_system_mode_hook_verification_catches_a_hook_that_does_not_fire(tmp_path):
    """The block can land in the hook file and still do nothing, if the
    shell never reads that file for a non-interactive remote command. So the
    installer proves the hook fires rather than reporting on having written
    it -- and says plainly that the partial state is live, not rolled back."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 layout=layout, bash_ignores_bashrc=True)
    assert result.returncode == 4, (
        "installer reported success with a shell that ignores the hook file\n"
        + result.stdout + result.stderr)
    assert "FAILED to verify the bash hook" in result.stderr
    assert BEGIN in layout.bashrc.read_text()
    assert layout.shims(), "the farm must not be torn down on a probe failure"
    assert "NOT rolled back" in result.stderr
    assert "interactive shells are protected" in result.stderr
    assert "--uninstall" in result.stderr


def test_system_mode_reports_a_written_but_empty_block_plainly(tmp_path):
    """The OTHER verify failure shape: nothing resolved to wrap at all, so
    there is nothing to protect -- but the block is written by the time this
    is discovered. The message has to say the block is live and name
    --uninstall, not just that nothing was linked."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 layout=layout, tools=())
    assert result.returncode == 4, result.stdout + result.stderr
    assert "nothing was linked" in result.stderr
    assert "still written" in result.stderr
    assert "--uninstall" in result.stderr
    assert BEGIN in layout.bashrc.read_text()
    assert not layout.shims()


def test_system_mode_verification_cannot_pass_on_an_inherited_PATH(tmp_path):
    """If the caller already has the shim dir on PATH, `command -v find`
    answers from it whether or not the hook file was read. A check that
    passes for a reason other than the one it is testing is worse than no
    check."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    env = sandbox_env(layout, layout.toolbin, PATH="%s:%s" % (layout.bin, layout.toolbin))
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 layout=layout, bash_ignores_bashrc=True,
                                 zsh_ignores_zshenv=True, env=env)
    assert result.returncode == 4, (
        "verification passed on an inherited PATH, so it proves nothing\n"
        + result.stdout + result.stderr)


def test_zsh_verification_cannot_pass_on_an_inherited_PATH(tmp_path):
    """The zsh-only isolation of the test above: bash's own hook is left
    healthy so it verifies normally, which means an exit 4 here can only
    come from verify_zsh_hook not being fooled by the caller's PATH."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    env = sandbox_env(layout, layout.toolbin, PATH="%s:%s" % (layout.bin, layout.toolbin))
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 layout=layout, zsh_ignores_zshenv=True, env=env)
    assert result.returncode == 4, result.stdout + result.stderr
    assert "a non-interactive bash resolves" in result.stdout, (
        "bash's own hook should have verified fine, isolating the failure to zsh\n"
        + result.stdout + result.stderr)


def test_every_path_the_hook_blocks_advertise_exists(tmp_path):
    """The blocks go into files every user's shell reads, and they send the
    reader to a file under the prefix. The reference is read out of the
    generated block rather than written here, so moving the pointer fails
    this instead of going quiet."""
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0)
    assert result.returncode == 0, result.stderr
    for hook in (layout.bashrc, layout.zshenv, layout.fishconf):
        text = hook.read_text()
        referred = [w.rstrip(".") for line in text.splitlines() if line.startswith("#")
                    for w in line.split() if w.startswith(str(layout.prefix))]
        assert referred, "the block in %s no longer points anywhere" % hook
        for path in referred:
            assert os.path.isfile(path), (
                "the block tells every user to read %s, which the install does not create" % path)
            assert os.stat(path).st_mode & 0o044, oct(os.stat(path).st_mode)


# --------------------------------------------------------------------------
# the zsh hook, mirroring the bash cases on the zsh file
# --------------------------------------------------------------------------

def test_system_mode_zsh_hook_verification_catches_a_hook_that_does_not_fire(tmp_path):
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 zsh_ignores_zshenv=True)
    assert result.returncode == 4, result.stdout + result.stderr
    assert "FAILED to verify the zsh hook" in result.stderr
    assert BEGIN in layout.zshenv.read_text()
    assert "NOT rolled back" in result.stderr


def test_verify_hooks_reports_both_failures_in_one_run(tmp_path):
    """verify_hooks() does not short-circuit: a single failed install reports
    every broken required hook in the same run rather than one-fix-one-
    discover."""
    result, _l = run_install(tmp_path, ["--system"], fake_uid=0,
                             bash_ignores_bashrc=True, zsh_ignores_zshenv=True)
    assert result.returncode == 4, result.stdout + result.stderr
    assert result.stderr.count("FAILED to verify the") == 2, result.stderr


def test_a_symlinked_zshenv_file_is_refused(tmp_path):
    secret = tmp_path / "secret"
    secret.write_text("PRIVATE\n")
    secret.chmod(0o600)
    link = tmp_path / "zshenv-link"
    os.symlink(str(secret), str(link))
    result, _l = run_install(tmp_path, ["--system", "--dry-run"], fake_uid=0, layout=Layout(tmp_path, zshenv=link))
    assert result.returncode == 3, result.stdout + result.stderr
    assert "symlink" in result.stderr
    assert secret.read_text() == "PRIVATE\n"
    assert stat.S_IMODE(os.stat(str(secret)).st_mode) == 0o600


def test_zshenv_fifo_is_refused_on_uninstall(tmp_path):
    fifo = tmp_path / "fifo"
    os.mkfifo(str(fifo))
    result, _l = run_install(tmp_path, ["--uninstall"], fake_uid=0,
                             layout=Layout(tmp_path, zshenv=fifo), timeout=30)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "regular file" in result.stderr


def test_uninstall_still_works_on_a_plain_zshenv(tmp_path):
    layout = Layout(tmp_path)
    layout.zshenv.write_text("# a stock zshenv\n")
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0, layout=layout)
    assert result.returncode == 0, result.stdout + result.stderr
    assert BEGIN in layout.zshenv.read_text()
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "walk-blocker" not in layout.zshenv.read_text()


def test_bashrc_and_zshenv_blocks_are_not_accidentally_shared_content(tmp_path):
    """bashrc_block() and zshenv_block() stay separate functions with
    separate content, so a prose change meant for one shell cannot silently
    land on the other's file: each block carries the text specific to its
    own shell's mechanism, not the other's."""
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0)
    assert result.returncode == 0, result.stdout + result.stderr
    bashrc_text = layout.bashrc.read_text()
    zshenv_text = layout.zshenv.read_text()
    assert "SSH_SOURCE_BASHRC" in bashrc_text and "SHLVL" in bashrc_text
    assert "zshenv UNCONDITIONALLY" in zshenv_text and "--no-rcs" in zshenv_text
    assert "--no-rcs" not in bashrc_text
    assert "SHLVL < 2" not in zshenv_text


# --------------------------------------------------------------------------
# the fish hook -- a drop-in, and best-effort in the fixture site
# --------------------------------------------------------------------------

def test_fish_hook_is_written_and_verifies_when_fish_is_present(tmp_path):
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0)
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stderr == "", "fish verifying successfully must not print to stderr"
    assert "%s written (best-effort)" % layout.fishconf in result.stdout
    assert "a non-interactive fish resolves" in result.stdout
    assert "set -gx WALK_BLOCKER_SHIM_DIR" in layout.fishconf.read_text()


def test_fish_hook_is_skipped_silently_when_fish_is_absent(tmp_path):
    """The ordinary case on a node without fish: nothing is written, nothing
    is reported as broken -- as link_farm skips a name that does not
    resolve."""
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 fish_absent=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert not layout.fishconf.exists()
    combined = result.stdout + result.stderr
    assert "fish PATH hook" not in combined
    assert "(best-effort)" not in combined


def test_fish_hook_failure_is_not_fatal_to_the_install(tmp_path):
    """A best-effort hook that does not fire is a warning, never a failed
    install (ADR-0008) -- and the file is still written either way."""
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 fish_ignores_conf=True)
    assert result.returncode == 0, "a fish verify failure must not fail the install\n" + result.stderr
    assert result.stdout.count("verified") == 2, "bash and zsh must still have succeeded"
    assert "FAILED to verify the fish hook" in result.stderr
    assert "best-effort, not fatal" in result.stderr
    assert layout.fishconf.exists()


def test_a_symlinked_fish_conf_file_is_refused(tmp_path):
    """Weaker than the bash refusal, deliberately: the writer never reads the
    file. The refusal is "something already at this path is not what the
    installer put there"."""
    secret = tmp_path / "secret"
    secret.write_text("PRIVATE\n")
    secret.chmod(0o600)
    link = tmp_path / "fish-conf-link.fish"
    os.symlink(str(secret), str(link))
    result, _l = run_install(tmp_path, ["--system"], fake_uid=0,
                             layout=Layout(tmp_path, fishconf=link))
    assert result.returncode == 3, result.stdout + result.stderr
    assert "symlink" in result.stderr
    assert secret.read_text() == "PRIVATE\n"


def test_the_preview_predicts_the_fish_dropin_refusal(tmp_path):
    """Preview and execute stay in step for the drop-in too: a preview must
    not advertise a command the install then refuses."""
    link = tmp_path / "fish-conf-link.fish"
    os.symlink(str(tmp_path / "nowhere"), str(link))
    result, _l = run_install(tmp_path, ["--system", "--dry-run"], layout=Layout(tmp_path, fishconf=link))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "will refuse" in result.stdout and "hooks.fish.file" in result.stdout


def test_fish_conf_directory_is_created_when_it_does_not_exist(tmp_path):
    """Whether fish's conf.d exists depends on whether fish is installed;
    write_fish_conf() creates it, intermediates included, at 0755."""
    layout = Layout(tmp_path, fishconf=tmp_path / "nofish" / "conf.d" / "walk-blocker.fish")
    assert not layout.fishconf.parent.exists()
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0, layout=layout)
    assert result.returncode == 0, result.stdout + result.stderr
    assert layout.fishconf.exists()
    assert oct(layout.fishconf.parent.stat().st_mode & 0o777) == oct(0o755)
    assert oct(layout.fishconf.parent.parent.stat().st_mode & 0o777) == oct(0o755)


def test_uninstall_removes_the_fish_conf_file(tmp_path):
    """Plain removal, unconditional: it must not error when fish is no
    longer present to have written one."""
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0)
    assert result.returncode == 0, result.stdout + result.stderr
    assert layout.fishconf.exists()
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout, fish_absent=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert not layout.fishconf.exists()


# --------------------------------------------------------------------------
# gate classes come from config (ADR-0008)
# --------------------------------------------------------------------------

def test_a_required_zsh_that_cannot_verify_fails_the_install(tmp_path):
    result, _l = run_install(tmp_path, ["--system"], fake_uid=0,
                             zsh_ignores_zshenv=True, **{"hooks.zsh.gate": "required"})
    assert result.returncode == 4, result.stdout + result.stderr


def test_a_best_effort_zsh_that_cannot_verify_does_not_fail_the_install(tmp_path):
    """The same build with zsh reclassified: the hook is written, its failure
    is a warning, and the install reports success."""
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 zsh_ignores_zshenv=True, **{"hooks.zsh.gate": "best-effort"})
    assert result.returncode == 0, result.stdout + result.stderr
    assert BEGIN in layout.zshenv.read_text(), "still written"
    assert "%s block installed (best-effort)" % layout.zshenv in result.stdout
    assert "FAILED to verify the zsh hook" in result.stderr
    assert "best-effort, not fatal" in result.stderr


def test_a_best_effort_shell_that_is_absent_is_neither_written_nor_reported(tmp_path):
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 zsh_absent=True, **{"hooks.zsh.gate": "best-effort"})
    assert result.returncode == 0, result.stdout + result.stderr
    assert not layout.zshenv.exists()
    assert "zsh" not in result.stderr
    relink, layout = run_install(tmp_path, ["--relink"], fake_uid=0, layout=layout,
                                 script=layout.script, zsh_absent=True)
    assert relink.returncode == 0, relink.stderr
    assert "zsh PATH hook" not in relink.stderr


def test_a_required_shell_whose_binary_is_absent_is_a_hard_failure(tmp_path):
    """An automatic pass on "absent" would silently convert "unchecked" into
    "verified"."""
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 zsh_absent=True)
    assert result.returncode == 4, result.stdout + result.stderr
    assert "no zsh on PATH" in result.stderr
    assert BEGIN in layout.zshenv.read_text(), "written, then found unverifiable"


def test_a_required_fish_gates_the_install(tmp_path):
    """The class is the site's call, not the shell's: fish reclassified as
    required is written with the required hooks and its failure fails the
    install, with the same not-rolled-back report bash and zsh give."""
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 fish_ignores_conf=True, **{"hooks.fish.gate": "required"})
    assert result.returncode == 4, result.stdout + result.stderr
    assert "FAILED to verify the fish hook" in result.stderr
    assert "best-effort" not in result.stderr
    assert "NOT rolled back" in result.stderr
    assert layout.fishconf.exists()

    absent, _l = run_install(tmp_path / "absent", ["--system"], fake_uid=0,
                             fish_absent=True, **{"hooks.fish.gate": "required"})
    assert absent.returncode == 4, absent.stdout + absent.stderr
    assert "no fish on PATH" in absent.stderr


def test_a_disabled_hook_is_never_written_verified_or_reported(tmp_path):
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 zsh_ignores_zshenv=True, **{"hooks.zsh.enabled": False})
    assert result.returncode == 0, result.stdout + result.stderr
    assert not layout.zshenv.exists()
    assert str(layout.zshenv) not in result.stdout + result.stderr
    relink, layout = run_install(tmp_path, ["--relink"], fake_uid=0, layout=layout,
                                 script=layout.script, **{"hooks.zsh.enabled": False})
    assert relink.returncode == 0, relink.stderr
    assert "zsh PATH hook" not in relink.stderr
    preview, _l = run_install(tmp_path, ["--system", "--dry-run"], layout=layout, **{"hooks.zsh.enabled": False})
    assert str(layout.zshenv) not in preview.stdout


def test_a_disabled_hook_is_left_alone_by_uninstall(tmp_path):
    """A file a disabled hook names, with no block of ours in it, is not
    something walk-blocker wrote, and its contents stay untouched."""
    layout = Layout(tmp_path)
    layout.zshenv.write_text("# not ours\n")
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout,
                                 **{"hooks.zsh.enabled": False})
    assert result.returncode == 0, result.stderr
    assert layout.zshenv.read_text() == "# not ours\n"


# Issue #196: `--uninstall` visits every hook file the build knows, enabled
# or not. A disabled hook's file has to prove it is walk-blocker's.

def test_a_hook_enabled_at_install_then_disabled_is_cleaned_by_uninstall(tmp_path):
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    layout.zshenv.write_text("# a stock zshenv\n")
    installed, layout = run_install(tmp_path, ["--system"], fake_uid=0, layout=layout)
    assert installed.returncode == 0, installed.stdout + installed.stderr
    assert BEGIN in layout.zshenv.read_text()
    assert layout.fishconf.exists()
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout,
                                 **{"hooks.zsh.enabled": False,
                                    "hooks.fish.enabled": False})
    assert result.returncode == 0, result.stdout + result.stderr
    assert layout.zshenv.read_text() == "# a stock zshenv\n"
    assert layout.bashrc.read_text() == STOCK_BASHRC
    assert not layout.fishconf.exists()
    removed = [ln for ln in result.stdout.splitlines() if "removed from" in ln]
    assert len(removed) == 1, result.stdout
    for path in (layout.bashrc, layout.zshenv, layout.fishconf):
        assert str(path) in removed[0], result.stdout


def test_a_disabled_hooks_unblocked_file_keeps_its_bytes_mode_and_inode(tmp_path):
    """Never rewritten: not re-moded 0644, not replaced by a rename."""
    layout = Layout(tmp_path)
    layout.zshenv.write_bytes(b"# not ours\nexport X=1\n")
    os.chmod(str(layout.zshenv), 0o600)
    before = os.stat(str(layout.zshenv))
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout,
                                 **{"hooks.zsh.enabled": False})
    assert result.returncode == 0, result.stdout + result.stderr
    after = os.stat(str(layout.zshenv))
    assert layout.zshenv.read_bytes() == b"# not ours\nexport X=1\n"
    assert (after.st_ino, after.st_mode) == (before.st_ino, before.st_mode)
    assert str(layout.zshenv) not in result.stdout + result.stderr


def test_an_enabled_hooks_unblocked_file_is_not_rewritten_either(tmp_path):
    """The uninstall strips only a file that carries the block, and the
    "removed" line names only a file actually cleaned."""
    layout = Layout(tmp_path)
    layout.zshenv.write_text("# a stock zshenv\n")
    os.chmod(str(layout.zshenv), 0o600)
    before = os.stat(str(layout.zshenv))
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout)
    assert result.returncode == 0, result.stdout + result.stderr
    after = os.stat(str(layout.zshenv))
    assert (after.st_ino, after.st_mode) == (before.st_ino, before.st_mode)
    assert str(layout.zshenv) not in result.stdout
    assert "no hook file carried walk-blocker's block or drop-in" in result.stdout


def test_a_disabled_hook_in_a_missing_directory_does_not_refuse(tmp_path):
    """A node without that shell has no directory for its file at all. The
    stand-in `stat` calls that directory someone else's, so a chain walk
    over it would refuse: exit 0 shows the absent file was never walked."""
    layout = Layout(tmp_path, zshenv=tmp_path / "no-such-dir" / "zshenv")
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout,
                                 stat_body=stat_stub_uid_for(
                                     str(tmp_path / "no-such-dir"), "1000 755"),
                                 **{"hooks.zsh.enabled": False})
    assert result.returncode == 0, result.stdout + result.stderr
    assert not layout.zshenv.parent.exists()
    # Skipped silently: an absent file is not "left in place".
    assert str(layout.zshenv) not in result.stdout + result.stderr


def test_a_disabled_hooks_file_is_read_only_inside_a_trusted_chain(tmp_path):
    """The directory is walked before the file is read for a marker, so
    nobody else can swap it for a FIFO in between -- and a refusal there
    lands before any unit is touched."""
    zdir = tmp_path / "zdir"
    zdir.mkdir()
    layout = Layout(tmp_path, zshenv=zdir / "zshenv")
    layout.zshenv.write_text("# not ours\n")
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout,
                                 stat_body=stat_stub_uid_for(str(zdir), "1000 755"),
                                 **{"hooks.zsh.enabled": False})
    assert result.returncode == 3, result.stdout + result.stderr
    assert str(zdir) in result.stderr
    assert H.systemctl_calls(layout.toolbin) == []
    assert layout.zshenv.read_text() == "# not ours\n"


def test_a_disabled_hooks_unblocked_file_is_not_held_to_the_leaf_refusal(tmp_path):
    """No block of ours, so the uninstall never rewrites it, and its owner
    and mode are no reason to refuse the uninstall."""
    layout = Layout(tmp_path)
    layout.zshenv.write_text("# someone else's\n")
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout,
                                 stat_body=stat_stub_uid_for(str(layout.zshenv), "1000 644"),
                                 **{"hooks.zsh.enabled": False})
    assert result.returncode == 0, result.stdout + result.stderr
    assert layout.zshenv.read_text() == "# someone else's\n"


def test_a_disabled_hooks_symlink_is_left_in_place_and_unrefused(tmp_path):
    """The link and its target survive unchanged, with a note on stdout.
    That the target is never read is the code's ordering (the link test
    comes before any read), not something this test can observe."""
    layout = Layout(tmp_path)
    target = tmp_path / "target"
    target.write_text(BEGIN + "\nsecret\n" + "# <<< walk-blocker <<<\n")
    os.chmod(str(target), 0o600)
    os.symlink(str(target), str(layout.zshenv))
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout,
                                 **{"hooks.zsh.enabled": False})
    assert result.returncode == 0, result.stdout + result.stderr
    assert os.path.islink(str(layout.zshenv))
    assert "secret" in target.read_text()
    assert oct(target.stat().st_mode & 0o777) == oct(0o600)
    assert "left in place" in result.stdout


def test_a_disabled_hooks_block_in_a_file_someone_else_owns_is_refused(tmp_path):
    """A block of ours makes it a file the uninstall rewrites, so the
    install's leaf refusal applies -- before anything is torn down."""
    layout = Layout(tmp_path)
    layout.zshenv.write_text(BEGIN + "\nx\n# <<< walk-blocker <<<\n# rest\n")
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout,
                                 stat_body=stat_stub_uid_for(str(layout.zshenv), "1000 644"),
                                 **{"hooks.zsh.enabled": False})
    assert result.returncode == 3, result.stdout + result.stderr
    assert "uid 1000" in result.stderr
    assert BEGIN in layout.zshenv.read_text()
    assert H.systemctl_calls(layout.toolbin) == [], "a unit was touched before the refusal"


def test_a_disabled_fish_drop_in_goes_only_with_its_generated_header(tmp_path):
    layout = Layout(tmp_path)
    layout.fishconf.write_text("set -gx SOMETHING else\n")
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout,
                                 **{"hooks.fish.enabled": False})
    assert result.returncode == 0, result.stdout + result.stderr
    assert layout.fishconf.read_text() == "set -gx SOMETHING else\n"
    assert "generated header" in result.stdout

    layout.fishconf.write_text(
        "# walk-blocker -- generated by install.sh, do not edit by hand.\nx\n")
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout,
                                 **{"hooks.fish.enabled": False})
    assert result.returncode == 0, result.stdout + result.stderr
    assert not layout.fishconf.exists()


def test_a_disabled_hook_sharing_an_enabled_hooks_file_says_nothing_of_it(tmp_path):
    """A disabled hook naming an enabled hook's file has nothing of its own
    to say about it: the enabled visit strips it, and a "left in place" note
    beside that file's "removed" line would contradict it."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    installed, layout = run_install(tmp_path, ["--system"], fake_uid=0, layout=layout,
                                    **{"hooks.fish.enabled": False})
    assert installed.returncode == 0, installed.stdout + installed.stderr
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout,
                                 **{"hooks.fish.enabled": False,
                                    "hooks.fish.file": str(layout.bashrc)})
    assert result.returncode == 0, result.stdout + result.stderr
    assert "%s left in place" % layout.bashrc not in result.stdout, result.stdout
    assert layout.bashrc.read_text() == STOCK_BASHRC
    removed = [ln for ln in result.stdout.splitlines() if "removed from" in ln]
    assert len(removed) == 1 and str(layout.bashrc) in removed[0], result.stdout


def test_the_drop_in_header_is_the_one_the_installer_writes(tmp_path):
    """The uninstall's proof of ownership is the first line write_fish_conf()
    produces; the two cannot drift."""
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0)
    assert result.returncode == 0, result.stdout + result.stderr
    first = layout.fishconf.read_text().splitlines()[0]
    assert first == "# walk-blocker -- generated by install.sh, do not edit by hand."


def test_the_preview_lists_each_class_by_file(tmp_path):
    result, layout = run_install(tmp_path, ["--system", "--dry-run"], **{"hooks.zsh.gate": "best-effort"})
    assert result.returncode == 0, result.stderr
    out = result.stdout
    required_at = out.index("REQUIRED hook file")
    best_at = out.index("BEST-EFFORT hook")
    assert required_at < out.index("bash: %s" % layout.bashrc) < best_at
    assert best_at < out.index("zsh: %s" % layout.zshenv)
    assert best_at < out.index("fish: %s" % layout.fishconf)


# --------------------------------------------------------------------------
# hook-file refusals, on the install and the uninstall path alike
# --------------------------------------------------------------------------

def test_a_symlinked_bashrc_file_is_refused(tmp_path):
    """prepend_block reads this file and rewrites it 0644, so a symlink here
    republishes its target to every user."""
    secret = tmp_path / "secret"
    secret.write_text("PRIVATE\n")
    secret.chmod(0o600)
    link = tmp_path / "bashrc-link"
    os.symlink(str(secret), str(link))
    result, _l = run_install(tmp_path, ["--system", "--dry-run"], fake_uid=0, layout=Layout(tmp_path, bashrc=link))
    assert result.returncode == 3, result.stdout + result.stderr
    assert "symlink" in result.stderr
    assert secret.read_text() == "PRIVATE\n"
    assert stat.S_IMODE(os.stat(str(secret)).st_mode) == 0o600


def test_a_dangling_bashrc_symlink_is_refused(tmp_path):
    """-L is tested before -e: a dangling link fails -e, and prepend_block
    would then create a regular file at the link's target."""
    link = tmp_path / "dangling"
    os.symlink(str(tmp_path / "nowhere"), str(link))
    result, _l = run_install(tmp_path, ["--system", "--dry-run"], fake_uid=0, layout=Layout(tmp_path, bashrc=link))
    assert result.returncode == 3, result.stdout + result.stderr
    assert "symlink" in result.stderr


def test_a_regular_bashrc_file_is_still_accepted(tmp_path):
    layout = Layout(tmp_path)
    layout.bashrc.write_text("# existing\n")
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0, layout=layout)
    assert result.returncode == 0, result.stdout + result.stderr
    assert BEGIN in layout.bashrc.read_text()


SOURCE_THE_BLOCK = """\
WALK_BLOCKER_AUDIT=
. "%s"
printf '%%s' "$WALK_BLOCKER_AUDIT" > "%s"
"""


def rewrite_stamped_line(script, name, sh_literal):
    """Replace the value on `name`'s stamped line in a stamped COPY with a
    hand-written sh literal, for a value the build itself refuses. The
    marker comment is dropped from that line so the copy is honest about no
    longer being what the build would emit."""
    text = script.read_text()
    marker = "\n%s=" % name
    assert marker in text, "no %s= line to rewrite" % name
    start = text.index(marker) + 1
    end = text.index("\n", start)
    text = "%s%s=%s%s" % (text[:start], name, sh_literal, text[end:])
    script.write_text(text)


def test_the_generated_block_restores_an_awkward_audit_path_verbatim(tmp_path):
    """`shquote` is the boundary that stops an audit path from ending its own
    assignment. The build refuses a quote in a stamped value, so the value is
    written into the stamped copy by hand, carrying an apostrophe AND the
    metacharacters that once made this a command execution in every login
    shell -- and the assertion is on what a sourcing shell actually ends up
    with, not on the presence of an assignment line."""
    canary = tmp_path / "pwn"
    awkward = "it'sa;id>%s `whoami` $(id) \"q\" a|b&c.jsonl" % canary
    layout = stamped_install(tmp_path)
    rewrite_stamped_line(layout.script, "SG_AUDIT_FILENAME", "'%s'" % awkward.replace("'", "'\\''"))
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 layout=layout, script=layout.script)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "WALK_BLOCKER_AUDIT=" in layout.bashrc.read_text()

    got = tmp_path / "got"
    probe = tmp_path / "src.sh"
    probe.write_text(SOURCE_THE_BLOCK % (layout.bashrc, got))
    run = subprocess.run([SH, str(probe)], capture_output=True, text=True,
                         env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path)})
    assert run.returncode == 0, run.stderr
    assert got.read_text() == "%s/%s" % (layout.spool, awkward), "value did not survive sourcing intact"
    assert not canary.exists(), "the `id>...` half executed"


def test_an_audit_path_with_a_newline_is_refused_not_truncated(tmp_path):
    """`$()` strips trailing newlines, so a value ending in one would be
    silently changed and the shim would write its records somewhere other
    than configured. Refused at build by `sh_literal`, and -- for a
    hand-edited copy -- refused again by install.sh."""
    with pytest.raises(stamp.StampError):
        H.stamp_install_text(site_values(Layout(tmp_path), **{"install.audit_filename": "a\n"}))
    layout = stamped_install(tmp_path)
    rewrite_stamped_line(layout.script, "SG_AUDIT_FILENAME", "'a.jsonl\n'")
    result, _l = run_install(tmp_path, ["--system", "--dry-run"], layout=layout, script=layout.script)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "newline" in result.stderr


def test_a_prefix_with_a_newline_is_refused(tmp_path):
    """The prefix reaches the block as $BIN, so it has the same problem."""
    layout = stamped_install(tmp_path)
    rewrite_stamped_line(layout.script, "DEFAULT_PREFIX", "'%s\n'" % layout.prefix)
    result, _l = run_install(tmp_path, ["--system", "--dry-run"], layout=layout, script=layout.script)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "newline" in result.stderr


def test_ordinary_paths_are_unaffected_by_the_newline_check(tmp_path):
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (layout.bin / "find").is_symlink()


def test_an_approved_install_is_refused_from_a_checkout(tmp_path):
    """`link_farm` points every shim at "$HERE/guard.sh", so an approved
    install run out of an ordinary user's tree puts that user's file on
    every other user's PATH. Being root at the time is what makes it
    effective, not what prevents it."""
    layout = stamped_install(tmp_path, dest=tmp_path / "someones-checkout")
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 layout=layout, script=layout.script)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "deployed copy" in result.stderr
    assert "deploy.py" in result.stderr
    assert not layout.bin.exists()


def test_an_approved_install_is_allowed_from_the_deployed_copy(tmp_path):
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0)
    assert result.returncode == 0, result.stdout + result.stderr
    shim = layout.bin / "find"
    assert shim.is_symlink()
    assert os.path.realpath(str(shim)).startswith(str(layout.shim_dir))


def test_the_preview_is_still_allowed_from_a_checkout(tmp_path):
    """Preview prints and installs nothing, so it has no location to get
    wrong -- and refusing it would make the guard undiscoverable."""
    layout = stamped_install(tmp_path, dest=tmp_path / "someones-checkout")
    result, _l = run_install(tmp_path, ["--system", "--dry-run"], layout=layout, script=layout.script)
    assert result.returncode == 0, result.stdout + result.stderr


def test_uninstall_refuses_a_symlinked_bashrc_file(tmp_path):
    """`strip_block()` reads this file and writes it back as a 0644 regular
    file, exactly as the install path does."""
    secret = tmp_path / "secret"
    secret.write_text("PRIVATE\n")
    secret.chmod(0o600)
    link = tmp_path / "bashrc-link"
    os.symlink(str(secret), str(link))
    result, _l = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=Layout(tmp_path, bashrc=link))
    assert result.returncode == 3, result.stdout + result.stderr
    assert "symlink" in result.stderr
    assert secret.read_text() == "PRIVATE\n"
    assert stat.S_IMODE(os.stat(str(secret)).st_mode) == 0o600


def test_uninstall_refuses_a_bashrc_that_is_not_a_regular_file(tmp_path):
    fifo = tmp_path / "fifo"
    os.mkfifo(str(fifo))
    result, _l = run_install(tmp_path, ["--uninstall"], fake_uid=0,
                             layout=Layout(tmp_path, bashrc=fifo), timeout=30)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "regular file" in result.stderr


def test_uninstall_still_works_on_a_plain_bashrc(tmp_path):
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0, layout=layout)
    assert result.returncode == 0, result.stdout + result.stderr
    assert BEGIN in layout.bashrc.read_text()
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "walk-blocker" not in layout.bashrc.read_text()


# --------------------------------------------------------------------------
# unmatched markers (issue #218)
# --------------------------------------------------------------------------
#
# strip_block()'s awk drops every line from a BEGIN to the next END. With no
# END after the BEGIN, that is everything to the end of the file; with a
# second BEGIN first, it is whatever sat between the two. Neither is
# walk-blocker's. Such a file is never rewritten: the install refuses with 3
# and the uninstall leaves it, says so, carries on, and ends 8.

AFTER = "export SITE_THING=1\nalias ll='ls -l'\n"

UNMATCHED_SHAPES = {
    "begin-without-end":
        STOCK_BASHRC + BEGIN + "\nPATH=/x:$PATH\n" + AFTER,
    "end-before-begin":
        END + "\n" + STOCK_BASHRC + BEGIN + "\nPATH=/x:$PATH\n" + AFTER,
    "two-begins-then-one-end":
        BEGIN + "\nPATH=/x:$PATH\n" + AFTER + BEGIN + "\nPATH=/y\n" + END
        + "\n" + STOCK_BASHRC,
    "a-good-block-then-an-unmatched-begin":
        BEGIN + "\nPATH=/x:$PATH\n" + END + "\n" + STOCK_BASHRC + BEGIN
        + "\n" + AFTER,
    # awk reads a last line that has no newline, so the scan must too.
    "begin-as-an-unterminated-last-line":
        STOCK_BASHRC + BEGIN,
}


@pytest.mark.parametrize("shape", sorted(UNMATCHED_SHAPES))
def test_uninstall_leaves_a_file_with_an_unmatched_begin_untouched(tmp_path, shape):
    layout = Layout(tmp_path)
    original = UNMATCHED_SHAPES[shape].encode()
    layout.bashrc.write_bytes(original)
    os.chmod(str(layout.bashrc), 0o600)
    before = os.stat(str(layout.bashrc))
    # A well-formed block in the other shared file, which must still go.
    layout.zshenv.write_text("%s\nPATH=/x:$PATH\n%s\n# a stock zshenv\n" % (BEGIN, END))
    layout.bin.mkdir(parents=True)
    os.symlink("/nowhere", str(layout.bin / "find"))
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout)
    out = result.stdout + result.stderr
    assert result.returncode == 8, out
    assert layout.bashrc.read_bytes() == original
    after = os.stat(str(layout.bashrc))
    assert (after.st_ino, stat.S_IMODE(after.st_mode)) == (before.st_ino, 0o600), (
        "rewritten, or re-moded, though its bytes came back the same")
    assert "%s left untouched" % layout.bashrc in result.stderr, out
    assert "unclosed BEGIN marker" in result.stderr, out
    assert "did not fully succeed" in result.stderr, out
    # ...and the teardown carried on past it.
    assert layout.zshenv.read_text() == "# a stock zshenv\n"
    assert not layout.bin.exists()
    assert "removed from %s," % layout.zshenv in result.stdout, out
    assert str(layout.bashrc) not in [
        ln for ln in result.stdout.splitlines() if "removed" in ln][0]


def test_uninstall_leaves_an_unmatched_begin_in_a_disabled_hooks_file(tmp_path):
    """A disabled hook's file reaches the strip because it carries a BEGIN
    (issue #196), and the same rule holds there."""
    layout = Layout(tmp_path)
    original = ("# a stock zshenv\n%s\nPATH=/x\n%s" % (BEGIN, AFTER)).encode()
    layout.zshenv.write_bytes(original)
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout,
                                 **{"hooks.zsh.enabled": False})
    assert result.returncode == 8, result.stdout + result.stderr
    assert layout.zshenv.read_bytes() == original
    assert "%s left untouched" % layout.zshenv in result.stderr


@pytest.mark.parametrize("args", [["--system"], ["--system", "--dry-run"]])
@pytest.mark.parametrize("shape", sorted(UNMATCHED_SHAPES))
def test_the_install_refuses_a_file_with_an_unmatched_begin(tmp_path, shape, args):
    """Refused before anything is written -- no backup, no shim farm, no
    other hook -- with 3, the code of every other hook-file refusal. The
    dry run refuses too: it is a fact about the content, so the install
    would refuse identically, and deploy.py's dry run reports it."""
    layout = Layout(tmp_path)
    original = UNMATCHED_SHAPES[shape].encode()
    layout.bashrc.write_bytes(original)
    before = os.stat(str(layout.bashrc))
    result, layout = run_install(tmp_path, args, fake_uid=0, layout=layout)
    out = result.stdout + result.stderr
    assert result.returncode == 3, out
    assert "refusing hooks.bash.file %s" % layout.bashrc in result.stderr, out
    assert "has not been touched" in result.stderr
    assert layout.bashrc.read_bytes() == original
    assert os.stat(str(layout.bashrc)).st_ino == before.st_ino
    assert not (layout.bashrc.parent / (layout.bashrc.name + ORIG)).exists()
    assert not layout.bin.exists()
    assert not layout.zshenv.exists()


def test_the_install_refuses_an_unmatched_begin_in_zshenv_too(tmp_path):
    layout = Layout(tmp_path)
    original = ("# a stock zshenv\n%s\nPATH=/x\n%s" % (BEGIN, AFTER)).encode()
    layout.zshenv.write_bytes(original)
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0, layout=layout)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "refusing hooks.zsh.file %s" % layout.zshenv in result.stderr
    assert layout.zshenv.read_bytes() == original


def _shell_function(text, name):
    start = text.index("\n%s() {\n" % name) + 1
    return text[start:text.index("\n}\n", start) + 3]


def test_prepend_block_refuses_a_file_that_became_unmatched_after_the_check(tmp_path):
    """The pre-write check runs before the shim farm is built, and the file
    can change after it. prepend_block() scans again, before its backup, so
    the refusal still lands with the file untouched. Driven by sourcing the
    functions themselves, since no ordinary run separates the two reads."""
    text = open(INSTALL_SH).read()
    original = (STOCK_BASHRC + BEGIN + "\n" + AFTER).encode()
    target = tmp_path / "bashrc"
    target.write_bytes(original)
    probe = tmp_path / "probe.sh"
    probe.write_text(
        "set -eu\nBEGIN='%s'\nEND='%s'\n" % (BEGIN, END)
        + "".join(_shell_function(text, name) for name in (
            "block_shape", "unmatched_refusal", "strip_block", "prepend_block"))
        + "bashrc_block() { echo block; }\n"
        'prepend_block "%s" bashrc_block hooks.bash.file\n'
        "echo reached\n" % target)
    result = subprocess.run([SH, str(probe)], capture_output=True, text=True,
                            env={"PATH": "/usr/bin:/bin"}, timeout=30)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "reached" not in result.stdout
    assert "refusing hooks.bash.file" in result.stderr
    assert target.read_bytes() == original
    assert not (tmp_path / ("bashrc" + ORIG)).exists()


def test_strip_block_itself_will_not_rewrite_an_unmatched_file(tmp_path):
    """The guard inside strip_block(), so a new caller that forgets the
    scan still cannot reach the awk."""
    text = open(INSTALL_SH).read()
    original = (STOCK_BASHRC + BEGIN + "\n" + AFTER).encode()
    target = tmp_path / "bashrc"
    target.write_bytes(original)
    probe = tmp_path / "probe.sh"
    probe.write_text(
        "set -eu\nBEGIN='%s'\nEND='%s'\n" % (BEGIN, END)
        + _shell_function(text, "block_shape") + _shell_function(text, "strip_block")
        + 'strip_block "%s"\necho reached\n' % target)
    result = subprocess.run([SH, str(probe)], capture_output=True, text=True,
                            env={"PATH": "/usr/bin:/bin"}, timeout=30)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "reached" not in result.stdout
    assert target.read_bytes() == original


@pytest.mark.parametrize("text, expected", [
    # The ordinary block, with someone's content after it.
    (BEGIN + "\nPATH=/x:$PATH\n" + END + "\n" + STOCK_BASHRC + AFTER,
     STOCK_BASHRC + AFTER),
    # A stray END before a good block is kept as an ordinary line: awk
    # prints it, and it costs nothing to leave.
    (END + "\n" + STOCK_BASHRC + BEGIN + "\nPATH=/x\n" + END + "\n" + AFTER,
     END + "\n" + STOCK_BASHRC + AFTER),
    # Two good blocks both go.
    (BEGIN + "\na\n" + END + "\n" + STOCK_BASHRC + BEGIN + "\nb\n" + END
     + "\n" + AFTER, STOCK_BASHRC + AFTER),
    # An END with no newline still closes the block.
    (STOCK_BASHRC + BEGIN + "\nPATH=/x\n" + END, STOCK_BASHRC),
], ids=["block-then-content", "stray-end-first", "two-blocks", "unterminated-end"])
def test_a_begin_with_its_end_after_it_is_still_stripped(tmp_path, text, expected):
    layout = Layout(tmp_path)
    layout.bashrc.write_text(text)
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout)
    assert result.returncode == 0, result.stdout + result.stderr
    assert layout.bashrc.read_text() == expected
    assert "left untouched" not in result.stderr


@pytest.mark.parametrize("shape", sorted(UNMATCHED_SHAPES))
def test_relink_reports_an_unmatched_begin_as_a_missing_block_and_says_why(tmp_path, shape):
    """The reconcile's `present` is the shape the install and the uninstall
    would strip, so its advice to reinstall is not given over a file the
    install will refuse without saying so."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(UNMATCHED_SHAPES[shape])
    result, _l = run_install(tmp_path, ["--relink"], tools=("find", "grep"), layout=layout)
    assert result.returncode == 0, result.stderr
    assert "bash PATH hook block-missing" in result.stderr
    assert "has an unclosed BEGIN marker" in result.stderr
    assert "reinstalling will not repair it" in result.stderr
    assert "bash package" not in result.stderr, (
        "a package upgrade does not leave half a block behind")


# --------------------------------------------------------------------------
# the trust chain
# --------------------------------------------------------------------------

def test_an_approved_install_is_refused_when_the_payload_is_not_root_owned(tmp_path):
    """The location check ($HERE == $PREFIX/shim) does not establish that the
    payload came from deploy.py: copying shim/ into any user-writable
    directory laid out the same way makes the two paths match. With the real
    stat, the walk sees the tmp tree's true ownership."""
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 real_stat=True)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "not root" in result.stderr
    assert "deploy.py" in result.stderr
    assert not layout.bin.exists()


def test_an_approved_install_is_refused_on_a_world_writable_ancestor(tmp_path):
    """Root-owned is not enough if someone else can replace what is under it."""
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 stat_body="#!/bin/sh\nprintf '0 777\\n'\n")
    assert result.returncode == 3, result.stdout + result.stderr
    assert "mode 777" in result.stderr
    assert not layout.bin.exists()


def test_an_approved_install_is_refused_when_a_payload_file_is_not_root_owned(tmp_path):
    """A trusted directory chain does not make its CONTENTS trusted: a
    root-owned 0755 shim/ can hold a user-owned guard.sh, and every shim
    would then point at an inode its owner can still rewrite."""
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 stat_body=stat_stub_uid_for("*/guard.sh", "1000 755"))
    assert result.returncode == 3, result.stdout + result.stderr
    assert "guard.sh is owned by" in result.stderr
    assert "uid 1000" in result.stderr
    assert not layout.bin.exists()


def test_an_approved_install_is_refused_when_a_payload_file_is_a_symlink(tmp_path):
    """A symlink's target sits outside everything the ancestor walk just
    proved, so it is refused rather than followed."""
    layout = stamped_install(tmp_path)
    real_guard = tmp_path / "elsewhere-guard.sh"
    real_guard.write_text("#!/bin/sh\nexit 0\n")
    (layout.shim_dir / "guard.sh").unlink()
    os.symlink(str(real_guard), str(layout.shim_dir / "guard.sh"))
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 layout=layout, script=layout.script)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "is a symlink" in result.stderr
    assert not layout.bin.exists()


def test_an_approved_install_refuses_a_bashrc_in_a_writable_directory(tmp_path):
    """Validating only the final component leaves a race: in a writable
    directory another user could replace it as a symlink between the check
    and the write. The real stat sees the tmp tree's true ownership."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 layout=layout, real_stat=True)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "not root" in result.stderr
    assert layout.bashrc.read_text() == STOCK_BASHRC
    assert not layout.bin.exists()


def test_the_preview_notes_a_writable_directory_but_does_not_refuse(tmp_path):
    """A preview writes nothing, so there is no race to lose -- but staying
    silent would advertise a command the install then refuses."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    result, _l = run_install(tmp_path, ["--system", "--dry-run"], layout=layout, real_stat=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "will refuse" in result.stdout, result.stdout
    assert "not root" in result.stdout


def test_a_trusted_hook_directory_passes_the_chain_check(tmp_path):
    """The inverse, and the reason the check costs nothing in production:
    the system directories the stamped paths sit under are root-owned 0755,
    which is exactly what the stand-in reports."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0, layout=layout)
    assert result.returncode == 0, result.stdout + result.stderr
    assert BEGIN in layout.bashrc.read_text()


def test_an_approved_install_refuses_a_bashrc_owned_by_someone_else(tmp_path):
    """verify_bash_hook has bash source this file AS ROOT to prove the hook
    fires, and prepend_block preserves whatever is already in it -- so its
    owner chooses what runs during the deploy."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 layout=layout, stat_body=stat_stub_uid_for(str(layout.bashrc), "1000 644"))
    assert result.returncode == 3, result.stdout + result.stderr
    assert "uid 1000" in result.stderr
    assert "sourced as root to verify the hook fires" in result.stderr
    assert layout.bashrc.read_text() == STOCK_BASHRC
    assert not layout.bin.exists()


def test_an_approved_install_refuses_a_group_writable_bashrc(tmp_path):
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 layout=layout, stat_body=stat_stub_uid_for(str(layout.bashrc), "0 664"))
    assert result.returncode == 3, result.stdout + result.stderr
    assert "mode 664" in result.stderr
    assert not layout.bin.exists()


def test_uninstall_refuses_a_bashrc_owned_by_someone_else(tmp_path):
    """`--uninstall` never sets APPROVED; keying these checks off APPROVED
    once skipped the leaf ownership check on the teardown path, which then
    rewrote the file as root anyway. The flag answers "is this run about to
    write the file", which is the question that matters."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout,
                                 stat_body=stat_stub_uid_for(str(layout.bashrc), "1000 644"))
    assert result.returncode == 3, result.stdout + result.stderr
    assert "uid 1000" in result.stderr
    assert layout.bashrc.read_text() == STOCK_BASHRC


def test_uninstall_refuses_an_untrusted_bashrc_ancestor(tmp_path):
    """The ancestor check is fatal on the teardown too, not advisory: it
    rewrites the file, so the swap race applies."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout, real_stat=True)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "not root" in result.stderr
    assert layout.bashrc.read_text() == STOCK_BASHRC


def test_a_symlink_in_the_trusted_chain_is_refused(tmp_path):
    """`stat` follows a directory symlink but `dirname` does not, so a walk
    that resolved would check a root-owned TARGET and then continue up the
    LEXICAL parent, never visiting the target's real parent. The stand-in
    reports root/0755 for everything, so only the symlink check can fail."""
    real_dir = tmp_path / "realdir"
    real_dir.mkdir()
    link = tmp_path / "link"
    os.symlink(str(real_dir), str(link))
    layout = Layout(tmp_path, bashrc=link / "bashrc")
    layout.bashrc.write_text(STOCK_BASHRC)
    result, _l = run_install(tmp_path, ["--system"], fake_uid=0, layout=layout)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "is a symlink" in result.stderr
    assert "cannot be walked" in result.stderr


def test_wrapped_names_is_not_sourced_before_it_is_checked(tmp_path):
    """The systemd unit runs this script AS ROOT on every poll, so a swapped
    or user-owned wrapped_names.sh sourced ahead of the checks would get root
    code execution before anything could reject it. The staged copy is
    rigged to touch a canary; the assertion is that it does not appear."""
    layout = stamped_install(tmp_path)
    canary = tmp_path / "sourced-canary"
    (layout.shim_dir / "wrapped_names.sh").write_text(
        "SG_WRAPPED_NAMES='find grep du'\n: > '%s'\n" % canary)
    layout.bashrc.write_text(STOCK_BASHRC)
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 layout=layout, script=layout.script,
                                 stat_body=stat_stub_uid_for("*/wrapped_names.sh", "1000 644"))
    assert result.returncode == 3, result.stdout + result.stderr
    assert not canary.exists(), "wrapped_names.sh executed before it was rejected"


def test_wrapped_names_is_still_sourced_when_it_is_trusted(tmp_path):
    """The inverse: deferring the source must not stop it happening, or the
    shim farm is built from an empty name list."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0, layout=layout)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (layout.bin / "find").is_symlink()


def test_a_root_relink_from_a_checkout_is_refused(tmp_path):
    """`--relink` is what the unit runs AS ROOT. Run as root out of a
    checkout, link_farm would repoint every shim at that checkout's guard.sh
    -- handing its owner the code every user's shell executes."""
    layout = stamped_install(tmp_path, dest=tmp_path / "someones-checkout")
    layout.bin.mkdir(parents=True)
    result, layout = run_install(tmp_path, ["--relink"], fake_uid=0, layout=layout, script=layout.script)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "--relink" in result.stderr
    assert list(layout.bin.iterdir()) == []


def test_a_root_relink_from_the_deployed_copy_is_allowed(tmp_path):
    """The inverse, and the case the timer actually runs."""
    layout = stamped_install(tmp_path)
    result, layout = run_install(tmp_path, ["--relink"], fake_uid=0, layout=layout, script=layout.script)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (layout.bin / "find").is_symlink()
    assert os.path.realpath(str(layout.bin / "find")).startswith(str(layout.shim_dir))


def test_an_unprivileged_relink_from_a_checkout_still_works(tmp_path):
    """The test and debug path. A non-root run cannot write $PREFIX/bin on a
    real install anyway, so gating it would cost the workflow and buy
    nothing."""
    layout = stamped_install(tmp_path, dest=tmp_path / "someones-checkout")
    result, layout = run_install(tmp_path, ["--relink"], layout=layout, script=layout.script)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (layout.bin / "find").is_symlink()


def test_the_preview_advertises_a_teardown_that_actually_runs(tmp_path):
    """A preview must not advertise what the tool refuses: the teardown it
    offers names the DEPLOYED copy, never $HERE."""
    result, layout = run_install(tmp_path, ["--system", "--dry-run"])
    assert result.returncode == 0, result.stdout + result.stderr
    offered = [ln for ln in result.stdout.splitlines()
               if ln.lstrip("# ").strip().startswith("sh ")
               and "install.sh" in ln and "--uninstall" in ln]
    assert offered, result.stdout
    for line in offered:
        assert str(layout.shim_dir) in line, line
        assert "$HERE" not in line, line


def test_the_advertised_teardown_runs_from_the_deployed_copy(tmp_path):
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0, layout=layout)
    assert result.returncode == 0, result.stdout + result.stderr
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout, script=layout.script)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "walk-blocker" not in layout.bashrc.read_text()


def test_a_fifo_payload_entry_is_refused(tmp_path):
    """`stat -c '%u %a'` answers happily for a FIFO, so refusing symlinks and
    then reading uid and mode would let every other inode type through. The
    timeout is what makes the liveness half of this claim real."""
    layout = stamped_install(tmp_path)
    (layout.shim_dir / "guard.sh").unlink()
    os.mkfifo(str(layout.shim_dir / "guard.sh"))
    layout.bashrc.write_text(STOCK_BASHRC)
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 layout=layout, script=layout.script, timeout=30)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "not a" in result.stderr and "regular file" in result.stderr
    assert not layout.bin.exists()


def test_a_fifo_wrapped_names_is_refused_without_hanging(tmp_path):
    """Sourcing a fifo as root blocks forever, so this is a liveness property
    as much as a security one: the refusal has to come before the `.`."""
    layout = stamped_install(tmp_path)
    (layout.shim_dir / "wrapped_names.sh").unlink()
    os.mkfifo(str(layout.shim_dir / "wrapped_names.sh"))
    result, _l = run_install(tmp_path, ["--relink"], fake_uid=0, layout=layout,
                             script=layout.script, timeout=30)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "regular file" in result.stderr


def test_a_root_uninstall_validates_the_directory_it_sources_from(tmp_path):
    """load_wrapped_names() once checked only the file. If $HERE is writable
    by someone else, its owner can replace that root-owned file between the
    stat and the `.` that follows. Standalone `--uninstall` does not pass
    through require_deployed_copy(), so the check belongs in the function."""
    layout = stamped_install(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout,
                                 script=layout.script, real_stat=True)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "not root" in result.stderr
    assert layout.bashrc.read_text() == STOCK_BASHRC
    assert H.systemctl_calls(layout.toolbin) == [], (
        "a refusal before the units are touched must not touch them")


def test_a_relative_path_does_not_hang_the_trusted_chain_walk(tmp_path):
    """`dirname` on a relative path eventually returns `.`, and `dirname .`
    is `.` forever -- so an unanchored walk's only exit, reaching `/`, would
    never be taken. The schema admits only absolute paths, so the shape
    arrives from a hand-edited copy; the mechanism still has to terminate.
    The timeout is the assertion."""
    work = tmp_path / "work"
    layout = Layout(tmp_path, prefix=work, bashrc="bashrc")
    work.mkdir()
    (work / "bashrc").write_text(STOCK_BASHRC)
    result, _l = run_install(tmp_path, ["--system"], fake_uid=0,
                             layout=layout, cwd=str(work), timeout=30)
    assert result.returncode is not None


def test_a_relative_path_is_anchored_so_its_real_ancestors_are_checked(tmp_path):
    """Anchored rather than refused, because a relative path's real ancestors
    are exactly what needs checking: `bashrc` in a user-owned working
    directory must still be refused."""
    work = tmp_path / "work"
    layout = Layout(tmp_path, prefix=work, bashrc="bashrc")
    work.mkdir()
    (work / "bashrc").write_text(STOCK_BASHRC)
    result, _l = run_install(tmp_path, ["--system"], fake_uid=0,
                             layout=layout, cwd=str(work), timeout=30, real_stat=True)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "not root" in result.stderr
    assert (work / "bashrc").read_text() == STOCK_BASHRC


def test_the_preview_notes_a_bashrc_it_will_refuse(tmp_path):
    """A user-owned hook file must not give a CLEAN preview plus an
    advertised command that fails the instant approval is supplied."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    result, _l = run_install(tmp_path, ["--system", "--dry-run"], layout=layout,
                             stat_body=stat_stub_uid_for(str(layout.bashrc), "1000 644"))
    assert result.returncode == 0, result.stdout + result.stderr
    assert "will refuse" in result.stdout, result.stdout
    assert "uid 1000" in result.stdout
    assert "hooks.bash.file" in result.stdout, "the note names the key an operator would change"


def test_a_clean_bashrc_gets_no_preview_note(tmp_path):
    """The inverse: the note must not appear for an ordinary file, or it is
    noise the operator learns to skip past."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    result, _l = run_install(tmp_path, ["--system", "--dry-run"], layout=layout)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "will refuse" not in result.stdout


# --------------------------------------------------------------------------
# the audit directory (ADR-0025)
# --------------------------------------------------------------------------

def test_the_system_install_creates_the_audit_dir_for_its_reader_group(tmp_path):
    """root:<spool_group> 02750 (ADR-0025). ADR-0004's invariant is that a
    MONITORED ACCOUNT CANNOT WRITE the audit trail, and no group or other
    `w` still carries it; what changed is that one group reads and nobody
    else does. Mutation: drop the chgrp or the chmod in spool_assert_here()."""
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0)
    assert result.returncode == 0, result.stderr
    info = layout.spool.stat()
    mode = info.st_mode & 0o7777
    assert mode == 0o2750, oct(mode)
    assert not mode & 0o022, "never group/other writable"
    assert info.st_gid == os.getgid(), "the reader group is the stamped one"
    assert layout.audit.parent == layout.spool
    assert layout.audit.name == H.AUDIT_FILENAME


def test_the_relink_puts_the_audit_dir_mode_back_every_poll(tmp_path):
    """The hooks beside this are REPORTED and never repaired, because their
    files are the distribution's. This directory is ours, so a chmod that
    blinds the trail is corrected on the next poll."""
    installed, layout = run_install(tmp_path, ["--system"], fake_uid=0)
    assert installed.returncode == 0, installed.stderr
    assert (layout.spool.stat().st_mode & 0o7777) == 0o2750
    layout.spool.chmod(0o00750)
    result, layout = run_install(tmp_path, ["--relink"], fake_uid=0, layout=layout, script=layout.script)
    assert result.returncode == 0, result.stderr
    mode = layout.spool.stat().st_mode & 0o7777
    assert mode == 0o2750, "the relink must put its own directory back, not merely notice: %s" % oct(mode)


def test_a_relink_that_cannot_fix_the_audit_dir_still_relinks(tmp_path):
    """Non-fatal by construction: a directory this cannot repair must not
    take the relink -- and through ExecStartPre, the reaper -- down."""
    installed, layout = run_install(tmp_path, ["--system"], fake_uid=0)
    assert installed.returncode == 0, installed.stderr
    shutil.rmtree(str(layout.spool))
    layout.spool.write_text("not a directory\n")   # `install -d` cannot win this
    result, layout = run_install(tmp_path, ["--relink"], fake_uid=0, layout=layout, script=layout.script)
    assert result.returncode == 0, "a failed audit-dir repair must not fail the relink: %s" % result.stderr


def test_a_blocked_audit_dir_reaches_the_journal_by_name(tmp_path):
    """The correction is not the whole point; the RECORD is. A relink that
    silently put the mode back would lose the fact that somebody tried."""
    installed, layout = run_install(tmp_path, ["--system"], fake_uid=0)
    assert installed.returncode == 0, installed.stderr
    healthy, records = relink_with_a_recording_logger(tmp_path, layout, fake_uid=0, script=layout.script)
    assert healthy.returncode == 0, healthy.stderr
    assert not [r for r in records if r["action"] == "audit_dir" and r["state"] == "mode-corrected"], records

    layout.spool.chmod(0o755)
    result, records = relink_with_a_recording_logger(tmp_path, layout, fake_uid=0, script=layout.script)
    assert result.returncode == 0, result.stderr
    assert (layout.spool.stat().st_mode & 0o7777) == 0o2750
    assert [r for r in records if r["action"] == "audit_dir" and r["state"] == "mode-corrected"], (
        "the correction must reach journalctl -t walk-blocker: %s" % records)


def test_a_missing_spool_is_reported_absent_and_not_created(tmp_path):
    """The spool, and the marker inside it, are deploy.py's to create
    (ADR-0025). A root relink that finds none says so and makes nothing:
    a directory it made would carry no marker, so every later write would
    refuse it anyway."""
    installed, layout = run_install(tmp_path, ["--system"], fake_uid=0)
    assert installed.returncode == 0, installed.stderr
    shutil.rmtree(str(layout.spool))
    result, records = relink_with_a_recording_logger(tmp_path, layout, fake_uid=0, script=layout.script)
    assert result.returncode == 0, result.stderr
    states = [r["state"] for r in records if r["action"] == "audit_dir"]
    assert "absent" in states, records
    assert not layout.spool.exists(), "the relink created the spool"


def test_the_stub_shells_and_sink_are_what_the_harness_says(tmp_path):
    """The harness's own load-bearing claims, pinned: the stub bash really
    gates on SHLVL and SSH_CLIENT like the real one, and the neutralized sink
    really is unreachable, so every "no record" assertion above means what
    it says."""
    fake_bin = populate_bin(tmp_path / "bin", tools=())
    hook = tmp_path / "hook"
    hook.write_text("PATH=/hooked:$PATH\n")
    env = {"PATH": str(fake_bin), "WALK_BLOCKER_TEST_BASHRC": str(hook)}
    fired = subprocess.run([str(fake_bin / "bash"), "-c", "printf %s \"$PATH\""],
                           capture_output=True, text=True,
                           env=dict(env, SHLVL="0", SSH_CLIENT="x")).stdout
    assert fired.startswith("/hooked:")
    nested = subprocess.run([str(fake_bin / "bash"), "-c", "printf %s \"$PATH\""],
                            capture_output=True, text=True,
                            env=dict(env, SHLVL="2", SSH_CLIENT="x")).stdout
    assert not nested.startswith("/hooked:")
    assert not os.path.exists(NO_LOGGER)
    assert shutil.which(TEST_LOGGER) is None
    assert BASH_STUB_SOURCES_HOOK != BASH_STUB_IGNORES_HOOK
    assert ZSH_STUB_IGNORES_HOOK
    assert STAT_ROOT_755.strip().endswith("printf '0 755\\n'")
    assert FIXTURE_POLICY.mounts["/opt/site-tools"] == ("cheap", None)
    stage_walk_job(tmp_path / "p")
    assert (tmp_path / "p" / "walk-job").exists()

    # The systemctl stub: on PATH, never the real one, starting from "units
    # already gone", and modelling a disable as systemd does.
    stub = fake_bin / "systemctl"
    assert shutil.which("systemctl", path=str(fake_bin)) == str(stub)
    assert "#!/bin/sh\nstate=" in stub.read_text()
    assert H.systemctl_state(fake_bin) == H.SYSTEMCTL_DEFAULT_STATE

    def ctl(*argv):
        return subprocess.run([str(stub)] + list(argv), capture_output=True,
                              text=True, env=env)
    assert ctl("disable", "--now", "walk-blocker.timer").returncode == 1
    probe = ctl("is-active", "walk-blocker.timer")
    assert (probe.returncode, probe.stdout) == (3, "inactive\n")
    probe = ctl("show", "walk-blocker.timer", "--property=UnitFileState", "--value")
    assert (probe.returncode, probe.stdout) == (0, "\n")
    H.set_systemctl_state(fake_bin, TIMER_FILE="enabled", TIMER_ACTIVE="active")
    assert ctl("is-active", "walk-blocker.timer").stdout == "active\n"
    assert ctl("disable", "--now", "walk-blocker.timer").returncode == 0
    assert H.systemctl_state(fake_bin)["TIMER_FILE"] == "disabled"
    assert H.systemctl_state(fake_bin)["TIMER_ACTIVE"] == "inactive"
    # The order record: whether the hook block was there when each call ran.
    hook.write_text("%s\nx\n%s\n" % (BEGIN, END))
    ctl("stop", "walk-blocker.service")
    calls = H.systemctl_calls(fake_bin)
    assert calls[-1] == ("stop walk-blocker.service", True), calls
    assert calls[0] == ("disable --now walk-blocker.timer", False), calls
    # Kept across populate_bin(), which empties the directory every run.
    populate_bin(fake_bin, tools=())
    assert H.systemctl_state(fake_bin)["TIMER_FILE"] == "disabled"
    populate_bin(fake_bin, tools=(), systemctl=False)
    assert shutil.which("systemctl", path=str(fake_bin)) is None


def test_the_next_copy_dir_is_fresh_after_every_install(tmp_path):
    """Each unapproved run stands in for its own checkout; a directory reused
    across runs would let one run's stamped copy answer for another's."""
    layout = Layout(tmp_path)
    first = H.next_copy_dir(layout)
    stamped_install(tmp_path, dest=first, layout=layout)
    second = H.next_copy_dir(layout)
    assert second != first and not second.exists(), (first, second)


# --------------------------------------------------------------------------
# the mount report is on change, not on state (ADR-0019)
# --------------------------------------------------------------------------

STATE_NAME = "uncovered-mounts.state"


def _stateful_layout(tmp_path, **kw):
    """A layout whose spool exists, as the root relink's does after
    assert_audit_dir(): the report can remember what it said."""
    layout = Layout(tmp_path, **kw)
    layout.spool.mkdir(parents=True, exist_ok=True)
    return layout


def test_an_uncovered_mount_is_reported_once_not_every_poll(tmp_path):
    """The first relink names `/archive`; the second, with nothing changed,
    says nothing about mounts at all -- and the memory of what was said is a
    root-readable file in the spool, first line the boot it was written
    under."""
    layout = _stateful_layout(tmp_path)
    first, records = relink_with_a_recording_logger(tmp_path, layout)
    assert first.returncode == 0, first.stderr
    assert ("/archive", "nfs4", "expensive") in uncovered(records), records
    second, records = relink_with_a_recording_logger(tmp_path, layout)
    assert second.returncode == 0, second.stderr
    assert uncovered(records) == [], "a steady state must be silent: %s" % records
    lines = (layout.spool / STATE_NAME).read_text().splitlines()
    assert lines[0].startswith("boot "), lines
    assert "/archive nfs4" in lines[1:], lines


def test_a_mount_that_appears_uncovered_is_reported_when_it_appears(tmp_path):
    """A new remote export in the live table, and only it, is named on the
    poll it first appears -- ADR-0016's promise that a new resource is
    visible the moment it is guarded, kept without the repetition."""
    layout = _stateful_layout(tmp_path)
    relink_with_a_recording_logger(tmp_path, layout)
    layout.mount_table.write_text(FIXTURE_MOUNTS + "nas:/new /mnt/new nfs4 rw 0 0\n")
    result, records = relink_with_a_recording_logger(tmp_path, layout)
    assert result.returncode == 0, result.stderr
    assert uncovered(records) == [("/mnt/new", "nfs4", "expensive")], records


def test_a_mount_that_leaves_the_table_is_reported_unmounted_once(tmp_path):
    """The earlier line is answered: one `unmounted` record on the poll the
    mount is gone, then silence."""
    layout = _stateful_layout(tmp_path)
    layout.mount_table.write_text(FIXTURE_MOUNTS + "nas:/new /mnt/new nfs4 rw 0 0\n")
    relink_with_a_recording_logger(tmp_path, layout)
    layout.mount_table.write_text(FIXTURE_MOUNTS)
    result, records = relink_with_a_recording_logger(tmp_path, layout)
    assert result.returncode == 0, result.stderr
    assert uncovered(records) == [("/mnt/new", "nfs4", "unmounted")], records
    _result, records = relink_with_a_recording_logger(tmp_path, layout)
    assert uncovered(records) == [], records


def test_a_mount_newly_covered_by_an_override_is_reported_covered(tmp_path):
    """A rebuild that adds a `[[filesystems.mounts]]` row for `/archive` is
    what the earlier line asked for; the next relink says `covered`, once,
    with the mount still in the table."""
    layout = _stateful_layout(tmp_path)
    _result, records = relink_with_a_recording_logger(tmp_path, layout)
    assert ("/archive", "nfs4", "expensive") in uncovered(records), records

    covered = H.make_policy(mounts=dict(FIXTURE_POLICY.mounts, **{"/archive": ("expensive", 3)}))
    layout2 = Layout(tmp_path / "covered", spool=layout.spool, mount_table=layout.mount_table)
    stamped_install(tmp_path, dest=layout2.tmp_path / "copy", layout=layout2, policy=covered,
                    **{"derived.mount_overrides": H.render_shim_module.mount_overrides(covered)})
    result, records = relink_with_a_recording_logger(tmp_path, layout2, script=layout2.script)
    assert result.returncode == 0, result.stderr
    assert uncovered(records) == [("/archive", "nfs4", "covered")], records


def test_a_new_boot_reports_every_uncovered_mount_once_more(tmp_path):
    """A journal on volatile storage forgot the earlier line with the
    reboot; the memory's boot line is what makes the next relink say it
    again -- once, and nothing is called covered or unmounted against a
    table that changed for the reboot's own reasons."""
    layout = _stateful_layout(tmp_path)
    layout.mount_table.write_text(FIXTURE_MOUNTS + "nas:/new /mnt/new nfs4 rw 0 0\n")
    relink_with_a_recording_logger(tmp_path, layout)
    state = layout.spool / STATE_NAME
    lines = state.read_text().splitlines()
    lines[0] = "boot an-earlier-boot"
    state.write_text("\n".join(lines) + "\n")
    layout.mount_table.write_text(FIXTURE_MOUNTS)     # /mnt/new went with the reboot
    result, records = relink_with_a_recording_logger(tmp_path, layout)
    assert result.returncode == 0, result.stderr
    got = uncovered(records)
    assert ("/archive", "nfs4", "expensive") in got, got
    assert not [r for r in got if r[2] != "expensive"], got
    _result, records = relink_with_a_recording_logger(tmp_path, layout)
    assert uncovered(records) == [], records


def test_without_a_writable_spool_the_report_repeats_every_poll(tmp_path):
    """No memory, no dedup: the unprivileged debug relink, or a spool not yet
    created, reports the whole set each time rather than nothing."""
    layout = Layout(tmp_path)
    assert not layout.spool.exists()
    for _ in range(2):
        result, records = relink_with_a_recording_logger(tmp_path, layout)
        assert result.returncode == 0, result.stderr
        assert ("/archive", "nfs4", "expensive") in uncovered(records), records
    assert not (layout.spool / STATE_NAME).exists()


def test_the_install_forgets_what_an_earlier_install_reported(tmp_path):
    """The first poll after a fresh install names every mount on its default
    once; the audit trail beside the memory is left alone."""
    layout = _stateful_layout(tmp_path)
    state = layout.spool / STATE_NAME
    state.write_text("boot x\n/archive nfs4\n")
    layout.audit.write_text("")
    result, layout = run_install(tmp_path, ["--system"],
                                 fake_uid=0, layout=layout)
    assert result.returncode == 0, result.stderr
    assert not state.exists(), "the install kept an earlier install's memory"
    assert layout.audit.exists()


def test_the_uninstall_removes_the_memory_and_keeps_the_spool(tmp_path):
    layout = _stateful_layout(tmp_path)
    H.stage_spool(layout)
    layout.bin.mkdir(parents=True)
    state = layout.spool / STATE_NAME
    state.write_text("boot x\n/archive nfs4\n")
    layout.audit.write_text("")
    result, layout = run_install(tmp_path, ["--uninstall"], layout=layout, fake_uid=0)
    assert result.returncode == 0, result.stderr
    assert not state.exists()
    assert layout.spool.is_dir() and layout.audit.exists()
    assert "left in place" in result.stdout


@pytest.mark.parametrize("mode", ["--system", "--uninstall"])
@pytest.mark.parametrize("planted", ["files", "links"])
def test_install_and_uninstall_remove_both_memory_names_never_through_a_link(
        tmp_path, mode, planted):
    """The memory and its write-and-rename file both go, from the pinned
    spool, at an install and at an uninstall: a relink that stops between
    the create and the rename leaves the `.new` behind, and it is the
    installer's to take. A link at either name is removed and its target
    left alone. Mutation: drop the `.new` from either `rm -f`, and the
    matching case fails."""
    layout = _stateful_layout(tmp_path)
    H.stage_spool(layout)
    if mode == "--uninstall":
        layout.bin.mkdir(parents=True)
    sentinel = _sentinel(tmp_path)
    before = _sentinel_state(sentinel)
    for name in (STATE_NAME, STATE_NAME + ".new"):
        path = layout.spool / name
        if planted == "links":
            os.symlink(str(sentinel), str(path))
        else:
            path.write_text("boot x\n/archive nfs4\n")
    result, layout = run_install(tmp_path, [mode], fake_uid=0, layout=layout)
    assert result.returncode == 0, result.stdout + result.stderr
    for name in (STATE_NAME, STATE_NAME + ".new"):
        assert not os.path.lexists(str(layout.spool / name)), name
    assert _sentinel_state(sentinel) == before
    assert layout.spool.is_dir()


def test_the_memory_is_readable_like_the_spool_whatever_the_umask(tmp_path):
    """ADR-0019 says the memory is readable like the rest of the spool, which
    is 0640 for the reader group (ADR-0025); a root relink under a 077 umask
    would otherwise leave it 0600 and make that sentence true only by the
    accident of a 022 default."""
    layout = _stateful_layout(tmp_path)
    before = os.umask(0o077)
    try:
        result, _records = relink_with_a_recording_logger(tmp_path, layout)
    finally:
        os.umask(before)
    assert result.returncode == 0, result.stderr
    mode = stat.S_IMODE((layout.spool / STATE_NAME).stat().st_mode)
    assert mode == 0o640, oct(mode)


# --------------------------------------------------------------------------
# a standing condition is re-asserted on a slow cadence (ADR-0030)
# --------------------------------------------------------------------------

REASSERT = H.REASSERT_INTERVAL_S
SHELLS = ["dash", "bash"]

# A table with a second uncovered remote mount beside `/archive`.
TWO_UNCOVERED = FIXTURE_MOUNTS + "nas:/new /mnt/new nfs4 rw 0 0\n"
# A table with nothing uncovered at all: only the covered and cheap rows.
NOTHING_UNCOVERED = "".join(line + "\n" for line in FIXTURE_MOUNTS.splitlines()
                            if " /archive " not in line)


def _uptime():
    """The integer part of /proc/uptime, as install.sh reads it."""
    with open("/proc/uptime") as fh:
        return int(fh.read().split()[0].split(".")[0])


def _boot_id():
    with open("/proc/sys/kernel/random/boot_id") as fh:
        return fh.read().strip()


def _marked(records):
    """Every uncovered_mount record as (mount, fstype, state, reasserted),
    sorted, with `reasserted` None where the key is absent -- so a change
    record that grew a `"reasserted": false` would not pass for unmarked."""
    return sorted((r["mount"], r["fstype"], r["state"], r.get("reasserted"))
                  for r in records if r["action"] == "uncovered_mount")


def _state_lines(layout):
    return (layout.spool / STATE_NAME).read_text().splitlines()


def _set_asserted_line(layout, line):
    """Replace the memory's second line, or drop it when `line` is None
    (the v0.3.1 format, which had no clock)."""
    lines = _state_lines(layout)
    assert lines[1].startswith("asserted "), lines
    if line is None:
        del lines[1]
    else:
        lines[1] = line
    (layout.spool / STATE_NAME).write_text("\n".join(lines) + "\n")


def _asserted(layout):
    lines = _state_lines(layout)
    assert lines[0].startswith("boot "), lines
    word, _sep, value = lines[1].partition(" ")
    assert word == "asserted", lines
    return int(value)


def _relink(tmp_path, layout, shell=None):
    result, records = relink_with_a_recording_logger(
        tmp_path, layout, shell=shutil.which(shell) if shell else None)
    assert result.returncode == 0, result.stderr
    return records


def _need(shell):
    if not shutil.which(shell):
        pytest.skip("%s is not installed" % shell)


def test_the_memory_carries_the_clock_on_its_second_line(tmp_path):
    """`asserted N` is line 2, not a third field on the boot line, and it is
    stamped on the first poll with a value no earlier than the uptime read
    before that poll."""
    layout = _stateful_layout(tmp_path)
    before = _uptime()
    _relink(tmp_path, layout)
    lines = _state_lines(layout)
    assert lines[0].split() == ["boot", _boot_id()], lines
    assert _asserted(layout) >= before
    assert lines[2:] == ["/archive nfs4"], lines


@pytest.mark.parametrize("shell", SHELLS)
def test_a_standing_mount_is_not_reasserted_before_the_cadence(tmp_path, shell):
    """THE ORACLE, not yet due: two minutes (or a quarter of a short
    interval) short of it, the steady state is still silent. Mutation:
    re-assert on every poll, and this fails."""
    _need(shell)
    layout = _stateful_layout(tmp_path)
    _relink(tmp_path, layout, shell)
    stamp = _uptime() - (REASSERT - min(120, REASSERT // 4))
    _set_asserted_line(layout, "asserted %d" % stamp)
    records = _relink(tmp_path, layout, shell)
    assert _marked(records) == [], records
    assert _asserted(layout) == stamp, "a poll that is not due carries the clock"


@pytest.mark.parametrize("shell", SHELLS)
def test_a_standing_mount_is_reasserted_once_the_cadence_passes(tmp_path, shell):
    """THE ORACLE, due: one second past the interval, every standing mount
    is reported once more -- the same action and state, notice priority,
    marked `reasserted` -- and the next poll is silent again because the
    clock moved. Mutation: never re-assert, and this fails."""
    _need(shell)
    layout = _stateful_layout(tmp_path)
    layout.mount_table.write_text(TWO_UNCOVERED)
    _relink(tmp_path, layout, shell)
    standing = sorted(tuple(line.split()) for line in _state_lines(layout)[2:])
    assert standing == [("/archive", "nfs4"), ("/mnt/new", "nfs4")], standing
    _set_asserted_line(layout, "asserted %d" % (_uptime() - (REASSERT + 1)))
    before = _uptime()
    log = layout.tmp_path / "logger-calls.txt"
    calls = len(log.read_text().splitlines())
    records = _relink(tmp_path, layout, shell)
    assert _marked(records) == [(m, f, "expensive", True) for m, f in standing], records
    new_calls = log.read_text().splitlines()[calls:]
    marked_calls = [c for c in new_calls if '"reasserted":true' in c]
    assert len(marked_calls) == len(standing), new_calls
    assert all(" -p user.notice " in c for c in marked_calls), marked_calls
    assert _asserted(layout) >= before
    records = _relink(tmp_path, layout, shell)
    assert _marked(records) == [], "the clock did not move: %s" % records


def test_a_new_mount_on_a_due_poll_is_a_change_not_a_reassertion(tmp_path):
    """The poll the cadence falls due on is also the poll a new mount
    appears: the new one gets the change record only, the standing one the
    re-assertion only, and neither is said twice."""
    layout = _stateful_layout(tmp_path)
    _relink(tmp_path, layout)
    _set_asserted_line(layout, "asserted %d" % (_uptime() - (REASSERT + 1)))
    layout.mount_table.write_text(TWO_UNCOVERED)
    records = _relink(tmp_path, layout)
    assert _marked(records) == [("/archive", "nfs4", "expensive", True),
                                ("/mnt/new", "nfs4", "expensive", None)], records


def test_covered_and_unmounted_are_never_reasserted(tmp_path):
    """`covered` and `unmounted` answer an earlier line once; they are
    events, not standing conditions, and a due poll does not mark them."""
    layout = _stateful_layout(tmp_path)
    layout.mount_table.write_text(TWO_UNCOVERED)
    _relink(tmp_path, layout)
    _set_asserted_line(layout, "asserted %d" % (_uptime() - (REASSERT + 1)))
    layout.mount_table.write_text(FIXTURE_MOUNTS)       # /mnt/new is gone
    records = _relink(tmp_path, layout)
    assert _marked(records) == [("/archive", "nfs4", "expensive", True),
                                ("/mnt/new", "nfs4", "unmounted", None)], records

    _set_asserted_line(layout, "asserted %d" % (_uptime() - (REASSERT + 1)))
    covered = H.make_policy(mounts=dict(FIXTURE_POLICY.mounts, **{"/archive": ("expensive", 3)}))
    layout2 = Layout(tmp_path / "covered", spool=layout.spool, mount_table=layout.mount_table)
    stamped_install(tmp_path, dest=layout2.tmp_path / "copy", layout=layout2, policy=covered,
                    **{"derived.mount_overrides": H.render_shim_module.mount_overrides(covered)})
    result, records = relink_with_a_recording_logger(tmp_path, layout2, script=layout2.script)
    assert result.returncode == 0, result.stderr
    assert _marked(records) == [("/archive", "nfs4", "covered", None)], records


def test_an_empty_set_on_a_due_poll_says_nothing_and_moves_the_clock(tmp_path):
    """Nothing is standing, so nothing is re-asserted: no heartbeat record
    (ADR-0008, healthy is silent). The clock still advances."""
    layout = _stateful_layout(tmp_path, )
    layout.mount_table.write_text(NOTHING_UNCOVERED)
    records = _relink(tmp_path, layout)
    assert _marked(records) == [], records
    _set_asserted_line(layout, "asserted %d" % (_uptime() - (REASSERT + 1)))
    before = _uptime()
    records = _relink(tmp_path, layout)
    assert _marked(records) == [], records
    assert [r for r in records if r.get("reasserted")] == [], records
    assert _asserted(layout) >= before
    assert _state_lines(layout)[2:] == []


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("line", [
    None,                       # a v0.3.1 memory: no clock line at all
    "asserted notanumber",
    "asserted ",
    "asserted",
    "asserted 0089",            # a leading zero: octal to $(( )), fatal in dash
    "asserted " + "9" * 23,     # past what the shell's arithmetic holds
    "FUTURE",
], ids=["v0.3.1", "not-a-number", "empty", "no-value", "leading-zero",
        "overflow", "future"])
def test_an_unreadable_clock_reasserts_and_never_suppresses(tmp_path, shell, line):
    """A clock the relink cannot read is due, never "recently said". A parse
    failure that suppressed the line would be silence passing for health.
    Mutation: treat a parse failure as not due, and this fails."""
    _need(shell)
    layout = _stateful_layout(tmp_path)
    _relink(tmp_path, layout, shell)
    if line == "FUTURE":
        line = "asserted %d" % (_uptime() + 10 * REASSERT)
    _set_asserted_line(layout, line)
    before = _uptime()
    records = _relink(tmp_path, layout, shell)
    assert _marked(records) == [("/archive", "nfs4", "expensive", True)], records
    assert _asserted(layout) >= before
    assert _marked(_relink(tmp_path, layout, shell)) == []


def test_no_state_is_fresh_unmarked_then_silent(tmp_path):
    layout = _stateful_layout(tmp_path)
    records = _relink(tmp_path, layout)
    assert _marked(records) == [("/archive", "nfs4", "expensive", None)], records
    assert _marked(_relink(tmp_path, layout)) == []


@pytest.mark.parametrize("age", [REASSERT + 1, 60], ids=["overdue", "recent"])
def test_an_earlier_boot_is_fresh_unmarked_then_silent(tmp_path, age):
    """A clock under another boot's line is no clock, overdue or not: the
    set is asserted afresh, unmarked, and the clock restarts at this boot's
    uptime rather than carrying the other boot's value forward."""
    layout = _stateful_layout(tmp_path)
    _relink(tmp_path, layout)
    _set_asserted_line(layout, "asserted %d" % max(0, _uptime() - age))
    lines = _state_lines(layout)
    lines[0] = "boot an-earlier-boot"
    (layout.spool / STATE_NAME).write_text("\n".join(lines) + "\n")
    before = _uptime()
    records = _relink(tmp_path, layout)
    assert _marked(records) == [("/archive", "nfs4", "expensive", None)], records
    assert _asserted(layout) >= before
    assert _marked(_relink(tmp_path, layout)) == []


def test_after_an_install_the_first_poll_is_fresh_unmarked_then_silent(tmp_path):
    """The install removes the memory, overdue clock and all; the first root
    relink after it is a fresh assertion, not a re-assertion."""
    layout = _stateful_layout(tmp_path)
    (layout.spool / STATE_NAME).write_text(
        "boot %s\nasserted 1\n/archive nfs4\n" % _boot_id())
    installed, layout = run_install(tmp_path, ["--system"], fake_uid=0, layout=layout)
    assert installed.returncode == 0, installed.stdout + installed.stderr
    assert not (layout.spool / STATE_NAME).exists()
    for want in ([("/archive", "nfs4", "expensive", None)], []):
        result, records = relink_with_a_recording_logger(
            tmp_path, layout, fake_uid=0, script=layout.script)
        assert result.returncode == 0, result.stderr
        assert _marked(records) == want, records


def test_without_a_writable_spool_every_poll_is_unmarked(tmp_path):
    """No memory means no clock: the whole set on every poll, as ADR-0019
    has it, and never a `reasserted` line, which would claim a memory the
    relink does not have."""
    layout = Layout(tmp_path)
    assert not layout.spool.exists()
    for _ in range(3):
        records = _relink(tmp_path, layout)
        assert _marked(records) == [("/archive", "nfs4", "expensive", None)], records
    assert not layout.spool.exists()


def _drive_sg_report(tmp_path, *args, **kw):
    """Run install.sh's sg_report alone, with the constants it reads, and
    return the one record it logged as (priority, json). `shell=` names the
    shell to drive it with; the default is the harness's."""
    layout = stamped_install(tmp_path, dest=tmp_path / "sg-report-copy")
    text = layout.script.read_text()
    consts = [line for line in text.splitlines()
              if line.split("=", 1)[0] in ("SG_LOGGER", "SG_LOG_SIZE",
                                            "SG_REPORT_MOUNT_MAX",
                                            "SG_REPORT_FSTYPE_MAX")]
    assert len(consts) == 4, consts
    body = re.search(r"^sg_report\(\) \{\n.*?^\}\n", text, re.S | re.M).group(0)
    driver = tmp_path / "drive.sh"
    # `set -eu` as install.sh has it (its line near the top), so a path that
    # reads an unset variable aborts here as it would on the node.
    driver.write_text("set -eu\n" + "\n".join(consts) + "\n" + body + 'sg_report "$@"\n')
    bin_dir = tmp_path / "sg-report-bin"
    bin_dir.mkdir()
    log = tmp_path / "sg-report-calls.txt"
    write_stub(bin_dir / TEST_LOGGER, H.recording_logger_stub(log))
    driver.write_text(driver.read_text().replace("command -v logger",
                                                 "command -v %s" % TEST_LOGGER))
    shell = shutil.which(kw["shell"]) if kw.get("shell") else SH
    result = subprocess.run([shell, str(driver)] + list(args), capture_output=True,
                            text=True, timeout=30, env={"PATH": str(bin_dir)})
    assert result.returncode == 0, result.stderr
    calls = log.read_text().splitlines()
    assert len(calls) == 1, calls
    prio = calls[0].split(" -p ", 1)[1].split()[0]
    return prio, json.loads(calls[0].split("-- ", 1)[1])


def test_sg_report_marks_a_reassertion_and_nothing_else(tmp_path):
    prio, record = _drive_sg_report(tmp_path, "uncovered_mount", "/archive",
                                    "nfs4", "expensive", "reasserted")
    assert prio == "user.notice"
    assert record == {"layer": "shim", "action": "uncovered_mount",
                      "state": "expensive", "mount": "/archive",
                      "fstype": "nfs4", "reasserted": True}
    _prio, record = _drive_sg_report(tmp_path / "plain", "uncovered_mount",
                                     "/archive", "nfs4", "expensive")
    assert "reasserted" not in record, record


@pytest.mark.parametrize("fifth", ["true", "Reasserted", "", "reasserted "])
def test_sg_report_refuses_any_other_fifth_argument(tmp_path, fifth):
    prio, record = _drive_sg_report(tmp_path, "uncovered_mount", "/archive",
                                    "nfs4", "expensive", fifth)
    assert record == {"layer": "shim", "action": "caller-bug",
                      "state": "caller-bug"}, record
    # Every caller-bug record is at warning, whatever its form (issue #189).
    assert prio == "user.warning", prio


# --------------------------------------------------------------------------
# the spool is pinned before anything is written into it (ADR-0025)
# --------------------------------------------------------------------------

def _installed(tmp_path):
    installed, layout = run_install(tmp_path, ["--system"], fake_uid=0)
    assert installed.returncode == 0, installed.stdout + installed.stderr
    return layout


def _states(records):
    return [r["state"] for r in records if r["action"] == "audit_dir"]


@pytest.mark.parametrize("shell", ["dash", "bash"])
def test_the_relink_puts_a_0755_spool_back_to_2750_with_its_group(tmp_path, shell):
    """The migration a node goes through at its next poll: an old spool at
    0755 with some other group comes back root:<spool_group> 02750, and each
    correction is journalled under its own word. Under both shells.

    The wrong group is MODELLED -- a non-root test has no second group to
    chgrp to -- by a stat that reports STALE_GID until the real chgrp has
    run. Mutations: drop the chgrp line, or the `group-corrected` report, and
    the group assertion or the record assertion fails."""
    if not shutil.which(shell):
        pytest.skip("%s is not installed" % shell)
    layout = _installed(tmp_path)
    layout.spool.chmod(0o00755)
    flag = tmp_path / "chgrp-ran"
    result, records = relink_with_a_recording_logger(
        tmp_path, layout, fake_uid=0, script=layout.script,
        shell=shutil.which(shell), chgrp_flag=flag,
        stat_body=H.stat_stub(stale_gid_until=flag))
    assert result.returncode == 0, result.stderr
    info = layout.spool.stat()
    assert stat.S_IMODE(info.st_mode) == 0o2750, oct(info.st_mode)
    assert info.st_gid == os.getgid()
    assert flag.exists(), "the relink never ran chgrp"
    states = _states(records)
    assert "mode-corrected" in states, records
    assert "group-corrected" in states, records


def test_a_spool_whose_group_really_differs_is_chgrped_back(tmp_path):
    """The same correction against a REAL group change, where the test user
    has a second group to make it with; skipped, visibly, where not."""
    others = [g for g in os.getgroups() if g != os.getgid()]
    if not others:
        pytest.skip("the test user has no supplementary group to chgrp to")
    layout = _installed(tmp_path)
    os.chown(str(layout.spool), -1, others[0])
    result, records = relink_with_a_recording_logger(
        tmp_path, layout, fake_uid=0, script=layout.script)
    assert result.returncode == 0, result.stderr
    assert layout.spool.stat().st_gid == os.getgid()
    assert "group-corrected" in _states(records), records


def test_a_reader_group_that_does_not_resolve_still_relinks(tmp_path):
    """Measured: `chgrp` to a name NSS does not know exits 1 with "invalid
    group" under dash and bash alike. The relink journals it and carries on
    -- through ExecStartPre, a relink that stopped here would stop nothing,
    but a Layer 1 reconcile that failed over its own directory's group would
    still be a reconcile that did not happen."""
    layout = _installed(tmp_path)
    stamped_install(tmp_path, dest=layout.shim_dir, layout=layout,
                    **{"install.spool_group": "no-such-group-wbtest"})
    result, records = relink_with_a_recording_logger(
        tmp_path, layout, fake_uid=0, script=layout.script)
    assert result.returncode == 0, result.stderr
    assert "group-failed" in _states(records), records
    assert layout.shims() == {"find", "grep"}


def test_a_spool_owned_by_someone_else_gets_no_write_and_no_chmod(tmp_path):
    """`owner-not-root`: reported, and nothing else. No mode change, no
    state file -- the memory is written only into a spool that is ours.
    Mutation: write the state through the path again, ungated, and the
    state file appears."""
    layout = _installed(tmp_path)
    layout.spool.chmod(0o00755)
    result, records = relink_with_a_recording_logger(
        tmp_path, layout, fake_uid=0, script=layout.script,
        stat_body=H.stat_stub(spool_owner=4242))
    assert result.returncode == 0, result.stderr
    assert "owner-not-root" in _states(records), records
    assert stat.S_IMODE(layout.spool.stat().st_mode) == 0o755, "chmod'd a spool that is not ours"
    assert not (layout.spool / STATE_NAME).exists(), "wrote into a spool that is not ours"
    assert not (layout.spool / (STATE_NAME + ".new")).exists()
    assert ("/archive", "nfs4", "expensive") in uncovered(records), (
        "no memory is not no report: %s" % records)


def _sentinel(tmp_path):
    sentinel = tmp_path / "sentinel"
    sentinel.write_text("not the walk-blocker's\n")
    sentinel.chmod(0o600)
    return sentinel


def _sentinel_state(sentinel):
    info = os.lstat(str(sentinel))
    return (sentinel.read_bytes(), stat.S_IMODE(info.st_mode), info.st_gid)


def _swap_in_a_trap(layout, sentinel, marker=True):
    """The attack: rename the spool aside and put a directory in its place
    holding links named like everything a writer writes, each at the
    sentinel. The replacement is the test user's, which under the fake root
    is "ours" -- so the pin accepts it, and the proof is that no write into
    it follows a link."""
    layout.spool.rename(str(layout.spool) + ".aside")
    layout.spool.mkdir()
    if marker:
        # The marker a real attacker cannot plant -- it is root's, in a
        # directory only root writes -- standing in here so that the NEXT
        # layer down, no write following a link, is what this test proves.
        H.stage_spool(layout)
    for name in (H.AUDIT_FILENAME, STATE_NAME, STATE_NAME + ".new",
                 "linked-names.state", "linked-names.state.new",
                 "reaper-audit.jsonl", "reaper-state.json",
                 "reaper-state.json.tmp"):
        os.symlink(str(sentinel), str(layout.spool / name))


def test_the_relink_writes_no_link_planted_in_a_swapped_spool(tmp_path):
    """Every name the relink writes is a link at a sentinel; the sentinel's
    bytes, mode and group are unchanged afterwards. Mutation: replace the
    `rm -f` and the noclobber create with `: > "./$_um_state.new"`, and
    the sentinel is truncated (proved by hand in the worktree)."""
    layout = _installed(tmp_path)
    sentinel = _sentinel(tmp_path)
    _swap_in_a_trap(layout, sentinel)
    before = _sentinel_state(sentinel)
    result, _records = relink_with_a_recording_logger(
        tmp_path, layout, fake_uid=0, script=layout.script)
    assert result.returncode == 0, result.stderr
    assert _sentinel_state(sentinel) == before
    assert not (layout.spool / STATE_NAME).is_symlink(), "the memory went through the link"
    assert not (layout.spool / "linked-names.state").is_symlink(), (
        "the linked-set memory went through the link")


def test_a_spool_that_is_a_link_to_a_directory_leaves_the_target_alone(tmp_path):
    """`symlink`: reported, and the target keeps its mode and group -- chmod
    and chgrp follow a link, which is exactly why neither is aimed at a
    spool that is one. Mutation: assert the mode through the path, the old
    `install -d -m` way, and the target becomes 2750."""
    layout = _installed(tmp_path)
    target = tmp_path / "elsewhere"
    target.mkdir()
    target.chmod(0o755)
    shutil.rmtree(str(layout.spool))
    os.symlink(str(target), str(layout.spool))
    before = (stat.S_IMODE(target.stat().st_mode), target.stat().st_gid)
    result, records = relink_with_a_recording_logger(
        tmp_path, layout, fake_uid=0, script=layout.script)
    assert result.returncode == 0, result.stderr
    assert "symlink" in _states(records), records
    assert (stat.S_IMODE(target.stat().st_mode), target.stat().st_gid) == before
    assert not (target / STATE_NAME).exists(), "the memory was written through the link"


def test_a_root_owned_sibling_renamed_into_the_spools_name_is_left_alone(tmp_path):
    """The rename ADR-0025 closes: a group that can write the spool's parent
    moves the real spool aside and renames another root-owned directory
    into its name. That directory is root's and a directory, so it passes
    every check but one -- it carries no marker, which stayed with the real
    spool. Its mode, group and contents are unchanged after the relink, and
    the refusal is journalled as `unmarked`. (In CI the sibling is the test
    user's, standing in for root through the fake `id` and stat.) Mutation:
    skip the marker test in in_spool() and the sibling becomes 2750."""
    layout = _installed(tmp_path)
    sibling = tmp_path / "sibling"
    sibling.mkdir()
    (sibling / "somebody-elses.log").write_text("not the walk-blocker's\n")
    sibling.chmod(0o700)
    layout.spool.rename(str(tmp_path / "spool.aside"))
    sibling.rename(str(layout.spool))
    before = (stat.S_IMODE(layout.spool.stat().st_mode), layout.spool.stat().st_gid,
              sorted(os.listdir(str(layout.spool))),
              (layout.spool / "somebody-elses.log").read_bytes())
    result, records = relink_with_a_recording_logger(
        tmp_path, layout, fake_uid=0, script=layout.script)
    assert result.returncode == 0, result.stderr
    assert "unmarked" in _states(records), records
    after = (stat.S_IMODE(layout.spool.stat().st_mode), layout.spool.stat().st_gid,
             sorted(os.listdir(str(layout.spool))),
             (layout.spool / "somebody-elses.log").read_bytes())
    assert after == before
    assert ("/archive", "nfs4", "expensive") in uncovered(records), (
        "an unmarked spool has no memory, not no report: %s" % records)


def test_the_real_spool_renamed_aside_keeps_its_marker(tmp_path):
    """The other half of why the marker works: it moves with the directory,
    so the real spool is still recognizable wherever it went, and the name
    it left is not."""
    layout = _installed(tmp_path)
    aside = tmp_path / "spool.aside"
    layout.spool.rename(str(aside))
    assert (aside / H.SPOOL_MARKER).is_file()


def test_the_three_spool_marker_literals_agree():
    """deploy.py writes it, install.sh and reaper.py require it: one name."""
    text = open(os.path.join(ROOT, "node", "shim", "install.sh")).read()
    assert "\nSG_SPOOL_MARKER=%s\n" % H.SPOOL_MARKER in text
    for name in ("deploy.py", "reaper.py"):
        src = open(os.path.join(ROOT, "node", name)).read()
        assert '\nSPOOL_MARKER = "%s"\n' % H.SPOOL_MARKER in src, name


# --------------------------------------------------------------------------
# the uninstall disarms the timer before it strips anything (issue #68)
# --------------------------------------------------------------------------

def _hooked_layout(tmp_path, **state):
    """A root --system install, with the systemctl stub set to `state` --
    which deploy.py's `enable --now` would leave as enabled and active."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    if state:
        H.set_systemctl_state(layout.toolbin, **state)
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0, layout=layout)
    assert result.returncode == 0, result.stdout + result.stderr
    assert BEGIN in layout.bashrc.read_text()
    # The install READS the timer's state to say whether it is armed (issue
    # #105) and changes nothing. Its reads are cleared from the log, so a
    # test of what the uninstall then calls sees the uninstall's calls only.
    # missing_ok: an install that made no read leaves no log to clear.
    calls = [argv for argv, _block in H.systemctl_calls(layout.toolbin)]
    assert set(calls) <= TIMER_READS, "the install touched the units: %r" % calls
    H.systemctl_paths(layout.toolbin)[1].unlink(missing_ok=True)
    return layout


TIMER_READS = {"is-active walk-blocker.timer",
               "show walk-blocker.timer --property=UnitFileState --value"}


ARMED = {"TIMER_FILE": "enabled", "TIMER_ACTIVE": "active",
         "SERVICE_ACTIVE": "active"}


@pytest.mark.parametrize("shell", ["dash", "bash"])
def test_the_next_poll_after_an_uninstall_does_not_rebuild_the_farm(tmp_path, shell):
    """The oracle for issue #68. The uninstall stripped the hooks and removed
    $BIN while the timer stayed armed, and the next poll's ExecStartPre
    relink rebuilt $BIN under a "removed" line. The poll is simulated as
    systemd would run it: only if the timer is still enabled or active.

    Fails without the fix: no systemctl call is made, the poll runs, and
    $BIN is back."""
    if not shutil.which(shell):
        pytest.skip("%s is not installed" % shell)
    layout = _hooked_layout(tmp_path, **ARMED)
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout,
                                 script=layout.script, shell=shutil.which(shell))
    assert result.returncode == 0, result.stdout + result.stderr
    assert not layout.bin.exists()

    state = H.systemctl_state(layout.toolbin)
    if state["TIMER_FILE"] == "enabled" or state["TIMER_ACTIVE"] == "active":
        _r, layout = run_install(tmp_path, ["--relink"], fake_uid=0, layout=layout,
                                 script=layout.script, shell=shutil.which(shell))
    assert not layout.bin.exists(), (
        "the next poll rebuilt the farm the uninstall said it removed")
    assert state == dict(ARMED, QUIRK="", TIMER_FILE="disabled", TIMER_ACTIVE="inactive",
                         SERVICE_ACTIVE="inactive"), state

    calls = H.systemctl_calls(layout.toolbin)
    argvs = [argv for argv, _block in calls]
    assert "disable --now walk-blocker.timer" in argvs, calls
    assert "stop walk-blocker.service" in argvs, calls
    for argv, block in calls:
        if argv in ("disable --now walk-blocker.timer", "stop walk-blocker.service"):
            assert block, "%r ran after the hook block was stripped" % argv
    assert argvs.index("disable --now walk-blocker.timer") < argvs.index(
        "stop walk-blocker.service"), argvs
    assert BEGIN not in layout.bashrc.read_text()
    assert "Layer 2" in result.stdout and "not running" in result.stdout, result.stdout
    assert "python3 deploy.py --system" in result.stdout, result.stdout


def test_an_uninstall_after_the_units_are_removed_succeeds(tmp_path):
    """deploy.py --uninstall's sequence: it disables and stops the units,
    removes their files and reloads, THEN runs this. The disable fails on a
    unit that no longer exists, and that is not a refusal."""
    layout = _hooked_layout(tmp_path)
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0,
                                 layout=layout, script=layout.script)
    assert result.returncode == 0, result.stdout + result.stderr
    assert not layout.bin.exists()
    assert BEGIN not in layout.bashrc.read_text()
    assert "disable --now walk-blocker.timer" in [
        argv for argv, _b in H.systemctl_calls(layout.toolbin)]
    assert result.stderr == "", "a gone unit is not news: %r" % result.stderr
    # A unit with no file is not "disabled": the line claims only what every
    # state units_are_down accepts ('', disabled, static, masked) makes true.
    assert "walk-blocker.timer is stopped and not enabled" in result.stdout
    assert "disabled" not in result.stdout


@pytest.mark.parametrize("quirk, absent", [
    ("sticky-active", False),   # is-active still says active after the disable
    ("show-fails", False),      # the enablement read exits non-zero
    ("", True),                 # systemctl is not on PATH
    ("bus-error", False),       # every call prints nothing and fails
    ("half-disable", False),    # stopped, but still enabled
], ids=["still-active", "show-fails", "no-systemctl", "bus-error", "half-disable"])
def test_an_uninstall_that_cannot_confirm_the_timer_is_down_strips_nothing(
        tmp_path, quirk, absent):
    """Indeterminate is not down. Every one of these leaves a timer that can
    fire --relink over the stripped hooks, so the uninstall refuses with
    everything still in place, and says the timer may be half-disarmed."""
    layout = _hooked_layout(tmp_path, QUIRK=quirk, **ARMED)
    before = {p: p.read_text() for p in (layout.bashrc, layout.zshenv, layout.fishconf)}
    farm = sorted(os.listdir(str(layout.bin)))
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout,
                                 script=layout.script, systemctl_absent=absent)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "half-disarmed" in result.stderr, result.stderr
    assert "Nothing has been stripped" in result.stderr, result.stderr
    assert {p: p.read_text() for p in before} == before
    assert sorted(os.listdir(str(layout.bin))) == farm
    assert "removed from" not in result.stdout


def test_a_non_root_uninstall_touches_no_unit(tmp_path):
    layout = _hooked_layout(tmp_path, **ARMED)
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=1000,
                                 layout=layout, script=layout.script)
    assert result.returncode == 3, result.stdout + result.stderr
    assert H.systemctl_calls(layout.toolbin) == []
    assert H.systemctl_state(layout.toolbin) == dict(H.SYSTEMCTL_DEFAULT_STATE, **ARMED)


def _stamped_deploy():
    from _deploy_helpers import load_stamped_deploy, site_values as deploy_values
    return load_stamped_deploy(deploy_values())


def test_the_unit_literals_are_deploy_pys():
    """install.sh names the units it disables as literals; deploy.py installs
    them under its own. A rename on one side would disable nothing."""
    deploy = _stamped_deploy()
    text = open(INSTALL_SH).read()
    assert "\nSG_TIMER_UNIT=%s\n" % deploy.TIMER_UNIT in text
    assert "\nSG_SERVICE_UNIT=%s\n" % deploy.SERVICE_UNIT in text


def _state_word_cases():
    cases = []
    for word, down in (("inactive", True), ("failed", True), ("unknown", True),
                       ("not-found", True), ("active", False), ("activating", False),
                       ("deactivating", False), ("reloading", False), ("", False)):
        cases.append(pytest.param(word, "inactive", 0, "", down,
                                  id="timer-%s" % (word or "empty")))
        cases.append(pytest.param("inactive", word, 0, "", down,
                                  id="service-%s" % (word or "empty")))
    for rc, word, down in ((0, "", True), (0, "disabled", True), (0, "static", True),
                           (0, "masked", True), (0, "enabled", False),
                           (0, "enabled-runtime", False), (0, "linked", False),
                           (1, "", False), (1, "disabled", False)):
        cases.append(pytest.param("inactive", "inactive", rc, word, down,
                                  id="show-%d-%s" % (rc, word or "empty")))
    return cases


@pytest.mark.parametrize("timer_word, service_word, show_rc, show_word, down",
                         _state_word_cases())
def test_the_state_words_agree_with_deploy_py(tmp_path, monkeypatch, timer_word,
                                              service_word, show_rc, show_word, down):
    """The same answers, read by deploy.py's _units_are_down() and by
    install.sh, reach the same verdict -- so the two halves of one teardown
    cannot drift into one accepting a state the other refuses. is-active
    always exits 3 here, so a check that read its status instead of its word
    would wave the live states through."""
    deploy = _stamped_deploy()

    def fake_run(cmd, check=True, capture=True, dry_run=False, env=None):
        if cmd[:2] == ["systemctl", "is-active"]:
            word = timer_word if cmd[2] == deploy.TIMER_UNIT else service_word
            return subprocess.CompletedProcess(cmd, 3, word + "\n", "")
        assert cmd[:2] == ["systemctl", "show"], cmd
        return subprocess.CompletedProcess(cmd, show_rc, show_word + "\n", "")
    monkeypatch.setattr(deploy, "run", fake_run)
    assert (deploy._units_are_down({}) == 0) is down

    body = ("#!/bin/sh\n"
            "case $1 in\n"
            "  is-active) case $2 in *.timer) printf '%%s\\n' '%s' ;;"
            " *) printf '%%s\\n' '%s' ;; esac; exit 3 ;;\n"
            "  show) printf '%%s\\n' '%s'; exit %d ;;\n"
            "esac\nexit 0\n" % (timer_word, service_word, show_word, show_rc))
    layout = _hooked_layout(tmp_path)
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout,
                                 script=layout.script, systemctl_body=body)
    assert result.returncode == (0 if down else 3), result.stdout + result.stderr
    assert layout.bin.exists() is not down


# --------------------------------------------------------------------------
# coverage drift is a standing condition, remembered as a high-water linked
# set (ADR-0031)
# --------------------------------------------------------------------------

LINKED = "linked-names.state"
ALL_TOOLS = ("find", "grep", "du")
TWO_TOOLS = ("find", "grep")


def _sh(shell):
    _need(shell)
    return shutil.which(shell)


def _drift_install(tmp_path, shell, tools=ALL_TOOLS, layout=None):
    """A root --system install, which seeds the memory with what it linked."""
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0, tools=tools,
                                 layout=layout, shell=_sh(shell))
    assert result.returncode == 0, result.stdout + result.stderr
    return layout


def _drift_relink(tmp_path, layout, shell, tools=ALL_TOOLS):
    """A root relink from the deployed copy, as the unit runs it. Returns
    `(stdout, [(state, reasserted)])` for every coverage_change record, with
    `reasserted` None where the key is absent."""
    result, records = relink_with_a_recording_logger(
        tmp_path, layout, tools=tools, fake_uid=0, script=layout.script,
        shell=_sh(shell))
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout, _drift(records)


def _drift(records):
    return [(r["state"], r.get("reasserted"))
            for r in records if r["action"] == "coverage_change"]


def _memory(layout):
    return (layout.spool / LINKED).read_text().splitlines()


def _memory_names(layout):
    return _memory(layout)[3:]


def _set_memory_line(layout, index, line):
    lines = _memory(layout)
    lines[index] = line
    (layout.spool / LINKED).write_text("\n".join(lines) + "\n")


def _make_due(layout):
    _set_memory_line(layout, 1, "asserted %d" % (_uptime() - (REASSERT + 1)))


def _make_recent(layout):
    # Elapsed zero: the whole interval is margin, however short a freshly
    # booted runner makes it.
    _set_memory_line(layout, 1, "asserted %d" % _uptime())


def _memory_asserted(layout):
    word, _sep, value = _memory(layout)[1].partition(" ")
    assert word == "asserted", _memory(layout)
    return int(value)


def _du_standing(tmp_path, shell):
    """An install that linked find, grep and du; then a relink on which du
    has gone, which writes the change record. du is now standing."""
    layout = _drift_install(tmp_path, shell)
    assert _memory(layout)[2:] == ["seeded system", "find", "grep", "du"]
    _out, drift = _drift_relink(tmp_path, layout, shell, tools=TWO_TOOLS)
    assert drift == [("unwrapped-1", None)], drift
    assert "du" in _memory_names(layout)
    return layout


@pytest.mark.parametrize("shell", SHELLS)
def test_the_install_seeds_the_memory_with_what_it_linked(tmp_path, shell):
    """Line by line: this boot, the clock, `seeded system`, then the table
    names this install linked, in table order -- never walk-job."""
    before = _uptime()
    layout = _drift_install(tmp_path, shell)
    lines = _memory(layout)
    assert lines[0].split() == ["boot", _boot_id()], lines
    assert _memory_asserted(layout) >= before
    assert lines[2:] == ["seeded system", "find", "grep", "du"], lines
    assert "walk-job" not in lines


@pytest.mark.parametrize("shell", SHELLS)
def test_a_standing_name_is_reasserted_once_the_cadence_passes(tmp_path, shell):
    """THE ORACLE, due (1). du was linked at the install and is not linked
    now: one `coverage_change unwrapped-1`, marked, and the name on stdout.
    Mutation: drop the re-assertion, and this fails."""
    layout = _du_standing(tmp_path, shell)
    _make_due(layout)
    out, drift = _drift_relink(tmp_path, layout, shell, tools=TWO_TOOLS)
    assert drift == [("unwrapped-1", True)], drift
    assert "walk-blocker: linked since the last install, not linked now: du\n" in out, out


@pytest.mark.parametrize("shell", SHELLS)
def test_a_standing_name_is_not_reasserted_before_the_cadence(tmp_path, shell):
    """THE ORACLE, not due (2). Mutation: re-assert on every poll, and this
    fails."""
    layout = _du_standing(tmp_path, shell)
    _make_recent(layout)
    stamp_before = _memory_asserted(layout)
    out, drift = _drift_relink(tmp_path, layout, shell, tools=TWO_TOOLS)
    assert drift == [], drift
    assert "not linked now" not in out, out
    assert _memory_asserted(layout) == stamp_before, "a poll that is not due carries the clock"


@pytest.mark.parametrize("shell", SHELLS)
def test_a_table_name_never_linked_is_not_drift(tmp_path, shell):
    """(3) du was never on this node: not linked by the install, not linked
    now. The table wraps a dozen names a node may never have, so "the table
    minus what is linked" is a constant, not drift. Mutation: compute
    standing as the table minus the linked set, and this fails."""
    layout = _drift_install(tmp_path, shell, tools=TWO_TOOLS)
    assert _memory_names(layout) == ["find", "grep"]
    _make_due(layout)
    out, drift = _drift_relink(tmp_path, layout, shell, tools=TWO_TOOLS)
    assert drift == [], drift
    assert "not linked now" not in out, out


@pytest.mark.parametrize("shell", SHELLS)
def test_an_install_without_a_name_answers_its_drift(tmp_path, shell):
    """(4) The memory lists du; an install runs with du absent; a due relink
    after it reports nothing, and the memory is the install's own. A tool
    missing at the install is not drift. Mutation: carry the memory forward
    across --system, and this fails."""
    layout = _du_standing(tmp_path, shell)
    layout = _drift_install(tmp_path, shell, tools=TWO_TOOLS, layout=layout)
    assert _memory(layout)[2:] == ["seeded system", "find", "grep"], _memory(layout)
    _make_due(layout)
    _out, drift = _drift_relink(tmp_path, layout, shell, tools=TWO_TOOLS)
    assert drift == [], drift
    assert _memory(layout)[2:] == ["seeded system", "find", "grep"]


@pytest.mark.parametrize("shell", SHELLS)
def test_a_new_boot_keeps_the_memory_and_makes_the_reassertion_due(tmp_path, shell):
    """(5) A memory written under another boot, du standing, its clock
    recent: re-asserted, because a volatile journal forgot the earlier line,
    and du is still remembered, because a tool missing before a reboot is
    missing after it. Mutations: reset the memory at a new boot, or ignore
    the boot line, and this fails."""
    layout = _du_standing(tmp_path, shell)
    _make_recent(layout)
    _set_memory_line(layout, 0, "boot an-earlier-boot")
    _out, drift = _drift_relink(tmp_path, layout, shell, tools=TWO_TOOLS)
    assert drift == [("unwrapped-1", True)], drift
    assert "du" in _memory_names(layout), _memory(layout)
    assert _memory(layout)[0].split() == ["boot", _boot_id()]
    assert _memory(layout)[2] == "seeded system"


@pytest.mark.parametrize("shell", SHELLS)
def test_the_memory_is_a_high_water_mark(tmp_path, shell):
    """(6) Installed without du; du appears and a relink links it; du
    vanishes. The vanishing poll writes the change record, the next
    not-due poll nothing, the next due poll the re-assertion. Mutations:
    keep the memory as the last --system's set only, or as the last
    relink's set, and the re-assertion is missing."""
    layout = _drift_install(tmp_path, shell, tools=TWO_TOOLS)
    _out, drift = _drift_relink(tmp_path, layout, shell, tools=ALL_TOOLS)
    assert drift == [], drift
    assert _memory_names(layout) == ["find", "grep", "du"], _memory(layout)
    _out, drift = _drift_relink(tmp_path, layout, shell, tools=TWO_TOOLS)
    assert drift == [("unwrapped-1", None)], "the vanishing poll: %s" % drift
    _out, drift = _drift_relink(tmp_path, layout, shell, tools=TWO_TOOLS)
    assert drift == [], "a poll that is not due: %s" % drift
    _make_due(layout)
    out, drift = _drift_relink(tmp_path, layout, shell, tools=TWO_TOOLS)
    assert drift == [("unwrapped-1", True)], "the due poll: %s" % drift
    assert out.count("not linked now: du\n") == 1, out
    assert _memory(layout)[2] == "seeded system"


@pytest.mark.parametrize("shell", SHELLS)
def test_several_standing_names_are_one_record_counted(tmp_path, shell):
    """(7) Four names standing: one record, `unwrapped-4`, and the names on
    stdout. The due poll unlinks nothing, so a count taken from link_farm's
    own drops would be zero. Mutations: one record per name, or N taken
    from _dropped, and this fails."""
    tools = ("find", "grep", "du", "rg", "fd")
    layout = _drift_install(tmp_path, shell, tools=tools)
    _out, drift = _drift_relink(tmp_path, layout, shell, tools=("find",))
    assert drift == [("unwrapped-4", None)], drift
    _make_due(layout)
    out, drift = _drift_relink(tmp_path, layout, shell, tools=("find",))
    assert drift == [("unwrapped-4", True)], drift
    line = next(l for l in out.splitlines() if "not linked now:" in l)
    assert sorted(line.split(":", 2)[2].split()) == ["du", "fd", "grep", "rg"], line


@pytest.mark.parametrize("shell", SHELLS)
def test_a_name_unlinked_on_a_due_poll_gets_the_change_record_only(tmp_path, shell):
    """The poll the cadence falls due on is also the poll grep goes: grep
    gets the change record, du (already standing) the re-assertion, and
    neither is said twice -- ADR-0030's rule for a mount, kept for a name."""
    layout = _du_standing(tmp_path, shell)
    _make_due(layout)
    out, drift = _drift_relink(tmp_path, layout, shell, tools=("find",))
    assert sorted(drift, key=str) == sorted(
        [("unwrapped-1", None), ("unwrapped-1", True)], key=str), drift
    assert "not linked now: du\n" in out, out
    _make_due(layout)
    _out, drift = _drift_relink(tmp_path, layout, shell, tools=("find",))
    assert drift == [("unwrapped-2", True)], drift


@pytest.mark.parametrize("shell", SHELLS)
def test_a_swept_link_is_a_change_and_never_standing(tmp_path, shell):
    """(8) A planted symlink no table name claims is swept: it is in the
    one-off change record, and never in a re-assertion, on the due poll it
    goes or after. Mutation: count SWEPT_N as standing, and this fails."""
    layout = _drift_install(tmp_path, shell)
    os.symlink("/nonexistent/guard.sh", str(layout.bin / "updatedb"))
    _make_due(layout)
    _out, drift = _drift_relink(tmp_path, layout, shell)
    assert drift == [("unwrapped-1", None)], drift
    _make_due(layout)
    _out, drift = _drift_relink(tmp_path, layout, shell)
    assert drift == [], drift
    assert "updatedb" not in _memory(layout)


@pytest.mark.parametrize("shell", SHELLS)
def test_a_missing_memory_is_unknown_not_empty(tmp_path, shell):
    """(9) No memory at the relink: one unmarked `coverage_change unknown`,
    the memory reseeded from this poll as `seeded relink`, silence before
    the cadence, and `unknown` marked on the next due poll. Mutations: read
    a missing memory as an empty one, or never re-assert `unknown`, and
    this fails."""
    layout = _drift_install(tmp_path, shell)
    (layout.spool / LINKED).unlink()
    out, drift = _drift_relink(tmp_path, layout, shell, tools=TWO_TOOLS)
    assert drift == [("unwrapped-1", None), ("unknown", None)], drift
    assert "drift before this poll is unknown" in out, out
    assert _memory(layout)[2:] == ["seeded relink", "find", "grep"], _memory(layout)
    _out, drift = _drift_relink(tmp_path, layout, shell, tools=TWO_TOOLS)
    assert drift == [], drift
    _make_due(layout)
    _out, drift = _drift_relink(tmp_path, layout, shell, tools=TWO_TOOLS)
    assert drift == [("unknown", True)], drift


@pytest.mark.parametrize("shell", SHELLS)
def test_only_an_install_clears_unknown(tmp_path, shell):
    """(10) A `seeded relink` memory keeps its origin across relinks, while
    its names still grow; the next install writes `seeded system` and the
    unknown stops. Mutation: let a relink rewrite the origin, and this
    fails."""
    layout = _drift_install(tmp_path, shell, tools=TWO_TOOLS)
    (layout.spool / LINKED).unlink()
    _drift_relink(tmp_path, layout, shell, tools=TWO_TOOLS)
    _drift_relink(tmp_path, layout, shell, tools=ALL_TOOLS)
    assert _memory(layout)[2:] == ["seeded relink", "find", "grep", "du"], _memory(layout)
    _make_due(layout)
    _out, drift = _drift_relink(tmp_path, layout, shell, tools=ALL_TOOLS)
    assert drift == [("unknown", True)], drift
    assert _memory(layout)[2] == "seeded relink"
    layout = _drift_install(tmp_path, shell, layout=layout)
    assert _memory(layout)[2] == "seeded system"
    _make_due(layout)
    _out, drift = _drift_relink(tmp_path, layout, shell)
    assert drift == [], drift


def _corrupt(layout, kind, sentinel):
    path = layout.spool / LINKED
    lines = _memory(layout)
    path.unlink()
    if kind == "bad-line-1":
        lines[0] = "booted " + _boot_id()
    elif kind == "bad-line-3":
        lines[2] = "seeded sometime"
    elif kind == "non-table-name":
        lines.append("updatedb")
    elif kind == "walk-job":
        lines.append("walk-job")
    elif kind == "directory":
        path.mkdir()
        return
    elif kind == "symlink":
        os.symlink(str(sentinel), str(path))
        return
    elif kind == "symlink-to-memory":
        # A link to a WELL-FORMED memory: only the `[ -L ]` check can refuse
        # it. The sentinel above fails line 1 on its own, so it proves the
        # link is not followed for writing but not that it is not read.
        sentinel.write_text("\n".join(lines) + "\n")
        os.symlink(str(sentinel), str(path))
        return
    elif kind == "bad-boot-charset":
        lines[0] = "boot ../" + _boot_id()
    elif kind == "short":
        lines = lines[:2]
    elif kind == "unreadable":
        path.write_text("\n".join(lines) + "\n")
        path.chmod(0)
        return
    path.write_text("\n".join(lines) + "\n")


CORRUPTIONS = ["bad-line-1", "bad-line-3", "non-table-name", "walk-job",
               "directory", "symlink", "symlink-to-memory",
               "bad-boot-charset", "short", "unreadable"]


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("kind", CORRUPTIONS)
def test_a_damaged_memory_is_unknown_and_never_followed(tmp_path, shell, kind):
    """(11) Garbage is never read as health: each damaged memory is reported
    `unknown`, unmarked, and reseeded as `seeded relink`; the next due poll
    marks it. A link at the name is replaced, never followed: the sentinel
    keeps its bytes and mode. A directory at the name cannot be replaced by
    a rename, so it is unknown on every poll -- repetition, never silence.
    Mutations: read garbage as an empty memory, or open the name through a
    link, and this fails. Each kind reaches a different check: a link to a
    well-formed memory only `[ -L ]`, an unreadable file only `[ ! -r ]` (or
    the read's own failure), a file cut short only the three-line minimum,
    and a boot id outside its character set only that set."""
    if kind == "unreadable" and os.geteuid() == 0:
        pytest.skip("root reads a mode-0 file; CI runs unprivileged")
    layout = _drift_install(tmp_path, shell)
    sentinel = _sentinel(tmp_path)
    _corrupt(layout, kind, sentinel)
    # After the corruption, before any relink: what the relink must not move.
    before = _sentinel_state(sentinel)
    _out, drift = _drift_relink(tmp_path, layout, shell)
    assert drift == [("unknown", None)], drift
    assert _sentinel_state(sentinel) == before
    if kind == "directory":
        assert (layout.spool / LINKED).is_dir()
        _out, drift = _drift_relink(tmp_path, layout, shell)
        assert drift == [("unknown", None)], drift
        assert not (layout.spool / (LINKED + ".new")).exists()
        return
    assert not (layout.spool / LINKED).is_symlink()
    assert _memory(layout)[2:] == ["seeded relink", "find", "grep", "du"], _memory(layout)
    _make_due(layout)
    _out, drift = _drift_relink(tmp_path, layout, shell)
    assert drift == [("unknown", True)], drift
    assert _sentinel_state(sentinel) == before


def _uptime_unreadable(layout):
    """The deployed copy with its uptime source pointed at nothing: the one
    way to make /proc/uptime unreadable without root."""
    text = layout.script.read_text()
    assert "/proc/uptime" in text
    layout.script.write_text(text.replace("/proc/uptime", "/nonexistent/uptime"))


def _clock_due(tmp_path, shell, asserted, now, interval):
    """Run install.sh's sg_clock_due alone with a chosen NOW, which a relink
    cannot be given: it reads /proc/uptime, and that moves between a test's
    stamp and the relink's read. True when it says due."""
    text = stamped_install(tmp_path, dest=tmp_path / "clock-copy").script.read_text()
    body = re.search(r"^sg_clock_due\(\) \{\n.*?^\}\n", text, re.S | re.M).group(0)
    driver = tmp_path / "clock.sh"
    driver.write_text("set -eu\nSG_REASSERT_INTERVAL_S=%d\n%s"
                      'if sg_clock_due "$1" "$2"; then echo due; else echo quiet; fi\n'
                      % (interval, body))
    result = subprocess.run([shutil.which(shell), str(driver), str(asserted), str(now)],
                            capture_output=True, text=True, timeout=30, env={"PATH": ""})
    assert result.returncode == 0, result.stderr
    assert result.stdout in ("due\n", "quiet\n"), result.stdout
    return result.stdout == "due\n"


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("elapsed,due", [
    (0, False), (REASSERT - 1, False), (REASSERT, True), (REASSERT + 1, True),
], ids=["same-second", "one-short", "exactly-the-interval", "one-past"])
def test_the_cadence_is_due_once_the_interval_has_elapsed(tmp_path, shell, elapsed, due):
    """The boundary of ADR-0030's clock, shared by both memories: a condition
    asserted exactly one interval ago is due on this poll, not the next.
    Mutation: `-lt` to `-le` in sg_clock_due(), and exactly-the-interval
    fails."""
    asserted = 1000
    assert _clock_due(tmp_path, shell, asserted, asserted + elapsed, REASSERT) is due


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("line", [
    "asserted ", "asserted", "asserted notanumber", "asserted 0089",
    "asserted " + "9" * 19, "FUTURE", "UNREADABLE-UPTIME",
], ids=["empty", "no-value", "not-a-number", "leading-zero", "19-digits",
        "future", "unreadable-uptime"])
def test_a_clock_that_cannot_be_read_is_due(tmp_path, shell, line):
    """(12) Every malformed clock, and an unreadable uptime, re-asserts:
    the same sg_clock_due() as ADR-0030's memory, so the same cases. A
    readable clock is then stamped and the next poll is quiet; with no
    uptime there is never a clock, so every poll re-asserts. Mutation: read
    a parse failure as recent, and this fails."""
    layout = _du_standing(tmp_path, shell)
    if line == "FUTURE":
        line = "asserted %d" % (_uptime() + 10 * REASSERT)
    if line == "UNREADABLE-UPTIME":
        _make_recent(layout)
        _uptime_unreadable(layout)
    else:
        _set_memory_line(layout, 1, line)
    _out, drift = _drift_relink(tmp_path, layout, shell, tools=TWO_TOOLS)
    assert drift == [("unwrapped-1", True)], drift
    _out, drift = _drift_relink(tmp_path, layout, shell, tools=TWO_TOOLS)
    if line == "UNREADABLE-UPTIME":
        assert _memory(layout)[1] == "asserted ", _memory(layout)
        assert drift == [("unwrapped-1", True)], drift
    else:
        assert drift == [], drift


@pytest.mark.parametrize("shell", SHELLS)
def test_nothing_standing_on_a_due_poll_says_nothing_and_moves_the_clock(tmp_path, shell):
    """(13) No heartbeat (ADR-0008): a due poll with nothing standing writes
    no record, and the clock still advances. Mutations: report an empty set,
    or carry the clock forward on a due poll, and this fails."""
    layout = _drift_install(tmp_path, shell)
    _make_due(layout)
    before = _uptime()
    _out, drift = _drift_relink(tmp_path, layout, shell)
    assert drift == [], drift
    assert _memory_asserted(layout) >= before


@pytest.mark.parametrize("shell", SHELLS)
def test_the_memory_is_a_new_0640_inode_never_written_through_a_link(tmp_path, shell):
    """(14) Mode 0640 under a 077 umask, a new inode on every write, no
    `.new` left behind, and a link planted at `.new` replaced rather than
    followed. Mutations: write the memory in place, or chmod the final
    name, and this fails.

    Each earlier memory is held by a hard link outside the spool: a rename
    frees the old inode, and the filesystem may hand its number to the next
    new file, so three distinct numbers are only proof of three new inodes
    while none of them can be freed (#232)."""
    sentinel = _sentinel(tmp_path)
    before_sentinel = _sentinel_state(sentinel)
    before = os.umask(0o077)
    try:
        layout = _drift_install(tmp_path, shell)
        path = layout.spool / LINKED
        assert stat.S_IMODE(path.stat().st_mode) == 0o640
        inodes = [path.stat().st_ino]
        os.link(str(path), str(tmp_path / "held-0"))
        os.symlink(str(sentinel), str(layout.spool / (LINKED + ".new")))
        for i in range(2):
            _drift_relink(tmp_path, layout, shell)
            assert stat.S_IMODE(path.stat().st_mode) == 0o640
            assert not path.is_symlink()
            inodes.append(path.stat().st_ino)
            os.link(str(path), str(tmp_path / "held-{}".format(i + 1)))
            assert not os.path.lexists(str(layout.spool / (LINKED + ".new")))
    finally:
        os.umask(before)
    assert len(set(inodes)) == 3, inodes
    assert _sentinel_state(sentinel) == before_sentinel


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("spool", ["absent", "foreign", "unmarked"])
def test_without_a_pinned_spool_there_is_no_drift_and_no_memory(tmp_path, shell, spool):
    """(15) No pinned spool -- none at all, one owned by someone else, or
    one without the marker (in_spool returns 3) -- reads nothing, writes
    nothing and reports no drift, while link_farm's own change record still
    fires. Mutation: fall back to the table minus the linked set, and this
    fails."""
    if spool == "unmarked":
        layout = _drift_install(tmp_path, shell)
        (layout.spool / H.SPOOL_MARKER).unlink()
        _make_due(layout)
        memory = (layout.spool / LINKED).read_bytes()
        result, records = relink_with_a_recording_logger(
            tmp_path, layout, tools=TWO_TOOLS, fake_uid=0, script=layout.script,
            shell=_sh(shell))
        assert result.returncode == 0, result.stderr
        assert _drift(records) == [("unwrapped-1", None)], records
        assert (layout.spool / LINKED).read_bytes() == memory
        return
    layout = Layout(tmp_path)
    layout.bin.mkdir(parents=True)
    os.symlink("/nonexistent/guard.sh", str(layout.bin / "du"))
    stat_body = None
    if spool == "foreign":
        H.stage_spool(layout)
        stat_body = H.stat_stub(spool_owner=os.getuid() + 1)
    result, records = relink_with_a_recording_logger(
        tmp_path, layout, tools=TWO_TOOLS, stat_body=stat_body, shell=_sh(shell))
    assert result.returncode == 0, result.stderr
    assert _drift(records) == [("unwrapped-1", None)], records
    assert [str(p) for p in tmp_path.rglob(LINKED + "*")] == []


@pytest.mark.parametrize("shell", SHELLS)
def test_sg_report_takes_a_marker_in_its_short_form(tmp_path, shell):
    """(16) `sg_report ACTION STATE reasserted` marks the record at the same
    priority; any other third argument is a caller bug; the two-argument
    form is unchanged. Mutation: ignore the third argument, as before, and
    the `bogus` case writes an unmarked change record."""
    _need(shell)
    prio, record = _drive_sg_report(tmp_path / "marked", "coverage_change",
                                    "unwrapped-2", "reasserted", shell=shell)
    assert prio == "user.warning"
    assert record == {"layer": "shim", "action": "coverage_change",
                      "state": "unwrapped-2", "reasserted": True}
    prio, record = _drive_sg_report(tmp_path / "plain", "coverage_change",
                                    "unwrapped-2", shell=shell)
    assert prio == "user.warning"
    assert record == {"layer": "shim", "action": "coverage_change",
                      "state": "unwrapped-2"}
    for third in ("bogus", "", "true", "Reasserted"):
        _prio, record = _drive_sg_report(tmp_path / ("bad-" + (third or "empty")),
                                         "coverage_change", "unwrapped-2", third,
                                         shell=shell)
        assert record == {"layer": "shim", "action": "caller-bug",
                          "state": "caller-bug"}, (third, record)


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("marker", [(), ("reasserted",)])
def test_coverage_change_unknown_is_logged_at_err(tmp_path, shell, marker):
    """Issue #159, ADR-0033: `unknown` says the relink cannot tell whether
    coverage drifted, and ranks above the warning real drift carries -- the
    change record and every re-assertion of it. Mutation: drop the
    `coverage_change:unknown` branch, and both cases read user.warning."""
    _need(shell)
    prio, record = _drive_sg_report(tmp_path, "coverage_change", "unknown",
                                    *marker, shell=shell)
    assert prio == "user.err", (marker, prio)
    want = {"layer": "shim", "action": "coverage_change", "state": "unknown"}
    if marker:
        want["reasserted"] = True
    assert record == want, record


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("marker", [(), ("reasserted",)])
def test_coverage_change_unwrapped_stays_at_warning(tmp_path, shell, marker):
    """Real drift keeps its priority (ADR-0031, as narrowed by ADR-0033)."""
    _need(shell)
    prio, record = _drive_sg_report(tmp_path, "coverage_change", "unwrapped-1",
                                    *marker, shell=shell)
    assert prio == "user.warning", (marker, prio)
    assert record["state"] == "unwrapped-1", record


CALLER_BUG = {"layer": "shim", "action": "caller-bug", "state": "caller-bug"}

# Every action install.sh reports in the short form. The long form is
# `uncovered_mount`'s alone (issue #189), so each of these, called long, is
# a caller bug. Pinned against the file below, so a new action cannot be
# added without this list hearing about it.
SHORT_FORM_ACTIONS = ["audit_dir", "coverage_change", "hook_check",
                      "relink_refused"]


_SG_REPORT_NAME = re.compile(r"(?<![\w-])sg_report(?![\w-])")
# One argument word: a plain word, or a double-quoted string with no quote,
# backslash, backtick or newline inside it.
_SG_REPORT_WORD = r'(?:[A-Za-z0-9_./-]+|"[^"\\`\n]*")'
# The whole line: an optional lead-in ending at a list operator, `then`, or
# a case-arm pattern; the call; its words; an optional `;;`; nothing else.
_SG_REPORT_LINE = re.compile(
    r"^\s*(?:.*(?:\|\||&&|;|\bthen)\s+|[^\s()]+\)\s+)?"
    r"sg_report((?:\s+" + _SG_REPORT_WORD + r")+)\s*(?:;;)?$")


def _sg_report_call(line):
    """The call on one line of shell as (action, [arguments]), or None when
    the line is not in a shape the census recognizes.

    This is an allowlist, not a parser. The census reads calls by their
    literal name; a call whose name is quoted or escaped is out of its
    reach, and an unrecognized shape fails the census rather than being
    guessed at. So a redirect, an unquoted expansion, a trailing comment, a
    second call on the line, or a continued line is a census failure: its
    only possible error is a false failure on a new call shape, which the
    author of that line sees."""
    if len(_SG_REPORT_NAME.findall(line)) != 1:
        return None
    m = _SG_REPORT_LINE.match(line)
    if not m:
        return None
    words = re.findall(_SG_REPORT_WORD, m.group(1))
    return words[0], words[1:]


def test_the_short_form_actions_are_every_other_action_install_sh_reports():
    """Every `sg_report` call in install.sh names either `uncovered_mount`,
    in the long form, or one of SHORT_FORM_ACTIONS, in the short; no
    caller uses the long form for another action (issue #189). Every line
    that names the function is the definition, a comment, or a call in a
    recognized shape."""
    lines = [line for line in open(INSTALL_SH).read().splitlines()
             if _SG_REPORT_NAME.search(line)]
    comments = [line for line in lines if line.lstrip().startswith("#")]
    definition = [line for line in lines if line == "sg_report() {"]
    code = [line for line in lines
            if line not in comments and line not in definition]
    assert len(definition) == 1, definition
    calls = []
    for line in code:
        call = _sg_report_call(line)
        assert call is not None, "unrecognized sg_report call: %r" % line
        calls.append(call)
    # No line is skipped quietly: each is one of the three kinds.
    assert len(lines) == len(definition) + len(calls) + len(comments)
    longs = [c for c in calls if c[0] == "uncovered_mount"]
    shorts = [c for c in calls if c[0] != "uncovered_mount"]
    assert longs and shorts, calls
    actions = sorted({action for action, _args in shorts})
    assert actions == SHORT_FORM_ACTIONS, actions
    for action, args in longs:
        assert len(args) in (3, 4), (action, args)
    for action, args in shorts:
        assert len(args) in (1, 2), (action, args)


@pytest.mark.parametrize("line,call", [
    ("sg_report coverage_change unknown", ("coverage_change", ["unknown"])),
    ('    sg_report coverage_change "unwrapped-$((a + b))"',
     ("coverage_change", ['"unwrapped-$((a + b))"'])),
    ("    x 2>/dev/null || sg_report audit_dir group-failed",
     ("audit_dir", ["group-failed"])),
    ("true && sg_report a b c d", ("a", ["b", "c", "d"])),
    ("true; sg_report a b c d", ("a", ["b", "c", "d"])),
    ("if true; then sg_report a b c d", ("a", ["b", "c", "d"])),
    ("        3) sg_report audit_dir unmarked ;;", ("audit_dir", ["unmarked"])),
    ("        *) sg_report audit_dir moved ;;", ("audit_dir", ["moved"])),
    ('sg_report uncovered_mount "$_m" "$_f" expensive reasserted',
     ("uncovered_mount", ['"$_m"', '"$_f"', "expensive", "reasserted"])),
])
def test_the_census_reads_each_accepted_shape(line, call):
    """Every shape install.sh writes a call in, with its words counted."""
    assert _sg_report_call(line) == call


@pytest.mark.parametrize("line", [
    "sg_report a >/dev/null b c d",
    "sg_report a b c d 2>&1",
    "sg_report a $(echo b) c d",
    "sg_report a $((1 + 1)) c d",
    'sg_report a "$(echo ")")" c d',
    "sg_report a ${x:-;} c d",
    "sg_report a $x c d",
    "sg_report a `echo b` c d",
    "sg_report a 'b c' d",
    'sg_report a "b',
    "sg_report a b \\",
    "sg_report a b  # sg_report x",
    "sg_report a b c d  # note",
    "sg_report a b; sg_report c d e f",
    "x=$(sg_report a b c d)",
    "fi sg_report a b c d",
    "sg_report",
])
def test_the_census_refuses_any_other_shape(line):
    """A shape outside the allowlist is a census failure, never a guess:
    each of these could pass a long-form call as a short one, or hide one."""
    assert _sg_report_call(line) is None


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("marker", [(), ("reasserted",)])
@pytest.mark.parametrize("action", SHORT_FORM_ACTIONS)
def test_a_long_form_call_naming_another_action_is_a_caller_bug(
        tmp_path, shell, marker, action):
    """Issue #189, ADR-0033 as amended: the long form is `uncovered_mount`'s
    alone, so a four- or five-argument call naming any other action is a
    caller bug, at warning like every caller bug. A long-form `unknown` is
    no longer a `coverage_change` at notice, nor raised to err. Mutation:
    drop the action check, and these write the misnamed record at notice."""
    _need(shell)
    prio, record = _drive_sg_report(tmp_path, action, "/mnt/a", "nfs",
                                    "unknown", *marker, shell=shell)
    assert record == CALLER_BUG, (action, marker, record)
    assert prio == "user.warning", (action, marker, prio)


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("args", [
    ("/archive", "nfs4", "expensive", "bogus"),
    ("/archive", "nfs4", "expensive", "Reasserted"),
    ("/archive", "nfs4", "expensive", ""),
    ("/archive", "nfs4", "bad state"),
    ("/archive", "nfs4", ""),
])
def test_a_long_form_caller_bug_is_at_warning(tmp_path, shell, args):
    """Issue #189, ADR-0033 as amended: every caller-bug record goes to
    warning, whatever its form, so a bug report always shows under
    `journalctl -p warning`. A long-form `uncovered_mount` with a bad marker
    or an unrepresentable state used to log its caller bug at notice.
    Mutation: drop the reset to warning, and these read user.notice."""
    _need(shell)
    prio, record = _drive_sg_report(tmp_path, "uncovered_mount", *args,
                                    shell=shell)
    assert record == CALLER_BUG, (args, record)
    assert prio == "user.warning", (args, prio)


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("args", [
    ("expensive",), ("expensive", "reasserted"), ("covered",), ("unmounted",),
])
def test_a_correct_long_form_call_is_unchanged(tmp_path, shell, args):
    """Issue #189 changes misuse only: every long-form call install.sh makes
    still writes its `uncovered_mount` record at notice."""
    _need(shell)
    prio, record = _drive_sg_report(tmp_path, "uncovered_mount", "/archive",
                                    "nfs4", *args, shell=shell)
    want = {"layer": "shim", "action": "uncovered_mount", "state": args[0],
            "mount": "/archive", "fstype": "nfs4"}
    if args[1:]:
        want["reasserted"] = True
    assert record == want, record
    assert prio == "user.notice", (args, prio)


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("action,state,prio", [
    ("audit_dir", "absent", "user.warning"),
    ("hook_check", "present", "user.warning"),
    ("relink_refused", "exit-3", "user.warning"),
    ("coverage_change", "unwrapped-1", "user.warning"),
    ("coverage_change", "unknown", "user.err"),
])
def test_a_correct_short_form_call_is_unchanged(tmp_path, shell, action,
                                                state, prio):
    """Issue #189 changes misuse only: each short-form action keeps its
    record and its priority (ADR-0033)."""
    _need(shell)
    got, record = _drive_sg_report(tmp_path, action, state, shell=shell)
    assert record == {"layer": "shim", "action": action, "state": state}, record
    assert got == prio, (action, state, got)


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("args", [
    # A fourth argument outside the long form's states.
    ("uncovered_mount", "/archive", "nfs4", "unknown"),
    ("uncovered_mount", "/archive", "nfs4", "reasserted"),
    ("uncovered_mount", "/archive", "nfs4", "Expensive"),
    # A marker after a state that is never re-asserted (ADR-0030).
    ("uncovered_mount", "/archive", "nfs4", "covered", "reasserted"),
    ("uncovered_mount", "/archive", "nfs4", "unmounted", "reasserted"),
    ("uncovered_mount", "/archive", "nfs4", "unknown", "reasserted"),
    # Six or more arguments: no longer read as the short form.
    # A mount with no slash, so the short form's character check passes it.
    ("uncovered_mount", "archive", "nfs4", "expensive", "reasserted", "x"),
    ("coverage_change", "unknown", "reasserted", "a", "b", "c"),
    ("hook_check", "present", "a", "b", "c", "d", "e"),
    # Fewer than two: no longer an abort under `set -u`.
    ("hook_check",),
    ("uncovered_mount",),
    (),
], ids=lambda a: "-".join(a) or "none")
def test_a_call_outside_the_grammar_is_a_caller_bug(tmp_path, shell, args):
    """Issue #211, ADR-0033 as amended by issue #189: a long-form state
    outside `expensive|covered|unmounted`, a marker after any state but
    `expensive`, six or more arguments, and fewer than two are each a
    caller bug at warning. The call returns 0 under `set -eu` and writes
    exactly one record (the driver asserts both). Mutation: drop the count
    check, and the six-argument calls log as their short form; read `$1`
    and `$2` bare, and the short calls abort; drop the state check, and
    the bad states log at notice."""
    _need(shell)
    prio, record = _drive_sg_report(tmp_path, *args, shell=shell)
    assert record == CALLER_BUG, (args, record)
    assert prio == "user.warning", (args, prio)


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("args", [
    ("expensive",),
    ("expensive", "reasserted"),
    ("covered",),
    ("unmounted",),
    ("archive",),
    ("archive", "reasserted"),
], ids=lambda a: "-".join(a))
def test_a_short_form_uncovered_mount_call_is_a_caller_bug(tmp_path, shell,
                                                           args):
    """Issue #234, the converse of issue #189: `uncovered_mount` takes the
    long form alone, so a two- or three-argument call is a caller bug at
    warning. Mutation: drop the check, and each writes an
    `uncovered_mount` record with no `mount` or `fstype`."""
    _need(shell)
    prio, record = _drive_sg_report(tmp_path, "uncovered_mount", *args,
                                    shell=shell)
    assert record == CALLER_BUG, (args, record)
    assert prio == "user.warning", (args, prio)


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("state,prio", [
    ("unwrapped-1", "user.warning"),
    ("unknown", "user.err"),
])
def test_a_correct_marked_short_form_call_is_unchanged(tmp_path, shell,
                                                       state, prio):
    """Issue #211 changes misuse only: a marked short-form call keeps its
    record and its change record's priority (ADR-0033)."""
    _need(shell)
    got, record = _drive_sg_report(tmp_path, "coverage_change", state,
                                   "reasserted", shell=shell)
    assert record == {"layer": "shim", "action": "coverage_change",
                      "state": state, "reasserted": True}, record
    assert got == prio, (state, got)


@pytest.mark.parametrize("shell", SHELLS)
def test_a_caller_bug_with_unknown_is_not_raised_to_err(tmp_path, shell):
    """A bad third argument makes a caller-bug record, and that keeps the
    warning: the raise is for the fact `unknown` reports, not for a call
    that only names it."""
    _need(shell)
    prio, record = _drive_sg_report(tmp_path, "coverage_change", "unknown",
                                    "bogus", shell=shell)
    assert record == {"layer": "shim", "action": "caller-bug",
                      "state": "caller-bug"}, record
    assert prio == "user.warning", prio


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("missing", ["link", "target"])
def test_walk_job_is_never_drift(tmp_path, shell, missing):
    """(17) walk-job is linked unconditionally and is not a table name, so
    it is never in the memory and never standing, whether its link or its
    target has gone. The target case runs the unprivileged relink, which
    does not check the payload's ownership and so reaches link_farm.
    Mutation: put walk-job in the memory, and this fails."""
    layout = _drift_install(tmp_path, shell)
    assert "walk-job" not in _memory(layout)
    _make_due(layout)
    if missing == "link":
        (layout.bin / "walk-job").unlink()
        _out, drift = _drift_relink(tmp_path, layout, shell)
    else:
        (layout.prefix / "walk-job").unlink()
        result, records = relink_with_a_recording_logger(
            tmp_path, layout, tools=ALL_TOOLS, script=layout.script, shell=_sh(shell))
        assert result.returncode == 0, result.stdout + result.stderr
        drift = _drift(records)
    assert drift == [], drift
    assert "walk-job" not in _memory(layout)


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("planted", ["files", "links"])
def test_the_uninstall_removes_the_linked_memory_never_through_a_link(
        tmp_path, shell, planted):
    """(18) Both names go, from the pinned spool; a link at either is
    removed and its target left alone. Mutations: leave the memory behind,
    or remove through the link, and this fails."""
    layout = _drift_install(tmp_path, shell)
    sentinel = _sentinel(tmp_path)
    before = _sentinel_state(sentinel)
    for name in (LINKED, LINKED + ".new"):
        path = layout.spool / name
        if path.exists():
            path.unlink()
        if planted == "links":
            os.symlink(str(sentinel), str(path))
        else:
            path.write_text("boot x\n")
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0, layout=layout,
                                 script=layout.script, shell=_sh(shell))
    assert result.returncode == 0, result.stdout + result.stderr
    for name in (LINKED, LINKED + ".new"):
        assert not os.path.lexists(str(layout.spool / name)), name
    assert _sentinel_state(sentinel) == before
    assert layout.spool.is_dir() and (layout.spool / H.SPOOL_MARKER).exists()


# --------------------------------------------------------------------------
# install.sh --system says when the timer is not armed (issue #105)
# --------------------------------------------------------------------------

NOT_ARMED = "so Layer 2 (the reaper) and the reconcile are not armed"
CANNOT_READ = "cannot read the state of walk-blocker.timer"
# deploy.py can stop after install.sh without arming (its ownership
# re-check returns 9), so the line promises arming only conditionally.
UNDER_DEPLOY = "(under deploy.py, they are armed next unless deploy.py stops before arming them)"


def _timer_lines(stdout):
    return [line for line in stdout.splitlines()
            if "walk-blocker.timer" in line and "Layer 2" in line]


def _system_install(tmp_path, shell, absent=False, tools=("find", "grep", "du"),
                    **state):
    _need(shell)
    layout = Layout(tmp_path)
    layout.bashrc.write_text(STOCK_BASHRC)
    H.set_systemctl_state(layout.toolbin, **state)
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0, layout=layout,
                                 shell=shutil.which(shell), systemctl_absent=absent,
                                 tools=tools)
    calls = [] if absent else [a for a, _b in H.systemctl_calls(layout.toolbin)]
    assert set(calls) <= TIMER_READS, "the install changed the units: %r" % calls
    return result


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("state, said", [
    ({"TIMER_FILE": "disabled", "TIMER_ACTIVE": "inactive"}, "inactive and disabled"),
    ({"TIMER_FILE": "enabled", "TIMER_ACTIVE": "inactive"}, "inactive and enabled"),
    ({"TIMER_FILE": "disabled", "TIMER_ACTIVE": "active"}, "active and disabled"),
    ({"TIMER_FILE": "absent", "TIMER_ACTIVE": "inactive"},
     "inactive and without a unit file"),
], ids=["after-uninstall", "stopped", "not-at-boot", "no-unit"])
def test_a_system_install_says_when_the_timer_is_not_armed(tmp_path, shell, state, said):
    """After `install.sh --uninstall` the timer is disabled, and a by-hand
    `--system` restored Layer 1 and said nothing about Layer 2. One stdout
    line names the state as read and the one restore; it never advises
    `systemctl enable`. Mutation: make timer_notice return 0 at once, and
    every case here fails."""
    result = _system_install(tmp_path, shell, **state)
    assert result.returncode == 0, result.stdout + result.stderr
    lines = _timer_lines(result.stdout)
    assert len(lines) == 1, result.stdout
    assert "walk-blocker.timer is %s, %s" % (said, NOT_ARMED) in lines[0], lines
    assert "`python3 deploy.py --system`" in lines[0], lines
    assert lines[0].endswith(UNDER_DEPLOY), lines
    assert "systemctl enable" not in result.stdout + result.stderr
    assert "system-wide install complete" in result.stdout


@pytest.mark.parametrize("shell", SHELLS)
def test_an_armed_timer_gets_no_line(tmp_path, shell):
    """Silence is earned by the one healthy reading, active and enabled."""
    result = _system_install(tmp_path, shell, TIMER_FILE="enabled",
                             TIMER_ACTIVE="active")
    assert result.returncode == 0, result.stdout + result.stderr
    assert _timer_lines(result.stdout) == [], result.stdout
    assert "system-wide install complete" in result.stdout


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("quirk, absent", [
    ("", True), ("show-fails", False), ("bus-error", False),
], ids=["no-systemctl", "show-fails", "bus-error"])
def test_an_unreadable_timer_state_is_said_not_silenced(tmp_path, shell, quirk, absent):
    """Absent systemctl, a failing `show` and a bus that prints nothing are
    not a healthy reading. The timer is set armed underneath, so only the
    read failing can produce the line."""
    result = _system_install(tmp_path, shell, absent=absent, QUIRK=quirk,
                             TIMER_FILE="enabled", TIMER_ACTIVE="active")
    assert result.returncode == 0, result.stdout + result.stderr
    lines = _timer_lines(result.stdout)
    assert len(lines) == 1 and CANNOT_READ in lines[0], result.stdout
    assert "`python3 deploy.py --system`" in lines[0], lines
    assert lines[0].endswith(UNDER_DEPLOY), lines


@pytest.mark.parametrize("shell", SHELLS)
def test_the_hook_failure_exit_also_says_the_timer_is_not_armed(tmp_path, shell):
    """`verify_hooks || exit 4` is the other way out of a writing install,
    and Layer 2's state is as much worth saying there. Exit 4 unchanged."""
    result = _system_install(tmp_path, shell, tools=(), TIMER_FILE="disabled",
                             TIMER_ACTIVE="inactive")
    assert result.returncode == 4, result.stdout + result.stderr
    lines = _timer_lines(result.stdout)
    assert len(lines) == 1, result.stdout
    assert "inactive and disabled, " + NOT_ARMED in lines[0], lines
    assert "system-wide install complete" not in result.stdout


def test_the_dry_run_says_the_install_does_not_enable_the_timer(tmp_path):
    result, _layout = run_install(tmp_path, ["--system", "--dry-run"])
    assert result.returncode == 0, result.stdout + result.stderr
    assert ("#   - NOT enable walk-blocker.timer: install.sh --system leaves it "
            "as it found it") in result.stdout, result.stdout


# --------------------------------------------------------------------------
# `--uninstall --dry-run`: the hook preview (issue #219)
# --------------------------------------------------------------------------
#
# The preview and the teardown decide through the same two functions,
# uninstall_claim() and uninstall_outcome(). These tests pin that from the
# outside: for each shape a hook file can be in, the preview's prediction is
# read, then the writing uninstall is run over the same files, and what it
# did has to be what the preview said.

FISH_HEADER = "# walk-blocker -- generated by install.sh, do not edit by hand."

PREVIEW_SHAPES = {
    "block": BEGIN + "\nPATH=/x:$PATH\n" + END + "\n" + STOCK_BASHRC,
    "unclosed": STOCK_BASHRC + BEGIN + "\nPATH=/x:$PATH\nexport KEEP=1\n",
    "noblock": STOCK_BASHRC,
    "header": FISH_HEADER + "\nset -gx PATH /x $PATH\n",
    "noheader": "set -gx SOMETHING else\n",
}

# (hook, enabled, shape, predicted action, a phrase of the reason)
PREVIEW_CASES = [
    ("bash", True, "block", "strip", ""),
    ("bash", True, "noblock", "leave alone", "no walk-blocker block"),
    ("bash", True, "absent", "leave alone", "the file is absent"),
    ("bash", True, "unclosed", "leave untouched, and exit 8",
     "unclosed BEGIN marker"),
    ("zsh", False, "block", "strip", ""),
    ("zsh", False, "noblock", "leave alone",
     "disabled, and the file carries no walk-blocker block"),
    ("zsh", False, "absent", "leave alone", "disabled, and the file is absent"),
    ("zsh", False, "unclosed", "leave untouched, and exit 8",
     "unclosed BEGIN marker"),
    ("zsh", False, "symlink", "leave alone",
     "a symlink or non-regular file there is not one walk-blocker wrote"),
    ("fish", True, "header", "remove the drop-in", ""),
    ("fish", True, "noheader", "remove the drop-in", ""),
    ("fish", True, "absent", "leave alone", "the file is absent"),
    ("fish", False, "header", "remove the drop-in", ""),
    ("fish", False, "noheader", "leave alone",
     "does not open with the drop-in's generated header"),
]


def _hook_path(layout, hook):
    return {"bash": layout.bashrc, "zsh": layout.zshenv,
            "fish": layout.fishconf}[hook]


def _shape_file(tmp_path, path, shape):
    if shape == "absent":
        return
    if shape == "symlink":
        target = tmp_path / "symlink-target"
        target.write_text(PREVIEW_SHAPES["block"])
        os.symlink(str(target), str(path))
        return
    path.write_text(PREVIEW_SHAPES[shape])


def _preview_lines(stdout):
    """{hook key: the text after "(enabled):" or "(disabled):"}."""
    lines = {}
    for line in stdout.splitlines():
        match = re.match(
            r"#   hook: (hooks\.\w+\.file) .* \((?:en|dis)abled\): (.*)$", line)
        if match:
            lines[match.group(1)] = match.group(2)
    return lines


@pytest.mark.parametrize("hook, enabled, shape, action, why", PREVIEW_CASES)
def test_the_uninstall_preview_says_what_the_uninstall_then_does(
        tmp_path, hook, enabled, shape, action, why):
    layout = Layout(tmp_path)
    path = _hook_path(layout, hook)
    _shape_file(tmp_path, path, shape)
    overrides = {"hooks.%s.enabled" % hook: enabled}
    exit_8 = shape == "unclosed"

    preview, layout = run_install(tmp_path, ["--uninstall", "--dry-run"],
                                  fake_uid=0, layout=layout, **overrides)
    out = preview.stdout + preview.stderr
    assert preview.returncode == (8 if exit_8 else 0), out
    said = _preview_lines(preview.stdout)
    assert set(said) == {"hooks.bash.file", "hooks.zsh.file",
                         "hooks.fish.file"}, out
    line = said["hooks.%s.file" % hook]
    assert line.startswith(action), out
    assert why in line, out
    assert str(path) in preview.stdout
    assert H.systemctl_calls(layout.toolbin) == [], "a dry run touched a unit"

    before = (path.read_bytes() if path.exists() and not path.is_symlink()
              else None)
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0,
                                 layout=layout, **overrides)
    assert result.returncode == (8 if exit_8 else 0), (
        result.stdout + result.stderr)
    if action == "strip":
        assert path.exists() and BEGIN not in path.read_text()
        assert "removed from" in result.stdout
        assert str(path) in result.stdout
    elif action == "remove the drop-in":
        assert not path.exists() and not path.is_symlink()
    elif shape == "symlink":
        assert path.is_symlink()
    elif shape == "absent":
        assert not path.exists()
    else:
        assert path.read_bytes() == before, "the preview said it would be left"


def test_the_uninstall_preview_needs_no_root(tmp_path):
    """Run as the ordinary account it is: no `id` stub."""
    if os.getuid() == 0:
        pytest.skip("needs an ordinary account")
    layout = Layout(tmp_path)
    layout.bashrc.write_text(PREVIEW_SHAPES["block"])
    result, layout = run_install(tmp_path, ["--uninstall", "--dry-run"],
                                 layout=layout)
    assert result.returncode == 0, result.stdout + result.stderr
    said = _preview_lines(result.stdout)
    assert said["hooks.bash.file"] == "strip walk-blocker's block", (
        result.stdout)
    assert BEGIN in layout.bashrc.read_text()


@pytest.mark.skipif(os.getuid() == 0, reason="root reads every file")
@pytest.mark.parametrize("enabled", [True, False])
def test_the_uninstall_preview_says_so_when_a_file_cannot_be_read(
        tmp_path, enabled):
    """Not guessed: neither "no block" nor "strip" is an answer about a file
    this account could not read."""
    layout = Layout(tmp_path)
    layout.zshenv.write_text(PREVIEW_SHAPES["block"])
    os.chmod(str(layout.zshenv), 0)
    try:
        result, layout = run_install(tmp_path, ["--uninstall", "--dry-run"],
                                     layout=layout,
                                     **{"hooks.zsh.enabled": enabled})
    finally:
        os.chmod(str(layout.zshenv), 0o644)
    assert result.returncode == 0, result.stdout + result.stderr
    line = _preview_lines(result.stdout)["hooks.zsh.file"]
    assert line == "NOT CHECKED: it is not readable to this account", (
        result.stdout)


@pytest.mark.skipif(os.getuid() == 0, reason="root searches every directory")
@pytest.mark.parametrize("hook", ["zsh", "fish"])
@pytest.mark.parametrize("enabled", [True, False])
def test_the_uninstall_preview_does_not_call_a_hidden_file_absent(
        tmp_path, hook, enabled):
    """A file under a directory this account cannot search fails `-e` just
    as an absent one does; the preview tells the two apart."""
    hidden = tmp_path / "hidden"
    hidden.mkdir()
    kwargs = {"zshenv" if hook == "zsh" else "fishconf": hidden / "hookfile"}
    layout = Layout(tmp_path, **kwargs)
    _hook_path(layout, hook).write_text(PREVIEW_SHAPES["block"])
    os.chmod(str(hidden), 0)
    try:
        result, layout = run_install(tmp_path, ["--uninstall", "--dry-run"],
                                     layout=layout,
                                     **{"hooks.%s.enabled" % hook: enabled})
    finally:
        os.chmod(str(hidden), 0o755)
    assert result.returncode == 0, result.stdout + result.stderr
    line = _preview_lines(result.stdout)["hooks.%s.file" % hook]
    assert line == ("NOT CHECKED: a directory above it cannot be "
                    "searched by this account"), result.stdout


def test_the_uninstall_preview_exits_3_where_the_uninstall_refuses(tmp_path):
    """A refusal is predicted, not softened into a clean preview: every hook
    is still listed, the NOTE names the reason, and the exit is the
    refusal's own 3 -- outranking the 8 an unclosed marker would give,
    because the writing run refuses before it reaches the strip."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(PREVIEW_SHAPES["block"])
    layout.zshenv.write_text(PREVIEW_SHAPES["unclosed"])
    stat_body = stat_stub_uid_for(str(layout.bashrc), "1000 644")
    preview, layout = run_install(tmp_path, ["--uninstall", "--dry-run"],
                                  fake_uid=0, layout=layout,
                                  stat_body=stat_body)
    out = preview.stdout + preview.stderr
    assert preview.returncode == 3, out
    assert "owned by uid 1000, not root" in preview.stdout, out
    assert "so --uninstall will refuse" in preview.stdout, out
    assert len(_preview_lines(preview.stdout)) == 3, out
    assert "would refuse, exit 3" in preview.stdout, out

    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0,
                                 layout=layout, stat_body=stat_body)
    assert result.returncode == 3, result.stdout + result.stderr
    assert layout.bashrc.read_text() == PREVIEW_SHAPES["block"]


RECORDED = ("rm", "mv", "sed", "awk", "chmod", "chgrp", "chown", "cp", "ln",
            "install", "mktemp", "mkdir", "rmdir", "systemctl", "touch")


def test_a_root_uninstall_preview_runs_no_writer_and_changes_no_file(tmp_path):
    """ADR-0021's hazard, here: a dropped negation is a dry run that writes
    as root. With `id` saying root, each program in RECORDED -- the ones
    that could change a file or a unit -- is a recording stub first on PATH,
    and none is called; every hook file keeps its bytes and its mtime, and
    the shim farm stays. Read-only programs (`stat`, `dirname`, `id`) do
    run, and are not recorded."""
    layout = Layout(tmp_path)
    layout.bashrc.write_text(PREVIEW_SHAPES["block"])
    layout.zshenv.write_text(PREVIEW_SHAPES["unclosed"])
    layout.fishconf.write_text(PREVIEW_SHAPES["header"])
    layout.bin.mkdir(parents=True)
    os.symlink("/nowhere", str(layout.bin / "find"))
    files = (layout.bashrc, layout.zshenv, layout.fishconf)
    before = {p: (p.read_bytes(), os.stat(str(p)).st_mtime_ns) for p in files}

    recorder = tmp_path / "recorder"
    recorder.mkdir()
    log = tmp_path / "recorded-calls"
    for name in RECORDED:
        H.write_stub(recorder / name,
                     "#!/bin/sh\necho \"%s $*\" >> '%s'\nexit 1\n"
                     % (name, log))
    env = H.sandbox_env(layout, layout.toolbin)
    env["PATH"] = "%s:%s" % (recorder, layout.toolbin)
    result, layout = run_install(tmp_path, ["--uninstall", "--dry-run"],
                                 fake_uid=0, layout=layout, env=env)
    assert result.returncode == 8, result.stdout + result.stderr
    assert not log.exists(), log.read_text()
    for path in files:
        assert (path.read_bytes(),
                os.stat(str(path)).st_mtime_ns) == before[path]
    assert os.path.islink(str(layout.bin / "find"))


@pytest.mark.parametrize("enabled", [True, False])
def test_the_uninstall_preview_exits_3_over_an_untrusted_directory(
        tmp_path, enabled):
    """The chain refusal's note sets the flag too: a hook file whose
    directory another account owns is refused by the writing run, enabled
    (through require_plain_hook_file()) or disabled and carrying a block
    (directly), so the preview exits 3, not 0 over a NOTE."""
    zdir = tmp_path / "zdir"
    zdir.mkdir()
    layout = Layout(tmp_path, zshenv=zdir / "zshenv")
    layout.zshenv.write_text(PREVIEW_SHAPES["block"])
    stat_body = stat_stub_uid_for(str(zdir), "1000 755")
    overrides = {"hooks.zsh.enabled": enabled}
    preview, layout = run_install(tmp_path, ["--uninstall", "--dry-run"],
                                  fake_uid=0, layout=layout,
                                  stat_body=stat_body, **overrides)
    out = preview.stdout + preview.stderr
    assert preview.returncode == 3, out
    assert "%s is owned by uid 1000, not root" % zdir in preview.stdout, out
    assert "so --uninstall will refuse" in preview.stdout, out

    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0,
                                 layout=layout, stat_body=stat_body,
                                 **overrides)
    assert result.returncode == 3, result.stdout + result.stderr
    assert layout.zshenv.read_text() == PREVIEW_SHAPES["block"]


def test_the_uninstall_preview_predicts_the_failure_over_a_directory_drop_in(
        tmp_path):
    """An enabled drop-in path holding a directory: the teardown's `rm -f`
    fails on it, after the units are down (issue #240). The preview says
    FAIL and exits 3 rather than promising a removal."""
    layout = Layout(tmp_path)
    layout.fishconf.mkdir()
    preview, layout = run_install(tmp_path, ["--uninstall", "--dry-run"],
                                  fake_uid=0, layout=layout)
    out = preview.stdout + preview.stderr
    assert preview.returncode == 3, out
    line = _preview_lines(preview.stdout)["hooks.fish.file"]
    assert line.startswith("FAIL: it is a directory"), out
    assert "would fail on a hook file above" in preview.stdout, out

    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0,
                                 layout=layout)
    assert result.returncode != 0, result.stdout + result.stderr
    assert layout.fishconf.is_dir()


def test_the_uninstall_preview_names_what_it_does_not_check(tmp_path):
    """Root, the helper's own wrapped_names.sh and the units stopping are
    writing-run refusals that are not about a hook file. The preview does
    not make them, and says so rather than letting exit 0 read as clean:
    here wrapped_names.sh is somebody else's, which the writing run refuses
    and the preview cannot see."""
    stat_body = stat_stub_uid_for("*wrapped_names.sh", "1000 644")
    preview, layout = run_install(tmp_path, ["--uninstall", "--dry-run"],
                                  fake_uid=0, stat_body=stat_body)
    assert preview.returncode == 0, preview.stdout + preview.stderr
    said = " ".join(line.lstrip("# ") for line in preview.stdout.splitlines())
    for unchecked in ("Not checked here", "root", "wrapped_names.sh",
                      "whether systemd stops the units"):
        assert unchecked in said, preview.stdout

    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0,
                                 layout=layout, stat_body=stat_body)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "wrapped_names.sh" in result.stderr


@pytest.mark.parametrize("hook, shape", [("bash", "symlink"),
                                         ("zsh", "directory")])
def test_a_by_hand_uninstall_preview_lists_every_hook_past_a_refused_file(
        tmp_path, hook, shape):
    """An enabled block-style hook file that is a symlink or not a regular
    file is refused by the writing run. The dry run notes it, as it notes
    an owner or mode refusal, and carries on: every hook is listed, the
    "not checked" line is printed, and the exit is the refusal's 3."""
    layout = Layout(tmp_path)
    path = _hook_path(layout, hook)
    if shape == "symlink":
        target = tmp_path / "target"
        target.write_text(PREVIEW_SHAPES["block"])
        os.symlink(str(target), str(path))
    else:
        path.mkdir()
    preview, layout = run_install(tmp_path, ["--uninstall", "--dry-run"],
                                  fake_uid=0, layout=layout)
    out = preview.stdout + preview.stderr
    assert preview.returncode == 3, out
    said = _preview_lines(preview.stdout)
    assert set(said) == {"hooks.bash.file", "hooks.zsh.file",
                         "hooks.fish.file"}, out
    assert said["hooks.%s.file" % hook].startswith("refuse, exit 3"), out
    noted = "a symlink" if shape == "symlink" else "not a regular file"
    assert ("NOTE: hooks.%s.file %s is %s, so --uninstall will refuse"
            % (hook, path, noted)) in preview.stdout, out
    assert "Not checked here" in preview.stdout, out
    assert preview.stderr == "", out

    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0,
                                 layout=layout)
    assert result.returncode == 3, result.stdout + result.stderr


@pytest.mark.skipif(os.getuid() == 0, reason="root reads every file")
@pytest.mark.parametrize("enabled", [True, False])
def test_the_uninstall_preview_does_not_read_under_an_untrusted_directory(
        tmp_path, enabled):
    """Under a directory another account can write, a regular file can be
    swapped for a FIFO between the type test and the read, which would hang
    the dry run. The writing run refuses there before reading, so the dry
    run stops at its note too. Observed through a file this account cannot
    read: a read attempt would say NOT CHECKED, not refuse."""
    zdir = tmp_path / "zdir"
    zdir.mkdir()
    layout = Layout(tmp_path, zshenv=zdir / "zshenv")
    layout.zshenv.write_text(PREVIEW_SHAPES["block"])
    os.chmod(str(layout.zshenv), 0)
    try:
        preview, layout = run_install(
            tmp_path, ["--uninstall", "--dry-run"], fake_uid=None,
            layout=layout, stat_body=stat_stub_uid_for(str(zdir), "1000 755"),
            **{"hooks.zsh.enabled": enabled})
    finally:
        os.chmod(str(layout.zshenv), 0o644)
    out = preview.stdout + preview.stderr
    assert preview.returncode == 3, out
    line = _preview_lines(preview.stdout)["hooks.zsh.file"]
    assert line.startswith("refuse, exit 3"), out


def _hidden_hook_layout(tmp_path, hook, open_untrusted):
    """`open/locked/sub/hookfile`, with `locked` at mode 0 so this account
    cannot search it. `stat` is a stub that answers what root would see for
    the part of the chain this account can stat -- `open` as uid 1000 mode
    777 when `open_untrusted`, else root 0755; `locked` as root, mode 0 --
    and runs the REAL stat below `locked`, which this account is refused.
    Everything else is root 0755, so no other hook's user-owned chain is a
    refusal here. Returns `(layout, stat_body, locked)`."""
    opn = tmp_path / "open"
    locked = opn / "locked"
    parent = locked / "sub"
    parent.mkdir(parents=True)
    kwargs = {{"bash": "bashrc", "zsh": "zshenv", "fish": "fishconf"}[hook]:
              parent / "hookfile"}
    layout = Layout(tmp_path, **kwargs)
    _hook_path(layout, hook).write_text(
        PREVIEW_SHAPES["header" if hook == "fish" else "block"])
    stat_body = ('#!/bin/sh\ncase "$3" in\n'
                 '  %s) printf "%s\\n" ;;\n'
                 '  %s) printf "0 0\\n" ;;\n'
                 '  %s/*) exec %s "$@" ;;\n'
                 '  *) printf "0 755\\n" ;;\nesac\n'
                 % (opn, "1000 777" if open_untrusted else "0 755",
                    locked, locked, H.REAL_STAT))
    return layout, stat_body, locked


def _hidden_preview(tmp_path, hook, enabled, open_untrusted):
    layout, stat_body, locked = _hidden_hook_layout(tmp_path, hook,
                                                    open_untrusted)
    os.chmod(str(locked), 0)
    try:
        preview, layout = run_install(tmp_path, ["--uninstall", "--dry-run"],
                                      layout=layout, stat_body=stat_body,
                                      **{"hooks.%s.enabled" % hook: enabled})
    finally:
        os.chmod(str(locked), 0o755)
    return preview, _preview_lines(preview.stdout)["hooks.%s.file" % hook]


@pytest.mark.skipif(os.getuid() == 0, reason="root searches a mode-0 directory")
@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize("hook", ["bash", "zsh"])
def test_a_hook_above_an_unsearchable_directory_is_not_checked(
        tmp_path, hook, enabled):
    """The unsearchable directory sits ABOVE the file's own parent, and the
    `stat` below it is the real one, so the walk cannot examine the parent
    out of this account's permissions. With the chain above it trusted,
    that is no refusal of root's: it is NOT CHECKED, and no NOTE claims
    one."""
    preview, line = _hidden_preview(tmp_path, hook, enabled,
                                    open_untrusted=False)
    out = preview.stdout + preview.stderr
    assert preview.returncode == 0, out
    assert line == ("NOT CHECKED: a directory above it cannot be searched "
                    "by this account"), out
    assert "will refuse" not in preview.stdout, out


@pytest.mark.skipif(os.getuid() == 0, reason="root searches a mode-0 directory")
@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize("hook", ["bash", "zsh"])
def test_an_untrusted_directory_above_an_unsearchable_one_is_a_refusal(
        tmp_path, hook, enabled):
    """The part of the chain this account CAN stat is walked before it
    answers NOT CHECKED. A directory there another account can write is
    the writing run's refusal whatever lies below it (root's view, with
    `locked` searchable, refuses), so the dry run refuses too: exit 3."""
    preview, line = _hidden_preview(tmp_path, hook, enabled,
                                    open_untrusted=True)
    out = preview.stdout + preview.stderr
    assert preview.returncode == 3, out
    assert line.startswith("refuse, exit 3: a directory above it is not "
                           "trusted"), out
    assert ("NOTE: %s is owned by uid 1000, not root"
            % (tmp_path / "open")) in preview.stdout, out


@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize("hook", ["bash", "zsh"])
def test_roots_view_of_the_untrusted_layout_refuses(tmp_path, hook, enabled):
    """The oracle the two tests above are held to: the same layout with
    `locked` searchable, which is what root sees, refuses in the dry run
    and in the writing run alike."""
    layout, stat_body, _locked = _hidden_hook_layout(tmp_path, hook, True)
    overrides = {"hooks.%s.enabled" % hook: enabled}
    preview, layout = run_install(tmp_path, ["--uninstall", "--dry-run"],
                                  fake_uid=0, layout=layout,
                                  stat_body=stat_body, **overrides)
    assert preview.returncode == 3, preview.stdout + preview.stderr
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0,
                                 layout=layout, stat_body=stat_body,
                                 **overrides)
    assert result.returncode == 3, result.stdout + result.stderr
    assert "owned by uid 1000, not root" in result.stderr


@pytest.mark.skipif(os.getuid() == 0, reason="root searches a mode-0 directory")
@pytest.mark.parametrize("enabled", [True, False])
@pytest.mark.parametrize("open_untrusted, want_rc, want_line", [
    (True, 3, "refuse, exit 3: a directory above it is not trusted"),
    (False, 0, "NOT CHECKED: a directory above it cannot be searched"),
])
def test_a_fish_drop_in_above_an_unsearchable_directory(
        tmp_path, enabled, open_untrusted, want_rc, want_line):
    """On a hidden path the dry run predicts the writing deploy.py, which
    walks the drop-in's chain whether the hook is enabled or not (Trevor's
    ruling on round 7). So an untrusted directory above the unsearchable
    one is a refusal for an enabled drop-in too, although the writing
    helper on its own would remove it whole; a trusted one is NOT
    CHECKED."""
    preview, line = _hidden_preview(tmp_path, "fish", enabled,
                                    open_untrusted=open_untrusted)
    out = preview.stdout + preview.stderr
    assert preview.returncode == want_rc, out
    assert line.startswith(want_line), out


# --------------------------------------------------------------------------
# the marker that dates PATH injection (ADR-0035)
# --------------------------------------------------------------------------

FIRST_HOOK = "first-hook.state"


def _marker(layout):
    return (layout.spool / FIRST_HOOK).read_text().splitlines()


@pytest.mark.parametrize("shell", SHELLS)
def test_a_first_install_writes_the_injection_marker(tmp_path, shell):
    """No hook on disk at the start: `injected <epoch>`, taken no later than
    the install and no earlier than the test began, mode 0640. Mutation:
    drop the seed, and this fails."""
    import time
    before = int(time.time())
    layout = _drift_install(tmp_path, shell)
    lines = _marker(layout)
    assert len(lines) == 1 and lines[0].startswith("injected "), lines
    when = int(lines[0].split()[1])
    assert before <= when <= int(time.time()), (before, when)
    assert stat.S_IMODE((layout.spool / FIRST_HOOK).stat().st_mode) == 0o640


@pytest.mark.parametrize("shell", SHELLS)
def test_a_reinstall_keeps_the_first_marker(tmp_path, shell):
    """The marker is written once. Mutation: rewrite it on every --system,
    and the second install's time replaces the first's."""
    layout = _drift_install(tmp_path, shell)
    (layout.spool / FIRST_HOOK).write_text("injected 1\n")
    layout = _drift_install(tmp_path, shell, layout=layout)
    assert _marker(layout) == ["injected 1"], _marker(layout)


@pytest.mark.parametrize("shell", SHELLS)
def test_an_install_over_hooks_with_no_marker_records_unknown(tmp_path, shell):
    """The hooks are on disk from an install that kept no marker: now would
    be a cutoff after sessions that were already covered, so the marker says
    `unknown`. Mutation: write `injected <now>` regardless, and this
    fails."""
    layout = _drift_install(tmp_path, shell)
    (layout.spool / FIRST_HOOK).unlink()
    layout = _drift_install(tmp_path, shell, layout=layout)
    assert _marker(layout) == ["unknown"], _marker(layout)


@pytest.mark.parametrize("shell", SHELLS)
def test_a_relink_never_writes_the_marker(tmp_path, shell):
    """Only --system dates the injection. Mutation: seed it in the relink,
    and an upgraded node gains a cutoff at its first poll."""
    layout = _drift_install(tmp_path, shell)
    (layout.spool / FIRST_HOOK).unlink()
    _drift_relink(tmp_path, layout, shell)
    assert not (layout.spool / FIRST_HOOK).exists()


@pytest.mark.parametrize("shell", SHELLS)
def test_the_uninstall_removes_the_marker_and_a_reinstall_dates_anew(
        tmp_path, shell):
    """The injection the marker dates ended at the uninstall."""
    layout = _drift_install(tmp_path, shell)
    (layout.spool / FIRST_HOOK).write_text("injected 1\n")
    result, layout = run_install(tmp_path, ["--uninstall"], fake_uid=0,
                                 layout=layout, script=layout.script,
                                 shell=_sh(shell))
    assert result.returncode == 0, result.stdout + result.stderr
    assert not os.path.lexists(str(layout.spool / FIRST_HOOK))
    layout = _drift_install(tmp_path, shell, layout=layout)
    assert _marker(layout)[0].startswith("injected ")
    assert _marker(layout) != ["injected 1"]


@pytest.mark.parametrize("shell", SHELLS)
def test_the_marker_is_never_written_through_a_link(tmp_path, shell):
    """A link at the name is replaced, never followed: the sentinel's bytes
    are unchanged. Mutation: `: > "./$1"`, and the sentinel is overwritten."""
    layout = _stateful_layout(tmp_path)
    H.stage_spool(layout)
    sentinel = _sentinel(tmp_path)
    before = _sentinel_state(sentinel)
    os.symlink(str(sentinel), str(layout.spool / FIRST_HOOK))
    layout = _drift_install(tmp_path, shell, layout=layout)
    assert _sentinel_state(sentinel) == before
    assert not (layout.spool / FIRST_HOOK).is_symlink()
    assert _marker(layout)[0].startswith("injected ")


@pytest.mark.parametrize("shell", SHELLS)
def test_the_marker_is_dated_before_the_first_hook_write(
        tmp_path, shell, monkeypatch):
    """A `date` that answers 1000 while the bash hook file has no block of
    ours and 2000 once it has one: the marker must say 1000. Mutation: read
    the date after the hook writes, and it says 2000."""
    layout = H.Layout(tmp_path)
    stub = tmp_path / "date-stub"
    stub.write_text(
        "#!/bin/sh\nif %s -qF '# >>> walk-blocker >>>' '%s' 2>/dev/null; "
        "then echo 2000; else echo 1000; fi\n"
        % (H._which("grep"), layout.bashrc))
    stub.chmod(0o755)
    real_which = H._which
    monkeypatch.setattr(
        H, "_which", lambda name: str(stub) if name == "date" else real_which(name))
    layout = _drift_install(tmp_path, shell, layout=layout)
    assert _marker(layout) == ["injected 1000"], _marker(layout)


@pytest.mark.parametrize("shell", SHELLS)
def test_a_best_effort_hook_alone_records_unknown(tmp_path, shell):
    """Only the fish drop-in stands, from an install that kept no marker, and
    fish is not on this install's PATH: the drop-in still puts the shim on
    PATH wherever fish runs, so the marker says `unknown`. Mutation: drop the
    best-effort shells from the prior-hook scan, or gate them on `command
    -v`, and this fails."""
    layout = _drift_install(tmp_path, shell)
    (layout.spool / FIRST_HOOK).unlink()
    layout.bashrc.unlink()
    layout.zshenv.unlink()
    assert layout.fishconf.is_file()
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 tools=ALL_TOOLS, layout=layout,
                                 fish_absent=True, shell=_sh(shell))
    assert result.returncode == 0, result.stdout + result.stderr
    assert _marker(layout) == ["unknown"], _marker(layout)


# Issue #246 (ADR-0038): a hook the site has since disabled counts toward "a
# hook of ours already stood" only where its file proves it ours, by the
# proof --uninstall asks that a disabled hook's file is ours.

def _install_with_only(tmp_path, shell, disabled, plant=None):
    """A first install writes every hook; then every hook file but the
    disabled shell's is removed with the marker, `plant` (a callable taking
    the disabled shell's path) replaces that one, and a second --system
    runs with the shell disabled. Returns the marker's lines."""
    layout = _drift_install(tmp_path, shell)
    (layout.spool / FIRST_HOOK).unlink()
    files = {"bash": layout.bashrc, "zsh": layout.zshenv,
             "fish": layout.fishconf}
    for name, path in files.items():
        if name != disabled:
            path.unlink()
    if plant is not None:
        plant(files[disabled])
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 tools=ALL_TOOLS, layout=layout,
                                 shell=_sh(shell),
                                 **{"hooks.%s.enabled" % disabled: False})
    assert result.returncode == 0, result.stdout + result.stderr
    return _marker(layout)


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("disabled", ["zsh", "fish"])
def test_a_disabled_hook_proven_ours_records_unknown(tmp_path, shell, disabled):
    """An earlier install's zsh block, or its fish drop-in, stands for a
    shell the site has since disabled, and no marker does: the hook still
    puts the shim on PATH for that shell, so the marker says `unknown`.
    Mutation: scan only the enabled hooks, and this reads `injected`."""
    lines = _install_with_only(tmp_path, shell, disabled)
    assert lines == ["unknown"], lines


def _write(text):
    return lambda path: path.write_text(text)


def _remove(path):
    path.unlink()


def _link_to_ours(path):
    """A symlink to a file carrying our block: never ours, however it
    reads."""
    target = path.parent / (path.name + ".target")
    os.rename(str(path), str(target))
    os.symlink(str(target), str(path))


@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("disabled, plant", [
    ("fish", _write("# someone else's fish config\nset -gx X 1\n")),
    ("zsh", _write("# a stock zshenv\nexport X=1\n")),
    ("zsh", _remove),
    ("fish", _remove),
    ("zsh", _link_to_ours),
], ids=["fish-without-header", "zsh-without-block", "zsh-absent",
        "fish-absent", "zsh-symlink"])
def test_a_disabled_hook_not_proven_ours_does_not_count(
        tmp_path, shell, disabled, plant):
    """A disabled shell's file that does not prove itself walk-blocker's --
    a drop-in without the generated header, a block file with no block of
    ours, no file at all, a symlink -- is not a hook of ours, so the install
    dates a new run. Mutation: prove a disabled hook as an enabled one is
    found (hook_on_disk()), and the headerless drop-in and the link read
    `unknown`; count every disabled hook, and all of them do."""
    lines = _install_with_only(tmp_path, shell, disabled, plant=plant)
    assert len(lines) == 1 and lines[0].startswith("injected "), lines


@pytest.mark.parametrize("shell", SHELLS)
def test_an_enabled_hook_still_counts_beside_a_disabled_one_not_proven_ours(
        tmp_path, shell):
    """The enabled bash block stands, and the disabled zsh file is a stock
    one with no block of ours: the bash block alone makes the date
    unknowable, whatever the scan of the disabled hooks finds. Mutation:
    reset `_fh_prior` just before the disabled hook's proof, and this reads
    `injected`."""
    layout = _drift_install(tmp_path, shell)
    (layout.spool / FIRST_HOOK).unlink()
    layout.fishconf.unlink()
    layout.zshenv.write_text("# a stock zshenv\nexport X=1\n")
    assert BEGIN in layout.bashrc.read_text()
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 tools=ALL_TOOLS, layout=layout,
                                 shell=_sh(shell),
                                 **{"hooks.zsh.enabled": False})
    assert result.returncode == 0, result.stdout + result.stderr
    assert _marker(layout) == ["unknown"], _marker(layout)


def _stat_untrusting(directory):
    """STAT_ROOT_755, which passes the spool's query through so the marker
    can be written, except that the chain walk's query for `directory`
    answers uid 1000."""
    head, body = H.STAT_ROOT_755.split("\n", 1)
    return (head + "\n"
            "if [ \"$2\" = '%%u %%a' ] && [ \"$3\" = '%s' ]; then\n"
            "    printf '1000 755\\n'; exit 0\n"
            "fi\n" % directory + body)


@pytest.mark.parametrize("shell", SHELLS)
def test_a_disabled_hook_naming_an_enabled_hooks_file_is_skipped(
        tmp_path, shell):
    """A hand-edited copy (the build refuses two hooks naming one file,
    issue #224) points the disabled fish drop-in at the enabled bash rc,
    which opens with the drop-in's header and carries no block of ours. The
    enabled scan has answered for that file, and no hook of ours stands in
    it, so the install dates a new run. Mutation: delete the
    SG_ENABLED_FILES skip from the marker scan, and the header proves the
    file ours and the marker says `unknown`."""
    layout = H.Layout(tmp_path, fishconf=tmp_path / "bashrc")
    layout.bashrc.write_text(FISH_HEADER + "\nexport X=1\n")
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 tools=ALL_TOOLS, layout=layout,
                                 shell=_sh(shell),
                                 **{"hooks.fish.enabled": False})
    assert result.returncode == 0, result.stdout + result.stderr
    lines = _marker(layout)
    assert len(lines) == 1 and lines[0].startswith("injected "), lines


@pytest.mark.skipif(os.getuid() == 0, reason="root reads every file")
@pytest.mark.parametrize("shell", SHELLS)
@pytest.mark.parametrize("disabled", ["zsh", "fish"])
def test_a_disabled_hook_under_an_untrusted_chain_is_neither_read_nor_refused(
        tmp_path, shell, disabled):
    """Our zsh block, or our fish drop-in, stands for a disabled shell, in a
    directory the stand-in `stat` calls someone else's. Another account
    could swap the file for a FIFO before the read, so it is not read and
    not counted; and the install does not write it, so it is no reason to
    refuse or to say anything. The file is mode 0, so a read by this test's
    account fails with an error naming its path, which the output must not
    carry; a read whose error output is discarded is not seen. Mutations:
    drop the chain walk from hook_proven_ours(), or read the file and then
    answer no, and the read fails aloud."""
    hdir = tmp_path / "hdir"
    hdir.mkdir()
    if disabled == "zsh":
        layout = H.Layout(tmp_path, zshenv=hdir / "zshenv")
    else:
        layout = H.Layout(tmp_path, fishconf=hdir / "fish-conf.fish")
    layout = _drift_install(tmp_path, shell, layout=layout)
    files = {"bash": layout.bashrc, "zsh": layout.zshenv,
             "fish": layout.fishconf}
    if disabled == "zsh":
        assert BEGIN in layout.zshenv.read_text()
    else:
        assert layout.fishconf.read_text().startswith(FISH_HEADER + "\n")
    (layout.spool / FIRST_HOOK).unlink()
    for name, path in files.items():
        if name != disabled:
            path.unlink()
    files[disabled].chmod(0)
    result, layout = run_install(tmp_path, ["--system"], fake_uid=0,
                                 tools=ALL_TOOLS, layout=layout,
                                 shell=_sh(shell),
                                 stat_body=_stat_untrusting(hdir),
                                 **{"hooks.%s.enabled" % disabled: False})
    assert result.returncode == 0, result.stdout + result.stderr
    assert str(hdir) not in result.stdout + result.stderr
    lines = _marker(layout)
    assert len(lines) == 1 and lines[0].startswith("injected "), lines


@pytest.mark.parametrize("shell", SHELLS)
def test_a_marker_with_no_hook_on_disk_is_replaced(tmp_path, shell):
    """An uninstall that could not reach the spool strips the hooks and
    leaves the marker. With no hook on disk the run it dated has ended, so
    the next install dates its own. Mutation: keep any regular file at the
    name, and `injected 1` survives."""
    layout = _drift_install(tmp_path, shell)
    (layout.spool / FIRST_HOOK).write_text("injected 1\n")
    for hook in (layout.bashrc, layout.zshenv, layout.fishconf):
        hook.unlink()
    layout = _drift_install(tmp_path, shell, layout=layout)
    lines = _marker(layout)
    assert len(lines) == 1 and lines[0].startswith("injected "), lines
    assert lines != ["injected 1"], lines


@pytest.mark.parametrize("shell", SHELLS)
def test_a_directory_at_the_marker_name_is_left(tmp_path, shell):
    """A directory at the name is not replaced and nothing is written into
    it; the install still succeeds, and a reader finds no marker."""
    layout = _stateful_layout(tmp_path)
    H.stage_spool(layout)
    (layout.spool / FIRST_HOOK).mkdir()
    layout = _drift_install(tmp_path, shell, layout=layout)
    assert (layout.spool / FIRST_HOOK).is_dir()
    assert os.listdir(str(layout.spool / FIRST_HOOK)) == []
    assert not os.path.lexists(str(layout.spool / (FIRST_HOOK + ".new")))
