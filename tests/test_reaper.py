"""Layer 2 against synthetic /proc, cgroup and mount fixtures.

Everything here is built on disk and read by the real functions. The reaper's
job is to be right about a live node, and the cases that matter -- PSI
differencing, a wedged D-state process, a finding that must not re-fire -- are
exactly the ones that a mock would let us assert the wrong answer about.

The module under test is the STAMPED reaper (see `_reaper_helpers`): the
in-tree `node/reaper.py` with a fictional site's values compiled in, imported
from a scratch directory beside a copy of the rule table, the way the payload
lays it out. The mount table is conftest's fixture table: `/scratch` and
`/home` are the two mounts of one parallel-filesystem type (`/home` loosened
to depth 4), `/archive` an NFS export, `/` local and cheap. Every uid, pid
and cgroup leaf is a fixture value (ADR-0014).
"""

import io
import errno
import json
import os
import shutil
import subprocess
import sys
import time

import pytest

from _reaper_helpers import (REQUIRED_SOURCES, load_stamped_reaper,
                             site_values, source_text, stamped_text)
from argv_cases import CASES, RCLONE_CASES
from conftest import BASE_MOUNTS, resolve_cwd, run_shim
import walk_blocker
from walk_blocker import stamp

VALUES = site_values()
reaper = load_stamped_reaper(VALUES)
# The reaper's own rule table -- the copy beside it -- so a monkeypatch on
# `R` lands on the module the reaper actually calls.
R = reaper.R
POLICY = reaper.POLICY

CLK = os.sysconf("SC_CLK_TCK")

# Fixture identities. Two users, and generic cgroup leaves: a seated session,
# a seatless one, a container scope.
UID_A = 1000
UID_B = 1001
SEATED = "session-42.scope"
SEATLESS = "session-c7.scope"
CONTAINER = "docker-abc123.scope"


# --------------------------------------------------------------------------
# fixtures
# --------------------------------------------------------------------------

def write_slice(root, uid, io_full_total, cpu_some_total=0.0, cpu_usage=0.0):
    base = root / ("user-%d.slice" % uid)
    base.mkdir(parents=True, exist_ok=True)
    (base / "io.pressure").write_text(
        "some avg10=0.00 avg60=0.00 avg300=0.00 total=%d\n"
        "full avg10=0.00 avg60=0.00 avg300=0.00 total=%d\n"
        % (int(io_full_total), int(io_full_total)))
    (base / "cpu.pressure").write_text(
        "some avg10=0.00 avg60=0.00 avg300=0.00 total=%d\n"
        "full avg10=0.00 avg60=0.00 avg300=0.00 total=%d\n"
        % (int(cpu_some_total), int(cpu_some_total)))
    (base / "cpu.stat").write_text("usage_usec %d\nuser_usec 0\n" % int(cpu_usage))
    return base


def write_proc(root, pid, comm, argv, uid=UID_A, ppid=1, state="D",
               cpu_s=0.0, age_s=0.0, uptime=1000000.0, cwd=None,
               cgroup=SEATED, stdin=None):
    base = root / str(pid)
    base.mkdir(parents=True, exist_ok=True)
    ticks = int((uptime - age_s) * CLK)
    utime = int(cpu_s * CLK)
    fields = ["0"] * 20
    fields[0] = state
    fields[1] = str(ppid)
    fields[11] = str(utime)
    fields[12] = "0"
    fields[19] = str(ticks)
    (base / "stat").write_text("%d (%s) %s\n" % (pid, comm, " ".join(fields)))
    # A kernel thread has a ZERO-BYTE cmdline, and that is a different thing
    # from a process whose single argument is the empty string: joining an
    # empty argv and appending the terminator writes one NUL, which read_proc
    # correctly reads back as [""] -- one empty argument. Writing nothing at
    # all is what models `[kworker/...]`.
    (base / "cmdline").write_bytes(
        b"\0".join(a.encode() for a in argv) + b"\0" if argv else b"")
    (base / "status").write_text("Name:\t%s\nUid:\t%d\t%d\t%d\t%d\n"
                                 % (comm, uid, uid, uid, uid))
    # Defaults to a seated-session scope so the cases written before origin
    # existed keep describing a plausible process. cgroup=None omits the file
    # entirely, which is what a process exiting mid-scan looks like. A value
    # starting "/" is a whole cgroup path, for a process outside any user
    # slice -- a system service, or pid 1 in init.scope.
    if cgroup is not None:
        (base / "cgroup").write_text(
            "0::%s\n" % cgroup if cgroup.startswith("/")
            else "0::/user.slice/user-%d.slice/%s\n" % (uid, cgroup))
    # fd/0, for the tools that decide what they walk by asking whether stdin
    # is a terminal. Omitted by default, which read_proc reads as None -- the
    # unreadable case, and what a process belonging to another user really
    # looks like to an unprivileged scan. Pass a device path to model the
    # other two: os.stat follows the link, so the fixture needs a REAL device
    # rather than a name that looks like one.
    if stdin is not None:
        (base / "fd").mkdir(exist_ok=True)
        try:
            os.symlink(stdin, str(base / "fd" / "0"))
        except OSError:
            pass
    if cwd is not None:
        try:
            os.symlink(cwd, str(base / "cwd"))
        except OSError:
            pass
    (root / "uptime").write_text("%f 0.0\n" % uptime)
    return base


@pytest.fixture
def procfs(tmp_path):
    root = tmp_path / "proc"
    root.mkdir()
    (root / "uptime").write_text("1000000.0 0.0\n")
    return root


@pytest.fixture
def mounts_path(tmp_path):
    path = tmp_path / "mounts"
    path.write_text(BASE_MOUNTS)
    return str(path)


def read_mounts(path):
    """The fixture table as the reaper reads it, judged by the stamped policy."""
    return R.read_mounts(path, POLICY)


def scan(procfs_root):
    return reaper.scan_procs(str(procfs_root))


def persisted(procs):
    """A d_streak saying every process has been in D for as many polls as
    the opaque_traversal arm requires (ADR-0020), for tests that classify
    one snapshot and are about some other term of that arm."""
    return {p.key: reaper.OPAQUE_D_POLLS for p in procs.values()}


def _read_audit(path):
    with open(path) as fh:
        return [json.loads(line) for line in fh if line.strip()]


def _seed_state(tmp_path, uids=("1001",)):
    reaper.save_state(
        os.path.join(str(tmp_path / "spool"), "reaper-state.json"),
        {"sample": {"ts": time.time() - 60.0,
                    "slices": {uid: {"io_full_total": 0.0,
                                     "io_some_total": 0.0,
                                     "cpu_some_total": 0.0,
                                     "cpu_usage_usec": 0.0}
                               for uid in uids}}})


def _stalling_kill_args(tmp_path, cg, procfs_root, mounts_path, extra=()):
    """A `--kill` run() wired to seed a stalling uid-1001 slice and act
    against synthetic /proc entries for it, without waiting out the real
    kill grace (the injected sleep in each test makes that free)."""
    _seed_state(tmp_path)
    return reaper.build_parser().parse_args([
        "--kill",
        "--spool", str(tmp_path / "spool"),
        "--audit", str(tmp_path / "audit.jsonl"),
        "--cgroup-root", str(cg),
        "--proc-root", str(procfs_root),
        "--mounts", mounts_path,
        "--min-interval", "0",
    ] + list(extra))


def _report_args(tmp_path, cg, procfs_root, mounts_path, extra=()):
    """A --report (no --kill) run() wired the same way _stalling_kill_args
    is, for tests about the audit trail itself rather than about killing."""
    _seed_state(tmp_path)
    return reaper.build_parser().parse_args([
        "--spool", str(tmp_path / "spool"),
        "--audit", str(tmp_path / "audit.jsonl"),
        "--cgroup-root", str(cg),
        "--proc-root", str(procfs_root),
        "--mounts", mounts_path,
        "--min-interval", "0",
    ] + list(extra))


def _blind_args(tmp_path, procfs_root, mounts_path, spool=None):
    return reaper.build_parser().parse_args([
        "--spool", str(spool or (tmp_path / "spool")),
        "--audit", str(tmp_path / "audit.jsonl"),
        "--cgroup-root", str(tmp_path / "no-such-cgroup-root"),
        "--proc-root", str(procfs_root),
        "--mounts", mounts_path,
    ])


# --------------------------------------------------------------------------
# the stamp: what the build compiles in (ADR-0013)
# --------------------------------------------------------------------------

def test_the_source_carries_exactly_the_required_markers():
    """The `CONSUMERS["reaper.py"]` row, pinned from the file's side: every
    required source has a marker, and no marker names a source the row does
    not list -- a marker outside the row would be stamped and never checked
    for presence, which is the `missing` class the stamp module calls the one
    failure the gate must never report as success."""
    present = [m.source for m in stamp.find_markers(source_text())]
    assert sorted(present) == sorted(REQUIRED_SOURCES)
    assert len(present) == len(set(present)), "a source stamped twice"


def test_stamped_constants_are_carried_into_the_module():
    """The fictional site's values, not the in-tree placeholders, are what
    the imported module holds -- and the compiled policy is built from them."""
    assert reaper.__version__ == walk_blocker.__version__
    assert reaper.CGROUP_USER_SLICE == VALUES["site.toml:reaper.cgroup_root"]
    assert reaper.SLICE_PREFIX == "user-" and reaper.SLICE_SUFFIX == ".slice"
    assert reaper.TRAVERSAL_BUDGET_S == VALUES["site.toml:reaper.traversal_budget_s"]
    assert reaper.FANOUT_N == VALUES["site.toml:reaper.fanout_n"]
    assert reaper.IO_STALL_FRACTION == VALUES["site.toml:reaper.io_stall_fraction"]
    assert reaper.CPU_STALL_FRACTION == VALUES["site.toml:reaper.cpu_stall_fraction"]
    assert reaper.KILL_GRACE_S == VALUES["site.toml:reaper.kill_grace_s"]
    assert reaper.MAX_KILLS == VALUES["site.toml:reaper.max_kills"]
    assert reaper.SETTLE_S == VALUES["site.toml:reaper.settle_s"]
    assert reaper.AUDIT_MAX_BYTES == VALUES["site.toml:reaper.audit_max_bytes"]
    assert reaper.STREAM_FILTERS == ("tail",)
    assert reaper.MOUNT_TABLE == "/proc/mounts"
    # Lists arrive as tuples: the constant on the node is not meant to change.
    assert isinstance(reaper.ORIGINS, tuple) and isinstance(reaper.REMOTE_FSTYPES, tuple)
    # The policy is the fixture policy, assembled from the stamped fields.
    assert reaper.POLICY_DEFAULTS.remote_fstypes == ("wekafs", "nfs4")
    assert reaper.POLICY_DEFAULTS.remote_proxy is True
    assert reaper.POLICY_DEFAULTS.maxdepth_allowed == 2
    assert reaper.POLICY_DEFAULTS.unscoped_depth == 2
    assert reaper.POLICY_DEFAULTS.depth_allowance_max == 8
    assert reaper.POLICY_DEFAULTS.mounts == {"/home": ("expensive", 4)}


def test_the_parser_defaults_are_the_compiled_values():
    """The thresholds left the rule table and live here; the CLI's defaults
    are the stamped constants, so a `--threshold` left off means the site's
    value and not a number typed into an argparse call."""
    args = reaper.build_parser().parse_args([])
    assert args.io_threshold == reaper.IO_STALL_FRACTION
    assert args.cpu_threshold == reaper.CPU_STALL_FRACTION
    assert args.budget == reaper.TRAVERSAL_BUDGET_S
    assert args.fanout == reaper.FANOUT_N
    assert args.max_kills == reaper.MAX_KILLS
    assert args.settle == reaper.SETTLE_S
    assert args.cgroup_root == reaper.CGROUP_USER_SLICE
    assert args.mounts == reaper.MOUNT_TABLE


def test_a_stale_marker_is_reported_by_check_text():
    """A marker whose value disagrees with the site is `stale`; a marker that
    is gone is `missing`, and missing is the louder of the two on purpose."""
    current = stamped_text(VALUES)
    assert stamp.check_text(current, VALUES, "py", REQUIRED_SOURCES) == []

    fanout = "FANOUT_N = %r  # GENERATED from site.toml:reaper.fanout_n" % (
        VALUES["site.toml:reaper.fanout_n"],)
    assert fanout in current
    drifted = current.replace(fanout, fanout.replace(
        "= %r" % (VALUES["site.toml:reaper.fanout_n"],), "= 99", 1))
    findings = stamp.check_text(drifted, VALUES, "py", REQUIRED_SOURCES)
    assert len(findings) == 1 and findings[0].startswith("stale:"), findings
    assert "FANOUT_N" in findings[0]

    removed = current.replace(fanout + "\n", "")
    findings = stamp.check_text(removed, VALUES, "py", REQUIRED_SOURCES)
    assert findings == ["missing: no `# GENERATED from site.toml:reaper.fanout_n` marker"]

    # The in-tree file is allowed to be stale (its placeholders are not a
    # site's) but must never be missing a required marker.
    for finding in stamp.check_text(source_text(), VALUES, "py", REQUIRED_SOURCES):
        assert finding.startswith("stale:"), finding


def test_the_policy_seams_are_honored_at_import(tmp_path, monkeypatch):
    """`POLICY = Policy.from_env(POLICY_DEFAULTS)` is the audited seam of
    ADR-0013: the compiled defaults stand, and the two `WALK_BLOCKER_*` test
    seams replace what they name, exactly as the shim treats them."""
    monkeypatch.setenv("WALK_BLOCKER_FSTYPES", "ext4:xfs")
    monkeypatch.setenv("WALK_BLOCKER_DEPTH_BY_MOUNT", "/scratch=3")
    seamed = load_stamped_reaper(VALUES, str(tmp_path))
    assert seamed.POLICY_DEFAULTS.remote_fstypes == ("wekafs", "nfs4")
    assert seamed.POLICY.remote_fstypes == ("ext4", "xfs")
    assert seamed.POLICY.mounts == {"/home": ("expensive", None),
                                    "/scratch": ("expensive", 3)}


def test_version_flag_names_the_product(capsys):
    with pytest.raises(SystemExit) as exc:
        reaper.build_parser().parse_args(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip().splitlines()[-1] == "walk-blocker %s" % walk_blocker.__version__


def test_the_spool_default_is_local_and_named_for_the_product(monkeypatch):
    monkeypatch.delenv("WALK_BLOCKER_SPOOL", raising=False)
    monkeypatch.setenv("USER", "someone")
    assert reaper.default_spool() == "/var/tmp/walk-blocker-someone"
    monkeypatch.setenv("WALK_BLOCKER_SPOOL", "/var/tmp/elsewhere")
    assert reaper.default_spool() == "/var/tmp/elsewhere"


# --------------------------------------------------------------------------
# PSI differencing
# --------------------------------------------------------------------------

def test_psi_totals_are_differenced_not_read(tmp_path):
    """PSI totals are cumulative since boot. Reading totals means every
    finding is a finding forever."""
    root = tmp_path / "cg"
    root.mkdir()
    write_slice(root, UID_A, io_full_total=23.8 * 3600 * 1e6)  # a day's total
    first = reaper.sample_slices(str(root))

    # Second poll one minute later, with no new stall at all.
    write_slice(root, UID_A, io_full_total=23.8 * 3600 * 1e6)
    second = reaper.sample_slices(str(root))
    second["ts"] = first["ts"] + 60.0

    ranked = reaper.stalling_slices(first, second)
    assert ranked, "the slice should still be ranked"
    uid, io_fraction, _cpu, _cpu_s = ranked[0]
    assert uid == UID_A
    assert io_fraction == 0.0, (
        "a lifetime total re-read as a finding is the bug this differencing "
        "exists to prevent")


def test_psi_difference_measures_the_interval(tmp_path):
    root = tmp_path / "cg"
    root.mkdir()
    write_slice(root, UID_A, io_full_total=1000.0 * 1e6)
    first = reaper.sample_slices(str(root))
    # 30 of the next 60 seconds are spent fully stalled on I/O.
    write_slice(root, UID_A, io_full_total=1030.0 * 1e6)
    second = reaper.sample_slices(str(root))
    second["ts"] = first["ts"] + 60.0

    uid, io_fraction, _c, _cs = reaper.stalling_slices(first, second)[0]
    assert uid == UID_A
    assert io_fraction == pytest.approx(0.5, abs=0.01)


def test_first_poll_reports_nothing(tmp_path):
    """With no previous sample there is no interval, so there is no finding."""
    root = tmp_path / "cg"
    root.mkdir()
    write_slice(root, UID_A, io_full_total=9e12)
    only = reaper.sample_slices(str(root))
    assert reaper.stalling_slices(None, only) == []
    assert reaper.stalling_slices({}, only) == []


def test_counters_going_backwards_are_not_a_finding(tmp_path):
    """A reboot or a recreated slice resets the counter; that is not a stall."""
    root = tmp_path / "cg"
    root.mkdir()
    write_slice(root, UID_A, io_full_total=5000.0 * 1e6)
    first = reaper.sample_slices(str(root))
    write_slice(root, UID_A, io_full_total=1.0 * 1e6)
    second = reaper.sample_slices(str(root))
    second["ts"] = first["ts"] + 60.0
    assert reaper.stalling_slices(first, second) == []


def test_slices_are_matched_by_the_compiled_prefix_and_suffix(tmp_path):
    """Only `<prefix><uid><suffix>` directories are slices; a scope, the
    manager service or a stray directory beside them is not sampled."""
    root = tmp_path / "cg"
    root.mkdir()
    write_slice(root, UID_A, io_full_total=1.0)
    (root / "user-notanumber.slice").mkdir()
    (root / "session-42.scope").mkdir()
    (root / "user@1000.service").mkdir()
    assert set(reaper.sample_slices(str(root))["slices"]) == {str(UID_A)}


def test_the_io_threshold_is_a_fraction_in_the_open_interval():
    """Both stall thresholds are fractions of wall time, calibrated per site
    from the differenced rate (ADR-0002); the schema bounds them to (0, 1)
    and the compiled constants must land inside it, or the stall predicate
    is either always or never true."""
    assert 0.0 < reaper.IO_STALL_FRACTION < 1.0
    assert 0.0 < reaper.CPU_STALL_FRACTION < 1.0


# --------------------------------------------------------------------------
# classification
# --------------------------------------------------------------------------

def test_an_interior_empty_argv_element_survives_the_proc_read(procfs, mounts_path):
    """Only the TRAILING empty is an artifact; an interior one is real argv.

    /proc/<pid>/cmdline is NUL-TERMINATED, so the split always yields a final
    empty. Filtering every empty rather than that one made Layer 2 blind to
    `grep -r "" /scratch`: strip the empty and /scratch slides into the
    pattern slot, so the reaper reads the walk as the cwd while Layer 1
    refuses it against /scratch. The two layers must answer the same
    question about the same process.
    """
    write_proc(procfs, 4242, "grep", ["grep", "-r", "", "/scratch"],
               ppid=1, state="D")
    proc = scan(procfs)[4242]
    assert proc.argv == ["grep", "-r", "", "/scratch"], proc.argv
    hits, _unresolved, err = reaper.traversal_roots(proc, read_mounts(mounts_path))
    assert err is None, err
    assert [h[0] for h in hits] == ["/scratch"], hits


def test_orphan_traversal_is_the_incident_shape(procfs, mounts_path):
    """PPID 1, root on the expensive mount: the `find` whose `head` never
    sent SIGPIPE."""
    write_proc(procfs, 4101, "find",
               ["find", "/", "/home", "-type", "f",
                "-name", "slurm-4242_*.out", "-print"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    procs = scan(procfs)
    findings = reaper.classify(procs, read_mounts(mounts_path))
    verdicts = [f.verdict for f in findings]
    assert "orphan_traversal" in verdicts
    finding = [f for f in findings if f.verdict == "orphan_traversal"][0]
    assert finding.detail["fs"] == "wekafs"
    assert finding.detail["mount"] in ("/home", "/scratch")


def test_an_orphan_traversal_must_run_past_the_budget_first(procfs, mounts_path):
    """The orphan arm has the runaway arm's budget (ADR-0028): reparenting to
    init is how `nohup`, `setsid` and a detached session look too, so a
    young orphan is not yet a finding. Past the budget it is, and it is not
    in NEVER_KILL. The users' page tells people the same."""
    budget = reaper.TRAVERSAL_BUDGET_S
    write_proc(procfs, 4103, "find", ["find", "/home", "-type", "f"],
               uid=UID_B, ppid=1, state="D", cpu_s=2.0, age_s=5)
    assert reaper.classify(scan(procfs), read_mounts(mounts_path)) == []
    write_proc(procfs, 4103, "find", ["find", "/home", "-type", "f"],
               uid=UID_B, ppid=1, state="D", cpu_s=2.0, age_s=budget + 60)
    findings = reaper.classify(scan(procfs), read_mounts(mounts_path))
    assert [f.verdict for f in findings] == ["orphan_traversal"]
    assert "orphan_traversal" not in reaper.NEVER_KILL


def test_a_young_orphan_still_counts_toward_fanout(procfs, mounts_path):
    """The budget gates the per-process verdict, not membership of a
    fan-out: FANOUT_N young orphaned walks of one mount are still one."""
    for i in range(reaper.FANOUT_N):
        write_proc(procfs, 4110 + i, "find", ["find", "/scratch/s%d" % i, "-name", "x"],
                   uid=UID_B, ppid=1, state="D", cpu_s=1.0, age_s=60)
    verdicts = [f.verdict for f in reaper.classify(scan(procfs), read_mounts(mounts_path))]
    assert verdicts == ["fanout_traversal"], verdicts


def test_an_orphan_whose_age_cannot_be_read_is_not_a_finding(procfs, mounts_path):
    """ADR-0028: age is read from the process table, never inferred, so an
    orphan with no age is not past the budget. An unreadable uptime is what
    leaves age_s None; a walk that old in every other respect stays silent."""
    write_proc(procfs, 4120, "find", ["find", "/home", "-type", "f"],
               uid=UID_B, ppid=1, state="D", cpu_s=50.0,
               age_s=reaper.TRAVERSAL_BUDGET_S + 60)
    (procfs / "uptime").unlink()
    procs = scan(procfs)
    assert procs[4120].age_s is None
    assert reaper.classify(procs, read_mounts(mounts_path)) == []


def test_a_young_idle_orphan_on_an_expensive_mount_is_not_orphan_idle(procfs, mounts_path):
    """ADR-0028: below the budget the known-tool-on-an-expensive-mount branch
    still ends the process's classification, so a young orphan with almost no
    CPU does not fall through to orphan_idle, which covers orphans with no
    expensive root."""
    write_proc(procfs, 4121, "find", ["find", "/home", "-type", "f"],
               uid=UID_B, ppid=1, state="S", cpu_s=0.1, age_s=60)
    assert reaper.classify(scan(procfs), read_mounts(mounts_path)) == []


def test_runaway_traversal_has_a_live_parent(procfs, mounts_path):
    write_proc(procfs, 500, "bash", ["-bash"], uid=UID_B, ppid=1, state="S")
    write_proc(procfs, 4102, "grep", ["grep", "-rIn", "pat", "/home/someone"],
               uid=UID_B, ppid=500, state="D", cpu_s=420.0, age_s=38 * 60)
    procs = scan(procfs)
    findings = reaper.classify(procs, read_mounts(mounts_path))
    assert "runaway_traversal" in [f.verdict for f in findings]


def test_a_young_traversal_with_a_parent_is_left_alone(procfs, mounts_path):
    """Someone's interactive search that started ten seconds ago is work."""
    write_proc(procfs, 500, "bash", ["-bash"], uid=UID_B, ppid=1, state="S")
    write_proc(procfs, 501, "grep", ["grep", "-rIn", "pat", "/scratch"],
               uid=UID_B, ppid=500, state="D", cpu_s=0.4, age_s=10)
    procs = scan(procfs)
    assert reaper.classify(procs, read_mounts(mounts_path)) == []


def test_the_budget_is_the_compiled_constant(procfs, mounts_path):
    """`classify()` reads `TRAVERSAL_BUDGET_S` when no budget is passed: a
    walk one second under it is work, one second over it is a finding."""
    budget = reaper.TRAVERSAL_BUDGET_S
    write_proc(procfs, 500, "bash", ["-bash"], uid=UID_B, ppid=1, state="S")
    write_proc(procfs, 501, "grep", ["grep", "-rIn", "pat", "/scratch"],
               uid=UID_B, ppid=500, state="D", cpu_s=5.0, age_s=budget - 1)
    assert reaper.classify(scan(procfs), read_mounts(mounts_path)) == []
    write_proc(procfs, 501, "grep", ["grep", "-rIn", "pat", "/scratch"],
               uid=UID_B, ppid=500, state="D", cpu_s=5.0, age_s=budget + 1)
    assert [f.verdict for f in reaper.classify(scan(procfs), read_mounts(mounts_path))] == [
        "runaway_traversal"]


@pytest.mark.parametrize("ppid, verdict", [
    (500, "runaway_traversal"),
    (1, "orphan_traversal"),
])
def test_a_walk_exactly_at_the_budget_is_not_yet_past_it(
        procfs, mounts_path, ppid, verdict):
    """`past_budget` is a strict `>`, and the runaway and orphan arms both read
    it (ADR-0028); this test pins those two. A walk whose age IS the budget is
    not a finding, one second more is. The nearest ages the other tests use
    are a second either side for the runaway arm and a minute past for the
    orphan arm, so they would pass a `>=` as well.

    write_proc stores the start as whole clock ticks since boot, rounded
    down, so an age that is not a whole number of ticks before the uptime
    would read back up to a tick older than asked. A whole-second budget
    below a whole-second uptime is exact at any tick rate; the first
    assertion checks that it landed."""
    budget = reaper.TRAVERSAL_BUDGET_S
    write_proc(procfs, 500, "bash", ["-bash"], uid=UID_B, ppid=1, state="S")
    write_proc(procfs, 502, "find", ["find", "/scratch", "-type", "f"],
               uid=UID_B, ppid=ppid, state="D", cpu_s=5.0, age_s=budget)
    procs = scan(procfs)
    assert procs[502].age_s == budget, procs[502].age_s
    assert reaper.classify(procs, read_mounts(mounts_path)) == []
    write_proc(procfs, 502, "find", ["find", "/scratch", "-type", "f"],
               uid=UID_B, ppid=ppid, state="D", cpu_s=5.0, age_s=budget + 1)
    procs = scan(procfs)
    assert procs[502].age_s == budget + 1, procs[502].age_s
    assert [f.verdict for f in reaper.classify(procs, read_mounts(mounts_path))] == [
        verdict]


def test_an_opaque_traversal_exactly_at_the_budget_is_not_yet_past_it(
        procfs, mounts_path):
    """The opaque_traversal arm reads `past_budget` too (ADR-0020 keeps it a
    conjunct), and with the D streak already met it is the only term left
    between a young blocked process and a record. Issue #132: dropping it,
    or loosening `>` to `>=`, passed the suite. At the budget: nothing. One
    second past: exactly one opaque_traversal. Ages land exactly, as in the
    test above."""
    budget = reaper.TRAVERSAL_BUDGET_S
    argv = ["rsync", "-a", "/scratch/x", "/tmp/y"]
    write_proc(procfs, 900, "rsync", argv,
               uid=UID_B, ppid=800, state="D", cpu_s=5.0, age_s=budget)
    procs = scan(procfs)
    assert procs[900].age_s == budget, procs[900].age_s
    assert reaper.classify(procs, read_mounts(mounts_path),
                           d_streak=persisted(procs)) == []
    write_proc(procfs, 900, "rsync", argv,
               uid=UID_B, ppid=800, state="D", cpu_s=5.0, age_s=budget + 1)
    procs = scan(procfs)
    assert procs[900].age_s == budget + 1, procs[900].age_s
    findings = reaper.classify(procs, read_mounts(mounts_path),
                               d_streak=persisted(procs))
    assert [f.verdict for f in findings] == ["opaque_traversal"]


@pytest.mark.parametrize("comm, argv, ppid, verdict", [
    ("find", ["find", "/scratch", "-type", "f"], 500, "runaway_traversal"),
    ("find", ["find", "/scratch", "-type", "f"], 1, "orphan_traversal"),
    ("rsync", ["rsync", "-a", "/scratch/x", "/tmp/y"], 800, "opaque_traversal"),
])
def test_a_fraction_of_a_second_past_the_budget_is_past_it(
        procfs, mounts_path, comm, argv, ppid, verdict):
    """A real age is fractional; every other age these tests hand classify()
    is a whole second, so a `past_budget` that truncated, rounded or added
    half a second passed them (issue #133). A quarter-second past the budget
    is past it, in every arm that reads `past_budget`.

    A quarter, not the half the issue suggested: `round()` rounds a half to
    even, so `round(budget + 0.5) > budget` holds whenever the budget is odd
    and the mutant would survive at such a site. A quarter rounds down at any
    budget. It also kills `int(age)`, `age > budget + 0.5` and
    `age >= budget + 1`. A quarter second is a whole number of ticks at any
    CLK_TCK divisible by four, Linux's 100 among them, and the first
    assertion checks it landed."""
    budget = reaper.TRAVERSAL_BUDGET_S
    write_proc(procfs, 500, "bash", ["-bash"], uid=UID_B, ppid=1, state="S")
    write_proc(procfs, 502, comm, argv,
               uid=UID_B, ppid=ppid, state="D", cpu_s=5.0, age_s=budget + 0.25)
    procs = scan(procfs)
    assert procs[502].age_s == budget + 0.25, procs[502].age_s
    findings = reaper.classify(procs, read_mounts(mounts_path),
                               d_streak=persisted(procs))
    assert [(f.proc.pid, f.verdict) for f in findings] == [(502, verdict)]


def test_orphan_idle_is_reported_never_killed(procfs, mounts_path):
    """PPID-1 readers of pipes whose writers are gone: a leak, not a load."""
    write_proc(procfs, 4103, "grep",
               ["grep", "-E", "--line-buffered", "pattern"],
               uid=UID_B, ppid=1, state="S", cpu_s=0.0, age_s=52 * 86400)
    procs = scan(procfs)
    findings = reaper.classify(procs, read_mounts(mounts_path))
    assert [f.verdict for f in findings] == ["orphan_idle"]
    assert "orphan_idle" in reaper.NEVER_KILL


def test_opaque_traversal_is_counted_but_not_actionable(procfs, mounts_path):
    """python3 in os.walk, rsync, tar. Counted, because otherwise the corpus
    reports the tool list complete when it has only ever looked for itself."""
    write_proc(procfs, 900, "rsync", ["rsync", "-a", "/scratch/x", "/tmp/y"],
               uid=UID_B, ppid=800, state="D", cpu_s=99.0, age_s=3600)
    procs = scan(procfs)
    findings = reaper.classify(procs, read_mounts(mounts_path),
                               d_streak=persisted(procs))
    assert [f.verdict for f in findings] == ["opaque_traversal"]
    assert findings[0].detail["d_polls"] == reaper.OPAQUE_D_POLLS
    assert "opaque_traversal" in reaper.NEVER_KILL


def test_fanout_counts_sixteen_bounded_walks_as_one_finding(procfs, mounts_path):
    """Without this the per-invocation rule is defeatable by division."""
    write_proc(procfs, 700, "bash", ["-bash"], uid=UID_B, ppid=1, state="S")
    write_proc(procfs, 701, "xargs",
               ["xargs", "-P16", "-I{}", "find", "{}", "-maxdepth", "2"],
               uid=UID_B, ppid=700, state="S")
    for i in range(16):
        write_proc(procfs, 800 + i, "find",
                   ["find", "/scratch/shard%d" % i, "-maxdepth", "2", "-name", "x"],
                   uid=UID_B, ppid=701, state="D", cpu_s=5.0, age_s=120)
    procs = scan(procfs)
    findings = reaper.classify(procs, read_mounts(mounts_path))
    fanout = [f for f in findings if f.verdict == "fanout_traversal"]
    assert len(fanout) == 1, "one decision, not sixteen"
    assert fanout[0].detail["count"] == 16


def test_fanout_attributes_through_the_transparent_wrapper(procfs, mounts_path):
    """xargs is transparent: the group is the real parent's, not xargs's own
    invisible one. GENERIC_WRAPPERS is ported for exactly this walk."""
    write_proc(procfs, 700, "bash", ["-bash"], uid=UID_B, ppid=1, state="S")
    write_proc(procfs, 701, "xargs", ["xargs", "-P8", "find"],
               uid=UID_B, ppid=700, state="S")
    for i in range(8):
        write_proc(procfs, 810 + i, "find",
                   ["find", "/scratch/s%d" % i, "-name", "x"],
                   uid=UID_B, ppid=701, state="D", cpu_s=1.0, age_s=60)
    procs = scan(procfs)
    findings = reaper.classify(procs, read_mounts(mounts_path))
    fanout = [f for f in findings if f.verdict == "fanout_traversal"][0]
    assert fanout.detail["group"] == "ppid=700", (
        "grouped under bash, not under the xargs that is merely relaying")


def test_fanout_threshold_is_the_compiled_constant(procfs, mounts_path):
    """One under `FANOUT_N` is not a fan-out; `FANOUT_N` is."""
    n = reaper.FANOUT_N
    write_proc(procfs, 700, "bash", ["-bash"], uid=UID_B, ppid=1, state="S")
    for i in range(n - 1):
        write_proc(procfs, 800 + i, "find", ["find", "/scratch/s%d" % i, "-name", "x"],
                   uid=UID_B, ppid=700, state="D", cpu_s=1.0, age_s=60)
    verdicts = [f.verdict for f in reaper.classify(scan(procfs), read_mounts(mounts_path))]
    assert "fanout_traversal" not in verdicts
    write_proc(procfs, 800 + n - 1, "find", ["find", "/scratch/last", "-name", "x"],
               uid=UID_B, ppid=700, state="D", cpu_s=1.0, age_s=60)
    verdicts = [f.verdict for f in reaper.classify(scan(procfs), read_mounts(mounts_path))]
    assert verdicts.count("fanout_traversal") == 1


def test_a_walk_on_cheap_local_disk_is_not_a_finding(procfs, mounts_path):
    write_proc(procfs, 950, "find", ["find", "/var/log", "-name", "x"],
               uid=UID_B, ppid=1, state="R", cpu_s=1.0, age_s=99999)
    procs = scan(procfs)
    assert reaper.classify(procs, read_mounts(mounts_path)) == []


def test_a_walk_of_the_nfs_export_is_a_finding_too(procfs, mounts_path):
    """The mount class comes from the compiled policy, not from a name: the
    NFS export in the fixture table is expensive by type and its walk is
    reported with its own type on the record (ADR-0016)."""
    write_proc(procfs, 951, "find", ["find", "/archive", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=1.0, age_s=99999)
    findings = reaper.classify(scan(procfs), read_mounts(mounts_path))
    assert [f.verdict for f in findings] == ["orphan_traversal"]
    assert findings[0].detail["fs"] == "nfs4"


def test_unreadable_cwd_is_recorded_not_guessed(procfs, mounts_path):
    """Another user's /proc/<pid>/cwd is not readable. A relative root that
    cannot be resolved is reported as unresolved rather than assumed."""
    write_proc(procfs, 960, "find", ["find", ".", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=10.0, age_s=99999)
    procs = scan(procfs)
    assert procs[960].cwd is None
    hits, unresolved, _err = reaper.traversal_roots(procs[960], read_mounts(mounts_path))
    assert hits == []
    assert unresolved is True


# --------------------------------------------------------------------------
# action honesty
# --------------------------------------------------------------------------

def test_a_process_wedged_in_a_syscall_is_not_reported_as_killed():
    """A `find` blocked in a filesystem syscall does not die on SIGKILL until
    the syscall returns. An audit log that reports success it did not achieve
    is worse than no audit log."""
    proc = reaper.Proc(pid=4242, starttime=1)
    sent = []
    action = reaper.terminate(
        proc, grace_s=0,
        sleep=lambda _s: None,
        killer=lambda pid, sig: sent.append(sig),
        alive=lambda pid: True)  # never dies: still blocked in the syscall
    assert action == "signalled_but_wedged"
    assert sent == [reaper.signal.SIGTERM, reaper.signal.SIGKILL]


def test_a_process_that_dies_on_term_is_terminated_not_killed():
    proc = reaper.Proc(pid=4243, starttime=1)
    sent = []
    action = reaper.terminate(
        proc, grace_s=0, sleep=lambda _s: None,
        killer=lambda pid, sig: sent.append(sig),
        alive=lambda pid: False)
    assert action == "terminated"
    assert sent == [reaper.signal.SIGTERM]


def test_a_process_that_survives_term_but_dies_on_kill():
    proc = reaper.Proc(pid=4244, starttime=1)
    # terminate() checks liveness twice: after the grace period, then after
    # KILL. Survived the first, gone by the second.
    lifetime = [True, False]
    action = reaper.terminate(
        proc, grace_s=0, sleep=lambda _s: None,
        killer=lambda pid, sig: None,
        alive=lambda pid: lifetime.pop(0))
    assert action == "killed"


def test_the_grace_defaults_to_the_compiled_constant():
    proc = reaper.Proc(pid=4245, starttime=1)
    slept = []
    reaper.terminate(proc, sleep=slept.append, killer=lambda pid, sig: None,
                     alive=lambda pid: False)
    assert slept == [reaper.KILL_GRACE_S]


def test_a_process_already_gone_is_said_so():
    def killer(pid, sig):
        raise OSError(reaper.errno.ESRCH, "no such process")
    action = reaper.terminate(reaper.Proc(pid=4246, starttime=1), grace_s=0,
                              sleep=lambda _s: None, killer=killer)
    assert action == "already_gone"


# --------------------------------------------------------------------------
# audit durability
# --------------------------------------------------------------------------

def test_an_entry_lands_on_disk_before_a_later_findings_kill_raises(
        tmp_path, procfs, mounts_path):
    """`terminate()` can only raise via an injected sleep/killer/alive --
    real signal failures are OSErrors it already swallows -- but a `Type=
    oneshot` unit killed mid-loop looks exactly like an unhandled exception
    here: real signals sent, and everything not yet flushed to disk lost.
    Two findings; the second's killer raises. The first's entry must already
    be durable, and the second must still get one rather than vanish."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, 4101, "find",
               ["find", "/scratch/a", "-type", "f", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    write_proc(procfs, 4102, "find",
               ["find", "/scratch/b", "-type", "f", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    args = _stalling_kill_args(tmp_path, cg, procfs, mounts_path)

    calls = []

    def killer(pid, sig):
        calls.append(pid)
        if len(calls) > 1:
            raise RuntimeError("injected: killer wedged")

    reaper.run(args, sleep=lambda _s: None, killer=killer,
               alive=lambda pid: False)  # TERM alone is enough to end each

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert len(entries) == 2, entries
    actions = sorted(e["action"] for e in entries)
    assert actions == ["kill_error", "terminated"], entries
    errored = [e for e in entries if e["action"] == "kill_error"][0]
    assert "RuntimeError" in errored["kill_error"], errored


def test_append_audit_is_called_once_per_finding_not_once_for_the_batch(
        tmp_path, procfs, mounts_path, monkeypatch):
    """`append_audit` called once after the whole action loop loses every
    entry to a mid-loop kill of the unit. One call per finding, so each is
    durable as soon as its own action is decided."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, 4103, "find",
               ["find", "/scratch/c", "-type", "f", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    write_proc(procfs, 4104, "find",
               ["find", "/scratch/d", "-type", "f", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    args = _stalling_kill_args(tmp_path, cg, procfs, mounts_path)

    calls = []
    real_append_audit = reaper.append_audit

    def spy(path, entries):
        calls.append(len(entries))
        real_append_audit(path, entries)

    monkeypatch.setattr(reaper, "append_audit", spy)
    reaper.run(args, sleep=lambda _s: None, killer=lambda pid, sig: None,
               alive=lambda pid: False)

    assert calls == [1, 1], calls


def test_a_standing_finding_is_not_reappended_every_poll(
        tmp_path, procfs, mounts_path):
    """The audit file used to gain a full entry for every currently-matching
    finding on every poll, so the same handful of long-running-process
    records landed on every poll forever. Two polls of the SAME process,
    --report only, so its action ("reported") never changes between them --
    one audit entry, not two."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, 4105, "find",
               ["find", "/scratch/e", "-type", "f", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    args = _report_args(tmp_path, cg, procfs, mounts_path)

    reaper.run(args, sleep=lambda _s: None)
    write_slice(cg, UID_B, io_full_total=120.0 * 1e6)
    reaper.run(args, sleep=lambda _s: None)

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert len(entries) == 1, entries
    assert entries[0]["action"] == "reported"


def test_a_flickering_finding_is_not_relogged_while_its_process_lives(
        tmp_path, procfs, mounts_path):
    """`D` state is transient, and the dedup used to be pruned to exactly
    what was latched -- so a standing finding that dropped out of the arm for
    one poll came back as new and wrote a second row.

    Five polls. The first two have the process in `D`, which is what the
    opaque_traversal arm needs to name it at all (ADR-0020); the third has
    it in `S`, so it is not a finding; the last two have it back in `D` for
    the two polls the arm requires. The process never died, so the episode
    never ended, so one row."""
    cg = tmp_path / "cg"
    args = _report_args(tmp_path, cg, procfs, mounts_path)
    # An unmodelled tool: this is the opaque_traversal arm, where D-state
    # flicker is the ordinary case.
    argv = ["node", "agent/index.js"]

    for poll, (state, io_total) in enumerate(
            (("D", 60.0), ("D", 120.0), ("S", 180.0), ("D", 240.0), ("D", 300.0)),
            start=1):
        write_slice(cg, UID_B, io_full_total=io_total * 1e6)
        # Same pid AND same starttime throughout: uptime advances with the
        # age so the computed starttime does not move, which is what makes
        # this one process rather than three.
        write_proc(procfs, 4105, "node", argv, uid=UID_B, ppid=900,
                   state=state, cpu_s=6652.1, age_s=4 * 86400 + poll,
                   uptime=1000000.0 + poll)
        reaper.run(args, sleep=lambda _s: None)

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert [(e["verdict"], e["pid"], e["action"]) for e in entries] == [
        ("opaque_traversal", 4105, "reported_never_killed")], entries


def test_flickering_processes_reduce_to_one_row_each(
        tmp_path, procfs, mounts_path):
    """A synthetic population of long-lived unmodelled processes, each
    flickering between D and S across six polls the way a wedged process
    does on a live node. The trail must hold one row per process that can
    produce a record -- never one per D episode -- the stream followers
    among them must leave no row at all (ADR-0010), and an unmodelled tool
    that is in D only every other poll is never named, because one poll's D
    is not two consecutive polls' D (ADR-0020). The known tool that flickers
    is still named: its arm does not need persistence. The origin labels
    come along on the same sample."""
    # (pid, comm, argv, cgroup leaf, whether it flickers)
    sample = [
        (2001, "ugrep", ["ugrep", "-rln", "needle", "/"], SEATED, True),
        (2002, "node", ["node", "agent/index.js"], SEATLESS, True),
        (2003, "tail", ["tail", "-n", "0", "-F", "/scratch/a.log"], SEATED, True),
        (2004, "monitor-agent", ["monitor-agent", "--config", "x"],
         "monitor-agent.service", True),
        (2005, "python3", ["/usr/bin/python3", "watcher"], "watcher.service", False),
        (1, "systemd", ["/lib/systemd/systemd", "--system"], "init.scope", False),
        (2006, "python", ["python", "gen_status.py"], SEATLESS, False),
        (2007, "node", ["node", "agent/index.js"], SEATLESS, False),
        (2008, "python", ["python", "-m", "uvicorn", "--port", "8000"], SEATLESS, False),
        (2009, "tail", ["tail", "-n", "0", "-F", "/scratch/b.log"], SEATED, False),
        (2010, "python3", ["python3", "probe.py"], "probe.service", False),
        (2011, "bash", ["bash", "run.sh"], CONTAINER, False),
    ]
    cg = tmp_path / "cg"
    args = _report_args(tmp_path, cg, procfs, mounts_path)
    for poll in range(1, 7):
        write_slice(cg, UID_B, io_full_total=60.0 * poll * 1e6)
        for pid, comm, argv, cgroup, flickers in sample:
            write_proc(procfs, pid, comm, argv, uid=UID_B, ppid=900,
                       state=("S" if flickers and poll % 2 == 0 else "D"),
                       cpu_s=6652.1, age_s=4 * 86400 + poll,
                       uptime=1000000.0 + poll, cgroup=cgroup)
        reaper.run(args, sleep=lambda _s: None)

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    seen = sorted(e["pid"] for e in entries)
    # Every row that can be produced, once: no stream follower, and no
    # unmodelled tool that never held D across two consecutive polls.
    expected = sorted(pid for pid, comm, _argv, _cg, flickers in sample
                      if comm != "tail" and (comm == "ugrep" or not flickers))
    assert seen == expected, [(e["pid"], e["cmdline"]) for e in entries]
    assert len(entries) == len(expected)
    # `ugrep -rln needle /` is a KNOWN tool walking an expensive mount with a
    # live parent, past budget: the one actionable verdict in the sample.
    by_pid = {e["pid"]: e for e in entries}
    assert by_pid[2001]["verdict"] == "runaway_traversal"
    assert {e["verdict"] for pid, e in by_pid.items() if pid != 2001} == {
        "opaque_traversal"}
    origins = {e["origin"] for e in entries}
    assert {"ssh_seated", "ssh_seatless", "systemd_service", "init",
            "container"} <= origins, origins


def test_a_pid_reused_by_a_new_process_is_logged_again(
        tmp_path, procfs, mounts_path):
    """The inverse, and the reason the retention keys on `Proc.key` rather
    than on the pid: a genuinely NEW process that happens to inherit the pid
    must still reach the trail. The kernel's starttime is what separates
    them."""
    cg = tmp_path / "cg"
    args = _report_args(tmp_path, cg, procfs, mounts_path)
    argv = ["node", "agent/index.js"]

    # Two polls each, since the opaque_traversal arm needs the process in D
    # at two consecutive polls before it names it (ADR-0020).
    for io_total in (60.0, 120.0):
        write_slice(cg, UID_B, io_full_total=io_total * 1e6)
        write_proc(procfs, 4105, "node", argv, uid=UID_B, ppid=900, state="D",
                   cpu_s=6652.1, age_s=4 * 86400, uptime=1000000.0)
        reaper.run(args, sleep=lambda _s: None)

    # Same pid, younger by a day against the same uptime -- a different
    # starttime, so a different process, and a streak that starts over.
    for io_total in (180.0, 240.0):
        write_slice(cg, UID_B, io_full_total=io_total * 1e6)
        write_proc(procfs, 4105, "node", argv, uid=UID_B, ppid=900, state="D",
                   cpu_s=6652.1, age_s=3 * 86400, uptime=1000000.0)
        reaper.run(args, sleep=lambda _s: None)

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert len(entries) == 2, entries
    assert len({e["starttime"] for e in entries}) == 2, entries


def test_a_finding_nobody_can_act_on_does_not_fail_the_unit(
        tmp_path, procfs, mounts_path):
    """Unactionable findings outnumber actionable ones at a reference
    deployment by a wide margin (ADR-0009). Every new finding once exited 1
    and the unit's ExecStart is deliberately not `-`-prefixed, so
    `systemctl --failed` was driven almost entirely by verdicts in NEVER_KILL
    that can never be acted on. An alert nobody can act on teaches people to
    stop reading the alert.

    Reporting is untouched: the row is still written and the table still
    marks it NEW. Only the alerting channel changed."""
    cg = tmp_path / "cg"
    write_proc(procfs, 4105, "node", ["node", "agent/index.js"],
               uid=UID_B, ppid=900, state="D", cpu_s=6652.1, age_s=4 * 86400)
    args = _report_args(tmp_path, cg, procfs, mounts_path)

    # Two polls in D before the arm names it (ADR-0020); the second is the
    # poll the finding is NEW on, and it still exits quiet.
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    assert reaper.run(args, sleep=lambda _s: None) == reaper.EXIT_QUIET
    write_slice(cg, UID_B, io_full_total=120.0 * 1e6)
    out = io.StringIO()
    assert reaper.run(args, out=out, sleep=lambda _s: None) == reaper.EXIT_QUIET

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert [(e["verdict"], e["pid"]) for e in entries] == [
        ("opaque_traversal", 4105)], entries
    assert "NEW" in out.getvalue(), out.getvalue()


def test_an_actionable_finding_still_fails_the_unit_beside_one_that_is_not(
        tmp_path, procfs, mounts_path):
    """The inverse: the unactionable majority must not MASK an actionable
    finding in the same poll. That is `any()`, and this fixture -- a MIXED
    list -- is where `all` would fail in one direction; the empty list is
    where it fails in the other, and the quiet test above pins that edge."""
    cg = tmp_path / "cg"
    write_proc(procfs, 4105, "node", ["node", "agent/index.js"],
               uid=UID_B, ppid=900, state="D", cpu_s=6652.1, age_s=4 * 86400)
    args = _report_args(tmp_path, cg, procfs, mounts_path)
    # The unmodelled tool needs two polls in D before it is named
    # (ADR-0020); the known tool arrives on the second and is named at once.
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    assert reaper.run(args, sleep=lambda _s: None) == reaper.EXIT_QUIET
    # A known tool, rooted on the expensive mount, live parent, past budget.
    write_proc(procfs, 4106, "find",
               ["find", "/scratch/e", "-type", "f", "-name", "x"],
               uid=UID_B, ppid=500, state="D", cpu_s=73657.0, age_s=4 * 86400)
    write_slice(cg, UID_B, io_full_total=120.0 * 1e6)

    rc = reaper.run(args, sleep=lambda _s: None)
    assert rc == reaper.EXIT_ACTIONABLE, rc

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    verdicts = sorted((e["verdict"], e["pid"]) for e in entries)
    assert verdicts == [("opaque_traversal", 4105),
                        ("runaway_traversal", 4106)], entries


def test_the_four_exit_codes_are_distinct():
    """They have to be, or the split is decorative: a cgroup-layout change
    that blinds Layer 2 permanently and someone running a long grep were the
    same event in `systemctl --failed` until they were separated, and a kill
    that did not land was the same event as a quiet poll until it was."""
    assert len({reaper.EXIT_QUIET, reaper.EXIT_ACTIONABLE,
                reaper.EXIT_BLIND, reaper.EXIT_KILL_FAILED}) == 4
    # Every failure code is nonzero, which is the whole mechanism: a
    # non-zero exit fails a Type=oneshot unit BY DEFAULT.
    assert reaper.EXIT_QUIET == 0
    assert reaper.EXIT_ACTIONABLE and reaper.EXIT_BLIND and reaper.EXIT_KILL_FAILED


def test_a_changed_action_is_appended_again(tmp_path, procfs, mounts_path):
    """The dedup must not hide a REAL change: once --kill is promoted, the
    same finding can legitimately get a new action on a later poll (TERM
    sent, then KILL sent), and each of those is a new fact the audit trail
    must not drop. Same process both polls; `alive` flips from False (TERM
    alone ends it) to True (forces the KILL path) to produce two distinct
    real actions for the same key."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, 4106, "find",
               ["find", "/scratch/f", "-type", "f", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    args = _stalling_kill_args(tmp_path, cg, procfs, mounts_path)

    reaper.run(args, sleep=lambda _s: None, killer=lambda pid, sig: None,
               alive=lambda pid: False)
    write_slice(cg, UID_B, io_full_total=120.0 * 1e6)
    reaper.run(args, sleep=lambda _s: None, killer=lambda pid, sig: None,
               alive=lambda pid: True)

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert len(entries) == 2, entries
    assert entries[0]["action"] != entries[1]["action"], entries


def test_a_repeated_identical_kill_attempt_is_not_deduplicated(
        tmp_path, procfs, mounts_path):
    """Deduping on the ACTION STRING alone silently dropped every real signal
    after the first, for exactly the process this repo cares most about --
    one wedged in D state, where terminate() is invoked fresh every poll and
    can legitimately keep returning the identical "signalled_but_wedged".
    Each of those polls sent a REAL SIGTERM and SIGKILL; the audit trail must
    show all of them -- "never claim a kill that did not land" in the other
    direction: a real kill that DID happen must not go unclaimed either."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, 4109, "find",
               ["find", "/scratch/h", "-type", "f", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    args = _stalling_kill_args(tmp_path, cg, procfs, mounts_path)

    killed = []
    rcs = []
    for i in range(3):
        write_slice(cg, UID_B, io_full_total=(60.0 + 60.0 * i) * 1e6)
        rcs.append(reaper.run(args, sleep=lambda _s: None,
                              killer=lambda pid, sig: killed.append(sig),
                              alive=lambda pid: True))

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert len(entries) == 3, entries
    assert {e["action"] for e in entries} == {"signalled_but_wedged"}
    assert len(killed) == 6, (
        "3 polls x TERM+KILL each -- every one a real signal, not a retry")
    # And the unit fails on every one of those polls, not just the first: a
    # standing failing kill is not a standing finding, it is a fresh failed
    # action each poll, and the exit code agrees with the trail.
    assert rcs == [reaper.EXIT_KILL_FAILED] * 3, rcs


def test_a_standing_kill_cap_skip_is_not_reappended_every_poll(
        tmp_path, procfs, mounts_path):
    """The other side of the design decision the test above pins: no signal
    is sent when --max-kills caps a finding, so unlike a real (wedged)
    attempt, a finding capped identically every poll IS dedup-eligible --
    same shape as an ordinary standing "reported" finding, not a repeated
    action."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, 4110, "find",
               ["find", "/scratch/i", "-type", "f", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    args = _stalling_kill_args(tmp_path, cg, procfs, mounts_path,
                               extra=["--max-kills", "0"])

    for i in range(3):
        write_slice(cg, UID_B, io_full_total=(60.0 + 60.0 * i) * 1e6)
        reaper.run(args, sleep=lambda _s: None,
                   killer=lambda pid, sig: None, alive=lambda pid: False)

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert len(entries) == 1, entries
    assert entries[0]["action"] == "skipped_kill_cap"


def test_a_repeated_kill_error_is_not_deduplicated(tmp_path, procfs, mounts_path):
    """kill_error means terminate() itself raised -- something unexpected
    from an injected sleep/killer/alive, ambiguous whether a signal landed
    -- so like a real attempt (and unlike a policy skip) it must never be
    silently collapsed across polls: real_kill_attempt is set before the
    `try`, so it survives into this except branch too."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, 4111, "find",
               ["find", "/scratch/j", "-type", "f", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    args = _stalling_kill_args(tmp_path, cg, procfs, mounts_path)

    def killer(pid, sig):
        raise RuntimeError("injected: killer wedged")

    for i in range(3):
        write_slice(cg, UID_B, io_full_total=(60.0 + 60.0 * i) * 1e6)
        reaper.run(args, sleep=lambda _s: None, killer=killer,
                   alive=lambda pid: False)

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert len(entries) == 3, entries
    assert {e["action"] for e in entries} == {"kill_error"}


def test_kill_signals_another_users_process(tmp_path, procfs, mounts_path):
    """`--kill` is the whole action. The reaper's one caller is the root-run
    unit, which passes the flag only when the site set [reaper].action =
    "kill" (ADR-0034); a per-uid gate behind a second flag served no caller.
    So another user's finding gets a real signal and a real action, with
    nothing skipped in between."""
    other = UID_B if os.getuid() != UID_B else UID_A
    cg = tmp_path / "cg"
    write_slice(cg, other, io_full_total=60.0 * 1e6)
    write_proc(procfs, 4112, "find",
               ["find", "/scratch/k", "-type", "f", "-name", "x"],
               uid=other, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    _seed_state(tmp_path, uids=(str(other),))
    args = reaper.build_parser().parse_args([
        "--kill",
        "--spool", str(tmp_path / "spool"),
        "--audit", str(tmp_path / "audit.jsonl"),
        "--cgroup-root", str(cg),
        "--proc-root", str(procfs),
        "--mounts", mounts_path,
        "--min-interval", "0",
    ])

    signalled = []
    reaper.run(args, sleep=lambda _s: None,
               killer=lambda pid, sig: signalled.append((pid, sig)),
               alive=lambda pid: False)

    assert signalled == [(4112, reaper.signal.SIGTERM)], signalled
    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert [(e["action"], e["uid"]) for e in entries] == [("terminated", other)], entries


def test_the_parser_no_longer_knows_kill_others():
    """Retired with ADR-0034: the flag gated acting on other users' processes
    behind a second ceremony that the reaper's only caller, the root-run
    unit, could never usefully omit. A unit still carrying it must fail to
    start rather than quietly report."""
    with pytest.raises(SystemExit) as exc:
        reaper.build_parser().parse_args(["--kill", "--kill-others"])
    assert exc.value.code == 2

def test_append_audit_rotates_past_the_size_threshold(tmp_path, monkeypatch):
    """No logrotate snippet is shipped and the installer's write locations
    are a deliberately closed set, so the audit file rotates itself rather
    than growing forever."""
    monkeypatch.setattr(reaper, "AUDIT_MAX_BYTES", 100)
    path = str(tmp_path / "audit.jsonl")
    reaper.append_audit(path, [{"a": "x" * 200}])
    assert os.path.getsize(path) > 100

    reaper.append_audit(path, [{"a": "second"}])

    assert os.path.exists(path + ".1"), "the oversized file must be rotated aside"
    with open(path + ".1") as fh:
        assert "x" * 200 in fh.read()
    # `version` is stamped by append_audit() itself, so a written record is
    # never byte-identical to the dict handed in. Compared field-wise: what
    # this test is about is that the post-rotation file holds ONLY the second
    # entry.
    rotated = _read_audit(path)
    assert [dict(e, version=None) for e in rotated] == [
        {"a": "second", "version": None}], (
        "the fresh file must hold only what was appended after rotation")
    assert rotated[0]["version"] == reaper.__version__


def test_append_audit_does_not_trust_the_creating_umask(tmp_path):
    """A brand-new file is created `0666 & ~umask`; the trail is `0640`,
    readable by root and the spool's group, by decision (ADR-0025), so the
    mode is set explicitly rather than left to whatever umask the writer
    ran under."""
    old_umask = os.umask(0o077)
    try:
        path = str(tmp_path / "audit.jsonl")
        reaper.append_audit(path, [{"a": 1}])
    finally:
        os.umask(old_umask)
    mode = os.stat(path).st_mode & 0o777
    assert mode == 0o640, oct(mode)


def test_save_state_does_not_trust_the_creating_umask_either(tmp_path):
    """The sibling of the test above, for the OPPOSITE failure: the umask
    being ignored entirely, as a directory carrying a POSIX default ACL does.
    `os.umask(0)` reproduces the effect without needing an ACL. The chmod is
    on the TEMP file, before the rename, so the live path is never briefly
    group-writable."""
    old_umask = os.umask(0)
    try:
        path = str(tmp_path / "reaper-state.json")
        reaper.save_state(path, {"latched": []})
    finally:
        os.umask(old_umask)
    mode = os.stat(path).st_mode & 0o777
    assert mode == 0o640, oct(mode)
    assert not os.path.exists(path + ".tmp")


def test_every_audit_record_names_the_build_that_wrote_it(
        tmp_path, procfs, mounts_path):
    """Rows outlive deploys. EVERY record carries `version`, including the
    two blind-state entries no Finding builds, because it is stamped in
    append_audit() -- the single writer every call site passes through.
    Asserted against the module's own `__version__`, which the stamp set."""
    audit = str(tmp_path / "audit.jsonl")
    write_proc(procfs, 4106, "find", ["find", "/scratch", "-name", "q"],
               age_s=9000)
    finding = reaper.classify(scan(procfs), read_mounts(mounts_path))[0]
    built = finding.record()
    blind = {"ts": 1.0, "layer": "reaper", "action": "blind",
             "state": "no-user-slices"}
    procs_blind = {"ts": 2.0, "layer": "reaper", "action": "blind",
                   "state": "no-processes"}
    reaper.append_audit(audit, [built, blind, procs_blind])

    written = _read_audit(audit)
    assert len(written) == 3, written
    for entry in written:
        assert entry["version"] == reaper.__version__, entry
        assert entry["layer"] == "reaper"

    # The builder's dict is not the writer's to mutate.
    assert "version" not in built
    assert "version" not in blind


def test_the_blind_records_carry_the_build_through_the_real_path(
        tmp_path, procfs, mounts_path):
    """The end-to-end half: the entry run() actually writes when the reaper
    goes blind, which is when someone wants to know what is deployed."""
    args = _blind_args(tmp_path, procfs, mounts_path)
    assert reaper.run(args, sleep=lambda _s: None) == reaper.EXIT_BLIND

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert [e["action"] for e in entries] == ["blind"], entries
    assert entries[0]["version"] == reaper.__version__
    assert entries[0]["layer"] == "reaper"


def _latch_keys(spool):
    state = reaper.load_state(os.path.join(str(spool), "reaper-state.json"))
    return sorted(state.get("logged_actions", {}))


def test_the_state_file_holds_only_the_two_known_latch_key_shapes(
        tmp_path, procfs, mounts_path):
    """The enumeration. `logged_actions` is keyed by a blind sentinel or by
    `verdict:pid:starttime`, and by nothing else -- driven through all three
    of the places a key is built, against a state file each poll actually
    wrote. A third shape would pass every other test in this file and break
    the end-of-poll prune, which splits a key on `:` and asks whether the
    tail is a live process."""
    spool = tmp_path / "spool"
    audit = tmp_path / "audit.jsonl"
    empty_proc = tmp_path / "empty-proc"
    empty_proc.mkdir()
    (empty_proc / "uptime").write_text("1000000.0 1000000.0\n")
    cg = tmp_path / "cg"

    def _args(cgroup_root, proc_root):
        return reaper.build_parser().parse_args([
            "--spool", str(spool), "--audit", str(audit),
            "--cgroup-root", str(cgroup_root), "--proc-root", str(proc_root),
            "--mounts", mounts_path, "--min-interval", "0",
        ])

    seen = set()

    # 1. no user slice at all -> the LATCH_BLIND_SLICES sentinel
    assert reaper.run(_args(tmp_path / "no-such-cgroup-root", procfs),
                      sleep=lambda _s: None) == reaper.EXIT_BLIND
    seen.update(_latch_keys(spool))
    assert reaper.LATCH_BLIND_SLICES in seen, seen

    # 2. slices visible, /proc empty -> the LATCH_BLIND_PROCS sentinel
    write_slice(cg, UID_B, io_full_total=0.0)
    assert reaper.run(_args(cg, empty_proc), sleep=lambda _s: None) == \
        reaper.EXIT_BLIND
    seen.update(_latch_keys(spool))
    assert reaper.LATCH_BLIND_PROCS in seen, seen

    # 3. an ordinary standing finding -> a _finding_key()
    write_proc(procfs, 4211, "find",
               ["find", "/scratch/e", "-type", "f", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    reaper.run(_args(cg, procfs), sleep=lambda _s: None)
    finding_keys = [k for k in _latch_keys(spool)
                    if k not in reaper.LATCH_SENTINELS]
    assert finding_keys, _latch_keys(spool)
    seen.update(_latch_keys(spool))

    for key in seen:
        if key in reaper.LATCH_SENTINELS:
            continue
        verdict, pid, starttime = key.split(":")
        assert verdict and pid.isdigit() and starttime.isdigit(), key
    assert set(reaper.LATCH_SENTINELS) == {reaper.LATCH_BLIND_SLICES,
                                           reaper.LATCH_BLIND_PROCS}


def test_a_latch_key_of_an_unknown_shape_is_refused_at_construction():
    """Construction-time, because the symptom otherwise arrives weeks later
    as audit rows that repeat or go missing."""
    for key in ("", "blinded", "reported", "runaway_traversal:4211",
                "runaway_traversal:notapid:99", "a:b:c:d"):
        with pytest.raises(AssertionError):
            reaper._latch_key(key)
    assert reaper._latch_key("runaway_traversal:4211:99") == \
        "runaway_traversal:4211:99"
    for sentinel in reaper.LATCH_SENTINELS:
        assert reaper._latch_key(sentinel) == sentinel


def test_a_version_change_alone_does_not_defeat_the_dedup(
        tmp_path, procfs, mounts_path, monkeypatch):
    """The FIXED-STRING latch shape. `logged_actions["blind"]` stores a
    constant; a version stamp cannot leak into that identity without
    someone typing it there, which is what this test forbids."""
    audit = str(tmp_path / "audit.jsonl")
    args = _blind_args(tmp_path, procfs, mounts_path)

    assert reaper.run(args, sleep=lambda _s: None) == reaper.EXIT_BLIND
    first = _read_audit(audit)
    assert len(first) == 1, first

    # The redeploy: same state, same spool, a different build.
    monkeypatch.setattr(reaper, "__version__", "99.0.0")
    assert reaper.run(args, sleep=lambda _s: None) == reaper.EXIT_BLIND

    after = _read_audit(audit)
    assert len(after) == 1, (
        "a version change must not re-log a standing state: %r" % (after,))
    assert after[0]["version"] == first[0]["version"]


def test_a_version_change_alone_does_not_relog_a_standing_finding(
        tmp_path, procfs, mounts_path, monkeypatch):
    """The MUTABLE latch shape. `logged_actions[_finding_key(finding)]`
    stores `finding.action`, so unlike the fixed-string latches it is a value
    a change could thread the version through. On the node that regression
    re-logs every standing finding on every redeploy, in the trail the
    `--kill` promotion is read from."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, 4107, "find",
               ["find", "/scratch/e", "-type", "f", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    args = _report_args(tmp_path, cg, procfs, mounts_path)

    reaper.run(args, sleep=lambda _s: None)
    first = _read_audit(str(tmp_path / "audit.jsonl"))
    assert len(first) == 1, first
    assert first[0]["action"] == "reported", first

    write_slice(cg, UID_B, io_full_total=120.0 * 1e6)
    monkeypatch.setattr(reaper, "__version__", "99.0.0")
    reaper.run(args, sleep=lambda _s: None)

    after = _read_audit(str(tmp_path / "audit.jsonl"))
    assert len(after) == 1, (
        "a version change must not re-log a standing finding: %r" % (after,))


def test_the_state_temp_file_is_never_left_group_writable(tmp_path,
                                                          monkeypatch):
    """A crash between the write and the rename must not leave the refusal
    behind under a different filename. save_state() sets the mode at CREATE
    time rather than before the rename. Driven by making os.replace raise,
    which is the one step that turns a completed write into an orphan."""
    def explode(_src, _dst, **_dir_fds):
        raise OSError("interrupted")
    monkeypatch.setattr(os, "replace", explode)

    path = str(tmp_path / "reaper-state.json")
    old_umask = os.umask(0)
    try:
        with pytest.raises(OSError):
            reaper.save_state(path, {"latched": []})
    finally:
        os.umask(old_umask)

    orphan = path + ".tmp"
    assert os.path.exists(orphan), "the orphan is the case under test"
    mode = os.stat(orphan).st_mode & 0o777
    assert mode == 0o640, oct(mode)


def test_a_preexisting_temp_file_does_not_keep_its_old_mode(tmp_path):
    """The case the create mode alone CANNOT cover, and the only reason the
    fchmod exists: `O_CREAT`'s mode argument is ignored when the file already
    exists, so a `.tmp` left group-writable by an older build would keep its
    mode through O_TRUNC and `os.replace` would carry it onto the state
    file."""
    path = str(tmp_path / "reaper-state.json")
    stale = path + ".tmp"
    with open(stale, "w") as fh:
        fh.write("{}")
    os.chmod(stale, 0o664)

    reaper.save_state(path, {"latched": []})

    mode = os.stat(path).st_mode & 0o777
    assert mode == 0o640, oct(mode)


@pytest.mark.skipif(shutil.which("setfacl") is None,
                    reason="setfacl unavailable; the ACL cause cannot be built")
def test_a_real_default_acl_does_not_make_the_state_file_group_writable(
        tmp_path):
    """The actual mechanism, not the stand-in. A POSIX default ACL suppresses
    the umask at creation and intersects the create mode with the default
    entries instead; if the umask simulation and this ever diverge, the
    umask tests would not notice."""
    spool = tmp_path / "spool"
    spool.mkdir()
    rc = subprocess.run(["setfacl", "-d", "-m", "g::rwx", str(spool)],
                        capture_output=True, text=True)
    if rc.returncode != 0:
        pytest.skip("filesystem rejected the default ACL: %s" % rc.stderr)

    path = str(spool / "reaper-state.json")
    reaper.save_state(path, {"latched": []})
    mode = os.stat(path).st_mode & 0o777
    assert not mode & 0o022, "group/other must never gain w: %s" % oct(mode)


# --------------------------------------------------------------------------
# blind states
# --------------------------------------------------------------------------

def test_the_reaper_fails_loudly_when_it_cannot_see_any_slice(
        tmp_path, procfs, mounts_path):
    """An empty or nonexistent --cgroup-root used to `return 0` -- silently
    identical to "ran fine, nothing to report" -- so a cgroup-layout change
    would make Layer 2 permanently blind while the unit kept reporting
    success."""
    args = _blind_args(tmp_path, procfs, mounts_path)
    rc = reaper.run(args, sleep=lambda _s: None)
    assert rc == reaper.EXIT_BLIND

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert len(entries) == 1, entries
    assert entries[0]["action"] == "blind"
    assert entries[0]["state"] == "no-user-slices"


def test_a_standing_blindness_is_not_reappended_every_poll(
        tmp_path, procfs, mounts_path):
    """A node stuck blind for days must not re-earn one audit line per poll
    just because the poll happened again."""
    args = _blind_args(tmp_path, procfs, mounts_path)
    assert reaper.run(args, sleep=lambda _s: None) == reaper.EXIT_BLIND
    assert reaper.run(args, sleep=lambda _s: None) == reaper.EXIT_BLIND

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert len(entries) == 1, entries


def test_blindness_is_reported_again_after_recovering(
        tmp_path, procfs, mounts_path):
    """The dedup must not be permanent: run() clears "blind" the moment
    slices are visible again, so a LATER recurrence is a new event and is
    logged again."""
    cg = tmp_path / "cg"
    spool = tmp_path / "spool"
    blind_args = _blind_args(tmp_path, procfs, mounts_path, spool=spool)
    healthy_args = reaper.build_parser().parse_args([
        "--spool", str(spool),
        "--audit", str(tmp_path / "audit.jsonl"),
        "--cgroup-root", str(cg),
        "--proc-root", str(procfs),
        "--mounts", mounts_path,
        "--min-interval", "0",
    ])

    assert reaper.run(blind_args, sleep=lambda _s: None) == reaper.EXIT_BLIND
    write_slice(cg, UID_B, io_full_total=0.0)  # a real, quiet slice: recovers
    # And a real, harmless process. An EMPTY /proc is not a healthy node --
    # the reaper's own pid is always in there -- so it is its own blind
    # condition, and this poll has to describe the node it claims to.
    write_proc(procfs, 5000, "bash", ["/bin/bash", "-l"],
               uid=UID_B, ppid=900, state="S", cpu_s=0.5, age_s=30.0)
    assert reaper.run(healthy_args, sleep=lambda _s: None) == reaper.EXIT_QUIET
    assert reaper.run(blind_args, sleep=lambda _s: None) == reaper.EXIT_BLIND

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    blind_entries = [e for e in entries
                     if e["action"] == "blind" and e["state"] == "no-user-slices"]
    assert len(blind_entries) == 2, entries


def test_an_unreadable_proc_is_blind_not_a_clean_bill_of_health(
        tmp_path, mounts_path):
    """`/proc` is the reaper's primary input (ADR-0009). scan_procs()
    returning nothing cannot happen on a live node -- the reaper's own pid is
    always there -- so it means the scan failed, and returning 0 with no
    findings would read identically to a healthy quiet node. Latched like the
    no-user-slice check, under its own key so the two cannot dedup against
    each other."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=0.0)
    empty_proc = tmp_path / "empty-proc"
    empty_proc.mkdir()
    (empty_proc / "uptime").write_text("1000000.0 1000000.0\n")
    args = _report_args(tmp_path, cg, empty_proc, mounts_path)

    assert reaper.run(args, sleep=lambda _s: None) == reaper.EXIT_BLIND
    # Twice: the second poll must not re-append, same dedup as "blind".
    assert reaper.run(args, sleep=lambda _s: None) == reaper.EXIT_BLIND

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert [e["state"] for e in entries] == ["no-processes"], entries


def test_the_blind_clear_survives_a_poll_that_never_reaches_the_prune(
        tmp_path, procfs, mounts_path):
    """Why `logged_actions.pop("blind", None)` is unconditional. The
    end-of-poll prune clears "blind" on any poll that runs to completion; the
    pop only earns its place on a poll that clears "blind" and then returns
    EARLY, before the prune -- `/proc` being unreadable is exactly such a
    poll. blind -> (slices back, but /proc empty) -> blind: without the pop,
    the middle poll leaves "blind" latched and the third spell is never
    logged."""
    cg = tmp_path / "cg"
    empty_proc = tmp_path / "empty-proc"
    empty_proc.mkdir()
    (empty_proc / "uptime").write_text("1000000.0 1000000.0\n")
    spool = tmp_path / "spool"
    audit = tmp_path / "audit.jsonl"

    def _args(cgroup_root, proc_root):
        return reaper.build_parser().parse_args([
            "--spool", str(spool), "--audit", str(audit),
            "--cgroup-root", str(cgroup_root), "--proc-root", str(proc_root),
            "--mounts", mounts_path, "--min-interval", "0",
        ])

    no_slices = _args(tmp_path / "no-such-cgroup-root", procfs)
    assert reaper.run(no_slices, sleep=lambda _s: None) == reaper.EXIT_BLIND

    write_slice(cg, UID_B, io_full_total=0.0)
    assert reaper.run(_args(cg, empty_proc), sleep=lambda _s: None) == \
        reaper.EXIT_BLIND

    assert reaper.run(no_slices, sleep=lambda _s: None) == reaper.EXIT_BLIND

    entries = _read_audit(str(audit))
    no_slice_entries = [e for e in entries if e.get("state") == "no-user-slices"]
    assert len(no_slice_entries) == 2, entries


def test_max_kills_caps_a_poll_and_still_audits_the_rest(
        tmp_path, procfs, mounts_path):
    """A cap is the honest way to keep a `Type=oneshot` unit inside its start
    timeout, rather than trusting the timeout to land at a convenient
    moment. What it skips is still reported, not silently dropped."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, 4105, "find",
               ["find", "/scratch/e", "-type", "f", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    write_proc(procfs, 4106, "find",
               ["find", "/scratch/f", "-type", "f", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    args = _stalling_kill_args(tmp_path, cg, procfs, mounts_path,
                               extra=["--max-kills", "1"])

    killed = []
    lifetime = [True, False]
    reaper.run(args, sleep=lambda _s: None,
               killer=lambda pid, sig: killed.append((pid, sig)),
               alive=lambda pid: lifetime.pop(0))

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert len(entries) == 2, entries
    actions = sorted(e["action"] for e in entries)
    assert actions == ["killed", "skipped_kill_cap"], entries
    assert len(killed) == 2, "one process TERM'd then KILL'd, the other untouched"


# --------------------------------------------------------------------------
# latching
# --------------------------------------------------------------------------

def _finding(pid, verdict="runaway_traversal"):
    return reaper.Finding(reaper.Proc(pid=pid, starttime=7), verdict, {})


def test_a_standing_finding_does_not_keep_failing_the_unit():
    """Without this a months-old finding fails the unit forever and
    `systemctl --failed` stops being a signal anyone reads."""
    state = {}
    first = _finding(4104)
    assert len(reaper.latch(state, [first])) == 1, "first sighting is new"
    again = _finding(4104)
    assert reaper.latch(state, [again]) == [], "still there is not news"


def test_a_finding_that_goes_away_and_returns_is_new_again():
    state = {}
    reaper.latch(state, [_finding(10)])
    reaper.latch(state, [])
    assert len(reaper.latch(state, [_finding(10)])) == 1


def test_pid_reuse_does_not_mask_a_new_finding():
    """PID alone is reused; PID plus the kernel's starttime is not."""
    state = {}
    old = reaper.Finding(reaper.Proc(pid=555, starttime=100), "runaway_traversal", {})
    new = reaper.Finding(reaper.Proc(pid=555, starttime=999), "runaway_traversal", {})
    assert len(reaper.latch(state, [old])) == 1
    assert len(reaper.latch(state, [new])) == 1


def test_the_state_file_round_trips_and_a_broken_one_is_empty(tmp_path):
    path = str(tmp_path / "spool" / "reaper-state.json")
    reaper.save_state(path, {"latched": ["a:1:2"], "sample": {"ts": 1.0, "slices": {}}})
    assert reaper.load_state(path) == {"latched": ["a:1:2"],
                                       "sample": {"ts": 1.0, "slices": {}}}
    with open(path, "w") as fh:
        fh.write("{not json")
    assert reaper.load_state(path) == {}
    assert reaper.load_state(str(tmp_path / "nowhere.json")) == {}


def test_two_polls_too_close_together_are_not_differenced(tmp_path):
    """Dividing a near-zero stall by a near-zero window yields noise that looks
    exactly like a finding."""
    cg = tmp_path / "cg"
    cg.mkdir()
    write_slice(cg, UID_A, io_full_total=1000.0 * 1e6)

    args = reaper.build_parser().parse_args([
        "--spool", str(tmp_path / "spool"),
        "--cgroup-root", str(cg),
        "--proc-root", str(tmp_path / "noproc"),
        "--settle", "0",
    ])
    reaper.save_state(
        os.path.join(str(tmp_path / "spool"), "reaper-state.json"),
        {"sample": {"ts": time.time(),
                    "slices": {str(UID_A): {"io_full_total": 1000.0 * 1e6,
                                            "io_some_total": 0.0,
                                            "cpu_some_total": 0.0,
                                            "cpu_usage_usec": 0.0}}}})

    slept = []
    reaper.run(args, sleep=lambda s: slept.append(s))
    assert slept, "a too-short interval must be resampled, not trusted"


# --------------------------------------------------------------------------
# Origin: how a process reached the node (ADR-0003)
# --------------------------------------------------------------------------

def test_origin_separates_the_two_session_shapes(procfs, mounts_path):
    """A finding has to say which way in the process came: one that arrived
    through a login shell is one Layer 1 was in front of and did not stop.
    logind's seated and seatless session scopes are the two universal
    shapes, and the example site labels them by transport."""
    write_proc(procfs, 4100, "find", ["find", "/scratch", "-name", "x"],
               age_s=9000, cgroup=SEATED)
    write_proc(procfs, 4101, "find", ["find", "/scratch", "-name", "y"],
               age_s=9000, cgroup=SEATLESS)
    procs = scan(procfs)
    findings = reaper.classify(procs, read_mounts(mounts_path))
    by_pid = {f.proc.pid: f.record()["origin"] for f in findings}
    assert by_pid[4100] == "ssh_seated"
    assert by_pid[4101] == "ssh_seatless"


def test_origin_marks_what_layer_one_never_applied_to(procfs, mounts_path):
    """A scheduler step or a container never had the shim on its PATH at all.
    A leaf the site's table does not name is `other`, not a guess."""
    write_proc(procfs, 4102, "find", ["find", "/scratch", "-name", "z"],
               age_s=9000, cgroup="step_0")
    finding = reaper.classify(scan(procfs), read_mounts(mounts_path))[0]
    assert finding.record()["origin"] == "other"


def test_a_container_is_separated_from_other_origins(procfs, mounts_path):
    """ADR-0001 lists containers as something the shim cannot reach at all.
    Folding them into `other` alongside services would hide the answer the
    audit log is read for."""
    write_proc(procfs, 4104, "find", ["find", "/scratch", "-name", "c"],
               age_s=9000, cgroup=CONTAINER)
    finding = reaper.classify(scan(procfs), read_mounts(mounts_path))[0]
    assert finding.record()["origin"] == "container"


def test_a_process_without_a_readable_cgroup_is_unknown_not_an_error(
        procfs, mounts_path):
    """/proc entries vanish under the scan. An unreadable cgroup file is a
    missing field, never a traceback that ends the poll."""
    write_proc(procfs, 4103, "find", ["find", "/scratch", "-name", "q"],
               age_s=9000, cgroup=None)
    entry = reaper.classify(scan(procfs), read_mounts(mounts_path))[0].record()
    assert entry["origin"] == "unknown"
    assert entry["leaf_cgroup"] is None


def test_classify_origin_maps_every_example_label_and_the_two_fallbacks():
    """The compiled table, row by row, plus `other` for a shape it has not
    seen and `unknown` for a leaf that could not be read."""
    assert reaper.classify_origin("watcher.service") == "systemd_service"
    assert reaper.classify_origin("init.scope") == "init"
    assert reaper.classify_origin(SEATED) == "ssh_seated"
    assert reaper.classify_origin(SEATLESS) == "ssh_seatless"
    assert reaper.classify_origin(CONTAINER) == "container"
    assert reaper.classify_origin("user.slice") == "other"
    assert reaper.classify_origin("step_0") == "other"
    assert reaper.classify_origin(None) == "unknown"
    assert reaper.classify_origin("") == "unknown"


def test_origins_come_from_config_and_the_first_match_wins(tmp_path):
    """The leaf table is `[reaper].origins`, compiled in: a site that runs a
    scheduler adapter adds one row and its trail says so. Order is the
    site's, first match wins, a leaf no row matches is `other`, and the two
    fallbacks are code -- present whatever the table says."""
    origins = [
        {"pattern": r"^step_\d+$", "label": "scheduler_step"},
        {"pattern": r"^session-c\d+\.scope$", "label": "ssh_seatless"},
        # Overlaps the row above on purpose: the earlier row must win.
        {"pattern": r"^session-", "label": "any_session"},
    ]
    custom = load_stamped_reaper(
        site_values(**{"site.toml:reaper.origins": origins}), str(tmp_path))
    assert custom.ORIGINS == tuple(origins)
    assert custom.classify_origin("step_0") == "scheduler_step"
    assert custom.classify_origin(SEATLESS) == "ssh_seatless"
    assert custom.classify_origin(SEATED) == "any_session"
    assert custom.classify_origin(CONTAINER) == "other"
    assert custom.classify_origin(None) == "unknown"
    # The default module is untouched by a second load.
    assert reaper.classify_origin(SEATED) == "ssh_seated"


def test_the_audit_record_carries_the_other_half_of_its_own_dedup_key(
        procfs, mounts_path):
    """`_finding_key` is `verdict:pid:starttime`. A reader who cannot
    recompute the key can only count ROWS, and a standing process is
    re-logged every poll. The assertion is RECONSTRUCTION, not presence: a
    field named `starttime` that did not match the key would be worse than
    no field."""
    write_proc(procfs, 4104, "find", ["find", "/scratch", "-name", "q"],
               age_s=9000)
    finding = reaper.classify(scan(procfs), read_mounts(mounts_path))[0]
    entry = finding.record()
    rebuilt = "%s:%s:%s" % (entry["verdict"], entry["pid"], entry["starttime"])
    assert rebuilt == reaper._finding_key(finding)


def test_origin_does_not_change_any_verdict(procfs, mounts_path):
    """Origin is descriptive. A process is not more or less of a runaway
    because of how its owner logged in, and wiring it into classify() would
    make the kill decision depend on the transport. Every label, `other` and
    `unknown` included, yields the same verdict on the same process."""
    verdicts = []
    for pid, cg in ((4200, SEATED),
                    (4201, SEATLESS),
                    (4202, CONTAINER),
                    (4203, "watcher.service"),
                    (4204, "init.scope"),
                    (4205, "step_0"),
                    (4206, None)):
        root = procfs / ("origin-%d" % pid)
        root.mkdir()
        write_proc(root, pid, "find", ["find", "/scratch", "-name", "x"],
                   age_s=9000, cgroup=cg)
        findings = reaper.classify(scan(root), read_mounts(mounts_path))
        verdicts.append(findings[0].verdict)
    assert len(set(verdicts)) == 1, verdicts
    # And the login-unit shapes (ADR-0039): the same walk under a login
    # shell inside the unit, under the daemon alone, with a login shell above
    # the unit, and with the chain broken. Each has a live parent where the
    # cases above are orphans, so they are compared with each other: two
    # labels, one verdict, and one record apart from `origin`. The broken
    # chain changes the walk's ancestry, which is classify()'s business, so
    # its verdict and label are compared but not the rest of its record.
    verdicts, records = [], []
    for shape in ("login", "daemon", "above", "broken"):
        root = procfs / ("origin-" + shape)
        root.mkdir()
        _login_unit_tree(root, shape)
        procs = scan(root)
        finding = [f for f in reaper.classify(procs, read_mounts(mounts_path))
                   if f.proc.pid == 6005][0]
        verdicts.append(finding.verdict)
        records.append(finding.record(procs=procs))
    assert len(set(verdicts)) == 1, verdicts
    assert [r["origin"] for r in records] == [
        "ssh_tailscale_unregistered", "systemd_service", "systemd_service",
        "systemd_service"]
    for r in records:
        for volatile in ("ts", "origin"):
            r.pop(volatile)
    assert records[0] == records[1] == records[2]


# The shape issue #248 reported: a Tailscale SSH login whose session shell
# never got a logind session, so the whole chain stays in the daemon's unit.
# pid 1 sits in init.scope; everything below it is in tailscaled.service.
TAILSCALED_UNIT = "/system.slice/tailscaled.service"
WALK = ["bfs", "/scratch", "-name", "x"]


def _login_unit_tree(root, shape):
    """Write one of the login-unit fixtures under `root`; the walk is pid 6005.

    `login`: tmux server -> -bash -> claude -> bash -c -> bfs, all in the unit.
    `daemon`: the same walk with no login shell anywhere in the unit.
    `broken`: the login chain with its `claude` link missing from /proc.
    `above`: a login shell exists, but in a session scope above the unit.
    """
    write_proc(root, 1, "systemd", ["/usr/lib/systemd/systemd"], uid=0,
               ppid=0, state="S", cgroup="/init.scope")
    login_argv = ["-bash"] if shape in ("login", "broken") else ["bash"]
    if shape == "above":
        # A login shell in a session scope that started the daemon's child
        # -- the boundary is the unit's cgroup, so this one is not evidence.
        write_proc(root, 5999, "bash", ["-bash"], ppid=1, state="S",
                   cgroup=SEATED)
        top_parent = 5999
    else:
        top_parent = 1
    write_proc(root, 6000, "tmux: server", ["tmux", "new", "-d"],
               ppid=top_parent, state="S", cgroup=TAILSCALED_UNIT)
    write_proc(root, 6001, "bash", login_argv, ppid=6000, state="S",
               cgroup=TAILSCALED_UNIT)
    if shape != "broken":
        write_proc(root, 6002, "claude", ["claude"], ppid=6001, state="S",
                   cgroup=TAILSCALED_UNIT)
    write_proc(root, 6003, "bash", ["bash", "-c", " ".join(WALK)], ppid=6002,
               state="S", cgroup=TAILSCALED_UNIT)
    write_proc(root, 6005, "bfs", WALK, ppid=6003, age_s=9000,
               cgroup=TAILSCALED_UNIT)


def _walk_record(root, mounts_path):
    procs = scan(root)
    finding = [f for f in reaper.classify(procs, read_mounts(mounts_path))
               if f.proc.pid == 6005][0]
    return finding.record(procs=procs)


def test_a_login_inside_a_login_unit_takes_the_units_label(
        procfs, mounts_path):
    """Issue #248: a Tailscale SSH login with no logind session leaves the
    whole chain in tailscaled.service, and the generic `.service` row called
    it a daemon -- "Layer 1 never applied" about a person with the shim on
    PATH. A login shell inside the unit is the evidence that it was a login
    (ADR-0039)."""
    _login_unit_tree(procfs, "login")
    entry = _walk_record(procfs, mounts_path)
    assert entry["leaf_cgroup"] == "tailscaled.service"
    assert entry["origin"] == "ssh_tailscale_unregistered"


def test_a_daemon_child_in_a_login_unit_stays_a_service(procfs, mounts_path):
    """The unit's name alone is not evidence. With no login shell among the
    walk and its ancestors in the unit, the leaf falls through to the
    origins table, and the daemon is what the generic row says it is."""
    _login_unit_tree(procfs, "daemon")
    assert _walk_record(procfs, mounts_path)["origin"] == "systemd_service"


def test_a_broken_ancestry_in_a_login_unit_is_not_a_login(procfs, mounts_path):
    """A parent that exited between the scan and the lookup is a missing
    link, and the lookup reads only the snapshot: no login shell found, so
    no login claimed -- the table decides, not a guess."""
    _login_unit_tree(procfs, "broken")
    assert _walk_record(procfs, mounts_path)["origin"] == "systemd_service"


def test_a_login_shell_above_the_unit_does_not_count(procfs, mounts_path):
    """The unit's cgroup bounds the walk. A login shell in a session scope
    that started something now in the unit is evidence about that scope,
    not about the unit, and the lookup stops at the boundary."""
    _login_unit_tree(procfs, "above")
    assert _walk_record(procfs, mounts_path)["origin"] == "systemd_service"


@pytest.mark.parametrize("shell_argv, origin", [
    (["/bin/bash", "-l"], "ssh_tailscale_unregistered"),
    (["/usr/bin/zsh", "--login"], "ssh_tailscale_unregistered"),
    (["/bin/bash", "-l", "-c", " ".join(WALK)], "systemd_service"),
    (["/usr/libexec/helper", "-l"], "systemd_service"),
])
def test_a_session_shell_the_transport_starts_itself_is_a_login(
        procfs, mounts_path, shell_argv, origin):
    """An ssh server that starts the session shell itself, with no
    multiplexer in between, runs it as exactly `<shell> -l`: argv[0] is the
    shell's path, not "-bash". That is a login too (ADR-0039). A shell given
    a command, or a program that is not a shell, is not."""
    write_proc(procfs, 1, "systemd", ["/usr/lib/systemd/systemd"], uid=0,
               ppid=0, state="S", cgroup="/init.scope")
    write_proc(procfs, 6100, "tailscaled", ["/usr/sbin/tailscaled"], uid=0,
               ppid=1, state="S", cgroup=TAILSCALED_UNIT)
    write_proc(procfs, 6101, os.path.basename(shell_argv[0]), shell_argv,
               ppid=6100, state="S", cgroup=TAILSCALED_UNIT)
    write_proc(procfs, 6005, "bfs", WALK, ppid=6101, age_s=9000,
               cgroup=TAILSCALED_UNIT)
    assert _walk_record(procfs, mounts_path)["origin"] == origin


@pytest.mark.parametrize("argv, login", [
    (["-bash"], True),
    (["/bin/bash", "-l"], True),
    (["/bin/fish", "--login"], True),
    ([], False),
    (["/bin/bash"], False),
    (["/bin/bash", "-l", "-c", "true"], False),
    (["/bin/bash", "-c", "true"], False),
    (["/usr/bin/ssh", "-l"], False),
    (["grep", "-l"], False),
    (["du", "-l"], False),
])
def test_a_login_shell_is_a_dash_argv0_or_exactly_a_shell_and_dash_l(
        argv, login):
    assert reaper.is_login_shell(argv) is login


def test_the_login_lookup_is_bounded_on_a_ppid_cycle():
    """A snapshot read mid-fork can hold ppid links that loop. The lookup
    must end, and say "not found", rather than spin the poll."""
    def proc(pid, ppid):
        return reaper.Proc(pid=pid, ppid=ppid, argv=["bash"],
                           leaf_cgroup="tailscaled.service")
    procs = {7000: proc(7000, 7001), 7001: proc(7001, 7000)}
    assert not reaper.login_shell_in_unit(procs[7000], procs,
                                          "tailscaled.service")
    chain = {pid: proc(pid, pid + 1) for pid in range(8000, 8200)}
    chain[8199].argv = ["-bash"]
    assert not reaper.login_shell_in_unit(chain[8000], chain,
                                          "tailscaled.service")
    assert reaper.login_shell_in_unit(
        chain[8199 - reaper.LOGIN_SHELL_MAX_HOPS], chain, "tailscaled.service")


def test_a_poll_labels_a_login_inside_a_login_unit(tmp_path, procfs,
                                                    mounts_path):
    """End to end: run() hands record() the poll's own snapshot, so the
    lookup sees the walk's ancestors. A record() call without it would fall
    through to the table and write `systemd_service` for the issue's tree.
    No slice holds the walk -- it is in the unit, not a user slice -- and its
    uid has no slice of its own here, so the PSI field is left off, not
    False. Another user's slice is present, as on any live node; with none
    at all the poll is blind and records nothing (ADR-0009)."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=0.0)
    _login_unit_tree(procfs, "login")
    args = _report_args(tmp_path, cg, procfs, mounts_path)
    reaper.run(args, sleep=lambda _s: None)
    entries = [e for e in _read_audit(str(tmp_path / "audit.jsonl"))
               if e.get("pid") == 6005]
    assert len(entries) == 1, entries
    assert entries[0]["origin"] == "ssh_tailscale_unregistered"
    assert "stalling_slice" not in entries[0]


def test_login_units_come_from_config_and_default_to_none(tmp_path):
    """The unit-to-label map is `[reaper].login_units`, compiled in. With
    none configured, the issue's tree reads as the generic row says."""
    custom = load_stamped_reaper(
        site_values(**{"site.toml:reaper.login_units": {}}), str(tmp_path))
    assert custom.LOGIN_UNITS == {}
    login = custom.Proc(pid=1, ppid=0, argv=["-bash"],
                        leaf_cgroup="tailscaled.service")
    assert custom.classify_origin("tailscaled.service", login,
                                  {1: login}) == "systemd_service"
    assert reaper.classify_origin("tailscaled.service", login,
                                  {1: login}) == "ssh_tailscale_unregistered"
    # Without a process there is nothing to look up: the leaf alone.
    assert reaper.classify_origin("tailscaled.service") == "systemd_service"


def test_a_remote_command_attributes_to_its_shell_not_to_the_transport_daemon(
        procfs, mounts_path):
    """Under a transport that incubates the session shell as its own child
    the ancestry is find -> bash -> transportd -> transportd -> systemd,
    where under a classic sshd it is find -> bash -> sshd. effective_parent
    must stop at the session shell either way. Adding `bash` to
    GENERIC_WRAPPERS is a plausible future edit; it would silently
    reattribute every remote command on the node to the daemon (ADR-0003)."""
    write_proc(procfs, 5000, "transportd", ["transportd"], ppid=1)
    write_proc(procfs, 5001, "transportd", ["transportd"], ppid=5000)
    write_proc(procfs, 5002, "bash", ["bash", "-c", "find /scratch -name x"],
               ppid=5001, cgroup=SEATLESS)
    write_proc(procfs, 5003, "find", ["find", "/scratch", "-name", "x"],
               ppid=5002, age_s=9000, cgroup=SEATLESS)
    procs = scan(procfs)
    parent = reaper.effective_parent(procs[5003], procs)
    assert parent is not None and parent.comm == "bash", (
        "expected the session shell, got %s"
        % (parent.comm if parent else None))
    assert "bash" not in R.GENERIC_WRAPPERS


# --------------------------------------------------------------------------
# traversal_roots against the shared rule table
# --------------------------------------------------------------------------

class _Proc:
    """The fields traversal_roots() reads.

    `stdin_tty` defaults True because that is what R.check() defaults to, and
    these two have to be driven from the same assumption or the agreement
    test below compares a terminal against a pipe and calls the difference a
    drift. A process really on the end of a pipe is a separate, deliberate
    divergence -- see the stdin tests further down."""

    def __init__(self, argv, cwd, stdin_tty=True, stdin_readable=False):
        self.comm = argv[0]
        self.argv = argv
        self.cwd = cwd
        self.stdin_tty = stdin_tty
        # False for the same reason: R.check() defaults stdin_is_readable to
        # False, so rg walks the cwd here as it does there (ADR-0041).
        self.stdin_readable = stdin_readable


def test_a_tool_that_renames_itself_is_still_seen(procfs, mounts_path):
    """`comm` is 15 bytes the process may overwrite, and on a login node the
    thing overwriting it is usually the wrapper -- a coding agent's shell
    functions launch the search tools through `exec -a <name>` and set comm
    to the agent's own version string. Keyed on comm, both halves of the
    classifier agreed on the wrong answer: no profile, no hits, `known_tool`
    False, and no audit record at all for an unbounded walk of / that had
    been running for days. argv[0] is what resolves the tool."""
    write_proc(procfs, 4301, "9.9.999",
               ["bfs", "-S", "dfs", "-regextype", "findutils-default", "/",
                "-name", "dump.py", "-path", "*some_data*"],
               uid=UID_B, ppid=900, state="R", cpu_s=67643.0, age_s=177584,
               cwd="/var/tmp")
    findings = reaper.classify(scan(procfs), read_mounts(mounts_path))
    verdicts = [f.verdict for f in findings]
    assert verdicts, "a self-renamed traversal left no record at all"
    assert "runaway_traversal" in verdicts, verdicts
    finding = [f for f in findings if f.verdict == "runaway_traversal"][0]
    assert finding.detail["fs"] == "wekafs"
    assert finding.detail["mount"] in ("/home", "/scratch"), finding.detail


def test_an_unmodelled_leading_option_is_reported_not_swallowed(
        procfs, mounts_path):
    """The fail-safe for the next bfs: an operand scan that charges nothing
    falls back to the cwd, and from a CHEAP cwd that produces no hits --
    indistinguishable from a clean bill of health. An absolute path left
    unaccounted for in argv is what tells a missed root from a genuinely
    cwd-rooted walk."""
    write_proc(procfs, 4302, "bfs",
               ["bfs", "-Q", "unknown-flag", "/", "-name", "dump.py"],
               uid=UID_B, ppid=900, state="R", cpu_s=9000.0, age_s=100000,
               cwd="/var/tmp")
    findings = reaper.classify(scan(procfs), read_mounts(mounts_path))
    assert [f.verdict for f in findings] == ["unparsed_traversal"], findings
    assert "/" in findings[0].detail["root_error"]


def test_a_genuinely_cwd_rooted_walk_is_not_reported_as_unparsed(
        procfs, mounts_path):
    """`find -name foo` really does walk the cwd, so the fail-safe above must
    stay quiet: a backstop that cries wolf on correct commands produces a
    trail nobody reads."""
    write_proc(procfs, 4303, "find", ["find", "-name", "foo"],
               uid=UID_B, ppid=900, state="R", cpu_s=9000.0, age_s=100000,
               cwd="/var/tmp")
    assert reaper.classify(scan(procfs), read_mounts(mounts_path)) == []


def test_layer2_agrees_with_layer1_on_every_matrix_row(mounts, policy, node_fs,
                                                       fixture_home):
    """The reaper is Layer 1's backstop, so a walk Layer 1 refuses must be a
    walk Layer 2 reports. They drifted once and it was invisible: check()
    applied effective_cwd() and traversal_roots() did not. Both now go
    through resolved_roots(), asserted across the whole shared matrix rather
    than for the one row that surfaced it.

    IMPLICATION, not equivalence. The converse is not an invariant and must
    not be asserted: the reaper does not consult bounded(), so it reports a
    walk rooted on an expensive filesystem even when Layer 1 allowed it as
    depth-bounded. Layer 1 judges a command before it runs, while Layer 2 is
    looking at a process already past budget, and a bounded walk doing that
    is still worth naming."""
    missed = []
    for case_id, argv, cwd, _expected, _note in CASES:
        real_cwd = resolve_cwd(cwd, node_fs)
        if R.check(argv, real_cwd, mounts, policy) is None:
            continue
        hits, _unresolved, _err = reaper.traversal_roots(
            _Proc(argv, real_cwd), mounts, policy)
        if not hits:
            missed.append(case_id)
    assert missed == [], (
        "Layer 1 refuses these but Layer 2 reports nothing -- the backstop is "
        "blind to %d shape(s): %s" % (len(missed), missed))


def test_layer2_does_not_name_a_mount_a_device_bound_walk_never_enters(
        mounts, policy):
    """The reaper does not consult bounded(), and that is right: a shallow
    walk of an expensive mount past budget is still worth naming. A DEVICE
    bound is a different claim -- `find / -xdev` cannot cross onto /scratch
    at all, so a finding that says it is walking /scratch is false about the
    process, not merely conservative about its cost."""
    bounded_walk = _Proc(["find", "/", "-xdev", "-name", "x"], "/var/tmp")
    hits, _unresolved, err = reaper.traversal_roots(bounded_walk, mounts, policy)
    assert err is None
    assert hits == [], "named a filesystem the walk cannot reach: %s" % (hits,)

    # The other reason is untouched: this one really does start on the mount.
    on_mount = _Proc(["find", "/scratch", "-xdev", "-name", "x"], "/var/tmp")
    hits, _unresolved, _err = reaper.traversal_roots(on_mount, mounts, policy)
    assert [h[1] for h in hits] == ["/scratch"]
    assert hits[0][3] == "at_or_near_root"

    # And a depth bound still reports, which is the distinction being drawn.
    shallow = _Proc(["find", "/scratch", "-maxdepth", "1"], "/var/tmp")
    hits, _unresolved, _err = reaper.traversal_roots(shallow, mounts, policy)
    assert hits, "a depth-bounded walk of an expensive mount is still worth naming"


# Every argv the rule table calls malformed-depth: the flag with nothing
# after it, with an empty value, with another flag's spelling, with an
# ordinary word, and tree's second `-L` left dangling. Each is ALLOWED by
# check() -- the tool validates and exits before opening anything -- and
# each is still a finding here.
_MALFORMED_DEPTH = (
    ["find", "/scratch", "-maxdepth", "-L", "-name", "x"],
    ["find", "/scratch", "-maxdepth", "word", "-name", "x"],
    ["find", "/scratch", "-maxdepth", "", "2", "-f", "/tmp/cheap"],
    ["find", "/scratch", "-maxdepth"],
    ["tree", "-L", "2", "/scratch", "-L"],
)


@pytest.mark.parametrize("argv", _MALFORMED_DEPTH,
                         ids=lambda a: "-".join(a[1:])[:40])
def test_layer2_deliberately_reports_a_malformed_depth_that_layer1_allows(
        argv, mounts, policy, fixture_home):
    """The asymmetry, named so it is a decision and not an oversight.

    `check()` consults `depth_malformed()` and allows: it is judging an argv
    BEFORE the tool runs, and refusing a command that walks nothing is the
    false refusal an advisory layer cannot afford. `traversal_roots()` does
    not consult it and reports: it is looking at a process that exists, past
    budget or orphaned, which has already falsified the prediction that the
    tool would exit while parsing its arguments. A backstop that stays quiet
    because of a model the evidence contradicts is the clean bill of health
    Layer 2 must never give.

    Same shape as
    `test_layer2_does_not_name_a_mount_a_device_bound_walk_never_enters`,
    and the divergence runs the same way round: Layer 1 allows, Layer 2
    names it, never the reverse.
    """
    profile = R.PROFILE_BY_NAME[argv[0]]
    assert R.depth_malformed(profile, argv), (
        "the row stopped being a malformed-depth row, so it no longer tests "
        "the divergence: %s" % (argv,))
    assert R.check(argv, "/var/tmp", mounts, policy) is None, (
        "Layer 1 no longer allows this, so there is no asymmetry left to "
        "document: %s" % (argv,))

    hits, _unresolved, err = reaper.traversal_roots(
        _Proc(argv, "/var/tmp"), mounts, policy)
    assert err is None, err
    assert [h[1] for h in hits] == ["/scratch"], (
        "Layer 2 went quiet about a live process on an expensive mount "
        "because its argv predicted the tool would not start: %s" % (hits,))


def test_the_divergence_is_about_the_depth_value_not_about_reporting_everything(
        mounts, policy, fixture_home):
    """The inverse row. `traversal_roots()` reporting the argvs above would
    mean nothing if it reported every argv: a tool told not to walk still
    yields no hits, malformed depth or not."""
    quiet = _Proc(["grep", "-d", "skip", "needle", "/scratch"], "/var/tmp")
    assert reaper.traversal_roots(quiet, mounts, policy)[0] == []

    # ...and the same tool told to walk is a finding, so the row above is
    # not quiet for some unrelated reason.
    loud = _Proc(["grep", "-r", "needle", "/scratch"], "/var/tmp")
    assert [h[1] for h in reaper.traversal_roots(loud, mounts, policy)[0]] \
        == ["/scratch"]


def test_layer2_applies_the_base_directory_change(mounts, policy):
    """The specific miss, kept as its own row so the message is legible when
    it breaks."""
    expensive = _Proc(["fd", "--base-directory", "/scratch", "pat"], "/var/tmp")
    hits, _unresolved, _err = reaper.traversal_roots(expensive, mounts, policy)
    assert hits, "the reaper must see a walk rooted at the base directory"
    assert hits[0][0] == "/scratch"

    # The inverse: a cheap base from an expensive cwd is not a finding.
    cheap = _Proc(["fd", "--base-directory", "/tmp/cheap", "pat"], "/scratch/x")
    assert reaper.traversal_roots(cheap, mounts, policy)[0] == []


def test_an_absolute_base_makes_a_relative_operand_reportable(mounts, policy):
    """`/proc/<pid>/cwd` is unreadable for another user's process, which is
    the NORMAL case for what this reaper watches -- so how an unknown cwd is
    handled decides most of its findings. `fd --base-directory /scratch pat
    sub` resolves to /scratch/sub with no cwd at all."""
    proc = _Proc(["fd", "--base-directory", "/scratch", "pat", "sub"], None)
    hits, unresolved, _err = reaper.traversal_roots(proc, mounts, policy)
    assert hits, "an absolute base resolves the operand without a cwd"
    assert hits[0][0] == "/scratch/sub"
    assert not unresolved


def test_a_genuinely_relative_root_is_still_unresolved(mounts, policy):
    """The inverse, and the reason the fix is a sentinel rather than a
    blanket "report it anyway": a path that is still relative AFTER the
    coordinate change is one that really did need the cwd we could not read,
    and guessing would put another user's directory in the audit log."""
    for argv in (["fd", "pat", "sub"], ["grep", "-r", "pat"]):
        hits, unresolved, _err = reaper.traversal_roots(_Proc(argv, None),
                                                        mounts, policy)
        assert hits == [], argv
        assert unresolved, argv


def test_a_cheap_base_with_no_cwd_is_not_a_finding(mounts, policy):
    """Resolvable and cheap: reported as neither a hit nor unresolved."""
    proc = _Proc(["fd", "--base-directory", "/tmp/cheap", "pat", "sub"], None)
    hits, unresolved, _err = reaper.traversal_roots(proc, mounts, policy)
    assert hits == []
    assert not unresolved


class _FullProc(_Proc):
    """Everything classify() reads, so a finding can actually be built."""

    def __init__(self, argv, cwd, pid=4321, ppid=1, age_s=99999.0,
                 cpu_s=500.0, state="D", uid=UID_A, starttime=77777):
        _Proc.__init__(self, argv, cwd)
        self.pid = pid
        self.ppid = ppid
        self.age_s = age_s
        self.cpu_s = cpu_s
        self.state = state
        self.uid = uid
        self.starttime = starttime
        self.leaf_cgroup = SEATED
        # The real `Proc.key` shape (`pid:starttime`): a record that
        # reconstructs `_finding_key` is only evidence if the double builds
        # its key the way the real one does.
        self.key = "%d:%s" % (pid, starttime)


def _with_broken_parser(fn):
    """Run fn() with the shared argv parser raising, and restore it after."""
    original = R.resolved_roots

    def explode(*_a, **_k):
        raise ValueError("parser bug")

    R.resolved_roots = explode
    try:
        return fn()
    finally:
        R.resolved_roots = original


def test_a_parse_failure_is_reported_not_swallowed(mounts, policy):
    """`except Exception: return ([], False)` answered "no expensive roots,
    nothing unresolved" for an internal failure -- a clean bill of health
    indistinguishable from a process that really is fine. This is the
    backstop layer, so it is the last place that should answer a question it
    did not manage to ask."""
    proc = _FullProc(["find", "/scratch", "-name", "x"], "/var/tmp")

    hits, unresolved, error = _with_broken_parser(
        lambda: reaper.traversal_roots(proc, mounts, policy))
    assert hits == []
    assert not unresolved
    assert error and "ValueError" in error, error

    # And a healthy call still reports no error, so the third state is not
    # simply always set.
    assert reaper.traversal_roots(proc, mounts, policy)[2] is None


def test_a_known_tool_that_will_not_parse_still_reaches_the_audit_trail(
        mounts, policy):
    """`hits` is empty on a parse failure, so the process fell past every arm
    of classify() and left NO record at all. It names a defect in THIS code
    rather than in the user's command, which is why it belongs in the trail
    meant to justify promoting to --kill."""
    proc = _FullProc(["find", "/scratch", "-name", "x"], "/var/tmp")

    findings = _with_broken_parser(
        lambda: reaper.classify({proc.pid: proc}, mounts, policy=policy))
    assert [f.verdict for f in findings] == ["unparsed_traversal"], findings
    assert "ValueError" in findings[0].detail["root_error"]

    entry = findings[0].record()
    assert entry["verdict"] == "unparsed_traversal"


def test_an_unknown_comm_that_will_not_parse_is_not_reported(mounts, policy):
    """The inverse. A tool this repo has no profile for is not something the
    parser was ever asked about, so a failure there is not a finding -- and
    emitting one would put every unrelated process in the trail."""
    proc = _FullProc(["rsync", "-a", "/scratch/", "/backup/"], "/var/tmp")
    findings = _with_broken_parser(
        lambda: reaper.classify({proc.pid: proc}, mounts, policy=policy,
                                d_streak={proc.key: reaper.OPAQUE_D_POLLS}))
    assert [f.verdict for f in findings] == ["opaque_traversal"], findings
    assert "root_error" not in findings[0].detail


def test_healthy_classification_is_unchanged(mounts, policy):
    """The regression guard: the ordinary verdicts still come out."""
    proc = _FullProc(["find", "/scratch", "-name", "x"], "/var/tmp")
    findings = reaper.classify({proc.pid: proc}, mounts, policy=policy)
    assert [f.verdict for f in findings] == ["orphan_traversal"], findings


def test_a_parse_failure_can_never_be_killed():
    """Killing because THIS code could not parse the argv would be acting on
    our own failure rather than on evidence about the process."""
    assert "unparsed_traversal" in reaper.NEVER_KILL
    # The verdicts that exist to name a defect or a doubt, not a culprit.
    for verdict in ("orphan_idle", "opaque_traversal", "unparsed_traversal"):
        assert verdict in reaper.NEVER_KILL, verdict
    for verdict in ("orphan_traversal", "runaway_traversal", "fanout_traversal"):
        assert verdict not in reaper.NEVER_KILL, verdict


# --------------------------------------------------------------------------
# PSI corroborates, it does not gate (ADR-0009)
# --------------------------------------------------------------------------

def _tiny_stall_usec(window_s, fraction):
    """PSI microseconds that come to `fraction` of a `window_s` window."""
    return window_s * 1e6 * fraction


def test_a_finding_below_the_psi_threshold_is_still_reported(
        tmp_path, procfs, mounts_path):
    """The regression this whole change exists for. A metadata walk of a
    parallel filesystem accrues almost no PSI io; the slice is seeded here
    far under the threshold. It must still be scanned, and the finding must
    still be named."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=_tiny_stall_usec(60.0, 0.000005))
    write_proc(procfs, 7913, "find",
               ["find", "/scratch/project/cube", "/scratch",
                "-maxdepth", "6", "-name", "*run*", "-mmin", "-20"],
               uid=UID_B, ppid=1, state="D", cpu_s=39600.0, age_s=3 * 86400)
    args = _report_args(tmp_path, cg, procfs, mounts_path)

    assert reaper.run(args, sleep=lambda _s: None) == reaper.EXIT_ACTIONABLE

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert [e["verdict"] for e in entries] == ["orphan_traversal"], entries
    assert entries[0]["pid"] == 7913
    assert entries[0]["stalling_slice"] is False, (
        "the slice did NOT stall -- that is the point, and the record has to "
        "say so rather than the finding not existing")


def test_a_poll_with_no_slice_stalling_still_scans(
        tmp_path, procfs, mounts_path):
    """run() used to return early with "nothing scanned" whenever no slice
    crossed the threshold -- the ordinary state of almost every slice, so
    the early return was the reaper's main failure mode rather than an
    optimization. Pinned so it cannot come back."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=0.0)  # perfectly quiet: zero stall
    write_proc(procfs, 4200, "find",
               ["find", "/scratch/x", "-type", "f", "-name", "y"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    args = _report_args(tmp_path, cg, procfs, mounts_path)

    assert reaper.run(args, sleep=lambda _s: None) == reaper.EXIT_ACTIONABLE

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert [e["verdict"] for e in entries] == ["orphan_traversal"], entries
    assert entries[0]["stalling_slice"] is False


def test_a_process_outside_every_stalling_slice_is_still_classified(
        tmp_path, procfs, mounts_path):
    """The narrowing, not just the early return: one slice stalls hard and a
    DIFFERENT user's traversal is the real finding."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)          # 100%: stalling
    write_slice(cg, UID_A, io_full_total=_tiny_stall_usec(60.0, 0.000005))
    write_proc(procfs, 4301, "grep",
               ["grep", "-rIn", "pat", "/scratch/loud"],
               uid=UID_B, ppid=900, state="D", cpu_s=500.0, age_s=4 * 86400)
    write_proc(procfs, 4302, "find",
               ["find", "/scratch/quiet", "-type", "f", "-name", "x"],
               uid=UID_A, ppid=1, state="D", cpu_s=39600.0, age_s=4 * 86400)
    _seed_state(tmp_path, uids=(str(UID_A), str(UID_B)))
    args = reaper.build_parser().parse_args([
        "--spool", str(tmp_path / "spool"),
        "--audit", str(tmp_path / "audit.jsonl"),
        "--cgroup-root", str(cg),
        "--proc-root", str(procfs),
        "--mounts", mounts_path,
        "--min-interval", "0",
    ])

    assert reaper.run(args, sleep=lambda _s: None) == reaper.EXIT_ACTIONABLE

    by_pid = {e["pid"]: e for e in _read_audit(str(tmp_path / "audit.jsonl"))}
    assert set(by_pid) == {4301, 4302}, by_pid
    assert by_pid[4301]["stalling_slice"] is True
    assert by_pid[4302]["stalling_slice"] is False


def test_the_record_carries_the_psi_delta_alongside_the_stall_verdict(
        tmp_path, procfs, mounts_path):
    """Both halves of the corroboration, not just the boolean: a reader
    deciding --kill promotion needs the measured fraction as well as whether
    it crossed, because a hair under the threshold and zero are both False
    and are not the same evidence."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=30.0 * 1e6)  # 50% of a 60s window
    write_proc(procfs, 4401, "find",
               ["find", "/scratch/x", "-type", "f", "-name", "y"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    args = _report_args(tmp_path, cg, procfs, mounts_path)

    assert reaper.run(args, sleep=lambda _s: None) == reaper.EXIT_ACTIONABLE

    entry = _read_audit(str(tmp_path / "audit.jsonl"))[0]
    assert entry["stalling_slice"] is True
    assert entry["io_pressure_delta"] == pytest.approx(0.5, abs=0.01)


def test_the_cpu_threshold_also_marks_a_slice_stalling(
        tmp_path, procfs, mounts_path):
    """`stalling_slice` is either threshold: a CPU-bound recursive grep over
    a hot cache stalls the CPU controller and not the I/O one."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=0.0, cpu_some_total=60.0 * 1e6)
    write_proc(procfs, 4402, "grep", ["grep", "-rIn", "pat", "/scratch/x"],
               uid=UID_B, ppid=900, state="R", cpu_s=73657.0, age_s=4 * 86400)
    args = _report_args(tmp_path, cg, procfs, mounts_path)

    assert reaper.run(args, sleep=lambda _s: None) == reaper.EXIT_ACTIONABLE
    entry = _read_audit(str(tmp_path / "audit.jsonl"))[0]
    assert entry["stalling_slice"] is True
    assert entry["io_pressure_delta"] == 0.0


def test_kill_acts_on_a_finding_psi_did_not_corroborate(
        tmp_path, procfs, mounts_path):
    """A deliberate decision, not an oversight (ADR-0009). Making the
    threshold gate ACTION instead of OBSERVATION fails for the same measured
    reason: PSI cannot see a metadata walk, so the clearest runaway on the
    node would become permanently unkillable. Acting on the cgroup signal
    ALONE stays forbidden -- the /proc step still names the process -- it
    does not require the cgroup signal. `stalling_slice: false` on the
    record is what tells a human PSI disagreed."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=0.0)
    write_proc(procfs, 4501, "find",
               ["find", "/scratch/x", "-type", "f", "-name", "y"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    args = _stalling_kill_args(tmp_path, cg, procfs, mounts_path)

    signalled = []
    reaper.run(args, sleep=lambda _s: None,
               killer=lambda pid, sig: signalled.append((pid, sig)),
               alive=lambda _pid: False)

    assert signalled and signalled[0][0] == 4501, signalled
    entry = _read_audit(str(tmp_path / "audit.jsonl"))[0]
    assert entry["action"] == "terminated"
    assert entry["stalling_slice"] is False


def test_classifying_a_whole_process_table_is_not_noisy(mounts, policy):
    """The cost objection the gate answered, measured rather than assumed:
    classify() over a large synthetic table of ordinary processes with two
    planted traversals must produce two findings and no others. The filter
    that keeps the trail readable is classify()'s own evidence, not the
    slice signal in front of it."""
    procs = {}
    for pid in range(1000, 7000):
        # The node's ordinary population: shells, python, node, daemons.
        # None of them is a traversal and none may become a finding.
        procs[pid] = _FullProc(["python3", "-u", "train.py"], "/home/u",
                               pid=pid, ppid=pid - 1, age_s=9e5, cpu_s=5e4,
                               state="S", uid=UID_A + (pid % 2))
    procs[9001] = _FullProc(
        ["find", "/scratch", "-type", "f", "-name", "x"], "/home/u",
        pid=9001, ppid=1, age_s=4 * 86400, cpu_s=73657.0, state="D", uid=UID_B)
    procs[9002] = _FullProc(
        ["grep", "-rIn", "pat", "/scratch"], "/home/u",
        pid=9002, ppid=900, age_s=4 * 86400, cpu_s=500.0, state="D", uid=UID_A)

    findings = reaper.classify(procs, mounts, policy=policy)

    assert sorted(f.proc.pid for f in findings) == [9001, 9002], [
        (f.verdict, f.proc.pid) for f in findings]


def test_a_kernel_thread_is_not_an_opaque_traversal(procfs, mounts_path):
    """A blocked `kworker` is an unknown tool, in D, past budget -- every
    term of the opaque_traversal arm. It never surfaced while PSI gated
    because kernel threads are uid 0 and there is no user-0 slice to cross a
    threshold. That was luck, not a decision, so the exclusion is on the
    merits: a kernel thread has an EMPTY /proc/<pid>/cmdline, and a record
    naming nothing is the opposite of the /proc step's purpose (ADR-0009)."""
    write_proc(procfs, 2433, "kworker/126:0-events", [],
               uid=0, ppid=2, state="D", cpu_s=120.0, age_s=6 * 3600)
    write_proc(procfs, 3130, "rsync",
               ["rsync", "-a", "/scratch/x", "/tmp/y"],
               uid=UID_B, ppid=800, state="D", cpu_s=99.0, age_s=6 * 3600)

    procs = scan(procfs)
    findings = reaper.classify(procs, read_mounts(mounts_path),
                               d_streak=persisted(procs))

    assert [(f.verdict, f.proc.pid) for f in findings] == [
        ("opaque_traversal", 3130)], [
        (f.verdict, f.proc.pid, f.proc.argv) for f in findings]


def test_a_uid_psi_never_measured_gets_no_stall_verdict_at_all(
        tmp_path, procfs, mounts_path):
    """The third state, and the one that matters for reading the trail.
    `stalling_slice: false` must mean "measured, and the slice was quiet". A
    uid with no differenced reading -- no slice of its own, or a slice first
    seen this poll -- was never measured at all. Writing False for it would
    let the field the --kill decision is read against report "no stall here"
    about a user nobody sampled. The key is omitted instead."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, 4601, "find",
               ["find", "/scratch/unmeasured", "-type", "f", "-name", "x"],
               uid=UID_A, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    args = _report_args(tmp_path, cg, procfs, mounts_path)

    assert reaper.run(args, sleep=lambda _s: None) == reaper.EXIT_ACTIONABLE

    entry = _read_audit(str(tmp_path / "audit.jsonl"))[0]
    assert entry["pid"] == 4601 and entry["verdict"] == "orphan_traversal"
    assert "stalling_slice" not in entry, entry
    assert "io_pressure_delta" not in entry, entry


def test_a_slice_first_seen_this_poll_is_also_unmeasured(
        tmp_path, procfs, mounts_path):
    """The other way a uid has no differenced reading: its slice exists now
    but was not in the previous sample, so its cumulative total is history
    and stalling_slices() skips it. Same third state on the record."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_slice(cg, UID_A, io_full_total=60.0 * 1e6)  # not in the seeded state
    write_proc(procfs, 4602, "find",
               ["find", "/scratch/new", "-type", "f", "-name", "x"],
               uid=UID_A, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    args = _report_args(tmp_path, cg, procfs, mounts_path)

    assert reaper.run(args, sleep=lambda _s: None) == reaper.EXIT_ACTIONABLE
    entry = _read_audit(str(tmp_path / "audit.jsonl"))[0]
    assert "stalling_slice" not in entry, entry


def test_an_argv_of_one_empty_string_names_nothing_either(procfs, mounts_path):
    """The second half of the kernel-thread guard. `any(proc.argv)` excludes
    two shapes: a zero-byte cmdline reads back as `[]`; a cmdline of a single
    NUL -- a real process whose entire argv is one empty argument -- reads
    back as `[""]`. Neither names anything, and `bool(proc.argv)` is true
    for the second, so swapping `any` for `bool` would pass the sibling test
    and fail this one."""
    write_proc(procfs, 4701, "mystery", [""],
               uid=UID_B, ppid=800, state="D", cpu_s=99.0, age_s=6 * 3600)

    findings = reaper.classify(scan(procfs), read_mounts(mounts_path))

    assert findings == [], [
        (f.verdict, f.proc.pid, f.proc.argv) for f in findings]


def test_a_tail_follower_is_not_an_opaque_traversal(procfs, mounts_path):
    """`tail -F` opens the fixed set of files named on its own command line
    and blocks; GNU tail has no recursion option at all, so no argv makes it
    a traversal (ADR-0010). Note what is NOT the reason: these followers may
    well be blocked on the expensive filesystem, and `on_expensive_mount` is
    False for every process that reaches this arm anyway. Gating on it would
    delete the verdict rather than narrow it. The rsync is the positive
    control: an unmodelled tool that really can walk a tree must still be
    counted, or this exclusion has eaten the verdict."""
    write_proc(procfs, 1850, "tail",
               ["tail", "-n0", "-F",
                "/home/someone/logs/keepalive.log",
                "/home/someone/logs/run.out"],
               uid=UID_B, ppid=1, state="D", cpu_s=36.7, age_s=94532.5)
    write_proc(procfs, 3130, "rsync",
               ["rsync", "-a", "/scratch/x", "/tmp/y"],
               uid=UID_B, ppid=800, state="D", cpu_s=99.0, age_s=6 * 3600)

    procs = scan(procfs)
    findings = reaper.classify(procs, read_mounts(mounts_path),
                               d_streak=persisted(procs))

    assert [(f.verdict, f.proc.pid) for f in findings] == [
        ("opaque_traversal", 3130)], [
        (f.verdict, f.proc.pid, f.proc.argv) for f in findings]


def test_the_stream_filter_exclusion_reads_argv_and_not_comm(procfs,
                                                             mounts_path):
    """Keyed on argv[0], deliberately, and the inverse row proves it. `comm`
    is set by whatever wrapper launched the process, so no identity decision
    here may rest on it. A process whose comm says `tail` while its argv says
    `rsync` is an unmodelled tool and must still be reported; the reverse,
    argv saying `tail`, is excluded. `exec -a tail` would suppress a record,
    which is tolerable only because this verdict is in NEVER_KILL."""
    write_proc(procfs, 5001, "tail",
               ["rsync", "-a", "/scratch/x", "/tmp/y"],
               uid=UID_B, ppid=800, state="D", cpu_s=99.0, age_s=6 * 3600)
    write_proc(procfs, 5002, "rsync",
               ["tail", "-F", "/home/someone/run.log"],
               uid=UID_B, ppid=800, state="D", cpu_s=99.0, age_s=6 * 3600)

    procs = scan(procfs)
    findings = reaper.classify(procs, read_mounts(mounts_path),
                               d_streak=persisted(procs))

    assert [(f.verdict, f.proc.pid) for f in findings] == [
        ("opaque_traversal", 5001)], [
        (f.verdict, f.proc.pid, f.proc.argv) for f in findings]


def test_a_stream_filter_reaches_no_other_verdict_either(procfs, mounts_path):
    """The exclusion means NO record, which is the decided disposition. Driven
    at both the orphaned and the live-parent shapes, since those are the two
    ways the other arms are entered."""
    write_proc(procfs, 6001, "tail", ["tail", "-F", "/scratch/run.log"],
               uid=UID_B, ppid=1, state="D", cpu_s=0.0, age_s=6 * 3600)
    write_proc(procfs, 6002, "tail", ["tail", "-F", "/scratch/run.log"],
               uid=UID_B, ppid=800, state="D", cpu_s=500.0, age_s=6 * 3600)

    findings = reaper.classify(scan(procfs), read_mounts(mounts_path))

    assert findings == [], [
        (f.verdict, f.proc.pid, f.proc.argv) for f in findings]


def test_the_stream_filter_set_is_the_compiled_constant(procfs, mounts_path):
    """A site's additions to `[reaper].stream_filters` take effect through
    the stamped tuple and nowhere else: with the set emptied, the same
    `tail -F` is an unmodelled tool in D past budget and IS recorded."""
    write_proc(procfs, 6003, "tail", ["tail", "-F", "/scratch/run.log"],
               uid=UID_B, ppid=800, state="D", cpu_s=500.0, age_s=6 * 3600)
    saved = reaper.STREAM_FILTERS
    try:
        reaper.STREAM_FILTERS = ()
        procs = scan(procfs)
        findings = reaper.classify(procs, read_mounts(mounts_path),
                                   d_streak=persisted(procs))
    finally:
        reaper.STREAM_FILTERS = saved
    assert [(f.verdict, f.proc.pid) for f in findings] == [("opaque_traversal", 6003)]


def test_stream_followers_leave_no_record_beside_one_runaway(
        procfs, mounts_path):
    """The shape of a first weekend's trail at a reference deployment,
    synthesized: ten `tail -n0 -F` log-followers on homes on the expensive
    filesystem, orphaned and wedged in D past budget, beside ONE unmodelled
    tool in the same state that really can walk a tree. The trail must be the
    one line it always contained, asserted as one exact list rather than as
    two independent properties -- a test that checks only the parts someone
    thought to name is how the noise came back under a different verdict."""
    for i in range(10):
        write_proc(procfs, 1800 + i, "tail",
                   ["tail", "-n0", "-F",
                    "/home/someone/logs/keepalive.log",
                    "/home/someone/logs/watch-%d.log" % i],
                   uid=UID_B, ppid=1, state="D", cpu_s=36.7, age_s=94532.5)
    write_proc(procfs, 1900, "rsync",
               ["rsync", "-a", "/scratch/dataset/", "/home/someone/copy/"],
               uid=UID_B, ppid=1, state="D", cpu_s=8376.0, age_s=379674.0)

    procs = scan(procfs)
    findings = reaper.classify(procs, read_mounts(mounts_path),
                               d_streak=persisted(procs))

    assert [(f.verdict, f.proc.pid) for f in findings] == [
        ("opaque_traversal", 1900)], [
        (f.verdict, f.proc.pid, f.proc.argv) for f in findings]


# --------------------------------------------------------------------------
# stdin sensing (ADR-0011)
# --------------------------------------------------------------------------

def test_read_proc_tells_a_terminal_from_a_pipe_from_an_unreadable_stdin(
        procfs):
    """Three states, and the third is not the second. /proc/<pid>/fd/0 sits
    behind the same PTRACE_MODE_READ gate as cwd, so on another user's
    process it raises and `stdin_tty` is None. Read by device number rather
    than by matching the link text."""
    master, slave = os.openpty()
    try:
        write_proc(procfs, 7001, "ugrep", ["ugrep", "pat"],
                   stdin=os.ttyname(slave))
        write_proc(procfs, 7002, "ugrep", ["ugrep", "pat"], stdin="/dev/null")
        write_proc(procfs, 7003, "ugrep", ["ugrep", "pat"])

        procs = scan(procfs)
    finally:
        os.close(master)
        os.close(slave)

    assert procs[7001].stdin_tty is True
    assert procs[7002].stdin_tty is False, "a character device is not a tty"
    assert procs[7003].stdin_tty is None, "unreadable is neither"


def test_a_piped_ugrep_with_no_operand_is_not_a_traversal(procfs, mounts_path):
    """Modelling ugrep makes a piped `ugrep --line-buffered -E ...` log
    filter a KNOWN tool; assuming a terminal, it would take the cwd fallback,
    land on the expensive mount and come out as `runaway_traversal` -- which
    is killable. ugrep really does recurse the cwd when stdin is a terminal,
    so the fallback itself is right; what was wrong was assuming the
    terminal. The tty half is the positive control: same argv, same cwd,
    opposite stdin, opposite verdict."""
    master, slave = os.openpty()
    try:
        write_proc(procfs, 7101, "ugrep",
                   ["ugrep", "--line-buffered", "-E", "pat"],
                   uid=UID_B, ppid=1, state="D", cpu_s=500.0, age_s=6 * 3600,
                   cwd="/home/someone", stdin="/dev/null")
        write_proc(procfs, 7102, "ugrep", ["ugrep", "pat"],
                   uid=UID_B, ppid=1, state="D", cpu_s=500.0, age_s=6 * 3600,
                   cwd="/home/someone", stdin=os.ttyname(slave))

        findings = reaper.classify(scan(procfs), read_mounts(mounts_path))
    finally:
        os.close(master)
        os.close(slave)

    assert [(f.verdict, f.proc.pid) for f in findings] == [
        ("orphan_traversal", 7102)], [
        (f.verdict, f.proc.pid, f.proc.argv) for f in findings]


def test_an_unreadable_stdin_charges_no_fallback_root(procfs, mounts_path):
    """Why `is True` and not `is not False`. An unprivileged scan cannot read
    another user's fd/0 OR cwd -- one ptrace gate, both files. Reading None
    as "terminal" would invent a walk of a directory this process could not
    even name. This is the hand-run, unprivileged shape."""
    write_proc(procfs, 7201, "ugrep", ["ugrep", "pat"],
               uid=UID_B, ppid=1, state="D", cpu_s=500.0, age_s=6 * 3600)

    procs = scan(procfs)
    assert procs[7201].stdin_tty is None
    assert procs[7201].cwd is None

    assert reaper.classify(procs, read_mounts(mounts_path)) == []


def test_a_closed_stdin_is_not_a_terminal_even_with_a_readable_cwd(
        procfs, mounts_path):
    """The shape that makes `is True` load-bearing rather than decorative.
    A process that simply CLOSED fd 0 has no /proc/<pid>/fd/0 at all --
    ENOENT, not EPERM -- while its cwd reads perfectly. A process with no
    stdin is not at a terminal, so ugrep reads a closed descriptor and walks
    nothing: `is True` charges no root; `is not False` reads None as a
    terminal and manufactures a finding about a walk that is not happening.
    This is the only test in the suite that distinguishes the two spellings
    (ADR-0011)."""
    # `cwd` is read with os.readlink, which returns the link TEXT -- the
    # target need not exist on this machine. One level below the mount,
    # deliberately: with unscoped_depth 2, /scratch/someone/runs would be
    # SCOPED and allowed, and the positive control would pass for the wrong
    # reason.
    on_mount = "/scratch/someone"
    write_proc(procfs, 8101, "ugrep", ["ugrep", "pat"],
               uid=UID_B, ppid=1, state="D", cpu_s=500.0, age_s=6 * 3600,
               cwd=on_mount)
    procs = scan(procfs)
    assert procs[8101].stdin_tty is None
    assert procs[8101].cwd == on_mount, "the cwd must be readable, or this proves nothing"

    assert reaper.classify(procs, read_mounts(mounts_path)) == [], (
        "a process with no stdin is not at a terminal; nothing is walked")

    # The positive control, same cwd, stdin a real terminal: the fallback IS
    # charged and the walk IS reported.
    master, slave = os.openpty()
    try:
        write_proc(procfs, 8102, "ugrep", ["ugrep", "pat"],
                   uid=UID_B, ppid=1, state="D", cpu_s=500.0, age_s=6 * 3600,
                   cwd=on_mount, stdin=os.ttyname(slave))
        findings = reaper.classify(scan(procfs), read_mounts(mounts_path))
    finally:
        os.close(master)
        os.close(slave)

    assert [(f.verdict, f.proc.pid) for f in findings] == [
        ("orphan_traversal", 8102)], [
        (f.verdict, f.proc.pid) for f in findings]


def test_read_proc_tells_rg_whether_stdin_is_readable(procfs, tmp_path):
    """rg searches stdin when it is a pipe or FIFO, a socket or a regular
    file with a stat size above 0 (ADR-0041). The same stat that answers `stdin_tty` answers this. A
    CLOSED fd 0 is a known answer here, not an unknown one: rg with no stdin
    walks the cwd, so it reads False."""
    fifo = str(tmp_path / "fifo")
    os.mkfifo(fifo)
    regular = tmp_path / "file"
    regular.write_text("x\n")
    master, slave = os.openpty()
    try:
        write_proc(procfs, 9001, "rg", ["rg", "pat"], stdin=fifo)
        write_proc(procfs, 9002, "rg", ["rg", "pat"], stdin=str(regular))
        write_proc(procfs, 9003, "rg", ["rg", "pat"], stdin="/dev/null")
        write_proc(procfs, 9004, "rg", ["rg", "pat"], stdin=os.ttyname(slave))
        write_proc(procfs, 9005, "rg", ["rg", "pat"])
        procs = scan(procfs)
    finally:
        os.close(master)
        os.close(slave)

    assert procs[9001].stdin_readable is True, "a FIFO is readable"
    assert procs[9002].stdin_readable is True, "a regular file is readable"
    assert procs[9003].stdin_readable is False, "/dev/null is not"
    assert procs[9004].stdin_readable is False, "a terminal is not"
    assert procs[9005].stdin_readable is False, "a closed fd 0 is not"


def anonymous_inodes():
    """(name, fd) for an epoll, an eventfd and an inotify descriptor: the
    anonymous inodes, of file type 0 and size 0. libc for the last two, since
    os.eventfd is new in Python 3.10 and the suite runs from 3.9."""
    import ctypes
    import select
    libc = ctypes.CDLL(None, use_errno=True)
    epoll = select.epoll()
    fds = [("epoll", os.dup(epoll.fileno())),
           ("eventfd", libc.eventfd(0, 0)),
           ("inotify", libc.inotify_init1(0))]
    epoll.close()
    for name, fd in fds:
        assert fd >= 0, "%s could not be made: errno %d" % (name, ctypes.get_errno())
        assert os.fstat(fd).st_mode & 0o170000 == 0, (
            "precondition: %s should have file type 0" % name)
    return fds


def test_read_proc_reads_an_anonymous_inode_or_an_empty_file_as_unreadable(
        procfs, tmp_path):
    """#295. rg walks the cwd when stdin is an anonymous inode (an epoll,
    eventfd or inotify fd), and the shim reads an empty regular file the same
    way (ADR-0041), so the reaper must too. Each fake fd/0 links to the real
    descriptor in this process's /proc, so os.stat reaches a real anonymous
    inode. A non-empty file is the positive control, and a 1-byte file pins
    the size test at 0 (R4.1). A directory has a stat size above 0 and rg
    walks the cwd from it, so it pins the file-type test beside the size
    test (R4.2)."""
    empty = tmp_path / "empty"
    empty.write_bytes(b"")
    full = tmp_path / "full"
    full.write_bytes(b"x\n")
    one_byte = tmp_path / "one-byte"
    one_byte.write_bytes(b"x")
    directory = tmp_path / "dir"
    directory.mkdir()
    (directory / "a.txt").write_bytes(b"needle\n")
    assert os.stat(str(directory)).st_size > 0, (
        "precondition: this filesystem reports size 0 for a directory")
    anon = anonymous_inodes()
    try:
        for offset, (_name, fd) in enumerate(anon):
            write_proc(procfs, 9020 + offset, "rg", ["rg", "pat"],
                       stdin="/proc/%d/fd/%d" % (os.getpid(), fd))
        write_proc(procfs, 9030, "rg", ["rg", "pat"], stdin=str(empty))
        write_proc(procfs, 9031, "rg", ["rg", "pat"], stdin=str(full))
        write_proc(procfs, 9032, "rg", ["rg", "pat"], stdin=str(one_byte))
        write_proc(procfs, 9033, "rg", ["rg", "pat"], stdin=str(directory))
        procs = scan(procfs)
    finally:
        for _name, fd in anon:
            os.close(fd)
    for offset, (name, _fd) in enumerate(anon):
        assert procs[9020 + offset].stdin_readable is False, "%s is not readable" % name
    assert procs[9030].stdin_readable is False, "an empty regular file is not"
    assert procs[9031].stdin_readable is True, "a non-empty regular file is"
    assert procs[9032].stdin_readable is True, "a 1-byte regular file is"
    assert procs[9033].stdin_readable is False, (
        "a directory is not, though its stat size is above 0: rg walks the cwd")


def test_read_proc_counts_a_socket_on_stdin_as_readable(procfs, tmp_path, monkeypatch):
    """rg searches stdin when it is a socket (ADR-0041). Bound by a relative
    name, because an absolute tmp_path can pass the AF_UNIX path limit."""
    import socket
    monkeypatch.chdir(tmp_path)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.bind("sock")
        write_proc(procfs, 9006, "rg", ["rg", "pat"], stdin=str(tmp_path / "sock"))
        procs = scan(procfs)
    finally:
        sock.close()
    assert procs[9006].stdin_readable is True, "a socket is readable"


def test_rg_reading_a_pipe_is_not_a_traversal(procfs, mounts_path, tmp_path):
    """`tail -f log | rg error` left running in a directory on an expensive
    mount: no path operand, a pipe on stdin, so rg walks nothing. Charging
    the cwd made it a killable finding past the budget. The /dev/null twin
    is the positive control: same argv, same cwd, and rg really walks."""
    fifo = str(tmp_path / "fifo")
    os.mkfifo(fifo)
    on_mount = "/scratch/someone"
    write_proc(procfs, 9101, "rg", ["rg", "--line-buffered", "error"],
               uid=UID_B, ppid=1, state="S", cpu_s=500.0, age_s=6 * 3600,
               cwd=on_mount, stdin=fifo)
    write_proc(procfs, 9102, "rg", ["rg", "--line-buffered", "error"],
               uid=UID_B, ppid=1, state="S", cpu_s=500.0, age_s=6 * 3600,
               cwd=on_mount, stdin="/dev/null")
    write_proc(procfs, 9103, "rg", ["rg", "error"],
               uid=UID_B, ppid=1, state="S", cpu_s=500.0, age_s=6 * 3600,
               cwd=on_mount)

    findings = reaper.classify(scan(procfs), read_mounts(mounts_path))
    assert sorted((f.verdict, f.proc.pid) for f in findings) == [
        ("orphan_traversal", 9102), ("orphan_traversal", 9103)], [
        (f.verdict, f.proc.pid) for f in findings]


def test_du_x_charges_no_root_for_its_exclude_file(procfs, mounts_path):
    """`du -X FILE DIR` past the budget, FILE on the expensive mount and DIR
    cheap: du walks DIR alone, so there is no finding. Reading FILE as a root
    made it one."""
    write_proc(procfs, 9201, "du", ["du", "-X", "/scratch/someone/ex", "/var/tmp"],
               uid=UID_B, ppid=1, state="D", cpu_s=500.0, age_s=6 * 3600,
               cwd="/var/tmp")
    assert reaper.classify(scan(procfs), read_mounts(mounts_path)) == []


# --------------------------------------------------------------------------
# output
# --------------------------------------------------------------------------

def test_json_output_lists_the_records_written(tmp_path, procfs, mounts_path):
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, 4801, "find",
               ["find", "/scratch/x", "-type", "f", "-name", "y"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    args = _report_args(tmp_path, cg, procfs, mounts_path, extra=["--json"])
    out = io.StringIO()
    reaper.run(args, out=out, sleep=lambda _s: None)
    # The ranking table precedes the JSON document; the document starts at
    # the first `[`.
    text = out.getvalue()
    records = json.loads(text[text.index("["):])
    assert [(r["verdict"], r["pid"], r["layer"]) for r in records] == [
        ("orphan_traversal", 4801, "reaper")]


def test_a_quiet_poll_names_what_it_examined(tmp_path, procfs, mounts_path):
    """A quiet poll is evidence of a quiet node only if it says what it
    looked at -- the whole table, not a population narrowed by PSI."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=0.0)
    write_proc(procfs, 5000, "bash", ["/bin/bash", "-l"],
               uid=UID_B, ppid=900, state="S", cpu_s=0.5, age_s=30.0)
    write_proc(procfs, 5001, "vim", ["vim", "notes.txt"],
               uid=UID_B, ppid=5000, state="S", cpu_s=0.5, age_s=30.0)
    args = _report_args(tmp_path, cg, procfs, mounts_path)
    out = io.StringIO()
    assert reaper.run(args, out=out, sleep=lambda _s: None) == reaper.EXIT_QUIET
    assert "2 process(es) across 1 user slice(s), 0 of them stalling" in out.getvalue()
    assert not os.path.exists(str(tmp_path / "audit.jsonl"))


def test_a_standing_blind_poll_does_not_rewrite_the_state_file(
        tmp_path, procfs, mounts_path):
    """The no-user-slice arm saves state only when it wrote a record; a
    standing blind poll writes nothing and leaves the state file untouched.
    save_state() replaces atomically, so a rewrite shows as a new inode."""
    args = _blind_args(tmp_path, procfs, mounts_path)
    assert reaper.run(args, sleep=lambda _s: None) == reaper.EXIT_BLIND
    state_path = tmp_path / "spool" / "reaper-state.json"
    before = os.stat(str(state_path)).st_ino
    assert reaper.run(args, sleep=lambda _s: None) == reaper.EXIT_BLIND
    assert os.stat(str(state_path)).st_ino == before, "a standing blind poll rewrote state"


def test_a_kill_that_lands_fails_the_unit_once_and_a_wedged_one_every_poll(
        tmp_path, procfs, mounts_path):
    """The two sides of the exit contract under --kill. A finding whose
    process dies on TERM is a new actionable finding on its first poll and
    gone on the next; the unit fails once. A process that survives TERM and
    KILL is signalled again on every poll, and every one of those polls
    exits EXIT_KILL_FAILED -- so `systemctl status` cannot read green while
    the trail records signals that changed nothing (never claim a kill that
    did not land, in the exit code too)."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, 4109, "find",
               ["find", "/scratch/h", "-type", "f", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    args = _stalling_kill_args(tmp_path, cg, procfs, mounts_path)

    # Dies on TERM: one actionable poll, then the process is gone.
    rc = reaper.run(args, sleep=lambda _s: None,
                    killer=lambda pid, sig: None, alive=lambda pid: False)
    assert rc == reaper.EXIT_ACTIONABLE, rc
    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert [e["action"] for e in entries] == ["terminated"], entries

    # The same shape, wedged: every poll a real signal, every poll code 3,
    # including polls where the finding is no longer NEW.
    write_proc(procfs, 4110, "find",
               ["find", "/scratch/w", "-type", "f", "-name", "y"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    rcs = []
    for i in range(2):
        write_slice(cg, UID_B, io_full_total=(120.0 + 60.0 * i) * 1e6)
        rcs.append(reaper.run(args, sleep=lambda _s: None,
                              killer=lambda pid, sig: None,
                              alive=lambda pid: pid == 4110))
    assert rcs == [reaper.EXIT_KILL_FAILED] * 2, rcs


def test_a_kill_error_fails_the_unit_on_every_poll(tmp_path, procfs, mounts_path):
    """kill_error is ambiguous about whether the signal landed, which is
    exactly why it cannot be read as success: same code as wedged, every
    poll, and the two are one set in the source so they cannot drift."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, 4111, "find",
               ["find", "/scratch/h", "-type", "f", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    args = _stalling_kill_args(tmp_path, cg, procfs, mounts_path)

    def killer(pid, sig):
        raise RuntimeError("injected: killer wedged")

    rcs = []
    for i in range(2):
        write_slice(cg, UID_B, io_full_total=(60.0 + 60.0 * i) * 1e6)
        rcs.append(reaper.run(args, sleep=lambda _s: None, killer=killer,
                              alive=lambda pid: False))
    assert rcs == [reaper.EXIT_KILL_FAILED] * 2, rcs
    assert reaper.KILL_DID_NOT_LAND == {
        "signalled_but_wedged", "signal_failed", "kill_error"}


def test_a_report_only_unit_cannot_exit_kill_failed(tmp_path, procfs, mounts_path):
    """Nothing is signalled under --report, so the code that means "a real
    signal did not land" is unreachable there: the same wedged process
    exits ACTIONABLE once and QUIET after."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, 4112, "find",
               ["find", "/scratch/h", "-type", "f", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    args = _report_args(tmp_path, cg, procfs, mounts_path)
    rcs = []
    for i in range(2):
        write_slice(cg, UID_B, io_full_total=(60.0 + 60.0 * i) * 1e6)
        rcs.append(reaper.run(args, sleep=lambda _s: None,
                              alive=lambda pid: True))
    assert rcs == [reaper.EXIT_ACTIONABLE, reaper.EXIT_QUIET], rcs


def test_a_signal_that_cannot_be_sent_fails_the_unit_on_every_poll(
        tmp_path, procfs, mounts_path):
    """`signal_failed`: os.kill refused with something other than ESRCH, so
    nothing was delivered and the process is still there. The unit cannot
    read green over a kill it was not allowed to make."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, 4113, "find",
               ["find", "/scratch/h", "-type", "f", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    args = _stalling_kill_args(tmp_path, cg, procfs, mounts_path)

    def killer(pid, sig):
        raise OSError(errno.EPERM, "Operation not permitted")

    rcs = []
    for i in range(2):
        write_slice(cg, UID_B, io_full_total=(60.0 + 60.0 * i) * 1e6)
        rcs.append(reaper.run(args, sleep=lambda _s: None, killer=killer,
                              alive=lambda pid: True))
    assert rcs == [reaper.EXIT_KILL_FAILED] * 2, rcs
    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert {e["action"] for e in entries} == {"signal_failed"}, entries


def test_a_skip_sends_no_signal_and_never_exits_kill_failed(
        tmp_path, procfs, mounts_path):
    """The standing POLICY skip -- a finding over --max-kills -- sends
    nothing, so it is new-actionable once and quiet after, never code 3,
    however wedged the process would have turned out to be."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, 4115, "find",
               ["find", "/scratch/k", "-type", "f", "-name", "y"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    capped = _stalling_kill_args(tmp_path, cg, procfs, mounts_path,
                                 extra=("--max-kills", "0"))
    signalled = []
    rcs = []
    for i in range(2):
        write_slice(cg, UID_B, io_full_total=(60.0 + 60.0 * i) * 1e6)
        rcs.append(reaper.run(capped, sleep=lambda _s: None,
                              killer=lambda pid, sig: signalled.append(sig),
                              alive=lambda pid: True))
    assert rcs == [reaper.EXIT_ACTIONABLE, reaper.EXIT_QUIET], rcs
    assert signalled == []
    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert {e["action"] for e in entries} == {"skipped_kill_cap"}, entries

# --------------------------------------------------------------------------
# the opaque arm needs two consecutive polls in D (ADR-0020)
# --------------------------------------------------------------------------

def _unknown_tool_in_d(procfs, pid=4200, state="D", uptime=1000000.0):
    write_proc(procfs, pid, "python3", ["python3", "sync_tree.py", "/scratch/a"],
               uid=UID_B, ppid=900, state=state, cpu_s=800.0,
               age_s=4 * 86400, uptime=uptime)


def test_one_poll_in_d_is_a_snapshot_not_a_finding(tmp_path, procfs, mounts_path):
    """A weeks-old interpreter caught blocked in stat() at the instant of
    one poll satisfies every other term of the arm -- unknown tool, has a
    command line, not a stream filter, in D, past budget -- and is not a
    walk. One observation leaves no record (ADR-0020)."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    _unknown_tool_in_d(procfs)
    args = _report_args(tmp_path, cg, procfs, mounts_path)
    assert reaper.run(args, sleep=lambda _s: None) == reaper.EXIT_QUIET
    assert not (tmp_path / "audit.jsonl").exists() or \
        _read_audit(str(tmp_path / "audit.jsonl")) == []
    state = json.loads((tmp_path / "spool" / "reaper-state.json").read_text())
    assert state["d_streak"] == {"4200:%d" % scan(procfs)[4200].starttime: 1}, state


def test_two_consecutive_polls_in_d_are_a_finding_that_says_how_long(
        tmp_path, procfs, mounts_path):
    cg = tmp_path / "cg"
    args = _report_args(tmp_path, cg, procfs, mounts_path)
    for io_total in (60.0, 120.0):
        write_slice(cg, UID_B, io_full_total=io_total * 1e6)
        _unknown_tool_in_d(procfs)
        reaper.run(args, sleep=lambda _s: None)
    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert [(e["verdict"], e["pid"], e["d_polls"]) for e in entries] == [
        ("opaque_traversal", 4200, 2)], entries


def test_a_poll_out_of_d_resets_the_streak(tmp_path, procfs, mounts_path):
    """D, S, D is two snapshots, not persistence: a blocked stat() that
    cleared and blocked again. A streak, not a total, so no record."""
    cg = tmp_path / "cg"
    args = _report_args(tmp_path, cg, procfs, mounts_path)
    for io_total, state in ((60.0, "D"), (120.0, "S"), (180.0, "D")):
        write_slice(cg, UID_B, io_full_total=io_total * 1e6)
        _unknown_tool_in_d(procfs, state=state)
        reaper.run(args, sleep=lambda _s: None)
    assert not (tmp_path / "audit.jsonl").exists() or \
        _read_audit(str(tmp_path / "audit.jsonl")) == []
    state = json.loads((tmp_path / "spool" / "reaper-state.json").read_text())
    assert list(state["d_streak"].values()) == [1], state


def test_the_streak_is_dropped_when_the_process_is_gone(tmp_path, procfs, mounts_path):
    """The state file must not grow a key per process that ever blocked."""
    cg = tmp_path / "cg"
    args = _report_args(tmp_path, cg, procfs, mounts_path)
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    _unknown_tool_in_d(procfs)
    reaper.run(args, sleep=lambda _s: None)
    shutil.rmtree(str(procfs / "4200"))
    # Something else has to be alive, or the poll is blind and saves no streak.
    write_proc(procfs, 4300, "bash", ["bash", "run.sh"], uid=UID_B, ppid=900,
               state="S", cpu_s=1.0, age_s=100)
    write_slice(cg, UID_B, io_full_total=120.0 * 1e6)
    reaper.run(args, sleep=lambda _s: None)
    state = json.loads((tmp_path / "spool" / "reaper-state.json").read_text())
    assert state["d_streak"] == {}, state


def test_the_known_tool_arms_do_not_wait_for_a_streak(tmp_path, procfs, mounts_path):
    """A `find` on an expensive root past budget is a walk however it is
    caught: the persistence requirement is the opaque arm's alone."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, 4106, "find",
               ["find", "/scratch/e", "-type", "f", "-name", "x"],
               uid=UID_B, ppid=500, state="D", cpu_s=73657.0, age_s=4 * 86400)
    args = _report_args(tmp_path, cg, procfs, mounts_path)
    assert reaper.run(args, sleep=lambda _s: None) == reaper.EXIT_ACTIONABLE
    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert [e["verdict"] for e in entries] == ["runaway_traversal"], entries
    assert "d_polls" not in entries[0], entries


def test_classify_alone_names_no_opaque_traversal_without_a_streak(procfs, mounts_path):
    """The default is the honest one: a caller that classifies one snapshot
    and passes no streak gets no opaque_traversal finding, rather than one
    that pretends the snapshot was persistence."""
    _unknown_tool_in_d(procfs)
    findings = reaper.classify(scan(procfs), read_mounts(mounts_path))
    assert findings == [], [(f.verdict, f.proc.pid) for f in findings]


@pytest.mark.parametrize("other", ["S", "R", "T", "Z"])
def test_any_state_but_d_resets_the_streak(tmp_path, procfs, mounts_path, other):
    """"Any other state drops the key" means any: sleeping, running, stopped
    or a zombie between two D observations is not persistence."""
    cg = tmp_path / "cg"
    args = _report_args(tmp_path, cg, procfs, mounts_path)
    for io_total, state in ((60.0, "D"), (120.0, other), (180.0, "D")):
        write_slice(cg, UID_B, io_full_total=io_total * 1e6)
        _unknown_tool_in_d(procfs, state=state)
        reaper.run(args, sleep=lambda _s: None)
    assert not (tmp_path / "audit.jsonl").exists() or \
        _read_audit(str(tmp_path / "audit.jsonl")) == [], other
    state = json.loads((tmp_path / "spool" / "reaper-state.json").read_text())
    assert list(state["d_streak"].values()) == [1], (other, state)


def test_a_blind_poll_neither_extends_nor_resets_the_streak(
        tmp_path, procfs, mounts_path):
    """A poll that saw no user slice saw nothing, and nothing is not evidence
    that the process cleared (ADR-0020): D, blind, D is two observations in
    D with no contrary one between, so the second names it."""
    cg = tmp_path / "cg"
    seeing = _report_args(tmp_path, cg, procfs, mounts_path)
    blind = _blind_args(tmp_path, procfs, mounts_path)

    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    _unknown_tool_in_d(procfs)
    assert reaper.run(seeing, sleep=lambda _s: None) == reaper.EXIT_QUIET
    assert reaper.run(blind, sleep=lambda _s: None) == reaper.EXIT_BLIND
    state = json.loads((tmp_path / "spool" / "reaper-state.json").read_text())
    assert list(state["d_streak"].values()) == [1], state

    write_slice(cg, UID_B, io_full_total=120.0 * 1e6)
    assert reaper.run(seeing, sleep=lambda _s: None) == reaper.EXIT_QUIET
    entries = [e for e in _read_audit(str(tmp_path / "audit.jsonl"))
               if e["action"] != "blind"]
    assert [(e["verdict"], e["d_polls"]) for e in entries] == [("opaque_traversal", 2)], entries


def test_a_state_file_from_before_the_streak_is_read_as_no_streak(
        tmp_path, procfs, mounts_path):
    """An upgrade in place: the previous build's state file has no
    `d_streak` key. The first poll counts from one, as after a reset
    (ADR-0020), and the second names the process."""
    cg = tmp_path / "cg"
    args = _report_args(tmp_path, cg, procfs, mounts_path)
    state_path = tmp_path / "spool" / "reaper-state.json"
    state_path.parent.mkdir(parents=True, exist_ok=True)
    state_path.write_text(json.dumps({"latched": [], "logged_actions": {}}))
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    _unknown_tool_in_d(procfs)
    assert reaper.run(args, sleep=lambda _s: None) == reaper.EXIT_QUIET
    assert not (tmp_path / "audit.jsonl").exists() or \
        _read_audit(str(tmp_path / "audit.jsonl")) == []
    write_slice(cg, UID_B, io_full_total=120.0 * 1e6)
    reaper.run(args, sleep=lambda _s: None)
    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    assert [(e["verdict"], e["d_polls"]) for e in entries] == [("opaque_traversal", 2)], entries


# --------------------------------------------------------------------------
# the spool is checked before anything is written into it (ADR-0025)
# --------------------------------------------------------------------------

def _one_finding(tmp_path, procfs, pid=4201):
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, pid, "find",
               ["find", "/scratch/z", "-type", "f", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=73657.0, age_s=4 * 86400)
    return cg


def _spool_args(spool, cg, procfs, mounts_path, extra=()):
    """--spool alone, no --audit: every file the reaper writes is IN the
    spool, so the spool check governs all of them."""
    return reaper.build_parser().parse_args([
        "--spool", str(spool), "--cgroup-root", str(cg),
        "--proc-root", str(procfs), "--mounts", mounts_path,
        "--min-interval", "0", "--settle", "0"] + list(extra))


def test_a_spool_that_fails_the_check_scans_prints_and_writes_nothing(
        tmp_path, procfs, mounts_path):
    """Group-writable: its entries can be replaced with links, so nothing is
    written through it -- and the poll is not wasted either. Findings reach
    stdout (the journal), no file appears, and the exit fails the unit.
    Mutation: delete the mode test in open_spool() and the trail is written."""
    cg = _one_finding(tmp_path, procfs)
    spool = tmp_path / "spool"
    spool.mkdir()
    spool.chmod(0o775)
    out, err = io.StringIO(), io.StringIO()
    rc = reaper.run(_spool_args(spool, cg, procfs, mounts_path), out=out,
                    err=err, sleep=lambda _s: None)
    assert rc == reaper.EXIT_UNRECORDED, err.getvalue()
    assert "find /scratch/z" in out.getvalue(), out.getvalue()
    assert os.listdir(str(spool)) == [], "wrote into an unfit spool"
    assert "writable by group or other" in err.getvalue(), err.getvalue()


def test_an_unfit_spool_sends_no_signal(tmp_path, procfs, mounts_path):
    """A kill with no record is what the trail exists to prevent. Mutation:
    drop `not unrecorded` from the kill arm and the killer is called."""
    cg = _one_finding(tmp_path, procfs)
    spool = tmp_path / "spool"
    spool.mkdir()
    spool.chmod(0o777)
    sent = []
    rc = reaper.run(_spool_args(spool, cg, procfs, mounts_path,
                                extra=("--kill",)),
                    out=io.StringIO(), err=io.StringIO(), sleep=lambda _s: None,
                    killer=lambda pid, sig: sent.append((pid, sig)),
                    alive=lambda pid: False)
    assert rc == reaper.EXIT_UNRECORDED
    assert sent == []


def test_a_hand_run_spool_is_created_unwritable_by_group_whatever_the_umask(
        tmp_path, procfs, mounts_path):
    """The hand run's `/var/tmp` spool must pass the check it is about to be
    held to: created 0755, which a umask can only narrow."""
    cg = _one_finding(tmp_path, procfs)
    spool = tmp_path / "fresh" / "spool"
    before = os.umask(0o002)
    try:
        rc = reaper.run(_spool_args(spool, cg, procfs, mounts_path),
                        out=io.StringIO(), err=io.StringIO(), sleep=lambda _s: None)
    finally:
        os.umask(before)
    assert rc != reaper.EXIT_UNRECORDED
    assert not os.stat(str(spool)).st_mode & 0o022
    assert os.path.exists(str(spool / "reaper-audit.jsonl"))


def _sentinel(tmp_path):
    sentinel = tmp_path / "sentinel"
    sentinel.write_text("not the walk-blocker's\n")
    sentinel.chmod(0o600)
    return sentinel


def _sentinel_state(sentinel):
    return (sentinel.read_bytes(), os.lstat(str(sentinel)).st_mode)


def test_the_reaper_writes_no_link_planted_in_a_swapped_spool(
        tmp_path, procfs, mounts_path):
    """The attack: the spool renamed aside and a directory put in its place
    whose trail, state and temp names are links at a sentinel. The directory
    is the caller's own, so it passes the spool check; what must hold is that
    no write follows a link. Mutation: go back to `open(path, "a")` and
    `os.chmod(path, ...)` in append_audit() and the sentinel changes."""
    cg = _one_finding(tmp_path, procfs)
    spool = tmp_path / "spool"
    spool.mkdir()
    reaper.save_state(str(spool / "reaper-state.json"), {})
    spool.rename(str(tmp_path / "spool.aside"))
    spool.mkdir()
    sentinel = _sentinel(tmp_path)
    for name in ("reaper-audit.jsonl", "reaper-audit.jsonl.1",
                 "reaper-state.json", "reaper-state.json.tmp"):
        os.symlink(str(sentinel), str(spool / name))
    before = _sentinel_state(sentinel)
    out = io.StringIO()
    rc = reaper.run(_spool_args(spool, cg, procfs, mounts_path), out=out,
                    err=io.StringIO(), sleep=lambda _s: None)
    assert _sentinel_state(sentinel) == before
    assert rc == reaper.EXIT_UNRECORDED
    assert "find /scratch/z" in out.getvalue()


def test_a_spool_that_is_a_link_to_a_directory_is_not_written_through(
        tmp_path, procfs, mounts_path):
    cg = _one_finding(tmp_path, procfs)
    target = tmp_path / "elsewhere"
    target.mkdir()
    target.chmod(0o755)
    spool = tmp_path / "spool"
    os.symlink(str(target), str(spool))
    rc = reaper.run(_spool_args(spool, cg, procfs, mounts_path),
                    out=io.StringIO(), err=io.StringIO(), sleep=lambda _s: None)
    assert rc == reaper.EXIT_UNRECORDED
    assert os.listdir(str(target)) == []
    assert os.stat(str(target)).st_mode & 0o7777 == 0o755


def test_a_trail_file_owned_by_someone_else_is_not_appended_to(
        tmp_path, monkeypatch):
    """The fstat after the no-follow open: a regular file at the trail's
    name that this process does not own is refused, not appended to. A test
    cannot chown a file to another uid, so the directory check is bypassed
    and the euid moved, which leaves the FILE check as the only thing that
    can refuse. Mutation: drop the fstat and the record is appended."""
    spool = tmp_path / "spool"
    spool.mkdir()
    trail = spool / "reaper-audit.jsonl"
    trail.write_text("")
    monkeypatch.setattr(reaper, "_ensure_spool",
                        lambda d: os.open(d, os.O_RDONLY | os.O_DIRECTORY))
    real = os.geteuid
    monkeypatch.setattr(reaper.os, "geteuid", lambda: real() + 1)
    with pytest.raises(reaper.SpoolUnfit) as exc:
        reaper.append_audit(str(trail), [{"a": 1}])
    monkeypatch.undo()
    assert "not a regular file owned by this process" in str(exc.value)
    assert trail.read_text() == ""


# --- the spool marker (ADR-0025) ------------------------------------------
#
# The marker is asked for when the reaper runs as root. The suite is not
# root, so `_needs_marker` is driven the way deploy.py's `_is_root` is: a
# function the test replaces, never an environment variable.

def _marked(spool):
    spool.mkdir(exist_ok=True)
    marker = spool / reaper.SPOOL_MARKER
    marker.write_text("walk-blocker spool\n")
    marker.chmod(0o640)
    return spool


def test_a_root_run_writes_into_a_marked_spool(tmp_path, procfs, mounts_path,
                                               monkeypatch):
    monkeypatch.setattr(reaper, "_needs_marker", lambda: True)
    cg = _one_finding(tmp_path, procfs)
    spool = _marked(tmp_path / "spool")
    rc = reaper.run(_spool_args(spool, cg, procfs, mounts_path),
                    out=io.StringIO(), err=io.StringIO(), sleep=lambda _s: None)
    assert rc != reaper.EXIT_UNRECORDED
    assert (spool / "reaper-audit.jsonl").exists()


def test_a_root_owned_sibling_renamed_into_the_spools_name_is_not_written(
        tmp_path, procfs, mounts_path, monkeypatch):
    """The rename ADR-0025 closes, against the reaper: the real spool moved
    aside, another directory of root's renamed into its name. It is a
    directory this process owns and nobody else can write, so only the
    marker tells it apart. Nothing is written into it, its mode, group and
    contents are unchanged, the findings still reach stdout, and the exit
    is 4. Mutation: skip `_marker_missing()` in open_spool() and the trail
    lands in the sibling."""
    monkeypatch.setattr(reaper, "_needs_marker", lambda: True)
    cg = _one_finding(tmp_path, procfs)
    spool = _marked(tmp_path / "spool")
    spool.rename(str(tmp_path / "spool.aside"))
    sibling = tmp_path / "sibling"
    sibling.mkdir()
    (sibling / "somebody-elses.log").write_text("theirs\n")
    sibling.chmod(0o700)
    sibling.rename(str(spool))
    before = (os.stat(str(spool)).st_mode, os.stat(str(spool)).st_gid,
              sorted(os.listdir(str(spool))))
    out, err = io.StringIO(), io.StringIO()
    rc = reaper.run(_spool_args(spool, cg, procfs, mounts_path), out=out,
                    err=err, sleep=lambda _s: None)
    assert rc == reaper.EXIT_UNRECORDED
    assert (os.stat(str(spool)).st_mode, os.stat(str(spool)).st_gid,
            sorted(os.listdir(str(spool)))) == before
    assert (spool / "somebody-elses.log").read_text() == "theirs\n"
    assert "spool marker" in err.getvalue(), err.getvalue()
    assert "find /scratch/z" in out.getvalue()
    assert sorted(os.listdir(str(tmp_path / "spool.aside"))) == [reaper.SPOOL_MARKER], (
        "nothing is written to the real spool either: its name is elsewhere")


def test_a_marker_that_is_a_link_does_not_mark_the_spool(tmp_path, monkeypatch):
    monkeypatch.setattr(reaper, "_needs_marker", lambda: True)
    spool = tmp_path / "spool"
    spool.mkdir()
    target = tmp_path / "elsewhere"
    target.write_text("x")
    os.symlink(str(target), str(spool / reaper.SPOOL_MARKER))
    with pytest.raises(reaper.SpoolUnfit):
        os.close(reaper.open_spool(str(spool)))


def test_a_root_run_does_not_create_a_missing_spool(tmp_path, procfs,
                                                    mounts_path, monkeypatch):
    """Root's spool is deploy.py's to create and mark; an unmarked one the
    reaper made would only refuse its own writes."""
    monkeypatch.setattr(reaper, "_needs_marker", lambda: True)
    cg = _one_finding(tmp_path, procfs)
    spool = tmp_path / "gone"
    rc = reaper.run(_spool_args(spool, cg, procfs, mounts_path),
                    out=io.StringIO(), err=io.StringIO(), sleep=lambda _s: None)
    assert rc == reaper.EXIT_UNRECORDED
    assert not spool.exists()


# --------------------------------------------------------------------------
# a mount table that is not UTF-8 (issue #163)
# --------------------------------------------------------------------------

def _poll_locales():
    """The C locale, and a UTF-8 one when this machine has one."""
    names = ["C"]
    try:
        listed = subprocess.run(["locale", "-a"], capture_output=True,
                                text=True, errors="replace").stdout.split()
    except OSError:
        listed = []
    names += [name for name in listed
              if name.lower().endswith((".utf8", ".utf-8"))][:1]
    return names


@pytest.mark.parametrize("output", ("text", "json"))
@pytest.mark.parametrize("locale", _poll_locales())
def test_a_non_utf8_mount_table_is_an_ordinary_poll(tmp_path, procfs, locale,
                                                    output):
    """Issue #163. One byte that is not UTF-8 in a mount source raised in
    read_mounts(), and main() has no handler, so every poll ended in a
    traceback with no finding, no blind record and no audit line. Run the
    stamped payload the way the unit does, a separate interpreter under the
    node's locale, over a table with a byte in a source and a byte in a mount
    point: the poll exits as a poll that found something, names both walks,
    and every record it writes parses as JSON, the mount point carried as the
    surrogate os.fsdecode() gives it."""
    mounts = tmp_path / "mounts"
    mounts.write_bytes(b"/dev/sda1 / ext4 rw,relatime 0 0\n"
                       b"\377h:/e /mnt/b xfs rw 0 0\n"
                       b"fast /mnt/\377c wekafs rw 0 0\n")
    cg = tmp_path / "cg"
    write_slice(cg, UID_A, io_full_total=0.0)
    # Remote by its source alone: xfs is not a listed type.
    write_proc(procfs, 4106, "find", ["find", "/mnt/b", "-name", "x"],
               ppid=500, state="D", cpu_s=600.0, age_s=4 * 86400)
    # The byte mount point, reached through a cwd: os.readlink() decodes the
    # link as read_mounts() decodes the table, so the two compare equal.
    write_proc(procfs, 4107, "find", ["find", ".", "-name", "x"],
               ppid=500, state="D", cpu_s=600.0, age_s=4 * 86400,
               cwd="/mnt/\udcffc")
    audit = tmp_path / "audit.jsonl"
    command = [sys.executable, reaper.__file__,
               "--spool", str(tmp_path / "spool"), "--audit", str(audit),
               "--cgroup-root", str(cg), "--proc-root", str(procfs),
               "--mounts", str(mounts), "--min-interval", "0",
               "--settle", "0"]
    if output == "json":
        command.append("--json")
    environ = {k: v for k, v in os.environ.items()
               if not k.startswith(("LC_", "PYTHON")) and k != "LANG"}
    environ["LC_ALL"] = locale
    result = subprocess.run(command, capture_output=True, env=environ,
                            timeout=60)
    stderr = result.stderr.decode("utf-8", "replace")
    assert "Traceback" not in stderr, stderr
    assert result.returncode == reaper.EXIT_ACTIONABLE, (result.returncode,
                                                         stderr)
    entries = _read_audit(str(audit))
    assert sorted((e["pid"], e["verdict"], e["mount"]) for e in entries) == [
        (4106, "runaway_traversal", "/mnt/b"),
        (4107, "runaway_traversal", "/mnt/\udcffc")], entries
    if output == "json":
        # The PSI table is printed first; the record list follows it.
        listing = result.stdout[result.stdout.index(b"\n[") + 1:]
        assert sorted(e["pid"] for e in json.loads(listing)) == [4106, 4107]
    else:
        assert b"pid=4106" in result.stdout and b"pid=4107" in result.stdout


def _run_poll(tmp_path, procfs, cg, mounts, locale, output):
    """One poll of the stamped payload in its own interpreter, as the unit
    runs it, under `locale`. (result, audit entries, --json listing or
    None)."""
    audit = tmp_path / "audit.jsonl"
    command = [sys.executable, reaper.__file__,
               "--spool", str(tmp_path / "spool"), "--audit", str(audit),
               "--cgroup-root", str(cg), "--proc-root", str(procfs),
               "--mounts", str(mounts), "--min-interval", "0",
               "--settle", "0"]
    if output == "json":
        command.append("--json")
    environ = {k: v for k, v in os.environ.items()
               if not k.startswith(("LC_", "PYTHON")) and k != "LANG"}
    environ["LC_ALL"] = locale
    result = subprocess.run(command, capture_output=True, env=environ,
                            timeout=60)
    stderr = result.stderr.decode("utf-8", "replace")
    assert "Traceback" not in stderr, stderr
    listing = None
    if output == "json":
        # The PSI table is printed first; the record list follows it.
        listing = json.loads(result.stdout[result.stdout.index(b"\n[") + 1:])
    entries = _read_audit(str(audit)) if audit.exists() else []
    return result, entries, listing


@pytest.mark.parametrize("output", ("text", "json"))
@pytest.mark.parametrize("locale", _poll_locales())
def test_non_utf8_comm_and_cgroup_are_an_ordinary_poll(tmp_path, procfs,
                                                       locale, output):
    """Issue #170. comm is whatever a process last named itself, and the
    kernel writes it into stat and status unescaped; a cgroup name is chosen
    by whoever creates it. A strict decode of either raised outside the
    OSError the reader catches and ended the poll. Both are now decoded as
    the mount table is: the poll completes, both processes are still
    classified, the comm keeps the last-')' rule, the uid still comes from
    status, and every record parses."""
    mounts = tmp_path / "mounts"
    mounts.write_text(BASE_MOUNTS)
    cg = tmp_path / "cg"
    write_slice(cg, UID_A, io_full_total=0.0)
    named = write_proc(procfs, 4108, "x", ["find", "/scratch/e", "-name", "x"],
                       uid=UID_B, ppid=500, state="D", cpu_s=600.0,
                       age_s=4 * 86400)
    stat = (named / "stat").read_bytes()
    (named / "stat").write_bytes(stat.replace(b"(x)", b"(x\377) y)", 1))
    (named / "status").write_bytes(
        b"Name:\tx\377) y\nUid:\t%d\t%d\t%d\t%d\n" % ((UID_B,) * 4))
    grouped = write_proc(procfs, 4109, "find",
                         ["find", "/scratch/e", "-name", "x"],
                         ppid=500, state="D", cpu_s=600.0, age_s=4 * 86400)
    (grouped / "cgroup").write_bytes(
        b"0::/user.slice/user-%d.slice/s\377.scope\n" % UID_A)

    result, entries, listing = _run_poll(tmp_path, procfs, cg, mounts,
                                         locale, output)
    assert result.returncode == reaper.EXIT_ACTIONABLE, result.stderr
    rows = {e["pid"]: e for e in entries}
    assert sorted(rows) == [4108, 4109], entries
    assert rows[4108]["verdict"] == rows[4109]["verdict"] == "runaway_traversal"
    assert rows[4108]["comm"] == "x\udcff) y"
    assert rows[4108]["uid"] == UID_B
    assert rows[4109]["leaf_cgroup"] == "s\udcff.scope"
    if listing is not None:
        assert sorted(e["pid"] for e in listing) == [4108, 4109]
    else:
        assert b"pid=4108" in result.stdout and b"pid=4109" in result.stdout


@pytest.mark.parametrize("tail", (b" ", b"\x0b", b"\xc2\x85", b"\xc2\xa0",
                                  b"\x85", b"\xa0"))
def test_a_cgroup_name_keeps_its_trailing_bytes(procfs, tail):
    """Issue #170, from PR #174's review. Only the line's newline is dropped
    from the leaf cgroup: a name may end in a space, \\v, NEL or NBSP, and
    str.strip() took those off, which ones depending on the locale's fsdecode
    codec. The leaf is read as the kernel wrote it."""
    base = write_proc(procfs, 4110, "find", ["find", "/scratch/e"])
    (base / "cgroup").write_bytes(b"0::/user.slice/s.scope" + tail + b"\n")
    proc = reaper.read_proc(4110, 1000000.0, str(procfs))
    assert proc.leaf_cgroup == "s.scope" + os.fsdecode(tail)


@pytest.mark.parametrize("output", ("text", "json"))
@pytest.mark.parametrize("locale", _poll_locales())
def test_a_non_utf8_argv_root_matches_its_mount(tmp_path, procfs, shim_env,
                                                locale, output):
    """Issue #171. cmdline was decoded with "replace", the mount table with
    os.fsdecode(), so `find /mnt/\\377c` named `/mnt/\\ufffdc`, no expensive
    mount matched it, and Layer 2 called a walk the shim refuses no
    traversal at all. Both now decode alike: the reaper names the walk and
    its mount, the shim refuses the same call, and the record and the
    listing that carry the surrogate are written without raising."""
    mounts = tmp_path / "mounts"
    mounts.write_bytes(b"/dev/sda1 / ext4 rw,relatime 0 0\n"
                       b"fast /mnt/\377c wekafs rw 0 0\n")
    cg = tmp_path / "cg"
    write_slice(cg, UID_A, io_full_total=0.0)
    base = write_proc(procfs, 4110, "find", ["find"], ppid=500, state="D",
                      cpu_s=600.0, age_s=4 * 86400)
    (base / "cmdline").write_bytes(b"find\0/mnt/\377c\0-name\0x\0")

    result, entries, listing = _run_poll(tmp_path, procfs, cg, mounts,
                                         locale, output)
    assert result.returncode == reaper.EXIT_ACTIONABLE, result.stderr
    assert [(e["pid"], e["verdict"], e["root"], e["mount"], e["cmdline"])
            for e in entries] == [
        (4110, "runaway_traversal", "/mnt/\udcffc", "/mnt/\udcffc",
         "find /mnt/\udcffc -name x")], entries
    if listing is not None:
        assert [e["root"] for e in listing] == ["/mnt/\udcffc"]
    else:
        # main() sets errors="replace": the byte prints as `?`, it does not
        # raise.
        assert b"pid=4110" in result.stdout
        assert b"find /mnt/?c -name x" in result.stdout, result.stdout

    shim = run_shim(shim_env, ["find", "/mnt/\udcffc", "-name", "x"],
                    env={"WALK_BLOCKER_MOUNTS": str(mounts), "LC_ALL": locale})
    assert shim.returncode == R.EXIT_REFUSED, shim.stderr


# --------------------------------------------------------------------------
# ADR-0040: a scoped root is still a finding once the walk is past budget
# --------------------------------------------------------------------------

# Two components below /scratch: scoped work to the shim at unscoped_depth 2.
SCOPED_ROOT = "/scratch/someone/runs"


def test_the_fixture_root_is_scoped_work_to_the_shim(mounts_path):
    """The premise of every test below: Layer 1 allows this root, so a
    finding about it is Layer 2's alone."""
    mounts = read_mounts(mounts_path)
    assert R.judge_root(SCOPED_ROOT, mounts, POLICY) is None
    assert R.check(["grep", "-rIn", "pat", SCOPED_ROOT], "/", mounts,
                   POLICY) is None


def test_a_scoped_walk_past_budget_with_a_parent_is_a_runaway(
        procfs, mounts_path):
    write_proc(procfs, 500, "bash", ["bash", "-c", "grep ..."], uid=UID_B,
               ppid=1, state="S")
    write_proc(procfs, 4130, "grep", ["grep", "-rlI", "pat", SCOPED_ROOT],
               uid=UID_B, ppid=500, state="D", cpu_s=3600.0,
               age_s=9 * 3600)
    findings = reaper.classify(scan(procfs), read_mounts(mounts_path))
    assert [f.verdict for f in findings] == ["runaway_traversal"]
    detail = findings[0].detail
    assert detail["reason"] == "in_scoped_subtree"
    assert (detail["root"], detail["mount"]) == (SCOPED_ROOT, "/scratch")
    assert "runaway_traversal" not in reaper.NEVER_KILL


def test_the_kill_cap_signals_a_mount_root_walk_ahead_of_scoped_ones(
        tmp_path, procfs, mounts_path):
    """#286: more scoped walks past budget than --max-kills, and one walk
    of the whole mount at a higher pid. In pid order the scoped walks spent
    the cap and the root walk ran a poll longer; by cost it is signaled
    first, and pid order still decides among the scoped ones."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    for pid in (4140, 4141, 4142):
        write_proc(procfs, pid, "find",
                   ["find", "%s/%d" % (SCOPED_ROOT, pid), "-name", "x"],
                   uid=UID_B, ppid=1, state="D", cpu_s=3600.0,
                   age_s=9 * 3600)
    write_proc(procfs, 4150, "find", ["find", "/scratch", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=3600.0, age_s=9 * 3600)
    args = _stalling_kill_args(tmp_path, cg, procfs, mounts_path,
                               extra=["--max-kills", "2"])

    killed = []
    reaper.run(args, sleep=lambda _s: None,
               killer=lambda pid, sig: killed.append(pid),
               alive=lambda pid: False)

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    action = {e["pid"]: e["action"] for e in entries}
    assert action[4150] != "skipped_kill_cap", entries
    assert [action[p] == "skipped_kill_cap" for p in (4140, 4141, 4142)] \
        == [False, True, True], entries
    assert sorted(set(killed)) == [4140, 4150], killed
    assert killed[0] == 4150, killed


def test_the_kill_cap_signals_a_fanout_group_ahead_of_scoped_walks(
        tmp_path, procfs, mounts_path):
    """ADR-0034: a fanout group is not a scoped-only finding, so it sorts
    ahead of scoped walks past budget even though the classifier lists it
    after them."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, 500, "bash", ["-bash"], uid=UID_B, ppid=1, state="S")
    for pid in (4140, 4141, 4142):
        write_proc(procfs, pid, "find",
                   ["find", "%s/%d" % (SCOPED_ROOT, pid), "-name", "x"],
                   uid=UID_B, ppid=1, state="D", cpu_s=3600.0,
                   age_s=9 * 3600)
    for i in range(16):
        write_proc(procfs, 4200 + i, "find",
                   ["find", "/scratch/shard%d" % i, "-maxdepth", "2",
                    "-name", "x"],
                   uid=UID_B, ppid=500, state="D", cpu_s=5.0, age_s=120)
    findings = reaper.classify(scan(procfs), read_mounts(mounts_path))
    assert [f.verdict for f in findings] == \
        ["orphan_traversal"] * 3 + ["fanout_traversal"]
    args = _stalling_kill_args(tmp_path, cg, procfs, mounts_path,
                               extra=["--max-kills", "1"])

    killed = []
    reaper.run(args, sleep=lambda _s: None,
               killer=lambda pid, sig: killed.append(pid),
               alive=lambda pid: False)

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    action = {e["pid"]: e["action"] for e in entries}
    assert killed == [4200], killed
    assert action[4200] == "terminated", entries
    for pid in (4140, 4141, 4142):
        assert action[pid] == "skipped_kill_cap", entries


def test_an_unresolved_root_does_not_lift_a_scoped_walk_out_of_the_scoped_group(
        tmp_path, procfs, mounts_path):
    """ADR-0034: a walk whose resolved roots are all scoped stays in the
    scoped group when it also has a root that cannot be resolved, so the
    mount-root walk still takes the cap first."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, 4140, "find",
               ["find", "%s/4140" % SCOPED_ROOT, "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=3600.0, age_s=9 * 3600)
    write_proc(procfs, 4150, "grep",
               ["grep", "-rIn", "pat", "relative_dir",
                SCOPED_ROOT + "/4150"],
               uid=UID_B, ppid=1, state="D", cpu_s=3600.0, age_s=9 * 3600)
    write_proc(procfs, 4160, "find", ["find", "/scratch", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=3600.0, age_s=9 * 3600)
    findings = reaper.classify(scan(procfs), read_mounts(mounts_path))
    unresolved = [f for f in findings if f.proc.pid == 4150]
    assert len(unresolved) == 1, findings
    assert unresolved[0].detail["reason"] == "in_scoped_subtree"
    assert unresolved[0].detail["root_unresolved"] is True
    args = _stalling_kill_args(tmp_path, cg, procfs, mounts_path,
                               extra=["--max-kills", "2"])

    killed = []
    reaper.run(args, sleep=lambda _s: None,
               killer=lambda pid, sig: killed.append(pid),
               alive=lambda pid: False)

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    action = {e["pid"]: e["action"] for e in entries}
    assert killed[0] == 4160, killed
    assert sorted(set(killed)) == [4140, 4160], killed
    assert action[4150] == "skipped_kill_cap", entries


def test_the_kill_cap_orders_the_not_scoped_group_by_classifier_order(
        tmp_path, procfs, mounts_path):
    """ADR-0034: within the not-scoped-only group findings keep the
    classifier's order (per-process findings by pid, then fanout groups),
    and an unresolved root does not count against a finding."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, 4130, "find",
               ["find", "%s/4130" % SCOPED_ROOT, "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=3600.0, age_s=9 * 3600)
    write_proc(procfs, 4140, "find", ["find", "/scratch/a", "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=3600.0, age_s=9 * 3600)
    write_proc(procfs, 4150, "grep",
               ["grep", "-rIn", "pat", "relative_dir", "/scratch/b"],
               uid=UID_B, ppid=1, state="D", cpu_s=3600.0, age_s=9 * 3600)
    write_proc(procfs, 500, "bash", ["-bash"], uid=UID_B, ppid=1, state="S")
    for i in range(16):
        write_proc(procfs, 4200 + i, "find",
                   ["find", "/scratch/shard%d" % i, "-maxdepth", "2",
                    "-name", "x"],
                   uid=UID_B, ppid=500, state="D", cpu_s=5.0, age_s=120)
    findings = reaper.classify(scan(procfs), read_mounts(mounts_path))
    assert [f.proc.pid for f in findings[:3]] == [4130, 4140, 4150], findings
    assert findings[-1].verdict == "fanout_traversal", findings
    detail = findings[2].detail
    assert detail["root_unresolved"] is True, detail
    assert detail["reason"] != "in_scoped_subtree", detail
    args = _stalling_kill_args(tmp_path, cg, procfs, mounts_path,
                               extra=["--max-kills", "3"])

    killed = []
    reaper.run(args, sleep=lambda _s: None,
               killer=lambda pid, sig: killed.append(pid),
               alive=lambda pid: False)

    entries = _read_audit(str(tmp_path / "audit.jsonl"))
    action = {e["pid"]: e["action"] for e in entries}
    assert killed == [4140, 4150, 4200], killed
    assert action[4130] == "skipped_kill_cap", entries


# --------------------------------------------------------------------------
# rclone (ADR-0042)
# --------------------------------------------------------------------------

def test_a_hung_rclone_check_past_budget_is_a_runaway(procfs, mounts_path):
    """The shape that motivated the profile: a list-driven `rclone check`
    of a scoped subtree against a remote, sleeping on the network for days
    under a shell whose own parent is gone. It walks no tree (`--files-from
    --no-traverse`), and is charged anyway: a transfer that outlives the
    budget on an expensive mount belongs in a batch job."""
    write_proc(procfs, 500, "bash", ["bash", "-c", "rclone check ..."],
               uid=UID_B, ppid=1, state="S")
    write_proc(procfs, 4140, "rclone",
               ["/opt/tools/rclone", "check", "bk:set/v2", SCOPED_ROOT,
                "--files-from", "/var/tmp/sample.txt", "--size-only",
                "--no-traverse", "--checkers", "8"],
               uid=UID_B, ppid=500, state="S", cpu_s=4700.0,
               age_s=40 * 86400)
    findings = reaper.classify(scan(procfs), read_mounts(mounts_path))
    assert [f.verdict for f in findings] == ["runaway_traversal"]
    assert findings[0].proc.pid == 4140
    detail = findings[0].detail
    assert detail["reason"] == "in_scoped_subtree"
    assert (detail["root"], detail["mount"]) == (SCOPED_ROOT, "/scratch")


def test_rclone_with_only_remotes_is_not_a_finding(procfs, mounts_path):
    """A remote-to-remote copy lists nothing on this node, whatever its cwd
    and however long it runs."""
    write_proc(procfs, 500, "bash", ["bash"], uid=UID_B, ppid=1, state="S")
    write_proc(procfs, 4141, "rclone", ["rclone", "sync", "a:x", "b:y"],
               uid=UID_B, ppid=500, state="D", cpu_s=900.0,
               age_s=9 * 3600, cwd="/scratch")
    assert reaper.classify(scan(procfs), read_mounts(mounts_path)) == []


def test_rclone_mount_is_not_a_finding(procfs, mounts_path):
    """`rclone mount` runs for days by design and is not a walk."""
    write_proc(procfs, 500, "bash", ["bash"], uid=UID_B, ppid=1, state="S")
    write_proc(procfs, 4142, "rclone",
               ["rclone", "mount", "bk:", "/scratch/someone/mnt"],
               uid=UID_B, ppid=500, state="S", cpu_s=900.0,
               age_s=9 * 86400)
    assert reaper.classify(scan(procfs), read_mounts(mounts_path)) == []


def test_layer2_sees_every_rclone_walk_the_table_refuses(mounts, policy,
                                                         node_fs):
    """The implication the shared matrix pins for CASES, for RCLONE_CASES."""
    missed = []
    for case_id, argv, cwd, _expected, _note in RCLONE_CASES:
        real_cwd = resolve_cwd(cwd, node_fs)
        if R.check(argv, real_cwd, mounts, policy) is None:
            continue
        hits, _unresolved, _err = reaper.traversal_roots(
            _Proc(argv, real_cwd), mounts, policy)
        if not hits:
            missed.append(case_id)
    assert missed == []


# --------------------------------------------------------------------------
# ncdu and dust (ADR-0043)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("tool", ["ncdu", "dust"])
def test_a_long_size_scan_of_a_mount_root_is_a_runaway(procfs, mounts_path,
                                                        tool):
    """Before the profiles these were unknown tools: in disk wait past the
    budget they were only `opaque_traversal`, which is never killed."""
    write_proc(procfs, 500, "bash", ["bash"], uid=UID_B, ppid=1, state="S")
    write_proc(procfs, 4150, tool, [tool, "/scratch"],
               uid=UID_B, ppid=500, state="D", cpu_s=900.0,
               age_s=9 * 3600)
    findings = reaper.classify(scan(procfs), read_mounts(mounts_path))
    assert [f.verdict for f in findings] == ["runaway_traversal"]
    assert findings[0].detail["mount"] == "/scratch"


def test_an_ncdu_import_is_not_a_finding(procfs, mounts_path):
    """`ncdu -f FILE` reads an export and walks nothing, operand or not."""
    write_proc(procfs, 500, "bash", ["bash"], uid=UID_B, ppid=1, state="S")
    write_proc(procfs, 4151, "ncdu",
               ["ncdu", "-f", "/var/tmp/export.json", "/scratch"],
               uid=UID_B, ppid=500, state="D", cpu_s=900.0,
               age_s=9 * 3600, cwd="/scratch")
    assert reaper.classify(scan(procfs), read_mounts(mounts_path)) == []


def test_a_scoped_walk_past_budget_and_orphaned_is_an_orphan_traversal(
        procfs, mounts_path):
    write_proc(procfs, 4131, "find", ["find", SCOPED_ROOT, "-name", "x"],
               uid=UID_B, ppid=1, state="D", cpu_s=0.2, age_s=2 * 3600)
    findings = reaper.classify(scan(procfs), read_mounts(mounts_path))
    assert [f.verdict for f in findings] == ["orphan_traversal"], (
        "a blocked orphan walk is load, not the orphan_idle leak")


def test_a_young_scoped_walk_is_left_alone(procfs, mounts_path):
    budget = reaper.TRAVERSAL_BUDGET_S
    write_proc(procfs, 500, "bash", ["-bash"], uid=UID_B, ppid=1, state="S")
    write_proc(procfs, 4132, "grep", ["grep", "-rIn", "pat", SCOPED_ROOT],
               uid=UID_B, ppid=500, state="D", cpu_s=5.0, age_s=budget)
    assert reaper.classify(scan(procfs), read_mounts(mounts_path)) == []
    write_proc(procfs, 4132, "grep", ["grep", "-rIn", "pat", SCOPED_ROOT],
               uid=UID_B, ppid=500, state="D", cpu_s=5.0, age_s=budget + 1)
    assert [f.verdict for f in reaper.classify(
        scan(procfs), read_mounts(mounts_path))] == ["runaway_traversal"]


def test_young_scoped_walks_are_not_a_fanout(procfs, mounts_path):
    """Fanout has no budget, so counting scoped walks toward it would end
    young, scoped work at once -- wider than ADR-0040 decided."""
    write_proc(procfs, 500, "bash", ["-bash"], uid=UID_B, ppid=1, state="S")
    for i in range(reaper.FANOUT_N + 2):
        write_proc(procfs, 4140 + i, "grep",
                   ["grep", "-rIn", "pat", "%s/%d" % (SCOPED_ROOT, i)],
                   uid=UID_B, ppid=500, state="D", cpu_s=1.0, age_s=30)
    assert reaper.classify(scan(procfs), read_mounts(mounts_path)) == []


def test_scoped_walks_past_budget_are_runaways_not_a_fanout(
        procfs, mounts_path):
    write_proc(procfs, 500, "bash", ["-bash"], uid=UID_B, ppid=1, state="S")
    n = reaper.FANOUT_N
    for i in range(n):
        write_proc(procfs, 4150 + i, "grep",
                   ["grep", "-rIn", "pat", "%s/%d" % (SCOPED_ROOT, i)],
                   uid=UID_B, ppid=500, state="D", cpu_s=10.0,
                   age_s=2 * 3600)
    verdicts = [f.verdict for f in reaper.classify(
        scan(procfs), read_mounts(mounts_path))]
    assert verdicts == ["runaway_traversal"] * n


def test_a_refused_root_names_the_finding_ahead_of_a_scoped_one(
        procfs, mounts_path):
    write_proc(procfs, 500, "bash", ["-bash"], uid=UID_B, ppid=1, state="S")
    write_proc(procfs, 4160, "grep",
               ["grep", "-rIn", "pat", SCOPED_ROOT, "/scratch"],
               uid=UID_B, ppid=500, state="D", cpu_s=10.0, age_s=2 * 3600)
    findings = reaper.classify(scan(procfs), read_mounts(mounts_path))
    assert [f.verdict for f in findings] == ["runaway_traversal"]
    assert findings[0].detail["reason"] == "at_or_near_root"
    assert findings[0].detail["root"] == "/scratch"


def test_a_scoped_walk_still_counts_toward_fanout_through_a_refused_root(
        procfs, mounts_path):
    """scoped_only is all-or-nothing: one refused root makes the walk an
    ordinary member of its parent's fanout group, as before ADR-0040."""
    write_proc(procfs, 500, "bash", ["-bash"], uid=UID_B, ppid=1, state="S")
    for i in range(reaper.FANOUT_N):
        write_proc(procfs, 4170 + i, "grep",
                   ["grep", "-rIn", "pat", SCOPED_ROOT, "/scratch"],
                   uid=UID_B, ppid=500, state="D", cpu_s=1.0, age_s=30)
    verdicts = [f.verdict for f in reaper.classify(
        scan(procfs), read_mounts(mounts_path))]
    assert verdicts == ["fanout_traversal"]


def test_a_walk_off_every_expensive_mount_is_still_nothing(
        procfs, mounts_path):
    write_proc(procfs, 500, "bash", ["-bash"], uid=UID_B, ppid=1, state="S")
    write_proc(procfs, 4180, "grep", ["grep", "-rIn", "pat", "/var/tmp/x"],
               uid=UID_B, ppid=500, state="D", cpu_s=10.0, age_s=9 * 3600)
    assert reaper.classify(scan(procfs), read_mounts(mounts_path)) == []


@pytest.mark.parametrize("operand", ["/", "/archive"])
@pytest.mark.parametrize("age_s", [30, 9 * 3600])
def test_an_unmodelled_leading_option_from_a_scoped_cwd_is_unparsed(
        procfs, mounts_path, operand, age_s):
    """The cwd fallback's scoped hit is a guess, not the walked root. If it
    stood, a young walk would leave no record, and past the budget a command
    this code could not parse would be killed under the cwd's name."""
    write_proc(procfs, 500, "bash", ["-bash"], uid=UID_B, ppid=1, state="S")
    write_proc(procfs, 4190, "bfs",
               ["bfs", "-Q", "z", operand, "-name", "x"],
               uid=UID_B, ppid=500, state="D", cpu_s=10.0, age_s=age_s,
               cwd=SCOPED_ROOT)
    findings = reaper.classify(scan(procfs), read_mounts(mounts_path))
    assert [f.verdict for f in findings] == ["unparsed_traversal"], findings


@pytest.mark.parametrize("expr", [
    ["-name", "x", "-newer", "/etc/hosts"],
    ["-type", "f", "-fprint", "/var/tmp/o"],
    ["-path", "/scratch/*"],
    ["-exec", "cat", "/etc/hosts", ";"],
])
def test_an_operand_less_find_with_an_absolute_predicate_value_is_budgeted(
        procfs, mounts_path, expr):
    """#281: the absolute word is a predicate's value, so find walks the
    scoped cwd, and past the budget that is a runaway, not an unparsed
    walk that is never killed."""
    write_proc(procfs, 500, "bash", ["bash", "-c", "find ..."], uid=UID_B,
               ppid=1, state="S")
    write_proc(procfs, 4191, "find", ["find"] + expr,
               uid=UID_B, ppid=500, state="D", cpu_s=3600.0,
               age_s=9 * 3600, cwd=SCOPED_ROOT)
    findings = reaper.classify(scan(procfs), read_mounts(mounts_path))
    assert [f.verdict for f in findings] == ["runaway_traversal"], findings
    assert findings[0].detail["root"] == SCOPED_ROOT


# A tmpfs and a squashfuse image mounted deep under /scratch: both cheap.
NESTED_CHEAP_MOUNTS = BASE_MOUNTS + (
    "tmpfs /scratch/someone/ramdisk tmpfs rw,nosuid,nodev 0 0\n"
    "squashfuse /scratch/someone/image fuse.squashfuse ro,nosuid,nodev 0 0\n")


@pytest.fixture
def nested_mounts_path(tmp_path):
    path = tmp_path / "nested-mounts"
    path.write_text(NESTED_CHEAP_MOUNTS)
    return str(path)


def test_the_nested_mounts_are_cheap(nested_mounts_path):
    """The premise of the tests below: the stamped policy reads both nested
    rows as cheap, so neither is in read_mounts()'s expensive list."""
    points = [row[0] for row in read_mounts(nested_mounts_path)]
    cheap = R.read_cheap_mounts(nested_mounts_path, POLICY)
    for point in ("/scratch/someone/ramdisk", "/scratch/someone/image"):
        assert point not in points
        assert point in cheap


@pytest.mark.parametrize("root", ["/scratch/someone/ramdisk",
                                  "/scratch/someone/image/x"])
def test_a_walk_on_a_cheap_mount_nested_in_a_scoped_subtree_is_nothing(
        procfs, nested_mounts_path, root):
    """ADR-0040 names the innermost EXPENSIVE mount; a root on a cheap mount
    nested inside it is on the cheap filesystem, so it is no hit at all."""
    write_proc(procfs, 500, "bash", ["-bash"], uid=UID_B, ppid=1, state="S")
    write_proc(procfs, 4200, "find", ["find", root, "-name", "x"],
               uid=UID_B, ppid=500, state="D", cpu_s=10.0, age_s=99999)
    findings = reaper.classify(
        scan(procfs), read_mounts(nested_mounts_path),
        cheap_mounts=R.read_cheap_mounts(nested_mounts_path, POLICY))
    assert findings == [], findings


def test_a_sibling_of_a_nested_cheap_mount_is_still_scoped(
        procfs, nested_mounts_path):
    write_proc(procfs, 500, "bash", ["-bash"], uid=UID_B, ppid=1, state="S")
    write_proc(procfs, 4201, "find",
               ["find", "/scratch/someone/other", "-name", "x"],
               uid=UID_B, ppid=500, state="D", cpu_s=10.0, age_s=99999)
    findings = reaper.classify(
        scan(procfs), read_mounts(nested_mounts_path),
        cheap_mounts=R.read_cheap_mounts(nested_mounts_path, POLICY))
    assert [f.verdict for f in findings] == ["runaway_traversal"]
    assert findings[0].detail["reason"] == "in_scoped_subtree"


def test_run_reads_the_cheap_mounts_from_the_mount_table(
        tmp_path, procfs, nested_mounts_path):
    """run() is what passes the cheap rows to classify(); without them the
    tmpfs walk below is a runaway on /scratch."""
    cg = tmp_path / "cg"
    write_slice(cg, UID_B, io_full_total=60.0 * 1e6)
    write_proc(procfs, 500, "bash", ["-bash"], uid=UID_B, ppid=1, state="S")
    write_proc(procfs, 4202, "find",
               ["find", "/scratch/someone/ramdisk", "-name", "x"],
               uid=UID_B, ppid=500, state="D", cpu_s=10.0, age_s=99999)
    args = _report_args(tmp_path, cg, procfs, nested_mounts_path)
    reaper.run(args, sleep=lambda _s: None)
    audit = str(tmp_path / "audit.jsonl")
    assert not os.path.exists(audit) or _read_audit(audit) == []
