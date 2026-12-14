"""The generated shim, asserted against the rule table and on its own.

Every row of `argv_cases.CASES` is judged here by the rendered `guard.sh`
under the node's shell and compared with `search_rules.check()`; a
disagreement outranks whatever parsing question sits underneath it. The rest
of the file pins what the matrix cannot: every branch of `classify_mount()`
in both consumers (ADR-0016), the refusal text, the audited escape hatch, the
two mount readers, the fork-free fast path and the renderer's own contract
with its templates.

Nothing here writes to the journal. The fixture site points the logger at a
path that does not exist; see conftest.
"""

import json
import os
import re
import shutil
import subprocess

import pytest

import conftest
from walk_blocker import __version__, search_rules as R
from walk_blocker.render import shim as render
from argv_cases import CASES, FAST_CWD, FAST_DEEP
from conftest import ROOT, SHIM_SH, make_policy, resolve_cwd, run_shim


@pytest.fixture(autouse=True)
def _fixture_home(fixture_home):
    """Every test here judges paths under the fixture `/home`."""


def _mount_table(path, rows):
    with open(str(path), "w") as fh:
        fh.write("/dev/sda1 / ext4 rw,relatime 0 0\n")
        for row in rows:
            fh.write(row + "\n")
    return str(path)


# --------------------------------------------------------------------------
# the matrix
# --------------------------------------------------------------------------

@pytest.mark.parametrize("case_id,argv,cwd,expected,note",
                         CASES, ids=[c[0] for c in CASES])
def test_shim_agrees(case_id, argv, cwd, expected, note, shim_env, mounts, policy, node_fs):
    """The rendered shim's verdict, which must be the table's.

    The table is asked with its defaults: no terminal assumed away, and stdin
    not readable. rg rows therefore run on /dev/null, where rg with no path
    walks the cwd as the table says; on the default pipe it would search the
    pipe instead (ADR-0041), which test_rg_on_a_pipe_walks_nothing pins."""
    stdin = subprocess.DEVNULL if argv[0] == "rg" else b""
    result = run_shim(shim_env, argv, cwd=cwd, stdin=stdin)
    refused = result.returncode == R.EXIT_REFUSED
    assert refused is expected, "%s: %s\nstderr: %s" % (
        case_id, note, result.stderr.decode())
    table = R.check(argv, resolve_cwd(cwd, node_fs), mounts, policy) is not None
    assert table is refused, "%s: table=%s shim=%s" % (case_id, table, refused)
    if not refused:
        assert result.returncode == 0, result.stderr.decode()
        assert b"RAN" in result.stdout, "guard did not exec the real binary"


def test_the_shim_tests_run_under_the_shell_the_node_uses():
    """Makes the shell the shim is driven under visible rather than assumed.
    A suite that quietly tests the wrong shell is worse than one that
    reports which shell it tested (ADR-0015)."""
    if not shutil.which("dash"):
        pytest.skip(
            "dash is not installed, so the shim is being exercised under %r "
            "and not the /bin/sh a node typically runs. Install it to close "
            "the gap." % SHIM_SH)
    assert SHIM_SH == shutil.which("dash"), (
        "dash is installed but the shim harness is using %r" % SHIM_SH)


# --------------------------------------------------------------------------
# classify_mount, both consumers, every branch (ADR-0016)
# --------------------------------------------------------------------------

# (id, /proc/mounts row, mount point, expected class under CLASSIFY_POLICY)
CLASSIFY_ROWS = [
    ("listed-type", "fast /scratch wekafs rw,relatime 0 0", "/scratch", "expensive"),
    ("glob-type", "gw /gateway fuse.s3gw rw,relatime 0 0", "/gateway", "expensive"),
    ("remote-by-source", "srv:/export /remsrc newfs rw,relatime 0 0", "/remsrc", "expensive"),
    ("remote-by-netdev", "cluster /remnet newfs rw,_netdev,relatime 0 0", "/remnet", "expensive"),
    ("remote-by-addr", "cluster /remaddr newfs rw,relatime,addr=filer 0 0", "/remaddr", "expensive"),
    ("local-unknown", "tmpfs /run tmpfs rw,nosuid,nodev 0 0", "/run", "cheap"),
    ("local-unknown-lookalike-options",
     "/dev/sdb1 /data ext4 rw,my_netdev,x-addr=1 0 0", "/data", "cheap"),
    ("cheap-override-on-listed-type", "nas:/archive /archive nfs4 rw,relatime 0 0",
     "/archive", "cheap"),
    ("expensive-override-with-maxdepth", "/dev/sdc1 /bigdisk ext4 rw,relatime 0 0",
     "/bigdisk", "expensive"),
]

CLASSIFY_POLICY = make_policy(remote_fstypes=("wekafs", "nfs4", "fuse.*"),
                              mounts={"/home": ("expensive", 4),
                                      "/archive": ("cheap", None),
                                      "/bigdisk": ("expensive", 3)})


@pytest.fixture(scope="module")
def classify_env(tmp_path_factory, node_fs):
    base = tmp_path_factory.mktemp("classify")
    table = _mount_table(base / "mounts", [row for _id, row, _m, _c in CLASSIFY_ROWS])
    site = conftest.make_site(table)
    rendered = conftest.render_to(str(base), CLASSIFY_POLICY, site)
    env = conftest.build_shim_env(str(base / "farm"), rendered["guard"],
                                  conftest.wrapped_names_for(site), node_fs)
    env["mounts"] = table
    env["rendered"] = rendered
    return env


@pytest.mark.parametrize("case_id,row,mount,expected",
                         CLASSIFY_ROWS, ids=[c[0] for c in CLASSIFY_ROWS])
def test_table_and_shim_classify_every_branch_alike(case_id, row, mount, expected, classify_env):
    """An unbounded `find <mount> -name x` is refused exactly when the mount
    is expensive -- in the table, and in the rendered shim compiled from the
    same policy. Branch by branch, as ADR-0016 requires."""
    source, _point, fstype, options = row.split()[:4]
    assert R.classify_mount((source, mount, fstype, options), CLASSIFY_POLICY) == expected
    table = R.read_mounts(classify_env["mounts"], CLASSIFY_POLICY)
    argv = ["find", mount, "-name", "x"]
    table_refuses = R.check(argv, "/var/tmp", table, CLASSIFY_POLICY) is not None
    result = run_shim(classify_env, argv)
    shim_refuses = result.returncode == R.EXIT_REFUSED
    assert table_refuses is (expected == "expensive"), case_id
    assert shim_refuses is table_refuses, "%s: table=%s shim=%s\n%s" % (
        case_id, table_refuses, shim_refuses, result.stderr.decode())
    if shim_refuses:
        assert "(%s)" % fstype in result.stderr.decode()


def test_the_sh_reader_classifies_every_branch_like_the_awk_one(classify_env, tmp_path):
    """The awk reader answers on a host that has awk, which is every host the
    suite runs on; the sh reader answers where it is missing. Both carry the
    tiers inline, so both are driven over the same rows."""
    text = classify_env["rendered"]["guard_text"]
    marker = "\nSG_AWK="
    start = text.index(marker) + 1
    end = text.index("\n", start)
    text = text[:start] + "SG_AWK='/nonexistent/awk'" + text[end:]
    guard = tmp_path / "guard-sh-reader.sh"
    guard.write_text(text)
    guard.chmod(0o755)
    env = conftest.build_shim_env(str(tmp_path / "farm"), str(guard),
                                  conftest.wrapped_names_for(classify_env["rendered"]["site"]),
                                  classify_env["node_fs"])
    for case_id, _row, mount, expected in CLASSIFY_ROWS:
        result = run_shim(env, ["find", mount, "-name", "x"])
        assert (result.returncode == R.EXIT_REFUSED) is (expected == "expensive"), (
            case_id, result.stderr.decode())


def test_an_expensive_override_with_maxdepth_feeds_the_allowance_in_both_consumers(classify_env):
    """`/bigdisk` is a local ext4 made expensive by override, with its own
    ceiling of 3: a bound of 3 is allowed there and nowhere else, and 4 is
    refused everywhere."""
    table = R.read_mounts(classify_env["mounts"], CLASSIFY_POLICY)
    for argv, expected in (
        (["find", "/bigdisk", "-maxdepth", "3"], False),
        (["find", "/bigdisk", "-maxdepth", "4"], True),
        (["find", "/scratch", "-maxdepth", "3"], True),
        (["find", "/home", "-maxdepth", "4"], False),
        (["find", "/gateway", "-maxdepth", "3"], True),
    ):
        assert (R.check(argv, "/", table, CLASSIFY_POLICY) is not None) is expected, argv
        result = run_shim(classify_env, argv)
        assert (result.returncode == R.EXIT_REFUSED) is expected, (argv, result.stderr.decode())
    stderr = run_shim(classify_env, ["find", "/bigdisk", "-name", "x"]).stderr.decode()
    assert "Or bound the walk: -maxdepth 3 ..." in stderr


def test_remote_proxy_off_makes_the_source_and_option_tests_inert_in_the_shim(
        make_shim_env, tmp_path):
    strict = make_policy(remote_proxy=False)
    table = _mount_table(tmp_path / "mounts", [
        "srv:/export /remsrc newfs rw,_netdev,addr=filer 0 0",
        "srv:/export /listed nfs4 rw 0 0",
    ])
    env = make_shim_env(policy=strict, mount_table=table)
    assert run_shim(env, ["find", "/remsrc", "-name", "x"]).returncode == 0
    assert run_shim(env, ["find", "/listed", "-name", "x"]).returncode == R.EXIT_REFUSED


def test_the_refusal_ranks_an_unlisted_remote_type_after_every_listed_one(
        make_shim_env, tmp_path):
    """A walk from `/` that descends into a listed type and into a remote
    unknown names the listed one: severity is SG_FSTYPES order, and a type
    no glob matches ranks last, as `_severity()` says."""
    table = _mount_table(tmp_path / "mounts", [
        "srv:/x /aaa newfs rw,_netdev 0 0",
        "nas:/archive /zzz nfs4 rw 0 0",
    ])
    env = make_shim_env(mount_table=table)
    stderr = run_shim(env, ["find", "/", "-name", "x"]).stderr.decode()
    assert "would walk /zzz (nfs4)" in stderr
    hit = R.check(["find", "/", "-name", "x"], "/var/tmp",
                  R.read_mounts(table, env["rendered"]["policy"]), env["rendered"]["policy"])
    assert hit.mount == "/zzz"


# --------------------------------------------------------------------------
# the glob -> ERE twins
# --------------------------------------------------------------------------

@pytest.mark.parametrize("glob,fstype,matches", [
    ("fuse.*", "fuse.sshfs", True),
    ("fuse.*", "fusectl", False),
    ("nfs?", "nfs4", True),
    ("nfs?", "nfs", False),
    ("nfs", "nfs4", False),
    ("smb[23]", "smb3", True),
    ("smb[!23]", "smb3", False),
    ("9p+", "9p+", True),
    ("9p+", "9pp", False),
])
def test_glob_to_ere_matches_what_fnmatch_matches(glob, fstype, matches):
    import fnmatch
    assert fnmatch.fnmatchcase(fstype, glob) is matches
    assert bool(re.match(render.glob_to_ere(glob), fstype)) is matches
    assert render.glob_to_ere(glob).startswith("^") and render.glob_to_ere(glob).endswith("$")


def test_glob_to_ere_spells_the_example_the_way_the_design_says():
    assert render.glob_to_ere("fuse.*") == r"^fuse\..*$"


def test_the_shims_glob_to_ere_agrees_with_the_renderers(shim_env):
    """The sh twin, driven directly: source the rendered shim's function
    out of the file and convert the same globs. Sourcing the whole shim
    would exec a tool, so the function body is cut out and run alone."""
    text = open(os.path.join(shim_env["shim_dir"], "find")).read()
    start = text.index("sg_glob_to_ere() {")
    end = text.index("\n}\n", start) + 3
    body = text[start:end]
    for glob in ("fuse.*", "nfs?", "smb[!23]", "9p+", "a.b", "x|y", "(z)", "c^d$", "w{1}", "b\\s"):
        script = body + "\nsg_glob_to_ere '%s'\nprintf '%%s' \"$sg_ere\"\n" % glob.replace("'", "'\\''")
        got = subprocess.run([SHIM_SH, "-c", script], capture_output=True, text=True)
        assert got.returncode == 0, got.stderr
        assert got.stdout == render.glob_to_ere(glob), glob


def test_a_fstypes_seam_with_a_glob_reaches_the_awk_reader(shim_variant, tmp_path):
    """WALK_BLOCKER_FSTYPES set to a glob the compiled list lacks: the sh
    side converts it, the awk reader matches on it, and the verdict changes
    -- proving the runtime conversion is wired through and not just the
    compiled ERE."""
    table = _mount_table(tmp_path / "mounts", ["gw /gateway fuse.s3gw rw 0 0"])
    variant = shim_variant()
    env = {"WALK_BLOCKER_MOUNTS": table}
    assert run_shim(variant, ["find", "/gateway", "-name", "x"], env=env).returncode == 0
    env["WALK_BLOCKER_FSTYPES"] = "wekafs:fuse.*"
    assert run_shim(variant, ["find", "/gateway", "-name", "x"], env=env).returncode == R.EXIT_REFUSED


# --------------------------------------------------------------------------
# the refusal text
# --------------------------------------------------------------------------

def test_refusal_exit_code_is_one_grep_itself_never_emits(shim_env):
    """grep's own vocabulary is 0/1/2 -- match, no match, error. A refusal
    must land outside all three, or a caller that checks $? still cannot tell
    a refusal from grep failing by itself. ADR-0024."""
    result = run_shim(shim_env, ["grep", "-r", "pat", "/scratch"])
    assert result.returncode == R.EXIT_REFUSED == 77
    assert result.returncode not in (0, 1, 2)


def _through_a_callers_shell(shim_env, argv, script, cwd="/"):
    """The shim invoked by a shell that owns the redirect, as a caller's own
    would. `script` is dash source with `%s` where the command goes; going
    through a real shell is the point, because what this pins is what the
    SHELL does to a refusal -- swallow its stderr, or launder its exit code
    through a pipeline -- and a redirect this suite applied itself would
    prove nothing about either.
    """
    command, environ, real_cwd = conftest.shim_invocation(
        shim_env, argv, cwd=cwd, env=None)
    quoted = " ".join("'%s'" % part.replace("'", "'\\''") for part in command)
    return subprocess.run([SHIM_SH, "-c", script % quoted],
                          capture_output=True, env=environ, cwd=real_cwd,
                          input=b"")


def test_a_refusal_reaches_a_caller_that_discards_stderr(shim_env):
    """The defect ADR-0024 closes. `2>/dev/null` is the standard reflex for
    suppressing permission-denied noise from find and grep, and it used to
    suppress the entire refusal with it -- leaving a caller unable to tell
    "found nothing" from "was not allowed to look"."""
    result = _through_a_callers_shell(
        shim_env, ["find", "/scratch", "-name", "x"], "%s 2>/dev/null")
    assert result.returncode == R.EXIT_REFUSED
    assert result.stderr == b"", "the shell's redirect did not take"
    assert b"walk-blocker: REFUSED" in result.stdout, (
        "a caller that discards stderr still sees nothing: %r" % result.stdout)


def test_a_refusal_reaches_the_founding_incidents_shape(shim_env):
    """ADR-0001's originating command carries `2>/dev/null` AND a pipe, and
    `$?` after a pipeline is the LAST command's status -- so the exit code
    is laundered too and the stdout line is the only channel left. If this
    fails, the guard is invisible to the very call it was built for."""
    head = shutil.which("head")
    if head is None:
        pytest.skip("no head(1) here; the pipeline shape needs a real one")
    # By absolute path: the fixture PATH holds only the shim and the closed
    # bin directory, so a bare `head` would be a 127 dressed up as a finding.
    result = _through_a_callers_shell(
        shim_env, ["find", "/scratch", "-type", "f", "-name", "job-*.out"],
        "%s 2>/dev/null | " + head + " -500")
    assert result.returncode == 0, (
        "the pipeline reports head's status; if this is ever non-zero the "
        "premise of the sentinel has changed and ADR-0024 needs rereading")
    assert b"walk-blocker: REFUSED" in result.stdout, (
        "both channels were lost: %r" % result.stdout)


def test_the_stdout_line_points_at_the_guidance_and_does_not_carry_it(shim_env):
    """Adding a channel is the design; moving the text is not (ADR-0024). One
    line on stdout, and every piece of guidance still on stderr -- so a
    later change that relocates the refusal instead of duplicating a pointer
    to it fails here rather than in a user's pipeline."""
    # Both reasons: `-xdev` is offered only where it can help, so a single
    # refusal would not cover the device bound.
    for argv, extra in ((["find", "/scratch", "-name", "x"], "components below"),
                        (["find", "/", "-name", "x"], "-xdev")):
        result = run_shim(shim_env, argv)
        out = result.stdout.decode()
        err = result.stderr.decode()
        assert result.returncode == R.EXIT_REFUSED, argv
        assert len(out.splitlines()) == 1, "stdout is one line, not a screenful"
        assert out.startswith("walk-blocker: REFUSED")
        assert "2>/dev/null" in out, "it has to name what swallowed the text"
        for guidance in ("walk-job", "WALK_BLOCKER_UNSCOPED", "Guide:", extra):
            assert guidance in err, (argv, guidance, err)
            assert guidance not in out, (
                "%s moved to stdout; the guidance belongs on stderr" % guidance)


def test_refusal_names_tool_root_mount_and_filesystem(shim_env):
    stderr = run_shim(shim_env, ["find", "/scratch/sub", "-name", "x"], cwd="/var/tmp").stderr.decode()
    assert stderr.startswith("REFUSED: find /scratch/sub would walk /scratch (wekafs) unbounded")
    assert "starts at or just inside /scratch" in stderr


def test_refusal_names_both_sacct_and_scontrol_for_a_scheduler_pattern(shim_env):
    """The error has to tell the caller what to do instead. Both tools are
    named because they fail in opposite directions: sacct is durable and
    scoped to what the caller's accounting covers; scontrol ignores
    accounting and forgets the job MinJobAge after it ends. Each catch
    travels with its tool, and the configured extra tool gets its line."""
    result = run_shim(
        shim_env,
        ["find", "/", "/home", "-type", "f", "-name", "slurm-4242_*.out", "-print"])
    stderr = result.stderr.decode()
    assert result.returncode == R.EXIT_REFUSED
    assert "sacct -j 4242" in stderr
    assert "scontrol show job 4242" in stderr
    assert "StdOut" in stderr
    assert "lookup-job 4242" in stderr
    assert "your account may see" in stderr
    assert "for 300s after the job ends" in stderr  # [slurm].min_job_age_s
    assert "%j unexpanded" in stderr
    assert "resolved path" in stderr


def test_the_extra_job_tool_line_is_configuration(make_shim_env):
    argv = ["find", "/scratch", "-name", "slurm-4242_*.out"]
    none = make_shim_env(**{"slurm.extra_job_tools": []})
    assert "4242" in run_shim(none, argv).stderr.decode()
    assert "lookup-job" not in run_shim(none, argv).stderr.decode()
    two = make_shim_env(**{"slurm.extra_job_tools": ["job-report", "job-where"],
                           "slurm.min_job_age_s": 60})
    stderr = run_shim(two, argv).stderr.decode()
    assert "    job-report 4242\n    job-where 4242\n" in stderr
    assert "for 60s after the job ends" in stderr


def test_refusal_ends_with_the_version_and_the_optional_site_lines(shim_env, make_shim_env):
    stderr = run_shim(shim_env, ["find", "/scratch", "-name", "x"]).stderr.decode()
    assert stderr.rstrip().endswith("walk-blocker %s" % __version__)
    assert "Documentation: https://docs.example.org/hpc/walk-blocker" in stderr
    assert "Contact: hpc-help@example.org" in stderr
    # The installed page is named on every refusal, before the optional
    # lines, at the path the build emits it to under the site's prefix.
    guide = "Guide: /usr/local/lib/walk-blocker/" + render.GUIDE_REL
    assert guide in stderr, stderr
    assert stderr.index(guide) < stderr.index("Documentation:") < stderr.index("Contact:")
    bare_site = conftest.make_site("/proc/mounts")
    del bare_site["site"]["docs_url"]
    del bare_site["site"]["contact"]
    text = render.render_shim(make_policy(), bare_site, __version__)
    assert "Documentation:" not in text and "Contact:" not in text
    assert "'/usr/local/lib/walk-blocker/%s'" % render.GUIDE_REL in text  # Guide: stays
    assert "walk-blocker %s" % __version__ not in text  # the version travels in SG_VERSION
    assert "SG_VERSION='%s'" % __version__ in text


def test_refusal_offers_walk_job_for_every_refusal(shim_env):
    """The general alternative: the only one that answers a question about a
    whole filesystem, since there is no index of it and cannot be one
    (ADR-0007)."""
    for argv in (
        ["find", "/scratch", "-name", "x"],
        ["grep", "-r", "pat", "/scratch"],
        ["du", "-sh", "/scratch"],
        ["rg", "pat", "/home"],
        ["tree", "/archive"],
    ):
        stderr = run_shim(shim_env, argv).stderr.decode()
        assert "walk-job -- %s ..." % argv[0] in stderr, argv
        assert "walk-job -h" in stderr, argv


def test_refusal_names_the_tools_own_depth_flag_not_the_supplied_value(shim_env, policy):
    """The supplied value is deliberately looser than the ceiling, so a
    message echoing it back is distinguishable from one naming the flag."""
    for tool, argv, flag in (
        ("find", ["find", "/scratch", "-maxdepth", "7"], "-maxdepth"),
        ("rg", ["rg", "--max-depth", "7", "PAT", "/scratch"], "--max-depth"),
        ("tree", ["tree", "-L", "7", "/scratch"], "-L"),
    ):
        stderr = run_shim(shim_env, argv).stderr.decode()
        assert "Or bound the walk: %s %d ..." % (flag, policy.maxdepth_allowed) in stderr, tool
        assert "has no depth flag" not in stderr, tool


def test_the_refusal_advises_the_ceiling_that_actually_applies(shim_env, policy):
    """And not the global one, on a mount whose allowance is looser. The
    advised command is then RUN and has to be allowed: an advisory layer
    whose advice is refused teaches people to route around it."""
    a = policy.mounts["/home"][1]
    g = policy.maxdepth_allowed
    for argv, flag, want, advised in (
        (["find", "/home", "-name", "x"], "-maxdepth", a,
         ["find", "/home", "-maxdepth", str(a), "-name", "x"]),
        (["tree", "/home"], "-L", a, ["tree", "-L", str(a), "/home"]),
        (["rg", "PAT", "/home"], "--max-depth", a,
         ["rg", "--max-depth", str(a), "PAT", "/home"]),
        (["find", "/scratch", "-name", "x"], "-maxdepth", g,
         ["find", "/scratch", "-maxdepth", str(g), "-name", "x"]),
        # A descending walk takes the STRICTEST mount it enters.
        (["find", "/", "-name", "x"], "-maxdepth", g,
         ["find", "/", "-maxdepth", str(g), "-name", "x"]),
    ):
        stderr = run_shim(shim_env, argv).stderr.decode()
        assert "Or bound the walk: %s %d ..." % (flag, want) in stderr, argv
        assert b"RAN" in run_shim(shim_env, advised).stdout, advised


# Both wordings the message has ever used, so the oracle reads the SEMANTICS
# of the advice and not one phrasing of it: "at least N" advertises N as the
# first allowed depth, "deeper than N" advertises N + 1.
_ADVERTISED = re.compile(
    r"start (at least|deeper than) (\d+) components below (\S+?)\.")


def _advertised_minimum(stderr):
    """The shallowest root the refusal claims would be allowed."""
    m = _ADVERTISED.search(stderr)
    assert m is not None, "no depth advice in the refusal:\n" + stderr
    n = int(m.group(2))
    return n if m.group(1) == "at least" else n + 1


def test_the_refusal_advertises_the_depth_the_guard_actually_allows(
        shim_env, policy):
    """The guard refuses a root FEWER than `unscoped_depth` components below
    an expensive mount, so a root at exactly that depth is allowed. Three
    arms of the refusal name that boundary, and a message naming `N + 1`
    sends a user one level deeper than they had to go -- safe to follow, but
    not the rule, and it contradicts the rendered page, which states the
    boundary exactly.

    Reading the advertised minimum rather than asserting a phrase is what
    makes this an oracle: restoring either wrong wording moves the number
    this computes, and the same value is then RUN, so the message and the
    verdict are pinned to one boundary instead of two."""
    for argv, rebuild in (
        # the depth arm, the output-only-depth arm, the no-depth-flag arm
        (["find", "/scratch", "-name", "x"],
         lambda r: ["find", r, "-name", "x"]),
        (["du", "-sh", "/scratch"], lambda r: ["du", "-sh", r]),
        (["grep", "-r", "pat", "/scratch"], lambda r: ["grep", "-r", "pat", r]),
    ):
        advertised = _advertised_minimum(run_shim(shim_env, argv).stderr.decode())
        assert advertised == policy.unscoped_depth, argv

        # Follow the advice literally. An advisory layer whose own advice is
        # refused teaches people to route around it.
        deep = "/scratch/" + "/".join("d%d" % i for i in range(advertised))
        assert b"RAN" in run_shim(shim_env, rebuild(deep)).stdout, deep

        # And one component shallower is refused, so the number names an
        # edge rather than a point somewhere inside the allowed region.
        shallow = "/scratch/" + "/".join("d%d" % i for i in range(advertised - 1))
        assert run_shim(shim_env, rebuild(shallow)).returncode == R.EXIT_REFUSED, \
            shallow


def test_du_is_refused_with_advice_that_fits_a_size_question(shim_env):
    for argv in (["du", "-sh", "/scratch"], ["du", "-d", "2", "/scratch"]):
        stderr = run_shim(shim_env, argv).stderr.decode()
        assert "prune the OUTPUT, not the walk" in stderr, argv
        assert "flags (-d --max-depth)" in stderr, argv
        assert "rg --max-depth" not in stderr, argv
        assert "-exec du" not in stderr, argv
        assert "walk-job -- du" in stderr, argv


@pytest.mark.parametrize("argv,flags", [
    (["dust", "-d", "1", "/scratch"], "flags (-d --depth)"),
    (["ncdu", "/scratch"], None),
])
def test_a_size_tool_is_refused_with_advice_that_fits_a_size_question(
        shim_env, argv, flags):
    """ncdu and dust total sizes as du does (ADR-0043): no content search,
    no `-exec`, and the output-only depth flags named where they exist."""
    stderr = run_shim(shim_env, argv).stderr.decode()
    assert "%s cannot be bounded by depth" % argv[0] in stderr
    assert "a total cannot be known without" in stderr
    assert "rg --max-depth" not in stderr
    assert "-exec %s" % argv[0] not in stderr
    if argv[0] == "ncdu":
        # bare ncdu in a batch job has no terminal: exit 1, nothing walked
        assert "walk-job -- ncdu -o FILE DIR" in stderr
        assert "ncdu -f FILE" in stderr
        assert "walk-job -- ncdu ..." not in stderr
    else:
        assert "walk-job -- %s ..." % argv[0] in stderr
        assert "-o FILE DIR" not in stderr
        assert "-f FILE" not in stderr
    if flags:
        assert flags in stderr
    else:
        assert "depth-looking" not in stderr


def test_an_ncdu_import_runs_the_real_tool(shim_env, tmp_path):
    """`ncdu -f FILE` walks nothing: the shim hands it to the real tool
    without a judgement, at an expensive operand (ADR-0043)."""
    stub = tmp_path / "ncdu"
    stub.write_text("#!/bin/sh\nprintf 'RAN ncdu\\n'\n")
    stub.chmod(0o755)
    env = {"PATH": "%s:%s:%s" % (shim_env["shim_dir"], tmp_path,
                                 shim_env["bin_dir"])}
    ran = run_shim(shim_env, ["ncdu", "-f", "export.json", "/scratch"],
                   env=env)
    assert ran.returncode == 0
    assert b"RAN ncdu" in ran.stdout
    refused = run_shim(shim_env, ["ncdu", "/scratch"], env=env)
    assert b"RAN ncdu" not in refused.stdout


def test_refusal_offers_a_different_tool_when_the_tool_has_no_bound(shim_env):
    stderr = run_shim(shim_env, ["grep", "-r", "pat", "/scratch"]).stderr.decode()
    assert "no depth flag" in stderr
    assert "rg --max-depth" in stderr


def test_refusal_does_not_recommend_locate(shim_env):
    for argv in (["find", "/scratch", "-name", "x"], ["du", "-sh", "/scratch"],
                 ["grep", "-r", "pat", "/scratch"], ["rg", "pat", "/home"]):
        assert "locate" not in run_shim(shim_env, argv).stderr.decode(), argv


def test_refusal_offers_the_device_bound_only_where_it_can_help(shim_env):
    descends = run_shim(shim_env, ["find", "/", "-name", "x"])
    assert descends.returncode == R.EXIT_REFUSED
    assert "-xdev" in descends.stderr.decode()
    on_mount = run_shim(shim_env, ["find", "/scratch", "-name", "x"])
    assert on_mount.returncode == R.EXIT_REFUSED
    assert "-xdev" not in on_mount.stderr.decode()
    grep = run_shim(shim_env, ["grep", "-r", "pat", "/"])
    assert grep.returncode == R.EXIT_REFUSED
    assert "keep the walk on the filesystem" not in grep.stderr.decode()


def test_refusal_names_the_most_severe_mount_a_descending_walk_enters(shim_env):
    stderr = run_shim(shim_env, ["find", "/", "-name", "x"]).stderr.decode()
    assert "would walk /home (wekafs)" in stderr or "would walk /scratch (wekafs)" in stderr
    assert "(nfs4)" not in stderr.splitlines()[0]


def test_refusal_admits_it_is_bypassable_and_names_the_sink(shim_env):
    """ADR-0001: a guardrail described as a sandbox invites reliance it
    cannot support. And if it claims overrides are recorded, it names where."""
    stderr = run_shim(shim_env, ["find", "/scratch", "-name", "x"]).stderr.decode()
    assert "advisory" in stderr
    assert "/usr/bin/find" in stderr
    assert R.ESCAPE_HATCH in stderr
    assert "recorded" in stderr
    assert "journalctl -t walk-blocker" in stderr
    assert "-o json" in stderr
    assert "_UID" in stderr


def test_refusal_has_no_placeholder_and_no_predecessor_name(shim_env):
    stderr = run_shim(shim_env, ["find", "/scratch", "-name", "x"]).stderr.decode()
    assert "@@" not in stderr
    assert "searchguard" not in stderr


# --------------------------------------------------------------------------
# depth handling the matrix cannot express
# --------------------------------------------------------------------------

def test_shim_honors_a_per_mount_depth_allowance(shim_env):
    """The compiled `/home` override at 4, from the fixture policy."""
    assert run_shim(shim_env, ["find", "/home/me", "-maxdepth", "4"]).returncode == 0
    assert run_shim(shim_env, ["tree", "-L", "4", "/home/me"]).returncode == 0
    assert run_shim(shim_env, ["find", "/home/me", "-maxdepth", "5"]).returncode == R.EXIT_REFUSED
    assert run_shim(shim_env, ["find", "/scratch", "-maxdepth", "4"]).returncode == R.EXIT_REFUSED
    assert run_shim(shim_env, ["find", "/home/me"]).returncode == R.EXIT_REFUSED


def test_shim_allows_a_depth_flag_with_nothing_left_in_argv(shim_env):
    result = run_shim(shim_env, ["find", "/scratch", "-maxdepth"])
    assert result.returncode == 0, result.stderr.decode()
    assert b"RAN" in result.stdout


def test_a_whitespace_padded_depth_agrees_with_the_table(shim_env, mounts, policy):
    argv = ["find", "/scratch", "-maxdepth", " 10", "-name", "x"]
    result = run_shim(shim_env, argv)
    assert result.returncode == 0, result.stderr.decode()
    assert R.check(argv, "/", mounts, policy) is None


def test_shim_and_table_agree_under_a_populated_depth_map(shim_env, mounts, policy, monkeypatch):
    """The seam on both sides: the table through Policy.from_env, the shim
    through the same variable."""
    seam = "/home=4:/archive=6"
    env = {R.DEPTH_BY_MOUNT_SEAM: seam}
    monkeypatch.setenv(R.DEPTH_BY_MOUNT_SEAM, seam)
    monkeypatch.delenv(R.FSTYPES_SEAM, raising=False)
    live = R.Policy.from_env(policy)
    cases = (
        [["find", "/home/me", "-maxdepth", d] for d in ("1", "2", "3", "4", "5", "9")]
        + [["find", "/archive", "-maxdepth", d] for d in ("2", "6", "7")]
        + [["find", "/scratch", "-maxdepth", d] for d in ("2", "4", "6")]
        + [["find", "/", "-maxdepth", d] for d in ("2", "3", "4", "6", "7")]
        + [["du", "-d", "4", "/home/me"], ["rg", "--max-depth", "4", "PAT", "/home/me"],
           ["tree", "-L", "4", "/home/me"], ["find", "/home/me"],
           ["find", "/var/log", "-maxdepth", "9"], ["find", "/", "-xdev", "-maxdepth", "9"]]
    )
    for argv in cases:
        table_refuses = R.check(argv, "/", mounts, live) is not None
        shim_refuses = run_shim(shim_env, argv, env=env).returncode == R.EXIT_REFUSED
        assert table_refuses == shim_refuses, argv


def test_the_descending_verdict_does_not_depend_on_mount_order(tmp_path, shim_env, policy):
    """Two mounts of one type tie for a walk from `/`; verdict AND named
    mount are pinned in both orders against both consumers."""
    tail = "nas:/archive /archive nfs4 rw 0 0\n"
    orders = {
        "scratch-first": "fast /scratch wekafs rw 0 0\nfast /home wekafs rw 0 0\n",
        "home-first": "fast /home wekafs rw 0 0\nfast /scratch wekafs rw 0 0\n",
    }
    seen = {}
    for label, body in orders.items():
        path = tmp_path / ("mounts-" + label)
        path.write_text("/dev/sda1 / ext4 rw 0 0\n" + body + tail)
        table = R.read_mounts(str(path), policy)
        for argv in (["find", "/", "-maxdepth", "4"], ["find", "/", "-maxdepth", "9"]):
            hit = R.check(argv, "/", table, policy)
            result = run_shim(shim_env, argv, env={"WALK_BLOCKER_MOUNTS": str(path)})
            stderr = result.stderr.decode()
            assert hit is not None, (label, argv)
            assert result.returncode == R.EXIT_REFUSED, (label, argv, stderr)
            named = stderr.split(" would walk ", 1)[1].split(" ", 1)[0]
            assert named == hit.mount, (label, argv)
            seen.setdefault(tuple(argv), set()).add(named)
    for argv, mounts_named in seen.items():
        assert len(mounts_named) == 1, (argv, mounts_named)


# --------------------------------------------------------------------------
# the escape hatch
# --------------------------------------------------------------------------

def test_escape_hatch_allows_and_is_audited(shim_env, tmp_path):
    audit = tmp_path / "audit.jsonl"
    result = run_shim(shim_env, ["find", "/scratch", "-name", "x"],
                      env={R.ESCAPE_HATCH: "1", "WALK_BLOCKER_AUDIT": str(audit)})
    assert result.returncode == 0
    assert b"RAN" in result.stdout
    assert audit.exists(), "an unaudited escape hatch measures nothing"
    entry = json.loads(audit.read_text().strip())
    assert entry["action"] == "escape_hatch"
    assert entry["tool"] == "find"
    assert entry["mount"] == "/scratch"
    assert entry["fs"] == "wekafs"
    assert entry["reason"] == "at_or_near_root"
    assert entry["layer"] == "shim"
    assert entry["uid"] == os.getuid()


def test_escape_hatch_sink_does_not_resolve_through_the_callers_path(rendered_shim):
    """A property of the generated code, asserted there: a runtime test
    cannot shadow an absolute path."""
    shim = rendered_shim["guard_text"]
    site = rendered_shim["site"]
    block = shim[shim.index("sg_audit_emit() {"):]
    block = block[:block.index("\n}\n")]

    assert "SG_LOGGER='%s'" % site["trusted_binaries"]["logger"] in shim
    assert '"$SG_LOGGER" --size "$SG_LOG_SIZE" -t walk-blocker' in block
    assert block.index('[ -x "$SG_LOGGER" ]') < block.index("elif command -v logger")
    assert "SG_AWK='%s'" % site["trusted_binaries"]["awk"] in shim
    assert "SG_ID='%s'" % site["trusted_binaries"]["id"] in shim
    assert "${USER" not in block
    assert "SG_J_USER" not in block
    assert "SG_J_UID=$sg_uid" in block
    assert "SG_DATE='%s'" % site["trusted_binaries"]["date"] in shim
    assert '"$SG_DATE" -u ' in block
    assert "$(date " not in block and "=$(date" not in block


def test_escape_hatch_falls_back_to_a_path_resolved_logger(shim_env, logger_stub):
    result = run_shim(
        shim_env, ["find", "/scratch", "-name", "x"],
        env={R.ESCAPE_HATCH: "1",
             "PATH": "%s:%s:%s" % (shim_env["shim_dir"], logger_stub["bin"], shim_env["bin_dir"])})
    assert result.returncode == 0
    assert b"RAN" in result.stdout
    logged = logger_stub["log"].read_text()
    assert "-t walk-blocker" in logged, "the fallback never ran"
    # The fallback asks for the same size as the trusted path; without it
    # logger's 1 KiB default cuts a long record mid-string (issue #114).
    assert logged.startswith("--size 8192 -t walk-blocker "), logged[:80]
    assert '"action":"escape_hatch"' in logged
    assert '"mount":"/scratch"' in logged


def test_escape_hatch_still_allows_when_no_logger_exists_at_all(shim_env, tmp_path):
    audit = tmp_path / "audit.jsonl"
    result = run_shim(shim_env, ["find", "/scratch", "-name", "x"],
                      env={R.ESCAPE_HATCH: "1", "WALK_BLOCKER_AUDIT": str(audit)})
    assert result.returncode == 0
    assert result.stderr == b"", result.stderr
    assert '"action":"escape_hatch"' in audit.read_text()


def test_escape_hatch_degrades_honestly_with_no_awk_to_escape_with(shim_variant, tmp_path):
    variant = shim_variant(SG_AWK="'/nonexistent/awk'")
    audit = tmp_path / "audit.jsonl"
    result = run_shim(variant, ["find", '/scratch/say"what', "-name", "x"],
                      env={R.ESCAPE_HATCH: "1", "WALK_BLOCKER_AUDIT": str(audit)})
    assert result.returncode == 0
    entry = json.loads(audit.read_text().strip())
    assert entry["action"] == "escape_hatch"
    assert "no awk" in entry["note"]
    assert "root" not in entry
    assert entry["tool"] == "find"


def _failing_awk(tmp_path):
    awk = tmp_path / "failing-awk"
    awk.write_text("#!/bin/sh\nexit 1\n")
    awk.chmod(0o755)
    return str(awk)


@pytest.mark.parametrize("awk", ["absent", "fails"])
@pytest.mark.parametrize("fstype,expected", [
    ('fuse.say"what', "unrepresentable"),
    ("fuse.back\\slash", "unrepresentable"),
    ("fuse." + "x" * 200, None),
])
def test_the_no_awk_record_never_interpolates_a_hostile_fstype(
        shim_variant, tmp_path, awk, fstype, expected):
    """The no-awk record runs whenever awk yields no record: none found, or
    one that fails. A FUSE subtype is chosen by whoever mounted it, so the
    fstype takes sg_report's character check and its bound, and the record
    still parses (issue #138)."""
    mounts = tmp_path / "mounts"
    mounts.write_text("/dev/sda1 / ext4 rw,relatime 0 0\n"
                      "srv:/export /scratch %s rw,relatime 0 0\n" % fstype)
    trusted_awk = "'/nonexistent/awk'" if awk == "absent" else _failing_awk(tmp_path)
    variant = shim_variant(SG_AWK=trusted_awk,
                           SG_MOUNTS_TRUSTED="'%s'" % mounts)
    audit = tmp_path / "audit.jsonl"
    result = run_shim(variant, ["find", "/scratch", "-name", "x"],
                      env={R.ESCAPE_HATCH: "1", "WALK_BLOCKER_AUDIT": str(audit)})
    assert result.returncode == 0, result.stderr.decode()
    lines = [line for line in audit.read_text().splitlines() if line.strip()]
    assert len(lines) == 1, lines
    entry = json.loads(lines[0])
    assert "no awk" in entry["note"], "the awk record ran, so the fallback was not tested"
    assert entry["action"] == "escape_hatch"
    assert entry["reason"] == "at_or_near_root"
    if expected is None:
        assert entry["fs"] == fstype[:128]
        assert entry["fs_truncated"] is True
    else:
        assert entry["fs"] == expected
        assert "fs_truncated" not in entry


@pytest.mark.parametrize("hostile,expected", [
    ('say"what', "unrepresentable"),
    ("t" * 200, None),
], ids=["quote", "over-long"])
def test_the_no_awk_record_never_interpolates_a_hostile_tool_name(
        shim_variant, tmp_path, hostile, expected):
    """The tool name is $0's basename, and any symlink to the shim sets it.
    The dir seam audits a binary resolution for any name, wrapped or not. A
    name outside the character set is replaced; one past 128 bytes is cut
    and marked, like the fstype."""
    variant = shim_variant(SG_AWK="'/nonexistent/awk'")
    os.symlink(os.path.join(variant["shim_dir"], "find"),
               os.path.join(variant["shim_dir"], hostile))
    # The seam names a PATH directory that holds the tool, so resolving with
    # and without it differs, which is what the dir seam audits.
    seam_dir = tmp_path / "seam-dir"
    seam_dir.mkdir()
    for d in (str(seam_dir), variant["bin_dir"]):
        stub = os.path.join(d, hostile)
        with open(stub, "w") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        os.chmod(stub, 0o755)
    audit = tmp_path / "audit.jsonl"
    result = run_shim(variant, [hostile],
                      env={"WALK_BLOCKER_SHIM_DIR": str(seam_dir),
                           "WALK_BLOCKER_AUDIT": str(audit),
                           "PATH": "%s:%s" % (seam_dir, variant["bin_dir"])})
    assert result.returncode == 0, result.stderr.decode()
    lines = [line for line in audit.read_text().splitlines() if line.strip()]
    assert len(lines) == 1, lines
    entry = json.loads(lines[0])
    assert entry["seam"] == "WALK_BLOCKER_SHIM_DIR"
    if expected is None:
        assert entry["tool"] == hostile[:128]
        assert entry["tool_truncated"] is True
    else:
        assert entry["tool"] == expected
        assert "tool_truncated" not in entry
    assert entry["fs"] == ""


def test_escape_hatch_says_nothing_when_the_file_sink_is_unwritable(shim_env, tmp_path):
    if os.getuid() == 0:
        pytest.skip("root can write anywhere; the unwritable branch is unreachable")
    locked = tmp_path / "locked"
    locked.mkdir(mode=0o500)
    result = run_shim(shim_env, ["find", "/scratch", "-name", "x"],
                      env={R.ESCAPE_HATCH: "1", "WALK_BLOCKER_AUDIT": str(locked / "audit.jsonl")})
    assert result.returncode == 0
    assert b"RAN" in result.stdout
    assert result.stderr == b"", result.stderr


@pytest.mark.parametrize("hostile,label", [
    ('/scratch/say"what', "a double quote"),
    ("/scratch/back\\slash", "a backslash"),
    ("/scratch/two\nlines", "a newline, which would split the record"),
    ('/scratch/x","user":"someone-else', "a field-forging payload"),
    ("/scratch/bell\x07", "a raw control character"),
])
def test_escape_hatch_record_is_valid_json_for_a_hostile_root(shim_env, tmp_path, hostile, label):
    audit = tmp_path / "audit.jsonl"
    result = run_shim(shim_env, ["find", hostile, "-name", "x"],
                      env={R.ESCAPE_HATCH: "1", "WALK_BLOCKER_AUDIT": str(audit)})
    assert result.returncode == 0
    lines = [line for line in audit.read_text().splitlines() if line.strip()]
    assert len(lines) == 1, "%s split the record into %d lines" % (label, len(lines))
    entry = json.loads(lines[0])
    assert entry["action"] == "escape_hatch"
    assert entry["uid"] == os.getuid()
    assert entry["root"].startswith("/scratch/")


# --------------------------------------------------------------------------
# the two mount readers
# --------------------------------------------------------------------------

MOUNT_READER_CASES = [
    ("find-at-the-mount-point", ["find", "/scratch", "-name", "x"], True),
    ("find-descending-into-one", ["find", "/", "-name", "x"], True),
    ("find-on-a-cheap-tree", ["find", "/var/log", "-name", "x"], False),
    ("find-deep-enough-to-be-scoped", ["find", "/scratch/runs/set-01", "-name", "x"], False),
    ("device-bound-from-slash", ["find", "/", "-xdev", "-name", "x"], False),
    ("grep-recursive-on-a-home", ["grep", "-r", "pat", "/home"], True),
    ("home-allowance-honored", ["find", "/home/me", "-maxdepth", "4"], False),
]


@pytest.mark.parametrize("case_id,argv,expected", MOUNT_READER_CASES,
                         ids=[c[0] for c in MOUNT_READER_CASES])
def test_the_sh_mount_reader_agrees_with_the_awk_one(shim_variant, case_id, argv, expected):
    """awk reads the table because dash's `read` is one syscall per byte; the
    sh loop stays for a host without awk, and the two must agree."""
    variant = shim_variant(SG_AWK="'/nonexistent/awk'")
    result = run_shim(variant, argv)
    assert (result.returncode == R.EXIT_REFUSED) is expected, (case_id, result.stderr.decode())


def test_both_mount_readers_skip_a_malformed_short_line(shim_variant, tmp_path):
    mounts = tmp_path / "mounts"
    mounts.write_text("/dev/sda1 / ext4 rw,relatime 0 0\n"
                      "fast /scratch wekafs rw,relatime 0 0\n"
                      "broken /threefield ext4\n"
                      "broken /twofield\n")
    for awk in (None, "'/nonexistent/awk'"):
        variant = shim_variant(**({"SG_AWK": awk} if awk else {}))
        env = {"WALK_BLOCKER_MOUNTS": str(mounts)}
        for short in ("/twofield", "/threefield"):
            result = run_shim(variant, ["find", short, "-name", "x"], env=env)
            assert result.returncode == 0, (awk, short, result.stderr.decode())
        result = run_shim(variant, ["find", "/scratch", "-name", "x"], env=env)
        assert result.returncode == R.EXIT_REFUSED, (awk, result.stderr.decode())


def _utf8_locale():
    """A UTF-8 locale this machine has, or None."""
    try:
        listed = subprocess.run(["locale", "-a"], capture_output=True,
                                text=True, errors="replace").stdout.split()
    except OSError:
        return None
    for want in ("en_US.utf8", "en_US.UTF-8", "C.utf8", "C.UTF-8"):
        if want in listed:
            return want
    return next((name for name in listed
                 if name.lower().endswith((".utf8", ".utf-8"))), None)


@pytest.mark.parametrize("shell", ("dash", "bash"))
@pytest.mark.parametrize("reader", ("awk", "sh"))
def test_both_mount_readers_judge_a_non_utf8_source_alike_in_a_utf8_locale(
        shim_variant, rendered_shim, tmp_path, policy, shell, reader):
    """Issue #162. The reader's awk ran in the caller's locale, and under a
    UTF-8 one gawk's `^[^/]+:` does not match a source whose bytes before
    the colon are not valid UTF-8: the awk reader called this remote mount,
    of a type the site does not list, cheap, and sg_classify, which matches
    bytes, called it expensive. Both readers, both shells, one answer, and
    it is the table's. Mutation: drop the reader's `LC_ALL=C` and the awk
    cases fail."""
    from conftest import shim_invocation

    locale = _utf8_locale()
    if locale is None:
        pytest.skip("no UTF-8 locale is installed, so the caller's locale "
                    "cannot be made one")
    real = shutil.which(shell)
    if real is None:
        pytest.skip("%s is not installed" % shell)
    mounts = tmp_path / "mounts"
    mounts.write_bytes(b"/dev/sda1 / ext4 rw,relatime 0 0\n"
                       b"\377h:/e /mnt/b xfs rw 0 0\n")
    # The table's answer, which both readers must give.
    assert R.classify_mount(("\udcffh:/e", "/mnt/b", "xfs", "rw"), policy) == "expensive"

    awk = _sg_var(rendered_shim["guard_text"], "SG_AWK")
    if reader == "awk":
        if not os.access(awk, os.X_OK):
            pytest.skip("the shim's trusted awk %s is not here" % awk)
        # Precondition: this awk, in this locale, misses the byte source. One
        # that matches it anyway cannot show the defect.
        probe = subprocess.run(
            [awk, "$1 ~ /^[^\\/]+:/ { print \"match\" }", str(mounts)],
            capture_output=True, env={"LC_ALL": locale})
        if b"match" in probe.stdout:
            pytest.skip("%s matches a non-UTF-8 source under %s, so it cannot "
                        "show the defect" % (awk, locale))
        variant = shim_variant()
    else:
        variant = shim_variant(SG_AWK="'/nonexistent/awk'")

    as_sh = tmp_path / ("as-sh-" + shell)
    as_sh.mkdir()
    os.symlink(real, str(as_sh / "sh"))
    command, environ, cwd = shim_invocation(
        variant, ["find", "/mnt/b", "-name", "x"],
        env={"WALK_BLOCKER_MOUNTS": str(mounts), "LC_ALL": locale})
    result = subprocess.run([str(as_sh / "sh")] + command, env=environ,
                            cwd=cwd, capture_output=True)
    assert result.returncode == R.EXIT_REFUSED, (
        "the %s reader under %s in %s did not guard the remote mount: %r"
        % (reader, shell, locale, result.stderr.decode(errors="replace")))


# Issue #163. Bytes the kernel leaves unescaped in a mount table, and that
# are not UTF-8: a source byte before a `host:` colon on a type the policy
# does not list (remote by the source alone), a mount point byte on a listed
# type, and a source byte on a local row that has no colon.
NON_UTF8_TABLE = (b"/dev/sda1 / ext4 rw,relatime 0 0\n"
                  b"\377h:/e /mnt/b xfs rw 0 0\n"
                  b"fast /mnt/\377c wekafs rw 0 0\n"
                  b"local\377 /mnt/d ext4 rw 0 0\n")


def test_read_mounts_returns_on_a_non_utf8_table(tmp_path, policy):
    """A strict decode raised UnicodeDecodeError, which is not the OSError
    read_mounts catches, so the reaper's poll ended with no record. Each row
    is decoded as os.fsdecode() decodes a path: an undecodable byte is a lone
    surrogate, so the mount point compares equal to a cwd os.readlink()
    returns, and the other fields still classify. Mutation: open the table in
    text mode and this raises."""
    mounts = tmp_path / "mounts"
    mounts.write_bytes(NON_UTF8_TABLE)
    assert R.read_mounts(str(mounts), policy) == [
        ("/mnt/\udcffc", "wekafs", "fast", "rw"),
        ("/mnt/b", "xfs", "\udcffh:/e", "rw"),
    ]
    assert os.fsencode("/mnt/\udcffc") == b"/mnt/\377c"


@pytest.mark.parametrize("locale", ("C", "utf8"))
@pytest.mark.parametrize("reader", ("awk", "sh"))
def test_the_table_and_the_shim_class_a_non_utf8_table_alike(
        shim_variant, tmp_path, policy, reader, locale):
    """Issue #163, against issue #162's readers. Every row of the non-UTF-8
    table gets one answer from read_mounts() and check() and from the shim's
    awk and sh readers, under the C locale and a UTF-8 one: the byte source
    of an unlisted type is guarded, the byte mount point of a listed type is
    guarded, the local row with a byte in its source is not."""
    if locale == "utf8":
        locale = _utf8_locale()
        if locale is None:
            pytest.skip("no UTF-8 locale is installed")
    mounts = tmp_path / "mounts"
    mounts.write_bytes(NON_UTF8_TABLE)
    table = R.read_mounts(str(mounts), policy)
    variant = (shim_variant() if reader == "awk"
               else shim_variant(SG_AWK="'/nonexistent/awk'"))
    for root, guarded in (("/mnt/b", True), ("/mnt/\udcffc", True),
                          ("/mnt/d", False)):
        argv = ["find", root, "-name", "x"]
        assert (R.check(argv, "/", table, policy) is not None) is guarded, root
        # subprocess encodes the surrogate back to the byte the table holds.
        result = run_shim(variant, argv,
                          env={"WALK_BLOCKER_MOUNTS": str(mounts),
                               "LC_ALL": locale})
        assert result.returncode == (R.EXIT_REFUSED if guarded else 0), (
            root, reader, locale, result.stderr.decode(errors="replace"))


# Issue #172. Characters str.split() treats as whitespace and the kernel
# leaves unescaped, each inside a `host:` source of a type the policy does not
# list: \v and \f, and U+00A0 and U+0085 as UTF-8.
ODD_SPACE_TABLE = (b"/dev/sda1 / ext4 rw,relatime 0 0\n"
                   b"h\x0b:/e /mnt/v xfs rw 0 0\n"
                   b"h\x0c:/e /mnt/f xfs rw 0 0\n"
                   b"h\xc2\xa0:/e /mnt/n xfs rw 0 0\n"
                   b"h\xc2\x85:/e /mnt/x xfs rw 0 0\n")


@pytest.mark.parametrize("locale", ("C", "utf8"))
@pytest.mark.parametrize("reader", ("awk", "sh"))
def test_the_table_splits_mount_fields_as_the_shim_does(
        shim_variant, tmp_path, policy, reader, locale):
    """Issue #172. The shim's readers split a mount line on space and tab
    only; read_mounts() used str.split(), which also splits on \\v, \\f,
    U+00A0, U+0085 and more. A source holding one of them read as two
    fields, every later field shifted, and the remote mount the shim refuses
    was not in the reaper's table at all. Mutation: put str.split() back and
    the table loses every row."""
    if locale == "utf8":
        locale = _utf8_locale()
        if locale is None:
            pytest.skip("no UTF-8 locale is installed")
    mounts = tmp_path / "mounts"
    mounts.write_bytes(ODD_SPACE_TABLE)
    table = R.read_mounts(str(mounts), policy)
    assert sorted(row[0] for row in table) == [
        "/mnt/f", "/mnt/n", "/mnt/v", "/mnt/x"], table
    variant = (shim_variant() if reader == "awk"
               else shim_variant(SG_AWK="'/nonexistent/awk'"))
    for root in ("/mnt/v", "/mnt/f", "/mnt/n", "/mnt/x"):
        argv = ["find", root, "-name", "x"]
        assert R.check(argv, "/", table, policy) is not None, root
        result = run_shim(variant, argv,
                          env={"WALK_BLOCKER_MOUNTS": str(mounts),
                               "LC_ALL": locale})
        assert result.returncode == R.EXIT_REFUSED, (
            root, reader, locale, result.stderr.decode(errors="replace"))


def test_the_shim_ignores_a_whitespace_escaped_mount_and_the_table_does_not(
        shim_env, tmp_path, policy):
    """A DOCUMENTED divergence, pinned so it stays documented. /proc/mounts
    octal-escapes whitespace in a mount point; sh cannot unescape it without
    a fork, so the shim skips such a mount and the table keeps it. Layer 1
    allows, Layer 2 reports -- the safe direction."""
    mounts = tmp_path / "mounts"
    mounts.write_text("/dev/sda1 / ext4 rw,relatime 0 0\n"
                      "fast /data/my\\040dir wekafs rw,relatime 0 0\n")
    result = run_shim(shim_env, ["find", "/data/my dir", "-name", "x"],
                      env={"WALK_BLOCKER_MOUNTS": str(mounts)})
    assert result.returncode == 0, "the shim skips a mount it cannot unescape"
    table = R.read_mounts(str(mounts), policy)
    assert [row[0] for row in table] == ["/data/my dir"]
    assert R.check(["find", "/data/my dir", "-name", "x"], "/var/tmp", table, policy) is not None


def test_a_failing_awk_falls_back_rather_than_reading_as_no_mounts(rendered_shim):
    """awk that RUNS AND FAILS returns an empty string, and an empty
    expensive-mount list means every walk is allowed. Asserted on the
    generated code: the awk branch returns only on success and clears the
    variable before the sh reader runs."""
    shim = rendered_shim["guard_text"]
    start = shim.index("sg_load_mounts() {")
    block = shim[start:shim.index("\n}\n", start)]
    assert "&& return 0" in block
    awk_call = block.index('"$SG_AWK"')
    guard = block.index("&& return 0", awk_call)
    reset = block.index("sg_expensive=''", guard)
    assert reset > guard
    assert "while read -r sg_dev sg_mnt sg_fs sg_opts sg_rest" in block
    # ...and the lists reach awk through the environment, never `-v`, which
    # would process the `\.` in the ERE list as an escape sequence.
    assert "-v " not in block[awk_call - 200:awk_call + 200]
    assert 'ENVIRON["SG_R_RELIST"]' in block


def test_the_mount_reader_opens_only_the_mount_table(rendered_shim):
    """Before sg_exec_real the shim reads one file. Every redirection-from and
    every file argument in the pre-exec regions names $SG_MOUNTS (ADR-0015)."""
    lines = rendered_shim["guard_text"].splitlines()
    end = next(i for i, line in enumerate(lines) if line.startswith("# --- refuse"))
    opens = [line for line in lines[:end]
             if re.search(r"(?<![0-9&>])<\s*\"?\$", line) and not line.strip().startswith("#")]
    assert opens, "expected the sh reader's redirection"
    for line in opens:
        assert '"$SG_MOUNTS"' in line, line
    awk_files = [line for line in lines[:end] if "}' " in line and "2>/dev/null)" in line]
    for line in awk_files:
        assert '"$SG_MOUNTS"' in line, line


# --------------------------------------------------------------------------
# the fork-free regions
# --------------------------------------------------------------------------

def _strip_arithmetic(code):
    """`$(( ... ))` removed, balanced, so the fork scan never sees one --
    unless a real substitution is nested inside it, in which case the bytes
    are left alone and the line is flagged."""
    out = []
    i = 0
    while i < len(code):
        if code.startswith("$((", i):
            depth = 0
            j = i + 1
            while j < len(code):
                if code[j] == "(":
                    depth += 1
                elif code[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            if j >= len(code):
                out.append(code[i:])
                break
            inner = _strip_arithmetic(code[i + 3:j - 1])
            if "$(" in inner or "`" in inner:
                out.append(code[i:j + 1])
            i = j + 1
            continue
        out.append(code[i])
        i += 1
    return "".join(out)


# A `case` arm's pattern, which may carry `|` as alternation and, inside
# single quotes, any character at all. The character class stops at anything
# that could open a substitution, so `x=$(a | b)` is never mistaken for one.
_CASE_ARM = re.compile(r"^\s*(?:'[^']*'|[^()`$'])*\)")


def _fork_offenses(line):
    """Why one shim line would fork, or () if it would not."""
    code = line.split("#", 1)[0] if not line.strip().startswith("#") else ""
    code = _strip_arithmetic(code)
    arm = _CASE_ARM.match(code)
    if arm:
        code = code[arm.end():]
    found = []
    if "$(" in code or "`" in code:
        found.append("command substitution")
    if "|" in re.sub(r"\|\|", "", code):
        found.append("pipeline")
    return tuple(found)


def _regions(shim):
    """The three pre-exec regions: the prologue, the helpers, the fast path.
    sg_resolve, sg_audit_emit and sg_exec_real sit between the first two and
    are outside on purpose -- the last two fork by design, after the decision."""
    def marker(prefix):
        return next(i for i, line in enumerate(shim) if line.startswith(prefix))
    prologue_end = marker("# --- resolve the real binary")
    helpers = marker("# --- fork-free helpers")
    helpers_end = marker("# --- end fork-free helpers")
    start = marker("# --- fast path")
    end = marker("# --- path handling")
    assert 0 < prologue_end < helpers < helpers_end < start < end
    assert helpers_end + 1 == start, "a gap opened between the helper region and the fast path"
    return ((0, prologue_end), (helpers, helpers_end), (start, end))


def test_the_fast_path_forks_nothing(rendered_shim):
    """The whole argument for `sh` over Python (ADR-0015): everything before
    `sg_exec_real` costs a parse and no processes. Asserted over three
    regions, because the pre-exec code is not contiguous: the prologue that
    reads the seams, the helpers the fast path calls, and the fast path."""
    shim = rendered_shim["guard_text"].splitlines()
    regions = _regions(shim)
    (p0, p1), (h0, h1), (f0, f1) = regions
    assert any(line.startswith("sg_glob_to_ere()") for line in shim[p0:p1])
    assert any(line.startswith("sg_depth_seam()") for line in shim[p0:p1])
    assert any(line.startswith("sg_take_digits()") for line in shim[h0:h1])
    assert any(line.startswith("# --- bounded?") for line in shim[f0:f1])
    for lo, hi in regions:
        assert not any(line.startswith("sg_exec_real()") for line in shim[lo:hi])
        assert not any(line.startswith("sg_audit_emit()") for line in shim[lo:hi])
    offenders = []
    for lo, hi in regions:
        for lineno, line in enumerate(shim[lo:hi], start=lo + 1):
            for why in _fork_offenses(line):
                offenders.append((lineno, why, line.strip()))
    assert offenders == [], "nothing before sg_exec_real may fork; found %d: %s" % (
        len(offenders), offenders[:4])


def test_the_fast_path_fork_check_can_actually_fail():
    """A guard whose only evidence is that nothing triggered it is not
    tested: the same predicate, over lines that must and must not trip it."""
    assert _fork_offenses("sg_x=$(date)") == ("command substitution",)
    assert _fork_offenses("sg_x=`date`") == ("command substitution",)
    assert _fork_offenses("printf x | cat") == ("pipeline",)
    assert _fork_offenses('[ -n "$x" ] || return 1') == ()
    assert _fork_offenses("    ''|*[!0-9]*) sg_v='' ;;") == ()
    assert _fork_offenses("# a comment with $( and | in it") == ()
    assert _fork_offenses("    foo) printf x | cat ;;") == ("pipeline",)
    assert _fork_offenses("    sg_x=$(a | b)") == ("command substitution", "pipeline")
    assert _fork_offenses("sg_n=$((sg_n + 1))") == ()
    assert _fork_offenses("    --*) sg_rl_n=$((sg_rl_n + 1)) ;;") == ()
    assert _fork_offenses("sg_m=$((a | b))") == ()
    assert _fork_offenses("sg_n=$((sg_n + 1)); sg_d=$(date)") == ("command substitution",)
    assert _fork_offenses("sg_x=$(( $(date) ))") == ("command substitution",)
    assert _fork_offenses("sg_x=$(( $((1 + 2)) + 3 ))") == ()
    assert _fork_offenses("sg_x=$((1+2") == ("command substitution",)
    # A quoted metacharacter in a case pattern is a pattern, not a pipe or a
    # substitution -- the glob converter's arm -- and the body is still read.
    assert _fork_offenses("            '.'|'('|')'|'$'|'|'|'\\') sg_ere=\"$sg_ere\\\\$sg_ge_c\" ;;") == ()
    assert _fork_offenses("            '('|'|') sg_x=$(date) ;;") == ("command substitution",)
    assert _fork_offenses("            '|') printf x | cat ;;") == ("pipeline",)


def test_the_fork_check_would_catch_an_injected_fork(rendered_shim):
    """Inject a substitution into each region and confirm the scan sees it."""
    shim = rendered_shim["guard_text"].splitlines()
    for lo, hi in _regions(shim):
        target = next(i for i in range(lo + 1, hi) if shim[i].startswith("    ") and "=" in shim[i]
                      and not shim[i].strip().startswith("#"))
        mutated = list(shim)
        mutated[target] = "    sg_injected=$(date)"
        hits = [i for i in range(lo, hi) if _fork_offenses(mutated[i])]
        assert hits == [target], (lo, hi, hits)


# --------------------------------------------------------------------------
# the same claim, from execution rather than from the text
# --------------------------------------------------------------------------
#
# The scan above reasons about generated shell. It cannot see a construct it
# was never taught to look for -- a builtin that forks under one shell and
# not another, a here-string, a `read` from a process substitution -- so the
# claim is also asserted the only way that cannot be fooled by wording: run
# the thing and count the clones. The two checks stay side by side because
# they fail on different mistakes. The text one runs everywhere and names the
# offending line; this one needs `strace` and ptrace permission, and names
# only that something forked.
#
# What it asserts is the design as written, not a slogan: the fast path
# creates NO process, and the mount read creates exactly the ONE
# `sg_load_mounts` documents -- the awk that parses the table in a single
# pass. A second process on that path, or any process on the fast path, is
# the finding. Measured here rather than assumed: the fork the mount read
# makes is real and visible in every trace this test takes.

# `execve` is here to find the boundary -- everything the shim does happens
# before it execs the real tool -- and to say WHICH process each clone
# became. `open`/`openat` are here so "reaches the mount helper" is a fact
# this test checks rather than a claim its name makes.
_TRACED_SYSCALLS = "clone,clone3,vfork,fork,execve,open,openat"
_FORKING = ("clone", "clone3", "vfork", "fork")

# `12345 openat(...)` when more than one process is traced, `openat(...)`
# when only one is -- which is the difference this test is measuring, so the
# parser cannot assume either.
_TRACE_LINE = re.compile(r"^(?:\d+\s+)?([a-z_0-9]+)\(")


def _shell_as_sh(tmp_path, shell):
    """`shell` reachable under the name `sh`.

    Through a symlink, not an argument: bash turns on POSIX mode from the
    BASENAME it was invoked as, so `bash script` and `sh script` are two
    different shells and only the second is the one a login node runs.
    """
    real = shutil.which(shell)
    if real is None:
        pytest.skip("%s is not installed, so the execution-based fork check "
                    "cannot run under it" % shell)
    directory = tmp_path / ("as-sh-" + shell)
    directory.mkdir()
    link = directory / "sh"
    os.symlink(real, str(link))
    return str(link)


def _trace_shim(tmp_path, shell, shim_env, argv, cwd, label, env=None):
    """The shim run under strace; returns (syscall lines, stdout).

    Skips -- once, loudly, with the reason -- when strace is absent or
    ptrace is not permitted, which is the ordinary state of a hardened
    container and not a reason to fail a suite. `env` is merged into the
    shim's environment the way run_shim() merges it.
    """
    strace = shutil.which("strace")
    if strace is None:
        pytest.skip("strace is not on PATH; the execution-based fork check "
                    "needs it (the text-based one still ran)")
    trace_path = tmp_path / ("trace-%s.txt" % label)
    command, environ, real_cwd = conftest.shim_invocation(
        shim_env, argv, cwd=cwd, env=env)
    try:
        proc = subprocess.run(
            [strace, "-f", "-e", "trace=" + _TRACED_SYSCALLS,
             "-o", str(trace_path), shell] + command,
            capture_output=True, env=environ, cwd=real_cwd, input=b"")
    except PermissionError as exc:
        pytest.skip("strace could not be run here (%s); the execution-based "
                    "fork check needs ptrace permission" % exc)
    stderr = proc.stderr.decode("utf-8", "replace")
    first_line = (stderr.strip().splitlines() or ["no output"])[0]
    text = trace_path.read_text(errors="replace") if trace_path.exists() else ""
    if "ptrace" in stderr.lower() or "execve(" not in text:
        pytest.skip("strace exited %d without a usable trace (%s); the "
                    "execution-based fork check needs ptrace permission"
                    % (proc.returncode, first_line))
    lines = []
    for line in text.splitlines():
        match = _TRACE_LINE.match(line)
        if match:
            lines.append((match.group(1), line))
    return lines, proc.stdout.decode("utf-8", "replace")


def _sg_awk(guard_text):
    """The trusted awk the shim was stamped with, unquoted."""
    return _sg_var(guard_text, "SG_AWK")


def _sg_var(guard_text, name):
    """One of the shim's stamped trusted-binary constants, unquoted."""
    value = re.search(r"^%s=(.*)$" % name, guard_text, re.M).group(1).strip()
    return value.strip("'\"")


_EXECVE_PROGRAM = re.compile(r'^(?:\d+\s+)?execve\("([^"]*)"')


def _programs_run(lines):
    """The programs that actually started, in order, after the shell itself.

    A failed execve is not a program: dash searches PATH by attempting
    execve in each directory and leaves an ENOENT line per miss, where bash
    stats first. The refusal test arranges its PATH so no miss occurs, and
    this filter is the second line of defense for a whole line; a miss
    strace splits across `<unfinished ...>` and `<... resumed>` would not be
    caught here, which is why the arrangement comes first.
    """
    started = [line for name, line in lines
               if name == "execve" and "= -1" not in line]
    return [_EXECVE_PROGRAM.match(line).group(1) for line in started][1:]


@pytest.mark.parametrize("shell", ("dash", "bash"))
@pytest.mark.parametrize("case", ("fast-path", "reaches-the-mount-table"))
def test_the_shim_creates_no_process_the_design_does_not_document(
        tmp_path, shim_env, rendered_shim, shell, case):
    """Clones before the real tool is exec'd, counted rather than argued.

    Two argvs, because they leave the shim by different doors: one decided
    in the fast path, which never looks at a mount and must create nothing
    at all, and one allowed only after the mount table has been read, which
    may create exactly the one process `sg_load_mounts` explains and no
    other. Both under dash and under bash-as-sh, because a builtin that
    forks in one shell and not the other is precisely what the text scan
    cannot see.
    """
    if case == "fast-path":
        # grep only traverses when told to, and it was not told to.
        argv = ["grep", "needle", "/tmp/haystack"]
    else:
        # Recursive, so the root has to be CLASSIFIED before it can be
        # allowed -- which is the mount table, read. A merely depth-bounded
        # argv would not do: the global ceiling settles that one without the
        # table ever being opened, which is what makes this row distinct.
        argv = ["grep", "-r", "needle", "/tmp/cheap"]

    lines, stdout = _trace_shim(
        tmp_path, _shell_as_sh(tmp_path, shell), shim_env, argv,
        cwd="/home/someone", label="%s-%s" % (shell, case))

    assert "RAN " in stdout, (
        "the run was refused, so it never reached the exec this test is "
        "about: %r" % stdout)

    # The real tool, not the second execve: on the mount-table path the
    # second execve is the awk, and a boundary that moves when the shim
    # changes would quietly stop asserting anything.
    real_tool = os.path.join(shim_env["bin_dir"], argv[0])
    before = []
    for name, line in lines:
        if name == "execve" and ('"%s"' % real_tool) in line:
            break
        before.append((name, line))
    else:
        raise AssertionError("no execve of %s in the trace: %s"
                             % (real_tool, [ln for _n, ln in lines][:12]))

    opened = [line for name, line in before if name in ("open", "openat")]
    reached = any(shim_env["mounts"] in line for line in opened)
    if case == "fast-path":
        assert not reached, (
            "the fast-path argv read the mount table, so the two rows are no "
            "longer distinct: %s" % opened)
    else:
        assert reached, (
            "this argv was supposed to reach the mount helper and did not, "
            "so it proves only what the fast-path row already proves: %s"
            % opened)

    created = [line for name, line in before if name in _FORKING]
    execed = [line for name, line in before if name == "execve"][1:]

    # WHICH programs ran, first: that is the shell-independent claim, and
    # the one a fork the text scan cannot see would break. The only
    # documented exception is the trusted awk `sg_load_mounts` runs once
    # over the table, and it may appear only on the path that reads it.
    # Counting the awk execs rather than hard-coding one keeps the row
    # honest where SG_AWK does not exist and the pure-sh reader runs
    # instead: there the answer is zero on both paths.
    awk = _sg_awk(rendered_shim["guard_text"])
    documented = [line for line in execed if ('"%s"' % awk) in line]
    assert execed == documented, (
        "a program the design does not document ran before the real tool "
        "under %s: %s" % (shell, [ln for ln in execed if ln not in documented]))
    if case == "fast-path":
        assert documented == [], (
            "the fast path ran the mount-table awk: %s" % documented)
        assert created == [], (
            "%d process(es) created on the fast path under %s -- ADR-0015's "
            "whole argument for `sh`: %s" % (len(created), shell, created[:4]))
        return

    # HOW MANY, second, and this one is shell-dependent by a measured
    # constant: for `sg_expensive=$(... awk ...)` dash forks once and exec's
    # the awk in the child, while bash forks a subshell for the command
    # substitution and then forks again to run the command in it. One extra
    # process on the way to the same single read, never two -- a third would
    # be a fork nothing here explains.
    assert len(created) <= len(documented) + 1, (
        "%d process(es) created before the exec of the real tool under %s "
        "for %d documented read(s): %s"
        % (len(created), shell, len(documented), created[:4]))


# --------------------------------------------------------------------------
# the renderer's contract with its templates
# --------------------------------------------------------------------------

def test_no_placeholder_survives(rendered_shim):
    assert "@@" not in rendered_shim["guard_text"]
    assert "@@" not in rendered_shim["names_text"]


def test_every_placeholder_in_the_templates_is_one_the_renderer_fills(policy, node_fs):
    site = conftest.make_site(node_fs["mounts"])
    filled = set(render.substitutions(policy, site, __version__)) | {"@@WRAPPED_NAMES@@"}
    assert filled == render.placeholders()


def test_the_templates_use_no_placeholder_outside_the_documented_set(rendered_shim):
    expected = {
        "@@CASES@@", "@@FSTYPES@@", "@@REMOTE_FSTYPES_RE@@", "@@REMOTE_PROXY@@",
        "@@MOUNT_OVERRIDES@@", "@@MAXDEPTH@@", "@@UNSCOPED_DEPTH@@",
        "@@DEPTH_ALLOWANCE_MAX@@", "@@MOUNTS_DEFAULT@@", "@@LOGGER@@", "@@AWK@@",
        "@@ID@@", "@@DATE@@", "@@ESCAPE@@", "@@EXIT@@", "@@BIN_DIR@@", "@@GUIDE_PATH@@",
        "@@DISPLAY_NAME@@", "@@DOCS_LINE@@", "@@CONTACT_LINE@@", "@@MIN_JOB_AGE@@",
        "@@EXTRA_JOB_TOOLS@@", "@@VERSION@@", "@@FIND_PREFIX@@",
        "@@FIND_VALUE_LEAD@@", "@@FIND_GLUED@@", "@@WRAPPED_NAMES@@",
    }
    assert render.placeholders() == expected


def test_a_value_that_would_close_the_single_quotes_fails_the_render(policy, node_fs):
    """`SG_VERSION='...'` sits above sg_exec_real; a quote in the value closes
    the string and executes the rest. Refused at build, not escaped."""
    site = conftest.make_site(node_fs["mounts"])
    for bad in ("0.1.0'; echo PWNED; :'", "0.1.0\\", "0.1.0\n"):
        with pytest.raises(render.RenderError):
            render.render_shim(policy, site, bad)
    quoted = conftest.make_site(node_fs["mounts"])
    quoted["trusted_binaries"]["awk"] = "/usr/bin/aw'k"
    with pytest.raises(render.RenderError):
        render.render_shim(policy, quoted, __version__)
    with pytest.raises(render.RenderError):
        render.render_shim(policy.replace(mounts={"/a b": ("cheap", None)}), site, __version__)


def test_the_case_arms_come_from_the_wrapped_profiles_only(rendered_shim):
    """A tool the site leaves alone gets no arm and no name: both artifacts
    are built from wrapped_profiles(), so they cannot drift apart."""
    site = rendered_shim["site"]
    names = rendered_shim["names_text"].split("SG_WRAPPED_NAMES='", 1)[1].split("'")[0].split()
    assert tuple(names) == R.wrapped_names(set(site["shim"]["unwrapped_tools"]))
    for name in ("fzf", "sk"):
        assert name not in names
        assert re.search(r"^    (?:[a-z]+\|)*%s(?:\|[a-z]+)*\)$" % name,
                         rendered_shim["guard_text"], re.M) is None
    for name in names:
        assert re.search(r"^    (?:[a-z]+\|)*%s(?:\|[a-z]+)*\)$" % name,
                         rendered_shim["guard_text"], re.M), name


def test_the_unwrapped_list_is_site_configuration(make_shim_env):
    env = make_shim_env(**{"shim.unwrapped_tools": ["fzf", "sk", "du"]})
    names = env["rendered"]["names_text"]
    # A whole word: `dust` and `ncdu` are wrapped and contain "du".
    assert not re.search(r"\bdu\b", names)
    assert re.search(r"\bdust\b", names)
    assert "grep" in names
    assert not os.path.exists(os.path.join(env["shim_dir"], "du"))
    assert "    du)" not in env["rendered"]["guard_text"]


def test_fzf_and_sk_are_never_wrapped_by_default(shim_env):
    assert not os.path.exists(os.path.join(shim_env["shim_dir"], "fzf"))
    assert not os.path.exists(os.path.join(shim_env["shim_dir"], "sk"))
    assert "fzf" in R.PROFILE_BY_NAME and "sk" in R.PROFILE_BY_NAME


def test_unknown_tool_is_passed_through(shim_env, tmp_path):
    """The dispatcher has no opinion about a name it does not carry."""
    stub = tmp_path / "othertool"
    stub.write_text("#!/bin/sh\nprintf 'RAN other\\n'\n")
    stub.chmod(0o755)
    os.symlink(os.path.join(shim_env["shim_dir"], "find"), str(tmp_path / "shim-othertool"))
    os.rename(str(tmp_path / "shim-othertool"), os.path.join(shim_env["shim_dir"], "othertool"))
    try:
        result = run_shim(shim_env, ["othertool", "-r", "/scratch"],
                          env={"PATH": "%s:%s:%s" % (shim_env["shim_dir"], tmp_path, shim_env["bin_dir"])})
        assert result.returncode == 0
        assert b"RAN other" in result.stdout
    finally:
        os.unlink(os.path.join(shim_env["shim_dir"], "othertool"))


def test_the_shim_reads_exactly_the_documented_seams(rendered_shim):
    """ADR-0013: the set of WALK_BLOCKER_* names the shim reads is a closed
    list, and a new one is a test failure and a decision."""
    read = set(re.findall(r"\$\{?(WALK_BLOCKER_[A-Z_]+)", rendered_shim["guard_text"]))
    assert read == {"WALK_BLOCKER_UNSCOPED", "WALK_BLOCKER_MOUNTS", "WALK_BLOCKER_FSTYPES",
                    "WALK_BLOCKER_DEPTH_BY_MOUNT", "WALK_BLOCKER_SHIM_DIR", "WALK_BLOCKER_AUDIT"}
    assert R.ESCAPE_HATCH in read and R.FSTYPES_SEAM in read and R.DEPTH_BY_MOUNT_SEAM in read
    header = rendered_shim["guard_text"][:rendered_shim["guard_text"].index("set -f")]
    for name in read:
        assert name in header, "%s is read but not inventoried in the header" % name


def test_the_rendered_shim_carries_no_predecessor_name(rendered_shim):
    for text in (rendered_shim["guard_text"], rendered_shim["names_text"]):
        assert "searchguard" not in text.lower()
        assert "@@" not in text


def test_the_rendered_artifacts_are_shellcheck_clean(rendered_shim):
    if shutil.which("shellcheck") is None:
        pytest.skip("shellcheck not on PATH")
    run = subprocess.run(["shellcheck", "--shell=sh", "--severity=warning",
                          rendered_shim["guard"], rendered_shim["names"]],
                         capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr


def test_the_sentinels_resolve_to_directories_the_table_calls_expensive(node_fs, mounts):
    """Or the cwd-dependent rows prove something else (argv-grammar rules)."""
    for sentinel in (FAST_CWD, FAST_DEEP):
        real = node_fs[sentinel]
        assert os.path.isdir(real)
        assert any(R.depth_below(real, row[0]) is not None for row in mounts), sentinel


def test_the_template_lives_under_node_and_the_renderer_finds_it():
    assert render.template_path(render.GUARD_TEMPLATE).startswith(os.path.join(ROOT, "node"))
    assert os.path.exists(render.template_path(render.GUARD_TEMPLATE))
    assert os.path.exists(render.template_path(render.NAMES_TEMPLATE))


@pytest.mark.parametrize("shell", ("dash", "bash"))
def test_a_refusal_runs_exactly_the_programs_the_audit_path_documents(
        tmp_path, shim_env, rendered_shim, logger_stub, shell):
    """The audit path, counted (ADR-0018, #29). A refused walk is past the
    decision and off both of the design's counts; `sg_audit_emit`'s own
    comment says it runs four programs -- the trusted `date`, `id`, `awk`
    and `logger` -- to write the record, and until now that number rested
    on the comment's word. Before it, the guarded path pays its one `awk`
    to read the mount table. Five program starts, four distinct programs,
    the mount-table `awk` first, and nothing else: an unexplained program
    on this path is a change to the record's cost that the comment and the
    ADR would both be wrong about.

    The fixture site points the trusted logger at nothing, so the record's
    fourth program is reached through the documented PATH fallback -- the
    stub on `logger_stub["bin"]` -- and its path is what the trace shows.
    """
    argv = ["grep", "-r", "needle", "/scratch"]
    # The logger stub's directory FIRST. The shim is invoked by path and
    # resolves the real tool through the closed bin_dir, so nothing else
    # reads PATH; putting the stub first means the fallback's `logger` is
    # found at the first directory tried, and dash -- which searches PATH
    # by attempting execve in each entry -- leaves no failed attempt in the
    # trace. A failed attempt that strace split across an `<unfinished ...>`
    # and a `<... resumed>` line would otherwise read as a started program.
    env = {"PATH": "%s:%s:%s" % (logger_stub["bin"], shim_env["shim_dir"],
                                 shim_env["bin_dir"])}
    lines, stdout = _trace_shim(
        tmp_path, _shell_as_sh(tmp_path, shell), shim_env, argv,
        cwd="/home/someone", label="%s-refused" % shell, env=env)
    assert "RAN " not in stdout, (
        "the walk was allowed, so this is not the refusal path: %r" % stdout)
    # The sentinel is asserted HERE, in the counting test, and not only in a
    # text test: a stdout line that cost a fork would be legible and wrong,
    # and the program count below is what says this one is a builtin.
    assert "walk-blocker: REFUSED" in stdout, (
        "the refusal printed no stdout line under %s: %r" % (shell, stdout))

    guard = rendered_shim["guard_text"]
    awk = _sg_var(guard, "SG_AWK")
    date = _sg_var(guard, "SG_DATE")
    ident = _sg_var(guard, "SG_ID")
    logger = os.path.join(logger_stub["bin"], "logger")
    for path in (awk, date, ident):
        assert os.access(path, os.X_OK), (
            "%s is not executable here, so the trace would show the PATH "
            "fallback instead of the documented program" % path)

    programs = _programs_run(lines)
    assert programs[:1] == [awk], (
        "the guarded path's mount-table read is not the first program under "
        "%s: %s" % (shell, programs))
    assert sorted(programs[1:]) == sorted([date, ident, awk, logger]), (
        "the audit path under %s ran %s; the design documents exactly "
        "date, id, awk and logger" % (shell, programs[1:]))

    calls = [line for line in logger_stub["log"].read_text().splitlines()
             if line.strip()]
    assert len(calls) == 1 and '"action":"refused"' in calls[0], calls


# --------------------------------------------------------------------------
# rg and its stdin (ADR-0041)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("argv", [["rg", "error"], ["rg", "--line-buffered", "error"],
                                  ["rg", "--files", "-l", "/tmp/cheap"]])
def test_rg_on_a_pipe_walks_nothing(argv, shim_env, mounts, policy, node_fs):
    """`tail -f log | rg error` searches the pipe: no path operand, a pipe on
    stdin, and rg reads stdin. The same argv on /dev/null walks the cwd and
    is refused, and the table agrees with the shim on both."""
    real_cwd = resolve_cwd(FAST_CWD, node_fs)
    piped = run_shim(shim_env, argv, cwd=FAST_CWD, stdin=b"error\n")
    assert piped.returncode == 0, piped.stderr.decode()
    assert R.check(argv, real_cwd, mounts, policy, stdin_is_tty=False,
                   stdin_is_readable=True) is None
    walked = run_shim(shim_env, argv, cwd=FAST_CWD, stdin=subprocess.DEVNULL)
    assert walked.returncode == R.EXIT_REFUSED, walked.stderr.decode()
    assert R.check(argv, real_cwd, mounts, policy, stdin_is_tty=False,
                   stdin_is_readable=False) is not None


@pytest.mark.parametrize("argv", [["rg", "--files"], ["rg", "-f", "-"],
                                  ["rg", "-f-"], ["rg", "--file=-"], ["rg", "-if", "-"]])
def test_rg_files_and_pattern_from_stdin_walk_on_a_pipe(argv, shim_env, mounts, policy, node_fs):
    """`echo x | rg --files` and `echo p | rg -f -` walk the cwd whatever
    stdin is, so the shim refuses them on a pipe, as the table does."""
    piped = run_shim(shim_env, argv, cwd=FAST_CWD, stdin=b"p\n")
    assert piped.returncode == R.EXIT_REFUSED, (argv, piped.stderr.decode())
    assert R.check(argv, resolve_cwd(FAST_CWD, node_fs), mounts, policy,
                   stdin_is_tty=False, stdin_is_readable=True) is not None, argv


def test_rg_with_a_path_is_judged_whatever_its_stdin(shim_env):
    """A path operand is walked; the pipe only matters when there is none."""
    piped = run_shim(shim_env, ["rg", "error", "/scratch"], cwd="/var/tmp",
                     stdin=b"x\n")
    assert piped.returncode == R.EXIT_REFUSED, piped.stderr.decode()


def _stdin_fd(kind, tmp_path):
    """An open fd of one kind, for the shim's stdin. The anonymous inodes
    come from libc, since os.eventfd is new in Python 3.10."""
    import ctypes
    import select
    if kind == "epoll":
        epoll = select.epoll()
        fd = os.dup(epoll.fileno())
        epoll.close()
    elif kind in ("eventfd", "inotify"):
        libc = ctypes.CDLL(None, use_errno=True)
        fd = libc.eventfd(0, 0) if kind == "eventfd" else libc.inotify_init1(0)
        assert fd >= 0, "%s could not be made: errno %d" % (kind, ctypes.get_errno())
    elif kind == "proc-cpuinfo":
        fd = os.open("/proc/cpuinfo", os.O_RDONLY)
    elif kind == "directory":
        feed = tmp_path / kind
        feed.mkdir()
        (feed / "a.txt").write_bytes(b"error\n")
        assert os.stat(str(feed)).st_size > 0, (
            "precondition: this filesystem reports size 0 for a directory")
        fd = os.open(str(feed), os.O_RDONLY)
    else:
        feed = tmp_path / kind
        feed.write_bytes({"empty-file": b"", "one-byte-file": b"x"}.get(kind, b"error\n"))
        fd = os.open(str(feed), os.O_RDONLY)
    return fd


@pytest.mark.parametrize("shell", ("dash", "bash"))
@pytest.mark.parametrize("kind, walks", [("epoll", True), ("eventfd", True),
                                         ("inotify", True), ("empty-file", True),
                                         ("proc-cpuinfo", True), ("directory", True),
                                         ("file", False), ("one-byte-file", False)])
def test_rg_on_an_anonymous_inode_or_an_empty_file_walks_the_cwd(
        shell, kind, walks, shim_env, mounts, policy, node_fs, tmp_path):
    """#295. rg walks the cwd when stdin is an anonymous inode (epoll,
    eventfd, inotify): file type 0. bash's `-f` is true for type 0 and
    dash's is not, so the shim allowed the walk under bash-as-sh alone; both
    shells are run. An anonymous inode's size is 0, and the shim tells it
    apart with `-s`, so an empty regular file is judged a walk as well -- a
    refusal where rg would read 0 bytes, accepted in ADR-0041. So is a
    size-0 pseudo-file such as /proc/cpuinfo, which rg reads. A non-empty
    file is the control. The table is asked with the expected readability
    (`not walks`), so it checks only that the table refuses an unreadable
    stdin; the reaper's reading of an fd is checked in tests/test_reaper.py.
    A 1-byte file pins the size
    test at 0 (R4.1); a directory, whose stat size is above 0 and from which
    rg walks the cwd, pins the file-type tests beside `-s` (R4.2)."""
    from conftest import shim_invocation

    real = shutil.which(shell)
    if real is None:
        pytest.skip("%s is not installed" % shell)
    argv = ["rg", "error"]
    command, environ, real_cwd = shim_invocation(shim_env, argv, cwd=FAST_CWD)
    fd = _stdin_fd(kind, tmp_path)
    try:
        result = subprocess.run([real] + command, stdin=fd, capture_output=True,
                                env=environ, cwd=real_cwd)
    finally:
        os.close(fd)
    if walks:
        assert result.returncode == R.EXIT_REFUSED, (
            "%s on stdin under %s was not judged a walk: %s"
            % (kind, shell, result.stderr.decode()))
    else:
        assert result.returncode == 0, result.stderr.decode()
    verdict = R.check(argv, resolve_cwd(FAST_CWD, node_fs), mounts, policy,
                      stdin_is_tty=False, stdin_is_readable=not walks)
    assert (verdict is not None) == walks, (kind, verdict)


def test_du_x_names_an_exclude_file_not_a_root(shim_env, mounts, policy, node_fs):
    """`du -X FILE DIR` reads FILE as a list of patterns, as --exclude-from
    does. Charging FILE as a root refused, and from 0.4.1 killed, a du that
    walks only DIR."""
    for argv in (["du", "-X", "/scratch/ex", "/tmp/cheap"],
                 ["du", "--exclude-from", "/scratch/ex", "/tmp/cheap"],
                 ["du", "-X/scratch/ex", "/tmp/cheap"]):
        result = run_shim(shim_env, argv, cwd="/var/tmp")
        assert result.returncode == 0, (argv, result.stderr.decode())
        assert R.check(argv, "/var/tmp", mounts, policy) is None, argv
