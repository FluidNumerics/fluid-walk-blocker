"""The rule table, asserted on its own -- the half of the suite that needs no shim.

Every row of `argv_cases.CASES` is checked against `search_rules.check()`
here; `tests/test_shim_agrees.py` (Milestone 4) will check the same rows
against the generated `guard.sh`, because the whole design rests on those two
agreeing. The rest of this file pins the grammar rules the matrix cannot
express as a verdict, the per-mount depth policy, the two runtime test seams,
and every branch of `classify_mount()` (ADR-0016).
"""

import ast
import os

import pytest

from walk_blocker import search_rules as R
from argv_cases import CASES, FAST_CWD, RCLONE_CASES
from conftest import ROOT, make_policy, resolve_cwd


@pytest.fixture(autouse=True)
def _fixture_home(fixture_home):
    """Every test here judges paths under the fixture `/home`."""

SOURCE = os.path.join(ROOT, "src", "walk_blocker", "search_rules.py")


# --------------------------------------------------------------------------
# the matrix
# --------------------------------------------------------------------------

@pytest.mark.parametrize("case_id,argv,cwd,expected,note",
                         CASES, ids=[c[0] for c in CASES])
def test_rule_table(case_id, argv, cwd, expected, note, mounts, policy, node_fs):
    """The table's own verdict, on the same paths the shim will see."""
    refusal = R.check(argv, resolve_cwd(cwd, node_fs), mounts, policy)
    assert (refusal is not None) is expected, "%s: %s" % (case_id, note)


FIXTURE_ROOTS = ("/home", "/var", "/tmp", "/scratch", "/archive")


def _under_a_fixture_root(cwd):
    """A fixture root itself or a path under it: `/scratch2/proj` is not
    under `/scratch`."""
    return any(cwd == r or cwd.startswith(r + "/") for r in FIXTURE_ROOTS)


def test_every_case_uses_a_fixture_path_or_a_sentinel():
    """A cwd in the matrix is a fixture path or a sentinel, never a path that
    exists only at a site (ADR-0014). The argv-grammar instructions say a
    real mount path in a row is a finding on its own."""
    for case_id, _argv, cwd, _expected, _note in CASES:
        assert cwd in (FAST_CWD, "<FAST_DEEP>") or _under_a_fixture_root(cwd), case_id
        assert "/mnt" not in cwd, case_id


# --------------------------------------------------------------------------
# the refusal, as check() reports it
# --------------------------------------------------------------------------

def test_refusal_carries_tool_root_mount_and_reason(mounts, policy):
    hit = R.check(["find", "/scratch/sub", "-name", "x"], "/var/tmp", mounts, policy)
    assert hit is not None
    assert hit.tool == "find"
    assert hit.root == "/scratch/sub"
    assert hit.mount == "/scratch"
    assert hit.fstype == "wekafs"
    assert hit.reason == "at_or_near_root"
    assert "Refusal(find" in repr(hit)


def test_refusal_names_the_most_severe_mount_a_descending_walk_enters(mounts, policy):
    """A walk from `/` descends into two mounts of the listed parallel type
    and one NFS export. Longest-first would name whichever mount point is
    deepest; the refusal ranks by `remote_fstypes` order so it cites the
    worst class, not the cheapest."""
    hit = R.check(["find", "/", "-name", "x"], "/var/tmp", mounts, policy)
    assert hit.reason == "descends_into"
    assert hit.fstype == "wekafs"
    assert hit.mount != "/archive"
    # Reversing the severity order reverses the pick, and nothing else.
    flipped = policy.replace(remote_fstypes=("nfs4", "wekafs"))
    assert R.check(["find", "/", "-name", "x"], "/var/tmp", mounts, flipped).mount == "/archive"


def test_the_root_reported_is_the_operand_as_typed(mounts, policy, node_fs):
    fast = resolve_cwd(FAST_CWD, node_fs)
    hit = R.check(["find", "runs", "-name", "x"], fast, mounts, policy)
    assert hit.root == "runs"
    assert hit.mount == fast


def test_a_device_bound_answers_descends_into_and_never_at_or_near_root(mounts, policy):
    assert R.check(["find", "/", "-xdev", "-name", "x"], "/var/tmp", mounts, policy) is None
    hit = R.check(["find", "/scratch", "-xdev", "-name", "x"], "/var/tmp", mounts, policy)
    assert hit is not None and hit.reason == "at_or_near_root"


def test_the_exit_code_constant_is_one_no_wrapped_tool_can_claim():
    """Not 1 (grep's "no match"), not 2 (grep's OWN error, which made a
    refusal indistinguishable from the tool failing by itself), and outside
    every band a caller could confuse it with: 126/127 the shell and the
    shim's own not-found, 128+ signals, 255 ssh. 77 is EX_NOPERM. ADR-0024.

    The band assertions look redundant against the first one and are not: the
    first pins the value a later reader may legitimately change, and these
    pin the CLASS it has to stay inside when they do. Deleting them as
    duplication would leave the next value unconstrained.
    """
    assert R.EXIT_REFUSED == 77
    assert R.EXIT_REFUSED not in (0, 1, 2, 126, 127, 255)
    assert R.EXIT_REFUSED < 128


def test_escape_hatch_and_seams_are_the_documented_names():
    assert R.ESCAPE_HATCH == "WALK_BLOCKER_UNSCOPED"
    assert R.FSTYPES_SEAM == "WALK_BLOCKER_FSTYPES"
    assert R.DEPTH_BY_MOUNT_SEAM == "WALK_BLOCKER_DEPTH_BY_MOUNT"


# --------------------------------------------------------------------------
# per-mount depth policy
# --------------------------------------------------------------------------

def test_the_home_allowance_covers_the_mount_point_deliberately(mounts, policy):
    """A whole-/home depth-4 walk is ALLOWED, and that is the intended call.

    The allowance is keyed on the mount, so it loosens `/home` itself and not
    only `/home/<user>`. Reviewed and kept (ADR-0007) on the grounds that
    bounded-and-finite is the property this guard cares about. Pinned because
    the rationale reads per-home, so the aggregate looks like an oversight to
    anyone who has not seen the decision. If it is ever narrowed, gate the
    override on depth_below >= 1 and change this test in the same commit.
    """
    for argv in (["find", "/home", "-maxdepth", "4"], ["tree", "-L", "4", "/home"]):
        assert R.check(argv, "/", mounts, policy) is None, argv
    # The ceiling still binds at the mount point; it is looser, not absent.
    assert R.check(["find", "/home", "-maxdepth", "5"], "/", mounts, policy) is not None
    # And it is /home-specific: the same walk on the other mount is refused.
    assert R.check(["find", "/scratch", "-maxdepth", "4"], "/", mounts, policy) is not None


def test_globally_bounded_is_the_only_place_the_global_ceiling_is_compared(policy):
    g = policy.maxdepth_allowed
    assert R.globally_bounded(g, policy) is True
    assert R.globally_bounded(g + 1, policy) is False
    assert R.globally_bounded(None, policy) is False
    prof = R.PROFILE_BY_NAME["find"]
    assert R.bounded(prof, ["find", "/x", "-maxdepth", str(g)], policy) is True
    assert R.bounded(prof, ["find", "/x", "-maxdepth", str(g + 1)], policy) is False
    assert R.bounded(prof, ["find", "/x"], policy) is False
    # The ceiling is the policy's, not a constant: a looser policy loosens it.
    assert R.globally_bounded(g + 1, policy.replace(maxdepth_allowed=g + 1)) is True


def test_check_reads_the_bounds_through_the_named_accessors(monkeypatch, mounts, policy):
    """Every caller goes through a named accessor, and bounded() -- which
    would rescan argv -- is not called by check() at all. Called ONCE each,
    so a scan added back by accident shows up here."""
    called = []
    for name in ("bounded", "depth_bound", "device_bounded"):
        real = getattr(R, name)

        def spy(profile, argv, *rest, _name=name, _real=real):
            called.append(_name)
            return _real(profile, argv, *rest)

        monkeypatch.setattr(R, name, spy)

    assert R.check(["find", "/scratch", "-maxdepth", "9"], "/", mounts, policy) is not None
    assert called == ["depth_bound", "device_bounded"], called
    called[:] = []
    assert R.check(["find", "/scratch", "-maxdepth", "2"], "/", mounts, policy) is None
    assert called == ["depth_bound"], called


def test_bounded_still_answers_the_global_question_over_argv(policy):
    prof = R.PROFILE_BY_NAME["find"]
    g = policy.maxdepth_allowed
    for argv in (
        ["find", "/x"],
        ["find", "/x", "-maxdepth", str(g)],
        ["find", "/x", "-maxdepth", str(g + 1)],
        ["find", "/x", "-maxdepth", "1", "-maxdepth", "9"],
        ["find", "/x", "-maxdepth", "9", "-maxdepth", "1"],
        ["find", "/x", "-maxdepth", "abc"],
    ):
        assert R.bounded(prof, argv, policy) is R.globally_bounded(
            R.depth_bound(prof, argv), policy), argv


def test_depth_allowance_falls_back_to_the_global_ceiling(policy):
    """An unlisted mount behaves exactly as before the table existed, which is
    what makes the override an override rather than a dependency."""
    assert R.depth_allowance("/scratch", policy) == policy.maxdepth_allowed
    assert R.depth_allowance("/no/such/mount", policy) == policy.maxdepth_allowed
    assert R.depth_allowance("/home", policy) == 4
    # A class override WITHOUT a maxdepth also falls back.
    cheap_only = policy.replace(mounts={"/home": ("expensive", None)})
    assert R.depth_allowance("/home", cheap_only) == policy.maxdepth_allowed


def test_depth_by_mount_parse_rejects_malformed_pairs():
    """A typo must drop out, not land in the map as a key nothing matches."""
    parsed = R._parse_depth_by_mount("/home=abc:novalue:=3::rel=2:/home=4", 8)
    assert parsed == {"/home": 4}


def test_an_out_of_range_allowance_falls_back_to_the_global_ceiling():
    """A fat-fingered digit must fail toward the RESTRICTIVE answer: dropped,
    not clamped, so the mount inherits the global ceiling."""
    for bad in ("/home=999999", "/home=-3", "/home=9"):
        assert R._parse_depth_by_mount(bad, 8) == {}, bad
    # The boundaries themselves are accepted, so the cap is inclusive.
    assert R._parse_depth_by_mount("/home=0", 8) == {"/home": 0}
    assert R._parse_depth_by_mount("/home=8", 8) == {"/home": 8}
    # ...and the cap is the argument, not a constant.
    assert R._parse_depth_by_mount("/home=8", 6) == {}
    # A trailing slash on the key is normalized to the mount point spelling.
    assert R._parse_depth_by_mount("/home/=3", 8) == {"/home": 3}


def test_per_mount_allowance_loosens_only_the_named_mount(mounts, policy):
    assert R.check(["find", "/home/me", "-maxdepth", "4"], "/", mounts, policy) is None
    assert R.check(["tree", "-L", "4", "/home/me"], "/", mounts, policy) is None
    for argv in (
        ["find", "/home/me", "-maxdepth", "5"],
        ["find", "/scratch", "-maxdepth", "4"],
        ["find", "/archive", "-maxdepth", "4"],
    ):
        assert R.check(argv, "/", mounts, policy) is not None, argv
    # unscoped_depth is untouched, so an unbounded whole-home walk is still
    # refused: a deeper BOUNDED walk is a different claim from an unbounded one.
    assert R.check(["find", "/home/me"], "/", mounts, policy) is not None


def test_a_bound_within_the_global_ceiling_never_resolves_roots(monkeypatch, mounts, policy):
    """The fast path, asserted rather than assumed."""
    def explode(*a, **kw):
        raise AssertionError("resolved_roots called for a globally-bounded walk")
    monkeypatch.setattr(R, "resolved_roots", explode)
    assert R.check(["find", "/scratch", "-maxdepth", "2"], "/", mounts, policy) is None
    assert R.check(["tree", "-L", "1", "/home"], "/", mounts, policy) is None


def test_a_descending_walk_is_judged_by_every_mount_it_enters(mounts, policy):
    """`/home`=4 must not loosen a walk that also enters `/scratch`."""
    for argv in (
        ["find", "/", "-maxdepth", "3"],
        ["find", "/", "-maxdepth", "4"],
        ["du", "-d", "3", "/"],
    ):
        assert R.check(argv, "/", mounts, policy) is not None, argv
    assert R.check(["find", "/", "-maxdepth", "2"], "/", mounts, policy) is None
    assert R.check(["find", "/home", "-maxdepth", "4"], "/", mounts, policy) is None


def test_root_depth_allowance_is_the_strictest_of_what_a_walk_enters(mounts, policy):
    near = R.offending_mount("/home", mounts, policy)
    assert near[2] == "at_or_near_root"
    assert R.root_depth_allowance("/home", mounts, near, policy) == 4

    desc = R.offending_mount("/", mounts, policy)
    assert desc[2] == "descends_into"
    assert R.root_depth_allowance("/", mounts, desc, policy) == policy.maxdepth_allowed
    assert [row[0] for row in R.descended_mounts("/", mounts)] == sorted(
        [row[0] for row in mounts], key=len, reverse=True)


def test_the_descending_verdict_does_not_depend_on_mount_order(tmp_path, policy):
    """Two mounts of one type tie for a walk from `/`; verdict AND named mount
    must be the same whichever order /proc/mounts lists them in."""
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
        for argv in (["find", "/", "-maxdepth", "4"],
                     ["find", "/", "-maxdepth", "9"]):
            hit = R.check(argv, "/", table, policy)
            assert hit is not None, (label, argv)
            seen.setdefault(tuple(argv), set()).add(hit.mount)
    for argv, named in seen.items():
        assert len(named) == 1, (argv, named)


# --------------------------------------------------------------------------
# depth grammar
# --------------------------------------------------------------------------

def test_an_unparseable_depth_still_has_no_numeric_value():
    assert R.depth_bound(R.PROFILE_BY_NAME["find"], ["find", "/x", "-maxdepth", "abc"]) is None


@pytest.mark.parametrize("bad_value", ["", "-", "--", "-L", "-e", "-f", "word"])
def test_a_malformed_depth_value_is_allowed_not_refused(mounts, policy, bad_value):
    """find validates the argument and exits before opening anything
    (findutils 4.8.0: "Expected a positive decimal integer argument to
    -maxdepth"), so a command that never walks is never expensive."""
    argv = ["find", "/scratch", "-maxdepth", bad_value, "2", "-f", "/tmp/cheap"]
    assert R.depth_malformed(R.PROFILE_BY_NAME["find"], argv) is True
    assert R.check(argv, "/", mounts, policy) is None


def test_a_depth_flag_with_no_value_at_all_is_allowed():
    prof = R.PROFILE_BY_NAME["find"]
    assert R.depth_malformed(prof, ["find", "/scratch", "-maxdepth"]) is True


def test_trees_dangling_last_L_is_allowed_not_refused(mounts, policy):
    argv = ["tree", "-L", "2", "/scratch", "-L"]
    assert R.depth_malformed(R.PROFILE_BY_NAME["tree"], argv) is True
    assert R.check(argv, "/", mounts, policy) is None


def test_a_malformed_occurrence_is_not_undone_by_an_earlier_valid_one():
    prof = R.PROFILE_BY_NAME["find"]
    assert R.depth_malformed(prof, ["find", "/x", "-maxdepth", "2", "-maxdepth", "bad"]) is True
    assert R.depth_malformed(prof, ["find", "/x", "-maxdepth", "bad", "-maxdepth", "2"]) is True


def test_a_malformed_depth_inside_a_cluster_is_allowed():
    assert R.depth_malformed(R.PROFILE_BY_NAME["tree"], ["tree", "/scratch", "-xL"]) is True


@pytest.mark.parametrize("hostile", ["-1", "+1", " 1", "1 ", "-10", "+10"])
def test_a_signed_or_whitespace_depth_is_malformed_not_a_small_bound(mounts, policy, hostile):
    """A bare `int()` accepts all six; GNU find rejects every one. The
    generated shim can only test bytes, so the table must be as strict."""
    prof = R.PROFILE_BY_NAME["find"]
    assert R.depth_malformed(prof, ["find", "/x", "-maxdepth", hostile]) is True
    assert R.check(["find", "/scratch", "-maxdepth", hostile, "-name", "x"],
                   "/var/tmp", mounts, policy) is None


def test_every_rejected_depth_spelling_reads_as_no_traversal():
    """A malformed depth must not depend on WHICH spelling was malformed;
    this reaches Layer 2 through is_traversal(), which the matrix cannot see."""
    prof = R.PROFILE_BY_NAME["ugrep"]
    rejected = (
        ["ugrep", "-d", "skip", "--depth=9", "--depth=5", "pat", "/scratch"],
        ["ugrep", "-d", "skip", "-l9-3", "pat", "/scratch"],
        ["ugrep", "-d", "skip", "--depth=5,3", "pat", "/scratch"],
        ["ugrep", "-d", "skip", "-l5-", "pat", "/scratch"],
        ["ugrep", "-d", "skip", "--depth=,9", "--depth=5", "pat", "/scratch"],
    )
    for argv in rejected:
        assert R._scan_bounds(prof, argv) == (None, False, True), argv
        assert R.is_traversal(prof, argv) is False, argv
    assert R.is_traversal(prof, ["ugrep", "-d", "skip", "--depth=9", "pat", "/scratch"]) is True


def test_ugrep_with_no_operand_splits_on_whether_stdin_is_a_terminal(mounts, policy, node_fs):
    prof = R.PROFILE_BY_NAME["ugrep"]
    fast = resolve_cwd(FAST_CWD, node_fs)
    assert R.roots(prof, ["ugrep", "pat"], fast, stdin_is_tty=True) == [fast]
    assert R.roots(prof, ["ugrep", "pat"], fast, stdin_is_tty=False) == []
    assert R.check(["ugrep", "pat"], fast, mounts, policy, stdin_is_tty=True) is not None
    assert R.check(["ugrep", "pat"], fast, mounts, policy, stdin_is_tty=False) is None
    # The long-lived log-filter shape: no operand, a pipe on stdin.
    assert R.check(["ugrep", "--line-buffered", "-E", "pat"], fast, mounts, policy,
                   stdin_is_tty=False) is None


def test_rg_with_no_path_walks_the_cwd_unless_stdin_is_readable(mounts, policy, node_fs):
    """In search mode with stdin unused, rg with no path operand searches
    stdin when it is a pipe, a FIFO, a socket or a regular file with a stat size above 0, and walks the
    cwd otherwise: at a terminal, on /dev/null, and with fd 0 closed. Measured
    on ripgrep 15.2.0 (ADR-0041). `--files` and `-f -` walk on every stdin;
    see test_rg_files_and_pattern_from_stdin_walk. The terminal test alone is
    the wrong question: `rg PAT </dev/null` is not at a terminal and still
    walks."""
    prof = R.PROFILE_BY_NAME["rg"]
    fast = resolve_cwd(FAST_CWD, node_fs)
    for tty in (True, False):
        assert R.roots(prof, ["rg", "pat"], fast, stdin_is_tty=tty) == [fast]
        assert R.check(["rg", "pat"], fast, mounts, policy,
                       stdin_is_tty=tty) is not None
    assert R.roots(prof, ["rg", "pat"], fast, stdin_is_tty=False,
                   stdin_is_readable=True) == []
    # The long-lived log filter: `tail -f log | rg --line-buffered error`.
    assert R.check(["rg", "--line-buffered", "error"], fast, mounts, policy,
                   stdin_is_tty=False, stdin_is_readable=True) is None
    # A named path is walked whatever stdin is.
    assert R.check(["rg", "pat", "/scratch"], "/var/tmp", mounts, policy,
                   stdin_is_tty=False, stdin_is_readable=True) is not None


def test_rg_files_and_pattern_from_stdin_walk(mounts, policy, node_fs):
    """`rg --files` lists the cwd and `rg -f -` reads its patterns from
    stdin, so neither searches stdin: both walk the cwd on every stdin,
    a pipe included (ADR-0041, measured on ripgrep 15.2.0). A later `-l`
    brings the search mode back."""
    prof = R.PROFILE_BY_NAME["rg"]
    fast = resolve_cwd(FAST_CWD, node_fs)
    walks = (["rg", "--files"], ["rg", "--files", "-g", "*.py"],
             ["rg", "-f", "-"], ["rg", "-f-"], ["rg", "-f=-"], ["rg", "-if", "-"],
             ["rg", "-if-"], ["rg", "--file", "-"], ["rg", "--file=-"])
    for argv in walks:
        assert R.roots(prof, argv, fast, stdin_is_tty=False,
                       stdin_is_readable=True) == [fast], argv
        assert R.check(argv, fast, mounts, policy, stdin_is_tty=False,
                       stdin_is_readable=True) is not None, argv
    for argv in (["rg", "-f", "pats.txt"], ["rg", "--file=pats.txt"],
                 ["rg", "--files", "-l", "pat"]):
        assert R.roots(prof, argv, fast, stdin_is_tty=False,
                       stdin_is_readable=True) == [], argv


def test_fd_short_base_directory_glued_and_in_a_cluster(mounts, policy):
    """`-C/x`, `-HC /x`, `-HC/x` and `-HC=/x` each set fd's base directory,
    as `-C /x` does (measured on fd 10.5.2)."""
    fd = R.PROFILE_BY_NAME["fd"]
    for argv in (["fd", "-C/scratch", "pat"], ["fd", "-HC", "/scratch", "pat"],
                 ["fd", "-HC/scratch", "pat"], ["fd", "-HC=/scratch", "pat"],
                 ["fd", "-C", "/scratch", "pat"]):
        assert R.effective_cwd(fd, argv, "/var/tmp") == "/scratch", argv
        assert R.check(argv, "/var/tmp", mounts, policy) is not None, argv


def test_readable_stdin_takes_away_only_rgs_fallback(mounts, policy, node_fs):
    """The new fact is rg's alone. A tool whose no-operand walk does not
    depend on stdin keeps it, so a pipe cannot hide a `find` or a `du`."""
    fast = resolve_cwd(FAST_CWD, node_fs)
    for name, prof in R.PROFILE_BY_NAME.items():
        assert prof.fallback_unless_readable_stdin is (name == "rg"), name
    for argv in (["find", "-name", "x"], ["du", "-a"]):
        assert R.check(argv, fast, mounts, policy, stdin_is_tty=False,
                       stdin_is_readable=True) is not None, argv


def test_du_short_x_is_exclude_from(mounts, policy):
    """`-X FILE` is du's short --exclude-from (du --help), so FILE is a list
    of patterns, not a root."""
    prof = R.PROFILE_BY_NAME["du"]
    assert "-X" in prof.value_flags
    for argv in (["du", "-X", "/scratch/ex", "/tmp/cheap"],
                 ["du", "-X/scratch/ex", "/tmp/cheap"],
                 ["du", "--exclude-from", "/scratch/ex", "/tmp/cheap"],
                 ["du", "--exclude-from=/scratch/ex", "/tmp/cheap"]):
        assert R.roots(prof, argv, "/var/tmp") == ["/tmp/cheap"], argv
        assert R.check(argv, "/var/tmp", mounts, policy) is None, argv


def test_short_forms_of_rg_max_depth_and_fd_base_directory(mounts, policy):
    """`rg -d NUM` is --max-depth and `fd -C PATH` is --base-directory, each
    by its tool's --help. Read as unknown flags, rg's NUM became the pattern
    and its pattern a root, and fd's PATH became the pattern, hiding the
    walk of PATH."""
    for argv in (["rg", "-d", "1", "pat", "/scratch"], ["rg", "-d1", "pat", "/scratch"]):
        assert R.check(argv, "/var/tmp", mounts, policy) is None, argv
    assert R.check(["rg", "--max-depth", "1", "pat", "/scratch"], "/var/tmp",
                   mounts, policy) is None
    assert R.check(["rg", "pat", "/scratch"], "/var/tmp", mounts, policy) is not None
    for argv in (["fd", "-C", "/scratch", "pat"], ["fd", "--base-directory", "/scratch", "pat"]):
        assert R.check(argv, "/var/tmp", mounts, policy) is not None, argv


def test_ugreps_cwd_fallback_is_unbounded_not_the_depth_1_default(mounts, policy, node_fs):
    prof = R.PROFILE_BY_NAME["ugrep"]
    fast = resolve_cwd(FAST_CWD, node_fs)
    assert R.depth_bound(prof, ["ugrep", "pat", "/scratch"]) == 1
    assert R.depth_bound(prof, ["ugrep", "pat"]) is None
    assert R.depth_bound(prof, ["ugrep", "--depth=2", "pat"]) == 2
    assert R.check(["ugrep", "pat"], fast, mounts, policy, stdin_is_tty=True) is not None
    assert R.check(["ugrep", "--depth=2", "pat"], fast, mounts, policy, stdin_is_tty=True) is None


def test_the_depth_digit_charset_excludes_every_value_taking_letter():
    prof = R.PROFILE_BY_NAME["ugrep"]
    required = "ABCDJMNOdefgt"
    optional = "?KQZm"
    for letter in required:
        assert "-" + letter in prof.value_flags, letter
        assert letter not in prof.depth_digits, letter
    for letter in optional:
        assert "-" + letter not in prof.value_flags, letter
        assert letter not in prof.depth_digits, letter
    for char in "lnrRIGE0123456789-,":
        assert char in prof.depth_digits, char


# --------------------------------------------------------------------------
# leading-mode grammar
# --------------------------------------------------------------------------

def test_tool_is_resolved_from_argv_not_from_comm():
    """`comm` is 15 bytes the process may overwrite, and the thing overwriting
    it is usually a wrapper, not the tool. argv[0] first; comm only as the
    fallback for an empty cmdline."""
    assert R.tool_from_argv(["bfs", "-S", "dfs", "/"], comm="3.2.1") == "bfs"
    assert R.tool_from_argv(["/home/someone/.local/bin/bfs", "/"], "3.2.1") == "bfs"
    assert R.tool_from_argv([], comm="find") == "find"
    assert R.tool_from_argv(["python3", "walk.py"], comm="python3") is None
    assert R.tool_from_argv([], comm=None) is None


def test_bfs_leading_flags_do_not_end_the_operand_scan(mounts, policy):
    """Every flag `bfs --help` (4.1.1) documents before the paths, plus the
    glued-option-then-root-flag composition that broke on its own."""
    for argv in (
        ["bfs", "-S", "dfs", "/scratch"],
        ["bfs", "-regextype", "findutils-default", "/scratch"],
        ["bfs", "-j8", "/scratch"],
        ["bfs", "-O3", "/scratch"],
        ["bfs", "-D", "search", "/scratch"],
        ["bfs", "-E", "/scratch"],
        ["bfs", "-X", "/scratch"],
        ["bfs", "-s", "/scratch"],
        ["bfs", "-d", "/scratch"],
        ["bfs", "-x", "/scratch"],
        ["bfs", "-f", "/scratch"],
        ["bfs", "-S", "dfs", "-E", "-j4", "-regextype", "posix-egrep", "/scratch"],
        ["bfs", "-O3", "-f", "/scratch"],
        ["bfs", "-j8", "-f", "/scratch"],
    ):
        hit = R.check(argv, "/var/tmp", mounts, policy)
        assert hit is not None, argv
        assert hit.mount == "/scratch", (argv, hit.mount)


def test_an_attached_root_flag_is_not_a_root_in_leading_mode():
    prof = R.PROFILE_BY_NAME["bfs"]
    assert R.roots(prof, ["bfs", "-f=/tmp/cheap", "-name", "x"], "/fast") == ["/fast"]
    assert R.roots(prof, ["bfs", "-f", "/tmp/cheap", "-name", "x"], "/fast") == ["/tmp/cheap"]


def test_no_leading_mode_profile_abbreviates():
    for profile in R.PROFILES:
        if profile.root_mode == "leading":
            assert not profile.abbreviates, profile.names


def test_leading_profiles_differ_only_in_what_dashdash_means():
    leading = [p for p in R.PROFILES if p.root_mode == "leading"]
    assert len(leading) >= 2, "the split collapsed back to one profile"
    allowed_to_differ = {"names", "dashdash", "root_flags", "value_flags"}
    reference = leading[0]
    for profile in leading[1:]:
        for field, value in vars(reference).items():
            if field in allowed_to_differ:
                continue
            assert vars(profile)[field] == value, (
                "leading profiles differ on %s: %r has %r, %r has %r" % (
                    field, reference.names, value, profile.names, vars(profile)[field]))
    assert {p.dashdash for p in leading} == {"predicate", "end_of_options"}
    assert {p.root_flags for p in leading} == {(), ("-f",)}


def test_cluster_letters_matches_find_prefix_flags():
    prof = R.PROFILE_BY_NAME["find"]
    assert prof.cluster_letters == frozenset(f[1:] for f in R.FIND_PREFIX_FLAGS)
    assert prof.cluster_letters == R.PROFILE_BY_NAME["bfs"].cluster_letters


def test_dashdash_is_read_only_in_leading_mode():
    for profile in R.PROFILES:
        if profile.root_mode != "leading":
            assert profile.dashdash == "predicate", profile.names
    grepish = R.Profile(("greplike",), rec_flags=("-r",), skip_pos=1,
                        dashdash="end_of_options")
    assert R.roots(grepish, ["greplike", "-r", "--", "-r", "/scratch"], "/var/tmp") == ["/scratch"]


def test_a_single_letter_device_flag_is_no_longer_a_bypass():
    prof = R.PROFILE_BY_NAME["bfs"]
    assert "-x" in prof.device_flags
    assert R.device_bounded(prof, ["bfs", "-xdev", "/"]) is True
    assert R.device_bounded(prof, ["bfs", "-x", "/"]) is True
    argv = ["bfs", "-S", "dfs", "-regextype", "findutils-default", "/", "-name", "x"]
    assert R.device_bounded(prof, argv) is False


def test_a_genuine_cluster_still_splits():
    prof = R.PROFILE_BY_NAME["bfs"]
    assert R.roots(prof, ["bfs", "-HL", "/scratch", "-maxdepth", "1"], "/tmp") == ["/scratch"]
    assert R.roots(prof, ["bfs", "-H", "-L", "/scratch", "-maxdepth", "1"], "/tmp") == ["/scratch"]


def test_an_unmodelled_leading_option_is_detectable():
    prof = R.PROFILE_BY_NAME["bfs"]
    assert R.unclaimed_absolute_root(prof, ["bfs", "-Q", "z", "/", "-name", "x"]) == "/"
    assert R.unclaimed_absolute_root(prof, ["find", "-name", "foo"]) is None
    assert R.unclaimed_absolute_root(prof, ["find", "/scratch", "-newer", "/etc/fstab"]) is None
    assert R.unclaimed_absolute_root(prof, ["bfs", "-S", "dfs", "/"]) is None
    assert R.unclaimed_absolute_root(
        R.PROFILE_BY_NAME["grep"], ["grep", "-r", "/etc/passwd"]) is None


@pytest.mark.parametrize("expr", [
    ["-newer", "/r"], ["-anewer", "/r"], ["-cnewer", "/r"],
    ["-newermt", "/r"], ["-Bnewer", "/r"], ["-samefile", "/r"],
    ["-fprint", "/o"], ["-fprint0", "/o"], ["-fls", "/o"],
    ["-fprintf", "/o", "%p"], ["-path", "/a/*"], ["-ipath", "/a/*"],
    ["-wholename", "/a"], ["-regex", "/a.*"], ["-perm", "/222"],
    ["-mtime", "-1", "-newer", "/r"],
    ["-exec", "cat", "/r", ";"], ["-execdir", "cp", "{}", "/o", "+"],
    ["-ok", "rm", "/r", ";"],
])
def test_a_predicate_value_is_not_an_unclaimed_root(expr):
    """#281: an absolute word that is a predicate's value or part of a
    command template is claimed; the walk is the cwd's."""
    for tool in ("find", "bfs"):
        prof = R.PROFILE_BY_NAME[tool]
        assert R.unclaimed_absolute_root(
            prof, [tool, "-name", "x"] + expr) is None


@pytest.mark.parametrize("tool", ["find", "bfs"])
def test_an_absolute_word_after_a_claimed_value_is_still_unclaimed(tool):
    """A predicate claims only its own value: an absolute word after it,
    which find rejects as a path after the expression and bfs walks,
    stays suspicious."""
    prof = R.PROFILE_BY_NAME[tool]
    assert R.unclaimed_absolute_root(
        prof, [tool, "-newer", "/r", "/big"]) == "/big"
    assert R.unclaimed_absolute_root(
        prof, [tool, "-fprintf", "/o", "%p", "/big"]) == "/big"


@pytest.mark.parametrize("argv, word", [
    (["bfs", "-depth", "/big"], "/big"),
    (["bfs", "-depth", "2", "/big"], "/big"),
    (["bfs", "-exit", "/big"], "/big"),
    (["bfs", "-files0-from", "/list"], "/list"),
    (["bfs", "-name", "x", "-f", "/big"], "/big"),
    (["bfs", "-exec", "echo", "{}", "+", "/big"], "/big"),
])
def test_a_predicate_left_out_of_the_arity_table_claims_nothing(argv, word):
    """bfs walks a path after the expression, and -depth, -exit (optional
    argument) and -files0-from (its value names the roots) are left out of
    FIND_PREDICATE_ARITY on purpose: the word after them stays unclaimed."""
    prof = R.PROFILE_BY_NAME["bfs"]
    assert R.unclaimed_absolute_root(prof, argv) == word


def test_roots_can_report_what_it_actually_charged():
    prof = R.PROFILE_BY_NAME["find"]
    assert R.roots(prof, ["find", "-name", "x"], "/var/tmp") == ["/var/tmp"]
    assert R.roots(prof, ["find", "-name", "x"], "/var/tmp", fallback=False) == []
    assert R.roots(prof, ["find", "/scratch"], "/var/tmp", fallback=False) == ["/scratch"]


# --------------------------------------------------------------------------
# the other profiles' grammar pins
# --------------------------------------------------------------------------

def test_an_empty_walker_root_adds_no_root_on_the_stdin_branch(mounts, policy, node_fs):
    prof = R.PROFILE_BY_NAME["fzf"]
    fast = resolve_cwd(FAST_CWD, node_fs)
    empty = ["fzf", "--walker-root", ""]
    assert R.roots(prof, empty, "/anywhere", stdin_is_tty=False) == []
    assert R.check(empty, fast, mounts, policy, stdin_is_tty=False) is None
    assert R.check(empty, fast, mounts, policy, stdin_is_tty=True) is None
    assert R.check(["fzf"], fast, mounts, policy, stdin_is_tty=True) is not None


def test_an_output_only_depth_flag_still_consumes_its_value():
    prof = R.PROFILE_BY_NAME["du"]
    for argv in (
        ["du", "-d", "2", "/tmp/x"],
        ["du", "--max-depth", "2", "/tmp/x"],
        ["du", "--max-depth=2", "/tmp/x"],
        ["du", "-d2", "/tmp/x"],
        ["du", "-hd", "1", "/tmp/x"],
        ["du", "-hd1", "/tmp/x"],
        ["du", "--max-d", "2", "/tmp/x"],
    ):
        assert R.roots(prof, argv, "/fast-cwd") == ["/tmp/x"], argv
    assert not prof.depth_flags
    assert prof.output_only_depth_flags == ("-d", "--max-depth")
    assert "du" in R.UNBOUNDABLE and "grep" in R.UNBOUNDABLE and "find" not in R.UNBOUNDABLE


def test_dus_device_bound_is_untouched_by_losing_its_depth_flag(mounts, policy):
    for argv in (["du", "-x", "/"], ["du", "-x", "-d1", "/var"],
                 ["du", "--one-file-system", "-h", "/"], ["du", "-xd9", "/"]):
        assert R.check(argv, "/var/tmp", mounts, policy) is None, argv
    assert R.check(["du", "-sx", "/scratch"], "/var/tmp", mounts, policy) is not None


def test_an_abbreviated_root_flag_still_supplies_a_root():
    """The grammar belongs to getopt_long, not to the tool that once used it;
    asserted against a constructed profile so the arm cannot rot unnoticed."""
    profile = R.Profile(("dbtool",), always=True, abbreviates=True,
                        root_flags=("-U", "--database-root"), default_root="/")
    assert R.roots(profile, ["dbtool", "--database-r", "/var/tmp/things"], "/var/tmp") == ["/var/tmp/things"]
    assert R.roots(profile, ["dbtool", "--database-r=/var/tmp/things"], "/var/tmp") == ["/var/tmp/things"]
    assert R.roots(profile, ["dbtool", "--database-root", "/var/tmp/things"], "/var/tmp") == ["/var/tmp/things"]
    assert R.roots(profile, ["dbtool"], "/var/tmp") == ["/"]


def test_fzf_value_flags_were_audited_by_asking_fzf(mounts, policy):
    fast = "/scratch/x"
    assert R.check(["fzf", "--nth", "--walker-max-depth", "1"], fast, mounts, policy) is not None
    assert R.check(["fzf", "--color", "--walker-max-depth", "1"], fast, mounts, policy) is None
    assert R.check(["fzf", "--walker-max-depth", "1"], fast, mounts, policy) is None
    profile = R.PROFILE_BY_NAME["fzf"]
    assert "--color" not in profile.value_flags
    for flag in ("--nth", "--filter", "--height", "--with-nth", "--tiebreak"):
        assert flag in profile.value_flags, flag


def test_fzf_and_sk_are_unwrapped_by_default_and_the_site_decides():
    """fzf is reached through keybindings, where a refusal is an invisible
    no-op; the table's default leaves it alone, the site's list is what the
    build applies, and Layer 2 sees every profile regardless."""
    assert R.DEFAULT_UNWRAPPED == frozenset({"fzf", "sk"})
    default = R.wrapped_names(R.DEFAULT_UNWRAPPED)
    assert "fzf" not in default and "sk" not in default
    assert "find" in default and "grep" in default and "ugrep" in default
    assert "fzf" in R.PROFILE_BY_NAME and "sk" in R.PROFILE_BY_NAME
    # A site may wrap them, or leave more alone; one profile is one decision.
    assert "fzf" in R.wrapped_names(set())
    assert "sk" not in R.wrapped_names({"fzf"})
    assert "grep" not in R.wrapped_names({"egrep"})
    assert R.wrapped_profiles(R.DEFAULT_UNWRAPPED) == tuple(p for p in R.PROFILES if p.wrapped)


def test_is_stream_filter_takes_the_sites_set():
    assert R.is_stream_filter(["tail", "-F", "x"], {"tail"}) is True
    assert R.is_stream_filter(["/usr/bin/tail", "-F", "x"], {"tail"}) is True
    assert R.is_stream_filter(["tail", "-F", "x"], set()) is False
    assert R.is_stream_filter([], {"tail"}) is False
    assert R.is_stream_filter([""], {"tail"}) is False


# --------------------------------------------------------------------------
# Policy.from_env -- the two audited test seams
# --------------------------------------------------------------------------

def test_from_env_with_nothing_set_returns_the_defaults_unchanged(monkeypatch, policy):
    monkeypatch.delenv(R.FSTYPES_SEAM, raising=False)
    monkeypatch.delenv(R.DEPTH_BY_MOUNT_SEAM, raising=False)
    got = R.Policy.from_env(policy)
    assert repr(got) == repr(policy)


def test_from_env_a_bad_depth_entry_is_dropped_toward_the_restrictive_value(monkeypatch, policy):
    """`/home=444` is a typo, not a policy: the runtime seam drops it and the
    mount falls back to the global ceiling. (The build-time config fails
    loudly on the same input; that is config.py's job.)"""
    monkeypatch.setenv(R.DEPTH_BY_MOUNT_SEAM, "/home=444")
    got = R.Policy.from_env(policy)
    assert got.mounts["/home"] == ("expensive", None)
    assert R.depth_allowance("/home", got) == policy.maxdepth_allowed
    # The original is untouched: from_env returns a copy.
    assert policy.mounts["/home"] == ("expensive", 4)


def test_from_env_a_good_depth_entry_applies(monkeypatch, policy, mounts):
    monkeypatch.setenv(R.DEPTH_BY_MOUNT_SEAM, "/home=3:/scratch=5")
    got = R.Policy.from_env(policy)
    assert R.depth_allowance("/home", got) == 3
    assert R.depth_allowance("/scratch", got) == 5
    # A mount the defaults did not list is added as expensive with that depth;
    # a listed one keeps its class.
    assert got.mounts["/scratch"] == ("expensive", 5)
    assert R.check(["find", "/scratch", "-maxdepth", "5"], "/", mounts, got) is None
    assert R.check(["find", "/home", "-maxdepth", "4"], "/", mounts, got) is not None


def test_from_env_an_empty_depth_variable_clears_every_allowance(monkeypatch, policy):
    monkeypatch.setenv(R.DEPTH_BY_MOUNT_SEAM, "")
    assert R.depth_allowance("/home", R.Policy.from_env(policy)) == policy.maxdepth_allowed


def test_from_env_fstypes_replaces_the_type_list(monkeypatch, policy, node_fs):
    monkeypatch.setenv(R.FSTYPES_SEAM, "nfs4:fuse.*")
    got = R.Policy.from_env(policy)
    assert got.remote_fstypes == ("nfs4", "fuse.*")
    # ...and an empty value leaves the compiled list alone.
    monkeypatch.setenv(R.FSTYPES_SEAM, "")
    assert R.Policy.from_env(policy).remote_fstypes == policy.remote_fstypes


# --------------------------------------------------------------------------
# classify_mount -- every branch (ADR-0016)
# --------------------------------------------------------------------------

def test_classify_a_listed_type_is_expensive(policy):
    assert R.classify_mount(("fast", "/scratch", "wekafs", "rw,relatime"), policy) == "expensive"


def test_classify_an_unlisted_remote_type_by_source_is_expensive(policy):
    assert R.classify_mount(("host:/x", "/x", "newfs", "rw"), policy) == "expensive"


def test_classify_an_unlisted_remote_type_by_netdev_option_is_expensive(policy):
    assert R.classify_mount(("cluster", "/x", "newfs", "rw,_netdev,relatime"), policy) == "expensive"


def test_classify_an_unlisted_remote_type_by_addr_option_is_expensive(policy):
    assert R.classify_mount(("cluster", "/x", "newfs", "rw,addr=10.0.0.1"), policy) == "expensive"  # site-literal-ok: RFC 1918 placeholder in a fixture option string


@pytest.mark.parametrize("spelling", ["/home/", "/home//"], ids=["one-slash", "two-slashes"])
def test_an_override_matches_a_mount_point_written_with_a_trailing_slash(policy, spelling):
    # /proc/mounts prints mount points without a trailing slash, but an
    # operator's table or a bind mount can carry one; the override lookup
    # normalizes it. Pinned because a mutation removing the normalization
    # passed every other test (review round 2 on the schema PR).
    assert "/home" in policy.mounts
    assert R.classify_mount(("fast", spelling, "ext4", "rw"), policy) == "expensive"
    assert R.classify_mount(("fast", "/", "ext4", "rw"),
                            policy.replace(mounts={"/": ("expensive", None)})) == "expensive"


def test_classify_a_local_unknown_type_is_cheap(policy):
    assert R.classify_mount(("tmpfs", "/run", "tmpfs", "rw,nosuid,nodev"), policy) == "cheap"
    assert R.classify_mount(("/dev/loop0", "/snap/x", "squashfs", "ro,nodev"), policy) == "cheap"
    # `_netdev` must be a whole option, and `addr=` a prefix of one: a
    # substring match would guard `/dev/sda1` mounted with `nodev,x-addr=`.
    assert R.classify_mount(("/dev/sda1", "/", "ext4", "rw,my_netdev,x-addr=1"), policy) == "cheap"


def test_classify_a_glob_type_matches_fuse_variants():
    fuse = make_policy(remote_fstypes=("fuse.*",), remote_proxy=False)
    assert R.classify_mount(("sshfs#u@h:", "/x", "fuse.sshfs", "rw"), fuse) == "expensive"
    assert R.classify_mount(("fast", "/scratch", "wekafs", "rw"), fuse) == "cheap"


def test_classify_a_cheap_override_on_a_listed_type_wins(policy):
    small = policy.replace(mounts={"/archive": ("cheap", None)})
    assert R.classify_mount(("nas:/archive", "/archive", "nfs4", "rw"), small) == "cheap"
    # ...and it is exact: a sibling path is still judged by its type.
    assert R.classify_mount(("nas:/other", "/archive2", "nfs4", "rw"), small) == "expensive"


def test_classify_an_expensive_override_with_maxdepth_feeds_depth_allowance(policy):
    """A local type made expensive by hand, with its own ceiling: the class
    comes from the override and the depth from the same row."""
    big_local = policy.replace(mounts={"/data": ("expensive", 6)})
    entry = ("/dev/md0", "/data", "xfs", "rw,noatime")
    assert R.classify_mount(entry, policy) == "cheap"
    assert R.classify_mount(entry, big_local) == "expensive"
    assert R.depth_allowance("/data", big_local) == 6
    assert R.depth_allowance("/data", policy) == policy.maxdepth_allowed


def test_classify_remote_proxy_off_makes_the_source_and_option_tests_inert(policy):
    strict = policy.replace(remote_proxy=False)
    assert R.classify_mount(("host:/x", "/x", "newfs", "rw,_netdev,addr=h"), strict) == "cheap"
    # The type list still applies.
    assert R.classify_mount(("host:/x", "/x", "nfs4", "rw"), strict) == "expensive"


def test_read_mounts_returns_only_the_expensive_rows_longest_first(node_fs, policy, mounts):
    points = [row[0] for row in mounts]
    assert "/" not in points and "/run" not in points
    assert set(points) == {"/scratch", "/home", "/archive", node_fs[FAST_CWD]}
    assert points == sorted(points, key=len, reverse=True)
    # Each row carries the four fields classify_mount() needed, mount point first.
    for row in mounts:
        assert len(row) == 4
    archive = next(row for row in mounts if row[0] == "/archive")
    assert archive[1:] == ("nfs4", "nas:/archive", "rw,relatime")


def test_read_mounts_with_no_table_has_no_opinion(tmp_path, policy):
    assert R.read_mounts(str(tmp_path / "missing"), policy) == []


def test_read_mounts_honors_a_cheap_override(node_fs, policy):
    small = policy.replace(mounts={"/archive": ("cheap", None)})
    assert "/archive" not in [row[0] for row in R.read_mounts(node_fs["mounts"], small)]


def test_read_mounts_guards_an_unlisted_remote_mount(tmp_path, policy):
    table = tmp_path / "mounts"
    table.write_text("/dev/sda1 / ext4 rw 0 0\nsrv:/big /big newfs rw,_netdev 0 0\n")
    assert [row[0] for row in R.read_mounts(str(table), policy)] == ["/big"]
    assert R.read_mounts(str(table), policy.replace(remote_proxy=False)) == []


# --------------------------------------------------------------------------
# the module's own constraints
# --------------------------------------------------------------------------

def _source_tree():
    with open(SOURCE, encoding="utf-8") as fh:
        return fh.read()


def test_the_table_imports_nothing_from_the_package():
    """It is copied verbatim into the node payload, where the package does
    not exist."""
    text = _source_tree()
    assert "import walk_blocker" not in text
    assert "from walk_blocker" not in text
    assert "from ." not in text.replace("from .", "from .") or "from ." not in text
    tree = ast.parse(text)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            assert node.level == 0 and not node.module.startswith("walk_blocker"), ast.dump(node)
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert alias.name in ("os", "re", "fnmatch"), alias.name


def test_the_table_reads_the_environment_only_in_from_env():
    """The node never reads configuration (ADR-0013); the two seams are the
    documented exception, and they live in one method."""
    tree = ast.parse(_source_tree())
    allowed = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == "Policy":
            for item in node.body:
                if isinstance(item, ast.FunctionDef) and item.name == "from_env":
                    allowed.update(range(item.lineno, item.end_lineno + 1))
    assert allowed, "Policy.from_env not found"
    hits = []
    for node in ast.walk(tree):
        if (isinstance(node, ast.Attribute) and node.attr in ("environ", "getenv")
                and isinstance(node.value, ast.Name) and node.value.id == "os"):
            hits.append(node.lineno)
    assert hits, "from_env is expected to read os.environ"
    assert all(line in allowed for line in hits), hits


def test_the_table_is_python_39_syntax():
    ast.parse(_source_tree(), feature_version=(3, 9))


# ADR-0040: honor_scope=False is the reaper's question; the default is Layer 1's.

def test_judge_root_honors_scope_by_default(mounts, policy):
    assert R.judge_root("/scratch/someone/runs", mounts, policy) is None


def test_judge_root_without_scope_names_the_innermost_mount(mounts, policy):
    hit = R.judge_root("/scratch/someone/runs", mounts, policy,
                       honor_scope=False)
    assert hit == ("/scratch", "wekafs", "in_scoped_subtree")


def test_judge_root_without_scope_names_the_innermost_of_nested_mounts(
        tmp_path, policy):
    table = tmp_path / "mounts"
    table.write_text("fast /big wekafs rw 0 0\n"
                     "fast /big/proj wekafs rw 0 0\n")
    nested = R.read_mounts(str(table), policy)
    hit = R.judge_root("/big/proj/a/b", nested, policy, honor_scope=False)
    assert hit == ("/big/proj", "wekafs", "in_scoped_subtree")


def test_judge_root_without_scope_keeps_every_other_reason(mounts, policy):
    for path in ("/scratch", "/scratch/someone", "/", "/home"):
        assert (R.judge_root(path, mounts, policy, honor_scope=False)
                == R.judge_root(path, mounts, policy)), path


def test_judge_root_without_scope_ignores_a_cheap_root(mounts, policy):
    assert R.judge_root("/var/tmp/x", mounts, policy,
                        honor_scope=False) is None


def test_a_device_bound_does_not_unscope_a_walk_that_starts_on_the_mount(
        policy):
    """`find /big/a/b -xdev` cannot reach a mount below it, but it still
    enumerates /big/a/b, which is on /big."""
    table = [("/big/a/b/sub", "wekafs"), ("/big", "wekafs")]
    rows = [(m, fs) for m, fs in table]
    hit = R.judge_root("/big/a/b", rows, policy, device_bound=True,
                       honor_scope=False)
    assert hit == ("/big", "wekafs", "in_scoped_subtree")


# A cheap mount nested inside an expensive one (ADR-0040, judge_root(cheap=)).
NESTED = ["/scratch/u/ramdisk"]


def test_judge_root_without_scope_skips_a_root_on_a_nested_cheap_mount(
        mounts, policy):
    for path in ("/scratch/u/ramdisk", "/scratch/u/ramdisk/x"):
        assert R.judge_root(path, mounts, policy, honor_scope=False,
                            cheap=NESTED) is None, path


def test_judge_root_without_scope_keeps_a_sibling_of_a_nested_cheap_mount(
        mounts, policy):
    hit = R.judge_root("/scratch/u/other", mounts, policy, honor_scope=False,
                       cheap=NESTED)
    assert hit == ("/scratch", "wekafs", "in_scoped_subtree")


def test_a_cheap_mount_above_the_expensive_one_keeps_the_hit(mounts, policy):
    """A cheap `/` contains every path; it is not nested inside /scratch."""
    hit = R.judge_root("/scratch/u/other", mounts, policy, honor_scope=False,
                       cheap=["/", "/run"])
    assert hit == ("/scratch", "wekafs", "in_scoped_subtree")


def test_cheap_mounts_leave_the_default_verdict_alone(mounts, policy):
    for path in ("/scratch/u/ramdisk", "/scratch/u/ramdisk/x", "/scratch",
                 "/scratch/u", "/"):
        assert (R.judge_root(path, mounts, policy, cheap=NESTED)
                == R.judge_root(path, mounts, policy)), path


def test_read_cheap_mounts_returns_the_cheap_points_longest_first(
        tmp_path, policy):
    table = tmp_path / "mounts"
    table.write_text("/dev/sda1 / ext4 rw 0 0\n"
                     "fast /scratch wekafs rw 0 0\n"
                     "tmpfs /scratch/u/ramdisk tmpfs rw 0 0\n")
    assert R.read_cheap_mounts(str(table), policy) == [
        "/scratch/u/ramdisk", "/"]
    assert R.read_cheap_mounts(str(tmp_path / "missing"), policy) == []


# A cheap mount stacked over an expensive one at the same point: the last row
# in the table decides (ADR-0040).
@pytest.mark.parametrize("rows, hit", [
    (["fast /scratch wekafs rw 0 0", "tmpfs /scratch tmpfs rw 0 0"], None),
    (["tmpfs /scratch tmpfs rw 0 0", "fast /scratch wekafs rw 0 0"],
     ("/scratch", "wekafs", "in_scoped_subtree")),
    (["srv:/scratch /scratch nfs4 rw 0 0", "auto /scratch autofs rw 0 0"],
     None),
    (["auto /scratch autofs rw 0 0", "srv:/scratch /scratch nfs4 rw 0 0"],
     ("/scratch", "nfs4", "in_scoped_subtree")),
])
def test_the_last_row_at_a_mount_point_decides_its_class(
        tmp_path, policy, rows, hit):
    table = tmp_path / "mounts"
    table.write_text("".join(row + "\n" for row in
                             ["/dev/sda1 / ext4 rw 0 0"] + rows))
    mounts = R.read_mounts(str(table), policy)
    cheap = R.read_cheap_mounts(str(table), policy)
    assert R.judge_root("/scratch/a/b/c", mounts, policy, honor_scope=False,
                        cheap=cheap) == hit


# --------------------------------------------------------------------------
# rclone: a subcommand grammar the shim never judges (ADR-0042)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("case_id,argv,cwd,expected,note",
                         RCLONE_CASES, ids=[c[0] for c in RCLONE_CASES])
def test_rclone_rule_table(case_id, argv, cwd, expected, note, mounts, policy,
                           node_fs):
    refusal = R.check(argv, resolve_cwd(cwd, node_fs), mounts, policy)
    assert (refusal is not None) is expected, "%s: %s" % (case_id, note)


def test_rclone_cases_use_fixture_paths_only():
    for case_id, _argv, cwd, _expected, _note in RCLONE_CASES:
        assert cwd == FAST_CWD or _under_a_fixture_root(cwd), case_id
        assert "/mnt" not in cwd, case_id


def test_rclone_is_never_wrapped_whatever_the_site_lists():
    """layer1=False: the shim has no subcommand grammar, so no site list can
    hand it rclone. It is not part of the default that list replaces."""
    assert "rclone" not in R.DEFAULT_UNWRAPPED
    for unwrapped in (set(), R.DEFAULT_UNWRAPPED, {"fzf"}):
        assert "rclone" not in R.wrapped_names(unwrapped)
        assert R.PROFILE_BY_NAME["rclone"] not in R.wrapped_profiles(unwrapped)
    assert R.tool_from_argv(["/opt/tools/rclone", "ls", "/x"]) == "rclone"


@pytest.mark.parametrize("subcommand", ["mount", "nfsmount", "serve", "rcd",
                                        "gui", "rc", "version", "config",
                                        "mkdir", "rcat", "copyurl"])
def test_rclone_non_walking_subcommands(subcommand):
    profile = R.PROFILE_BY_NAME["rclone"]
    argv = ["rclone", subcommand, "/scratch"]
    assert not R.is_traversal(profile, argv)
    assert R.roots(profile, argv, "/scratch") == []


@pytest.mark.parametrize("token,local", [
    ("foo:bar", None), ("foo,x=1:bar", None), ("x y:z", None),
    ("foo:", None), (":s3:bucket", None), (":s3,env_auth:bucket", None),
    (":local:/scratch", "/scratch"), (":local,nounc:d", "d"),
    (":local:", "."), ("a/b:c", "a/b:c"), ("./foo:bar", "./foo:bar"),
    ("/abs:x", "/abs:x"), ("plain", "plain"),
])
def test_rclone_local_operand(token, local):
    """Measured on rclone 1.75.2: a `:` before any `/` names a remote."""
    assert R._local_operand(token) == local


def test_rclone_subcommand_profile_cannot_claim_layer1():
    with pytest.raises(AssertionError):
        R.Profile(("x",), root_mode="subcommand", subcommands={"ls": 0},
                  layer1=False, wrapped=True)
    with pytest.raises(AssertionError):
        R.Profile(("x",), root_mode="subcommand")


def test_rclone_tree_level_charges_only_the_root():
    profile = R.PROFILE_BY_NAME["rclone"]
    argv = ["rclone", "tree", "--level", "2", "/scratch"]
    assert R.roots(profile, argv, "/var/tmp") == ["/scratch"]


def _rclone_snapshot():
    """tests/data/rclone-options.tsv, written by tools/rclone_options.py."""
    path = os.path.join(ROOT, "tests", "data", "rclone-options.tsv")
    commands, typed, switches = set(), {}, {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("#"):
                continue
            row = line.rstrip("\n").split("\t")
            if row[0] == "command":
                commands.add(row[1])
                continue
            _kind, scope, short, long_, kind = row
            names = {n for n in (short, long_) if n != "-"}
            into = switches if kind == "-" else typed
            into.setdefault(scope, set()).update(names)
    return commands, typed, switches


def test_rclone_option_lists_match_the_snapshot():
    """Every value option the snapshot types is listed, globally or for its
    subcommand, and nothing else is: a switch listed as taking a value
    swallows the operand after it (`tree -s /big`), and a value option left
    out has its value charged as a root (`cat --head 100 r:f`). The
    snapshot is rclone's own help, so the lists are measured, not typed."""
    commands, typed, switches = _rclone_snapshot()
    profile = R.PROFILE_BY_NAME["rclone"]
    assert profile.known_subcommands == commands
    assert set(profile.subcommands) <= commands
    assert set(profile.value_flags) == typed["global"]
    assert not set(profile.value_flags) & switches.get("global", set())
    for name in profile.subcommands:
        assert profile.subcommand_value_flags.get(name, frozenset()) == (
            typed.get(name, set())), name
    assert set(profile.subcommand_value_flags) <= set(profile.subcommands)
