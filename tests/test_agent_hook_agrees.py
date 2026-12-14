"""The agent hook, asserted against the rule table and on its own (ADR-0036).

The hook is the third consumer of `search_rules.py`. Every row of
`argv_cases.CASES` is written out as the Bash command an agent would send --
`shlex.join(argv)`, so the hook's own text reader has to undo the quoting --
and the hook's verdict must be the table's and the shim's. A row the table
and the shim agree on and the hook does not is a failure.

Then the hook's own reading, which no argv row can reach: wrappers, `cd X &&`,
substitutions, here-documents, `sh -c`, the remote half of ssh to a listed
host against the COMPILED mount table, the Grep and Glob tools, the escape
hatch turning deny into ask, and text it cannot read getting no decision.

The hook under test is the real source, stamped by the build's own
`stamp_text()` from a fixture site whose filesystem policy is conftest's
fixture policy and whose mount table is the fixture table. Nothing here is a
site's value (ADR-0014).
"""

import copy
import io
import json
import os
import shlex
import shutil
import subprocess
import sys

import pytest

import _node_helpers as _node
from walk_blocker import __version__, config, paths, search_rules as R, stamp
from walk_blocker.render import agent as render_agent
from argv_cases import CASES, FAST_CWD, RCLONE_CASES
from conftest import make_policy, resolve_cwd

HOOK_SOURCE = os.path.join(paths.node_dir(), "agent", "hooks", "walk_blocker_hook.py")
LOGIN_HOSTS = ["login.fixture", "fixture-alias"]


@pytest.fixture(autouse=True)
def _fixture_home(fixture_home):
    """Every test here judges paths under the fixture `/home`."""


def fixture_site_data(mount_table):
    """The example site with conftest's fixture policy and mount table."""
    data = _node.example_site()
    data["filesystems"].update({
        "remote_fstypes": ["wekafs", "nfs4"], "remote_proxy": True,
        "maxdepth_allowed": 2, "unscoped_depth": 2, "depth_allowance_max": 8,
        "mounts": [{"path": "/home", "class": "expensive", "maxdepth": 4}],
        "mount_table": mount_table,
    })
    data["agent_hook"]["login_hosts"] = list(LOGIN_HOSTS)
    return data


def render_hook(directory, data):
    """The plugin's hooks/ as the build lays it out, from `data`."""
    site = config.SiteConfig(data)
    values = stamp.SiteValues(site, __version__)
    required = stamp.CONSUMERS[render_agent.HOOK_REL]
    text = _node.stamped_text(HOOK_SOURCE, values, required)
    hooks = os.path.join(directory, "hooks")
    os.makedirs(hooks)
    path = os.path.join(hooks, "walk_blocker_hook.py")
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    os.chmod(path, 0o755)
    shutil.copyfile(paths.rules_file(), os.path.join(hooks, "search_rules.py"))
    with open(os.path.join(directory, "rules.md"), "w", encoding="utf-8") as fh:
        fh.write(render_agent.render_rules(site.policy(), site, __version__))
    return path


@pytest.fixture(scope="module")
def hook(tmp_path_factory, node_fs):
    data = fixture_site_data(node_fs["mounts"])
    # The policy the hook was compiled with IS the fixture policy, so its
    # verdicts are comparable with the table's and the shim's.
    assert repr(config.SiteConfig(data).policy()) == repr(make_policy())
    base = str(tmp_path_factory.mktemp("agent"))
    path = render_hook(base, data)
    module = _node.load_module(path, "agent_hook_under_test")
    module.path = path
    return module


def bash(command, cwd="/var/tmp"):
    return {"hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_input": {"command": command}, "cwd": cwd}


def run_main(hook, payload, environ=None):
    """The hook's whole output for one payload, parsed, or None for none."""
    out = io.StringIO()
    text = payload if isinstance(payload, str) else json.dumps(payload)
    assert hook.main(stdin=io.StringIO(text), stdout=out, environ=environ or {}) == 0
    return json.loads(out.getvalue()) if out.getvalue() else None


def verdict(hook, payload, environ=None):
    """"deny", "ask" or None, from the hook's real output."""
    out = run_main(hook, payload, environ)
    if out is None:
        return None
    decision = out["hookSpecificOutput"]["permissionDecision"]
    assert decision in ("deny", "ask"), "the hook never allows: %r" % decision
    return decision


# --------------------------------------------------------------------------
# the shared matrix: a third consumer
# --------------------------------------------------------------------------

@pytest.mark.parametrize("case_id,argv,cwd,expected,note",
                         CASES, ids=[c[0] for c in CASES])
def test_agent_hook_agrees(case_id, argv, cwd, expected, note, hook, mounts,
                           policy, node_fs):
    real_cwd = resolve_cwd(cwd, node_fs)
    table = R.check(argv, real_cwd, mounts, policy) is not None
    assert table is expected, "%s: the table itself disagrees with the row" % case_id
    got = verdict(hook, bash(shlex.join(argv), real_cwd))
    assert (got == "deny") is expected, "%s: %s\nhook=%s table=%s" % (
        case_id, note, got, table)


@pytest.mark.parametrize("case_id,argv,cwd,expected,note",
                         RCLONE_CASES, ids=[c[0] for c in RCLONE_CASES])
def test_agent_hook_agrees_on_rclone(case_id, argv, cwd, expected, note, hook,
                                     mounts, policy, node_fs):
    """The hook judges rclone from the table, though the shim never wraps
    it (ADR-0042)."""
    real_cwd = resolve_cwd(cwd, node_fs)
    table = R.check(argv, real_cwd, mounts, policy) is not None
    assert table is expected, "%s: the table itself disagrees with the row" % case_id
    got = verdict(hook, bash(shlex.join(argv), real_cwd))
    assert (got == "deny") is expected, "%s: %s\nhook=%s table=%s" % (
        case_id, note, got, table)


def test_a_site_unwrapped_list_does_not_switch_off_the_hook_for_rclone(
        tmp_path, node_fs):
    """`[shim].unwrapped_tools` is about Layer 1, which never wraps rclone,
    so listing rclone there leaves the hook judging it (ADR-0042)."""
    data = fixture_site_data(node_fs["mounts"])
    data["shim"]["unwrapped_tools"] = ["fzf", "sk", "rclone"]
    path = render_hook(str(tmp_path), data)
    module = _node.load_module(path, "agent_hook_rclone_unwrapped")
    assert "rclone" in module.UNWRAPPED_TOOLS
    assert verdict(module, bash("rclone sync /scratch bk:")) == "deny"
    assert verdict(module, bash("fzf", "/scratch")) is None
    assert verdict(module, bash("sk", "/scratch")) is None


# --------------------------------------------------------------------------
# the hook's own reading
# --------------------------------------------------------------------------

DENY, ASK, NONE = "deny", "ask", None

# (id, command, cwd, expected)
HOOK_ROWS = [
    # wrappers
    ("env-nice-ionice-timeout",
     "env FOO=1 nice -n 5 ionice -c3 timeout -k 5 10 find /scratch -name x",
     "/var/tmp", DENY),
    ("nohup-stdbuf-background", "nohup stdbuf -oL find /scratch -name x &",
     "/var/tmp", DENY),
    ("command-runs", "command find /scratch -name x", "/var/tmp", DENY),
    ("command-v-looks-up", "command -v find", FAST_CWD, NONE),
    ("exec-a", "exec -a other find /scratch -name x", "/var/tmp", DENY),
    ("time-p", "time -p find /scratch -name x", "/var/tmp", DENY),
    ("absolute-tool-path", "/usr/bin/find /scratch -name x", "/var/tmp", DENY),
    ("env-chdir", "env -C /scratch find . -name x", "/var/tmp", DENY),
    # sequencing and the directory
    ("cd-then-find", "cd /scratch && find . -name x", "/var/tmp", DENY),
    ("cd-away-then-find", "cd /var/tmp && find . -name x", FAST_CWD, NONE),
    ("cd-relative", "cd runs/set-01 && find . -name x", FAST_CWD, NONE),
    ("cd-in-subshell-does-not-leak", "( cd /scratch ); find . -name x",
     "/var/tmp", NONE),
    ("second-of-a-list", "ls; true || grep -r foo /scratch", "/var/tmp", DENY),
    ("pipeline-tail", "ls | grep -r foo /scratch", "/var/tmp", DENY),
    # rg with no path searches a pipe and walks nothing; alone, it walks the
    # cwd (ADR-0041).
    ("rg-reads-the-pipe", "tail -f log | rg --line-buffered error", FAST_CWD, NONE),
    ("rg-alone-walks-the-cwd", "rg error", FAST_CWD, DENY),
    ("rg-path-on-a-pipe", "tail -f log | rg error /scratch", "/var/tmp", DENY),
    ("du-short-exclude-from", "du -X /scratch/ex /var/tmp", "/var/tmp", NONE),
    # A `<` redirect is not readable stdin for the hook, /dev/null included;
    # --files and -f - walk on a pipe too (ADR-0041).
    ("rg-devnull-walks", "rg error </dev/null", FAST_CWD, DENY),
    ("rg-files-devnull-walks", "rg --files </dev/null", FAST_CWD, DENY),
    ("rg-file-redirect-is-judged", "rg error <log", FAST_CWD, DENY),
    ("rg-pipe-then-devnull-walks", "echo x | rg error </dev/null", FAST_CWD, DENY),
    ("rg-reads-a-pipe", "echo x | rg error", FAST_CWD, NONE),
    ("rg-reads-a-here-string", "rg error <<< x", FAST_CWD, NONE),
    ("rg-files-on-a-pipe-walks", "echo x | rg --files", FAST_CWD, DENY),
    ("rg-patterns-from-a-pipe-walk", "echo p | rg -f -", FAST_CWD, DENY),
    # The last stdin redirect wins.
    ("rg-devnull-then-here-string", "rg x </dev/null <<<y", FAST_CWD, NONE),
    ("rg-here-string-then-devnull", "rg x <<<y </dev/null", FAST_CWD, DENY),
    ("rg-file-then-here-string", "rg x <f <<<y", FAST_CWD, NONE),
    ("rg-here-string-then-file", "rg x <<<y <f", FAST_CWD, DENY),
    ("newline-separated", "ls\nfind /scratch -name x", "/var/tmp", DENY),
    ("scoped-is-fine", "find /scratch/a/b -name x", "/var/tmp", NONE),
    ("bounded-is-fine", "find /scratch -maxdepth 1 -name x", "/var/tmp", NONE),
    ("redirections-are-not-roots", "find /var/tmp -name x 2>/dev/null >/scratch/out",
     "/var/tmp", NONE),
    # what the shell would expand at run time
    ("substitution", "echo $(find /scratch -name x)", "/var/tmp", DENY),
    ("backticks", "echo `grep -r foo /scratch`", "/var/tmp", DENY),
    ("substitution-in-quotes", 'echo "$(find /scratch -name x)"', "/var/tmp", DENY),
    ("variable-root-is-unjudged", "find $DIR -name x", "/var/tmp", NONE),
    ("sh-c", "bash -lc 'find /scratch -name x'", "/var/tmp", DENY),
    ("heredoc-body-is-data", "cat <<EOF\nfind /scratch -name x\nEOF\n",
     "/var/tmp", NONE),
    ("heredoc-then-command", "cat <<'EOF'\nhi\nEOF\nfind /scratch -name x",
     "/var/tmp", DENY),
    ("comment-is-data", "ls # find /scratch -name x", "/var/tmp", NONE),
    ("quoted-pattern-is-data", "echo 'find /scratch -name x'", "/var/tmp", NONE),
    # process substitution: a command of its own
    ("process-substitution-in", "cat <(find /scratch -name x)", "/var/tmp", DENY),
    ("process-substitution-first", "diff <(find /scratch) <(ls)", "/var/tmp", DENY),
    ("process-substitution-out", "ls | tee >(grep -r foo /scratch)", "/var/tmp", DENY),
    # a substitution is judged from the directory the reader has tracked
    ("cd-then-substitution", 'cd /scratch && echo "$(find . -name x)"', "/var/tmp", DENY),
    ("cd-then-assignment", "cd /scratch; x=$(find . -name x)", "/var/tmp", DENY),
    ("cd-away-then-substitution", "cd /var/tmp && echo $(find . -name x)",
     FAST_CWD, NONE),
    # where a substitution ends: quotes, here-documents and comments inside
    ("commit-message-heredoc-then-walk",
     "git commit -m \"$(cat <<'EOF'\nIt's done\nEOF\n)\" && find /scratch -name x",
     "/var/tmp", DENY),
    ("apostrophe-in-comment-in-substitution",
     "echo $(ls # it's here\n) && find /scratch -name x", "/var/tmp", DENY),
    ("paren-in-heredoc-in-substitution",
     "echo \"$(cat <<'EOF'\na ( b\nEOF\n)\"; find /scratch -name x", "/var/tmp", DENY),
    ("case-in-substitution-is-unreadable",
     "echo $(case x in a) find /scratch -name x;; esac)", "/var/tmp", NONE),
    ("case-in-substitution-makes-the-call-unreadable",
     "echo $(case x in x) true;; esac); find /scratch -name x", "/var/tmp", NONE),
    ("hash-mid-word-is-not-a-comment", "echo a#b; find /scratch -name x",
     "/var/tmp", DENY),
    ("hash-mid-word-in-substitution", "echo $(echo a#b) ; find /scratch -name x",
     "/var/tmp", DENY),
    ("ansi-c-quoted-delimiter-body-is-data",
     "cat <<$'EOF'\n$(find /scratch -name x)\nEOF\n", "/var/tmp", NONE),
    ("ansi-c-quoted-root", "find $'/scratch' -name x", "/var/tmp", DENY),
    ("ansi-c-escape-is-unjudged", "find $'/scr\\x61tch' -name x", "/var/tmp", NONE),
    # a substitution inside ${...} or $((...))
    ("substitution-in-default", "echo ${x:-$(find /scratch -name y)}", "/var/tmp", DENY),
    ("substitution-in-quoted-default", 'echo "${x:-$(find /scratch -name y)}"',
     "/var/tmp", DENY),
    ("substitution-in-arithmetic", "echo $(( $(find /scratch | wc -l) + 1 ))",
     "/var/tmp", DENY),
    # the shell expands an unquoted here-document's body; a quoted one is data
    ("unquoted-heredoc-substitution", "cat <<EOF\n$(find /scratch -name x)\nEOF\n",
     "/var/tmp", DENY),
    ("unquoted-heredoc-backticks", "cat <<-EOF\n\t`find /scratch -name x`\n\tEOF\n",
     "/var/tmp", DENY),
    ("quoted-heredoc-substitution-is-data",
     "cat <<'EOF'\n$(find /scratch -name x)\nEOF\n", "/var/tmp", NONE),
    ("escaped-heredoc-substitution-is-data",
     "cat <<\\EOF\n$(find /scratch -name x)\nEOF\n", "/var/tmp", NONE),
    # `$'` is ANSI-C quoting only in a word: literal in a body or in "..."
    ("dollar-quote-in-heredoc-body-is-literal",
     "cat <<EOF\nprice $'5\nEOF\nfind /scratch -name x", "/var/tmp", DENY),
    ("dollar-quote-in-double-quotes-is-literal",
     "echo \"price $'5\"; find /scratch -name x", "/var/tmp", DENY),
    ("dollar-quote-in-a-word-is-ansi-c",
     "echo $'a\\nb'; find /scratch -name x", "/var/tmp", DENY),
    # ssh to a login host: judged against the COMPILED table
    ("ssh-listed-host", "ssh login.fixture 'find /home -name x'", "/var/tmp", DENY),
    ("ssh-user-at-host", "ssh someone@login.fixture find /home -name x",
     "/var/tmp", DENY),
    ("ssh-alias-with-options-and-cd",
     "ssh -p 2222 -o BatchMode=yes -tt fixture-alias 'cd /home && find . -name x'",
     "/var/tmp", DENY),
    ("ssh-option-after-host", "ssh login.fixture -t 'find /home -name x'",
     "/var/tmp", DENY),
    ("ssh-value-option-after-host", "ssh login.fixture -l someone find /home -name x",
     "/var/tmp", DENY),
    ("ssh-double-dash-after-host", "ssh login.fixture -- find /home -name x",
     "/var/tmp", DENY),
    ("ssh-double-dash-before-host", "ssh -- login.fixture find /home -name x",
     "/var/tmp", DENY),
    ("ssh-tag-before-host", "ssh -P tag login.fixture find /home -name x",
     "/var/tmp", DENY),
    ("ssh-tag-after-host", "ssh login.fixture -P tag find /home -name x",
     "/var/tmp", DENY),
    ("ssh-the-incident", "ssh login.fixture 'find / /home -type f -name slurm-1_*.out'",
     "/var/tmp", DENY),
    ("ssh-remote-bounded", "ssh login.fixture 'find /home -maxdepth 3 -name x'",
     "/var/tmp", NONE),
    ("ssh-unlisted-host", "ssh other.host 'find /home -name x'", "/var/tmp", NONE),
    ("ssh-a-pattern-is-not-a-host", "ssh login 'find /home -name x'", "/var/tmp", NONE),
    ("ssh-remote-uses-compiled-not-local-table",
     "ssh login.fixture 'find /scratch -name x'", "/var/tmp", NONE),
    ("ssh-remote-relative-root-is-unjudged", "ssh login.fixture 'find . -name x'",
     "/var/tmp", NONE),
    ("ssh-remote-tilde-is-unjudged", "ssh login.fixture 'find ~ -name x'",
     "/var/tmp", NONE),
    ("ssh-interactive", "ssh login.fixture", "/var/tmp", NONE),
    # the escape hatch: the user decides, never the agent
    ("hatch-prefix", "WALK_BLOCKER_UNSCOPED=1 find /scratch -name x", "/var/tmp", ASK),
    ("hatch-env", "env WALK_BLOCKER_UNSCOPED=1 find /scratch -name x", "/var/tmp", ASK),
    ("hatch-export", "export WALK_BLOCKER_UNSCOPED=1; find /scratch -name x",
     "/var/tmp", ASK),
    ("hatch-empty-is-not-set", "WALK_BLOCKER_UNSCOPED= find /scratch -name x",
     "/var/tmp", DENY),
    ("hatch-remote", "ssh login.fixture 'WALK_BLOCKER_UNSCOPED=1 find /home -name x'",
     "/var/tmp", ASK),
    # unreadable: no decision
    ("unterminated-quote", "find /scratch -name 'x", "/var/tmp", NONE),
    ("unterminated-substitution", "echo $(find /scratch", "/var/tmp", NONE),
    ("unterminated-heredoc", "cat <<EOF\nfind /scratch", "/var/tmp", NONE),
    ("trailing-backslash", "find /scratch \\", "/var/tmp", NONE),
]


@pytest.mark.parametrize("case_id,command,cwd,expected", HOOK_ROWS,
                         ids=[r[0] for r in HOOK_ROWS])
def test_the_hooks_own_reading(case_id, command, cwd, expected, hook, node_fs):
    assert verdict(hook, bash(command, resolve_cwd(cwd, node_fs))) == expected, case_id


def test_the_hatch_in_the_hooks_environment_asks(hook):
    payload = bash("find /scratch -name x")
    assert verdict(hook, payload, {"WALK_BLOCKER_UNSCOPED": "1"}) == ASK
    assert verdict(hook, payload, {"WALK_BLOCKER_UNSCOPED": ""}) == DENY
    # It changes a denial into a question and nothing else.
    assert verdict(hook, bash("find /scratch -maxdepth 1"),
                   {"WALK_BLOCKER_UNSCOPED": "1"}) is None


def test_the_shims_test_seams_are_not_honored(hook):
    """A decision is not a journal record, so an unaudited seam that could
    loosen it is not read (ADR-0036)."""
    payload = bash("find /scratch -name x")
    assert verdict(hook, payload, {"WALK_BLOCKER_FSTYPES": "nothing"}) == DENY


# (id, tool, tool_input, cwd, expected)
TOOL_ROWS = [
    ("grep-at-mount", "Grep", {"pattern": "foo", "path": "/scratch"}, "/var/tmp", DENY),
    ("grep-in-expensive-cwd", "Grep", {"pattern": "foo"}, FAST_CWD, DENY),
    ("grep-scoped", "Grep", {"pattern": "foo", "path": "/scratch/a/b"}, "/var/tmp", NONE),
    ("grep-glob", "Grep", {"pattern": "foo", "path": "/", "glob": "*.py"}, "/var/tmp", DENY),
    ("grep-pattern-looks-like-a-path", "Grep", {"pattern": "/scratch"}, "/var/tmp", NONE),
    ("glob-in-cheap-cwd", "Glob", {"pattern": "*.py"}, "/var/tmp", NONE),
    ("read-is-not-judged", "Read", {"file_path": "/scratch/x"}, "/var/tmp", NONE),
    ("grep-without-a-pattern", "Grep", {"path": "/scratch"}, "/var/tmp", NONE),
]


@pytest.mark.parametrize("case_id,tool,tool_input,cwd,expected", TOOL_ROWS,
                         ids=[r[0] for r in TOOL_ROWS])
def test_the_grep_and_glob_tools(case_id, tool, tool_input, cwd, expected, hook, node_fs):
    payload = {"hook_event_name": "PreToolUse", "tool_name": tool,
               "tool_input": tool_input, "cwd": resolve_cwd(cwd, node_fs)}
    assert verdict(hook, payload) == expected, case_id


def test_glob_with_a_path_is_judged_at_the_path(hook):
    """The Glob tool runs `rg --files PATH`; since issue #249 every operand
    of `rg --files` is a root, so the walk is charged at PATH, not the cwd."""
    payload = {"hook_event_name": "PreToolUse", "tool_name": "Glob",
               "tool_input": {"pattern": "**/*.py", "path": "/scratch"},
               "cwd": "/var/tmp"}
    assert verdict(hook, payload) == DENY


# --------------------------------------------------------------------------
# the contract with Claude Code
# --------------------------------------------------------------------------

@pytest.mark.parametrize("text", ["", "not json", "[]", "null", '{"hook_event_name": 1}',
                                  json.dumps({"hook_event_name": "PreToolUse",
                                              "tool_name": "Bash", "tool_input": "x"}),
                                  json.dumps({"hook_event_name": "PreToolUse",
                                              "tool_name": "Bash",
                                              "tool_input": {"command": 7}})])
def test_input_it_cannot_read_gets_no_decision(hook, text):
    assert run_main(hook, text) is None


@pytest.mark.parametrize("command,flags", [
    ("du -sh /home", "(-d --max-depth)"),
    ("dust -d 1 /home", "(-d --depth)"),
    ("ncdu /home", None),
])
def test_a_size_tool_is_refused_with_advice_that_fits_a_size_question(
        hook, command, flags):
    """du, dust and ncdu total sizes (ADR-0043): the refusal says no
    shallower form exists, never offers a content search, and names an
    output-only depth flag where the tool has one."""
    reason = run_main(hook, bash(command))["hookSpecificOutput"][
        "permissionDecisionReason"]
    tool = command.split()[0]
    assert "%s cannot be bounded by depth" % tool in reason
    assert "a total cannot be known without" in reason
    assert "rg --max-depth" not in reason
    assert "has no depth flag" not in reason
    if tool == "ncdu":
        # bare ncdu in a batch job has no terminal: exit 1, nothing walked
        assert "walk-job -- ncdu -o FILE DIR" in reason
        assert "ncdu -f FILE" in reason
        assert "walk-job -- ncdu ..." not in reason
    else:
        assert "walk-job -- %s ..." % tool in reason
    if flags:
        assert "depth-looking flags %s" % flags in reason
    else:
        assert "depth-looking flags" not in reason


def test_a_denial_is_the_shims_refusal_naming_the_alternative(hook):
    out = run_main(hook, bash("find /home -name x"))
    spec = out["hookSpecificOutput"]
    assert spec["hookEventName"] == "PreToolUse"
    assert spec["permissionDecision"] == "deny"
    reason = spec["permissionDecisionReason"]
    assert reason.startswith("REFUSED: find /home would walk /home (wekafs) "
                             "unbounded -- it starts at or just inside /home.")
    # The mount's own allowance, not the global ceiling, as the shim says it.
    assert "Or bound the walk: -maxdepth 4 ..." in reason
    assert "walk-job -- find ..." in reason
    assert "what-to-run-instead.md" in reason
    assert "WALK_BLOCKER_UNSCOPED=1" in reason
    assert "walk-blocker %s" % __version__ in reason
    assert set(out) == {"hookSpecificOutput"}


def test_a_remote_denial_names_the_host(hook):
    out = run_main(hook, bash("ssh login.fixture 'grep -r foo /home'"))
    reason = out["hookSpecificOutput"]["permissionDecisionReason"]
    assert reason.startswith("REFUSED on login.fixture: grep /home would walk /home")


def test_an_ask_says_why_the_user_is_asked(hook):
    out = run_main(hook, bash("find /home -name x"), {"WALK_BLOCKER_UNSCOPED": "1"})
    spec = out["hookSpecificOutput"]
    assert spec["permissionDecision"] == "ask"
    assert spec["permissionDecisionReason"].startswith(
        "WALK_BLOCKER_UNSCOPED is set, so the user decides")


def test_session_start_states_the_rules(hook):
    out = run_main(hook, {"hook_event_name": "SessionStart", "source": "startup"})
    spec = out["hookSpecificOutput"]
    assert spec["hookEventName"] == "SessionStart"
    assert spec["additionalContext"].startswith("# Filesystem walks on ")
    assert "login.fixture" in spec["additionalContext"]


def test_other_events_get_nothing(hook):
    assert run_main(hook, {"hook_event_name": "PostToolUse", "tool_name": "Bash",
                           "tool_input": {"command": "find /scratch"}}) is None


def test_the_docstring_says_advisory_and_names_the_verified_version():
    with open(HOOK_SOURCE, encoding="utf-8") as fh:
        doc = fh.read().split('"""')[1]
    assert "ADVISORY" in doc
    assert "Claude Code 2.1.312" in doc
    assert "never answers\n  `allow`" in doc


# --------------------------------------------------------------------------
# the hook as Claude Code runs it: a process, JSON on stdin
# --------------------------------------------------------------------------

def _interpreters():
    found = [sys.executable]
    for name in ("python3.9", "/usr/bin/python3"):
        path = shutil.which(name) if not os.path.isabs(name) else name
        if path and os.path.exists(path) and path not in found:
            found.append(path)
    return found


@pytest.mark.parametrize("interpreter", _interpreters())
def test_the_hook_runs_as_a_process(hook, interpreter):
    """Through its own file, under each interpreter at hand -- 3.9 where it
    is installed, the floor ADR-0015 sets -- and with no `walk_blocker`
    package importable: the plugin carries its own rule table."""
    env = {"PATH": os.environ.get("PATH", ""), "HOME": "/home/someone"}

    def run(payload, extra=None):
        result = subprocess.run(
            [interpreter, "-I", hook.path], input=json.dumps(payload).encode(),
            capture_output=True, env=dict(env, **(extra or {})), cwd="/")
        assert result.returncode == 0, result.stderr
        assert result.stderr == b"", result.stderr
        return json.loads(result.stdout) if result.stdout.strip() else None

    deny = run(bash("find /scratch -name x"))
    assert deny["hookSpecificOutput"]["permissionDecision"] == "deny"
    ask = run(bash("find /scratch -name x"), {"WALK_BLOCKER_UNSCOPED": "1"})
    assert ask["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert run(bash("find /scratch/a/b -name x")) is None


def test_the_hook_run_as_a_script_writes_no_bytecode(tmp_path, node_fs):
    """A `.pyc` beside the hook is a file `site.lock.json` does not name: a
    staged payload holding one is refused (`extra:`), and `--verify` reports
    one in an installed tree. Run as `hooks.json` and the runbook run it --
    `python3 FILE`, no `-I`, no `-B` -- the hook writes none."""
    path = render_hook(str(tmp_path), fixture_site_data(node_fs["mounts"]))
    result = subprocess.run(
        [sys.executable, path], input=json.dumps(bash("find /scratch -name x")).encode(),
        capture_output=True, env={"PATH": os.environ.get("PATH", "")}, cwd="/")
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert [d for d, subdirs, _ in os.walk(str(tmp_path)) if "__pycache__" in subdirs] == []


def test_hook_rows_and_matrix_cover_the_wrapper_list():
    """Every wrapper the hook strips appears in a row, so a wrapper added to
    the list without a row is visible here."""
    text = "\n".join(r[1] for r in HOOK_ROWS)
    for name in ("env", "nice", "ionice", "timeout", "nohup", "command", "exec",
                 "stdbuf", "time"):
        assert ("%s " % name) in text, name


def test_render_hook_uses_the_consumers_row():
    """The fixture stamps the row the build stamps, not a copy of it."""
    assert set(stamp.CONSUMERS[render_agent.HOOK_REL]) >= {
        "site.toml:agent_hook.login_hosts", "site.toml:filesystems.mounts"}
    assert render_agent.HOOK_REL in stamp.AGENT_CONSUMERS
    assert copy.copy(LOGIN_HOSTS) == LOGIN_HOSTS
