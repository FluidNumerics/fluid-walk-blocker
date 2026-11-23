#!/usr/bin/env python3
"""Layer 1 for Claude Code: judge a Bash, Grep or Glob call before it runs.

ADR-0036. Claude Code's Bash tool defines `find` and `grep` as shell
functions that run its own binary under another name, and its Grep and Glob
tools run a bundled ripgrep in-process, so for this caller the PATH shim is
never looked up. This hook is the same rule table, `search_rules.check()`,
applied to the call as Claude Code describes it on stdin, before it runs.

It is ADVISORY, like the shim (ADR-0001), and weaker than it: the shim is
handed argv after the shell has expanded it, while this reads the command as
TEXT, below the ceiling ADR-0001 names. A variable, a glob, a substitution, a
script file, an alias, an eval or any shape this reader does not model goes
through unjudged, and a call it cannot read at all gets no decision. Any
other client, a session that loaded no plugin, or a user who disables it
bypasses it entirely. Those gaps are Layer 2's, as every Layer 1 gap is.

What it decides, and the three answers it may give:

* **deny**, with the shim's refusal text naming the alternative, when the
  rule table refuses one of the simple commands in the call;
* **ask**, for the same call, when `WALK_BLOCKER_UNSCOPED` is set in the
  hook's own environment or by the command, so that the user decides and not
  the agent;
* **nothing**: exit 0 with no output, for everything else. It never answers
  `allow` and never rewrites a command, so the user's own permission rules
  apply to every call it does not object to.

A Bash command is split into simple commands across `&&`, `||`, `;`, `|`,
`&`, newlines, subshells and command substitutions; the wrappers `env`,
`nice`, `ionice`, `timeout`, `nohup`, `command`, `exec`, `stdbuf` and `time`
are removed; `cd DIR` moves the directory later commands are judged from;
and `sh -c TEXT` is read as TEXT. `ssh [OPTS] HOST CMD...` to a host named
in the compiled `LOGIN_HOSTS` has its remote half judged against the
COMPILED `[[filesystems.mounts]]` table, not the local mount table, from a
directory it does not know: a relative root there goes unjudged. Every other
call is judged locally, against the compiled mount table path, so on a
machine without one (macOS has no /proc/mounts) local walks go unjudged and
the ssh judgement is unaffected.

The hook reads one environment variable, `WALK_BLOCKER_UNSCOPED`. It does not
honour the shim's test seams: they are audited where the shim reads them, and
a hook decision is not a journal record (ADR-0036).

Stdlib-only Python 3.9 (ADR-0015): it runs on a login node and on a
developer's machine, and the site chooses neither interpreter. Every site
value below is a literal stamped at build (ADR-0013); nothing here reads
configuration. `search_rules.py` beside this file is the payload's own,
byte for byte.

The contract with Claude Code -- the PreToolUse input fields `tool_name`,
`tool_input` and `cwd`, and the output's `hookSpecificOutput` with
`permissionDecision` and `permissionDecisionReason`, or `additionalContext`
for SessionStart -- was verified against Claude Code 2.1.312, measured on the
tool. Re-run this hook's tests when Claude Code changes it (ADR-0036).
"""

import json
import os
import re
import string
import sys

# The plugin is flat under hooks/: search_rules.py sits beside this file.
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
# Run as a script, import without writing __pycache__ beside it: a .pyc there
# is a file site.lock.json does not name, so a staged payload holding one is
# refused and --verify reports one in an installed tree. Only as a script:
# a test that imports this module keeps its own interpreter's setting.
if __name__ == "__main__":
    sys.dont_write_bytecode = True
import search_rules as R  # noqa: E402

# --------------------------------------------------------------------------
# Compiled site values (ADR-0013). Every line marked GENERATED is rewritten
# by `walk-blocker build`; the values in the tree are the example site's.
# --------------------------------------------------------------------------
__version__ = '0.3.3'  # GENERATED from VERSION

# The mount policy, field by field, as the reaper carries it. The shim and
# the reaper are compiled from the same site.toml, and the agreement test
# runs the shared argv matrix through this file as a third consumer.
REMOTE_FSTYPES = ('lustre', 'wekafs', 'beegfs', 'gpfs', 'ceph', 'nfs4', 'nfs', 'cifs', 'smb3', 'glusterfs', 'panfs', 'fuse.*', '9p', 'sshfs', 's3fs', 'daos')  # GENERATED from site.toml:filesystems.remote_fstypes
REMOTE_PROXY = True  # GENERATED from site.toml:filesystems.remote_proxy
MAXDEPTH_ALLOWED = 2  # GENERATED from site.toml:filesystems.maxdepth_allowed
UNSCOPED_DEPTH = 2  # GENERATED from site.toml:filesystems.unscoped_depth
DEPTH_ALLOWANCE_MAX = 8  # GENERATED from site.toml:filesystems.depth_allowance_max
# `[[filesystems.mounts]]`, judgement keys only. Also the remote half's
# whole mount table: the hook cannot read the login node's /proc/mounts, so
# on the remote half only a mount listed here as expensive is expensive.
MOUNT_OVERRIDES = ({'path': '/home', 'class': 'expensive', 'maxdepth': 4}, {'path': '/opt/site-tools', 'class': 'cheap'})  # GENERATED from site.toml:filesystems.mounts
MOUNT_TABLE = '/proc/mounts'  # GENERATED from site.toml:filesystems.mount_table
# The tools the shim leaves alone. The hook leaves them alone too, so a call
# the shim would run unjudged is not refused here.
UNWRAPPED_TOOLS = ('fzf', 'sk')  # GENERATED from site.toml:shim.unwrapped_tools

# `[agent_hook].login_hosts`: exact names, compared with the host word of an
# ssh command once `user@` is removed. Empty: no remote half is judged.
LOGIN_HOSTS = ('login.example.org', 'example-login')  # GENERATED from site.toml:agent_hook.login_hosts

# What the refusal names: the guide every user can read, and the site's own
# help lines. The guide is the same installed path the shim's refusal names.
GUIDE_PATH = '/usr/local/lib/walk-blocker/docs/what-to-run-instead.md'  # GENERATED from site.toml:derived.guide_path
DISPLAY_NAME = 'Example HPC login node'  # GENERATED from site.toml:site.display_name
DOCS_URL = 'https://docs.example.org/hpc/walk-blocker'  # GENERATED from site.toml:site.docs_url
CONTACT = 'hpc-help@example.org'  # GENERATED from site.toml:site.contact

POLICY = R.Policy(
    remote_fstypes=REMOTE_FSTYPES,
    remote_proxy=REMOTE_PROXY,
    maxdepth_allowed=MAXDEPTH_ALLOWED,
    unscoped_depth=UNSCOPED_DEPTH,
    depth_allowance_max=DEPTH_ALLOWANCE_MAX,
    mounts={row["path"]: (row["class"], row.get("maxdepth"))
            for row in MOUNT_OVERRIDES})

# The type a remote row reports. The compiled table records a class, not a
# type, and the refusal should not invent one.
REMOTE_FSTYPE = "listed expensive in site.toml"

# How deep `sh -c` and `$(...)` may nest before the reader gives up on the
# call. A bound, so text built to recurse cannot hang a session.
MAX_NESTING = 6

# The rules text the SessionStart hook states, beside the plugin's hooks/.
RULES_FILE = os.path.join(os.path.dirname(_HERE), "rules.md")


class Unreadable(Exception):
    """Text this reader cannot read. The call gets no decision."""


# --------------------------------------------------------------------------
# reading shell text
# --------------------------------------------------------------------------

_OPERATORS = ("&>>", "<<-", "<<<", "&&", "||", ";;", "|&", "<<", ">>", "<&",
              ">&", "&>", "<>", ">|", ";", "|", "&", "(", ")", "<", ">")
_REDIRECTS = frozenset(["<", ">", ">>", "<<", "<<-", "<<<", "<&", ">&", "&>",
                        "&>>", "<>", ">|"])
_STDIN_REDIRECTS = frozenset(["<", "<<", "<<-", "<<<", "<>"])
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.S)


class Word(object):
    """One shell word with its quotes removed. `resolved` is False when the
    shell would expand part of it at run time and this reader cannot."""

    __slots__ = ("text", "resolved")

    def __init__(self, text, resolved):
        self.text = text
        self.resolved = resolved


def _matching(text, i, open_c, close_c):
    """Index of the `close_c` that closes the `open_c` before `i`, stepping
    over quotes and nested pairs."""
    depth, n = 1, len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == "'":
            j = text.find("'", i + 1)
            if j < 0:
                raise Unreadable("unterminated quote")
            i = j + 1
            continue
        if c == '"':
            i = _double_end(text, i + 1) + 1
            continue
        if c == open_c:
            depth += 1
        elif c == close_c:
            depth -= 1
            if depth == 0:
                return i
        i += 1
    raise Unreadable("unterminated %s" % open_c)


def _double_end(text, i):
    """Index of the `"` that closes a double-quoted string opened before `i`."""
    n = len(text)
    while i < n:
        c = text[i]
        if c == "\\":
            i += 2
            continue
        if c == '"':
            return i
        if c == "$" and text.startswith("$(", i):
            i = _matching(text, i + 2, "(", ")") + 1
            continue
        if c == "`":
            i = _backtick_end(text, i + 1) + 1
            continue
        i += 1
    raise Unreadable("unterminated double quote")


def _backtick_end(text, i):
    n = len(text)
    while i < n:
        if text[i] == "\\":
            i += 2
            continue
        if text[i] == "`":
            return i
        i += 1
    raise Unreadable("unterminated backtick")


def _dollar(text, i, subs):
    """Step over one `$` expansion at `i`. Returns (next index, literal),
    where `literal` is the text it stands for when it is knowable -- only a
    bare `$` -- and None otherwise. Command substitutions are collected into
    `subs`, to be judged as commands of their own."""
    n = len(text)
    if text.startswith("$((", i):
        return _matching(text, i + 3, "(", ")") + 2, None
    if text.startswith("$(", i):
        end = _matching(text, i + 2, "(", ")")
        subs.append(text[i + 2:end])
        return end + 1, None
    if text.startswith("${", i):
        return _matching(text, i + 2, "{", "}") + 1, None
    if text.startswith("$'", i):
        j = i + 2
        while j < n and text[j] != "'":
            j += 2 if text[j] == "\\" else 1
        if j >= n:
            raise Unreadable("unterminated $'")
        return j + 1, None
    m = _NAME.match(text, i + 1)
    if m:
        return m.end(), None
    if i + 1 < n and text[i + 1] in string.digits + "?!#$*@-":
        return i + 2, None
    return i + 1, "$"


def lex(text, subs):
    """Tokens: ("w", Word) and ("op", operator). Newlines are operators;
    comments and here-document bodies are dropped."""
    tokens = []
    word, resolved = None, True
    pending_heredocs, want_delimiter = [], None
    i, n = 0, len(text)

    def flush():
        nonlocal word, resolved, want_delimiter
        if word is not None:
            if want_delimiter is not None:
                pending_heredocs.append((word, want_delimiter == "<<-"))
                want_delimiter = None
            tokens.append(("w", Word(word, resolved)))
        word, resolved = None, True

    while i < n:
        c = text[i]
        if c == "\\":
            if i + 1 >= n:
                raise Unreadable("trailing backslash")
            if text[i + 1] != "\n":
                word = (word or "") + text[i + 1]
            i += 2
            continue
        if c == "'":
            j = text.find("'", i + 1)
            if j < 0:
                raise Unreadable("unterminated quote")
            word = (word or "") + text[i + 1:j]
            i = j + 1
            continue
        if c == '"':
            end = _double_end(text, i + 1)
            part, ok = _double_body(text[i + 1:end], subs)
            word = (word or "") + part
            resolved = resolved and ok
            i = end + 1
            continue
        if c == "$":
            i, literal = _dollar(text, i, subs)
            word = (word or "") + (literal or "$")
            resolved = resolved and literal is not None
            continue
        if c == "`":
            end = _backtick_end(text, i + 1)
            subs.append(text[i + 1:end])
            word = (word or "") + "`"
            resolved = False
            i = end + 1
            continue
        if c in " \t\r":
            flush()
            i += 1
            continue
        if c == "#" and word is None:
            j = text.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "\n":
            flush()
            tokens.append(("op", "\n"))
            i += 1
            if pending_heredocs:
                i = _skip_heredocs(text, i, pending_heredocs)
                del pending_heredocs[:]
            continue
        if c in ";|&()<>":
            if c in "<>" and word is not None and word.isdigit() and resolved:
                word = None  # the fd number of `2>file` belongs to the operator
            flush()
            op = next(o for o in _OPERATORS if text.startswith(o, i))
            tokens.append(("op", op))
            if op in ("<<", "<<-"):
                want_delimiter = op
            i += len(op)
            continue
        word = (word or "") + c
        i += 1
    flush()
    if pending_heredocs:
        raise Unreadable("unterminated here-document")
    return tokens


def _double_body(body, subs):
    """The text of a double-quoted string, and whether it is all knowable."""
    out, ok, i, n = [], True, 0, len(body)
    while i < n:
        c = body[i]
        if c == "\\" and i + 1 < n and body[i + 1] in '$`"\\\n':
            if body[i + 1] != "\n":
                out.append(body[i + 1])
            i += 2
            continue
        if c == "$":
            i, literal = _dollar(body, i, subs)
            out.append(literal or "$")
            ok = ok and literal is not None
            continue
        if c == "`":
            end = _backtick_end(body, i + 1)
            subs.append(body[i + 1:end])
            out.append("`")
            ok = False
            i = end + 1
            continue
        out.append(c)
        i += 1
    return "".join(out), ok


def _skip_heredocs(text, i, heredocs):
    """The index past every pending here-document body that starts at `i`."""
    for delimiter, strip_tabs in heredocs:
        while True:
            if i >= len(text):
                raise Unreadable("unterminated here-document")
            j = text.find("\n", i)
            line = text[i:] if j < 0 else text[i:j]
            i = len(text) if j < 0 else j + 1
            if (line.lstrip("\t") if strip_tabs else line) == delimiter:
                break
    return i


def simple_commands(tokens):
    """The token stream as a list of ("cmd", words, stdin_is_piped),
    ("push",) and ("pop",) items, the last two around a subshell."""
    items, words, piped, redirected = [], [], False, False
    i = 0

    def close():
        if words:
            items.append(("cmd", list(words), piped or redirected))
        del words[:]

    while i < len(tokens):
        kind, value = tokens[i]
        if kind == "w":
            words.append(value)
            i += 1
            continue
        if value in _REDIRECTS:
            if value in _STDIN_REDIRECTS:
                redirected = True
            i += 2  # the operator and its target
            continue
        close()
        redirected = False
        if value == "(":
            items.append(("push",))
            piped = False
        elif value == ")":
            items.append(("pop",))
        else:
            piped = value in ("|", "|&")
        i += 1
    close()
    return items


# --------------------------------------------------------------------------
# what a simple command runs
# --------------------------------------------------------------------------

_RESERVED = frozenset(["!", "{", "}", "if", "then", "else", "elif", "fi", "do",
                       "done", "while", "until", "esac"])
_COMPOUND = frozenset(["for", "case", "select", "function", "[[", "((", "eval",
                       "source", ".", "alias"])
_SHELLS = frozenset(["sh", "bash", "dash", "zsh", "ksh", "mksh", "ash"])

# Each wrapper's options that consume the next word, and the ones that end
# its option list; anything else starting with `-` consumes nothing.
_WRAPPER_VALUE_FLAGS = {
    "env": ("-u", "--unset", "-C", "--chdir", "-S", "--split-string"),
    "nice": ("-n", "--adjustment"),
    "ionice": ("-c", "--class", "-n", "--classdata", "-p", "--pid", "-P",
               "--pgid", "-u", "--uid"),
    "timeout": ("-s", "--signal", "-k", "--kill-after"),
    "nohup": (),
    "command": (),
    "exec": ("-a",),
    "stdbuf": ("-i", "--input", "-o", "--output", "-e", "--error"),
    "time": ("-f", "--format", "-o", "--output"),
}

_SSH_VALUE_FLAGS = frozenset("BbcDEeFIiJLlmOopQRSWw")
_SSH_BOOLEAN_FLAGS = frozenset("46AaCfGgKkMNnqsTtVvXxYy")


class Context(object):
    """Where a command runs: its directory (None when unknown), its mount
    rows, whether it is the remote half of an ssh, and to which host."""

    __slots__ = ("cwd", "mounts", "host", "escape")

    def __init__(self, cwd, mounts, host=None, escape=False):
        self.cwd = cwd
        self.mounts = mounts
        self.host = host
        self.escape = escape


class Finding(object):
    """A simple command the rule table refuses, with what the message needs."""

    __slots__ = ("refusal", "argv", "host", "escape", "cwd")

    def __init__(self, refusal, argv, host, escape, cwd):
        self.refusal = refusal
        self.argv = argv
        self.host = host
        self.escape = escape
        self.cwd = cwd


def _basename(word):
    return word.rsplit("/", 1)[-1]


def _strip_wrapper(name, argv):
    """`argv` without the wrapper `name` and its options, or None when what
    it runs cannot be known. Also returns the directory `env -C` moves to
    and whether it set the escape hatch."""
    flags = _WRAPPER_VALUE_FLAGS[name]
    i, chdir, escape = 1, None, False
    if name == "command" and any(w.text in ("-v", "-V") for w in argv[1:2]):
        return None, None, False  # a lookup, not a run
    while i < len(argv):
        token = argv[i].text
        if token == "--":
            i += 1
            break
        if name == "env":
            m = _ASSIGNMENT.match(token)
            if m:
                if m.group(1) == R.ESCAPE_HATCH and (m.group(2) or not argv[i].resolved):
                    escape = True
                i += 1
                continue
            if token in ("-S", "--split-string") or token.startswith(("-S", "--split-string=")):
                return None, None, False
            if token in ("-C", "--chdir"):
                if i + 1 >= len(argv):
                    return None, None, False
                chdir = argv[i + 1]
                i += 2
                continue
            if token.startswith("--chdir="):
                chdir = Word(token[len("--chdir="):], argv[i].resolved)
                i += 1
                continue
        if not token.startswith("-") or token == "-":
            break
        if token in flags:
            i += 2
            continue
        i += 1
    if name == "timeout":
        i += 1  # the duration
    rest = argv[i:]
    if not rest:
        return None, None, False
    return rest, chdir, escape


def _resolve_dir(word, ctx):
    """The directory `cd WORD` moves to, or None when it cannot be known."""
    if word is None:
        if ctx.host is not None:
            return None
        return os.path.expanduser("~")
    if not word.resolved or word.text == "-":
        return None
    path = word.text
    if path.startswith("~"):
        if ctx.host is not None:
            return None
        return R.clean_path(path, "/")
    if path.startswith("/"):
        return R.clean_path(path, "/")
    if ctx.cwd is None:
        return None
    return R.clean_path(path, ctx.cwd)


def _shell_text(argv):
    """The TEXT of `sh -c TEXT`, or None for any other shell invocation."""
    i = 1
    while i < len(argv):
        token = argv[i].text
        if token == "-c" or (token.startswith("-") and not token.startswith("--")
                             and "c" in token[1:]):
            if i + 1 < len(argv) and argv[i + 1].resolved:
                return argv[i + 1].text
            return None
        if token in ("-o", "+o", "-O", "+O"):
            i += 2
            continue
        if token.startswith(("-", "+")):
            i += 1
            continue
        return None
    return None


def ssh_remote(argv):
    """(host, remote words) for `ssh [OPTS] HOST CMD...`, or None.

    ssh joins its trailing words with spaces and the remote shell parses the
    result again, so the words are returned as they reach ssh, to be joined
    and read a second time.
    """
    i = 1
    while i < len(argv):
        token = argv[i].text
        if not argv[i].resolved:
            return None
        if token == "--":
            i += 1
            break
        if not token.startswith("-") or token == "-":
            break
        letters = token[1:]
        j = 0
        while j < len(letters):
            if letters[j] in _SSH_VALUE_FLAGS:
                if j == len(letters) - 1:
                    i += 1  # the value is the next word
                break
            if letters[j] not in _SSH_BOOLEAN_FLAGS:
                return None
            j += 1
        i += 1
    if i >= len(argv) or not argv[i].resolved:
        return None
    host = argv[i].text.rsplit("@", 1)[-1]
    return host, argv[i + 1:]


def _judge_tool(argv, ctx, piped):
    """A Finding for one tool invocation, or None."""
    if not all(w.resolved for w in argv):
        return None
    texts = [w.text for w in argv]
    name = _basename(texts[0])
    profile = R.PROFILE_BY_NAME.get(name)
    if profile is None or name in UNWRAPPED_TOOLS:
        return None
    texts[0] = name
    stdin_is_tty = not piped
    cwd = ctx.cwd
    if cwd is None:
        # Where the command runs is not known, so only roots that do not
        # depend on it can be judged; one that does leaves the call unjudged.
        for raw, _path in R.resolved_roots(profile, texts, _UNKNOWN_CWD, stdin_is_tty):
            if not raw.startswith("/"):
                return None
        cwd = _UNKNOWN_CWD
    elif ctx.host is not None and any(t.startswith("~") for t in texts[1:]):
        return None
    refusal = R.check(texts, cwd, ctx.mounts, POLICY, stdin_is_tty)
    if refusal is None:
        return None
    return Finding(refusal, texts, ctx.host, ctx.escape, cwd)


# A directory no mount can contain, standing for "not known" in a judgement
# whose every root has already been shown to be absolute.
_UNKNOWN_CWD = "/\x00walk-blocker-unknown-cwd"


def judge_text(text, ctx, remote_mounts, nesting=0):
    """The first Finding among the simple commands of `text`, or None."""
    if nesting > MAX_NESTING:
        raise Unreadable("nested too deep")
    subs = []
    items = simple_commands(lex(text, subs))
    start = ctx.cwd
    stack = []
    for item in items:
        if item[0] == "push":
            stack.append((ctx.cwd, ctx.escape))
            continue
        if item[0] == "pop":
            if stack:
                ctx.cwd, ctx.escape = stack.pop()
            continue
        found = _judge_simple(item[1], item[2], ctx, remote_mounts, nesting)
        if found is not None:
            return found
    for sub in subs:
        found = judge_text(sub, Context(start, ctx.mounts, ctx.host, ctx.escape),
                           remote_mounts, nesting + 1)
        if found is not None:
            return found
    return None


def _judge_simple(words, piped, ctx, remote_mounts, nesting):
    escape = False
    while words and words[0].resolved and words[0].text in _RESERVED:
        words = words[1:]
    while words:
        m = _ASSIGNMENT.match(words[0].text)
        if not m:
            break
        if m.group(1) == R.ESCAPE_HATCH and (m.group(2) or not words[0].resolved):
            escape = True
        words = words[1:]
    if not words or not words[0].resolved:
        return None
    name = _basename(words[0].text)
    if name in _COMPOUND:
        return None
    if name == "export":
        for w in words[1:]:
            m = _ASSIGNMENT.match(w.text)
            if m and m.group(1) == R.ESCAPE_HATCH and (m.group(2) or not w.resolved):
                ctx.escape = True
        return None
    sub_ctx = Context(ctx.cwd, ctx.mounts, ctx.host, ctx.escape or escape)
    while name in _WRAPPER_VALUE_FLAGS:
        words, chdir, wrapped_escape = _strip_wrapper(name, words)
        if words is None or not words[0].resolved:
            return None
        if chdir is not None:
            sub_ctx.cwd = _resolve_dir(chdir, sub_ctx)
        sub_ctx.escape = sub_ctx.escape or wrapped_escape
        name = _basename(words[0].text)
    if name in ("cd", "pushd"):
        operands = [w for w in words[1:] if not w.text.startswith("-") or w.text == "-"]
        ctx.cwd = _resolve_dir(operands[0] if operands else None, ctx)
        return None
    if name in _SHELLS:
        text = _shell_text(words)
        if text is None:
            return None
        return judge_text(text, sub_ctx, remote_mounts, nesting + 1)
    if name == "ssh":
        if ctx.host is not None:
            return None  # a hop beyond the login host: not ours to judge
        remote = ssh_remote(words)
        if remote is None or remote[0] not in LOGIN_HOSTS or not remote[1]:
            return None
        if not all(w.resolved for w in remote[1]):
            return None
        text = " ".join(w.text for w in remote[1])
        return judge_text(text, Context(None, remote_mounts, remote[0], sub_ctx.escape),
                          remote_mounts, nesting + 1)
    return _judge_tool(words, sub_ctx, piped)


# --------------------------------------------------------------------------
# the tools
# --------------------------------------------------------------------------

def local_mounts():
    """The expensive rows of the compiled mount table path. An absent table
    -- a machine with no /proc/mounts -- is no rows, so local walks go
    unjudged rather than refused."""
    return R.read_mounts(MOUNT_TABLE, POLICY)


def remote_mounts():
    """The compiled `[[filesystems.mounts]]` expensive rows, in read_mounts()'s
    shape and order: the remote half's whole mount table."""
    rows = [(R.clean_path(row["path"], "/"), REMOTE_FSTYPE, "", "")
            for row in MOUNT_OVERRIDES if row["class"] == "expensive"]
    rows.sort(key=lambda row: len(row[0]), reverse=True)
    return rows


def tool_argv(tool_name, tool_input, cwd):
    """The rg argv Claude Code's Grep or Glob tool amounts to, or None.

    Both tools run ripgrep: Grep searches for `pattern` under `path`, Glob
    lists the files under `path` that match `pattern`. A missing path is the
    session's directory, which is where the tool searches.
    """
    path = tool_input.get("path") or cwd
    pattern = tool_input.get("pattern")
    if not isinstance(path, str) or not isinstance(pattern, str):
        return None
    if tool_name == "Grep":
        argv = ["rg", "-e", pattern]
        glob = tool_input.get("glob")
        if isinstance(glob, str) and glob:
            argv += ["--glob", glob]
        return argv + ["--", path]
    if tool_name == "Glob":
        return ["rg", "--files", "--glob", pattern, path]
    return None


def judge(payload, environ=None):
    """The Finding for one PreToolUse payload, or None."""
    environ = os.environ if environ is None else environ
    tool_name = payload.get("tool_name")
    tool_input = payload.get("tool_input")
    cwd = payload.get("cwd")
    if not isinstance(tool_input, dict):
        return None
    if not isinstance(cwd, str) or not cwd.startswith("/"):
        cwd = None
    escape = bool(environ.get(R.ESCAPE_HATCH))
    if tool_name == "Bash":
        command = tool_input.get("command")
        if not isinstance(command, str):
            return None
        ctx = Context(cwd, local_mounts(), None, escape)
        return judge_text(command, ctx, remote_mounts())
    if tool_name in ("Grep", "Glob"):
        if cwd is None:
            return None
        argv = tool_argv(tool_name, tool_input, cwd)
        if argv is None:
            return None
        return _judge_tool([Word(t, True) for t in argv],
                           Context(cwd, local_mounts(), None, escape), True)
    return None


# --------------------------------------------------------------------------
# the refusal
# --------------------------------------------------------------------------

def refusal_text(finding):
    """The shim's refusal, in the shim's words, for a call the agent made.

    Built from the same rule-table profile and the same compiled values the
    shim's text is generated from, so the remedy it names is the one the
    shim would name. The escape-hatch paragraph says who decides, because
    here the reader is an agent.
    """
    r = finding.refusal
    profile = R.PROFILE_BY_NAME[r.tool]
    if r.reason == "descends_into":
        why = "starts above %s and descends into it" % r.mount
    else:
        why = "starts at or just inside %s" % r.mount
    where = " on %s" % finding.host if finding.host else ""
    lines = ["REFUSED%s: %s %s would walk %s (%s) unbounded -- it %s."
             % (where, r.tool, r.root, r.mount, r.fstype, why)]
    if r.reason == "descends_into" and profile.device_flags:
        lines += ["", "Or keep the walk on the filesystem it starts from:",
                  "    %s %s ..." % (r.tool, profile.device_flags[0])]
    if profile.depth_flags:
        lines += ["", "Or bound the walk: %s %s ..." % (profile.depth_flags[0],
                                                     _allowance(finding)),
                  "Or start at least %d components below %s." % (UNSCOPED_DEPTH, r.mount)]
    elif profile.output_only_depth_flags:
        lines += ["", "%s cannot be bounded by depth. Its depth-looking flags (%s)"
                  % (r.tool, " ".join(profile.output_only_depth_flags)),
                  "prune the OUTPUT, not the walk: a total cannot be known without",
                  "reading everything below it. There is no shallower form of this",
                  "question -- start at least %d components below %s."
                  % (UNSCOPED_DEPTH, r.mount)]
    else:
        lines += ["", "%s has no depth flag, so this walk cannot be bounded. Either:" % r.tool,
                  "    rg --max-depth %d PATTERN PATH" % MAXDEPTH_ALLOWED,
                  "    find PATH -maxdepth %d -type f -exec %s ... {} +"
                  % (MAXDEPTH_ALLOWED, r.tool),
                  "or start at least %d components below %s." % (UNSCOPED_DEPTH, r.mount)]
    lines += ["", "Or run it off the login node, under a limit the scheduler enforces:",
              "    walk-job -- %s ...          # see walk-job -h" % r.tool,
              "",
              "This hook is advisory (ADR-0036), like the shim it stands in for.",
              "Do not work around it: if this walk is wanted, ask the user. Only",
              "the user may set %s=1 where Claude Code runs, which" % R.ESCAPE_HATCH,
              "makes this hook ask them instead of refusing.",
              "",
              "Guide: %s" % GUIDE_PATH]
    if DOCS_URL:
        lines.append("Documentation: %s" % DOCS_URL)
    if CONTACT:
        lines.append("Contact: %s" % CONTACT)
    lines += ["", "walk-blocker %s on %s" % (__version__, DISPLAY_NAME)]
    return "\n".join(lines)


def _allowance(finding):
    """The deepest bound this walk may carry, as the shim advises it: the
    strictest allowance among the mounts it enters, not the global one."""
    r = finding.refusal
    mounts = remote_mounts() if finding.host else local_mounts()
    try:
        return R.root_depth_allowance(R.clean_path(r.root, finding.cwd), mounts,
                                      (r.mount, r.fstype, r.reason), POLICY)
    except ValueError:
        # The message must not cost the decision: a root this function
        # resolves differently from check() falls back to the named mount.
        return R.depth_allowance(r.mount, POLICY)


def decision(finding):
    """The PreToolUse output for a Finding: deny, or ask under the hatch."""
    text = refusal_text(finding)
    if finding.escape:
        text = ("%s is set, so the user decides: the walk below would "
                "otherwise be refused.\n\n%s" % (R.ESCAPE_HATCH, text))
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse",
        "permissionDecision": "ask" if finding.escape else "deny",
        "permissionDecisionReason": text,
    }}


def session_start():
    """The rules text, as context for the session, or None without one."""
    try:
        with open(RULES_FILE, encoding="utf-8") as fh:
            text = fh.read()
    except (OSError, UnicodeDecodeError):
        return None
    return {"hookSpecificOutput": {"hookEventName": "SessionStart",
                                   "additionalContext": text}}


def main(stdin=None, stdout=None, environ=None):
    """Exit 0 always. Output is a decision or nothing; a payload or a command
    this cannot read is nothing, and the user's own permission rules apply."""
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    try:
        payload = json.loads(stdin.read())
        if not isinstance(payload, dict):
            return 0
        event = payload.get("hook_event_name")
        if event == "SessionStart":
            out = session_start()
        elif event == "PreToolUse":
            finding = judge(payload, environ)
            out = decision(finding) if finding is not None else None
        else:
            out = None
    except (Unreadable, ValueError, KeyError, TypeError, IndexError,
            AttributeError, RecursionError, OSError):
        return 0
    if out is not None:
        stdout.write(json.dumps(out) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
