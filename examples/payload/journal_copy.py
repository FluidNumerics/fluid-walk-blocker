#!/usr/bin/env python3
"""Copy Layer 1's journal records into the spool (ADR-0044).

Stdlib-only Python 3.9 (ADR-0015), shipped verbatim in the payload and run as
root by `walk-blocker-journal-copy.service` on a timer of its own. It shares
no unit, ordering or dependency with `walk-blocker.service`, so a journal
that stalls stalls this copy and never a reaper poll.

Why a copy at all. Everything the shim and the relink report goes to journald
through `logger -t walk-blocker` (ADR-0012), and journald's retention is a
property of the node: under `SplitMode=uid` with a `SystemMaxFiles` cap, a
busy login node can keep less than a day. A refusal or an escape-hatch
override is an event, and an event cannot be re-asserted the way a standing
condition is (ADR-0030), so the history Layer 1 exists to give is kept here,
in the spool, for as long as the trail's.

Each run reads every entry with `SYSLOG_IDENTIFIER=walk-blocker` after the
cursor it saved last time and appends one row per entry to
`<spool>/layer1-audit.jsonl`:

    uid, pid   from `_UID` and `_PID`, which journald stamps from the socket.
               The authority for who logged a record: any account can run
               `logger -t walk-blocker` with any text, so the record's own
               fields are the caller's claim and `uid` is not.
    ts         from `__REALTIME_TIMESTAMP`, UTC, to the microsecond
    cursor     from `__CURSOR`. Rows can repeat (a crash between the rows'
               sync and the state's rename copies them again); a reader
               dedups on this.
    record     the shim's own JSON object, parsed from `MESSAGE`
    message    instead of `record`, with `unparsed: true`, when `MESSAGE` is
               not a JSON object -- logger(1) truncates a long one -- or
               holds a number JSON cannot carry (NaN, Infinity, 1e999)
    message_truncated
               true beside `unparsed` when `MESSAGE` ran past the shim's own
               8 KiB bound and only its first MESSAGE_MAX_BYTES were kept

Three rows say what span the file covers: `copy_started` on the first run (or
after a state file that could not be read), naming the oldest entry the
journal still held, and `gap` when the journal's oldest entry is newer than
the time the last run read through, so entries in between may have rotated
away uncopied. A `gap` says records may be missing, never that any were.
The oldest entry is the whole merged journal's, so a `gap` row detects only
whole-journal rotation: under `SplitMode=uid` one user's file can rotate
records away while another file still holds an older entry, and no row is
written (ADR-0044). And `discarded`, which opens the file after a rotation
that deleted the older generation, naming the earliest record `ts` in the
first 256 KiB of that generation and the latest in its last 256 KiB: any
account can log under the tag, so a flood can push records out of both
generations, and the loss is written down rather than read as silence.

The file is written as the reaper writes the trail: through a checked spool
descriptor, `O_NOFOLLOW`, only into a spool that carries its marker when run
as root (ADR-0025), `0640` with the group from the spool's setgid bit, and
rotated to one `.1` generation at `[reaper].audit_max_bytes`. Those rules
are the reaper's own functions, imported, so the two writers cannot drift.

journalctl's output is read as it arrives and written in batches of
BATCH_ENTRIES, each followed by the saved position, `<spool>/layer1-copy.state`,
replaced by rename only after the rows it covers are written and synced. A
backlog too large to read before `--timeout` is copied across runs: at the
deadline the run keeps every entry it has read, saves the position after the
last, and the next run reads on from there. Neither the time nor the memory
a run uses grows with the backlog, past one batch.

Exit codes:

    0  copied, or nothing new, or stopped at the deadline with every entry
       it read copied and its position saved
    2  the journal could not be read, or the read timed out before any
       entry arrived; the entries read before the failure are copied and
       their position saved, so the next run starts after the last of them
    4  UNRECORDED: the spool failed its check or a write into it failed;
       the position stays at the last batch written
"""

import argparse
import json
import math
import os
import select
import subprocess
import sys
import tempfile
import time
from stat import S_ISREG

# The payload is flat: reaper.py sits beside this file, and its spool checks
# are the ones the trail is written under.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reaper  # noqa: E402

__version__ = reaper.__version__

EXIT_OK = 0
EXIT_JOURNAL = 2
EXIT_UNRECORDED = 4

# The copy and its position, by name under the spool. deploy.py carries the
# same literals among the files whose mode it asserts, and a test pins that
# the two agree.
COPY_NAME = "layer1-audit.jsonl"
STATE_NAME = "layer1-copy.state"

# What logger(1) tags Layer 1's records with: the shim's escape hatch and
# refusals, and the relink's reports (ADR-0012).
IDENTIFIER = "walk-blocker"

# The most of one MESSAGE a row keeps, in bytes: the shim's own bound,
# SG_LOG_SIZE, which it passes to `logger --size`, so every record the shim
# writes fits whole. Anything longer was not written by the shim, and any
# account can send a MESSAGE of any size through journald's native protocol;
# a test pins this against the shim (ADR-0044).
MESSAGE_MAX_BYTES = 8192


# How much of each end of a generation the `discarded` row reads to find its
# first and last `ts`: past the longest row, a cut MESSAGE escaped.
SPAN_READ_BYTES = 256 * 1024

# Entries written and their position saved together. A batch bounds the
# memory a run holds and the work a failure part-way through can lose.
BATCH_ENTRIES = 1000


STATE_ABSENT = "absent"
STATE_UNREADABLE = "unreadable"


class JournalUnreadable(Exception):
    """journalctl could not be run, failed, timed out, or printed something
    that is not its JSON. Entries read before it are kept; the rest are read
    again by the next run."""


class JournalTimedOut(JournalUnreadable):
    """The run's deadline passed during a read."""


def iso_usec(usec):
    """`__REALTIME_TIMESTAMP` (microseconds since the epoch) as ISO 8601 UTC."""
    seconds, micros = divmod(int(usec), 1000000)
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(seconds)) + (
        ".%06dZ" % micros)


def now_usec():
    return int(time.time() * 1000000)


def _remaining(deadline):
    left = deadline - time.monotonic()
    if left <= 0:
        raise JournalTimedOut("the journal read timed out")
    return left


def oldest_entry_usec(journalctl, deadline):
    """The `__REALTIME_TIMESTAMP` of the oldest entry the journal holds, of
    any kind, or None when it holds none.

    journalctl prints oldest first, so this reads one line and stops it:
    a journalctl on systemd before 254 has no option that prints the oldest
    entry alone, and `--list-boots` prints local time in a format that
    changes between releases."""
    cmd = [journalctl, "-q", "--no-pager", "-o", "json"]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE)
    except OSError as exc:
        raise JournalUnreadable("%s could not be run: %s"
                                % (journalctl, exc.strerror or exc))
    line = b""
    try:
        while b"\n" not in line:
            ready, _w, _x = select.select([proc.stdout], [], [],
                                          _remaining(deadline))
            if not ready:
                raise JournalTimedOut("the journal read timed out")
            chunk = os.read(proc.stdout.fileno(), 65536)
            if not chunk:
                break
            line += chunk
    finally:
        if proc.poll() is None:
            proc.kill()
        _out, err = proc.communicate()
    first = line.split(b"\n", 1)[0].strip()
    if not first:
        if proc.returncode not in (0, None):
            raise JournalUnreadable(
                "%s exited %d: %s" % (journalctl, proc.returncode,
                                      err.decode("utf-8", "replace").strip()))
        return None
    try:
        return int(json.loads(first.decode("utf-8"))["__REALTIME_TIMESTAMP"])
    except (ValueError, KeyError, TypeError, UnicodeDecodeError):
        raise JournalUnreadable("the oldest journal entry has no readable "
                                "__REALTIME_TIMESTAMP")


def _parse_entry(line):
    try:
        entry = json.loads(line.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise JournalUnreadable("journalctl printed a line that is not its "
                                "JSON")
    if (not isinstance(entry, dict) or "__CURSOR" not in entry
            or "__REALTIME_TIMESTAMP" not in entry):
        raise JournalUnreadable("journalctl printed an entry with no cursor "
                                "or timestamp")
    return entry


def stream_entries(journalctl, cursor, deadline):
    """Every walk-blocker entry after `cursor` (all of them when it is None),
    oldest first, yielded as parsed JSON objects as journalctl prints them.

    Raises JournalTimedOut when the deadline passes and JournalUnreadable on
    any other failure, after yielding every entry read before it, so the
    caller keeps those. journalctl's stderr goes to a file, not a pipe, so
    a stderr it fills cannot stall the read of its stdout."""
    # --all, because without it journalctl prints any field over 4096 bytes
    # as null, and a shim record can be up to 8 KiB. entry_row() keeps
    # `_UID`, `_PID`, `__REALTIME_TIMESTAMP`, `__CURSOR` and `MESSAGE` and
    # drops the rest, which includes fields a caller chose to send.
    cmd = [journalctl, "-q", "--no-pager", "--all", "-o", "json",
           "SYSLOG_IDENTIFIER=" + IDENTIFIER]
    if cursor:
        cmd.append("--after-cursor=" + cursor)
    with tempfile.TemporaryFile() as errfile:
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                    stderr=errfile)
        except OSError as exc:
            raise JournalUnreadable("%s could not be run: %s"
                                    % (journalctl, exc.strerror or exc))
        try:
            parts = []
            while True:
                ready, _w, _x = select.select([proc.stdout], [], [],
                                              _remaining(deadline))
                if not ready:
                    raise JournalTimedOut("the journal read timed out")
                chunk = os.read(proc.stdout.fileno(), 65536)
                if not chunk:
                    break
                # Joined once per line, so a long line costs its length
                # once, not once per chunk.
                start = 0
                while True:
                    newline = chunk.find(b"\n", start)
                    if newline < 0:
                        parts.append(chunk[start:])
                        break
                    parts.append(chunk[start:newline])
                    line, parts = b"".join(parts), []
                    start = newline + 1
                    if line.strip():
                        yield _parse_entry(line)
            tail = b"".join(parts)
            if tail.strip():
                yield _parse_entry(tail)
            try:
                code = proc.wait(timeout=_remaining(deadline))
            except subprocess.TimeoutExpired:
                raise JournalTimedOut("the journal read timed out")
            if code != 0:
                errfile.seek(0)
                raise JournalUnreadable(
                    "%s exited %d: %s" % (journalctl, code,
                                          errfile.read().decode(
                                              "utf-8", "replace").strip()))
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait()
            proc.stdout.close()


def _single(value):
    """One journal field's value as text. journalctl prints a field that is
    not valid UTF-8 as an array of byte values, and a field sent more than
    once as an array of its values."""
    if isinstance(value, list):
        if all(isinstance(v, int) for v in value):
            return bytes(v & 0xFF for v in value).decode("utf-8", "replace")
        return json.dumps(value)
    return value


def _number(value):
    try:
        return int(_single(value))
    except (TypeError, ValueError):
        return None


def _refuse_constant(name):
    raise ValueError("%s is not JSON" % name)


def _finite(text):
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("%s is not a finite number" % text)
    return value


# The deepest record a row keeps parsed. Python's encoder recurses once per
# level, and a record the decoder accepted can still be too deep for it to
# write back: one too deep failed the whole run, saved no position, and
# stalled every later run on that entry. The shim's records are a few
# levels deep; a deeper one is kept as text.
MAX_RECORD_DEPTH = 64


def _deeper_than(value, limit):
    """Whether `value` nests containers more than `limit` levels deep,
    measured without recursion."""
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, dict):
            children = item.values()
        elif isinstance(item, list):
            children = item
        else:
            continue
        if depth > limit:
            return True
        stack.extend((child, depth + 1) for child in children)
    return False


def entry_row(entry):
    """The copied row for one journal entry."""
    row = {
        "uid": _number(entry.get("_UID")),
        "pid": _number(entry.get("_PID")),
        "ts": iso_usec(entry["__REALTIME_TIMESTAMP"]),
        "cursor": entry["__CURSOR"],
    }
    value = entry.get("MESSAGE")
    truncated = False
    if isinstance(value, list) and all(isinstance(v, int) for v in value):
        # Not valid UTF-8, so journalctl printed its bytes. The cap counts
        # those bytes, not the larger text their replacement makes.
        raw = bytes(v & 0xFF for v in value)
        truncated = len(raw) > MESSAGE_MAX_BYTES
        message = raw[:MESSAGE_MAX_BYTES].decode("utf-8", "replace")
    else:
        message = _single(value)
        if isinstance(message, str):
            raw = message.encode("utf-8", "replace")
            if len(raw) > MESSAGE_MAX_BYTES:
                # Cut on a byte count, dropping a character the cut splits.
                message = raw[:MESSAGE_MAX_BYTES].decode("utf-8", "ignore")
                truncated = True
    parsed = None
    if isinstance(message, str) and not truncated:
        try:
            # Python's decoder accepts NaN, Infinity and an overflowing
            # 1e999, and its encoder writes them back as tokens outside JSON,
            # so a strict reader would refuse the whole file. Such a record
            # is kept as text instead.
            parsed = json.loads(message, parse_constant=_refuse_constant,
                                parse_float=_finite)
        # RecursionError too: Python 3.9's decoder recurses once per
        # nesting level, and any account can send a deeply nested MESSAGE.
        except (ValueError, RecursionError):
            parsed = None
    if isinstance(parsed, dict) and _deeper_than(parsed, MAX_RECORD_DEPTH):
        parsed = None
    if isinstance(parsed, dict):
        row["record"] = parsed
    else:
        row["message"] = message if isinstance(message, str) else None
        row["unparsed"] = True
        if truncated:
            row["message_truncated"] = True
    return row


def load_state(fd):
    """(state, None) or (None, STATE_ABSENT | STATE_UNREADABLE), read
    through the spool's descriptor without following a link."""
    try:
        entry = os.open(STATE_NAME, os.O_RDONLY | os.O_NOFOLLOW
                        | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
    except FileNotFoundError:
        return None, STATE_ABSENT
    except OSError:
        return None, STATE_UNREADABLE
    try:
        with os.fdopen(entry, "r", encoding="utf-8") as fh:
            info = os.fstat(fh.fileno())
            if not S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
                return None, STATE_UNREADABLE
            state = json.load(fh)
    except (OSError, ValueError):
        return None, STATE_UNREADABLE
    if (not isinstance(state, dict)
            or not isinstance(state.get("checked_through"), int)
            or not (state.get("cursor") is None
                    or isinstance(state.get("cursor"), str))):
        return None, STATE_UNREADABLE
    return state, None


def _entry_times(lines):
    """The `ts` of every entry row among `lines`. Coverage rows carry no
    `cursor` and are stamped with the time of the run, not of a record, so
    they say nothing about which records a generation held."""
    times = []
    for line in lines:
        try:
            row = json.loads(line.decode("utf-8"))
        except (ValueError, UnicodeDecodeError, RecursionError):
            continue
        if (isinstance(row, dict) and "cursor" in row
                and isinstance(row.get("ts"), str)):
            times.append(row["ts"])
    return times


def generation_span(fd, name):
    """(earliest ts among the entry rows in the first SPAN_READ_BYTES of the
    generation `name`, latest ts among those in its last SPAN_READ_BYTES),
    read through the spool's descriptor without following a link; None
    when there is no such file.

    Either time is None when it cannot be read: a loss is still recorded
    when its extent is unknown."""
    try:
        entry = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                        | os.O_CLOEXEC, dir_fd=fd)
    except FileNotFoundError:
        return None
    except OSError:
        return (None, None)
    try:
        info = os.fstat(entry)
        if not S_ISREG(info.st_mode):
            return (None, None)
        head = os.pread(entry, SPAN_READ_BYTES, 0)
        tail = os.pread(entry, SPAN_READ_BYTES,
                        max(0, info.st_size - SPAN_READ_BYTES))
    except OSError:
        return (None, None)
    finally:
        os.close(entry)
    # A line cut by either window does not parse and is skipped. The `ts`
    # are all ISO 8601 UTC in one format, so they order as text.
    first = _entry_times(head.split(b"\n"))
    last = _entry_times(tail.split(b"\n"))
    return (min(first) if first else None, max(last) if last else None)


def append_rows(fd, rows):
    """Append `rows` to the copy through the spool's descriptor, rotating it
    first when it has reached AUDIT_MAX_BYTES, and sync them. A rotation
    that deletes the older generation opens the new file with a `discarded`
    row naming that generation's span. Raises reaper.SpoolUnfit or OSError;
    the caller saves no position after these rows then."""
    if not rows:
        return
    try:
        info = os.stat(COPY_NAME, dir_fd=fd, follow_symlinks=False)
        if S_ISREG(info.st_mode) and info.st_size >= reaper.AUDIT_MAX_BYTES:
            # Read before the rename, which deletes it.
            span = generation_span(fd, COPY_NAME + ".1")
            os.replace(COPY_NAME, COPY_NAME + ".1", src_dir_fd=fd,
                       dst_dir_fd=fd)
            if span is not None:
                rows = [{"event": "discarded", "ts": iso_usec(now_usec()),
                         "discarded_first_ts": span[0],
                         "discarded_last_ts": span[1]}] + list(rows)
    except FileNotFoundError:
        pass
    entry = os.open(COPY_NAME, os.O_RDWR | os.O_APPEND | os.O_CREAT
                    | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                    0o640, dir_fd=fd)
    with os.fdopen(entry, "a", encoding="utf-8") as fh:
        info = os.fstat(fh.fileno())
        if not S_ISREG(info.st_mode) or info.st_uid != os.geteuid():
            raise reaper.SpoolUnfit("%s is not a regular file owned by this "
                                    "process" % COPY_NAME)
        # Explicit, as the trail's: a default ACL on the spool suppresses
        # the umask, and the group comes from the spool's setgid bit.
        os.fchmod(fh.fileno(), 0o640)
        # A short write (a full spool, or a crash before the sync) can leave
        # a partial last line; the batch is copied again from the saved
        # cursor, so start it on a line of its own.
        if (info.st_size > 0
                and os.pread(fh.fileno(), 1, info.st_size - 1) != b"\n"):
            fh.write("\n")
        for row in rows:
            fh.write(json.dumps(dict(row, version=__version__),
                                sort_keys=True) + "\n")
        fh.flush()
        os.fsync(fh.fileno())


def save_state(fd, state):
    """Replace the saved position: a fresh `.tmp` created O_EXCL|O_NOFOLLOW,
    synced, renamed over the state, and the directory synced. Only ever
    called after append_rows() has synced the rows the state covers."""
    tmp = STATE_NAME + ".tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC
    try:
        entry = os.open(tmp, flags, 0o640, dir_fd=fd)
    except FileExistsError:
        os.unlink(tmp, dir_fd=fd)
        entry = os.open(tmp, flags, 0o640, dir_fd=fd)
    with os.fdopen(entry, "w", encoding="utf-8") as fh:
        os.fchmod(fh.fileno(), 0o640)
        json.dump(dict(state, version=__version__), fh, sort_keys=True)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, STATE_NAME, src_dir_fd=fd, dst_dir_fd=fd)
    os.fsync(fd)


def copy(spool, journalctl, timeout_s, out=sys.stdout, err=sys.stderr,
         clock=now_usec):
    """One run. Returns its exit code."""
    deadline = time.monotonic() + timeout_s
    try:
        fd = reaper.open_spool(spool)
    except reaper.SpoolUnfit as exc:
        err.write("walk-blocker journal copy: UNRECORDED: %s. Nothing was "
                  "copied or saved.\n" % exc)
        return EXIT_UNRECORDED
    try:
        state, state_problem = load_state(fd)
        # Before the read: an entry journald stamps after this moment is read
        # by this run or the next, never skipped by the gap test.
        checked_through = clock()
        try:
            oldest = oldest_entry_usec(journalctl, deadline)
        except JournalUnreadable as exc:
            err.write("walk-blocker journal copy: %s. Nothing was saved; the "
                      "next run starts from the same position.\n" % exc)
            return EXIT_JOURNAL
        pending = []
        if state is None:
            pending.append({
                "event": "copy_started",
                "ts": iso_usec(checked_through),
                "state": state_problem,
                "journal_oldest": iso_usec(oldest) if oldest is not None
                else None,
            })
        elif oldest is not None and oldest > state["checked_through"]:
            pending.append({
                "event": "gap",
                "ts": iso_usec(checked_through),
                "checked_through": iso_usec(state["checked_through"]),
                "journal_oldest": iso_usec(oldest),
            })
        gaps = len(pending) if state is not None else 0
        position = {"cursor": (state or {}).get("cursor"),
                    "last_ts": (state or {}).get("last_ts"),
                    "checked_through": (state or {}).get("checked_through")}
        # Entries read, and entries written with their position saved.
        read, copied = [0], [0]

        def flush(through):
            """Write the pending rows, then save the position after them.
            `through` is the time every entry up to it is known copied."""
            append_rows(fd, pending)
            position["checked_through"] = max(
                through, position["checked_through"] or through)
            save_state(fd, position)
            copied[0] = read[0]
            del pending[:]

        stopped = None
        try:
            try:
                for entry in stream_entries(journalctl, position["cursor"],
                                            deadline):
                    pending.append(entry_row(entry))
                    position["cursor"] = entry["__CURSOR"]
                    position["last_ts"] = int(entry["__REALTIME_TIMESTAMP"])
                    read[0] += 1
                    if read[0] - copied[0] >= BATCH_ENTRIES:
                        flush(position["last_ts"])
            except JournalUnreadable as exc:
                stopped = exc
            read_any = read[0] > 0
            if stopped is None:
                flush(checked_through)
            elif read_any:
                # Every entry up to the last one read is copied; the time
                # read through is that entry's, not this run's start.
                flush(position["last_ts"])
        except (reaper.SpoolUnfit, OSError) as exc:
            err.write("walk-blocker journal copy: UNRECORDED: a write into "
                      "%s failed: %s. %d record(s) were copied before it; "
                      "the next run starts after them.\n"
                      % (spool, exc, copied[0]))
            return EXIT_UNRECORDED
    finally:
        os.close(fd)
    if stopped is not None and not (isinstance(stopped, JournalTimedOut)
                                    and read_any):
        err.write("walk-blocker journal copy: %s. %s\n" % (
            stopped,
            "%d record(s) were copied before it; the next run starts after "
            "them." % copied[0] if read_any else
            "Nothing was saved; the next run starts from the same position."))
        return EXIT_JOURNAL
    out.write("walk-blocker journal copy: %d record(s) copied%s%s%s\n"
              % (copied[0],
                 "; the copy starts here" if state is None else "",
                 "; GAP: the journal rotated past the last run" if gaps
                 else "",
                 "; stopped at the time limit, the next run reads on"
                 if stopped is not None else ""))
    return EXIT_OK


def build_parser():
    parser = argparse.ArgumentParser(
        prog="journal_copy.py",
        description="Copy walk-blocker's journal records into the spool "
                    "(ADR-0044). Run by walk-blocker-journal-copy.service.")
    parser.add_argument("--spool", required=True,
                        help="the spool directory deploy.py made")
    parser.add_argument("--journalctl", required=True,
                        help="absolute path of journalctl")
    parser.add_argument("--timeout", type=float, required=True,
                        help="seconds the journal read may take")
    parser.add_argument("--version", action="version",
                        version="walk-blocker %s" % __version__)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    return copy(args.spool, args.journalctl, args.timeout)


if __name__ == "__main__":
    sys.exit(main())
