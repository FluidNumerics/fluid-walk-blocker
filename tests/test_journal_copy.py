"""`node/journal_copy.py`: Layer 1's journal records copied into the spool
(ADR-0044).

The copy is loaded beside a STAMPED reaper, as the payload ships them: it
imports the reaper's spool checks as a sibling. journalctl is a fake: a
script that answers the two reads the copy makes from a JSON file of
entries, and records its argv, so every test states the journal it ran
against and the command lines it was asked for.
"""
import io
import json
import os
import shutil
import stat
import sys
import textwrap

import pytest

import _node_helpers as _node
import _reaper_helpers as _reaper
from walk_blocker import __version__, paths

COPY_SOURCE = os.path.join(paths.node_dir(), "journal_copy.py")


@pytest.fixture
def jc(monkeypatch):
    """The copy, loaded from a scratch payload directory holding it, the
    stamped reaper and the rule table."""
    directory = _node.scratch_dir("walk-blocker-journal-copy-")
    _reaper.load_stamped_reaper(_reaper.site_values(), directory)
    shutil.copy(COPY_SOURCE, os.path.join(directory, "journal_copy.py"))
    # `import reaper` inside the copy must find THIS directory's reaper, not
    # one an earlier test left in sys.modules.
    monkeypatch.delitem(sys.modules, "reaper", raising=False)
    module = _node.load_module(os.path.join(directory, "journal_copy.py"),
                               "journal_copy_under_test")
    yield module
    sys.modules.pop("reaper", None)


def _at(millions, extra=0):
    """`millions` million seconds since the epoch, plus `extra` seconds, as
    journald's microseconds. Spelled this way so no long digit run reads as
    an identifier to the IP gate."""
    return (millions * 1000000 + extra) * 1000000


def _entry(n, uid=1000, message=None, usec=None):
    return {
        "__CURSOR": "s=abc;i=%x" % n,
        "__REALTIME_TIMESTAMP": str(usec if usec is not None
                                    else _at(1765, n)),
        "_UID": str(uid),
        "_PID": str(4000 + n),
        "SYSLOG_IDENTIFIER": "walk-blocker",
        "MESSAGE": message if message is not None
        else json.dumps({"action": "refused", "tool": "find", "n": n}),
        "_CMDLINE": "logger -t walk-blocker",
    }


class FakeJournal(object):
    """A journalctl stand-in. `entries` are the walk-blocker entries,
    oldest first; `oldest_usec` is the oldest entry of any kind (None for an
    empty journal). `fail` makes every call exit 1; `sleep` makes it hang.
    `stall_after` hangs the record read after printing that many entries;
    `fail_after` makes it exit 1 after printing all of them."""

    def __init__(self, tmp_path):
        self.dir = tmp_path / "fakejournal"
        self.dir.mkdir()
        self.data = self.dir / "data.json"
        self.argv_log = self.dir / "argv.log"
        self.path = str(self.dir / "journalctl")
        with open(self.path, "w") as fh:
            fh.write("#!%s\n" % sys.executable + textwrap.dedent('''\
                import json, sys, time
                data = json.load(open(%r))
                with open(%r, "a") as log:
                    log.write(json.dumps(sys.argv[1:]) + "\\n")
                if data.get("sleep"):
                    time.sleep(data["sleep"])
                if data.get("fail"):
                    sys.stderr.write("Failed to open journal\\n")
                    sys.exit(1)
                args = sys.argv[1:]
                if "SYSLOG_IDENTIFIER=walk-blocker" not in args:
                    if data["oldest_usec"] is not None:
                        print(json.dumps({"__CURSOR": "s=abc;i=0",
                                          "__REALTIME_TIMESTAMP":
                                          str(data["oldest_usec"])}))
                    sys.exit(0)
                after = [a.split("=", 1)[1] for a in args
                         if a.startswith("--after-cursor=")]
                rows = data["entries"]
                if after:
                    cursors = [r["__CURSOR"] for r in rows]
                    rows = rows[cursors.index(after[0]) + 1:] \\
                        if after[0] in cursors else rows
                for i, r in enumerate(rows):
                    if i == data.get("stall_after"):
                        sys.stdout.flush()
                        time.sleep(30)
                    if "--all" not in args and "-a" not in args:
                        # journalctl prints a field of 4096 bytes or more
                        # as null unless --all is given.
                        r = dict((k, None if len(v.encode()) >= 4096 else v)
                                 for k, v in r.items())
                    print(json.dumps(r))
                if data.get("fail_after"):
                    sys.stdout.flush()
                    sys.stderr.write("Failed to read journal\\n")
                    sys.exit(1)
                ''' % (str(self.data), str(self.argv_log))))
        os.chmod(self.path, 0o755)
        self.set([], oldest_usec=_at(1764))

    def set(self, entries, oldest_usec=_at(1764), fail=False, sleep=0,
            stall_after=None, fail_after=False):
        with open(self.data, "w") as fh:
            json.dump({"entries": entries, "oldest_usec": oldest_usec,
                       "fail": fail, "sleep": sleep,
                       "stall_after": stall_after,
                       "fail_after": fail_after}, fh)

    def calls(self):
        if not self.argv_log.exists():
            return []
        return [json.loads(l) for l in self.argv_log.read_text().splitlines()]


@pytest.fixture
def journal(tmp_path):
    return FakeJournal(tmp_path)


@pytest.fixture
def spool(tmp_path):
    path = tmp_path / "spool"
    path.mkdir(mode=0o750)
    return str(path)


def _run(jc, spool, journal, timeout=10, clock=None):
    out, err = io.StringIO(), io.StringIO()
    kw = {"clock": clock} if clock else {}
    code = jc.copy(spool, journal.path, timeout, out=out, err=err, **kw)
    return code, out.getvalue(), err.getvalue()


def _rows(spool, name="layer1-audit.jsonl"):
    path = os.path.join(spool, name)
    if not os.path.exists(path):
        return []
    with open(path) as fh:
        return [json.loads(l) for l in fh]


def _state(spool):
    with open(os.path.join(spool, "layer1-copy.state")) as fh:
        return json.load(fh)


def test_the_first_run_says_where_the_copy_starts_and_copies_every_entry(
        jc, spool, journal):
    journal.set([_entry(1), _entry(2, uid=0)], oldest_usec=_at(1764))
    code, out, err = _run(jc, spool, journal)
    assert (code, err) == (0, "")
    rows = _rows(spool)
    assert rows[0]["event"] == "copy_started"
    assert rows[0]["state"] == "absent"
    assert rows[0]["journal_oldest"] == jc.iso_usec(_at(1764))
    assert [r["cursor"] for r in rows[1:]] == ["s=abc;i=1", "s=abc;i=2"]
    first = rows[1]
    assert first["uid"] == 1000 and first["pid"] == 4001
    assert first["ts"] == "2025-12-06T05:46:41.000000Z"
    assert first["record"] == {"action": "refused", "tool": "find", "n": 1}
    assert "_CMDLINE" not in first and "message" not in first
    assert rows[2]["uid"] == 0, "the relink's records are copied too"
    assert all(r["version"] == __version__ for r in rows)
    assert _state(spool)["cursor"] == "s=abc;i=2"
    assert "2 record(s) copied; the copy starts here" in out


def test_the_next_run_reads_after_the_saved_cursor_and_adds_no_coverage_row(
        jc, spool, journal):
    journal.set([_entry(1), _entry(2)])
    assert _run(jc, spool, journal)[0] == 0
    journal.set([_entry(1), _entry(2), _entry(3)])
    assert _run(jc, spool, journal)[0] == 0
    reads = [c for c in journal.calls() if "SYSLOG_IDENTIFIER=walk-blocker" in c]
    assert not any(a.startswith("--after-cursor") for a in reads[0])
    assert "--after-cursor=s=abc;i=2" in reads[1]
    rows = _rows(spool)
    assert [r.get("cursor") for r in rows] == [None, "s=abc;i=1",
                                               "s=abc;i=2", "s=abc;i=3"]
    assert sum(1 for r in rows if "event" in r) == 1


def test_a_quiet_run_moves_the_checked_time_and_keeps_the_cursor(
        jc, spool, journal):
    """With no new entry, the cursor stays and the time read through moves,
    so a journal that rotates past a quiet stretch is not reported as a
    gap. Mutation: save checked_through only when entries were copied."""
    journal.set([_entry(1)], oldest_usec=_at(1764))
    times = iter([_at(1765), _at(1765, 100000), _at(1765, 200000)])
    clock = lambda: next(times)
    assert _run(jc, spool, journal, clock=clock)[0] == 0
    assert _run(jc, spool, journal, clock=clock)[0] == 0
    assert _state(spool)["cursor"] == "s=abc;i=1"
    assert _state(spool)["checked_through"] == _at(1765, 100000)
    # journald rotated everything older than the second run away.
    journal.set([], oldest_usec=_at(1765, 50000))
    assert _run(jc, spool, journal, clock=clock)[0] == 0
    assert not any(r.get("event") == "gap" for r in _rows(spool))


def test_a_journal_that_rotated_past_the_last_run_is_a_gap_row(
        jc, spool, journal):
    journal.set([_entry(1)], oldest_usec=_at(1764))
    times = iter([_at(1765), _at(1766)])
    clock = lambda: next(times)
    assert _run(jc, spool, journal, clock=clock)[0] == 0
    journal.set([_entry(9, usec=_at(1765, 900000))],
                oldest_usec=_at(1765, 500000))
    code, out, _err = _run(jc, spool, journal, clock=clock)
    assert code == 0
    gaps = [r for r in _rows(spool) if r.get("event") == "gap"]
    assert gaps == [{
        "event": "gap", "ts": jc.iso_usec(_at(1766)),
        "checked_through": jc.iso_usec(_at(1765)),
        "journal_oldest": jc.iso_usec(_at(1765, 500000)),
        "version": __version__}]
    assert _rows(spool)[-1]["cursor"] == "s=abc;i=9", "and still copies"
    assert "GAP" in out


@pytest.mark.parametrize("message,expected", [
    ("not json at all", "not json at all"),
    ('{"action": "refused", "root": "/scratch/very/lo', None),
    ('["a", "list"]', '["a", "list"]'),
    ([104, 105, 255], "hi�"),
])
def test_a_message_that_is_not_one_json_object_is_kept_unparsed(
        jc, spool, journal, message, expected):
    """logger(1) cuts a long record, and anyone can send any text under the
    tag. Kept, not dropped, and never read as a record."""
    journal.set([_entry(1, message=message)])
    assert _run(jc, spool, journal)[0] == 0
    row = _rows(spool)[-1]
    assert row["unparsed"] is True and "record" not in row
    assert row["message"] == (message if expected is None else expected)


@pytest.mark.parametrize("message", [
    '{"action": "refused", "n": NaN}',
    '{"action": "refused", "n": Infinity}',
    '{"action": "refused", "n": -Infinity}',
    '{"action": "refused", "n": 1e999}',
])
def test_a_record_with_a_number_json_cannot_carry_is_kept_unparsed(
        jc, spool, journal, message):
    """json.loads accepts these and json.dumps writes them back as tokens a
    strict JSON reader refuses (#327). Every line of the copy must parse
    strictly."""
    journal.set([_entry(1, message=message), _entry(2)])
    assert _run(jc, spool, journal)[0] == 0
    with open(os.path.join(spool, "layer1-audit.jsonl")) as fh:
        lines = fh.read().splitlines()

    def strict(token):
        raise ValueError(token)

    rows = [json.loads(l, parse_constant=strict) for l in lines]
    assert rows[1]["unparsed"] is True and rows[1]["message"] == message
    assert rows[2]["record"]["n"] == 2


def test_a_record_over_4096_bytes_is_copied_whole(jc, spool, journal):
    """journalctl prints a field over 4096 bytes as null without --all, and
    a shim record can run to 8 KiB."""
    record = {"action": "refused", "tool": "find", "pad": "x" * 5000}
    message = json.dumps(record)
    assert len(message) >= 4096
    journal.set([_entry(1, message=message)])
    assert _run(jc, spool, journal)[0] == 0
    row = _rows(spool)[-1]
    assert "unparsed" not in row, row
    assert row["record"] == record


def test_a_message_past_the_shims_bound_is_cut_and_flagged(jc, spool, journal):
    """Any account can send a MESSAGE of any size through journald's native
    protocol (#329). A row keeps the shim's own bound of it, and says so."""
    record = {"action": "refused", "pad": "\u00e9" * 6000}
    message = json.dumps(record, ensure_ascii=False)
    assert len(message.encode()) > jc.MESSAGE_MAX_BYTES
    journal.set([_entry(1, message=message)])
    assert _run(jc, spool, journal)[0] == 0
    row = _rows(spool)[-1]
    assert row["unparsed"] is True and row["message_truncated"] is True
    assert "record" not in row
    assert message.startswith(row["message"])
    kept = len(row["message"].encode())
    assert jc.MESSAGE_MAX_BYTES - 1 <= kept <= jc.MESSAGE_MAX_BYTES


def test_a_byte_array_message_is_measured_in_its_own_bytes(
        jc, spool, journal):
    """journalctl prints a MESSAGE that is not UTF-8 as its bytes. Each
    invalid byte becomes a three-byte U+FFFD when decoded, so measuring the
    decoded text cut a 3030-byte Latin-1 record."""
    raw = b'{"action": "refused", "pad": "' + b"\xe9" * 2998 + b'"}'
    assert len(raw) == 3030
    journal.set([_entry(1, message=list(raw))])
    assert _run(jc, spool, journal)[0] == 0
    row = _rows(spool)[-1]
    assert "message_truncated" not in row and "unparsed" not in row, row
    assert row["record"]["action"] == "refused"


def test_a_byte_array_message_past_the_bound_is_still_cut(jc, spool, journal):
    raw = b"\xe9" * (jc.MESSAGE_MAX_BYTES + 1)
    journal.set([_entry(1, message=list(raw))])
    assert _run(jc, spool, journal)[0] == 0
    row = _rows(spool)[-1]
    assert row["message_truncated"] is True and row["unparsed"] is True
    assert row["message"] == "\ufffd" * jc.MESSAGE_MAX_BYTES


def test_a_byte_array_message_is_cut_on_bytes_not_characters(
        jc, spool, journal):
    """9001 raw bytes that decode to 3001 characters: a cap that counted
    decoded characters would keep it whole."""
    raw = "\u20ac".encode("utf-8") * 3000 + b"\xff"
    assert len(raw) == 9001
    assert len(raw.decode("utf-8", "replace")) == 3001
    journal.set([_entry(1, message=list(raw))])
    assert _run(jc, spool, journal)[0] == 0
    row = _rows(spool)[-1]
    assert row["unparsed"] is True and row["message_truncated"] is True


def test_a_message_at_the_shims_bound_is_copied_whole(jc, spool, journal):
    record = {"action": "refused", "pad": ""}
    record["pad"] = "x" * (jc.MESSAGE_MAX_BYTES - len(json.dumps(record)))
    message = json.dumps(record)
    assert len(message.encode()) == jc.MESSAGE_MAX_BYTES
    journal.set([_entry(1, message=message)])
    assert _run(jc, spool, journal)[0] == 0
    row = _rows(spool)[-1]
    assert row["record"] == record and "message_truncated" not in row


def test_the_cap_is_the_shims_own_log_size():
    with open(os.path.join(paths.node_dir(), "shim", "guard.sh.in")) as fh:
        shim = fh.read()
    with open(COPY_SOURCE) as fh:
        copy_text = fh.read()
    import re
    size = re.search(r"^SG_LOG_SIZE=(\d+)$", shim, re.M).group(1)
    assert "MESSAGE_MAX_BYTES = %s\n" % size in copy_text


@pytest.mark.parametrize("before, torn", [
    ([{"cursor": "s=abc;i=1"}], '{"cursor": "s=abc;i=2", "rec'),
    # A first row cut after one byte leaves a one-byte file.
    ([], "{"),
])
def test_rows_after_a_torn_last_line_start_on_a_line_of_their_own(
        jc, spool, before, torn):
    """A short write (a full spool, or a crash before the sync) can leave a
    partial last line, and the next run copies the batch again."""
    with open(os.path.join(spool, "layer1-audit.jsonl"), "w") as fh:
        fh.write("".join(json.dumps(r) + "\n" for r in before) + torn)
    fd = os.open(spool, os.O_RDONLY | os.O_DIRECTORY)
    try:
        jc.append_rows(fd, [{"cursor": "s=abc;i=2"}, {"cursor": "s=abc;i=3"}])
    finally:
        os.close(fd)
    with open(os.path.join(spool, "layer1-audit.jsonl")) as fh:
        lines = fh.read().splitlines()
    assert torn in lines, lines
    parsed = [json.loads(l) for l in lines if l != torn]
    assert [r["cursor"] for r in parsed] == [
        r["cursor"] for r in before] + ["s=abc;i=2", "s=abc;i=3"], parsed


def test_the_oldest_entry_read_stops_at_the_first_line(jc, tmp_path):
    """journalctl prints the whole journal oldest first, and the copy wants
    one line of it. A loop that read on until a chunk happened to END in a
    newline streamed a large journal until the deadline (found on a
    workstation journal, 2026-12-16)."""
    fake = tmp_path / "journalctl"
    fake.write_text(
        "#!%s\nimport sys, time\n"
        "sys.stdout.write('{\"__REALTIME_TIMESTAMP\": \"7\"}\\n{\"x\": 1}')\n"
        "sys.stdout.flush()\ntime.sleep(30)\n" % sys.executable)
    fake.chmod(0o755)
    import time
    started = time.monotonic()
    assert jc.oldest_entry_usec(str(fake), time.monotonic() + 10) == 7
    assert time.monotonic() - started < 5


def test_a_message_the_decoder_recurses_on_is_kept_unparsed(
        jc, spool, journal, monkeypatch):
    """On Python 3.9 a deeply nested MESSAGE raises RecursionError, not
    ValueError, and an uncaught one stuck the copy on that entry every run.
    The decoder is made to raise, since a literal nesting passes on a newer
    Python and would be no oracle."""
    bomb = "[" * 1000
    real = jc.json.loads

    def loads(text, *a, **kw):
        if text == bomb:
            raise RecursionError("maximum recursion depth exceeded")
        return real(text, *a, **kw)

    monkeypatch.setattr(jc.json, "loads", loads)
    journal.set([_entry(1, message=bomb), _entry(2)])
    assert _run(jc, spool, journal)[0] == 0
    rows = _rows(spool)
    assert rows[1]["unparsed"] is True and rows[1]["message"] == bomb
    assert rows[2]["record"]["n"] == 2, "the next entry is copied"


@pytest.mark.parametrize("depth", [63, 65, 990, 991, 992])
def test_a_deeply_nested_record_never_stalls_the_copy(
        jc, spool, journal, depth):
    """A record the decoder accepts can still be too deep for the encoder to
    write back: the run raised RecursionError, saved no position, and every
    later run stalled on that entry. Run end to end through main()."""
    message = '{"a": ' + "[" * (depth - 1) + "]" * (depth - 1) + "}"
    assert len(message.encode()) <= jc.MESSAGE_MAX_BYTES
    journal.set([_entry(1, message=message), _entry(2)])
    assert jc.main(["--spool", spool, "--journalctl", journal.path,
                    "--timeout", "10"]) == 0
    assert _state(spool)["cursor"] == "s=abc;i=2"
    row = _rows(spool)[1]
    if depth > jc.MAX_RECORD_DEPTH:
        assert row["unparsed"] is True and row["message"] == message
    else:
        assert "unparsed" not in row and "record" in row


def test_a_failed_journal_read_is_exit_2_and_saves_nothing(jc, spool, journal):
    journal.set([_entry(1)])
    assert _run(jc, spool, journal)[0] == 0
    before = (_rows(spool), _state(spool))
    journal.set([_entry(1), _entry(2)], fail=True)
    code, _out, err = _run(jc, spool, journal)
    assert code == jc.EXIT_JOURNAL == 2
    assert "exited 1" in err and "Nothing was saved" in err
    assert (_rows(spool), _state(spool)) == before


def test_a_read_past_its_bound_is_exit_2_and_saves_nothing(jc, spool, journal):
    journal.set([_entry(1)], sleep=5)
    code, _out, err = _run(jc, spool, journal, timeout=0.5)
    assert code == 2 and "timed out" in err
    assert _rows(spool) == []
    assert not os.path.exists(os.path.join(spool, "layer1-copy.state"))


def test_a_backlog_past_the_deadline_is_copied_across_runs(
        jc, spool, journal):
    """#328: a read that outlasted --timeout saved nothing, so a backlog too
    large for one run stalled every run. The run now keeps what it read,
    and the next reads on from there."""
    entries = [_entry(n) for n in range(1, 6)]
    journal.set(entries, stall_after=3)
    code, out, err = _run(jc, spool, journal, timeout=2)
    assert (code, err) == (0, "")
    assert "3 record(s) copied" in out and "stopped at the time limit" in out
    assert [r["cursor"] for r in _rows(spool) if "cursor" in r] == [
        "s=abc;i=1", "s=abc;i=2", "s=abc;i=3"]
    state = _state(spool)
    assert state["cursor"] == "s=abc;i=3"
    assert state["checked_through"] == _at(1765, 3), \
        "read through the last entry copied, not the run's start"
    journal.set(entries)
    assert _run(jc, spool, journal)[0] == 0
    assert [r["cursor"] for r in _rows(spool) if "cursor" in r] == [
        "s=abc;i=%d" % n for n in range(1, 6)], "no repeat, nothing skipped"


def test_a_read_that_fails_part_way_keeps_what_it_read(jc, spool, journal):
    journal.set([_entry(1), _entry(2)], fail_after=True)
    code, _out, err = _run(jc, spool, journal)
    assert code == 2 and "exited 1" in err
    assert "2 record(s) were copied before it" in err
    assert _state(spool)["cursor"] == "s=abc;i=2"
    assert [r["cursor"] for r in _rows(spool) if "cursor" in r] == [
        "s=abc;i=1", "s=abc;i=2"]


def test_each_batch_is_written_and_its_position_saved(
        jc, spool, journal, monkeypatch):
    """A batch bounds what a run holds in memory: rows are written, and the
    position saved after them, every BATCH_ENTRIES entries."""
    monkeypatch.setattr(jc, "BATCH_ENTRIES", 2)
    saved = []
    real = jc.save_state

    def save_state(fd, state):
        saved.append(state["cursor"])
        real(fd, state)

    monkeypatch.setattr(jc, "save_state", save_state)
    journal.set([_entry(n) for n in range(1, 6)])
    code, out, _err = _run(jc, spool, journal)
    assert code == 0 and "5 record(s) copied" in out
    assert saved == ["s=abc;i=2", "s=abc;i=4", "s=abc;i=5"]
    assert sum(1 for r in _rows(spool) if r.get("event")) == 1


def test_a_missing_journalctl_is_exit_2(jc, spool, journal, tmp_path):
    journal.path = str(tmp_path / "no-such-journalctl")
    code, _out, err = _run(jc, spool, journal)
    assert code == 2 and "could not be run" in err


def test_a_spool_others_can_write_is_unrecorded(jc, spool, journal):
    os.chmod(spool, 0o770)
    journal.set([_entry(1)])
    code, _out, err = _run(jc, spool, journal)
    assert code == jc.EXIT_UNRECORDED == 4
    assert "UNRECORDED" in err
    assert journal.calls() == [], "the journal is not read for a spool it " \
        "cannot write"


def test_as_root_an_unmarked_spool_is_unrecorded(jc, spool, journal,
                                                 monkeypatch):
    """The reaper's own check, imported: root writes only into the spool
    deploy.py marked (ADR-0025)."""
    monkeypatch.setattr(jc.reaper, "_needs_marker", lambda: True)
    journal.set([_entry(1)])
    code, _out, err = _run(jc, spool, journal)
    assert code == 4 and ".walk-blocker-spool" in err


def test_a_link_at_the_copys_name_is_refused_and_saves_nothing(
        jc, spool, journal, tmp_path):
    target = tmp_path / "elsewhere"
    target.write_text("")
    os.symlink(str(target), os.path.join(spool, "layer1-audit.jsonl"))
    journal.set([_entry(1)])
    code, _out, _err = _run(jc, spool, journal)
    assert code == 4
    assert target.read_text() == ""
    assert not os.path.exists(os.path.join(spool, "layer1-copy.state"))


def test_an_unreadable_state_starts_the_copy_again(jc, spool, journal):
    journal.set([_entry(1)])
    with open(os.path.join(spool, "layer1-copy.state"), "w") as fh:
        fh.write("{not json")
    assert _run(jc, spool, journal)[0] == 0
    first = _rows(spool)[0]
    assert first["event"] == "copy_started" and first["state"] == "unreadable"


def test_the_copy_rotates_at_the_trails_bound(jc, spool, journal, monkeypatch):
    monkeypatch.setattr(jc.reaper, "AUDIT_MAX_BYTES", 200)
    journal.set([_entry(1)])
    assert _run(jc, spool, journal)[0] == 0
    assert os.path.getsize(os.path.join(spool, "layer1-audit.jsonl")) >= 200
    journal.set([_entry(1), _entry(2)])
    assert _run(jc, spool, journal)[0] == 0
    assert [r["cursor"] for r in _rows(spool)] == ["s=abc;i=2"]
    assert len(_rows(spool, "layer1-audit.jsonl.1")) == 2


def test_a_rotation_that_deletes_a_generation_writes_down_its_span(
        jc, spool, journal, monkeypatch):
    """#326: any account can log under the tag, so a flood can rotate
    earlier records out of both generations. The rotation that deletes the
    older one now names what it held."""
    monkeypatch.setattr(jc.reaper, "AUDIT_MAX_BYTES", 200)
    journal.set([_entry(1)])
    assert _run(jc, spool, journal)[0] == 0
    journal.set([_entry(1), _entry(2)])
    assert _run(jc, spool, journal)[0] == 0, "the first rotation: no .1 yet"
    journal.set([_entry(n) for n in (1, 2, 3)])
    assert _run(jc, spool, journal)[0] == 0, "under the bound again"
    assert not any(r.get("event") == "discarded" for r in _rows(spool))
    doomed = _rows(spool, "layer1-audit.jsonl.1")
    # The generation opens with a coverage row, stamped with the run's time,
    # which is later than any record's here; the span is the records'.
    assert doomed[0]["event"] == "copy_started"
    entries = [r for r in doomed if "cursor" in r]
    assert entries
    journal.set([_entry(n) for n in (1, 2, 3, 4)])
    assert _run(jc, spool, journal)[0] == 0
    first = _rows(spool)[0]
    assert first["event"] == "discarded"
    assert first["discarded_first_ts"] == entries[0]["ts"]
    assert first["discarded_last_ts"] == entries[-1]["ts"]
    assert first["discarded_first_ts"] <= first["discarded_last_ts"]
    assert _rows(spool)[1]["cursor"] == "s=abc;i=4"


def test_a_generation_that_cannot_be_read_is_still_written_down(jc, spool):
    """The loss is recorded when its extent is unknown."""
    with open(os.path.join(spool, "layer1-audit.jsonl.1"), "w") as fh:
        fh.write("not a row\n")
    with open(os.path.join(spool, "layer1-audit.jsonl"), "w") as fh:
        fh.write("x" * 300 + "\n")
    fd = os.open(spool, os.O_RDONLY | os.O_DIRECTORY)
    try:
        jc.reaper.AUDIT_MAX_BYTES, old = 200, jc.reaper.AUDIT_MAX_BYTES
        try:
            jc.append_rows(fd, [{"cursor": "s=abc;i=9"}])
        finally:
            jc.reaper.AUDIT_MAX_BYTES = old
    finally:
        os.close(fd)
    first = _rows(spool)[0]
    assert (first["event"], first["discarded_first_ts"],
            first["discarded_last_ts"]) == ("discarded", None, None)


def test_the_copy_and_its_state_are_0640(jc, spool, journal):
    """Root and the spool group, by the mode bits, like the trail. The
    umask is widened to show the mode is set, not inherited."""
    old = os.umask(0)
    try:
        journal.set([_entry(1)])
        assert _run(jc, spool, journal)[0] == 0
    finally:
        os.umask(old)
    for name in ("layer1-audit.jsonl", "layer1-copy.state"):
        mode = stat.S_IMODE(os.stat(os.path.join(spool, name)).st_mode)
        assert mode == 0o640, (name, oct(mode))
    assert not os.path.exists(os.path.join(spool, "layer1-copy.state.tmp"))


def test_main_takes_every_argument_it_needs(jc, spool, journal):
    journal.set([])
    assert jc.main(["--spool", spool, "--journalctl", journal.path,
                    "--timeout", "10"]) == 0
    with pytest.raises(SystemExit):
        jc.main(["--spool", spool])


def test_the_unit_and_the_program_agree_on_the_flags():
    """deploy.py renders the ExecStart; journal_copy.py parses it."""
    with open(os.path.join(paths.node_dir(), "deploy.py")) as fh:
        deploy_text = fh.read()
    line = next(l for l in deploy_text.splitlines()
                if l.startswith("ExecStart=") and "journal_copy.py" in l)
    with open(COPY_SOURCE) as fh:
        copy_text = fh.read()
    for flag in ("--spool", "--journalctl", "--timeout"):
        assert " %s " % flag in line, flag
        assert 'add_argument("%s"' % flag in copy_text, flag
