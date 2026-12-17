"""schema/site.schema.json and walk_blocker.config: the example validates,
the schema is a valid 2020-12 schema with a description on every key, and a
matrix of bad values is refused both by the library and by the CLI."""
import copy
import json
import os
import re
import subprocess
import sys

import jsonschema
import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))

try:
    import tomllib
except ImportError:  # Python < 3.11
    import tomli as tomllib

from walk_blocker import cli, config  # noqa: E402

EXAMPLE = os.path.join(ROOT, "examples", "site.example.toml")


def load_example_dict():
    with open(EXAMPLE, "rb") as fh:
        return tomllib.load(fh)


# --- a small TOML writer: enough for the shapes site.toml uses -------------

def _scalar(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return repr(value)
    if isinstance(value, str):
        return json.dumps(value)  # a JSON string is a valid TOML basic string
    if isinstance(value, list):
        return "[" + ", ".join(_inline(v) for v in value) + "]"
    raise TypeError(type(value))


def _key(key):
    # A key with a dot in it -- a unit name in `[reaper].login_units` -- is a
    # dotted key when bare, so it is quoted; a JSON string is a valid TOML
    # quoted key.
    return key if re.match(r"^[A-Za-z0-9_-]+$", key) else json.dumps(key)


def _inline(value):
    if isinstance(value, dict):
        return "{ " + ", ".join("%s = %s" % (_key(k), _inline(v)) for k, v in value.items()) + " }"
    return _scalar(value)


def dump_toml(data, prefix=""):
    lines, tables, arrays = [], [], []
    for key, value in data.items():
        if isinstance(value, dict):
            tables.append((key, value))
        elif isinstance(value, list) and value and all(isinstance(v, dict) for v in value) \
                and prefix != "reaper":
            arrays.append((key, value))
        else:
            lines.append("%s = %s" % (_key(key), _scalar(value) if not isinstance(value, list)
                                       else "[" + ", ".join(_inline(v) for v in value) + "]"))
    out = "\n".join(lines) + ("\n" if lines else "")
    for key, value in tables:
        name = "%s.%s" % (prefix, key) if prefix else key
        out += "\n[%s]\n" % name + dump_toml(value, name)
    for key, value in arrays:
        name = "%s.%s" % (prefix, key) if prefix else key
        for item in value:
            out += "\n[[%s]]\n" % name + dump_toml(item, name)
    return out


REMOVE = object()


def set_dotted(data, dotted, value):
    """`filesystems.mounts[0].maxdepth` -> set (or REMOVE) that leaf."""
    parts = re.findall(r"[^.\[\]]+|\[\d+\]", dotted)
    node = data
    for part in parts[:-1]:
        node = node[int(part[1:-1])] if part.startswith("[") else node.setdefault(part, {})
    leaf = parts[-1]
    key = int(leaf[1:-1]) if leaf.startswith("[") else leaf
    if value is REMOVE:
        del node[key]
    else:
        node[key] = value


def test_a_disabled_hook_still_needs_its_file(tmp_path):
    # The uninstall path removes a previously written hook; a disabled hook
    # with no file would leave the installer unable to name it.
    import walk_blocker.config as C
    src = open(os.path.join(ROOT, "examples", "site.example.toml"), encoding="utf-8").read()
    src = src.replace('file = "/etc/fish/conf.d/walk-blocker.fish"\n', "").replace(
        "[hooks.fish]\nenabled = true", "[hooks.fish]\nenabled = false")
    p = tmp_path / "site.toml"; p.write_text(src, encoding="utf-8")
    with pytest.raises(C.ConfigError) as exc:
        C.load_site(str(p))
    assert exc.value.path == "hooks.fish.file"


def test_the_toml_writer_round_trips_the_example():
    data = load_example_dict()
    assert tomllib.loads(dump_toml(data)) == data


# --- the schema itself ------------------------------------------------------

def test_schema_is_valid_draft_2020_12():
    jsonschema.Draft202012Validator.check_schema(config.load_schema())


def _properties(node, path=""):
    for name, sub in node.get("properties", {}).items():
        here = "%s.%s" % (path, name) if path else name
        yield here, sub
        yield from _properties(sub, here)
        if "items" in sub:
            yield from _properties(sub["items"], here + "[]")
    for name, sub in node.get("$defs", {}).items():
        yield from _properties(sub, "$defs." + name)


def test_every_property_has_a_description():
    missing = [path for path, sub in _properties(config.load_schema())
               if not sub.get("description", "").strip()]
    assert not missing, missing


def test_every_object_forbids_unknown_keys():
    def walk(node, path):
        if isinstance(node, dict):
            if "propertyNames" in node:
                # A map (`[reaper].login_units`): its keys are the site's own
                # names, so they are constrained by pattern rather than
                # enumerated, and every value still has a schema.
                assert "properties" not in node, path
                assert isinstance(node.get("additionalProperties"), dict), path
                assert node["propertyNames"].get("pattern"), path
            elif node.get("type") == "object" or "properties" in node:
                assert node.get("additionalProperties") is False, path
            for k, v in node.items():
                walk(v, path + "/" + k)
        elif isinstance(node, list):
            for i, v in enumerate(node):
                walk(v, "%s/%d" % (path, i))
    walk(config.load_schema(), "")


def test_schema_command_prints_the_schema_path(capsys):
    assert cli.main(["schema"]) == 0
    assert capsys.readouterr().out.strip() == config.schema_path()
    assert os.path.exists(config.schema_path())


# --- the example -------------------------------------------------------------

def test_example_validates_and_derives():
    site = config.load_site(EXAMPLE)
    assert site.derived() == {
        "audit_path": "/var/log/walk-blocker/searchguard-audit.jsonl",
        "bin_dir": "/usr/local/lib/walk-blocker/bin",
        "timer_floor_s": 160,
    }
    assert site.lookup("filesystems.mounts[0].maxdepth") == 4
    assert site.lookup("hooks.fish.gate") == "best-effort"
    assert "package" not in site.data["hooks"]["fish"]


def test_example_is_written_out_in_full():
    """Every default the schema declares appears literally in the example, so
    a reader sees the whole surface without opening the schema."""
    raw = load_example_dict()
    filled = config.load_site(EXAMPLE).data
    assert raw == filled


def test_defaults_fill_a_minimal_site():
    site = config.from_dict({
        "schema_version": 1,
        "site": {"display_name": "Minimal"},
        # The two keys with no default (ADR-0025): who reads the trail, and
        # which service groups may hold a spool ancestor, are not guesses.
        "install": {"spool_group": "wbaudit", "trusted_groups": []},
        "slurm": {"partition": "p"},
        "timer": {"on_calendar": "*:00:30",
                  # ADR-0044: the copy's slot has no default either.
                  "journal_copy_on_calendar": "*:05:40"},
        # The reaper's action has no default either (ADR-0037).
        "reaper": {"action": "report"},
        # ADR-0036: whether the site runs Claude Code is the site's to say,
        # and the drop-in's path is needed even with the hook off.
        "agent_hook": {"enabled": False,
                       "managed_settings": "/etc/claude-code/managed-settings.d/wb.json"},
    })
    assert site.lookup("install.prefix") == "/usr/local/lib/walk-blocker"
    assert site.lookup("hooks.bash.file") == "/etc/bash.bashrc"
    assert site.lookup("hooks.zsh.package") == "zsh"
    assert site.lookup("filesystems.mounts") == []
    assert [o["label"] for o in site.lookup("reaper.origins")] == [
        "ssh_seated", "ssh_seatless", "container", "systemd_service", "init"]
    # ADR-0039: no login unit is assumed; a site names its own.
    assert site.lookup("reaper.login_units") == {}
    assert "bfs" not in site.data["trusted_binaries"]
    assert site.derived()["timer_floor_s"] == 160
    # ADR-0030: the re-assertion cadence has a default; a site that omits
    # it still re-asserts.
    assert site.lookup("timer.reassert_interval_s") == 21600
    assert site.lookup("agent_hook.login_hosts") == []


def test_a_partial_hook_table_is_filled_but_needs_its_file():
    data = load_example_dict()
    data["hooks"]["bash"] = {"enabled": True}
    with pytest.raises(config.ConfigError) as exc:
        config.from_dict(data)
    assert exc.value.path == "hooks.bash.file"
    # Disabled is not exempt: the uninstall path must still know the file.
    data["hooks"]["bash"] = {"enabled": False}
    with pytest.raises(config.ConfigError) as exc:
        config.from_dict(data)
    assert exc.value.path == "hooks.bash.file"
    data["hooks"]["bash"] = {"enabled": False, "file": "/etc/bash.bashrc"}
    assert config.from_dict(data).lookup("hooks.bash.gate") == "required"


def _site_with_hook_files(tmp_path, **files):
    data = load_example_dict()
    for shell, path in files.items():
        data["hooks"][shell]["file"] = path
    site_file = tmp_path / "site.toml"
    site_file.write_text(dump_toml(data), encoding="utf-8")
    return site_file


def test_the_fish_drop_in_may_not_share_the_bash_rc_file(tmp_path, capsys):
    # Issue #224's reproduction: the drop-in is written whole and removed with
    # `rm -f`, so sharing a path would replace, then delete, the bash rc file.
    site_file = _site_with_hook_files(tmp_path, fish="/etc/bash.bashrc")
    with pytest.raises(config.ConfigError) as exc:
        config.load_site(str(site_file))
    assert exc.value.path == "hooks.fish.file"
    assert "hooks.bash.file" in exc.value.message
    assert "/etc/bash.bashrc" in exc.value.message

    assert cli.main(["validate", "--site", str(site_file)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "hooks.fish.file" in captured.err
    assert "hooks.bash.file" in captured.err


def test_two_block_hooks_may_not_share_a_file(tmp_path):
    site_file = _site_with_hook_files(tmp_path, zsh="/etc/bash.bashrc")
    with pytest.raises(config.ConfigError) as exc:
        config.load_site(str(site_file))
    assert exc.value.path == "hooks.zsh.file"
    assert "hooks.bash.file" in exc.value.message


def test_a_disabled_hook_may_not_share_a_file_either():
    # `enabled` is one edit away: the next build would install or uninstall
    # over what this one wrote (issue #224's reproduction flipped fish).
    data = load_example_dict()
    data["hooks"]["fish"] = {"enabled": False, "file": "/etc/zsh/zshenv"}
    with pytest.raises(config.ConfigError) as exc:
        config.from_dict(data)
    assert exc.value.path == "hooks.fish.file"
    assert "hooks.zsh.file" in exc.value.message


def test_a_non_canonical_spelling_of_a_shared_file_is_refused_too():
    # The duplicate check compares spellings, which is sound only because
    # every hook file is held to canonical form first. This pins that earlier
    # layer, not the duplicate check: it passes with the duplicate check
    # removed, and fails if an alias spelled with `//` or `.` ever stops being
    # refused before it could slip past by not being byte-equal.
    for alias in ("/etc//bash.bashrc", "/etc/./bash.bashrc"):
        data = load_example_dict()
        data["hooks"]["zsh"]["file"] = alias
        with pytest.raises((config.ConfigError, jsonschema.ValidationError)):
            config.from_dict(data)


def test_distinct_hook_files_pass(tmp_path):
    site_file = _site_with_hook_files(
        tmp_path, bash="/etc/bashrc", zsh="/etc/zshenv",
        fish="/etc/fish/conf.d/walk-blocker.fish")
    site = config.load_site(str(site_file))
    assert sorted(site.data["hooks"][s]["file"] for s in ("bash", "zsh", "fish")) \
        == ["/etc/bashrc", "/etc/fish/conf.d/walk-blocker.fish", "/etc/zshenv"]


def test_policy_matches_the_rule_table_signature():
    search_rules = pytest.importorskip("walk_blocker.search_rules")
    policy = config.load_site(EXAMPLE).policy()
    assert isinstance(policy, search_rules.Policy)
    assert policy.mounts["/home"] == ("expensive", 4)
    assert policy.mounts["/opt/site-tools"] == ("cheap", None)


def test_validate_cli_accepts_the_example(capsys):
    assert cli.main(["validate", "--site", EXAMPLE]) == 0
    out = capsys.readouterr().out
    assert "timer_floor_s = 160" in out
    assert "audit_path = /var/log/walk-blocker/searchguard-audit.jsonl" in out


def test_python_m_walk_blocker_validate(tmp_path):
    r = subprocess.run([sys.executable, "-m", "walk_blocker", "validate", "--site", EXAMPLE],
                       capture_output=True, text=True, cwd=str(tmp_path),
                       env={**os.environ, "PYTHONPATH": os.path.join(ROOT, "src")})
    assert r.returncode == 0, r.stderr


def test_validate_reports_a_missing_or_malformed_file(tmp_path, capsys):
    assert cli.main(["validate", "--site", str(tmp_path / "nope.toml")]) == 2
    bad = tmp_path / "bad.toml"
    bad.write_text("this is = not toml = at all\n", encoding="utf-8")
    assert cli.main(["validate", "--site", str(bad)]) == 2
    assert "bad.toml" in capsys.readouterr().err


# --- the rejection matrix -----------------------------------------------------

BAD_SITES = [
    ("install.prefix", "usr/local/lib/wb", "pattern"),
    ("install.prefix", "/usr/local/lib/walk blocker", "pattern"),
    ("install.prefix", "/usr/local/lib/walk%blocker", "pattern"),
    ("install.prefix", "/usr/local/lib/$HOME", "pattern"),
    ("install.prefix", "/usr/local/lib/wb;rm", "pattern"),
    ("install.prefix", "/usr/local/lib/`id`", "pattern"),
    ("install.prefix", "/usr/local/lib/'wb'", "pattern"),
    ("install.prefix", "/usr/local/lib/wb\n", "control character"),
    ("reaper.origins[0].pattern", "^init\\.scope$\t", "control character"),
    ("install.prefix", "/usr/local/lib/../lib/wb", "canonical"),
    ("install.prefix", "/usr", "two components"),
    ("filesystems.mount_table", "proc/mounts", "pattern"),
    ("filesystems.mounts[0].maxdepth", 9, "depth_allowance_max"),
    ("filesystems.mounts[1].maxdepth", 2, "expensive"),
    ("filesystems.mounts[1].path", "/home", "duplicate"),
    ("filesystems.mounts[1].inodes_used", 1_300_000, "carries its date"),
    ("filesystems.mounts[1].capacity_bytes", 10_000, "carries its date"),
    ("filesystems.mounts[0].inodes_used", -1, "minimum"),
    ("filesystems.mounts[0].surveyed", "yesterday", "pattern"),
    ("filesystems.mounts[0].surveyed", "2026-1-5", "pattern"),
    ("filesystems.maxdepth_allowed", 9, "depth_allowance_max"),
    ("filesystems.remote_fstypes", ["nfs", "nfs"], "unique"),
    ("filesystems.remote_fstypes", ["Weka FS"], "pattern"),
    ("bogus", {"x": 1}, "Additional properties"),
    ("slurm.bogus", 1, "Additional properties"),
    ("slurm.partition", "data mover", "pattern"),
    ("slurm.default_time", "1h", "pattern"),
    ("slurm.default_mem", "8 GB", "pattern"),
    ("install.tool_search_path", ["/usr/bin", "bin"], "pattern"),
    ("timer.on_calendar", "every ten minutes", "calendar"),
    ("timer.timeout_start_sec", 100, "floor"),
    # ADR-0030: the re-assertion cadence is bounded both ways.
    ("timer.reassert_interval_s", 3599, "minimum"),
    ("timer.reassert_interval_s", 604801, "maximum"),
    ("timer.reassert_interval_s", "21600", "integer"),
    ("timer.reassert_interval_s", 21600.5, "integer"),
    ("reaper.origins[0].pattern", "(", "compile"),
    # ADR-0039: a login unit is a bare leaf name mapping to an origin label.
    ("reaper.login_units", {"system.slice/tailscaled.service": "ssh_x"},
     "does not match"),
    ("reaper.login_units", {"": "ssh_x"}, "does not match"),
    ("reaper.login_units", {"tailscaled.service": "Tailscale SSH"},
     "does not match"),
    ("reaper.login_units", {"tailscaled.service": 1}, "string"),
    ("reaper.login_units", {"tailscaled.service\n": "ssh_x"},
     "control character"),
    ("reaper.login_units", ["tailscaled.service"], "object"),
    ("hooks.bash.file", REMOVE, "required (even when"),
    ("hooks.fish.package", "fish", "Additional properties"),
    ("site.display_name", "Example 100% HPC", "pattern"),
    ("site.docs_url", "https://docs.example.org/hpc walk-blocker", "pattern"),
    ("schema_version", 2, "1"),
    # ADR-0025: two keys with no default, both group NAMES.
    ("install.spool_group", REMOVE, "required property"),
    ("install.trusted_groups", REMOVE, "required property"),
    ("install.spool_group", "", "pattern"),
    ("install.spool_group", "123", "pattern"),
    ("install.spool_group", "-g", "pattern"),
    ("install.spool_group", "a b", "pattern"),
    ("install.spool_group", "g" * 33, "pattern"),
    ("install.spool_group", "root", "ADR-0012"),
    ("install.trusted_groups", [""], "pattern"),
    ("install.trusted_groups", ["123"], "pattern"),
    ("install.trusted_groups", ["-g"], "pattern"),
    ("install.trusted_groups", ["a b"], "pattern"),
    ("install.trusted_groups", ["svc-log", "svc-log"], "unique"),
    ("install.trusted_groups", "svc-log", "array"),
    # ADR-0037: a site decides the reaper's action; neither is a default.
    ("reaper.action", REMOVE, "required property"),
    # ADR-0036: the table, `enabled` and the drop-in are the site's to state.
    ("agent_hook", REMOVE, "required property"),
    ("agent_hook.enabled", REMOVE, "required property"),
    ("agent_hook.managed_settings", REMOVE, "required property"),
    ("agent_hook.managed_settings", "/etc/claude-code/managed-settings.d/wb.conf",
     ".json"),
    ("agent_hook.managed_settings", "/etc/claude-code/../wb.json", "canonical"),
    ("agent_hook.managed_settings", "/etc/bash.bashrc", ".json"),
    ("agent_hook.managed_settings", "relative/wb.json", "pattern"),
    ("agent_hook.login_hosts", ["login*"], "pattern"),
    ("agent_hook.login_hosts", ["user@login"], "pattern"),
    ("agent_hook.login_hosts", ["a b"], "pattern"),
    ("agent_hook.login_hosts", [""], "pattern"),
    ("agent_hook.login_hosts", ["login", "login"], "unique"),
    ("agent_hook.bogus", 1, "Additional properties"),
]


def _bad_site_toml(dotted, value):
    data = load_example_dict()
    set_dotted(data, dotted, value)
    return dump_toml(data)


@pytest.mark.parametrize("dotted,value,fragment", BAD_SITES,
                         ids=["%s=%r" % (d, v) if v is not REMOVE else "%s removed" % d
                              for d, v, _ in BAD_SITES])
def test_bad_site_is_refused(tmp_path, capsys, dotted, value, fragment):
    site_file = tmp_path / "site.toml"
    site_file.write_text(_bad_site_toml(dotted, value), encoding="utf-8")
    with pytest.raises((config.ConfigError, jsonschema.ValidationError)) as exc:
        config.load_site(str(site_file))
    assert fragment.lower() in str(exc.value).lower(), str(exc.value)

    assert cli.main(["validate", "--site", str(site_file)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err.startswith(str(site_file) + ": ")
    # The message names where: a dotted key for a semantic fault, a JSON
    # pointer for a shape fault.
    head = dotted.split(".")[0].split("[")[0]
    assert head in captured.err or dotted == "bogus", captured.err


def test_an_empty_trusted_groups_list_is_allowed_and_names_are_kept():
    data = load_example_dict()
    assert data["install"]["trusted_groups"] == []
    assert config.from_dict(data).lookup("install.trusted_groups") == []
    data["install"]["trusted_groups"] = ["svc-log", "_svc.2"]
    data["install"]["spool_group"] = "wb_read-1"
    site = config.from_dict(data)
    assert site.lookup("install.trusted_groups") == ["svc-log", "_svc.2"]
    assert site.lookup("install.spool_group") == "wb_read-1"


def test_the_reaper_action_is_a_closed_set_with_no_default():
    """`report` or `kill` and nothing else -- the retired `--kill-others` has
    no value here (ADR-0034) -- and a site that omits the key, or the whole
    `[reaper]` table, is refused rather than given either action (ADR-0037)."""
    data = load_example_dict()
    data["reaper"]["action"] = "kill_others"
    with pytest.raises(jsonschema.ValidationError) as exc:
        config.from_dict(data)
    assert list(exc.value.absolute_path) == ["reaper", "action"], exc.value
    reaper = config.load_schema()["properties"]["reaper"]
    assert "default" not in reaper["properties"]["action"]
    assert reaper["required"] == ["action"]
    for drop in (lambda d: d["reaper"].pop("action"), lambda d: d.pop("reaper")):
        data = load_example_dict()
        drop(data)
        with pytest.raises(jsonschema.ValidationError) as exc:
            config.from_dict(data)
        assert list(exc.value.absolute_path) == ["reaper"], exc.value
        assert "'action' is a required property" in exc.value.message


def test_validate_prints_the_kill_notice_only_for_kill(tmp_path, capsys):
    """One stdout line, not a failure and not stderr: the value is valid,
    and the line is for whoever reads the build log (ADR-0034)."""
    # The example chooses kill (ADR-0037), so it carries the notice.
    assert cli.main(["validate", "--site", EXAMPLE]) == 0
    captured = capsys.readouterr()
    assert 'reaper.action = "kill"' in captured.out and "--kill" in captured.out
    assert captured.err == ""
    site = tmp_path / "site.toml"
    text = open(EXAMPLE).read()
    assert text.count('action = "kill"') == 1
    site.write_text(text.replace('action = "kill"', 'action = "report"'),
                    encoding="utf-8")
    assert cli.main(["validate", "--site", str(site)]) == 0
    assert "reaper.action" not in capsys.readouterr().out


def test_neither_group_key_has_a_default():
    """A default reader group would be a guess about who reads the trail,
    and a default trusted list would be a guess about which ancestor is
    safe; both are the site's to state (ADR-0025)."""
    props = config.load_schema()["properties"]["install"]["properties"]
    assert "default" not in props["spool_group"]
    assert "default" not in props["trusted_groups"]
    assert set(config.load_schema()["properties"]["install"]["required"]) == {
        "spool_group", "trusted_groups"}


def test_empty_remote_fstypes_is_allowed():
    data = load_example_dict()
    data["filesystems"]["remote_fstypes"] = []
    assert config.from_dict(data).lookup("filesystems.remote_fstypes") == []


def test_config_error_carries_its_path():
    data = load_example_dict()
    data["filesystems"]["mounts"][1]["maxdepth"] = 3
    with pytest.raises(config.ConfigError) as exc:
        config.from_dict(data)
    assert exc.value.path == "filesystems.mounts[1].maxdepth"
    assert str(exc.value).startswith("filesystems.mounts[1].maxdepth: ")


def test_single_component_paths_are_allowed_only_where_listed():
    data = load_example_dict()
    data["install"]["staging_parent"] = "/run"
    data["filesystems"]["mounts"].append({"path": "/scratch", "class": "expensive"})
    config.from_dict(copy.deepcopy(data))
    data["install"]["spool_dir"] = "/var"
    with pytest.raises(config.ConfigError) as exc:
        config.from_dict(data)
    assert exc.value.path == "install.spool_dir"


@pytest.mark.skipif(not os.path.exists("/usr/bin/systemd-analyze")
                    and not os.path.exists("/bin/systemd-analyze"),
                    reason="systemd-analyze not installed")
def test_systemd_analyze_rejects_a_malformed_calendar():
    data = load_example_dict()
    data["timer"]["on_calendar"] = "*:99:00"
    with pytest.raises(config.ConfigError) as exc:
        config.from_dict(data)
    assert exc.value.path == "timer.on_calendar"


def test_a_load_error_is_worded_by_its_class():
    """The one wording both `validate` and `build` use: dotted key for a
    semantic fault, JSON pointer for a shape fault, the bare message for an
    unreadable or malformed file -- with no empty field left in between."""
    site = "site.toml"
    assert config.describe_load_error(
        site, config.ConfigError("slurm.qos", "not a name")) == "site.toml: slurm.qos: not a name"
    shape = jsonschema.ValidationError("is not of type 'integer'", path=["reaper", "fanout_n"])
    assert config.describe_load_error(site, shape) == "site.toml: /reaper/fanout_n: is not of type 'integer'"
    assert config.describe_load_error(site, OSError("no such file")) == "site.toml: no such file"
    assert config.describe_load_error(site, ValueError("Invalid statement")) == "site.toml: Invalid statement"


@pytest.mark.parametrize("value", [True, False])
def test_journal_readable_is_refused_whatever_its_value(value):
    """ADR-0044 withdrew the whole-journal grant. `false` is refused as well
    as `true`: a line the build would ignore reads as a choice still open."""
    data = load_example_dict()
    data["install"]["journal_readable"] = value
    with pytest.raises(config.ConfigError) as exc:
        config.from_dict(data)
    assert exc.value.path == "install.journal_readable"
    assert "ADR-0044" in str(exc.value)


def test_tmpfiles_dir_is_still_read_and_admin_owned():
    """Every deploy removes a drop-in a previous payload wrote there, so the
    path stays, with its default and its two permitted values."""
    data = load_example_dict()
    assert "journal_readable" not in data["install"]
    del data["install"]["tmpfiles_dir"]
    site = config.from_dict(data)
    assert site.lookup("install.tmpfiles_dir") == "/etc/tmpfiles.d"
    data = load_example_dict()
    data["install"]["tmpfiles_dir"] = "/usr/lib/tmpfiles.d"
    with pytest.raises((config.ConfigError, jsonschema.ValidationError)):
        config.from_dict(data)


def test_the_journal_copy_slot_is_required():
    """ADR-0044, ADR-0017: the copy's cadence depends on the node's journal
    retention, so it has no default to drift from."""
    data = load_example_dict()
    del data["timer"]["journal_copy_on_calendar"]
    with pytest.raises(jsonschema.ValidationError):
        config.from_dict(data)


def test_the_journal_copy_may_not_share_the_reapers_slot():
    data = load_example_dict()
    data["timer"]["journal_copy_on_calendar"] = data["timer"]["on_calendar"]
    with pytest.raises(config.ConfigError) as exc:
        config.from_dict(data)
    assert exc.value.path == "timer.journal_copy_on_calendar"


def test_a_malformed_journal_copy_slot_is_named_by_its_own_key():
    data = load_example_dict()
    data["timer"]["journal_copy_on_calendar"] = "every ten minutes"
    with pytest.raises((config.ConfigError, jsonschema.ValidationError)) as exc:
        config.from_dict(data)
    if isinstance(exc.value, config.ConfigError):
        assert exc.value.path == "timer.journal_copy_on_calendar"


def test_login_units_are_read_as_a_map_of_unit_leaf_to_label():
    """ADR-0039: the example names one login unit, and the key is the unit's
    leaf name whole -- a dot in it is part of the name, not a TOML table."""
    site = config.load_site(os.path.join(ROOT, "examples", "site.example.toml"))
    assert site.lookup("reaper.login_units") == {
        "tailscaled.service": "ssh_tailscale_unregistered"}
    labels = {o["label"] for o in site.lookup("reaper.origins")}
    assert "ssh_tailscale_unregistered" not in labels


def test_the_agent_hook_needs_its_dropin_even_when_off():
    """With the hook off, --system and --uninstall still remove a drop-in an
    earlier install wrote, so its path is required either way (ADR-0036)."""
    data = load_example_dict()
    data["agent_hook"] = {"enabled": False}
    with pytest.raises(jsonschema.ValidationError) as exc:
        config.from_dict(data)
    assert "managed_settings" in str(exc.value)
    data["agent_hook"]["managed_settings"] = "/etc/claude-code/managed-settings.d/wb.json"
    site = config.from_dict(data)
    assert site.lookup("agent_hook.login_hosts") == []


def test_the_agent_dropin_may_not_be_a_hook_file():
    data = load_example_dict()
    data["hooks"]["fish"]["file"] = "/etc/fish/conf.d/walk-blocker.json"
    data["agent_hook"]["managed_settings"] = "/etc/fish/conf.d/walk-blocker.json"
    with pytest.raises(config.ConfigError) as exc:
        config.from_dict(data)
    assert exc.value.path == "agent_hook.managed_settings"
    assert "hooks.fish.file" in exc.value.message


def test_login_hosts_are_kept_exactly():
    data = load_example_dict()
    data["agent_hook"]["login_hosts"] = ["Login-1.example.org", "l2"]
    assert config.from_dict(data).lookup("agent_hook.login_hosts") == [
        "Login-1.example.org", "l2"]
