"""Render the agent hook's plugin files: `agent/` in the payload (ADR-0036).

The hook script itself is a stamped consumer (`stamp.CONSUMERS`) and the rule
table beside it is copied verbatim; this module renders everything else the
Claude Code plugin needs, from the same site the shim is compiled from:

  * the plugin and marketplace manifests and `hooks/hooks.json`, as JSON
    built here, so no site value is spliced into JSON text by hand;
  * the rules text the SessionStart hook states, and the playbook skill,
    from the whole-file templates under `node/agent/`, filled with the
    values the shim's refusal is built from (`shim.substitutions`).

Markdown splice hazards are refused, not escaped, by the same checks the
users' page uses (`alternatives.md_cell`).

The layout below is Claude Code's: a plugin is a directory with
`.claude-plugin/plugin.json`, hooks in `hooks/hooks.json` and skills under
`skills/<name>/SKILL.md`. A managed-settings `extraKnownMarketplaces` entry of
source `directory` needs `.claude-plugin/marketplace.json` in the directory it
names, so `agent/` is its own one-plugin marketplace, the plugin's source
`./`. Verified against Claude Code 2.1.312; the field names were re-read in
2.1.316.
"""
import json
import os

from .. import paths
from . import alternatives, shim

# Payload-relative root of the plugin, and the files rendered here.
AGENT_DIR = "agent"
PLUGIN_NAME = "walk-blocker"
MARKETPLACE_NAME = "walk-blocker"
HOOK_REL = AGENT_DIR + "/hooks/walk_blocker_hook.py"
RULES_REL = AGENT_DIR + "/hooks/search_rules.py"
PLUGIN_JSON_REL = AGENT_DIR + "/.claude-plugin/plugin.json"
MARKETPLACE_JSON_REL = AGENT_DIR + "/.claude-plugin/marketplace.json"
HOOKS_JSON_REL = AGENT_DIR + "/hooks/hooks.json"
RULES_TEXT_REL = AGENT_DIR + "/rules.md"
SKILL_REL = AGENT_DIR + "/skills/walk-blocker/SKILL.md"

RULES_TEMPLATE = "rules.md.in"
SKILL_TEMPLATE = os.path.join("skills", "walk-blocker", "SKILL.md.in")

# The one command both hook events run. `python3` through PATH: the plugin
# also runs on developers' machines, whose interpreter no site value names,
# and a missing interpreter is a hook error Claude Code reports and does not
# block on, which is the advisory answer.
HOOK_COMMAND = 'python3 "${CLAUDE_PLUGIN_ROOT}/hooks/walk_blocker_hook.py"'
HOOK_TIMEOUT_S = 10


def template_path(name):
    return os.path.join(paths.node_dir(), AGENT_DIR, name)


def _read_template(name):
    with open(template_path(name), encoding="utf-8") as fh:
        return fh.read()


def _json(value):
    return json.dumps(value, indent=2) + "\n"


def plugin_json(version):
    return _json({
        "name": PLUGIN_NAME,
        "version": version,
        "description": ("walk-blocker Layer 1 for Claude Code: refuses unbounded "
                        "filesystem walks before they run (ADR-0036). Advisory."),
        "license": "BSD-3-Clause",
    })


def marketplace_json(version):
    return _json({
        "name": MARKETPLACE_NAME,
        "owner": {"name": "walk-blocker"},
        "plugins": [{
            "name": PLUGIN_NAME,
            "source": "./",
            "version": version,
            "description": "The walk-blocker agent hook (ADR-0036).",
        }],
    })


def hooks_json():
    hook = [{"type": "command", "command": HOOK_COMMAND, "timeout": HOOK_TIMEOUT_S}]
    return _json({
        "description": "walk-blocker: judge Bash, Grep and Glob calls; state the rules.",
        "hooks": {
            "PreToolUse": [{"matcher": "Bash|Grep|Glob", "hooks": hook}],
            "SessionStart": [{"hooks": hook}],
        },
    })


def _mount_lines(policy):
    lines = []
    for path in sorted(policy.mounts):
        cls, maxdepth = policy.mounts[path]
        code = alternatives.md_code(path, "mount path")
        if cls == "expensive":
            depth = maxdepth if maxdepth is not None else policy.maxdepth_allowed
            lines.append("- %s: expensive, bounded walks to depth %d" % (code, depth))
        else:
            lines.append("- %s: cheap, never refused" % code)
    return "\n".join(lines) if lines else "- none listed"


def _login_hosts_line(site):
    hosts = shim._site_data(site)["agent_hook"]["login_hosts"]
    if not hosts:
        return ("The remote half of `ssh HOST CMD` is not judged: this site "
                "lists no login hosts.")
    names = ", ".join(alternatives.md_code(h, "agent_hook.login_hosts") for h in hosts)
    return ("`ssh HOST CMD` to %s has its remote half judged against the mounts "
            "listed above." % names)


def substitutions(policy, site, version):
    """Every `@@KEY@@` the two templates use. The values the shim's refusal
    is built from are taken from `shim.substitutions`, so the rules text
    and the refusal quote the same depth, hatch and guide."""
    sh = shim.substitutions(policy, site, version)
    page = alternatives.substitutions(policy, site, version)
    return {
        "@@DISPLAY_NAME@@": page["@@DISPLAY_NAME@@"],
        "@@REMOTE_FSTYPES@@": page["@@REMOTE_FSTYPES@@"],
        "@@MOUNT_LINES@@": _mount_lines(policy),
        "@@MAXDEPTH@@": sh["@@MAXDEPTH@@"],
        "@@UNSCOPED_DEPTH@@": sh["@@UNSCOPED_DEPTH@@"],
        "@@TRAVERSAL_BUDGET@@": page["@@TRAVERSAL_BUDGET@@"],
        "@@LOGIN_HOSTS_LINE@@": _login_hosts_line(site),
        "@@PARTITION@@": page["@@PARTITION@@"],
        "@@DEFAULT_TIME@@": page["@@DEFAULT_TIME@@"],
        "@@DEFAULT_MEM@@": page["@@DEFAULT_MEM@@"],
        "@@ESCAPE@@": sh["@@ESCAPE@@"],
        "@@GUIDE_PATH@@": alternatives.md_code(sh["@@GUIDE_PATH@@"], "install.prefix"),
        "@@DOCS_LINE@@": page["@@DOCS_LINE@@"],
        "@@CONTACT_LINE@@": page["@@CONTACT_LINE@@"],
        "@@VERSION@@": page["@@VERSION@@"],
    }


def render_rules(policy, site, version):
    """The SessionStart text, re-flowed after substitution as the users'
    page is, since the values are rarely the width of their placeholders."""
    return alternatives.reflow(shim._fill(_read_template(RULES_TEMPLATE),
                                          substitutions(policy, site, version),
                                          RULES_TEMPLATE))


def render_skill(policy, site, version):
    """The skill: YAML front matter kept as written, the body re-flowed."""
    text = shim._fill(_read_template(SKILL_TEMPLATE),
                      substitutions(policy, site, version), SKILL_TEMPLATE)
    _open, head, body = text.split("---\n", 2)
    return "---\n%s---\n%s" % (head, alternatives.reflow(body))


def rendered_files(policy, site, version):
    """{payload-relative path: text} for every file this module renders."""
    return {
        PLUGIN_JSON_REL: plugin_json(version),
        MARKETPLACE_JSON_REL: marketplace_json(version),
        HOOKS_JSON_REL: hooks_json(),
        RULES_TEXT_REL: render_rules(policy, site, version),
        SKILL_REL: render_skill(policy, site, version),
    }


def enabled(site):
    return bool(shim._site_data(site)["agent_hook"]["enabled"])


def plugin_key():
    """The `enabledPlugins` key the managed-settings drop-in sets."""
    return "%s@%s" % (PLUGIN_NAME, MARKETPLACE_NAME)

