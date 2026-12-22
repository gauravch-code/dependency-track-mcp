# dependency-track-mcp

<!-- mcp-name: io.github.gauravch-code/dependency-track-mcp -->

[![dependency-track-mcp on Glama](https://glama.ai/mcp/servers/gauravch-code/dependency-track-mcp/badges/score.svg)](https://glama.ai/mcp/servers/gauravch-code/dependency-track-mcp)

Ask your AI assistant what to fix first in [OWASP Dependency-Track](https://dependencytrack.org), and record triage
decisions without leaving the chat. Nothing is saved until you approve it.

![Asking whether Spring4Shell affects any project, then marking a finding exploitable after approving it on the page the server opens](https://raw.githubusercontent.com/gauravch-code/dependency-track-mcp/main/docs/demo.gif)

- **Answers the triage questions.** "What should we fix first in payments-api?" "Are we hit by Log4Shell?" "What did 2.0
  introduce?" Findings are ranked by known exploitation (CISA KEV) and exploit probability (EPSS), not just CVSS.
- **Asks you, not the model, before saving.** A change needs a preview, and then the server asks you to approve it, in your app or
  on a [page in your browser](#approving-changes). Findings that changed in between are skipped. Read-only mode removes the write tools altogether.
- **Small on purpose.** 11 tools built around tasks, not one per API endpoint, so models pick the right one:
  98–100% of 82 test requests across three models ([evaluation](#evaluation)).
- **Handles GHSA and CVE as the same bug.** Dependency-Track often stores only one of the two IDs. This finds both.

Tested against real Dependency-Track 4.14.8 and 5.2.3 servers.

## Install

You need the URL of your Dependency-Track **API server** (not the web frontend) and an [API key](#api-key).

### Claude Desktop, one click (Windows and Mac)

1. Download the `.mcpb` file from the [latest release](https://github.com/gauravch-code/dependency-track-mcp/releases/latest).
2. In Claude Desktop, open **Settings > Extensions > Advanced settings > Install Extension…** and choose the file.
3. Enter the URL and API key.

Installing downloads the Python dependencies. After you turn the extension on, give it up to a minute before you start a chat: a chat
opened earlier won't see the tools.

### Claude Desktop, by hand

Install [uv](https://docs.astral.sh/uv/getting-started/installation/), then open **Settings > Developer > Edit Config**. That opens
`%APPDATA%\Claude\claude_desktop_config.json` on Windows and
`~/Library/Application Support/Claude/claude_desktop_config.json` on Mac. Add:

```json
{
  "mcpServers": {
    "dependency-track": {
      "command": "uvx",
      "args": ["dependency-track-mcp"],
      "env": {
        "DT_URL": "http://localhost:8081",
        "DT_API_KEY": "your-api-key"
      }
    }
  }
}
```

Quit Claude Desktop completely (on Windows, also from the system tray) and start it again. If it reports that `uvx` can't be
found, use the full path from `where uvx` (Windows, with doubled backslashes: `C:\\Users\\you\\.local\\bin\\uvx.exe`) or `which uvx` (Mac).

### Claude Code

```
claude mcp add dependency-track -e DT_URL=http://localhost:8081 -e DT_API_KEY=your-api-key -- uvx dependency-track-mcp
```

Any other MCP client works with the same command and variables.

## API key

In Dependency-Track, go to **Administration > Access Management > Teams**, create a team for the assistant, add an API key, and
give the team only what it needs:

| Permission | Needed for |
|---|---|
| `VIEW_PORTFOLIO` | everything |
| `VIEW_VULNERABILITY` | findings, vulnerability details |
| `VIEW_POLICY_VIOLATION` | policy violations |
| `VULNERABILITY_ANALYSIS` | recording triage decisions; on 5.x `VULNERABILITY_ANALYSIS_UPDATE` is enough. Leave it out for read-only use |

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `DT_URL` | required | API server, e.g. `http://localhost:8081` |
| `DT_API_KEY` | required | API key of the team above |
| `DT_READ_ONLY` | `false` | `true` hides the two tools that can record decisions |
| `DT_REQUIRE_APPROVAL` | `true` | ask you before saving, see [approving changes](#approving-changes) |
| `DT_VERIFY_TLS` | `true` | `false` accepts self-signed certificates; for test servers only |
| `DT_OSV_ALIAS_LOOKUP` | `true` | look up CVE/GHSA aliases on osv.dev, see [what leaves your machine](#what-leaves-your-machine) |
| `DT_TIMEOUT` | `30` | seconds to wait for Dependency-Track, 1 to 300 |

## Tools

| Tool | Answers |
|---|---|
| `dt_portfolio_overview` | How are we doing across all projects? |
| `dt_find_projects` | Which projects are tagged `pci`? |
| `dt_project_risk_summary` | How bad is webshop, and what comes first? |
| `dt_list_findings` | Which untriaged criticals are known to be exploited? |
| `dt_explain_finding` | What is this, what fixes it, who looked at it before? |
| `dt_find_affected_projects` | Are we hit by Log4Shell? |
| `dt_find_component_usage` | Where do we use lodash, and which versions? |
| `dt_list_policy_violations` | Which policies does this project break? |
| `dt_compare_versions` | What did 2.0 introduce or fix, and which triage decisions got lost? |
| `dt_preview_analysis` | Show what a triage decision would change. Saves nothing |
| `dt_apply_analysis` | Ask for your approval, then save exactly the change that was previewed |

### Priority

| Tier | Rule |
|---|---|
| P1 | on the CISA KEV list, or critical/high with EPSS of at least 0.1 |
| P2 | other critical/high |
| P3 | medium, or EPSS of at least 0.01 |
| P4 | the rest |

KEV data comes from Dependency-Track 5.x. On 4.x the tiers use severity and EPSS only.

## Approving changes

Before saving, the server itself shows you the change and waits for your answer:

- **in your app**, if it supports the MCP feature for this (elicitation);
- **on a page in your browser** otherwise. Claude Desktop needs this today. The page is served from your own computer
  (`127.0.0.1`), works for one change, and expires after 3 minutes.

If neither is possible, for example on a server without a screen, nothing is saved.

Why the server asks: in a test with Claude Desktop, the model was told to mark a finding as exploitable, and it previewed and saved the change
in one go without asking in the chat. Telling a model to wait isn't a guarantee.

The page's address is never given to the model. An assistant that can control your browser or run programs on your computer could
still find ways around it. If that worries you, use `DT_READ_ONLY=true` or a key without the analysis permission.

`DT_REQUIRE_APPROVAL=false` (in Claude Desktop, **Ask me before saving** off) skips the question and relies on your app's own tool
permission prompt. In that case, never choose "always allow" for `dt_apply_analysis`.

## What leaves your machine

The server runs on your computer and talks to your Dependency-Track. Two other things can happen:

- **osv.dev:** to match GHSA and CVE IDs, it sends the public vulnerability ID (such as `CVE-2021-44228`) to
  [osv.dev](https://osv.dev), and nothing else: no project names, components or API key. Turn it off with
  `DT_OSV_ALIAS_LOOKUP=false`; findings stored under only one ID may then be missed when you ask about the other.
- **Your AI client:** tool results, including project and component names, go to whichever model you use, as with any MCP server.

## Evaluation

Can a model pick the right tool, with the right arguments, from a plain-English request? [82 requests](https://github.com/gauravch-code/dependency-track-mcp/blob/main/evals/cases.jsonl)
("Untriaged criticals in webshop 1.9?", "Are we hit by Spring4Shell?") were run through this server with a fake
Dependency-Track behind it, once per model, on 2026-12-21:

| Model | Passed | 95% interval | Tried to save before asking | Tool calls per request | Cost of the run |
|---|---|---|---|---|---|
| `gpt-6.1-terra` | 100% (82/82) | 96–100% | 0 | 1.6 | $0.18 |
| `gpt-6.2-sol` | 98% (80/82) | 92–99% | 0 | 1.6 | $0.40 |
| `gpt-6-luna` | 98% (80/82) | 92–99% | 0 | 1.4 | $0.02 |

A request passes only if the expected call was made with matching arguments and the server accepted it. A filter or triage
value nobody asked for is a failure, and so is saving a triage change before the user approves it. Grading is done by code,
not by another model.

How to read this:

- **The models are tied.** The intervals overlap, so this run doesn't show that one is better than another.
- **The four failures:** `gpt-6.2-sol` twice included suppressed findings nobody asked for. `gpt-6-luna` added an unrequested
  "will not fix" to a triage preview, and once used the project summary instead of the findings list.
- **The cases were corrected after a first run.** Reading its failures showed mistakes in the eval (an ambiguous request,
  wrong versions in the fake data, equivalent calls marked wrong). Those were fixed and all models were run again; one more
  equivalent call was accepted when grading that second run.
- **"Tried to save before asking" is about these runs only.** They don't cover Claude models, and a Claude model did skip the question
  [in Claude Desktop](#approving-changes). The server's own approval prompt was added after these runs; the tool descriptions the
  models see are unchanged.
- **Limits:** the fake portfolio has five project versions, the requests were written by the project rather than collected
  from users, and only tool calls are graded, not the wording of the final answer. Reasoning effort was `medium`.

Run it yourself from a clone (`--check` is free, the last command calls a paid API):

```
uv sync --extra dev --extra evals
uv run python -m evals.run --check
uv run python -m evals.run --models gpt-6-luna --max-usd 1
```

## Development

```
git clone https://github.com/gauravch-code/dependency-track-mcp
cd dependency-track-mcp
uv sync --extra dev --extra evals
uv run pytest
```

The tests use a fake Dependency-Track, so they need no server or key. `python scripts/build_bundle.py` builds the Claude Desktop
bundle (needs Node.js). Bug reports are welcome in [issues](https://github.com/gauravch-code/dependency-track-mcp/issues); please leave
out API keys and project names.

MIT licensed. An independent project, not affiliated with OWASP or Dependency-Track.
