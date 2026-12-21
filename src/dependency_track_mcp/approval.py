"""Asking the user, not the model, before anything is saved.

The confirmation token proves that a change was previewed, not that anyone agreed to it: a model can
preview and apply in one go. So the server asks through the MCP client (elicitation), which shows the
question to the user and which the model can't answer. For clients that can't do that, such as Claude
Desktop, it opens a page in the user's browser (approval_page.py). If neither works, nothing is saved,
unless the user turned the question off with DT_REQUIRE_APPROVAL=false.
"""

from __future__ import annotations

from typing import Any

import mcp_types
from fastmcp import Context
from fastmcp.exceptions import ToolError
from fastmcp.server.elicitation import AcceptedElicitation, parse_elicit_response_type
from mcp_types.version import MODERN_PROTOCOL_VERSIONS

from .approval_page import ask_in_browser

SAVE = "Save this change"
DONT_SAVE = "Don't save"
CHOICES = [SAVE, DONT_SAVE]
TITLE = "Your decision"
ASK_KEY = "approval"
MAX_LISTED = 10
MAX_TEXT = 600

IN_BROWSER = "When dt_apply_analysis is called, the user is asked to approve the change on a page that opens in their web browser."
CANNOT_ASK = (
    "neither this app nor a web browser could show the user the approval question. Only the user can change that: "
    "in the server's settings, DT_REQUIRE_APPROVAL=false (in Claude Desktop, turn off 'Ask me before saving') "
    "relies on the app's own tool permission prompt instead."
)


def can_ask(ctx: Context) -> bool:
    """Whether the client said it can show the user a form."""
    caps = ctx.session.client_capabilities
    elicitation = caps.elicitation if caps else None
    # A client that names no mode supports forms; one that names only 'url' does not.
    return elicitation is not None and (elicitation.form is not None or elicitation.url is None)


def _clip(text: str) -> str:
    text = text.strip()
    return text if len(text) <= MAX_TEXT else f"{text[:MAX_TEXT]}… ({len(text) - MAX_TEXT} more characters)"


def _line(text: Any) -> str:
    """One line only, so names coming from an SBOM can't fake extra lines in the question."""
    return " ".join(str(text).split())[:200]


def question(payload: dict[str, Any]) -> str:
    changes = payload["changes"]
    lines = [f"Save {len(changes)} triage change(s) in {_line(payload['project_label'])}?", ""]
    for c in changes[:MAX_LISTED]:
        before, after = c["before"], c["after"]
        state = after["state"] + (f" ({after['justification']})" if after["justification"] else "")
        extra = [f"response {after['response']}"] if after["response"] != before["response"] and after["response"] else []
        if after["suppressed"] != before["suppressed"]:
            extra.append("hidden from counts" if after["suppressed"] else "no longer hidden")
        tail = f"; {', '.join(extra)}" if extra else ""
        asked = c.get("asked_as") or c["vuln_id"]
        vuln = _line(c["vuln_id"]) if asked == c["vuln_id"] else f"{_line(asked)} (recorded as {_line(c['vuln_id'])})"
        lines.append(f"- {vuln} on {_line(c['component'])}: {before['state']} -> {state}{tail}")
    if len(changes) > MAX_LISTED:
        lines.append(f"- and {len(changes) - MAX_LISTED} more, listed in the preview")
    details = {c["after"]["details"] for c in changes if c["after"]["details"] and c["after"]["details"] != c["before"]["details"]}
    lines += [f"Details: {_clip(d)}" for d in sorted(details)]
    if payload.get("comment"):
        lines.append(f"Comment: {_clip(payload['comment'])}")
    return "\n".join(lines)


async def ask_user(ctx: Context, payload: dict[str, Any], token: str) -> bool | mcp_types.InputRequiredResult:
    """True if the user chose to save, False if not. On 2026-07-28 connections the first round returns
    the question itself; the client puts it to the user and calls the tool again with the answer."""
    if not can_ask(ctx):
        try:
            answer = await ask_in_browser(question(payload), tick=lambda: ctx.report_progress(0, message="Waiting for the user"))
        except OSError as exc:
            raise ToolError(f"Nothing was saved: {CANNOT_ASK}") from exc
        if answer is None:
            raise ToolError("Nothing was saved: the user didn't answer the approval page in their browser in time.")
        return answer
    if ctx.session.protocol_version not in MODERN_PROTOCOL_VERSIONS:
        try:
            answer = await ctx.elicit(question(payload), CHOICES, response_title=TITLE)
        except Exception as exc:
            raise ToolError(f"Nothing was saved: the app didn't deliver the approval question ({type(exc).__name__}).") from exc
        return isinstance(answer, AcceptedElicitation) and answer.data == SAVE
    # The state is sealed by the server, so it proves this question was asked about this very token.
    if ctx.input_responses is None or ctx.request_state != token:
        schema = parse_elicit_response_type(CHOICES, response_title=TITLE).schema
        params = mcp_types.ElicitRequestFormParams(message=question(payload), requested_schema=schema)
        return mcp_types.InputRequiredResult(input_requests={ASK_KEY: mcp_types.ElicitRequest(params=params)}, request_state=token)
    reply = ctx.input_responses.get(ASK_KEY)
    return isinstance(reply, mcp_types.ElicitResult) and reply.action == "accept" and (reply.content or {}).get("value") == SAVE
