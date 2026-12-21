"""One chat turn against each provider, behind the same small interface.

A Chat holds one conversation. `send(user_text)` / `send_results([...])` return a Reply. Conversations are
append-only and pass the provider's own output items back unchanged, reasoning included.
No fallback models are configured: a refusal must count for the model that refused.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any

MAX_OUTPUT_TOKENS = 8000
EFFORT = "medium"  # the default of the current Claude models; set on both providers so runs are comparable

# USD per 1M tokens, checked 2026-12-21: platform.claude.com and developers.openai.com/api/docs/pricing
# (input, cache write, cache read, output)
PRICES: dict[str, tuple[float, float, float, float]] = {
    "claude-opus-5-6": (4.00, 5.00, 0.20, 20.00),
    "claude-sonnet-5-6": (2.00, 2.50, 0.10, 10.00),
    "claude-haiku-5-5": (0.10, 0.125, 0.01, 0.50),
    "gpt-6.2-sol": (2.00, 2.50, 0.10, 10.00),
    "gpt-6.1-terra": (1.00, 1.25, 0.05, 5.00),
    "gpt-6-luna": (0.10, 0.125, 0.01, 0.50),
}


@dataclass
class Usage:
    input: int = 0  # uncached
    cache_write: int = 0
    cache_read: int = 0
    output: int = 0  # reasoning included

    def add(self, other: Usage) -> None:
        for k in ("input", "cache_write", "cache_read", "output"):
            setattr(self, k, getattr(self, k) + getattr(other, k))

    def cost(self, model: str) -> float:
        p = PRICES[model]
        return (self.input * p[0] + self.cache_write * p[1] + self.cache_read * p[2] + self.output * p[3]) / 1e6


@dataclass
class ToolUse:
    id: str
    name: str
    args: dict[str, Any]


@dataclass
class Reply:
    text: str
    tool_uses: list[ToolUse]
    usage: Usage
    stop: str  # "done", "tools", "refusal", "truncated" or the provider's own word
    served_by: str = ""
    raw: Any = field(default=None, repr=False)


class AnthropicChat:
    def __init__(self, client: Any, model: str, system: str, tools: list[dict[str, Any]]):
        self.client, self.model = client, model
        # breakpoint after tools + system: that prefix is shared by every case
        self.system = [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}]
        self.tools = [{"name": t["name"], "description": t["description"], "input_schema": t["schema"]} for t in tools]
        self.messages: list[dict[str, Any]] = []

    async def send(self, text: str) -> Reply:
        self.messages.append({"role": "user", "content": text})
        return await self._go()

    async def send_results(self, results: list[tuple[str, str, bool]]) -> Reply:
        content = [{"type": "tool_result", "tool_use_id": i, "content": out, "is_error": err} for i, out, err in results]
        self.messages.append({"role": "user", "content": content})
        return await self._go()

    async def _go(self) -> Reply:
        r = await self.client.messages.create(
            model=self.model,
            max_tokens=MAX_OUTPUT_TOKENS,
            system=self.system,
            tools=self.tools,
            messages=self.messages,
            output_config={"effort": EFFORT},
            cache_control={"type": "ephemeral"},
        )
        self.messages.append({"role": "assistant", "content": r.content})
        uses = [ToolUse(b.id, b.name, dict(b.input)) for b in r.content if b.type == "tool_use"]
        stop = {"end_turn": "done", "tool_use": "tools", "max_tokens": "truncated"}.get(r.stop_reason, r.stop_reason)
        u = r.usage
        return Reply(
            text="\n".join(b.text for b in r.content if b.type == "text"),
            tool_uses=uses if stop == "tools" else [],
            usage=Usage(u.input_tokens, u.cache_creation_input_tokens or 0, u.cache_read_input_tokens or 0, u.output_tokens),
            stop=stop,
            served_by=r.model,
            raw=[b.model_dump(mode="json") for b in r.content],
        )


class OpenAIChat:
    def __init__(self, client: Any, model: str, system: str, tools: list[dict[str, Any]]):
        self.client, self.model, self.system = client, model, system
        # strict=False: send the server's schema as it is, the way MCP clients do, instead of a rewritten one
        self.tools = [
            {"type": "function", "name": t["name"], "description": t["description"], "parameters": t["schema"], "strict": False}
            for t in tools
        ]
        self.items: list[Any] = []

    async def send(self, text: str) -> Reply:
        self.items.append({"role": "user", "content": text})
        return await self._go()

    async def send_results(self, results: list[tuple[str, str, bool]]) -> Reply:
        for call_id, out, err in results:
            self.items.append({"type": "function_call_output", "call_id": call_id, "output": f"Error: {out}" if err else out})
        return await self._go()

    async def _go(self) -> Reply:
        r = await self.client.responses.create(
            model=self.model,
            instructions=self.system,
            tools=self.tools,
            input=self.items,
            max_output_tokens=MAX_OUTPUT_TOKENS,
            reasoning={"effort": EFFORT},
            store=False,
            include=["reasoning.encrypted_content"],
        )
        self.items += [item.model_dump(mode="json", exclude_none=True, by_alias=True) for item in r.output]
        uses, bad_json = [], False
        for item in r.output:
            if item.type == "function_call":
                try:
                    args = json.loads(item.arguments or "{}")
                    uses.append(ToolUse(item.call_id, item.name, args if isinstance(args, dict) else {}))
                except ValueError:
                    bad_json = True
        refused = any(getattr(c, "type", "") == "refusal" for i in r.output if i.type == "message" for c in i.content)
        if r.status == "incomplete":
            reason = getattr(r.incomplete_details, "reason", None)
            stop = "truncated" if reason == "max_output_tokens" else (reason or "incomplete")
        elif bad_json:
            stop = "invalid_tool_json"
        else:
            stop = "tools" if uses else "refusal" if refused else "done"
        u = r.usage
        cached, written = u.input_tokens_details.cached_tokens or 0, u.input_tokens_details.cache_write_tokens or 0
        return Reply(
            text=r.output_text,
            tool_uses=uses if stop == "tools" else [],
            usage=Usage(u.input_tokens - cached - written, written, cached, u.output_tokens),
            stop=stop,
            served_by=r.model,
            raw=[i.model_dump(mode="json", exclude_none=True) for i in r.output],
        )


def make_client(model: str) -> Any:
    """SDK clients read credentials from the environment and retry 429/5xx with backoff."""
    if model.startswith("claude-"):
        import anthropic

        return anthropic.AsyncAnthropic(max_retries=5, timeout=120)
    import openai

    return openai.AsyncOpenAI(max_retries=5, timeout=120)


def make_chat(client: Any, model: str, system: str, tools: list[dict[str, Any]]) -> AnthropicChat | OpenAIChat:
    return (AnthropicChat if model.startswith("claude-") else OpenAIChat)(client, model, system, tools)
