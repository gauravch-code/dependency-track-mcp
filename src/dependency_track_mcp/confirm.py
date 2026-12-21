"""Confirmation tokens: the only way a previewed write can be applied. They tie a write to its preview;
approval.py makes sure the user agreed to it.

A preview tool stores the exact change it showed and returns a short random token. The apply
tool accepts nothing but that token, so the agent cannot alter the request between what the
user approved and what gets written. Tokens are short so a model can copy them reliably,
expire after 15 minutes, and work once. They live in server memory, so a restart voids them.
"""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass
from typing import Any

from fastmcp.exceptions import ToolError

TOKEN_TTL_SECONDS = 15 * 60
MAX_PENDING = 200


@dataclass
class _Pending:
    kind: str
    payload: dict[str, Any]
    expires: float


class Confirmations:
    def __init__(self, ttl: int = TOKEN_TTL_SECONDS, clock=time.time):
        self._ttl = ttl
        self._clock = clock
        self._pending: dict[str, _Pending] = {}
        self._used: set[str] = set()

    def issue(self, kind: str, payload: dict[str, Any]) -> tuple[str, float]:
        self._expire_old()
        token = "dtc_" + secrets.token_hex(6)
        expires = self._clock() + self._ttl
        self._pending[token] = _Pending(kind, payload, expires)
        return token, expires

    def peek(self, kind: str, token: str) -> dict[str, Any]:
        """The previewed change, with the same checks as redeem, without using the token up."""
        token = (token or "").strip()
        if token in self._used:
            raise ToolError("That confirmation token was already used. Run a new preview to make another change.")
        pending = self._pending.get(token)
        if pending is None:
            raise ToolError(
                f"Unknown confirmation token {token!r}. Pass the token from the most recent preview exactly; "
                "tokens are also cleared when the server restarts."
            )
        if pending.kind != kind:
            raise ToolError("That token belongs to a different kind of change.")
        if pending.expires < self._clock():
            del self._pending[token]
            raise ToolError("That confirmation token has expired (15 minutes). Run the preview again.")
        return pending.payload

    def redeem(self, kind: str, token: str) -> dict[str, Any]:
        payload = self.peek(kind, token)
        token = token.strip()
        del self._pending[token]
        self._used.add(token)
        return payload

    def _expire_old(self) -> None:
        now = self._clock()
        for t in [t for t, p in self._pending.items() if p.expires < now]:
            del self._pending[t]
        while len(self._pending) >= MAX_PENDING:
            self._pending.pop(next(iter(self._pending)))
