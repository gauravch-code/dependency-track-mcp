"""Thin async client for the Dependency-Track v1 REST API.

Works with Dependency-Track 4.11+ and 5.x: every endpoint used here exists, with the
same shape, in both. All failures are raised as ``ToolError`` with a message written
for the person reading the agent's answer, never a raw stack trace.
"""

from __future__ import annotations

import asyncio
from typing import Any

import httpx
from fastmcp.exceptions import ToolError

from .config import Settings

USER_AGENT = "dependency-track-mcp/0.2"
PAGE_SIZE = 100
_RETRY_STATUSES = {502, 503, 504}


class NotFound(ToolError):
    """The resource does not exist (HTTP 404). Callers usually turn this into a friendlier message."""


class Listing(list):
    """The items that were read, and how many the server has in total."""

    def __init__(self, items: list[Any], *, total: int):
        super().__init__(items)
        self.total = total

    def cut_note(self, what: str) -> str | None:
        """Says so if not everything was read, so a partial answer never passes for a full one."""
        if self.total <= len(self):
            return None
        return f"Only the first {len(self)} of {self.total} {what} were read, so this answer is incomplete."


class DTClient:
    def __init__(self, settings: Settings, transport: httpx.AsyncBaseTransport | None = None):
        self.settings = settings
        self._http = httpx.AsyncClient(
            base_url=settings.api_base,
            headers={"X-Api-Key": settings.api_key, "Accept": "application/json", "User-Agent": USER_AGENT},
            timeout=settings.timeout,
            verify=settings.verify_tls,
            transport=transport,
        )
        self._version: str | None = None

    async def aclose(self) -> None:
        await self._http.aclose()

    # ---------------------------------------------------------------- core

    async def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json: Any = None,
        needs: str = "VIEW_PORTFOLIO",
    ) -> httpx.Response:
        params = {k: _q(v) for k, v in (params or {}).items() if v is not None}
        attempts = 3 if method == "GET" else 1
        for attempt in range(attempts):
            try:
                resp = await self._http.request(method, path, params=params, json=json)
            except httpx.ConnectError:
                if attempt + 1 < attempts:
                    await asyncio.sleep(0.5 * 2**attempt)
                    continue
                raise ToolError(
                    f"Could not connect to Dependency-Track at {self.settings.url}. "
                    "Check DT_URL and that the API server is running."
                ) from None
            except httpx.TimeoutException:
                raise ToolError(
                    f"Dependency-Track did not answer within {self.settings.timeout:g}s ({method} {path}). "
                    "The instance may be busy; try again or raise DT_TIMEOUT."
                ) from None
            except httpx.HTTPError as exc:
                raise ToolError(f"Request to Dependency-Track failed: {exc.__class__.__name__}.") from None
            if resp.status_code in _RETRY_STATUSES and attempt + 1 < attempts:
                await asyncio.sleep(0.5 * 2**attempt)
                continue
            break
        self._raise_for_status(resp, method, path, needs)
        return resp

    def _raise_for_status(self, resp: httpx.Response, method: str, path: str, needs: str) -> None:
        code = resp.status_code
        if code < 400:
            return
        if code == 401:
            raise ToolError(
                "Dependency-Track rejected the API key (HTTP 401). Check DT_API_KEY; keys are managed "
                "under Administration > Access Management > Teams."
            )
        if code == 403:
            raise ToolError(
                f"The API key's team is not allowed to do this (HTTP 403 on {method} {path}). "
                f"Grant the team the {needs} permission in Dependency-Track."
            )
        if code == 404:
            raise NotFound(_body_snippet(resp) or f"Not found: {path}")
        if code == 400:
            raise ToolError(f"Dependency-Track refused the request (HTTP 400): {_body_snippet(resp)}")
        raise ToolError(f"Dependency-Track returned HTTP {code} for {method} {path}: {_body_snippet(resp)}")

    @staticmethod
    def _json(resp: httpx.Response) -> Any:
        if not resp.content:
            return None
        try:
            return resp.json()
        except ValueError:
            if "html" in resp.headers.get("content-type", ""):
                raise ToolError(
                    "Got an HTML page instead of JSON. DT_URL probably points at the Dependency-Track "
                    "frontend; set it to the API server URL (port 8081 in the default Docker setup)."
                ) from None
            raise ToolError("Dependency-Track sent a response that is not valid JSON.") from None

    async def get(self, path: str, params: dict[str, Any] | None = None, *, needs: str = "VIEW_PORTFOLIO") -> Any:
        return self._json(await self._request("GET", path, params=params, needs=needs))

    async def put(self, path: str, body: Any, *, needs: str) -> Any:
        return self._json(await self._request("PUT", path, json=body, needs=needs))

    async def get_all(
        self,
        path: str,
        params: dict[str, Any] | None = None,
        *,
        max_items: int = 5000,
        needs: str = "VIEW_PORTFOLIO",
    ) -> Listing:
        """Follow pageNumber/pageSize paging (X-Total-Count) up to ``max_items``."""
        items: list[Any] = []
        page, total = 1, None
        while len(items) < max_items:
            resp = await self._request(
                "GET", path, params={**(params or {}), "pageNumber": page, "pageSize": PAGE_SIZE}, needs=needs
            )
            batch = self._json(resp) or []
            if not isinstance(batch, list):
                raise ToolError(f"Expected a list from {path}, got {type(batch).__name__}.")
            items.extend(batch)
            total = _int(resp.headers.get("X-Total-Count"))
            if not batch or len(batch) < PAGE_SIZE or (total is not None and len(items) >= total):
                break
            page += 1
        return Listing(items[:max_items], total=max(total or 0, len(items)))

    async def version(self) -> str:
        if self._version is None:
            try:
                data = await self.get("/version")
                self._version = str((data or {}).get("version") or "unknown")
            except ToolError:
                self._version = "unknown"
        return self._version


def _q(value: Any) -> Any:
    if isinstance(value, bool):
        return "true" if value else "false"
    return value


def _int(value: str | None) -> int | None:
    try:
        return int(value) if value is not None else None
    except ValueError:
        return None


def _body_snippet(resp: httpx.Response, limit: int = 300) -> str:
    text = resp.text.strip()
    if "<html" in text[:200].lower():
        return f"HTTP {resp.status_code}"
    return text[:limit]
