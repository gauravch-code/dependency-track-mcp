"""Configuration, read from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass

from fastmcp.exceptions import ToolError

_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


def _parse_bool(name: str, raw: str | None, default: bool) -> bool:
    value = (raw or "").strip().lower()
    if not value:  # a blank setting must never switch TLS verification off
        return default
    if value in _TRUE:
        return True
    if value in _FALSE:
        return False
    raise ToolError(f"{name} must be true or false, got {raw!r}.")


def _parse_path(raw: str | None) -> str | None:
    value = (raw or "").strip().strip('"')
    return None if not value or value.startswith("${") else value  # clients may pass an unfilled placeholder as is


@dataclass(frozen=True)
class Settings:
    url: str
    api_key: str
    verify_tls: bool = True
    timeout: float = 30.0
    read_only: bool = False
    osv_alias_lookup: bool = True
    require_approval: bool = True
    code_path: str | None = None

    @property
    def api_base(self) -> str:
        return f"{self.url}/api"

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> Settings:
        env = dict(os.environ if env is None else env)
        url = (env.get("DT_URL") or "").strip().rstrip("/")
        api_key = (env.get("DT_API_KEY") or "").strip()
        if not url:
            raise ToolError(
                "DT_URL is not set. Add it to the 'env' block of this server in your MCP "
                "client config, e.g. \"DT_URL\": \"http://localhost:8081\" (the API server, not the frontend)."
            )
        if not url.startswith(("http://", "https://")):
            raise ToolError(f"DT_URL must start with http:// or https://, got {url!r}.")
        if url.endswith("/api"):
            url = url[: -len("/api")]
        if not api_key:
            raise ToolError(
                "DT_API_KEY is not set. Create a key in Dependency-Track under Administration > "
                "Access Management > Teams, then add it to the 'env' block of this server."
            )
        raw_timeout = (env.get("DT_TIMEOUT") or "").strip() or "30"
        try:
            timeout = float(raw_timeout)
        except ValueError:
            raise ToolError(f"DT_TIMEOUT must be a number of seconds, got {raw_timeout!r}.") from None
        if not 1 <= timeout <= 300:
            raise ToolError("DT_TIMEOUT must be between 1 and 300 seconds.")
        return cls(
            url=url,
            api_key=api_key,
            verify_tls=_parse_bool("DT_VERIFY_TLS", env.get("DT_VERIFY_TLS"), True),
            timeout=timeout,
            read_only=_parse_bool("DT_READ_ONLY", env.get("DT_READ_ONLY"), False),
            osv_alias_lookup=_parse_bool("DT_OSV_ALIAS_LOOKUP", env.get("DT_OSV_ALIAS_LOOKUP"), True),
            require_approval=_parse_bool("DT_REQUIRE_APPROVAL", env.get("DT_REQUIRE_APPROVAL"), True),
            code_path=_parse_path(env.get("DT_CODE_PATH")),
        )


def read_only_from_env() -> bool:
    """Read-only mode is decided at startup, before any tool call, so it can't depend on DT_URL."""
    try:
        return _parse_bool("DT_READ_ONLY", os.environ.get("DT_READ_ONLY"), False)
    except ToolError:
        return True  # fail safe: an unparseable value never enables writes
