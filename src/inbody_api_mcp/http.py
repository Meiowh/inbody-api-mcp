"""Authenticated Streamable HTTP transport for hosted deployments."""

from __future__ import annotations

import hashlib
import hmac
import os
from typing import Final

from mcp.server.transport_security import TransportSecuritySettings
from starlette.datastructures import Headers
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.types import ASGIApp, Receive, Scope, Send

from .server import mcp

HEALTH_PATH: Final = "/healthz"
MCP_PATH: Final = "/mcp"
_UNAUTHORIZED_BODY: Final = b'{"error":"unauthorized"}'
_health_registered = False


def require_auth_token() -> str:
    """Return MCP_AUTH_TOKEN or refuse to start HTTP mode."""
    token = os.environ.get("MCP_AUTH_TOKEN", "").strip()
    if not token:
        raise SystemExit("MCP_AUTH_TOKEN must be set in HTTP mode")
    return token


def listen_port() -> int:
    """Return Railway's PORT, defaulting to 8080."""
    raw = os.environ.get("PORT", "8080").strip() or "8080"
    try:
        port = int(raw)
    except ValueError:
        raise SystemExit("PORT must be an integer") from None
    if not 1 <= port <= 65535:
        raise SystemExit("PORT must be between 1 and 65535")
    return port


def tokens_match(provided: str, expected: str) -> bool:
    """Compare secrets in constant time, including when lengths differ."""
    provided_digest = hashlib.sha256(provided.encode("utf-8")).digest()
    expected_digest = hashlib.sha256(expected.encode("utf-8")).digest()
    return hmac.compare_digest(provided_digest, expected_digest)


def bearer_token(header: str | None) -> str | None:
    """Extract a Bearer credential from an Authorization header."""
    if not header:
        return None
    scheme, separator, remainder = header.partition(" ")
    if not separator or scheme.lower() != "bearer" or not remainder:
        return None
    return remainder


def _register_health_route() -> None:
    global _health_registered
    if _health_registered:
        return

    @mcp.custom_route(HEALTH_PATH, methods=["GET", "HEAD"])
    async def healthz(_request: Request) -> Response:
        return JSONResponse({"status": "ok"})

    _health_registered = True


class BearerAuthApp:
    """Reject every HTTP request except GET/HEAD /healthz without a valid token."""

    def __init__(self, app: ASGIApp, expected_token: str) -> None:
        self.app = app
        self._expected = expected_token

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        if _is_open_health_check(scope):
            await self.app(scope, receive, send)
            return
        provided = bearer_token(Headers(scope=scope).get("authorization"))
        if provided is None or not tokens_match(provided, self._expected):
            await _send_unauthorized(send)
            return
        await self.app(scope, receive, send)


def _is_open_health_check(scope: Scope) -> bool:
    return scope.get("path") == HEALTH_PATH and scope.get("method") in {"GET", "HEAD"}


async def _send_unauthorized(send: Send) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": 401,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(_UNAUTHORIZED_BODY)).encode()),
                (b"www-authenticate", b"Bearer"),
                (b"cache-control", b"no-store"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": _UNAUTHORIZED_BODY})


def create_http_app(token: str | None = None) -> BearerAuthApp:
    """Build the authenticated Streamable HTTP app. HTTP mode fails closed."""
    expected = require_auth_token() if token is None else token.strip()
    if not expected:
        raise SystemExit("MCP_AUTH_TOKEN must be set in HTTP mode")
    _register_health_route()
    inner = mcp.streamable_http_app(
        streamable_http_path=MCP_PATH,
        host="0.0.0.0",
        # Public hosts vary (Railway domains, custom domains). Bearer auth is
        # the access control; Host allowlisting would reject those names.
        transport_security=TransportSecuritySettings(
            enable_dns_rebinding_protection=False
        ),
    )
    return BearerAuthApp(inner, expected)


def run_http() -> None:
    """Serve authenticated Streamable HTTP on 0.0.0.0:$PORT."""
    import uvicorn

    token = require_auth_token()
    uvicorn.run(
        create_http_app(token),
        host="0.0.0.0",
        port=listen_port(),
        proxy_headers=True,
        forwarded_allow_ips="*",
        log_level="info",
    )
