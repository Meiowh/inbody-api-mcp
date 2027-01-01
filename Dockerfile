# InBody MCP image serving authenticated Streamable HTTP.
#
#   - MCP streamable-HTTP on 0.0.0.0:$PORT at /mcp
#   - Health endpoint at /healthz (no credentials or account data)
#   - HTTP mode refuses to start unless MCP_AUTH_TOKEN is set
#
# Local MCP clients still launch the stdio entry point (`uvx inbody-api-mcp`).

FROM python:3.14-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_LINK_MODE=copy \
    UV_COMPILE_BYTECODE=1 \
    UV_PROJECT_ENVIRONMENT=/app/.venv \
    PATH=/app/.venv/bin:$PATH \
    PORT=8080

WORKDIR /app

COPY --from=ghcr.io/astral-sh/uv:0.14.0 /uv /usr/local/bin/uv

COPY pyproject.toml uv.lock README.md ./
COPY src ./src
# Install the locked runtime into /app/.venv and fail the build on import errors.
RUN uv sync --locked --no-dev --no-editable --python 3.14 \
    && python -c 'from inbody_api_mcp.server import main'

EXPOSE 8080
CMD ["inbody-api-mcp", "--http"]
