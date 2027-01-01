"""Offline Streamable HTTP auth checks. No real InBody calls."""

import json
import os
import socket
import subprocess
import sys
import time
import unittest
import unittest.mock
from importlib.metadata import version

import httpx

from inbody_api_mcp.http import bearer_token, listen_port, tokens_match

AUTH_TOKEN = "test-mcp-auth-token"
INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-11-25",
        "capabilities": {},
        "clientInfo": {"name": "offline-http-auth", "version": "1"},
    },
}


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def _http_env(**overrides: str) -> dict[str, str]:
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": os.environ.get("HOME", ""),
        "PYTHON_DOTENV_DISABLED": "1",
        "INBODY_LOGIN_ID": "",
        "INBODY_LOGIN_PW": "",
        "INBODY_COUNTRY_CODE": "US",
        "MCP_AUTH_TOKEN": AUTH_TOKEN,
    }
    env.update(overrides)
    return env


def _parse_mcp_response(response: httpx.Response, call_id: int) -> dict:
    if response.headers["content-type"].startswith("text/event-stream"):
        for line in response.iter_lines():
            if line.startswith("data:"):
                message = json.loads(line.removeprefix("data:"))
                if message.get("id") == call_id:
                    return message
        raise AssertionError("No JSON-RPC response in event stream")
    return response.json()


class TokenHelperTests(unittest.TestCase):
    def test_tokens_match_is_exact(self):
        self.assertTrue(tokens_match("same-token", "same-token"))
        self.assertFalse(tokens_match("same-token", "other-token"))
        self.assertFalse(tokens_match("short", "much-longer-token"))

    def test_bearer_token_requires_bearer_scheme(self):
        self.assertEqual(bearer_token("Bearer abc"), "abc")
        self.assertEqual(bearer_token("bearer abc"), "abc")
        self.assertIsNone(bearer_token(None))
        self.assertIsNone(bearer_token("Basic abc"))
        self.assertIsNone(bearer_token("Bearer"))
        self.assertIsNone(bearer_token("Bearer "))

    def test_listen_port_defaults_and_rejects_invalid_values(self):
        with unittest.mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(listen_port(), 8080)
        with unittest.mock.patch.dict(os.environ, {"PORT": "9090"}):
            self.assertEqual(listen_port(), 9090)
        with (
            unittest.mock.patch.dict(os.environ, {"PORT": "nope"}),
            self.assertRaises(SystemExit),
        ):
            listen_port()


class HttpStartupTests(unittest.TestCase):
    def test_http_mode_refuses_to_start_without_token(self):
        env = _http_env()
        env.pop("MCP_AUTH_TOKEN")
        result = subprocess.run(
            [sys.executable, "-m", "inbody_api_mcp.server", "--http"],
            check=False,
            env=env,
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("MCP_AUTH_TOKEN", result.stderr)
        self.assertNotIn(AUTH_TOKEN, result.stderr)
        self.assertNotIn(AUTH_TOKEN, result.stdout)

    def test_http_mode_refuses_blank_token(self):
        result = subprocess.run(
            [sys.executable, "-m", "inbody_api_mcp.server", "--http"],
            check=False,
            env=_http_env(MCP_AUTH_TOKEN="   "),
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("MCP_AUTH_TOKEN", result.stderr)


class HttpAuthServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.port = _free_port()
        cls.process = subprocess.Popen(
            [sys.executable, "-m", "inbody_api_mcp.server", "--http"],
            env=_http_env(PORT=str(cls.port)),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        cls.base_url = f"http://127.0.0.1:{cls.port}"
        deadline = time.time() + 15
        while time.time() < deadline:
            if cls.process.poll() is not None:
                stderr = cls.process.stderr.read() if cls.process.stderr else ""
                raise AssertionError(f"HTTP server exited early: {stderr}")
            try:
                response = httpx.get(f"{cls.base_url}/healthz", timeout=0.5)
            except httpx.HTTPError:
                time.sleep(0.1)
                continue
            if response.status_code == 200:
                return
            time.sleep(0.1)
        cls.process.kill()
        raise TimeoutError("HTTP server did not become ready")

    @classmethod
    def tearDownClass(cls):
        cls.process.terminate()
        try:
            cls.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            cls.process.kill()
            cls.process.wait(timeout=5)

    def test_healthz_is_open_and_does_not_leak_data(self):
        response = httpx.get(f"{self.base_url}/healthz", timeout=5)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok"})
        body = response.text.lower()
        for leaked in (AUTH_TOKEN, "inbody_login", "password", "scan"):
            self.assertNotIn(leaked, body)

    def test_mcp_requires_bearer_token(self):
        headers = {"Accept": "application/json, text/event-stream"}
        missing = httpx.post(
            f"{self.base_url}/mcp", json=INITIALIZE, headers=headers, timeout=5
        )
        wrong = httpx.post(
            f"{self.base_url}/mcp",
            json=INITIALIZE,
            headers={**headers, "Authorization": "Bearer wrong-token"},
            timeout=5,
        )
        basic = httpx.post(
            f"{self.base_url}/mcp",
            json=INITIALIZE,
            headers={**headers, "Authorization": f"Basic {AUTH_TOKEN}"},
            timeout=5,
        )
        for response in (missing, wrong, basic):
            self.assertEqual(response.status_code, 401)
            self.assertEqual(response.json(), {"error": "unauthorized"})
            self.assertEqual(response.headers.get("www-authenticate"), "Bearer")
            self.assertNotIn(AUTH_TOKEN, response.text)

    def test_other_paths_require_auth(self):
        response = httpx.get(f"{self.base_url}/", timeout=5)
        self.assertEqual(response.status_code, 401)

    def test_initialize_succeeds_with_bearer_token(self):
        headers = {
            "Accept": "application/json, text/event-stream",
            "Authorization": f"Bearer {AUTH_TOKEN}",
        }
        with httpx.Client(
            base_url=self.base_url, timeout=10, headers=headers
        ) as client:
            response = client.post("/mcp", json=INITIALIZE)
            self.assertEqual(response.status_code, 200)
            message = _parse_mcp_response(response, 1)
            self.assertEqual(message["id"], 1)
            self.assertNotIn("error", message)
            result = message["result"]
            self.assertEqual(result["protocolVersion"], "2025-11-25")
            self.assertEqual(result["serverInfo"]["name"], "inbody")
            self.assertEqual(result["serverInfo"]["version"], version("inbody-api-mcp"))
