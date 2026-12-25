#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Mikko Parkkola
# SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0
"""How each gateway in the race is started, and every setting that is not its default.

The rules for a contender, the same for all of them:

- its newest finished release, by exact tag;
- started in a container on the host network, one gateway at a time;
- one backend: the race's tool server, over Streamable HTTP. Docker MCP Gateway takes a plain HTTP backend for no one,
  so it starts the tool server itself, over standard input and output; `--stdio` races mcp-gateway the same way;
- login off, or its simplest static token where it cannot be switched off;
- its own content checks as shipped, never switched off;
- a call-rate limit that would stop the race is raised, and named in `settings`;
- logging as shipped.

Its makers can correct `settings` and the start here; that is what the file is for.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

TOOL_URL = "http://127.0.0.1:29001/mcp"
# mcp-gateway's own published image; the raced binary replaces the one inside.
BASE_IMAGE = "ghcr.io/mikkoparkkola/mcp-gateway:latest"
# The tool server in an image, for a gateway that starts its servers as containers.
TOOL_IMAGE = "gateway-race-tool:local"


@dataclass
class Route:
    """One way to reach the tool through a gateway."""

    path: str
    name_format: str = "{}"
    via_invoke: str | None = None
    headers: list[str] = field(default_factory=list)


@dataclass
class Contender:
    """One gateway: its container, its settings, and its routes."""

    name: str
    version: str
    licence: str
    port: int
    settings: str
    routes: dict[str, Route]
    start: Callable[["Contender", Path], list[list[str]]]
    after: Callable[["Contender"], None] = lambda contender: None


def call(method: str, url: str, body: object = None, headers: dict | None = None) -> object:
    """One JSON request to a gateway's own management API."""
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(url, data=data, method=method)
    request.add_header("Content-Type", "application/json")
    for key, value in (headers or {}).items():
        request.add_header(key, value)
    try:
        with urllib.request.urlopen(request, timeout=20) as answer:
            text = answer.read().decode()
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"{method} {url}: {error.code} {error.read()[:400]!r}") from error
    return json.loads(text) if text.strip().startswith(("{", "[")) else text


def patiently(step: Callable[[], object], seconds: float = 180) -> object:
    """Repeats a set-up step until the gateway is ready for it."""
    deadline = time.monotonic() + seconds
    while True:
        try:
            return step()
        except (OSError, RuntimeError) as problem:
            if time.monotonic() > deadline:
                raise RuntimeError(f"not ready after {seconds} s: {problem}") from problem
            time.sleep(1)


def _write(folder: Path, name: str, content: object) -> Path:
    path = folder / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content if isinstance(content, str) else json.dumps(content, indent=2))
    path.chmod(0o666)
    path.parent.chmod(0o777)
    return path


def limits_by_rate_alone(version: str) -> bool:
    """From 4.0.0-beta.4 no call-rate limit applies unless one is set, and the switch older builds need is refused."""
    old = ("3.", "4.0.0-alpha", "4.0.0-beta.1", "4.0.0-beta.2", "4.0.0-beta.3")
    return not version.startswith(old)


def mcp_gateway(name: str, binary: str, port: int, version: str, stdio_tool: str | None = None) -> Contender:
    """mcp-gateway from a binary on this machine. JSON is YAML, so the config is written as JSON."""

    backends = {"race": {"http_url": TOOL_URL, "streamable_http": True, "description": "The race tool server"}}
    routes = {"search-and-call": Route("/mcp", via_invoke="race"), "direct": Route("/mcp/race")}
    mount = []
    if stdio_tool:
        backends["local"] = {"command": "/gateway-race tool --stdio yes", "description": "The same, over stdio"}
        routes["direct, tool over stdio"] = Route("/mcp/local")
        mount = ["-v", f"{Path(stdio_tool).resolve()}:/gateway-race:ro"]

    def start(me: Contender, folder: Path) -> list[list[str]]:
        config = _write(folder, "gateway.yaml", {
            "server": {"host": "127.0.0.1", "port": me.port},
            "auth": {"enabled": False},
            "backends": backends,
            **({} if limits_by_rate_alone(version) else {"failsafe": {"rate_limit": {"enabled": False}}}),
        })
        config.chmod(0o600)
        return [[*mount, "-v", f"{Path(binary).resolve()}:/mcp-gateway:ro", "-v", f"{config}:/gateway.yaml:ro",
                 "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/tmp", "--entrypoint", "/mcp-gateway",
                 BASE_IMAGE, "--config", "/gateway.yaml"]]

    return Contender(
        name, version, "PolyForm Noncommercial 1.0.0", port,
        "Login off. No call-rate limit, as is the default from 4.0.0-beta.4. Firewall request and response scans, credential redaction, "
        "injection patterns, tool policy, input sanitising, SSRF guard and answer cache are on.",
        routes, start,
    )


def agentgateway() -> Contender:
    """https://agentgateway.dev"""

    def start(me: Contender, folder: Path) -> list[list[str]]:
        config = _write(folder, "config.yaml", {
            "config": {"adminAddr": "127.0.0.1:29110", "statsAddr": "127.0.0.1:29111",
                       "readinessAddr": "127.0.0.1:29112"},
            "binds": [{"port": me.port, "listeners": [{"routes": [{"backends": [
                {"mcp": {"targets": [{"name": "race", "mcp": {"host": TOOL_URL}}]}}]}]}]}],
        })
        return [["-e", "IPV6_ENABLED=false", "-v", f"{config}:/config.yaml:ro",
                 f"ghcr.io/agentgateway/agentgateway:{me.version}", "-f", "/config.yaml"]]

    return Contender(
        "agentgateway", "v1.8.1", "Apache-2.0", 29102,
        "Defaults (stateful sessions, one log line a request). IPv6 off so it starts on hosts without it.",
        {"direct": Route("/mcp")}, start,
    )


def mcp_proxy() -> Contender:
    """https://github.com/tbxark/mcp-proxy"""

    def start(me: Contender, folder: Path) -> list[list[str]]:
        config = _write(folder, "config.json", {
            "mcpProxy": {"baseURL": f"http://127.0.0.1:{me.port}", "addr": f"127.0.0.1:{me.port}",
                         "name": "race", "version": "1.0.0", "type": "streamable-http"},
            "mcpServers": {"race": {"url": TOOL_URL, "transportType": "streamable-http"}},
        })
        return [["-v", f"{config}:/config/config.json:ro", f"ghcr.io/tbxark/mcp-proxy:{me.version}"]]

    return Contender("mcp-proxy (TBXark)", "latest", "MIT", 29103, "Defaults.",
                     {"direct": Route("/race/mcp")}, start)


def docker_mcp_gateway() -> Contender:
    """https://github.com/docker/mcp-gateway"""

    def start(me: Contender, folder: Path) -> list[list[str]]:
        _write(folder, "mcp/catalogs/race.yaml", {
            "version": 3, "name": "race", "displayName": "race",
            "registry": {"race": {"title": "race", "description": "The race tool server", "type": "server",
                                  "image": TOOL_IMAGE}}})
        return [["-v", "/var/run/docker.sock:/var/run/docker.sock", "-e", "MCP_GATEWAY_AUTH_TOKEN=race",
                 "-v", f"{folder / 'mcp'}:/root/.docker/mcp", f"docker/mcp-gateway:{me.version}",
                 "--transport", "streaming", "--port", str(me.port), "--catalog", "race.yaml",
                 "--servers", "race", "--long-lived"]]

    return Contender(
        "Docker MCP Gateway", "v0.44.3", "MIT", 29104,
        "Secret blocking and call logging on, as shipped. A static token, which it checks on every call. "
        "`--long-lived`: one tool container kept, instead of a new one for every call.",
        {"direct, tool over stdio": Route("/mcp", headers=["Authorization: Bearer race"])}, start,
    )


def mcpjungle() -> Contender:
    """https://github.com/mcpjungle/MCPJungle"""

    def start(me: Contender, _folder: Path) -> list[list[str]]:
        return [[f"ghcr.io/mcpjungle/mcpjungle:{me.version}", "start", "--port", str(me.port)]]

    def after(me: Contender) -> None:
        body = {"name": "race", "transport": "streamable_http", "description": "race", "url": TOOL_URL}
        patiently(lambda: call("POST", f"http://127.0.0.1:{me.port}/api/v0/servers", body))

    return Contender("MCPJungle", "0.4.7", "MPL-2.0", 29105, "Defaults (development mode, SQLite).",
                     {"direct": Route("/mcp", "race__{}")}, start, after)


def one_mcp() -> Contender:
    """https://github.com/1mcp-app/agent"""

    def start(me: Contender, folder: Path) -> list[list[str]]:
        _write(folder, "conf/mcp.json", {"mcpServers": {"race": {"type": "streamableHttp", "url": TOOL_URL}}})
        return [["-v", f"{folder / 'conf'}:/conf", f"ghcr.io/1mcp-app/agent:{me.version}", "node", "index.js",
                 "--config", "/conf/mcp.json", "--host", "127.0.0.1", "--port", str(me.port)]]

    return Contender("1MCP", "v0.42.0", "Apache-2.0", 29106, "Defaults.",
                     {"direct": Route("/mcp", "race_1mcp_{}")}, start)


def bifrost() -> Contender:
    """https://github.com/maximhq/bifrost"""

    def start(me: Contender, folder: Path) -> list[list[str]]:
        _write(folder, "data/config.json", {
            "$schema": "https://www.getbifrost.ai/schema",
            "config_store": {"enabled": True, "type": "sqlite", "config": {"path": "/app/data/config.db"}},
            "mcp": {"client_configs": [{"name": "race", "connection_type": "http",
                                        "connection_string": TOOL_URL, "tools_to_execute": ["*"]}]}})
        return [["-e", f"APP_PORT={me.port}", "-e", "APP_HOST=127.0.0.1", "-v", f"{folder / 'data'}:/app/data",
                 f"maximhq/bifrost:{me.version}"]]

    return Contender("Bifrost", "v2.9.2", "Apache-2.0", 29107, "Defaults, SQLite store.",
                     {"direct": Route("/mcp", "race-{}")}, start)


def mcphub() -> Contender:
    """https://github.com/samanhappy/mcphub"""

    def start(me: Contender, folder: Path) -> list[list[str]]:
        config = _write(folder, "mcp_settings.json", {
            "mcpServers": {"race": {"type": "streamable-http", "url": TOOL_URL}}, "users": [],
            "systemConfig": {"routing": {"enableGlobalRoute": True, "enableBearerAuth": False},
                             "network": {"allowedCidrs": ["127.0.0.1/32"]}}})
        return [["-e", f"PORT={me.port}", "-e", "MCP_RATE_LIMIT_MAX=100000000", "-v", f"{config}:/app/mcp_settings.json",
                 f"samanhappy/mcphub:{me.version}"]]

    return Contender("MCPHub", "1.4.1", "Apache-2.0", 29108,
                     "Login off. Its limit of 480 calls a minute raised; the local address allowed as a backend.",
                     {"direct": Route("/mcp", "race-{}")}, start)


def _token(secret: str) -> str:
    def part(value: object) -> bytes:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=")

    claims = {"sub": "admin@example.com", "iss": "mcpgateway", "aud": "mcpgateway-api", "jti": "race",
              "iat": int(time.time()), "exp": int(time.time()) + 86_400, "is_admin": True, "teams": None,
              "user": {"email": "admin@example.com", "is_admin": True, "auth_provider": "local"}}
    text = part({"alg": "HS256", "typ": "JWT"}) + b"." + part(claims)
    mark = hmac.new(secret.encode(), text, hashlib.sha256).digest()
    return (text + b"." + base64.urlsafe_b64encode(mark).rstrip(b"=")).decode()


def context_forge() -> Contender:
    """https://github.com/IBM/mcp-context-forge"""
    secret = "race-only-secret-that-is-long-enough-for-hs256"
    bearer = {"Authorization": f"Bearer {_token(secret)}"}

    def start(me: Contender, _folder: Path) -> list[list[str]]:
        settings = {
            "HOST": "127.0.0.1", "PORT": str(me.port), "JWT_SECRET_KEY": secret,
            "AUTH_ENCRYPTION_SECRET": secret, "MCPGATEWAY_ADMIN_API_ENABLED": "true",
            "PLATFORM_ADMIN_EMAIL": "admin@example.com", "SSRF_ALLOW_LOCALHOST": "true",
            "SSRF_ALLOW_PRIVATE_NETWORKS": "true", "DATABASE_URL": "sqlite:////tmp/mcp.db",
        }
        flags = [part for key, value in settings.items() for part in ("-e", f"{key}={value}")]
        return [[*flags, f"ghcr.io/ibm/mcp-context-forge:{me.version}"]]

    def after(me: Contender) -> None:
        site = f"http://127.0.0.1:{me.port}"
        patiently(lambda: call("GET", f"{site}/health"), 180)
        body = {"name": "race", "url": TOOL_URL, "transport": "STREAMABLEHTTP"}
        call("POST", f"{site}/gateways", body, bearer)
        tools = patiently(lambda: call("GET", f"{site}/tools", None, bearer))
        listed = tools if isinstance(tools, list) else tools.get("tools", [])
        server = {"server": {"name": "race", "description": "race",
                             "associated_tools": [tool["id"] for tool in listed]}}
        made = call("POST", f"{site}/servers", server, bearer)
        me.routes["direct"].path = f"/servers/{made['id']}/mcp"

    return Contender(
        "ContextForge", "v1.0.0-RC-3", "Apache-2.0", 29109,
        "A signed token, which it checks on every call. SQLite. Local addresses allowed as a backend.",
        {"direct": Route("/mcp", "race-{}", headers=[f"Authorization: {bearer['Authorization']}"])},
        start, after,
    )


OTHERS = {
    "agentgateway": agentgateway,
    "contextforge": context_forge,
    "docker": docker_mcp_gateway,
    "bifrost": bifrost,
    "mcp-proxy": mcp_proxy,
    "mcpjungle": mcpjungle,
    "mcphub": mcphub,
    "1mcp": one_mcp,
}
