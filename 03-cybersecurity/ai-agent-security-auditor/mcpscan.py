"""Discovery and normalization of Model Context Protocol server definitions.

MCP is how agents reach tools, and the protocol specification defines no
normative security requirements, so the configuration file is the control
surface. Clients each use their own shape and location, so this module
normalizes them into one record per server before anything is judged.

Nothing here executes a server or contacts one. Discovery reads configuration
only, which is the whole point: an auditor that launches the thing it is
auditing is not an auditor.
"""
from __future__ import annotations

import fnmatch
import json
import re
from pathlib import Path

# Filenames used by current MCP clients, plus the generic project-level form.
WELL_KNOWN = (
    "claude_desktop_config.json",
    ".mcp.json",
    "mcp.json",
    "mcp_servers.json",
    "servers.json",
)
NESTED_PATHS = (".cursor/mcp.json", ".vscode/mcp.json", ".codex/mcp.json")
SERVER_KEYS = ("mcpServers", "servers", "mcp_servers")
SHELL_BINARIES = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe",
                  "powershell", "powershell.exe", "pwsh"}
PACKAGE_RUNNERS = {"npx", "uvx", "pipx", "bunx", "pnpx", "dlx"}
MAX_FILE_BYTES = 2 * 1024 * 1024
URL = re.compile(r"^(?P<scheme>[a-z][a-z0-9+.-]*)://(?P<rest>.+)$", re.I)


class McpScanError(ValueError):
    """Raised when a configuration file cannot be read or understood."""


def discover(paths, recurse=True, exclude=()):
    """Return configuration files to audit from files, directories or globs.

    `exclude` holds fnmatch patterns matched against the discovered path. It
    exists so this auditor can be run over a repository that also contains
    deliberately insecure fixtures — including its own — without reporting the
    test data as findings. Excluding by explicit pattern keeps that decision
    visible, rather than hard-coding a directory name into the scanner.
    """
    found, errors = [], []
    for item in paths:
        path = Path(item)
        if path.is_file():
            found.append(path)
            continue
        if not path.is_dir():
            errors.append({"path": str(path), "error": "not found"})
            continue
        for name in WELL_KNOWN:
            candidates = path.rglob(name) if recurse else path.glob(name)
            for candidate in candidates:
                if any(part in {".git", "node_modules", "__pycache__"}
                       for part in candidate.parts):
                    continue
                found.append(candidate)
        for nested in NESTED_PATHS:
            candidate = path / nested
            if candidate.is_file():
                found.append(candidate)
    unique = sorted({str(path): path for path in found}.values(),
                    key=lambda p: str(p))
    if exclude:
        kept = []
        for path in unique:
            text = str(path)
            if any(fnmatch.fnmatch(text, pattern) for pattern in exclude):
                errors.append({"path": text, "error": "excluded by pattern"})
                continue
            kept.append(path)
        unique = kept
    return unique, errors


def _split_url(url):
    match = URL.match(str(url).strip())
    if not match:
        return "", str(url)
    return match.group("scheme").lower(), match.group("rest")


def normalize_server(name, definition, config_path):
    """Normalize one server definition into the audited record shape."""
    if not isinstance(definition, dict):
        raise McpScanError(f"{config_path}: server {name} is not an object")
    command = str(definition.get("command", "") or "")
    args = definition.get("args", []) or []
    if not isinstance(args, list):
        raise McpScanError(f"{config_path}: server {name} args must be a list")
    args = [str(argument) for argument in args]
    env = definition.get("env", {}) or {}
    if not isinstance(env, dict):
        raise McpScanError(f"{config_path}: server {name} env must be an object")
    headers = definition.get("headers", {}) or {}
    if not isinstance(headers, dict):
        raise McpScanError(f"{config_path}: server {name} headers must be an "
                           f"object")
    url = str(definition.get("url", "") or "")
    scheme, _ = _split_url(url) if url else ("", "")
    transport = str(definition.get("type",
                                   definition.get("transport",
                                                  "stdio" if command
                                                  else "http"))).lower()
    binary = Path(command).name.lower() if command else ""
    runner = binary if binary in PACKAGE_RUNNERS else ""
    package = ""
    if runner:
        for argument in args:
            if argument.startswith("-"):
                continue
            package = argument
            break
    return {
        "name": str(name),
        "config_path": str(config_path),
        "transport": transport,
        "command": command,
        "binary": binary,
        "args": args,
        "env": {str(k): str(v) for k, v in env.items()},
        "headers": {str(k): str(v) for k, v in headers.items()},
        "url": url,
        "url_scheme": scheme,
        "cwd": str(definition.get("cwd", "") or ""),
        "runner": runner,
        "package": package,
        "is_remote": bool(url),
        "is_shell": binary in SHELL_BINARIES,
        "raw": definition,
    }


def load_config(path):
    """Load one configuration file and return its normalized servers."""
    path = Path(path)
    if not path.exists():
        raise McpScanError(f"{path}: file not found")
    if path.stat().st_size > MAX_FILE_BYTES:
        raise McpScanError(f"{path}: exceeds the {MAX_FILE_BYTES} byte guard")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise McpScanError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(document, dict):
        raise McpScanError(f"{path}: expected a JSON object")
    block = next((document[key] for key in SERVER_KEYS if key in document),
                 None)
    if block is None:
        raise McpScanError(f"{path}: no {' or '.join(SERVER_KEYS)} key")
    if not isinstance(block, dict):
        raise McpScanError(f"{path}: server block must be an object")
    servers = [normalize_server(name, definition, path)
               for name, definition in sorted(block.items())]
    return {"path": str(path), "servers": servers, "document": document}


def load_all(paths, recurse=True, exclude=()):
    """Discover and load every configuration, reporting failures per file."""
    files, errors = discover(paths, recurse, exclude)
    configs, servers = [], []
    for path in files:
        try:
            config = load_config(path)
        except McpScanError as exc:
            errors.append({"path": str(path), "error": str(exc)})
            continue
        configs.append(config)
        servers += config["servers"]
    return servers, configs, errors


def load_manifest(path):
    """Load a tool manifest: the tool descriptions an agent is given.

    Tool descriptions reach the model as instructions, which is what makes
    tool poisoning possible. Auditing them requires the manifest, because a
    configuration file never contains them.
    """
    path = Path(path)
    if not path.exists():
        raise McpScanError(f"{path}: file not found")
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise McpScanError(f"{path}: invalid JSON: {exc}") from exc
    tools = document.get("tools", document) if isinstance(document, dict) \
        else document
    if isinstance(tools, dict):
        tools = [dict(definition, name=name)
                 for name, definition in sorted(tools.items())]
    if not isinstance(tools, list):
        raise McpScanError(f"{path}: expected a tools array or object")
    normalized = []
    for entry in tools:
        if not isinstance(entry, dict):
            raise McpScanError(f"{path}: each tool must be an object")
        normalized.append({
            "server": str(document.get("server", path.stem))
            if isinstance(document, dict) else path.stem,
            "name": str(entry.get("name", "")),
            "description": str(entry.get("description", "")),
            "annotations": entry.get("annotations", {}) or {},
            "input_schema": entry.get("inputSchema",
                                      entry.get("input_schema", {})) or {},
            "manifest_path": str(path),
        })
    return normalized
