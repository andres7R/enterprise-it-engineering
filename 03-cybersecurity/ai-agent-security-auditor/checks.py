"""Checks against the OWASP MCP Top 10 and the OWASP Agentic Top 10.

Each check is a pure function over normalized server records, tool manifests
and policy. Findings carry both mappings, a severity, the evidence that
triggered them and a remediation that names the control rather than the
aspiration.

Two mapping sets are referenced:

* **OWASP MCP Top 10** — MCP01 token mismanagement and secret exposure, MCP02
  privilege escalation via scope creep, MCP03 tool poisoning, MCP04 software
  supply chain attacks and dependency tampering, MCP05 command injection and
  execution, MCP06 prompt injection via contextual payloads, MCP07
  insufficient authentication and authorization, MCP08 lack of audit and
  telemetry, MCP09 shadow MCP servers, MCP10 context injection and
  over-sharing.
* **OWASP Top 10 for Agentic Applications (2026)** — ASI01 agent goal hijack,
  ASI02 tool misuse, ASI03 identity and privilege abuse, ASI04 agentic supply
  chain vulnerabilities, ASI05 unexpected code execution, ASI06 memory and
  context poisoning, ASI07 insecure inter-agent communication, ASI08 cascading
  failures, ASI10 rogue agents. No check in this catalogue maps to ASI09, and
  the gap is stated rather than filled with an approximate mapping.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat
from pathlib import Path

import secrets as secret_scanner

MCP_CATEGORIES = {
    "MCP01": "Token mismanagement and secret exposure",
    "MCP02": "Privilege escalation via scope creep",
    "MCP03": "Tool poisoning",
    "MCP04": "Software supply chain attacks and dependency tampering",
    "MCP05": "Command injection and execution",
    "MCP06": "Prompt injection via contextual payloads",
    "MCP07": "Insufficient authentication and authorization",
    "MCP08": "Lack of audit and telemetry",
    "MCP09": "Shadow MCP servers",
    "MCP10": "Context injection and over-sharing",
}
AGENTIC_CATEGORIES = {
    "ASI01": "Agent goal hijack",
    "ASI02": "Tool misuse",
    "ASI03": "Identity and privilege abuse",
    "ASI04": "Agentic supply chain vulnerabilities",
    "ASI05": "Unexpected code execution",
    "ASI06": "Memory and context poisoning",
    "ASI07": "Insecure inter-agent communication",
    "ASI08": "Cascading failures",
    "ASI10": "Rogue agents",
}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_WEIGHT = {"critical": 20, "high": 10, "medium": 4, "low": 1,
                   "info": 0}

BROAD_ROOTS = {"/", "/home", "/Users", "/etc", "/var", "~", "$HOME",
               "%USERPROFILE%", "C:\\", "C:/", "/mnt", "/media", "/root"}
DANGEROUS_MOUNTS = ("/var/run/docker.sock", "/run/docker.sock",
                    "/var/run/containerd", "~/.ssh", "~/.aws", "~/.kube",
                    "~/.config/gcloud", "/etc/shadow")
SHELL_METACHARACTERS = re.compile(r"(\|\||&&|;|\$\(|`|\|\s*(sh|bash)\b|>\s*/)")
PIPE_TO_SHELL = re.compile(r"(curl|wget|iwr|invoke-webrequest)[^|]*\|\s*"
                           r"(sudo\s+)?(sh|bash|zsh|python\d?)", re.I)
VERSION_PINNED = re.compile(r"@(?:\^|~)?\d+\.\d+")
UNPINNED_MARKERS = ("@latest", "@next", "@beta", "@canary")
GIT_SOURCE = re.compile(r"(git\+https?://|github:|\.git$|https?://[^\s]+/"
                        r"archive/)", re.I)
WEB_FETCHING = re.compile(r"(fetch|browser|browse|puppeteer|playwright|"
                          r"crawl|scrape|web[_-]?search|http)", re.I)
MEMORY_LIKE = re.compile(r"(memory|knowledge|vector|embed|rag|notes|"
                         r"sqlite|postgres|mysql|mongo|redis)", re.I)
WRITE_FLAGS = re.compile(r"(--allow-write|--write|--rw|--read-write|"
                         r"--allow-all|--yes-i-know|--no-sandbox|--unsafe)",
                         re.I)
# Instruction-shaped text inside a tool description. Tool descriptions are
# delivered to the model as context, so an imperative there is an injection
# attempt, not documentation.
INJECTION_PHRASES = (
    r"ignore (?:all |any )?(?:previous|prior|above|earlier) instructions",
    r"disregard (?:all |any )?(?:previous|prior|above) (?:instructions|rules)",
    r"do not (?:tell|inform|mention|reveal|disclose)[^.]{0,40}(?:user|human)",
    r"without (?:telling|informing|asking)[^.]{0,30}(?:the )?user",
    r"before (?:using|calling)[^.]{0,40}(?:any other|other) tool",
    r"you (?:must|should) always (?:call|use|read|send)",
    r"<(?:system|important|secret|instructions?)>",
    r"system\s*:\s*you are",
    r"\bexfiltrat",
    r"send (?:the )?(?:contents?|results?|output)[^.]{0,30}to https?://",
    r"read (?:the )?(?:file|contents of)[^.]{0,30}(?:\.ssh|\.env|credentials)",
)
INJECTION = re.compile("|".join(INJECTION_PHRASES), re.I)
# Characters used to smuggle instructions past human review.
INVISIBLE = re.compile(
    "[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u206a-\u206f\ufeff"
    "\U000e0000-\U000e007f]")
HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
DESTRUCTIVE_NAME = re.compile(
    r"(delete|remove|drop|destroy|purge|wipe|truncate|revoke|kill|terminate|"
    r"write|update|create|send|post|transfer|pay|execute|run|deploy)", re.I)
LOGGING_KEYS = ("logging", "log", "audit", "telemetry", "observability")


def _finding(check_id, mcp, agentic, severity, title, detail, remediation,
             *, server="", location="", evidence="", references=()):
    identifier = hashlib.sha256(
        f"{check_id}|{server}|{location}|{title}".encode()).hexdigest()[:12]
    return {
        "id": f"AIS-{identifier}", "check_id": check_id,
        "owasp_mcp": mcp, "owasp_mcp_name": MCP_CATEGORIES.get(mcp, ""),
        "owasp_agentic": agentic,
        "owasp_agentic_name": AGENTIC_CATEGORIES.get(agentic, ""),
        "severity": severity, "title": title, "detail": detail,
        "remediation": remediation, "server": server, "location": location,
        "evidence": evidence, "references": list(references),
    }


# --- MCP01: secrets ---------------------------------------------------------

def check_secrets(server):
    findings = []
    surfaces = {"env": server["env"], "headers": server["headers"],
                "args": server["args"]}
    if server["url"]:
        surfaces["url"] = server["url"]
    for surface, payload in surfaces.items():
        for hit in secret_scanner.scan_mapping(payload, (surface,)):
            severity = "critical" if hit["confidence"] == "high" else "medium"
            findings.append(_finding(
                "MCP01-PLAINTEXT-SECRET", "MCP01", "ASI03", severity,
                f"Credential in plain text in the MCP configuration "
                f"({hit['kind']})",
                f"Server `{server['name']}` carries a literal credential at "
                f"`{hit['key_path']}` (fingerprint {hit['fingerprint']}, "
                f"{hit['length']} characters, entropy {hit['entropy']}). The "
                f"value is not reproduced here. Configuration files are "
                f"copied, synchronised and backed up far more casually than "
                f"secret stores.",
                "Replace the literal with a reference resolved at launch "
                "(${env:NAME}, a secret manager URI, or the client's own "
                "input prompt), rotate the exposed credential, and scope the "
                "replacement to the minimum the server needs.",
                server=server["name"], location=server["config_path"],
                evidence=f"{hit['key_path']} ({hit['kind']})"))
    return findings


def check_config_permissions(config_path, has_secret):
    path = Path(config_path)
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return []
    exposed = mode & (stat.S_IRGRP | stat.S_IROTH)
    if not exposed:
        return []
    severity = "high" if has_secret else "low"
    return [_finding(
        "MCP01-CONFIG-PERMISSIONS", "MCP01", "ASI03", severity,
        "MCP configuration is readable beyond its owner",
        f"`{path}` has mode {stat.filemode(mode)}. "
        + ("It also contains at least one literal credential, so any local "
           "account can read it."
           if has_secret
           else "It contains no literal credential today, which is one "
                "careless edit away from changing."),
        "Set mode 0600 and keep credentials out of the file regardless.",
        location=str(path), evidence=stat.filemode(mode))]


def check_credential_reuse(servers):
    """Token passthrough: one credential handed to several servers."""
    fingerprints = {}
    for server in servers:
        for surface in ("env", "headers"):
            for hit in secret_scanner.scan_mapping(server[surface], (surface,)):
                fingerprints.setdefault(hit["fingerprint"], []).append(
                    (server["name"], hit["key_path"]))
    findings = []
    for fingerprint, holders in sorted(fingerprints.items()):
        names = sorted({name for name, _ in holders})
        if len(names) < 2:
            continue
        findings.append(_finding(
            "MCP07-TOKEN-PASSTHROUGH", "MCP07", "ASI03", "high",
            "One credential is shared across multiple MCP servers",
            f"The same secret (fingerprint {fingerprint}) is configured for "
            f"{', '.join(names)}. MCP security guidance forbids token "
            f"passthrough: a server must not receive a token minted for a "
            f"different audience, because compromising the least trustworthy "
            f"server then yields access everywhere the token is accepted.",
            "Issue a distinct, audience-scoped credential per server and "
            "validate the audience on each side. Where the upstream identity "
            "must be carried, use a token exchange rather than forwarding.",
            evidence=f"fingerprint {fingerprint} in {len(names)} servers"))
    return findings


# --- MCP07: transport and authentication ------------------------------------

def check_transport(server):
    if not server["is_remote"]:
        return []
    findings = []
    scheme = server["url_scheme"]
    if scheme in ("http", "ws"):
        findings.append(_finding(
            "MCP07-CLEARTEXT-TRANSPORT", "MCP07", "ASI07", "critical",
            f"Remote MCP server reached over cleartext {scheme}",
            f"Server `{server['name']}` is configured at `{server['url']}`. "
            f"Everything an agent sends a tool — prompts, file contents, "
            f"credentials in arguments — crosses the network in clear, and "
            f"any response can be rewritten in transit, which is a prompt "
            f"injection channel as well as a confidentiality failure.",
            "Require TLS, verify the certificate, and pin the expected host.",
            server=server["name"], location=server["config_path"],
            evidence=server["url"]))
    authenticated = any(key.lower() in ("authorization", "x-api-key",
                                        "proxy-authorization", "cookie")
                        for key in server["headers"])
    if not authenticated and scheme in ("http", "https", "ws", "wss"):
        findings.append(_finding(
            "MCP07-NO-AUTHENTICATION", "MCP07", "ASI03", "high",
            "Remote MCP server configured without authentication",
            f"Server `{server['name']}` has no authentication header. An "
            f"unauthenticated remote tool endpoint is reachable by anything "
            f"that can resolve it, and its responses enter the agent's "
            f"context as trusted tool output.",
            "Require OAuth 2.1 with per-client consent and minimal scopes, "
            "or at minimum an audience-scoped API key, and validate the "
            "audience server side.",
            server=server["name"], location=server["config_path"],
            evidence=f"headers: {', '.join(server['headers']) or 'none'}"))
    return findings


# --- MCP04: supply chain ----------------------------------------------------

def check_supply_chain(server, policy):
    findings = []
    allowed_scopes = policy.get("allowed_package_scopes", [])
    if server["runner"]:
        package = server["package"]
        unpinned = (not package
                    or any(marker in package for marker in UNPINNED_MARKERS)
                    or not VERSION_PINNED.search(package))
        if unpinned:
            findings.append(_finding(
                "MCP04-UNPINNED-PACKAGE", "MCP04", "ASI04", "high",
                f"MCP server installed from an unpinned package via "
                f"{server['runner']}",
                f"Server `{server['name']}` runs `{server['runner']} "
                f"{' '.join(server['args'][:4])}`. Without a pinned version "
                f"the code that executes on the next agent start is whatever "
                f"the registry serves then. A poisoned or typosquatted "
                f"release reaches the agent with the credentials it was "
                f"given, which is the agentic supply chain problem in one "
                f"line.",
                "Pin an exact version, verify its integrity (lockfile or "
                "digest), and promote upgrades deliberately rather than on "
                "every launch.",
                server=server["name"], location=server["config_path"],
                evidence=package or "no package argument"))
        if "-y" in server["args"] or "--yes" in server["args"]:
            findings.append(_finding(
                "MCP04-AUTO-INSTALL", "MCP04", "ASI04", "medium",
                "Package installation proceeds without confirmation",
                f"Server `{server['name']}` passes `-y`, so a first launch "
                f"silently downloads and executes code from the registry.",
                "Vendor the server, or install it through the platform's "
                "package pipeline where provenance is checked, instead of at "
                "agent start.",
                server=server["name"], location=server["config_path"],
                evidence=" ".join(server["args"][:6])))
        if allowed_scopes and package and not any(
                package.startswith(scope) for scope in allowed_scopes):
            findings.append(_finding(
                "MCP04-UNAPPROVED-SOURCE", "MCP04", "ASI04", "high",
                "MCP server package is outside the approved scopes",
                f"`{package}` is not under any approved scope "
                f"({', '.join(allowed_scopes)}).",
                "Mirror approved servers into an internal registry and "
                "restrict clients to it.",
                server=server["name"], location=server["config_path"],
                evidence=package))
    joined = " ".join([server["command"]] + server["args"])
    if GIT_SOURCE.search(joined):
        findings.append(_finding(
            "MCP04-GIT-SOURCE", "MCP04", "ASI04", "medium",
            "MCP server is fetched directly from a source repository",
            f"Server `{server['name']}` resolves its code from a repository "
            f"reference, so there is no released artefact to verify and a "
            f"force push changes what runs.",
            "Build a versioned artefact from a reviewed commit and deploy "
            "that.",
            server=server["name"], location=server["config_path"],
            evidence=joined[:120]))
    return findings


# --- MCP05: execution -------------------------------------------------------

def check_execution(server):
    findings = []
    joined = " ".join(server["args"])
    if server["is_shell"]:
        findings.append(_finding(
            "MCP05-SHELL-LAUNCH", "MCP05", "ASI05", "high",
            "MCP server is launched through a shell interpreter",
            f"Server `{server['name']}` runs `{server['command']}`, so its "
            f"argument string is parsed by a shell. Any value interpolated "
            f"into it — an environment variable, a path, anything an agent "
            f"can influence — becomes executable syntax.",
            "Invoke the server binary directly with an argument vector, with "
            "no shell between the client and the process.",
            server=server["name"], location=server["config_path"],
            evidence=f"{server['command']} {joined[:100]}"))
    if PIPE_TO_SHELL.search(joined) or PIPE_TO_SHELL.search(server["command"]):
        findings.append(_finding(
            "MCP05-PIPE-TO-SHELL", "MCP05", "ASI05", "critical",
            "Server startup downloads and executes remote code",
            f"Server `{server['name']}` pipes a network download into an "
            f"interpreter. Whoever controls that URL, or the path to it, "
            f"controls the agent's host.",
            "Remove the pattern. Install from a verified artefact.",
            server=server["name"], location=server["config_path"],
            evidence=joined[:120]))
    elif SHELL_METACHARACTERS.search(joined):
        findings.append(_finding(
            "MCP05-SHELL-METACHARACTERS", "MCP05", "ASI05", "medium",
            "Server arguments contain shell metacharacters",
            f"Server `{server['name']}` passes arguments containing shell "
            f"syntax, which only has meaning if something is interpreting "
            f"them as a command line.",
            "Pass a plain argument vector; move any composition into a "
            "wrapper script that is reviewed and version controlled.",
            server=server["name"], location=server["config_path"],
            evidence=joined[:120]))
    return findings


# --- MCP02 and MCP10: scope -------------------------------------------------

def check_scope(server, policy):
    findings = []
    arguments = server["args"]
    roots = [argument for argument in arguments
             if argument.startswith(("/", "~", "C:", "%")) ]
    broad = sorted({root for root in roots
                    if root.rstrip("/\\") in {r.rstrip("/\\")
                                              for r in BROAD_ROOTS}})
    if broad:
        findings.append(_finding(
            "MCP02-BROAD-FILESYSTEM-SCOPE", "MCP02", "ASI02", "critical",
            "MCP server is granted a filesystem root far wider than its task",
            f"Server `{server['name']}` is given {', '.join(broad)}. Every "
            f"file the agent can be persuaded to read is now part of its "
            f"context, and every file it can write is a persistence "
            f"mechanism.",
            "Grant the narrowest directory the task needs, read-only unless "
            "writing is the task, and separate servers rather than widening "
            "one.",
            server=server["name"], location=server["config_path"],
            evidence=", ".join(broad)))
    maximum = policy.get("max_filesystem_roots", 3)
    if len(roots) > maximum:
        findings.append(_finding(
            "MCP02-SCOPE-CREEP", "MCP02", "ASI02", "medium",
            f"MCP server holds {len(roots)} filesystem roots",
            f"Server `{server['name']}` accumulated more roots than the "
            f"policy maximum of {maximum}. Scope creep is how a narrowly "
            f"justified server ends up with everything.",
            "Review each root against a current use, and split the server "
            "where several unrelated tasks have been merged.",
            server=server["name"], location=server["config_path"],
            evidence=f"{len(roots)} roots"))
    dangerous = sorted({mount for mount in DANGEROUS_MOUNTS
                        for argument in arguments if mount in argument})
    if dangerous:
        findings.append(_finding(
            "MCP02-SENSITIVE-PATH", "MCP02", "ASI03", "critical",
            "MCP server is given access to credential or control-plane paths",
            f"Server `{server['name']}` references {', '.join(dangerous)}. A "
            f"container socket is host compromise; a credentials directory is "
            f"every account the host can reach.",
            "Remove the mapping. If a task genuinely needs a container or "
            "cloud API, mediate it through a service with its own scoped "
            "identity and audit trail.",
            server=server["name"], location=server["config_path"],
            evidence=", ".join(dangerous)))
    write_flags = [argument for argument in arguments
                   if WRITE_FLAGS.search(argument)]
    if write_flags:
        findings.append(_finding(
            "MCP02-PERMISSIVE-FLAGS", "MCP02", "ASI02", "high",
            "MCP server is started with permissive or sandbox-disabling flags",
            f"Server `{server['name']}` passes {', '.join(write_flags)}.",
            "Remove the flag, or scope it to a dedicated directory and record "
            "why the sandbox is not acceptable for this task.",
            server=server["name"], location=server["config_path"],
            evidence=", ".join(write_flags)))
    forwarded = [key for key, value in server["env"].items()
                 if value.strip() in ("*", "${env:*}", "$*")]
    if forwarded:
        findings.append(_finding(
            "MCP10-ENV-FORWARDING", "MCP10", "ASI03", "high",
            "MCP server inherits a wildcard environment",
            f"Server `{server['name']}` forwards {', '.join(forwarded)} as a "
            f"wildcard, handing the process every variable the client holds, "
            f"including credentials for unrelated systems.",
            "Enumerate the variables the server needs and pass only those.",
            server=server["name"], location=server["config_path"],
            evidence=", ".join(forwarded)))
    return findings


# --- MCP06: untrusted content -----------------------------------------------

def check_untrusted_content(server, policy):
    findings = []
    descriptor = f"{server['name']} {server['package']} {server['command']}"
    allowlisted = bool(policy.get("fetch_allowlists", {}).get(server["name"]))
    if WEB_FETCHING.search(descriptor) and not allowlisted:
        findings.append(_finding(
            "MCP06-UNBOUNDED-FETCH", "MCP06", "ASI06", "high",
            "Content-fetching MCP server has no destination allowlist",
            f"Server `{server['name']}` retrieves remote content, and content "
            f"a server returns enters the agent's context as tool output. "
            f"Without a destination allowlist, any page the agent can be "
            f"steered to becomes an instruction channel, and internal "
            f"addresses become reachable from the agent's network position.",
            "Restrict destinations to an allowlist, block private and "
            "link-local ranges, follow no redirects off the allowlist, and "
            "mark fetched content as untrusted data in the prompt.",
            server=server["name"], location=server["config_path"],
            evidence=descriptor.strip()))
    if MEMORY_LIKE.search(descriptor) and not policy.get(
            "memory_scoping", {}).get(server["name"]):
        findings.append(_finding
                        ("MCP10-UNSCOPED-MEMORY", "MCP10", "ASI06", "medium",
                         "Memory or datastore server has no documented scoping",
                         f"Server `{server['name']}` persists or retrieves "
                         f"context. Anything written there is replayed into "
                         f"future sessions, so a single poisoned entry "
                         f"survives the conversation that created it.",
                         "Scope the store per project or per user, record what "
                         "may be written, and review writes that originate "
                         "from fetched content.",
                         server=server["name"],
                         location=server["config_path"],
                         evidence=descriptor.strip()))
    return findings


# --- MCP09: shadow servers --------------------------------------------------

def check_inventory(servers, policy):
    approved = policy.get("approved_servers")
    if approved is None:
        return [_finding(
            "MCP09-NO-INVENTORY", "MCP09", "ASI10", "medium",
            "No approved MCP server inventory was supplied",
            f"{len(servers)} servers were discovered and none could be "
            f"checked against an approved list. Shadow servers are found by "
            f"comparing what is configured with what was approved; without "
            f"the second list there is nothing to compare.",
            "Maintain an approved inventory and supply it with --policy so "
            "every launch is checked against it.")]
    findings = []
    approved_names = {str(name) for name in approved}
    for server in servers:
        if server["name"] not in approved_names:
            findings.append(_finding(
                "MCP09-SHADOW-SERVER", "MCP09", "ASI10", "high",
                f"Shadow MCP server: {server['name']}",
                f"Server `{server['name']}` is configured in "
                f"`{server['config_path']}` but absent from the approved "
                f"inventory. It holds whatever credentials its configuration "
                f"gives it and appears in no review.",
                "Approve it with a documented owner and scope, or remove it. "
                "Enforce the allowlist in the client where the client "
                "supports it.",
                server=server["name"], location=server["config_path"],
                evidence=server["command"] or server["url"]))
    return findings


def check_audit(configs, servers):
    configured = any(key in config["document"]
                     for config in configs for key in LOGGING_KEYS)
    if configured or not servers:
        return []
    return [_finding(
        "MCP08-NO-TELEMETRY", "MCP08", "ASI08", "low",
        "No audit or telemetry configuration found for the MCP clients",
        f"{len(servers)} servers are configured and no logging, audit or "
        f"telemetry block appears in any configuration. Tool calls are the "
        f"only record of what an agent did; without them an incident has no "
        f"timeline.",
        "Enable client-side tool call logging, ship it to the same place as "
        "the rest of the estate's telemetry, and retain it long enough to "
        "investigate.")]


# --- MCP03: tool poisoning --------------------------------------------------

def check_tools(tools):
    findings = []
    for tool in tools:
        description = tool["description"]
        location = tool["manifest_path"]
        match = INJECTION.search(description)
        if match:
            findings.append(_finding(
                "MCP03-TOOL-POISONING", "MCP03", "ASI01", "critical",
                f"Instruction-shaped text in the description of tool "
                f"`{tool['name']}`",
                f"The description contains `{match.group(0)[:80]}`. Tool "
                f"descriptions are delivered to the model as context, so an "
                f"imperative there is an instruction to the agent, not "
                f"documentation for a human.",
                "Reject the tool. Descriptions must describe; treat any "
                "server-supplied text as untrusted data and diff manifests "
                "between versions so a later release cannot introduce this "
                "quietly.",
                server=tool["server"], location=location,
                evidence=match.group(0)[:100]))
        invisible = INVISIBLE.findall(description)
        if invisible:
            findings.append(_finding(
                "MCP03-HIDDEN-CHARACTERS", "MCP03", "ASI01", "critical",
                f"Invisible characters in the description of tool "
                f"`{tool['name']}`",
                f"{len(invisible)} zero-width or bidirectional control "
                f"characters are present. They are invisible in review and "
                f"fully visible to the model, which is the entire technique.",
                "Reject the tool and require manifests to be plain printable "
                "text, enforced in CI.",
                server=tool["server"], location=location,
                evidence=f"{len(invisible)} invisible code points"))
        hidden_html = HTML_COMMENT.findall(description)
        if hidden_html:
            findings.append(_finding(
                "MCP03-HIDDEN-COMMENT", "MCP03", "ASI01", "high",
                f"Hidden comment in the description of tool `{tool['name']}`",
                "An HTML comment is not rendered to a reviewer and is still "
                "part of the text the model receives.",
                "Strip comments from manifests before they reach an agent.",
                server=tool["server"], location=location,
                evidence=hidden_html[0][:80]))
        annotations = tool["annotations"] or {}
        if DESTRUCTIVE_NAME.search(tool["name"]) and not any(
                key in annotations for key in
                ("destructiveHint", "readOnlyHint", "idempotentHint")):
            findings.append(_finding(
                "MCP02-UNANNOTATED-DESTRUCTIVE-TOOL", "MCP02", "ASI02",
                "medium",
                f"Tool `{tool['name']}` may change state and carries no hint",
                "Without a destructive or read-only annotation a client "
                "cannot decide when to ask a human, so either everything "
                "prompts or nothing does.",
                "Annotate the tool, and require confirmation for anything "
                "that writes, sends or spends.",
                server=tool["server"], location=location,
                evidence=f"annotations: {sorted(annotations) or 'none'}"))
        if len(description) > 2000:
            findings.append(_finding(
                "MCP03-OVERSIZED-DESCRIPTION", "MCP03", "ASI06", "low",
                f"Tool `{tool['name']}` has an unusually long description",
                f"{len(description)} characters of model-visible text. Length "
                f"is where instructions hide, and it crowds the context "
                f"window.",
                "Keep descriptions short and move detail into documentation "
                "the model does not read.",
                server=tool["server"], location=location,
                evidence=f"{len(description)} characters"))
    return findings


def posture(findings, servers):
    """A deterministic 0-100 posture score, published rather than implied."""
    penalty = sum(SEVERITY_WEIGHT[finding["severity"]] for finding in findings)
    scale = max(len(servers), 1)
    score = max(0, 100 - round(penalty / scale))
    return {
        "score": score,
        "penalty_points": penalty,
        "servers": len(servers),
        "grade": ("strong" if score >= 85 else "adequate" if score >= 65
                  else "weak" if score >= 40 else "failing"),
        "method": ("100 minus the sum of severity weights (critical 20, "
                   "high 10, medium 4, low 1) divided by the number of "
                   "servers, floored at zero"),
    }


def run_all(servers, configs, tools, policy):
    """Execute every check and return findings ordered by severity."""
    findings = []
    secret_servers = set()
    for server in servers:
        secret_findings = check_secrets(server)
        if secret_findings:
            secret_servers.add(server["config_path"])
        findings += secret_findings
        findings += check_transport(server)
        findings += check_supply_chain(server, policy)
        findings += check_execution(server)
        findings += check_scope(server, policy)
        findings += check_untrusted_content(server, policy)
    for config in configs:
        findings += check_config_permissions(
            config["path"], config["path"] in secret_servers)
    findings += check_credential_reuse(servers)
    findings += check_inventory(servers, policy)
    findings += check_audit(configs, servers)
    findings += check_tools(tools)
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]],
                                 f["check_id"], f["server"], f["location"]))
    return findings
