"""Choose the files a model should read closely, and why.

Deterministic scanners only see what they have rules for. New vulnerability
classes - prompt injection, tool-call confusion, MCP supply chain, unsafe
model output handling - have no CVE feed yet, so the agent reviews code
against the catalogue. This module ranks files and hands the agent a bounded,
evidence-oriented review queue instead of "read the whole repository".
"""

from __future__ import annotations

import re
from pathlib import Path

from .parsers import iter_files

MAX_FILES = 25
MAX_BYTES = 400_000

# (regex, weight, reason, focus question)
SIGNALS = [
    (r"(?i)(^|/)(auth|authn|authz|login|session|oauth|jwt|rbac|acl|permissions?)(/|\.|_)", 9,
     "authentication or authorisation surface",
     "Can a principal escalate, replay, or bypass a check?"),
    (r"(?i)(^|/)(api|routes?|handlers?|controllers?|views?|endpoints?|graphql|rpc)(/|\.|_)", 7,
     "request entrypoint",
     "Do all inputs get validated, and is authorisation enforced per object?"),
    (r"(?i)(^|/)(upload|files?|storage|download|import|export)(/|\.|_)", 7,
     "file handling",
     "Path traversal, content-type trust, archive extraction and size limits."),
    (r"(?i)(^|/)(llm|ai|agent|prompt|tools?|mcp|model|inference|rag|embeddings?)(/|\.|_)", 8,
     "LLM or agent integration",
     "Prompt injection, tool-call authorisation, model output as code/SQL/HTML, and data exfiltration."),
    (r"(?i)(^|/)(crypto|secrets?|keys?|tokens?|certs?|sign|encrypt|decrypt|hash)(/|\.|_)", 7,
     "cryptography or key handling",
     "Algorithm choice, key lifetime, randomness source and constant-time comparison."),
    (r"(?i)(^|/)(admin|internal|debug|backdoor|impersonat|sudo)(/|\.|_)", 6,
     "privileged path",
     "Is this reachable by a lower-privileged caller?"),
    (r"(?i)(^|/)(webhooks?|workers?|jobs?|tasks?|queues?|consumers?)(/|\.|_)", 5,
     "asynchronous or third-party entrypoint",
     "Is the payload authenticated, replay-protected and schema-validated?"),
    (r"(?i)(^|/)(db|models?|repositories|dao|sql|migrations?)(/|\.|_)", 5,
     "data access layer",
     "Query construction, tenant isolation and mass-assignment."),
    (r"(?i)(dockerfile|compose\.ya?ml|\.github/workflows/|terraform|infra|deploy|helm)", 5,
     "build or deployment configuration",
     "Secret exposure, mutable dependency refs, privileged containers and over-broad tokens."),
]

CONTENT_SIGNALS = [
    (r"subprocess|os\.system|child_process|exec\(|spawn\(", 4, "process execution"),
    (r"pickle|marshal|yaml\.load|deserialize|fromString|readObject", 4, "deserialization"),
    (r"execute\(|cursor\.|raw\(|sequelize\.query|knex\.raw", 4, "SQL execution"),
    (r"render_template_string|innerHTML|dangerouslySetInnerHTML|mark_safe", 4, "HTML sink"),
    (r"requests\.|httpx\.|urllib|fetch\(|axios|aiohttp", 2, "outbound HTTP"),
    (r"open\(|Path\(|fs\.readFile|sendFile|writeFile", 3, "filesystem access"),
    (r"systemPrompt|system_prompt|messages\s*=|tool_call|function_call|tools\s*=", 5, "model prompt or tool wiring"),
    (r"@app\.(?:route|get|post|put|delete)|@router\.|app\.(?:get|post)\(", 3, "route registration"),
    (r"jwt|oauth|session\[|cookie|Authorization", 3, "credential handling"),
]

SOURCE_EXTS = {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rb", ".php",
               ".java", ".kt", ".cs", ".rs", ".scala", ".sh", ".yaml", ".yml", ".tf", ".json"}
SKIP_PARTS = {"tests", "test", "spec", "__tests__", "fixtures", "examples", "docs", "vendor",
              "node_modules", "dist", "build", "migrations"}


def score_file(rel: str, text: str) -> tuple[float, list[str], list[str]]:
    score = 0.0
    reasons: list[str] = []
    focus: list[str] = []
    for pattern, weight, reason, question in SIGNALS:
        if re.search(pattern, rel):
            score += weight
            reasons.append(reason)
            focus.append(question)
    for pattern, weight, label in CONTENT_SIGNALS:
        if re.search(pattern, text):
            score += weight
            reasons.append(label)
    if not focus:
        focus = ["Trace attacker-controlled input from this file to a dangerous sink."]
    return score, sorted(set(reasons)), focus


def select_tasks(root: Path, limit: int = MAX_FILES) -> list[dict]:
    root = Path(root)
    candidates = []
    for path in iter_files(root):
        if path.suffix.lower() not in SOURCE_EXTS and not path.name.lower().startswith("dockerfile"):
            continue
        if {p.lower() for p in path.relative_to(root).parts[:-1]} & SKIP_PARTS:
            continue
        try:
            if path.stat().st_size > MAX_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = path.relative_to(root).as_posix()
        score, reasons, focus = score_file(rel, text)
        if score <= 0:
            continue
        candidates.append(
            {
                "path": rel,
                "score": round(score, 1),
                "reasons": reasons,
                "focus": focus[:4],
                "lines": text.count("\n") + 1,
            }
        )
    candidates.sort(key=lambda c: (-c["score"], c["path"]))
    tasks = candidates[:limit]
    for index, task in enumerate(tasks, start=1):
        task["id"] = f"SEM-{index:02d}"
    return tasks
