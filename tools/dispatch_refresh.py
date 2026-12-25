#!/usr/bin/env python3
"""Ask an OpenHands agent to refresh this plugin's vulnerability knowledge.

The release pipeline is deterministic; the part that has to react to a new
model release is not. This script starts one OpenHands Cloud conversation with a
self-contained brief (``tools/refresh_prompt.md``); the agent reads the
catalogue, adds what is genuinely new, runs the tests, and opens one pull
request labelled ``plugin-refresh``. Nothing is pushed to ``main`` from here.

Usage:
    python3 tools/dispatch_refresh.py --repo owner/repo --model frontier-model-2026-01
    python3 tools/dispatch_refresh.py --repo owner/repo --dry-run
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

DEFAULT_BASE_URL = "https://app.all-hands.dev"
DEFAULT_PROMPT = Path(__file__).resolve().parent / "refresh_prompt.md"
PLACEHOLDERS = ("repo", "branch", "model", "focus")


class DispatchError(RuntimeError):
    pass


def render_prompt(template: str, *, repo: str, branch: str, model: str, focus: str) -> str:
    text = template
    for name, value in (("repo", repo), ("branch", branch), ("model", model), ("focus", focus)):
        text = text.replace("{{" + name + "}}", value or "(not provided)")
    leftover = sorted(set(re.findall(r"\{\{[^}]+\}\}", text)))
    if leftover:
        raise DispatchError(f"prompt contains unresolved placeholders: {leftover}")
    return text


def build_payload(*, repo: str, branch: str, prompt: str, title: str) -> dict:
    return {
        "initial_message": {"content": [{"type": "text", "text": prompt}]},
        "selected_repository": repo,
        "selected_branch": branch,
        "title": title[:120],
    }


def _request(base_url: str, token: str, method: str, path: str, payload: dict | None = None) -> dict:
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(
        f"{base_url.rstrip('/')}{path}",
        data=data,
        method=method,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "vulnerabilities-remediation-plugin",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            body = response.read().decode()
            return json.loads(body) if body else {}
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode()[:600]
        raise DispatchError(f"{method} {path} -> HTTP {exc.code}: {detail}") from exc


def dispatch(*, base_url: str, token: str, payload: dict, attempts: int, interval: int) -> dict:
    started = _request(base_url, token, "POST", "/api/v1/app-conversations", payload)
    conversation_id = started.get("app_conversation_id")
    start_task_id = started.get("id")
    for _ in range(attempts):
        if conversation_id:
            break
        if not start_task_id:
            break
        time.sleep(interval)
        state = _request(base_url, token, "GET", f"/api/v1/app-conversations/start-tasks?ids={start_task_id}")
        items = state.get("items") or ([state] if state.get("id") else [])
        record = items[0] if items else {}
        conversation_id = record.get("app_conversation_id") or conversation_id
    if not conversation_id:
        raise DispatchError(f"conversation did not become ready: {json.dumps(started)[:600]}")
    record = _request(base_url, token, "GET", f"/api/v1/app-conversations?ids={conversation_id}")
    items = record.get("items") or ([record] if record.get("id") else [])
    conversation = items[0] if items else {}
    url = conversation.get("conversation_ui_url") or f"{base_url.rstrip('/')}/canvas/conversations/{conversation_id}"
    return {
        "app_conversation_id": conversation_id,
        "conversation_url": url,
        "execution_status": conversation.get("execution_status"),
        "sandbox_status": conversation.get("sandbox_status"),
    }


def _gh_output(**values: str) -> None:
    path = os.environ.get("GITHUB_OUTPUT")
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        for key, value in values.items():
            handle.write(f"{key}={value}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--repo", required=True, help="owner/name")
    parser.add_argument("--branch", default="main")
    parser.add_argument("--model", default="", help="model whose release triggered the refresh")
    parser.add_argument("--focus", default="", help="extra guidance for this run")
    parser.add_argument("--prompt-file", default=str(DEFAULT_PROMPT))
    parser.add_argument("--title", default="")
    parser.add_argument("--base-url", default=os.environ.get("OPENHANDS_BASE_URL", DEFAULT_BASE_URL))
    parser.add_argument("--attempts", type=int, default=18)
    parser.add_argument("--interval", type=int, default=10)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)

    template = Path(args.prompt_file).read_text()
    try:
        prompt = render_prompt(template, repo=args.repo, branch=args.branch, model=args.model, focus=args.focus)
    except DispatchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    title = args.title or f"Refresh vulnerability catalogue ({args.model or 'scheduled'})"
    payload = build_payload(repo=args.repo, branch=args.branch, prompt=prompt, title=title)

    if args.dry_run:
        print(json.dumps({
            "dry_run": True,
            "base_url": args.base_url,
            "payload": {**payload, "initial_message": {"content": [{"type": "text", "text": prompt[:400] + "..."}]}},
            "prompt_chars": len(prompt),
        }, indent=2))
        return 0

    token = os.environ.get("OPENHANDS_CLOUD_API_KEY") or os.environ.get("OPENHANDS_API_KEY") or ""
    if not token:
        print("error: OPENHANDS_CLOUD_API_KEY is not set", file=sys.stderr)
        return 2

    try:
        result = dispatch(base_url=args.base_url, token=token, payload=payload,
                          attempts=args.attempts, interval=args.interval)
    except DispatchError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    _gh_output(conversation_url=result["conversation_url"],
               app_conversation_id=result["app_conversation_id"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
