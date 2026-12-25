#!/usr/bin/env python3
"""Publish the remediation branch and open a review-ready pull request.

The PR is always a draft unless ``--no-draft`` is passed, it is never merged,
and every inline comment points at the line an engineer should read.

Usage:
    python3 publish_pr.py --root . --scan out/findings.json --remediation out/remediation.json \\
        --repo owner/name --head vulnfix/2026-01-01 --base main --push
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from vulnlib import gitops, report  # noqa: E402

MAX_INLINE = 20
LABELS = ["security", "dependencies", "needs-security-review"]


class ApiError(RuntimeError):
    pass


GITHUB_BODY_LIMIT = 65_536


class GitHub:
    def __init__(self, token: str, api: str = "https://api.github.com"):
        self.token = token
        self.api = api.rstrip("/")

    def _request(self, method: str, path: str, payload: dict | None = None) -> tuple[int, dict]:
        data = json.dumps(payload).encode() if payload is not None else None
        request = urllib.request.Request(
            f"{self.api}{path}", data=data, method=method,
            headers={
                "Accept": "application/vnd.github+json",
                "Authorization": f"Bearer {self.token}",
                "X-GitHub-Api-Version": "2022-11-28",
                "Content-Type": "application/json",
                "User-Agent": "vuln-remediation-plugin",
            },
        )
        try:
            with urllib.request.urlopen(request, timeout=45) as response:
                body = response.read().decode()
                return response.status, (json.loads(body) if body else {})
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode()[:800]
            raise ApiError(f"{method} {path} -> HTTP {exc.code}: {detail}") from exc

    def get(self, path: str) -> dict:
        return self._request("GET", path)[1]

    def post(self, path: str, payload: dict) -> dict:
        return self._request("POST", path, payload)[1]

    def patch(self, path: str, payload: dict) -> dict:
        return self._request("PATCH", path, payload)[1]


_CHANGE_LINE = re.compile(r"^(?P<path>[^:]+): (?P<name>\S+) (?P<old>\S+) → (?P<new>\S+)$")


def _line_text(root, path: str, line: int) -> str:
    try:
        lines = (root / path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return ""
    return lines[line - 1] if 0 < line <= len(lines) else ""


def _manifest_anchor(unit: dict, added: dict[str, list[int]], root) -> tuple[str, int, str, str] | None:
    """Find the changed line in the manifest that a dependency unit edited."""
    for entry in unit.get("change") or []:
        match = _CHANGE_LINE.match(entry.strip())
        if not match:
            continue
        path, name = match.group("path"), match.group("name")
        for line in sorted(added.get(path) or []):
            if name in _line_text(root, path, line):
                return path, line, name, match.group("new")
    return None


def _paragraphs(blocks: list[str]) -> str:
    """Blank lines between blocks: GitHub collapses a single newline into a space."""
    return "\n\n".join(block.strip() for block in blocks if block and block.strip())


def _dependency_comment(unit: dict, findings: dict, name: str, target: str) -> str:
    ids = [findings[fid] for fid in unit.get("finding_ids", []) if fid in findings]
    worst = max(ids, key=lambda f: {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(f.get("severity"), 0),
                default=None)
    headline = f"**{name} → {target}** closes {len(ids)} advisor{'y' if len(ids) == 1 else 'ies'}"
    if worst:
        headline += f" (worst: {worst['severity'].upper()} — {worst['title']})"
    ids_line = ", ".join(
        filter(None, [f.get("id") and f"`{f['id']}`" for f in ids][:6])
    )
    questions = ["Confirm your test suite exercises this package after the upgrade."]
    if "-" in target:
        questions.insert(0, f"`{target}` is a prerelease: confirm the fix is in this prerelease line and not only in a later stable release.")
    if worst and worst.get("reviewer_focus"):
        questions.insert(0, worst["reviewer_focus"])
    blocks = [
        headline,
        ids_line,
        f"**Change:** {unit.get('summary') or ''}".strip(),
        "**Reviewer questions:**\n" + "\n".join(f"- {q}" for q in questions),
        "_The declaration is edited here; regenerate the lockfile so the installed tree matches._",
    ]
    return _paragraphs(blocks)


def build_inline_comments(scan: dict, remediation: dict, added: dict[str, list[int]], root=None) -> list[dict]:
    findings = {f["id"]: f for f in scan.get("findings", [])}
    comments: list[dict] = []
    for unit in remediation.get("units", []):
        if unit.get("status") != "applied":
            continue
        anchored = False
        for finding_id in unit.get("finding_ids", []):
            finding = findings.get(finding_id)
            if not finding:
                continue
            path = (finding.get("location") or {}).get("file")
            if not path or path not in added or not added[path]:
                continue
            line = min(added[path])
            # The unit summary is written at triage time, before anything is changed;
            # once a fix is recorded it is the recorded change, not the plan, that belongs
            # on the line a reviewer is looking at.
            change = unit.get("change") or []
            change = [change] if isinstance(change, str) else list(change)
            change_text = "; ".join(item.strip() for item in change if item) or unit.get("summary") or ""
            verification = unit.get("verification") or []
            verification = [verification] if isinstance(verification, str) else list(verification)
            body = _paragraphs([
                f"**{finding_id} · {finding['severity'].upper()} — {finding['title']}**",
                finding.get("evidence", ""),
                f"**Change:** {report._clip(change_text, 400)}",
                f"**Verified by:** {report._clip('; '.join(v for v in verification if v), 200)}" if verification else "",
                f"**Reviewer question:** {finding.get('reviewer_focus') or 'Confirm the evidence applies here.'}",
            ])
            comments.append({"path": path, "line": line, "side": "RIGHT", "body": body})
            anchored = True
            break
        if not anchored and root is not None:
            # Dependency units have no source location; anchor on the manifest line they edited.
            anchor = _manifest_anchor(unit, added, root)
            if anchor:
                path, line, name, new_version = anchor
                target = unit.get("target_version") or new_version
                comments.append({"path": path, "line": line, "side": "RIGHT",
                                 "body": _dependency_comment(unit, findings, name, target)})
        if len(comments) >= MAX_INLINE:
            break
    return comments


def commit_message(remediation: dict) -> str:
    applied = [u for u in remediation.get("units", []) if u.get("status") == "applied"]
    fixed = sum(len(u.get("finding_ids", [])) for u in applied)
    lines = [f"security: remediate {fixed} findings", ""]
    lines += [f"- {u['title']}" for u in applied[:12]]
    if len(applied) > 12:
        lines.append(f"- and {len(applied) - 12} more units")
    lines += [
        "",
        "Evidence, risk and verification steps are in the pull request body.",
        "This commit was produced by an AI agent and needs human review.",
        "",
        "Co-authored-by: OpenHands <openhands@all-hands.dev>",
    ]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", default=".")
    parser.add_argument("--scan", required=True)
    parser.add_argument("--remediation", required=True)
    parser.add_argument("--repo", help="owner/name (default: derived from origin)")
    parser.add_argument("--base", help="base branch (default: remote HEAD)")
    parser.add_argument("--head", help="head branch (default: current branch)")
    parser.add_argument("--title")
    parser.add_argument("--body-file", help="defaults to <remediation dir>/pr-body.md")
    parser.add_argument("--labels", default=",".join(LABELS))
    parser.add_argument("--reviewers", default="", help="comma-separated GitHub logins")
    parser.add_argument("--push", action="store_true", help="push the head branch first")
    parser.add_argument("--draft", dest="draft", action="store_true", default=True)
    parser.add_argument("--no-draft", dest="draft", action="store_false")
    parser.add_argument("--inline-comments", dest="inline", action="store_true", default=True)
    parser.add_argument("--no-inline-comments", dest="inline", action="store_false")
    parser.add_argument("--commit", dest="commit", action="store_true", default=True,
                        help="commit the working tree on the head branch before publishing (default)")
    parser.add_argument("--no-commit", dest="commit", action="store_false")
    parser.add_argument("--dry-run", action="store_true", help="print the payloads, change nothing")
    args = parser.parse_args(argv)

    root = Path(args.root).resolve()
    scan = json.loads(Path(args.scan).read_text())
    remediation = json.loads(Path(args.remediation).read_text())
    remediation_dir = Path(args.remediation).resolve().parent

    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or ""
    if not token and not args.dry_run:
        print("error: GITHUB_TOKEN is not set; cannot open a pull request", file=sys.stderr)
        return 2

    try:
        slug = args.repo or gitops.repo_slug(root)
    except gitops.GitError as exc:
        print(f"error: {exc}; pass --repo owner/name", file=sys.stderr)
        return 2
    base = args.base or gitops.default_branch(root)
    head = args.head or remediation.get("branch") or gitops.current_branch(root)
    if not head:
        print("error: no head branch (pass --head or run on a branch)", file=sys.stderr)
        return 2
    if head == base:
        print(f"error: head and base are both {base}; refusing to open a PR from the default branch", file=sys.stderr)
        return 2

    title = args.title or report.suggest_title(scan, remediation)
    body_path = Path(args.body_file) if args.body_file else remediation_dir / "pr-body.md"
    body = body_path.read_text() if body_path.is_file() else report.render_pr_body(scan, remediation, repo=slug)
    if len(body) > GITHUB_BODY_LIMIT:
        # A rendered body can arrive here from a file the agent wrote by hand.
        cut = body.rfind("\n\n", 0, GITHUB_BODY_LIMIT - 200)
        body = body[: cut if cut > 0 else GITHUB_BODY_LIMIT - 200].rstrip()
        body += ("\n\n_The rest of this report did not fit in a pull request body; "
                 "the full detail is in the scan report._\n")
        print(f"warning: body truncated to {len(body)} characters (GitHub limit {GITHUB_BODY_LIMIT})", file=sys.stderr)

    has_git = (root / ".git").exists()
    dirty = gitops.has_changes(root) if has_git else False
    if has_git:
        added = gitops.worktree_changed_lines(root) if dirty else gitops.changed_lines(root, base, head)
    else:
        added = {}
    comments = build_inline_comments(scan, remediation, added, root) if args.inline else []

    payload = {"title": title, "head": head, "base": base, "body": body,
               "draft": args.draft, "maintainer_can_modify": False}
    review_payload = {
        "event": "COMMENT",
        "body": (
            "Inline notes for the changes in this PR. Each one names the finding it came from and the "
            "question a reviewer should be able to answer before approving. AI-generated; human review required."
        ),
        "comments": comments,
    }

    if args.dry_run:
        print(json.dumps({
            "dry_run": True,
            "repo": slug,
            "push": args.push,
            "pr": payload,
            "labels": [l for l in args.labels.split(",") if l],
            "reviewers": [r for r in args.reviewers.split(",") if r],
            "review": review_payload,
            "uncommitted_changes": dirty,
            "commit_message": commit_message(remediation) if dirty else None,
            "diffstat": (gitops.diff_stat(root, base, head) if has_git and not dirty else ""),
        }, indent=2))
        return 0

    api_url = os.environ.get("GITHUB_API_URL", "https://api.github.com")
    client = GitHub(token, api_url)

    default_branch = client.get(f"/repos/{slug}").get("default_branch")
    if args.base and args.base != default_branch:
        try:
            client.get(f"/repos/{slug}/branches/{args.base}")
        except ApiError as exc:
            if "404" in str(exc):
                print(f"error: this repository has no branch '{args.base}'; its default branch is "
                      f"'{default_branch or 'unknown'}'. Pass --base {default_branch or '<name>'} or omit --base.",
                      file=sys.stderr)
                return 2
            raise
    base = args.base or default_branch or base
    print(f"base: {base} · head: {head}")

    applied = [u for u in remediation.get("units", []) if u.get("status") == "applied"]
    if not applied and not args.dry_run:
        print(
            "error: this remediation applied no changes; pass --dry-run to inspect the body, "
            "or run the scan/remediate stages again",
            file=sys.stderr,
        )
        return 2

    if dirty and args.commit:
        gitops.exclude_from_git(root)  # scan artefacts must never ride along on the branch
    if dirty:
        if not args.commit:
            print("error: the working tree has uncommitted changes; pass --commit or commit them yourself",
                  file=sys.stderr)
            return 2
        try:
            gitops.commit_all(root, commit_message(remediation))
        except gitops.GitError as exc:
            print(f"error: could not commit: {exc}", file=sys.stderr)
            return 2

    if args.push:
        try:
            gitops.push_branch(root, head, token)
        except gitops.GitError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2

    try:
        existing = client.get(f"/repos/{slug}/pulls?head={slug.split('/')[0]}:{head}&state=open")
        if isinstance(existing, list) and existing:
            pr = client.patch(f"/repos/{slug}/pulls/{existing[0]['number']}", {"title": title, "body": body})
            created = False
        else:
            pr = client.post(f"/repos/{slug}/pulls", payload)
            created = True
    except ApiError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    number = pr.get("number")
    warnings = []
    labels = [label.strip() for label in args.labels.split(",") if label.strip()]
    if labels:
        try:
            client.post(f"/repos/{slug}/issues/{number}/labels", {"labels": labels})
        except ApiError as exc:
            warnings.append(f"labels not applied ({exc}); create them once in the repository settings")
    reviewers = [r.strip() for r in args.reviewers.split(",") if r.strip()]
    if reviewers:
        try:
            client.post(f"/repos/{slug}/pulls/{number}/requested_reviewers", {"reviewers": reviewers})
        except ApiError as exc:
            warnings.append(f"reviewers not requested ({exc})")
    if comments:
        try:
            client.post(f"/repos/{slug}/pulls/{number}/reviews", review_payload)
        except ApiError as exc:
            warnings.append(f"inline review not posted ({exc}); the PR body still carries every finding")

    print(json.dumps({
        "created": created,
        "url": pr.get("html_url"),
        "number": number,
        "draft": pr.get("draft", args.draft),
        "inline_comments": len(comments),
        "labels": labels,
        "reviewers": reviewers,
        "warnings": warnings,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
