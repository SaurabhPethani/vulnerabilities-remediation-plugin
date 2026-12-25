"""Git plumbing that keeps credentials out of argv, URLs and logs.

The token is passed to git through ``GIT_CONFIG_*`` environment variables and
is never echoed. Remote URLs are only ever ``https://github.com/...``.
"""

from __future__ import annotations

import base64
import os
import re
import subprocess
from pathlib import Path


class GitError(RuntimeError):
    pass


def _run(root: Path, args: list[str], env_extra: dict[str, str] | None = None,
         timeout: int = 300) -> tuple[int, str]:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", **(env_extra or {})}
    completed = subprocess.run(["git", "-C", str(root), *args], capture_output=True,
                               text=True, env=env, timeout=timeout)
    output = (completed.stdout + completed.stderr).strip()
    return completed.returncode, output


def run(root: Path, *args: str, env_extra: dict[str, str] | None = None) -> tuple[int, str]:
    return _run(root, list(args), env_extra)


def _auth_env(token: str, host: str = "github.com") -> dict[str, str]:
    if not token:
        return {}
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    return {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": f"http.https://{host}/.extraheader",
        "GIT_CONFIG_VALUE_0": f"Authorization: Basic {basic}",
    }


def remote_url(root: Path) -> str:
    code, out = run(root, "remote", "get-url", "origin")
    if code != 0:
        raise GitError("no 'origin' remote is configured")
    return out.strip()


def repo_slug(root: Path) -> str:
    url = remote_url(root)
    match = re.search(r"github\.com[:/]+([^/]+)/([^/\s]+?)(?:\.git)?$", url)
    if not match:
        raise GitError(f"cannot derive owner/name from remote {url!r}")
    return f"{match.group(1)}/{match.group(2)}"


def default_branch(root: Path) -> str:
    code, out = run(root, "symbolic-ref", "refs/remotes/origin/HEAD")
    if code == 0 and "/" in out:
        return out.rsplit("/", 1)[-1]
    for candidate in ("main", "master"):
        code, _ = run(root, "rev-parse", "--verify", f"origin/{candidate}")
        if code == 0:
            return candidate
    return "main"


def current_branch(root: Path) -> str:
    code, out = run(root, "rev-parse", "--abbrev-ref", "HEAD")
    return out if code == 0 else ""


def ensure_clean_or_staged(root: Path) -> None:
    code, out = run(root, "status", "--porcelain")
    if code != 0:
        raise GitError("git status failed")
    if out:
        return


SCAN_ARTIFACT = ".vulnscan/"


def exclude_from_git(root: Path, pattern: str = SCAN_ARTIFACT) -> None:
    """Keep scan artefacts out of the branch without touching the tracked .gitignore."""
    code, git_dir = run(root, "rev-parse", "--git-dir")
    if code != 0:
        return
    path = Path(git_dir.strip()) / "info" / "exclude"
    path = path if path.is_absolute() else (root / path).resolve()
    path.parent.mkdir(parents=True, exist_ok=True)
    existing = path.read_text() if path.exists() else ""
    if pattern not in existing.split():
        path.write_text(existing + ("" if existing.endswith("\n") or not existing else "\n") + pattern + "\n")


def commit_all(root: Path, message: str, author: str = "openhands") -> str:
    code, _ = run(root, "var", "GIT_AUTHOR_IDENT")
    if code != 0:
        raise GitError(
            "git has no author identity, so the remediation cannot be committed: "
            "set user.name and user.email (for example "
            "`git config --global user.email you@example.com`) and retry"
        )
    exclude_from_git(root)
    code, out = run(root, "add", "-A")
    if code != 0:
        raise GitError(f"git add failed: {out}")
    code, out = run(root, "commit", "-m", message)
    if code != 0:
        if "nothing to commit" in out:
            raise GitError("nothing to commit: the remediation produced no changes")
        raise GitError(f"git commit failed: {out}")
    code, sha = run(root, "rev-parse", "HEAD")
    return sha if code == 0 else ""


def push_branch(root: Path, branch: str, token: str, host: str = "github.com") -> None:
    if branch in {"main", "master"}:
        raise GitError("refusing to push a remediation branch named main/master")
    code, out = run(
        root, "-c", "credential.helper=", "push", "--set-upstream", "origin", branch,
        env_extra=_auth_env(token, host),
    )
    if code != 0:
        raise GitError(f"git push failed: {_scrub(out, token)}")


def _scrub(text: str, token: str) -> str:
    return text.replace(token, "<redacted>") if token else text


def has_changes(root: Path) -> bool:
    code, out = run(root, "status", "--porcelain")
    return code == 0 and bool(out.strip())


def changed_lines(root: Path, base: str, head: str) -> dict[str, list[int]]:
    """Added line numbers per file, from a zero-context diff."""
    code, out = run(root, "diff", "--no-color", "--no-ext-diff", "-U0", f"{base}...{head}")
    if code != 0:
        return {}
    return _parse_added(out)


def worktree_changed_lines(root: Path) -> dict[str, list[int]]:
    """Added line numbers for uncommitted work (staged and unstaged)."""
    code, out = run(root, "diff", "--no-color", "--no-ext-diff", "-U0", "HEAD")
    if code != 0:
        return {}
    return _parse_added(out)


def _parse_added(diff: str) -> dict[str, list[int]]:
    result: dict[str, list[int]] = {}
    current = None
    for line in diff.splitlines():
        if line.startswith("+++ b/"):
            current = line[6:]
            continue
        match = re.match(r"^@@ -\S+ \+(\d+)(?:,(\d+))? @@", line)
        if match and current:
            start = int(match.group(1))
            count = int(match.group(2) or 1)
            result.setdefault(current, []).extend(range(start, start + count))
    return result


def diff_stat(root: Path, base: str, head: str) -> str:
    code, out = run(root, "diff", "--stat", f"{base}...{head}")
    return out if code == 0 else ""
