import json

import pytest

import dispatch_refresh
from conftest import REPO_ROOT

PROMPT = REPO_ROOT / "tools" / "refresh_prompt.md"


def test_render_prompt_fills_every_placeholder():
    text = dispatch_refresh.render_prompt(
        PROMPT.read_text(), repo="acme/widgets", branch="main",
        model="frontier-model-2026-01", focus="agent tooling",
    )
    assert "{{" not in text
    assert "acme/widgets" in text
    assert "frontier-model-2026-01" in text
    assert "agent tooling" in text


def test_render_prompt_rejects_unknown_placeholders():
    with pytest.raises(dispatch_refresh.DispatchError):
        dispatch_refresh.render_prompt("hello {{unknown}}", repo="a/b", branch="main", model="", focus="")


def test_build_payload_shape():
    payload = dispatch_refresh.build_payload(repo="acme/widgets", branch="main", prompt="brief", title="t" * 200)
    assert payload["selected_repository"] == "acme/widgets"
    assert payload["selected_branch"] == "main"
    assert payload["initial_message"]["content"][0] == {"type": "text", "text": "brief"}
    assert len(payload["title"]) == 120


def test_dry_run_needs_no_credentials(monkeypatch, capsys):
    monkeypatch.delenv("OPENHANDS_CLOUD_API_KEY", raising=False)
    code = dispatch_refresh.main(["--repo", "acme/widgets", "--dry-run", "--model", "m1",
                                  "--prompt-file", str(PROMPT)])
    assert code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["dry_run"] is True
    assert payload["payload"]["selected_repository"] == "acme/widgets"
    assert payload["prompt_chars"] > 500


def test_dispatch_polls_the_start_task(monkeypatch):
    responses = [
        {"id": "task-1"},
        {"items": [{"app_conversation_id": "conv-9"}]},
        {"items": [{"conversation_ui_url": "https://app/canvas/conversations/conv-9",
                    "execution_status": "running", "sandbox_status": "RUNNING"}]},
    ]
    seen = []

    def fake_request(base_url, token, method, path, payload=None):
        seen.append((method, path))
        return responses[len(seen) - 1]

    monkeypatch.setattr(dispatch_refresh, "_request", fake_request)
    monkeypatch.setattr(dispatch_refresh.time, "sleep", lambda seconds: None)

    result = dispatch_refresh.dispatch(base_url="https://api.test", token="t",
                                       payload={"initial_message": {}}, attempts=3, interval=0)
    assert result["app_conversation_id"] == "conv-9"
    assert result["conversation_url"] == "https://app/canvas/conversations/conv-9"
    assert seen[0] == ("POST", "/api/v1/app-conversations")
    assert seen[1][1].startswith("/api/v1/app-conversations/start-tasks")


def test_dispatch_falls_back_to_a_canvas_url(monkeypatch):
    responses = [
        {"id": "task-1", "app_conversation_id": "conv-1"},
        {"items": [{"execution_status": "running"}]},
    ]
    count = {"n": 0}

    def fake_request(base_url, token, method, path, payload=None):
        count["n"] += 1
        return responses[min(count["n"] - 1, len(responses) - 1)]

    monkeypatch.setattr(dispatch_refresh, "_request", fake_request)
    result = dispatch_refresh.dispatch(base_url="https://api.test/", token="t",
                                       payload={}, attempts=1, interval=0)
    assert result["conversation_url"] == "https://api.test/canvas/conversations/conv-1"


def test_dispatch_without_a_conversation_id_fails(monkeypatch):
    monkeypatch.setattr(dispatch_refresh, "_request", lambda *a, **k: {})
    with pytest.raises(dispatch_refresh.DispatchError):
        dispatch_refresh.dispatch(base_url="https://api.test", token="t", payload={}, attempts=1, interval=0)


def test_prompt_forbids_double_work():
    text = PROMPT.read_text().lower()
    assert "exactly one pull request" in text
    assert "do **not** edit `plugin.json` version" in text
    assert "never invent a cve" in text
    assert "plugin-refresh" in text
