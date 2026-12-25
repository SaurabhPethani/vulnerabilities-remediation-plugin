
from vulnlib import patterns, semantic


def _rule_ids(findings):
    return {f.rule_id for f in findings}


def test_pattern_rules_fire_on_python_fixture(fixture_repo):
    root = fixture_repo("vulnerable-python")
    code_rules, _ = patterns.load_rules()
    findings = patterns.scan_patterns(root, code_rules)
    ids = _rule_ids(findings)
    assert {"PY-001", "PY-002", "PY-003", "PY-005", "PY-006", "AI-001", "CI-001"} <= ids
    assert all(f.line if hasattr(f, "line") else True for f in findings)
    pickle_finding = next(f for f in findings if f.rule_id == "PY-001")
    assert pickle_finding.location.file == "app.py"


def test_negative_regex_suppresses_safe_yaml_load(tmp_path):
    (tmp_path / "safe.py").write_text(
        "import yaml\n"
        "def a(raw):\n    return yaml.safe_load(raw)\n"
        "def b(raw):\n    return yaml.load(raw, Loader=yaml.SafeLoader)\n"
    )
    code_rules, _ = patterns.load_rules()
    assert patterns.scan_patterns(tmp_path, code_rules) == []


def test_secret_values_are_masked_and_flagged(fixture_repo):
    root = fixture_repo("vulnerable-python")
    _, secret_rules = patterns.load_rules()
    findings = patterns.scan_secrets(root, secret_rules)
    rule_ids = _rule_ids(findings)
    assert {"SEC-AWS", "SEC-GENERIC"} <= rule_ids
    serialised = str([f.to_dict() for f in findings])
    assert "AKIA7X4QZ2LMN5RTYW3B" not in serialised
    assert "hunter2Sup3rS3cret" not in serialised
    aws = next(f for f in findings if f.rule_id == "SEC-AWS")
    assert aws.metadata["needs_rotation"] is True
    assert aws.metadata["masked"].startswith("AKIA")
    assert aws.location.snippet.count("[REDACTED]") == 1


def test_example_credentials_are_ignored(tmp_path):
    (tmp_path / "conf.py").write_text(
        'AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"\n'
        'API_KEY = "your-api-key-here"\n'
        'PASSWORD = "changeme"\n'
    )
    _, secret_rules = patterns.load_rules()
    assert patterns.scan_secrets(tmp_path, secret_rules) == []


def test_javascript_rules(fixture_repo):
    root = fixture_repo("vulnerable-node")
    code_rules, _ = patterns.load_rules()
    ids = _rule_ids(patterns.scan_patterns(root, code_rules))
    assert {"JS-001", "JS-002", "SH-001"} <= ids


def test_semantic_queue_ranks_risky_files_and_skips_docs(fixture_repo):
    root = fixture_repo("vulnerable-python")
    tasks = semantic.select_tasks(root)
    paths = {task["path"] for task in tasks}
    assert "agent.py" in paths
    assert ".github/workflows/ci.yml" in paths
    assert all(not path.startswith("tests/") for path in paths)
    agent_task = next(task for task in tasks if task["path"] == "agent.py")
    assert any("LLM" in reason or "prompt" in reason for reason in agent_task["reasons"])
    assert agent_task["id"].startswith("SEM-")


def test_semantic_respects_limit(tmp_path):
    for index in range(5):
        (tmp_path / f"auth_module_{index}.py").write_text("def f(x):\n    return x\n")
    assert len(semantic.select_tasks(tmp_path, limit=2)) == 2
