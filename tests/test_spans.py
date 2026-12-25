"""A rule that matches prose reports a vulnerability that does not exist."""
from vulnlib import patterns, spans


def _scan(root):
    code_rules, _ = patterns.load_rules()
    return patterns.scan_patterns(root, code_rules)


DOCSTRING = '''
"""Replaces a call such as eval(text) with JSON.parse."""


def run(text):
    return eval(text)
'''


def test_a_match_inside_a_docstring_is_not_a_finding(tmp_path):
    path = tmp_path / "run.py"
    path.write_text('"""Never pass a value to eval(text) here."""\n\ndef a(text):\n    return eval(text)\n')

    findings = [f for f in _scan(tmp_path) if f.rule_id == "PY-005"]

    assert [f.location.line for f in findings] == [4]


def test_the_word_eval_in_a_comment_is_not_a_finding(tmp_path):
    (tmp_path / "run.py").write_text("# we removed eval(x) in 2019\ndef a(text):\n    return eval(text)\n")

    findings = [f for f in _scan(tmp_path) if f.rule_id == "PY-005"]

    assert [f.location.line for f in findings] == [3]


def test_a_quoted_snippet_in_a_javascript_comment_is_ignored(tmp_path):
    (tmp_path / "app.js").write_text(
        "// was: eval(req.body.code)\n"
        "const example = 'eval(req.body.code)';\n"
        "eval(req.body.code);\n"
    )

    findings = [f for f in _scan(tmp_path) if f.rule_id == "JS-002"]

    assert [f.location.line for f in findings] == [3]


def test_a_rule_that_targets_data_still_reads_strings(tmp_path):
    """AI-002 looks for an npx command, which lives inside a JSON string."""
    (tmp_path / "mcp.json").write_text('{"args": ["npx -y @modelcontextprotocol/server-filesystem"]}\n')

    ids = {f.rule_id for f in _scan(tmp_path)}

    assert "AI-002" in ids


def test_secret_scanning_still_reads_string_literals(tmp_path):
    (tmp_path / "settings.py").write_text('AWS_KEY = "AKIA7X4QZ2LMN5RTYW3B"\n')
    _, secret_rules = patterns.load_rules()

    findings = patterns.scan_secrets(tmp_path, secret_rules)

    assert {f.rule_id for f in findings} == {"SEC-AWS"}


def test_an_unknown_language_gets_no_suppression():
    assert spans.prose_spans("anything // here", "") == []


def test_spans_cover_comments_and_strings():
    text = 'x = 1  # note\nname = "eval(x)"\n'
    found = spans.prose_spans(text, "python")

    assert spans.in_prose(text.index("# note"), found)
    assert spans.in_prose(text.index("eval(x)"), found)
    assert not spans.in_prose(text.index("x = 1"), found)


def test_an_unterminated_string_swallows_to_the_end_instead_of_raising():
    text = 'a = "unterminated\n'
    found = spans.prose_spans(text, "python")

    assert found and found[0][1] == len(text)
