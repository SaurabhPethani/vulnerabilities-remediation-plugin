"""Tell code apart from prose: comments and string literals inside a source file.

A pattern rule that matches the word `eval()` in a docstring, or a shell snippet
quoted in a comment, reports a vulnerability that does not exist. Every sink
rule therefore only fires on a match that starts outside a comment or a string.

This is a lexer for the shapes that appear in source, not a parser: unterminated
constructs end at the end of the file instead of raising, and a language whose
comment syntax is unknown simply gets no spans.
"""
from __future__ import annotations

LINE_COMMENTS = {
    "#": {"python", "ruby", "shell", "yaml", "terraform", "php", "dockerfile"},
    "//": {"javascript", "ruby", "php", "go", "java", "kotlin", "csharp", "terraform"},
}

BLOCK_COMMENT = {"javascript", "php", "go", "java", "kotlin", "csharp", "terraform"}

QUOTES = {
    "python": "'\"",
    "javascript": "'\"`",
    "ruby": "'\"",
    "php": "'\"",
    "go": '"`',
    "java": '"',
    "kotlin": '"',
    "csharp": '"',
    "shell": "'\"",
    "yaml": "'\"",
    "terraform": '"',
    "json": '"',
    "dockerfile": "'\"",
}

TRIPLE_QUOTES = {"python": ('"""', "'''")}
HEREDOC_BLOCK = {"ruby": ("=begin", "=end")}

Span = tuple[int, int]


def _line_end(text: str, start: int) -> int:
    end = text.find("\n", start)
    return len(text) if end == -1 else end


def _has_line_comment(prefix: str, language: str) -> bool:
    return language in LINE_COMMENTS.get(prefix, set())


def prose_spans(text: str, language: str) -> list[Span]:
    """Ranges of `text` covered by comments or string literals."""
    spans: list[Span] = []
    quotes = QUOTES.get(language, "")
    triples = TRIPLE_QUOTES.get(language, ())
    heredoc = HEREDOC_BLOCK.get(language)
    i, n = 0, len(text)
    while i < n:
        char = text[i]

        if triples and text.startswith(triples, i):
            marker = text[i:i + 3]
            close = text.find(marker, i + 3)
            end = n if close == -1 else close + 3
            spans.append((i, end))
            i = end
            continue

        if heredoc and text.startswith(heredoc[0], i) and (i == 0 or text[i - 1] == "\n"):
            close = text.find("\n" + heredoc[1], i)
            end = n if close == -1 else _line_end(text, close + 1)
            spans.append((i, end))
            i = end
            continue

        if _has_line_comment("//", language) and text.startswith("//", i):
            end = _line_end(text, i)
            spans.append((i, end))
            i = end
            continue

        if _has_line_comment("#", language) and char == "#":
            end = _line_end(text, i)
            spans.append((i, end))
            i = end
            continue

        if language in BLOCK_COMMENT and text.startswith("/*", i):
            close = text.find("*/", i + 2)
            end = n if close == -1 else close + 2
            spans.append((i, end))
            i = end
            continue

        if char in quotes:
            j = i + 1
            while j < n:
                if text[j] == "\\" and char != "`":
                    j += 2
                    continue
                if text[j] == char:
                    j += 1
                    break
                if text[j] == "\n" and char in "'\"" and language not in ("python",):
                    break
                j += 1
            spans.append((i, j))
            i = j
            continue

        i += 1
    return spans


def in_prose(offset: int, spans: list[Span]) -> bool:
    """True when `offset` falls inside one of `spans`."""
    return any(start <= offset < end for start, end in spans)
