# Ecosystems, parsers and rules

## Supported manifests

A lockfile is authoritative for the version. When both a manifest and a lockfile exist for the same
ecosystem, the manifest rows are dropped so the same package is not reported twice at two versions —
but the declaration they carried is kept: a lockfile row whose version satisfies a manifest
declaration is marked direct and remembers which manifest declared it (`declared_in`), so an exact
pin can still be edited in `package.json`. A lockfile can hold several copies of one name; only the
copy a declaration matches is edited through it.

| Ecosystem | Files read | Notes |
| --- | --- | --- |
| npm | `package-lock.json` (v1-v3), `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `package.json` | Lockfiles give exact versions and direct/transitive split. `package.json` alone yields declared floors. |
| PyPI | `requirements*.txt` (with `-r` includes), `poetry.lock`, `Pipfile.lock`, `uv.lock`, `pyproject.toml` | Poetry `^`/`~` ranges are read as their declared floor when no lockfile exists. |
| Go | `go.mod` | `// indirect` marks transitive. `go.sum` is not needed. A direct `require` line is edited in place (the `v` prefix is part of the line, not the version); run `go mod tidy` after. |
| crates.io | `Cargo.lock` | `Cargo.toml` ranges are not read; run `cargo generate-lockfile` first. |
| RubyGems | `Gemfile.lock` | `Gemfile` ranges are not read. |
| Packagist | `composer.lock` | `composer.json` ranges are not read. |
| Maven | `pom.xml` | Only literal `<version>`; property placeholders and BOM-managed versions are skipped. A literal version is edited in place. |
| NuGet | `packages.lock.json`, `*.csproj` | `PackageReference` must carry a literal `Version`, which can be edited in place; rows from `packages.lock.json` need `dotnet restore`. |

The rule for what is automated: a version written literally in a manifest (`package.json`, `requirements.txt`,
`pyproject.toml`, `go.mod` require lines, `pom.xml`, `*.csproj`, `composer.json`, `Cargo.toml`) is edited in
place. A version that only a lockfile decides (`Cargo.lock`, `Gemfile.lock`, `composer.lock`,
`packages.lock.json`, and any range the manifest only floors) is left to the package manager and reported for a
human, because a hand-edited lockfile carries checksums that will not match.

Skipped by design: `node_modules`, `vendor`, `dist`, `build`, `.venv`, `target`, `site-packages`,
generated code, minified bundles. A lockfile over 8 MB is ignored.

## OSV ecosystems

The query sends `{name, version, ecosystem}`. Ecosystem strings must match OSV exactly:
`npm`, `PyPI`, `Go`, `crates.io`, `RubyGems`, `Maven`, `Packagist`, `NuGet`, `Hex`, `Pub`.
An ecosystem the tool parses but OSV does not know returns no advisories; the report still lists the
inventory, so the gap is visible.

## Static rules

`scripts/vulnlib/rules/patterns.json` — code patterns. Fields:

```json
{
  "id": "PY-001",
  "title": "Untrusted data passed to pickle deserialization",
  "severity": "high",
  "cwe": ["CWE-502"],
  "languages": ["python"],
  "regex": "\\bpickle\\.loads?\\s*\\(",
  "negative_regex": "SafeLoader",
  "path_regex": "(optional) glob-ish regex on the relative path",
  "message": "why it matters",
  "fix": "what to do instead",
  "tags": ["deserialization"]
}
```

`negative_regex` is evaluated against the same line and suppresses the match. Keep rules
high-precision: a noisy rule trains reviewers to ignore the report.

`scripts/vulnlib/rules/secrets.json` — credential shapes. `SEC-GENERIC` additionally requires
`entropy_min` over the captured group and honours a shared `placeholder_regex`, so example values
are not reported. Matches are stored masked, with a SHA-256 fingerprint and length only.

Adding a rule: add JSON, run `python3 -m pytest tests/test_patterns_semantic.py` (it asserts the
fixture rules fire and that safe look-alikes do not), and keep the rule id stable — PR bodies and
suppressions reference it.

## Adding a parser

1. Write `parse_<format>(path, root) -> list[Package]` in `vulnlib/parsers.py`.
2. Set `direct` correctly: it decides whether a manifest edit is safe. If a package's exact
   version is not declared in a file you can edit, it is not direct-editable — leave `declared=None`.
3. Register the filename in `PARSERS` (or the suffix branches in `discover`).
4. Raise on malformed input instead of returning `[]`; `discover` turns that into a warning.
5. Add a fixture test.

## Adding a remediator editor

`remediate.py` edits manifests only when the change is mechanical:

- requirements: replaces `name==old` with `name==new`, preserving markers and hashes.
- pyproject/package.json/composer/Cargo: replaces only the matched constraint, preserving the
  operator (`^`, `~`, `>=`).
- go.mod and pom.xml: literal version replacement in the matching require/dependency block.

Each editor must re-parse the file before writing (JSON/TOML/XML) and return
`(changed, description)`. If the constraint cannot be matched exactly, return `False` with a reason;
never guess. Everything else belongs in a hand-authored patch recorded with `record_fix.py`.

## Cloning a private repository without leaking the token

```bash
GIT_TERMINAL_PROMPT=0 git \
  -c credential.helper= \
  -c http.extraHeader="Authorization: Basic $(printf 'x-access-token:%s' "$GITHUB_TOKEN" | base64 | tr -d '\n')" \
  clone -q --depth 1 https://github.com/<owner>/<repo>.git <dir>
```

The token stays in the shell substitution, not in the URL or the reflog. `gitops.py` uses the same
idea through `GIT_CONFIG_*` environment variables so it never appears in argv.

## Limits worth stating in every PR

- Files without a supported parser are invisible to dependency scanning.
- Vendored and generated code is skipped.
- Static rules are regex-based: they find shapes, not data flow.
- The model review queue is ranked by heuristics; a file outside the queue can still be vulnerable.
- Advisories lag disclosure. Absence of a finding is not proof of absence.
