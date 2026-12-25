import json
from pathlib import Path

from vulnlib import parsers


def write(path: Path, content: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    return path


def _index(packages):
    return {(p.ecosystem, p.name): p for p in packages}


def test_requirements_with_includes_and_hashes(tmp_path):
    write(tmp_path / "base.txt", "flask==2.0.1\n")
    write(
        tmp_path / "requirements.txt",
        "# comment\n-r base.txt\n"
        "django==3.2.0 --hash=sha256:deadbeef\n"
        "requests>=2.0\n"
        "uvicorn\n"
        "-e .\n",
    )
    packages = parsers.parse_requirements(tmp_path / "requirements.txt", tmp_path)
    found = _index(packages)
    assert found[("PyPI", "flask")].version == "2.0.1"
    assert found[("PyPI", "django")].version == "3.2.0"
    assert found[("PyPI", "requests")].version == "2.0"  # declared floor
    assert found[("PyPI", "requests")].declared == ">=2.0"
    assert ("PyPI", "uvicorn") not in found


def test_package_lock_v3(tmp_path):
    lock = {
        "name": "x",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "x"},
            "node_modules/lodash": {"version": "4.17.20"},
            "node_modules/lodash/node_modules/ms": {"version": "2.1.3"},
            "node_modules/dev-only": {"version": "1.0.0", "dev": True},
        },
    }
    write(tmp_path / "package-lock.json", json.dumps(lock))
    found = _index(parsers.parse_package_lock(tmp_path / "package-lock.json", tmp_path))
    assert found[("npm", "lodash")].direct is True
    assert found[("npm", "ms")].direct is False
    assert found[("npm", "dev-only")].scope == "dev"


def test_poetry_lock(tmp_path):
    write(
        tmp_path / "poetry.lock",
        '[[package]]\nname = "django"\nversion = "3.2.0"\ncategory = "main"\n\n'
        '[[package]]\nname = "pytest"\nversion = "7.0.0"\ncategory = "dev"\n',
    )
    found = _index(parsers.parse_poetry_lock(tmp_path / "poetry.lock", tmp_path))
    assert found[("PyPI", "django")].scope == "runtime"
    assert found[("PyPI", "pytest")].scope == "dev"


def test_pyproject_pep621_and_poetry(tmp_path):
    write(
        tmp_path / "pyproject.toml",
        '[project]\nname = "x"\ndependencies = ["django==3.2.0", "requests>=2.0"]\n'
        '[project.optional-dependencies]\ntest = ["pytest==7.0.0"]\n'
        '[tool.poetry.dependencies]\nflask = "^2.0.1"\n',
    )
    found = _index(parsers.parse_pyproject(tmp_path / "pyproject.toml", tmp_path))
    assert found[("PyPI", "django")].version == "3.2.0"
    assert found[("PyPI", "django")].declared == "==3.2.0"
    assert found[("PyPI", "pytest")].scope == "dev"
    assert found[("PyPI", "requests")].version == "2.0"
    assert found[("PyPI", "flask")].version == "2.0.1"


def test_go_mod_require_block(tmp_path):
    write(
        tmp_path / "go.mod",
        "module example.com/x\n\ngo 1.22\n\nrequire (\n"
        "\tgithub.com/gin-gonic/gin v1.6.3\n"
        "\tgolang.org/x/text v0.3.5 // indirect\n)\n",
    )
    found = _index(parsers.parse_go_mod(tmp_path / "go.mod", tmp_path))
    assert found[("Go", "github.com/gin-gonic/gin")].direct is True
    assert found[("Go", "golang.org/x/text")].direct is False


def test_cargo_lock(tmp_path):
    write(tmp_path / "Cargo.lock", '[[package]]\nname = "time"\nversion = "0.1.44"\n')
    found = _index(parsers.parse_cargo_lock(tmp_path / "Cargo.lock", tmp_path))
    assert found[("crates.io", "time")].version == "0.1.44"


def test_gemfile_lock(tmp_path):
    write(
        tmp_path / "Gemfile.lock",
        "GEM\n  remote: https://rubygems.org/\n  specs:\n"
        "    rack (2.2.3)\n      json\n    rails (6.0.0)\n\nPLATFORMS\n  ruby\n",
    )
    found = {p.name for p in parsers.parse_gemfile_lock(tmp_path / "Gemfile.lock", tmp_path)}
    assert found == {"rack", "rails"}


def test_composer_lock(tmp_path):
    write(
        tmp_path / "composer.lock",
        json.dumps({"packages": [{"name": "monolog/monolog", "version": "v2.0.0"}],
                    "packages-dev": [{"name": "phpunit/phpunit", "version": "v9.0.0"}]}),
    )
    found = _index(parsers.parse_composer_lock(tmp_path / "composer.lock", tmp_path))
    assert found[("Packagist", "monolog/monolog")].version == "2.0.0"
    assert found[("Packagist", "phpunit/phpunit")].scope == "dev"


def test_pom_namespaces(tmp_path):
    write(
        tmp_path / "pom.xml",
        """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <dependencies>
    <dependency><groupId>org.apache.logging.log4j</groupId><artifactId>log4j-core</artifactId><version>2.14.0</version></dependency>
    <dependency><groupId>x</groupId><artifactId>y</artifactId><version>${z}</version></dependency>
  </dependencies>
</project>""",
    )
    found = _index(parsers.parse_pom(tmp_path / "pom.xml", tmp_path))
    assert found[("Maven", "org.apache.logging.log4j:log4j-core")].version == "2.14.0"
    assert ("Maven", "x:y") not in found


def test_yarn_and_pnpm(tmp_path):
    write(tmp_path / "yarn.lock", 'lodash@^4.17.20:\n  version "4.17.20"\n  resolved "x"\n')
    write(tmp_path / "pnpm-lock.yaml", "packages:\n\n  /lodash@4.17.20:\n    version: 4.17.20\n")
    assert {p.name for p in parsers.parse_yarn_lock(tmp_path / "yarn.lock", tmp_path)} == {"lodash"}
    assert {p.name for p in parsers.parse_pnpm_lock(tmp_path / "pnpm-lock.yaml", tmp_path)} == {"lodash"}


def test_discover_prefers_lockfile_over_manifest(tmp_path):
    write(tmp_path / "package.json", json.dumps({"dependencies": {"lodash": "^4.17.0"}}))
    write(tmp_path / "package-lock.json", json.dumps({
        "lockfileVersion": 3, "packages": {"": {}, "node_modules/lodash": {"version": "4.17.20"}}
    }))
    packages, manifests, warnings = parsers.discover(tmp_path)
    assert [(p.name, p.version) for p in packages] == [("lodash", "4.17.20")]
    assert manifests["npm"] == ["package-lock.json"]
    assert warnings == []


def test_discover_skips_node_modules_and_survives_bad_file(tmp_path):
    write(tmp_path / "node_modules/x/package.json", json.dumps({"dependencies": {"evil": "1.0.0"}}))
    write(tmp_path / "broken/package-lock.json", "{not json")
    packages, _, warnings = parsers.discover(tmp_path)
    assert packages == []
    assert any("broken/package-lock.json" in w for w in warnings)


def test_lockfile_rows_inherit_the_declaration_that_matches_them(tmp_path):
    """The lockfile pins the version, the manifest says how it is declared."""
    write(tmp_path / "package.json", json.dumps({
        "dependencies": {"postcss": "8.5.1", "next-auth": "5.0.0-beta.25"},
    }))
    write(tmp_path / "package-lock.json", json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "app"},
            "node_modules/postcss": {"version": "8.4.31"},
            "node_modules/next-auth": {"version": "5.0.0-beta.25"},
        },
    }))
    found = _index(parsers.discover(tmp_path)[0])

    # 8.4.31 is a different copy of postcss from the one package.json declares.
    assert found[("npm", "postcss")].direct is True
    assert found[("npm", "postcss")].declared is None

    assert found[("npm", "next-auth")].direct is True
    assert found[("npm", "next-auth")].declared == "5.0.0-beta.25"
    assert found[("npm", "next-auth")].declared_in == "package.json"


def test_stale_lockfile_is_reported_because_the_scan_describes_the_wrong_version(tmp_path):
    """package.json declaring ^6 while the lockfile holds 5.x means the next install differs."""
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"next-auth": "^6.0.0"}}))
    (tmp_path / "package-lock.json").write_text(json.dumps({
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"next-auth": "^6.0.0"}},
            "node_modules/next-auth": {"version": "5.0.0-beta.25"},
        },
    }))

    packages, _, warnings = parsers.discover(tmp_path)

    assert len(packages) == 1 and packages[0].version == "5.0.0-beta.25"
    stale = [w for w in warnings if "match no lockfile entry" in w]
    assert stale, warnings
    assert "next-auth ^6.0.0" in stale[0]
    assert "run the package manager and rescan" in stale[0]


def test_matching_declaration_is_not_reported_as_stale(fixture_repo):
    _, _, warnings = parsers.discover(fixture_repo("vulnerable-node"))
    assert not [w for w in warnings if "match no lockfile entry" in w], warnings
