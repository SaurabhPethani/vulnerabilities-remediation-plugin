import shutil
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = REPO_ROOT / "skills" / "vuln-remediation" / "scripts"
TOOLS = REPO_ROOT / "tools"
sys.path.insert(0, str(SCRIPTS))
sys.path.insert(0, str(TOOLS))


@pytest.fixture
def fixture_repo(tmp_path):
    def _copy(name: str) -> Path:
        target = tmp_path / name
        shutil.copytree(REPO_ROOT / "tests" / "fixtures" / name, target)
        return target

    return _copy
