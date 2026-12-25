#!/usr/bin/env bash
# Tag the version main already carries and attach the verified bundle to a Release.
# Called from release.yml twice: once after a release PR merges, and once right
# after the workflow pushes its own bump. Keep it idempotent - a re-run must
# leave an existing tag and release alone and only refresh the assets.
set -euo pipefail

VERSION="${1:?usage: release_publish.sh <version>}"

python3 tools/plugin_release.py verify --root .
python3 tools/plugin_release.py build --root . --out dist
python3 tools/plugin_release.py verify --root . --bundle "$(ls dist/*.zip)"
python3 tools/plugin_release.py notes --root . --version "$VERSION" > dist/notes.md

if git rev-parse -q --verify "refs/tags/v${VERSION}" >/dev/null; then
  echo "tag v${VERSION} already exists; leaving it alone"
else
  git tag -a "v${VERSION}" -m "v${VERSION}"
  git push origin "v${VERSION}"
fi

if gh release view "v${VERSION}" >/dev/null 2>&1; then
  echo "release v${VERSION} already exists; uploading assets"
  gh release upload "v${VERSION}" dist/*.zip dist/*.sha256 dist/manifest.json --clobber
else
  gh release create "v${VERSION}" \
    --title "v${VERSION}" \
    --notes-file dist/notes.md \
    --verify-tag \
    dist/*.zip dist/*.sha256 dist/manifest.json
fi

echo "Published v${VERSION}"
