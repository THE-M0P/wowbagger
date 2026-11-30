#!/usr/bin/env bash
# Local-only installer for the DeepThought fork of Strix.
#
# The fork ships no prebuilt binary and downloads nothing (no curl, no
# release archive): everything is installed from this checkout. This script
# prints the manual install steps and exits 1 to signal "no binary was
# installed" (contract covered by tests/test_install_script.py).
set -euo pipefail

cat <<'EOF'
DeepThought is configured for local-only use.

Nothing to download. Install from this checkout:
  1. uv sync
  2. ./scripts/docker.sh          # builds the deepthought-sandbox:local image
  3. uv pip install -e .
EOF

exit 1
