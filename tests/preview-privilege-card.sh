#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd "$(dirname "$0")/.." && pwd)"
cd "$repo_dir"
mkdir -p .privilege-build/ui-preview
touch .privilege-build/ui-preview/.nobackup
QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software \
  qml6 -I tests/fixtures/privilege-card-preview \
  tests/fixtures/privilege-card-preview/EndPreview.qml
QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software \
  qml6 -I tests/fixtures/privilege-card-preview \
  tests/fixtures/privilege-card-preview/AccentProbe.qml
