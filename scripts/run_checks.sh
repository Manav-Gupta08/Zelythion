#!/usr/bin/env bash
# =============================================================================
# Zelythion — Local Quality and Security Verification Script
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

cd "${REPO_ROOT}"

if [ -d "${REPO_ROOT}/.venv/bin" ]; then
    export PATH="${REPO_ROOT}/.venv/bin:${PATH}"
fi

echo "========================================================"
echo " Running Zelythion Code Quality & Test Suite"
echo "========================================================"

echo "[1/4] Running Ruff linter..."
ruff check .

echo "[2/4] Verifying code formatting..."
ruff format --check .

echo "[3/4] Running Mypy static type checker (strict mode)..."
mypy src/ tests/

echo "[4/4] Running Pytest test suite with coverage..."
pytest --cov=zelythion --cov-report=term-missing --cov-fail-under=70

echo "========================================================"
echo " All checks passed successfully!"
echo "========================================================"
