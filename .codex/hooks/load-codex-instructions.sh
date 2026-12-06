#!/usr/bin/env sh
# CODEX.md をセッションの先頭へ渡す。hook の経路では作業を止めない（失敗は何も渡さずに終わる）。

set -eu

repository_root=$(git rev-parse --show-toplevel 2>/dev/null) || exit 0
instructions_path="${repository_root}/CODEX.md"

[ -f "${instructions_path}" ] || exit 0

printf '%s\n\n' '以下はこのリポジトリで Codex に当たる運用の指示です。作業を始める前に従ってください。'
cat "${instructions_path}"
