#!/usr/bin/env bash

# Builds docs/squirrel-guide.pdf: a cover page, then every md/NN-*.md in order.
# Run it with `./.taskfile docs` (macOS or Linux): the tools and fonts come from docs/guide/devbox.json.

set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."

version=$(sed -nE 's/^const VERSION: &str = "([^"]+)";.*/\1/p' src/main.rs)
edition=$(sed -nE 's/^edition = "([^"]+)".*/\1/p' Cargo.toml)
rust=$(sed -nE 's/^- \*\*Rust toolchain:\*\* `([^`]+)`.*/\1/p' AGENTS.md)
if [[ -z "$version" || -z "$edition" || -z "$rust" ]]; then
  echo "❌ cover page: VERSION (src/main.rs), edition (Cargo.toml) or Rust toolchain (AGENTS.md) not found" >&2
  exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

pandoc md/[0-9][0-9]-*.md --from gfm --to html5 --no-highlight --toc --toc-depth=1 \
  --template docs/guide/template.html --metadata title="Squirrel (sq)" \
  -V version="$version" -V edition="$edition" -V rust="$rust" --output "$tmp/chapters.html"
# all chapters are one document here: a link into another chapter is a link within it
sed -E 's|href="(\./)?[0-9][0-9]-[a-z-]+\.md#|href="#|g' "$tmp/chapters.html" > "$tmp/guide.html"
# any other relative link would lead into the temporary folder, whose name makes every PDF a different file
if grep -oE 'href="[^#"][^"]*"' "$tmp/guide.html" | grep -vE '"(https?|mailto):' >&2; then
  echo "❌ these links lead nowhere in the PDF" >&2
  exit 1
fi
weasyprint --quiet --stylesheet docs/guide/style.css "$tmp/guide.html" "$tmp/guide.pdf"
mv "$tmp/guide.pdf" docs/squirrel-guide.pdf
echo "✅ docs/squirrel-guide.pdf (v$version)"
