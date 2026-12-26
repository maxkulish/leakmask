#!/usr/bin/env bash
# Fails if the library pulls in a crate that is not on this list.
set -euo pipefail

manifest="$(dirname "$0")/../Cargo.toml"
allowed="aho-corasick equivalent hashbrown indexmap leakmask memchr proc-macro2
quote regex regex-automata regex-syntax serde serde_core serde_derive
serde_spanned syn toml toml_datetime toml_edit toml_write unicode-ident winnow"

found="$(cargo tree --locked --manifest-path "$manifest" -e normal,build --target all --prefix none --format '{p}' | cut -d' ' -f1 | sort -u)"
extra="$(comm -23 <(echo "$found") <(tr -s ' \n' '\n' <<<"$allowed" | sort -u))"
if [ -n "$extra" ]; then
  echo "crates that are not on the allowed list:"
  echo "$extra"
  exit 1
fi
echo "OK: $(wc -l <<<"$found" | tr -d ' ') crates, all on the allowed list"
