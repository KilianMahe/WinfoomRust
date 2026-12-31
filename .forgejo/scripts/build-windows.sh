#!/bin/sh
# Construit winfoomrust.exe depuis Linux et contrôle le résultat.
set -eu
TARGET=x86_64-pc-windows-gnu
cargo build --release --locked --target "$TARGET"
EXE="target/$TARGET/release/winfoomrust.exe"

x86_64-w64-mingw32-objdump -h "$EXE" | grep -q '\.rsrc' ||
  { echo "L'icône est absente de l'exécutable." >&2; exit 1; }
# Ces bibliothèques n'existent pas sur un PC Windows ordinaire
if x86_64-w64-mingw32-objdump -p "$EXE" | grep -iE 'DLL Name: (libgcc|libstdc|libwinpthread)'; then
  echo "L'exécutable dépend de bibliothèques MinGW." >&2
  exit 1
fi
ls -l "$EXE"
