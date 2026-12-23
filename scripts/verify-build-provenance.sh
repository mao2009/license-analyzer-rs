#!/usr/bin/env bash
# Regression check for embedded build provenance (commit, dirty, profile).
#
# It copies the current working tree (including uncommitted changes) to a
# temporary git repository and performs consecutive builds without cleaning.
# A stale commit or dirty flag fails the check.
#
# Usage: scripts/verify-build-provenance.sh
set -euo pipefail

REPO=$(cd "$(dirname "$0")/.." && pwd)
TMP=$(mktemp -d)
TARGET="$TMP/target"
cleanup() {
  rm -rf "$TMP"
}
trap cleanup EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

# Copy the working tree, not the committed tree: the fix under test may be
# uncommitted. .git and build output are excluded by --exclude-standard.
copy_tree() {
  local dest=$1
  mkdir -p "$dest"
  cd "$REPO"
  git ls-files -co --exclude-standard -z |
    while IFS= read -r -d '' file; do
      mkdir -p "$dest/$(dirname "$file")"
      cp -p "$file" "$dest/$file"
    done
}

build() {
  local dir=$1
  (cd "$dir" && CARGO_TARGET_DIR="$TARGET" cargo build -q -p license-cli)
}

version() {
  "$TARGET/debug/license-analyzer" --version | head -1
}

PROJECT="$TMP/project"
copy_tree "$PROJECT"
cd "$PROJECT"
git init -q
git config user.email provenance@example.invalid
git config user.name provenance
git add -A
git commit -qm "initial"

echo "== first build"
build "$PROJECT"
FIRST=$(git rev-parse HEAD)
OUT=$(version)
echo "$OUT"
case "$OUT" in *"commit $FIRST"*) ;; *) fail "first build did not record $FIRST" ;; esac
case "$OUT" in *"dirty false"*) ;; *) fail "clean tree reported as dirty" ;; esac
case "$OUT" in *"profile debug"*) ;; *) fail "profile not recorded" ;; esac

echo "== commit without clean: the embedded commit must follow HEAD"
git commit -q --allow-empty -m second
SECOND=$(git rev-parse HEAD)
[ "$FIRST" != "$SECOND" ] || fail "empty commit did not move HEAD"
build "$PROJECT"
OUT=$(version)
echo "$OUT"
case "$OUT" in *"commit $SECOND"*) ;; *) fail "stale commit after rebuild: $OUT" ;; esac
case "$OUT" in *"commit $FIRST"*) fail "old commit still embedded: $OUT" ;; esac

echo "== dirty tree is detected"
echo "untracked" >untracked.txt
printf '\n// provenance regression marker\n' >>crates/license-core/src/lib.rs
build "$PROJECT"
OUT=$(version)
echo "$OUT"
case "$OUT" in *"dirty true"*) ;; *) fail "dirty worktree reported as clean: $OUT" ;; esac
git checkout -q -- crates/license-core/src/lib.rs
rm -f untracked.txt

echo "== untracked-only change is detected"
build "$PROJECT"
OUT=$(version)
echo "$OUT"
case "$OUT" in *"dirty false"*) ;; *) fail "clean tree not reported clean: $OUT" ;; esac
echo "only untracked" >untracked-only.txt
build "$PROJECT"
OUT=$(version)
echo "$OUT"
case "$OUT" in *"dirty true"*) ;; *) fail "untracked-only change not detected: $OUT" ;; esac
rm -f untracked-only.txt
build "$PROJECT"
OUT=$(version)
echo "$OUT"
case "$OUT" in *"dirty false"*) ;; *) fail "clean tree not detected after removing the file: $OUT" ;; esac

echo "== detached HEAD"
git checkout -q --detach
build "$PROJECT"
OUT=$(version)
echo "$OUT"
case "$OUT" in *"commit $SECOND"*) ;; *) fail "detached HEAD commit wrong: $OUT" ;; esac

echo "== packed refs"
git checkout -q -b provenance-branch
git pack-refs --all
git commit -q --allow-empty -m packed
PACKED=$(git rev-parse HEAD)
build "$PROJECT"
OUT=$(version)
echo "$OUT"
case "$OUT" in *"commit $PACKED"*) ;; *) fail "packed-ref commit wrong: $OUT" ;; esac

echo "== linked worktree"
WORKTREE="$TMP/worktree"
git worktree add -q --detach "$WORKTREE" "$SECOND"
build "$WORKTREE"
OUT=$(version)
echo "$OUT"
case "$OUT" in *"commit $SECOND"*) ;; *) fail "worktree commit wrong: $OUT" ;; esac
git worktree remove --force "$WORKTREE"

echo "== no git information: unknown, never a guess"
NOGIT="$TMP/nogit"
copy_tree "$NOGIT"
rm -rf "$NOGIT/.git"
build "$NOGIT"
OUT=$(version)
echo "$OUT"
case "$OUT" in *"commit unknown"*) ;; *) fail "source without git must be unknown: $OUT" ;; esac

echo "== foreign repository: must not borrow the enclosing HEAD"
FOREIGN="$TMP/foreign"
mkdir -p "$FOREIGN/vendor"
cd "$FOREIGN"
git init -q
git config user.email foreign@example.invalid
git config user.name foreign
echo "not ours" >README.md
git add -A
git commit -qm foreign
copy_tree "$FOREIGN/vendor/license-analyzer-rs"
rm -rf "$FOREIGN/vendor/license-analyzer-rs/.git"
build "$FOREIGN/vendor/license-analyzer-rs"
OUT=$(version)
echo "$OUT"
FOREIGN_HEAD=$(git rev-parse HEAD)
case "$OUT" in *"commit unknown"*) ;; *) fail "foreign repository HEAD was borrowed: $OUT (foreign $FOREIGN_HEAD)" ;; esac

echo "== build provenance regression passed"
