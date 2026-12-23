#!/usr/bin/env python3
"""Generate and verify a build-provenance manifest for license-analyzer-rs.

Usage:
  scripts/build-provenance.py build [--profile release] [--features a,b]
                                    [--offline] [--out PATH]
  scripts/build-provenance.py verify MANIFEST [--binary PATH]

The manifest records what was built, from which exact source and toolchain, and
which artifact was produced. `verify` recomputes the values at the current
checkout and checks the artifact hash and embedded build stamp.

This is *not* a claim of bit-reproducible builds. The "coverage" section of the
manifest lists what is covered by the digests and what is not (environment
variables, target-dir state, the linker, network state).
"""
import argparse
import copy
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_VERSION = "1"
STAMP = re.compile(
    r"commit (?P<commit>[0-9a-fA-F]{40,64}|unknown), "
    r"dirty (?P<dirty>true|false|unknown), "
    r"profile (?P<profile>[A-Za-z0-9_-]+)"
)


def fail(message):
    print(f"build-provenance: {message}", file=sys.stderr)
    sys.exit(1)


def git(*args, check=True):
    result = subprocess.run(
        ["git", "-C", str(ROOT), *args], capture_output=True, text=True
    )
    if check and result.returncode != 0:
        fail(f"git {' '.join(args)}: {result.stderr.strip()}")
    return result.stdout.strip() if result.returncode == 0 else None


def sha256_bytes(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def normalize_repository(repo):
    value = (repo or "").strip().lower()
    if value.startswith("git@github.com:"):
        value = "https://github.com/" + value[len("git@github.com:"):]
    return value.rstrip("/").removesuffix(".git")


def repository():
    return git("remote", "get-url", "origin", check=False) or ""


def require_project_repository():
    toplevel = git("rev-parse", "--show-toplevel")
    if Path(toplevel).resolve() != ROOT:
        fail(
            f"git top level {toplevel} is not the project root {ROOT}; "
            "refusing to record another repository's identity"
        )
    if not repository():
        fail("no origin remote; repository identity is unknown")


def head():
    value = git("rev-parse", "HEAD")
    if not re.fullmatch(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}", value):
        fail(f"HEAD {value!r} is not a full SHA")
    return value


def dirty():
    return bool(git("status", "--porcelain", "--untracked-files=normal"))


def tracked_files():
    raw = subprocess.run(
        ["git", "-C", str(ROOT), "ls-files", "-z"],
        capture_output=True,
        check=True,
    ).stdout
    return sorted(name for name in raw.decode("utf-8", "surrogateescape").split("\0") if name)


def source_digest():
    digest = hashlib.sha256()
    files = tracked_files()
    for name in files:
        data = (ROOT / name).read_bytes()
        encoded = name.encode("utf-8", "surrogateescape")
        digest.update(len(encoded).to_bytes(8, "little"))
        digest.update(encoded)
        digest.update(len(data).to_bytes(8, "little"))
        digest.update(data)
    return "sha256:" + digest.hexdigest(), len(files)


def cargo_lock_digest():
    path = ROOT / "Cargo.lock"
    if not path.exists():
        fail("Cargo.lock is missing; --locked builds need it")
    return sha256_file(path)


def toolchain():
    rustc = subprocess.run(["rustc", "-vV"], capture_output=True, text=True)
    if rustc.returncode != 0:
        fail("rustc -vV failed")
    info = {}
    for line in rustc.stdout.splitlines():
        if ":" in line:
            key, value = line.split(":", 1)
            info[key.strip()] = value.strip()
    cargo = subprocess.run(["cargo", "-V"], capture_output=True, text=True)
    if cargo.returncode != 0:
        fail("cargo -V failed")
    return {
        "rustc": rustc.stdout.strip(),
        "rustc_release": info.get("release", "unknown"),
        "cargo": cargo.stdout.strip(),
        "target_triple": info.get("host", "unknown"),
    }


def target_dir():
    return Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()


def artifact_path(profile):
    directory = target_dir() / ("release" if profile == "release" else "debug")
    return directory / "license-analyzer"


def version_stamp(binary):
    result = subprocess.run([str(binary), "--version"], capture_output=True, text=True)
    if result.returncode != 0:
        fail(f"{binary} --version failed: {result.stderr.strip()}")
    return result.stdout.splitlines()[0].strip()


def parse_stamp(stamp):
    match = STAMP.search(stamp)
    if not match:
        fail(f"unreadable build stamp: {stamp!r}")
    return match.groupdict()


def build(args):
    require_project_repository()
    head_before = head()
    if dirty():
        fail("the worktree is not clean; a formal build must start from a clean tree")
    digest_before, file_count = source_digest()
    lock_before = cargo_lock_digest()
    tool = toolchain()
    command = ["cargo", "build", "--locked", "-p", "license-cli"]
    if args.profile == "release":
        command.append("--release")
    if args.features:
        command += ["--features", args.features]
    if args.offline:
        command.append("--offline")
    print(f"build-provenance: {' '.join(command)}", file=sys.stderr)
    result = subprocess.run(command, cwd=ROOT)
    if result.returncode != 0:
        fail(f"build failed with exit {result.returncode}")
    head_after = head()
    dirty_after = dirty()
    if head_after != head_before:
        fail(f"HEAD changed during the build: {head_before} -> {head_after}")
    if dirty_after:
        fail("the worktree became dirty during the build")
    digest_after, _ = source_digest()
    lock_after = cargo_lock_digest()
    if digest_after != digest_before or lock_after != lock_before:
        fail("the source inputs changed during the build")
    artifact = artifact_path(args.profile)
    if not artifact.exists():
        fail(f"artifact {artifact} does not exist")
    stamp = version_stamp(artifact)
    parsed = parse_stamp(stamp)
    if parsed["commit"].lower() != head_before.lower():
        fail(f"artifact stamp commit {parsed['commit']} is not HEAD {head_before}")
    if parsed["dirty"] != "false":
        fail(f"artifact was built from a dirty tree: {stamp}")
    if parsed["profile"] != args.profile:
        fail(f"artifact profile {parsed['profile']} is not {args.profile}")
    try:
        artifact_rel = str(artifact.relative_to(ROOT))
    except ValueError:
        artifact_rel = str(artifact)
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "generator": "license-analyzer-rs/scripts/build-provenance.py",
        "repository": repository(),
        "git": {
            "commit": head_before,
            "tree": git("rev-parse", "HEAD^{tree}"),
            "head_before": head_before,
            "head_after": head_after,
            "dirty_before": False,
            "dirty_after": dirty_after,
            "worktree": str(ROOT),
        },
        "source": {
            "tracked_files": file_count,
            "input_digest": digest_before,
            "cargo_lock_digest": lock_before,
        },
        "toolchain": tool,
        "build": {
            "profile": args.profile,
            "features": args.features or "default",
            "offline": args.offline,
            "command": command,
        },
        "artifact": {
            "path": artifact_rel,
            "sha256": sha256_file(artifact),
            "bytes": artifact.stat().st_size,
            "version_stamp": stamp,
        },
        "coverage": {
            "included": [
                "every tracked source file (path + content) in input_digest",
                "Cargo.lock content",
                "git commit and tree object ids",
                "rustc -vV (release, host triple, LLVM) and cargo -V",
                "the exact cargo command line, profile and feature selection",
                "the produced artifact SHA-256 and its embedded build stamp",
            ],
            "excluded": [
                "untracked and ignored files (a formal build requires a clean tree)",
                "environment variables other than CARGO_TARGET_DIR",
                "the linker, system libraries and target-dir contents",
                "network state (crates are resolved from Cargo.lock; --offline forbids fetching)",
                "wall-clock time and filesystem metadata",
            ],
            "reproducible_build_claim": False,
        },
    }
    out = Path(args.out) if args.out else target_dir() / "provenance" / "build-manifest.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"build-provenance: manifest written to {out}")
    return 0


def require_field(doc, path):
    value = doc
    for part in path.split("."):
        if not isinstance(value, dict) or part not in value:
            fail(f"manifest is missing {path}")
        value = value[part]
    return value


def manifest_field_problems(manifest, stamp, tree, artifact_sha, artifact_bytes):
    """Descriptive fields that must agree with the measured artifact.

    Hashing alone cannot prove who produced an artifact; these checks only make
    the manifest internally consistent with the binary and checkout.
    """

    def field(path):
        value = manifest
        for part in path.split("."):
            if not isinstance(value, dict) or part not in value:
                return None
            value = value[part]
        return value

    match = STAMP.search(stamp)
    if not match:
        return ["the artifact build stamp is unreadable"]
    parsed = match.groupdict()
    problems = []
    if parsed["profile"] != field("build.profile"):
        problems.append(
            f"build.profile {field('build.profile')!r} does not match the stamp "
            f"profile {parsed['profile']!r}"
        )
    if field("artifact.sha256") != artifact_sha:
        problems.append("artifact.sha256 does not match the artifact")
    if field("artifact.bytes") != artifact_bytes:
        problems.append("artifact.bytes does not match the artifact size")
    if field("git.tree") != tree:
        problems.append("git.tree does not match HEAD^{tree}")
    if field("coverage.reproducible_build_claim") is not False:
        problems.append("the manifest must not claim a reproducible build")
    command = field("build.command")
    if not isinstance(command, list) or command[:2] != ["cargo", "build"]:
        problems.append("build.command is not a cargo build command")
    if not isinstance(field("build.features"), str):
        problems.append("build.features is missing")
    if not isinstance(field("build.offline"), bool):
        problems.append("build.offline is missing")
    return problems


def self_test():
    manifest = {
        "build": {
            "profile": "release",
            "features": "default",
            "offline": True,
            "command": ["cargo", "build", "--locked"],
        },
        "artifact": {"bytes": 10, "sha256": "sha256:abc"},
        "git": {"tree": "tree"},
        "coverage": {"reproducible_build_claim": False},
    }
    stamp = (
        "license-analyzer 0.1.0 (commit "
        + "a" * 40
        + ", dirty false, profile release)"
    )
    if manifest_field_problems(manifest, stamp, "tree", "sha256:abc", 10):
        fail("the valid fixture was rejected")

    def mutate(path, value):
        changed = copy.deepcopy(manifest)
        node = changed
        parts = path.split(".")
        for part in parts[:-1]:
            node = node[part]
        node[parts[-1]] = value
        return changed

    mutations = [
        ("build.profile", "debug"),
        ("artifact.bytes", 11),
        ("artifact.sha256", "sha256:def"),
        ("git.tree", "other"),
        ("coverage.reproducible_build_claim", True),
        ("build.command", ["echo"]),
        ("build.features", None),
        ("build.offline", None),
    ]
    for path, value in mutations:
        if not manifest_field_problems(
            mutate(path, value), stamp, "tree", "sha256:abc", 10
        ):
            fail(f"self-test: {path} mutation was accepted")
    print("build-provenance: self-test passed")
    return 0


def verify(args):
    path = Path(args.manifest)
    if not path.exists():
        fail(f"manifest {path} does not exist")
    try:
        manifest = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        fail(f"manifest is not valid JSON: {exc}")
    if manifest.get("schema_version") != SCHEMA_VERSION:
        fail(f"unsupported manifest schema {manifest.get('schema_version')!r}")
    require_project_repository()
    recorded_repository = require_field(manifest, "repository")
    if normalize_repository(recorded_repository) != normalize_repository(repository()):
        fail(
            f"manifest is for repository {recorded_repository!r} but this checkout is "
            f"{repository()!r}"
        )
    commit = require_field(manifest, "git.commit")
    current_head = head()
    if current_head.lower() != commit.lower():
        fail(f"manifest is for commit {commit} but HEAD is {current_head}")
    if require_field(manifest, "git.head_before").lower() != commit.lower():
        fail("manifest head_before does not match its commit")
    if require_field(manifest, "git.head_after").lower() != commit.lower():
        fail("manifest head_after does not match its commit (HEAD moved during the build)")
    if require_field(manifest, "git.dirty_after") is not False:
        fail("manifest records a dirty worktree")
    if dirty():
        fail("the worktree is dirty; the recorded provenance no longer describes it")
    digest, files = source_digest()
    if digest != require_field(manifest, "source.input_digest"):
        fail("the tracked source content differs from the manifest")
    if files != require_field(manifest, "source.tracked_files"):
        fail("the tracked file count differs from the manifest")
    if cargo_lock_digest() != require_field(manifest, "source.cargo_lock_digest"):
        fail("Cargo.lock differs from the manifest")
    tool = toolchain()
    for key in ("rustc", "cargo", "target_triple"):
        if tool[key] != require_field(manifest, f"toolchain.{key}"):
            fail(f"toolchain.{key} differs from the manifest")
    artifact = Path(args.binary) if args.binary else ROOT / require_field(manifest, "artifact.path")
    if not artifact.exists():
        fail(f"artifact {artifact} does not exist")
    if sha256_file(artifact) != require_field(manifest, "artifact.sha256"):
        fail(f"artifact {artifact} does not match the manifest SHA-256")
    stamp = version_stamp(artifact)
    if stamp != require_field(manifest, "artifact.version_stamp"):
        fail(f"artifact stamp {stamp!r} differs from the manifest")
    parsed = parse_stamp(stamp)
    if parsed["commit"].lower() != commit.lower() or parsed["dirty"] != "false":
        fail(f"artifact stamp does not describe the manifest commit: {stamp}")
    problems = manifest_field_problems(
        manifest,
        stamp,
        git("rev-parse", "HEAD^{tree}"),
        sha256_file(artifact),
        artifact.stat().st_size,
    )
    if problems:
        fail("; ".join(problems))
    print(
        "build-provenance: verified "
        f"{artifact} at {commit} ({require_field(manifest, 'build.profile')}, "
        f"{tool['target_triple']})"
    )
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("self-test")
    build_parser = sub.add_parser("build")
    build_parser.add_argument("--profile", choices=["debug", "release"], default="release")
    build_parser.add_argument("--features")
    build_parser.add_argument("--offline", action="store_true")
    build_parser.add_argument("--out")
    verify_parser = sub.add_parser("verify")
    verify_parser.add_argument("manifest")
    verify_parser.add_argument("--binary")
    args = parser.parse_args()
    if args.command == "self-test":
        return self_test()
    if args.command == "build":
        return build(args)
    if args.command == "verify":
        return verify(args)
    parser.error("a command is required")



if __name__ == "__main__":
    sys.exit(main())
