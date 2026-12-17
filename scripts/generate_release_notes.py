#!/usr/bin/env python3
"""Generate GitHub Release notes matching the IlPanda 1.0.0 release style."""

from __future__ import annotations

import argparse
import os
import re
import subprocess
from collections import defaultdict
from pathlib import Path


def git_output(args: list[str], cwd: Path) -> str:
    res = subprocess.run(
        ["git", *args],
        cwd=cwd,
        check=False,
        capture_output=True,
        text=True,
    )
    return res.stdout.strip() if res.returncode == 0 else ""


def extract_changelog_bullets(changelog_path: Path, version: str) -> list[str]:
    if not changelog_path.is_file():
        return []
    text = changelog_path.read_text(encoding="utf-8")
    pattern = re.compile(
        rf"^##\s+\[{re.escape(version)}\][^\n]*\n(.*?)(?=^##\s+\[|\Z)",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(text)
    if not match:
        return []
    section = match.group(1)
    bullets: list[str] = []
    for raw_line in section.splitlines():
        line = raw_line.strip()
        if line.startswith("- "):
            bullets.append(line)
    return bullets


def previous_tag(current_tag: str, cwd: Path) -> str:
    raw = git_output(["tag", "--sort=-v:refname"], cwd)
    for tag in raw.splitlines():
        t = tag.strip()
        if t and t != current_tag:
            return t
    return ""


def summarize_from_git(current_tag: str, cwd: Path) -> list[str]:
    prev = previous_tag(current_tag, cwd)
    rev_range = f"{prev}..HEAD" if prev else "HEAD"
    subjects = [
        s.strip()
        for s in git_output(["log", rev_range, "--pretty=format:%s"], cwd).splitlines()
        if s.strip()
    ]
    changed_files = [
        f.strip()
        for f in (
            git_output(["diff", "--name-only", prev, "HEAD"], cwd)
            if prev
            else git_output(["ls-files"], cwd)
        ).splitlines()
        if f.strip()
    ]

    subsystem_map = [
        ("UI, Onboarding & Accessibility", ("crates/ilpanda-ui/", "crates/ilpanda-app/", "crates/ilpanda-webapp/")),
        ("Core Engine, Memory & Privacy", ("crates/ilpanda-engine/", "crates/ilpanda-core/", "crates/must-sys/", "crates/must-render-api/", "crates/must-backend-webkit/", "crates/must-ipc/")),
        ("Security, Sandbox & Vault", ("crates/ilpanda-sandbox/", "crates/ilpanda-vaultd/", "crates/ilpanda-mcp/")),
        ("Packaging, CI & Documentation", (".github/", "scripts/", "docs/", "Cargo.toml", "io.github.")),
    ]

    buckets: dict[str, set[str]] = defaultdict(set)
    for path in changed_files:
        assigned = False
        for label, prefixes in subsystem_map:
            if path.startswith(prefixes):
                top = "/".join(path.split("/")[:2]) + ("/" if "/" in path else "")
                buckets[label].add(top)
                assigned = True
                break
        if not assigned:
            buckets["Core Workspace & Tooling"].add(path.split("/")[0])

    bullets: list[str] = []
    headline = "; ".join(subjects[:3]) if subjects else "Incremental workspace updates"
    for label, paths in buckets.items():
        sample = ", ".join(f"`{p}`" for p in sorted(paths)[:4])
        bullets.append(f"- **{label}:** {headline} ({sample}).")

    if not bullets:
        bullets.append("- **Workspace Maintenance:** Updated source tree and release metadata (`Cargo.toml`).")
    return bullets


def build_artifact_lines(artifacts_dir: Path | None) -> list[str]:
    if not artifacts_dir or not artifacts_dir.is_dir():
        return []
    files = sorted(p.name for p in artifacts_dir.iterdir() if p.is_file())
    if not files:
        return []
    lines = ["", "Multi-Platform Packages", ""]
    for name in files:
        if name.endswith(".flatpak"):
            lines.append(f"- **Linux / CachyOS (Flatpak):** `{name}`")
        elif "windows" in name and name.endswith(".zip"):
            lines.append(f"- **Windows 11 (Portable):** `{name}`")
        elif "macos" in name and name.endswith(".tar.gz"):
            lines.append(
                f"- **macOS ({name.split('-macos-')[-1].removesuffix('.tar.gz')}):** `{name}` "
                "*(unsigned bundle; run `xattr -dr com.apple.quarantine IlPanda.app` before first launch if blocked by Gatekeeper)*"
            )
        elif name == "SHA256SUMS.txt":
            lines.append(f"- **Checksums:** `{name}`")
        elif "SBOM" in name:
            lines.append(f"- **Software Bill of Materials (EU CRA):** `{name}`")
        else:
            lines.append(f"- **Package Asset:** `{name}`")
    return lines


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate IlPanda release notes")
    parser.add_argument("--tag", required=True, help="Release tag, e.g. v1.1.0")
    parser.add_argument("--artifacts-dir", default="", help="Optional directory containing release artifacts")
    parser.add_argument("--output", required=True, help="Output Markdown path")
    args = parser.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    version = args.tag.lstrip("v")

    bullets = extract_changelog_bullets(repo_root / "CHANGELOG.md", version)
    if not bullets:
        bullets = summarize_from_git(args.tag, repo_root)

    tracked_files = [
        line for line in git_output(["ls-files"], repo_root).splitlines() if line.strip()
    ]
    file_count = len(tracked_files)
    short_sha = git_output(["rev-parse", "--short", "HEAD"], repo_root) or "unknown"

    lines: list[str] = [
        "New Features & Improvements",
        "",
        *bullets,
        "",
        "Package Details",
        "",
        f"- Updated release version `{version}` across the Rust workspace (`Cargo.toml`, `CMakeLists.txt`, `Makefile`, `io.github.d4ruerk.IlPanda.yml`).",
        f"- Packaged workspace crates, test suites, platform build scripts, icons, and documentation across {file_count} files (`{short_sha}`).",
    ]

    artifacts_path = Path(args.artifacts_dir) if args.artifacts_dir else None
    lines.extend(build_artifact_lines(artifacts_path))
    lines.append("")

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text("\n".join(lines), encoding="utf-8")


if __name__ == "__main__":
    main()
