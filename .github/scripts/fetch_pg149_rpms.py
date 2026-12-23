#!/usr/bin/env python3
"""
Fetch a matched 4-package set of PostgreSQL 14.x EL7 (RHEL/CentOS 7) RPMs
from the PostgreSQL Yum Archive.

Packages fetched (with identical version and PGDG release):
  - postgresql14-libs
  - postgresql14
  - postgresql14-server
  - postgresql14-contrib

Excludes: llvmjit, -devel, -docs, -debuginfo, -plpython3, src.rpm, aarch64.
Validates non-empty download and RPM lead magic bytes (0xED 0xAB 0xEE 0xDB).
"""

from __future__ import annotations

import argparse
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Tuple

INDEX_URL = "https://yum-archive.postgresql.org/14/redhat/rhel-7-x86_64/"
REQUIRED_PACKAGES = (
    "postgresql14-libs",
    "postgresql14",
    "postgresql14-server",
    "postgresql14-contrib",
)
EXCLUDED_SUBSTRINGS = (
    "llvmjit",
    "-devel",
    "-docs",
    "-debuginfo",
    "-plpython",
    "src.rpm",
    "aarch64",
    "ppc64le",
    "s390x",
)
RPM_MAGIC = b"\xed\xab\xee\xdb"

# Example: postgresql14-server-14.9-1PGDG.rhel7.x86_64.rpm
# Group 1: package name (one of REQUIRED_PACKAGES)
# Group 2: version (e.g. 14.9)
# Group 3: release (e.g. 1PGDG)
PKG_REGEX = re.compile(
    r'href="((postgresql14(?:-libs|-server|-contrib)?)-(\d+\.\d+)-([0-9]+PGDG)\.rhel7\.x86_64\.rpm)"',
    re.IGNORECASE,
)


def fetch_text(url: str, timeout: int = 30) -> str:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "smarttable-offline-bundler/1.0"},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def download_file(url: str, dest: Path, timeout: int = 120) -> int:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "smarttable-offline-bundler/1.0"},
    )
    tmp = dest.with_suffix(dest.suffix + ".part")
    total = 0
    with urllib.request.urlopen(req, timeout=timeout) as resp, tmp.open("wb") as fh:
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            fh.write(chunk)
            total += len(chunk)
    tmp.replace(dest)
    return total


def parse_version_key(ver_rel: Tuple[str, str]) -> Tuple[int, int, int]:
    ver, rel = ver_rel
    major, minor = (int(x) for x in ver.split(".", 1))
    rel_num = int(re.match(r"(\d+)", rel).group(1))
    return (major, minor, rel_num)


def discover_candidates(html: str) -> Dict[Tuple[str, str], Dict[str, str]]:
    """Return mapping: (version, release) -> {pkg_name: filename}."""
    candidates: Dict[Tuple[str, str], Dict[str, str]] = {}
    for match in PKG_REGEX.finditer(html):
        filename, pkg_name, version, release = match.groups()
        lower_name = filename.lower()
        if any(excl in lower_name for excl in EXCLUDED_SUBSTRINGS):
            continue
        pkg_name_l = pkg_name.lower()
        if pkg_name_l not in REQUIRED_PACKAGES:
            continue
        candidates.setdefault((version, release), {})[pkg_name_l] = filename
    return candidates


def verify_rpm(path: Path) -> None:
    if not path.exists():
        raise RuntimeError(f"Downloaded file missing: {path}")
    size = path.stat().st_size
    if size <= 0:
        raise RuntimeError(f"Downloaded RPM is empty: {path}")
    with path.open("rb") as fh:
        magic = fh.read(4)
    if magic != RPM_MAGIC:
        raise RuntimeError(
            f"Invalid RPM magic for {path.name}: got {magic.hex()}, expected {RPM_MAGIC.hex()}"
        )


def select_release(
    candidates: Dict[Tuple[str, str], Dict[str, str]],
    target_version: Optional[str],
) -> Tuple[Tuple[str, str], Dict[str, str]]:
    complete = {
        vr: pkgs
        for vr, pkgs in candidates.items()
        if all(req in pkgs for req in REQUIRED_PACKAGES)
    }

    if target_version:
        filtered = {vr: pkgs for vr, pkgs in complete.items() if vr[0] == target_version}
        if not filtered:
            available = sorted(
                (f"{v}-{r} (pkgs={sorted(p.keys())})" for (v, r), p in candidates.items()),
                reverse=True,
            )
            raise RuntimeError(
                f"No complete 4-package set found for PostgreSQL {target_version}.\n"
                f"Available candidates on index page ({len(available)}):\n  - "
                + ("\n  - ".join(available[:30]) if available else "(none)")
            )
        complete = filtered

    if not complete:
        available = sorted(
            (f"{v}-{r} (pkgs={sorted(p.keys())})" for (v, r), p in candidates.items()),
            reverse=True,
        )
        raise RuntimeError(
            "No complete 4-package set found matching "
            f"{list(REQUIRED_PACKAGES)}.\n"
            f"Available candidates on index page ({len(available)}):\n  - "
            + ("\n  - ".join(available[:30]) if available else "(none)")
        )

    best_vr = max(complete.keys(), key=parse_version_key)
    return best_vr, complete[best_vr]


def main() -> int:
    parser = argparse.ArgumentParser(description="Fetch matched PostgreSQL 14 EL7 RPM set.")
    parser.add_argument(
        "--output-dir",
        required=True,
        help="Directory to save downloaded RPM files.",
    )
    parser.add_argument(
        "--version",
        default="14.9",
        help="Target PostgreSQL version (default: 14.9). Use empty string for latest complete 14.x set.",
    )
    parser.add_argument(
        "--index-url",
        default=INDEX_URL,
        help=f"Archive index URL (default: {INDEX_URL})",
    )
    args = parser.parse_args()

    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    target_version = args.version.strip() or None
    index_url = args.index_url.rstrip("/") + "/"

    print(f"[pg-rpms] Fetching index: {index_url}")
    try:
        html = fetch_text(index_url)
    except urllib.error.URLError as exc:
        print(f"[pg-rpms] ERROR: failed to fetch index: {exc}", file=sys.stderr)
        return 1

    candidates = discover_candidates(html)
    print(f"[pg-rpms] Found {len(candidates)} version-release candidate(s).")

    try:
        (version, release), pkg_map = select_release(candidates, target_version)
    except RuntimeError as exc:
        print(f"[pg-rpms] ERROR: {exc}", file=sys.stderr)
        return 1

    print(f"[pg-rpms] Selected matched set: {version}-{release}")
    for pkg in REQUIRED_PACKAGES:
        filename = pkg_map[pkg]
        url = index_url + filename
        dest = out_dir / filename
        print(f"[pg-rpms] Downloading {filename} ...")
        try:
            size = download_file(url, dest)
            verify_rpm(dest)
        except Exception as exc:
            print(f"[pg-rpms] ERROR downloading/verifying {filename}: {exc}", file=sys.stderr)
            return 1
        print(f"[pg-rpms]   OK ({size / (1024 * 1024):.2f} MiB, magic valid)")

    manifest = out_dir / "PG_RPMS_MANIFEST.txt"
    lines: List[str] = [
        f"INDEX_URL={index_url}",
        f"PG_VERSION={version}",
        f"PG_RELEASE={release}",
        "FILES:",
    ]
    for pkg in REQUIRED_PACKAGES:
        lines.append(f"  {pkg_map[pkg]}")
    manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"[pg-rpms] Done. Manifest written to {manifest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
