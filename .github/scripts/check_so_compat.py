#!/usr/bin/env python3
"""
Audit ELF shared objects (.so / .so.*) inside a Python virtualenv for
CentOS 7.6 (glibc 2.17, libstdc++ 4.8.5 / GLIBCXX_3.4.19, CXXABI_1.3.7) compatibility.

Checks:
  1. Parses ONLY the "Version needs" (.gnu.version_r) section from `readelf -V`
     (avoids false positives from symbol definition sections or embedded strings).
     Fails if any .so requires:
       - GLIBC_ > 2.17
       - GLIBCXX_ > 3.4.19
       - CXXABI_ > 1.3.7
  2. Runs `ldd` on every .so and fails if any dependency reports `not found`.
  3. Summarizes external (non-base-system) shared library dependencies, highlighting
     libraries known to be absent on minimal CentOS 7.6 hosts:
     libzstd, openjpeg2, libpng16, libpq.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Set, Tuple

MAX_VERSIONS: Dict[str, Tuple[int, ...]] = {
    "GLIBC_": (2, 17),
    "GLIBCXX_": (3, 4, 19),
    "CXXABI_": (1, 3, 7),
}

# Libraries expected to be present on every CentOS 7.6 system
BASE_SYSTEM_LIBS = {
    "linux-vdso.so.1",
    "libc.so.6",
    "libm.so.6",
    "libdl.so.2",
    "libpthread.so.0",
    "librt.so.1",
    "libutil.so.1",
    "libresolv.so.2",
    "libnsl.so.1",
    "libgcc_s.so.1",
    "libstdc++.so.6",
    "libz.so.1",
    "libcrypt.so.1",
    "libanl.so.1",
    "ld-linux-x86-64.so.2",
}

WATCH_LIBS = ("libzstd", "openjpeg", "libopenjp2", "libpng16", "libpq")

VER_NEED_LINE_RE = re.compile(r"Name:\s+((?:GLIBC|GLIBCXX|CXXABI)_[0-9]+(?:\.[0-9]+)*)\b")
LDD_LINE_RE = re.compile(r"^\s*(\S+)\s+=>\s+(\S.*?)(?:\s+\(0x[0-9a-fA-F]+\))?\s*$")


def parse_ver_tuple(ver_name: str, prefix: str) -> Tuple[int, ...]:
    raw = ver_name[len(prefix):]
    return tuple(int(p) for p in raw.split("."))


def is_so_file(path: Path) -> bool:
    name = path.name
    return (name.endswith(".so") or ".so." in name) and path.is_file() and not path.is_symlink()


def find_so_files(root: Path) -> List[Path]:
    result: List[Path] = []
    for dirpath, _, filenames in os.walk(root):
        for fname in filenames:
            if fname.endswith(".so") or ".so." in fname:
                p = Path(dirpath) / fname
                if is_so_file(p):
                    result.append(p)
    return sorted(result)


def extract_version_needs(so_path: Path) -> List[str]:
    """Extract version tags strictly from the `.gnu.version_r` (Version needs) section."""
    proc = subprocess.run(
        ["readelf", "-V", "-W", str(so_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        return []

    in_version_needs = False
    needed: List[str] = []
    for line in proc.stdout.splitlines():
        if "Version needs section" in line:
            in_version_needs = True
            continue
        if in_version_needs and line.startswith("Version "):
            in_version_needs = False
            continue
        if in_version_needs:
            m = VER_NEED_LINE_RE.search(line)
            if m:
                needed.append(m.group(1))
    return sorted(set(needed))


def check_ldd(so_path: Path) -> Tuple[List[str], List[str]]:
    """Return (not_found_libs, non_base_libs)."""
    env = os.environ.copy()
    # auditwheel places vendored sibling libraries in *.libs/ with relative RUNPATH
    # on the top-level extension; direct ldd on a library inside *.libs/ needs that
    # directory on LD_LIBRARY_PATH to resolve its own sibling dependencies.
    if so_path.parent.name.endswith(".libs"):
        existing = env.get("LD_LIBRARY_PATH", "")
        env["LD_LIBRARY_PATH"] = (
            f"{so_path.parent}:{existing}" if existing else str(so_path.parent)
        )
    proc = subprocess.run(
        ["ldd", str(so_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        env=env,
        check=False,
    )
    output = proc.stdout + "\n" + proc.stderr
    not_found: List[str] = []
    non_base: List[str] = []

    for line in output.splitlines():
        m = LDD_LINE_RE.match(line)
        if not m:
            continue
        soname, target = m.group(1), m.group(2).strip()
        if target == "not found":
            not_found.append(soname)
            continue
        if soname in BASE_SYSTEM_LIBS or soname.startswith("ld-linux"):
            continue
        # Ignore self-vendored wheel libraries (e.g. *.libs/libfoo-xxxx.so)
        if ".libs/" in target or str(so_path.parent) in target:
            continue
        non_base.append(f"{soname} => {target}")
    return not_found, non_base


def main() -> int:
    parser = argparse.ArgumentParser(description="Audit .so symbol/library compatibility for CentOS 7.6.")
    parser.add_argument("venv_dir", help="Path to the Python virtualenv to scan.")
    parser.add_argument("--report", default="", help="Optional path to write a plain-text report.")
    args = parser.parse_args()

    venv_dir = Path(args.venv_dir).resolve()
    if not venv_dir.is_dir():
        print(f"[so-compat] ERROR: directory not found: {venv_dir}", file=sys.stderr)
        return 1

    so_files = find_so_files(venv_dir)
    print(f"[so-compat] Scanning {len(so_files)} shared object(s) under {venv_dir}")

    version_violations: List[Tuple[str, List[str]]] = []
    ldd_missing: List[Tuple[str, List[str]]] = []
    external_libs: Dict[str, Set[str]] = {}
    max_seen: Dict[str, Tuple[int, ...]] = {}

    for so_path in so_files:
        rel = str(so_path.relative_to(venv_dir))

        # 1. Check .gnu.version_r symbol versions
        bad_syms: List[str] = []
        for sym in extract_version_needs(so_path):
            for prefix, limit in MAX_VERSIONS.items():
                if sym.startswith(prefix):
                    ver = parse_ver_tuple(sym, prefix)
                    if prefix not in max_seen or ver > max_seen[prefix]:
                        max_seen[prefix] = ver
                    if ver > limit:
                        bad_syms.append(f"{sym} (max {prefix}{'.'.join(map(str, limit))})")
        if bad_syms:
            version_violations.append((rel, bad_syms))

        # 2. Check ldd dependencies
        not_found, non_base = check_ldd(so_path)
        if not_found:
            ldd_missing.append((rel, not_found))
        for entry in non_base:
            external_libs.setdefault(entry, set()).add(rel)

    report_lines: List[str] = [
        f"Scanned .so files: {len(so_files)}",
        "Max required ABI versions observed:",
    ]
    for prefix, limit in MAX_VERSIONS.items():
        seen = max_seen.get(prefix)
        seen_str = f"{prefix}{'.'.join(map(str, seen))}" if seen else "(none)"
        limit_str = f"{prefix}{'.'.join(map(str, limit))}"
        report_lines.append(f"  - {prefix}*: max seen = {seen_str}, allowed = {limit_str}")

    report_lines.append("")
    report_lines.append(f"Non-base external shared libraries ({len(external_libs)}):")
    watch_hits: List[str] = []
    for lib_entry in sorted(external_libs.keys()):
        count = len(external_libs[lib_entry])
        report_lines.append(f"  - {lib_entry} (used by {count} .so file(s))")
        if any(w in lib_entry.lower() for w in WATCH_LIBS):
            watch_hits.append(lib_entry)

    if watch_hits:
        report_lines.append("")
        report_lines.append("WATCHLIST HITS (verify presence on target CentOS 7.6 server):")
        for hit in watch_hits:
            report_lines.append(f"  ! {hit}")

    if version_violations:
        report_lines.append("")
        report_lines.append(f"ABI VERSION VIOLATIONS ({len(version_violations)} file(s)):")
        for rel, syms in version_violations:
            report_lines.append(f"  FAIL: {rel} -> {', '.join(syms)}")

    if ldd_missing:
        report_lines.append("")
        report_lines.append(f"MISSING SHARED LIBRARIES ({len(ldd_missing)} file(s)):")
        for rel, libs in ldd_missing:
            report_lines.append(f"  FAIL: {rel} -> not found: {', '.join(libs)}")

    report_text = "\n".join(report_lines) + "\n"
    print(report_text)

    if args.report:
        Path(args.report).write_text(report_text, encoding="utf-8")

    if version_violations or ldd_missing:
        print("[so-compat] FAILED: incompatible ABI versions or missing shared libraries detected.", file=sys.stderr)
        return 1

    print("[so-compat] PASSED: all scanned .so files are compatible with CentOS 7.6 ABI limits.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
