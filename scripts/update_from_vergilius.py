#!/usr/bin/env python3
"""
Auto-updater for WDKExt using kernel structure definitions from Vergilius Project
(https://www.vergiliusproject.com/).

Zero external dependencies (Python 3 standard library only).

Examples:
    # List supported Windows builds and their Vergilius mappings
    python scripts/update_from_vergilius.py --list

    # Preview what would be updated for Win10 22H2 and Win11 21H2..25H2 (no files modified)
    python scripts/update_from_vergilius.py --versions 19045 22000 22621 22631 26100 26200 --dry-run

    # Generate build_*.inl and update RtlStruct/RtlKernel/*Struct/*Kernel headers for all configured versions
    python scripts/update_from_vergilius.py --all

    # Only generate Wdk/<Sub>/build_<N>.inl without touching *Struct.inl / *Kernel.inl
    python scripts/update_from_vergilius.py --versions 26100 --structs-only
"""

from __future__ import annotations

import argparse
import concurrent.futures
import dataclasses
import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple


VERGILIUS_BASE = "https://www.vergiliusproject.com/kernels"
USER_AGENT = "WDKExt-Vergilius-Updater/1.0 (+https://github.com/im0xcc/WDKExt)"


@dataclasses.dataclass(frozen=True)
class BuildSpec:
    build: int
    enum_name: str
    vergilius_path: str  # e.g. "windows-11/24h2"
    has_x86: bool
    display_name: str


# Baseline build already present in WDKExt (used for SameDefine$ diffing)
BASELINE_SPEC = BuildSpec(
    build=19042,
    enum_name="Windows10_20H2",
    vergilius_path="windows-10/20h2",
    has_x86=True,
    display_name="Windows 10 20H2",
)

# Ordered list of builds newer than 19042 supported by Vergilius Project
TARGET_SPECS: List[BuildSpec] = [
    BuildSpec(19043, "Windows10_21H1", "windows-10/21h1", True,  "Windows 10 21H1"),
    BuildSpec(19044, "Windows10_21H2", "windows-10/21h2", True,  "Windows 10 21H2"),
    BuildSpec(19045, "Windows10_22H2", "windows-10/22h2", True,  "Windows 10 22H2"),
    BuildSpec(22000, "Windows11_21H2", "windows-11/21h2", False, "Windows 11 21H2"),
    BuildSpec(22621, "Windows11_22H2", "windows-11/22h2", False, "Windows 11 22H2"),
    BuildSpec(22631, "Windows11_23H2", "windows-11/23h2", False, "Windows 11 23H2"),
    BuildSpec(26100, "Windows11_24H2", "windows-11/24h2", False, "Windows 11 24H2"),
    BuildSpec(26200, "Windows11_25H2", "windows-11/25h2", False, "Windows 11 25H2"),
]

SPEC_BY_BUILD: Dict[int, BuildSpec] = {
    BASELINE_SPEC.build: BASELINE_SPEC,
    **{s.build: s for s in TARGET_SPECS},
}

# Subsystems in WDKExt that contain actual kernel struct definitions, in dependency order.
# Each entry: (SubsystemDir, [(VergiliusTypeName, ShortTypeName), ...])
SUBSYSTEM_STRUCTS: List[Tuple[str, List[Tuple[str, str]]]] = [
    (
        "Rtl",
        [
            ("_RTL_BALANCED_NODE", "RTL_BALANCED_NODE"),
            ("_RTL_AVL_TREE", "RTL_AVL_TREE"),
            ("_RTL_RB_TREE", "RTL_RB_TREE"),
        ],
    ),
    (
        "Ex",
        [
            ("_EXHANDLE", "EXHANDLE"),
            ("_HANDLE_TABLE_ENTRY", "HANDLE_TABLE_ENTRY"),
            ("_HANDLE_TABLE_FREE_LIST", "HANDLE_TABLE_FREE_LIST"),
            ("_HANDLE_TABLE", "HANDLE_TABLE"),
        ],
    ),
    (
        "Ke",
        [
            ("_KWAIT_STATUS_REGISTER", "KWAIT_STATUS_REGISTER"),
            ("_KLOCK_ENTRY_LOCK_STATE", "KLOCK_ENTRY_LOCK_STATE"),
            ("_KLOCK_ENTRY_BOOST_BITMAP", "KLOCK_ENTRY_BOOST_BITMAP"),
            ("_KLOCK_ENTRY", "KLOCK_ENTRY"),
        ],
    ),
    (
        "Mm",
        [
            ("_MMSUPPORT_INSTANCE", "MMSUPPORT_INSTANCE"),
            ("_MMSUPPORT_SHARED", "MMSUPPORT_SHARED"),
            ("_MMSUPPORT_FULL", "MMSUPPORT_FULL"),
        ],
    ),
    (
        "Ts",
        [
            ("_KTHREAD", "KTHREAD"),
            ("_ETHREAD", "ETHREAD"),
        ],
    ),
    (
        "Ps",
        [
            ("_KAFFINITY_EX", "KAFFINITY_EX"),
            ("_KPROCESS", "KPROCESS"),
            ("_EPROCESS", "EPROCESS"),
        ],
    ),
]


@dataclasses.dataclass
class ParsedType:
    arch: str
    vergilius_name: str
    short_name: str
    kind: str           # "struct" or "union"
    size_hex: Optional[str]  # e.g. "0x840"
    raw_code: str       # raw code block from Vergilius
    typedef_code: str   # converted to `typedef struct _X { ... } X, *PX;`
    canonical_key: str  # whitespace-normalized key for diffing across builds


class VergiliusClient:
    def __init__(self, cache_dir: Path, use_cache: bool = True, retries: int = 3, delay: float = 0.15):
        self.cache_dir = cache_dir
        self.use_cache = use_cache
        self.retries = retries
        self.delay = delay
        if self.use_cache:
            self.cache_dir.mkdir(parents=True, exist_ok=True)

    def _cache_file(self, arch: str, vergilius_path: str, type_name: str) -> Path:
        safe_path = vergilius_path.replace("/", "_")
        return self.cache_dir / f"{arch}__{safe_path}__{type_name}.json"

    def fetch_type(self, arch: str, vergilius_path: str, type_name: str, short_name: str) -> Optional[ParsedType]:
        cache_path = self._cache_file(arch, vergilius_path, type_name)
        if self.use_cache and cache_path.exists():
            data = json.loads(cache_path.read_text(encoding="utf-8"))
            if data.get("missing"):
                return None
            return parse_vergilius_code(arch, type_name, short_name, data["raw_code"])

        url = f"{VERGILIUS_BASE}/{arch}/{vergilius_path}/{type_name}"
        last_err: Optional[Exception] = None
        for attempt in range(1, self.retries + 1):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
                with urllib.request.urlopen(req, timeout=20) as resp:
                    page = resp.read().decode("utf-8", errors="replace")
                raw_code = extract_code_block(page)
                if raw_code is None:
                    raise ValueError(f"Could not find struct code block in {url}")
                if self.use_cache:
                    cache_path.write_text(
                        json.dumps({"url": url, "raw_code": raw_code}, indent=2),
                        encoding="utf-8",
                    )
                if self.delay > 0:
                    time.sleep(self.delay)
                return parse_vergilius_code(arch, type_name, short_name, raw_code)
            except urllib.error.HTTPError as e:
                if e.code == 404:
                    if self.use_cache:
                        cache_path.write_text(json.dumps({"url": url, "missing": True}), encoding="utf-8")
                    return None
                last_err = e
            except Exception as e:
                last_err = e
            time.sleep(0.5 * attempt)

        raise RuntimeError(f"Failed to fetch {url} after {self.retries} attempts: {last_err}")


def extract_code_block(page_html: str) -> Optional[str]:
    """Extract the C struct/union definition from a Vergilius HTML page."""
    m = re.search(r'<div[^>]*id=["\']copyblock["\'][^>]*>(.*?)</div>', page_html, re.S | re.I)
    if not m:
        m = re.search(r"<pre[^>]*><code[^>]*>(.*?)</code></pre>", page_html, re.S | re.I)
    if not m:
        return None
    text = re.sub(r"<[^>]+>", "", m.group(1))
    text = html.unescape(text)
    text = text.replace("\r\n", "\n").replace("\r", "\n").strip()
    return text


def parse_vergilius_code(arch: str, type_name: str, short_name: str, raw_code: str) -> ParsedType:
    """Parse Vergilius C output and convert it to WDKExt typedef style."""
    raw_code = re.sub(r"\b(struct|union|enum)(volatile|const)\b", r"\2 \1", raw_code)
    size_match = re.search(r"//\s*(0x[0-9a-fA-F]+)\s+bytes\s+\(sizeof\)", raw_code)
    size_hex = size_match.group(1) if size_match else None

    lines = raw_code.split("\n")
    # Drop leading size comment line(s)
    body_lines: List[str] = []
    started = False
    for line in lines:
        if not started:
            if line.strip().startswith("//") or not line.strip():
                continue
            started = True
        body_lines.append(line.rstrip())

    if not body_lines:
        raise ValueError(f"Empty code block for {type_name} ({arch})")

    header_m = re.match(r"^(struct|union)\s+(_\w+)\s*$", body_lines[0].strip())
    if not header_m:
        raise ValueError(f"Unexpected type header for {type_name} ({arch}): {body_lines[0]!r}")

    kind = header_m.group(1)
    decl_name = header_m.group(2)

    # Convert header and closing brace to `typedef struct _NAME { ... } NAME, *PNAME;`
    converted = list(body_lines)
    converted[0] = f"typedef {kind} {decl_name}"
    if not converted[-1].strip().endswith("};"):
        raise ValueError(f"Unexpected type footer for {type_name} ({arch}): {converted[-1]!r}")

    size_comment = f" /* size: {size_hex} */" if size_hex else ""
    converted[-1] = f"}} {short_name}, *P{short_name};{size_comment}"

    # Indent every line by 4 spaces (to live inside `namespace wdk::build_xxxxx`)
    indented = "\n".join(("    " + l if l.strip() else "") for l in converted)
    if size_hex:
        indented += f"\n    static_assert(sizeof({short_name}) == {size_hex});"

    canonical_key = re.sub(r"\s+", " ", raw_code).strip()
    return ParsedType(
        arch=arch,
        vergilius_name=type_name,
        short_name=short_name,
        kind=kind,
        size_hex=size_hex,
        raw_code=raw_code,
        typedef_code=indented,
        canonical_key=canonical_key,
    )


def build_key_for_diff(x64: Optional[ParsedType], x86: Optional[ParsedType]) -> Tuple[Optional[str], Optional[str]]:
    return (
        x64.canonical_key if x64 else None,
        x86.canonical_key if x86 else None,
    )


def render_type_block(
    short_name: str,
    x64: Optional[ParsedType],
    x86: Optional[ParsedType],
    prev_build: Optional[int],
    prev_same: bool,
) -> str:
    """Render a single struct/union inside `namespace wdk::build_xxxxx`."""
    if prev_same and prev_build is not None:
        same_line = f"    SameDefine$(build_{prev_build}, {short_name});"
        if x86 is None:
            return "\n".join(["#ifdef _WIN64", same_line, "#endif"])
        return same_line

    if x64 is None and x86 is None:
        return f"    // {short_name}: not found on Vergilius Project"

    if x64 is not None and x86 is None:
        # x64-only (e.g. Windows 11)
        return "\n".join([
            "#ifdef _WIN64",
            x64.typedef_code,
            "#endif",
        ])

    if x64 is None and x86 is not None:
        return "\n".join([
            "#ifdef _X86_",
            x86.typedef_code,
            "#endif",
        ])

    assert x64 is not None and x86 is not None
    if x64.canonical_key == x86.canonical_key:
        return x64.typedef_code

    return "\n".join([
        "#ifdef _WIN64",
        x64.typedef_code,
        "#else",
        x86.typedef_code,
        "#endif",
    ])


def render_build_inl(
    spec: BuildSpec,
    subsystem: str,
    structs: List[Tuple[str, str]],
    type_blocks: List[str],
) -> str:
    """Render the full contents of `Wdk/<Subsystem>/build_<Build>.inl`."""
    source_urls = [f"{VERGILIUS_BASE}/x64/{spec.vergilius_path}"]
    if spec.has_x86:
        source_urls.append(f"{VERGILIUS_BASE}/x86/{spec.vergilius_path}")

    header_lines = [
        "#pragma once",
        "",
        "",
        "/*",
        f" * Windows Build: {spec.build} ({spec.display_name})",
        f" * Source: {', '.join(source_urls)}",
        " * Auto-generated by scripts/update_from_vergilius.py",
        " */",
        "",
        "",
        f"namespace wdk::build_{spec.build}",
        "{",
        "",
    ]

    body = "\n\n".join(type_blocks)
    footer_lines = [
        "",
        "}",
        "",
    ]
    return "\n".join(header_lines) + body + "\n" + "\n".join(footer_lines)


def update_struct_includes(wdk_dir: Path, subsystem: str, builds_to_add: Sequence[int], dry_run: bool) -> bool:
    """Ensure `#include "<Sub>\\build_<N>.inl"` lines exist in `Wdk/<Sub>Struct.inl`."""
    path = wdk_dir / f"{subsystem}Struct.inl"
    if not path.exists():
        return False
    original = path.read_text(encoding="utf-8", errors="replace")
    newline = "\r\n" if "\r\n" in original else "\n"
    lines = original.splitlines()

    existing_builds = set()
    last_idx = -1
    inc_pattern = re.compile(rf'^#include\s+"{re.escape(subsystem)}[\\/]build_(\d+)\.inl"\s*$')
    for i, line in enumerate(lines):
        m = inc_pattern.match(line.strip())
        if m:
            existing_builds.add(int(m.group(1)))
            last_idx = i

    missing = [b for b in sorted(builds_to_add) if b not in existing_builds]
    if not missing or last_idx < 0:
        return False

    new_includes = [f'#include "{subsystem}\\build_{b}.inl"' for b in missing]
    updated_lines = lines[: last_idx + 1] + new_includes + lines[last_idx + 1 :]
    updated = newline.join(updated_lines) + (newline if original.endswith(("\n", "\r\n")) else "")

    if not dry_run:
        path.write_text(updated, encoding="utf-8")
    return True


def update_rtl_struct_enum(wdk_dir: Path, specs: Sequence[BuildSpec], dry_run: bool) -> bool:
    """Add missing SystemVersion enum entries into `Wdk/RtlStruct.inl` in build-number order."""
    path = wdk_dir / "RtlStruct.inl"
    if not path.exists():
        return False
    original = path.read_text(encoding="utf-8", errors="replace")
    newline = "\r\n" if "\r\n" in original else "\n"
    lines = original.splitlines()

    missing = [s for s in specs if not re.search(rf"\b{re.escape(s.enum_name)}\b", original)]
    if not missing:
        return False

    win10_missing = [s for s in missing if s.build < 22000]
    win11_missing = [s for s in missing if s.build >= 22000]

    def format_entry(s: BuildSpec) -> str:
        pad = max(1, 28 - len(s.enum_name) - 1)
        return f"        {s.enum_name},{' ' * pad}// 10.0.{s.build}"

    updated_lines = list(lines)

    # Insert Win10 builds right before `Windows11,` (keeping chronological enum ordering)
    if win10_missing:
        win11_idx = next((i for i, l in enumerate(updated_lines) if re.match(r"^\s*Windows11\s*,", l)), -1)
        if win11_idx > 0:
            insert_at = win11_idx
            while insert_at > 0 and updated_lines[insert_at - 1].strip() == "":
                insert_at -= 1
            updated_lines = updated_lines[:insert_at] + [format_entry(s) for s in win10_missing] + updated_lines[insert_at:]

    # Insert Win11+ builds right before `WindowsMax`
    if win11_missing:
        max_idx = next((i for i, l in enumerate(updated_lines) if re.match(r"^\s*WindowsMax\s*,?\s*$", l)), -1)
        if max_idx < 0:
            return False
        insert_at = max_idx
        while insert_at > 0 and updated_lines[insert_at - 1].strip() == "":
            insert_at -= 1
        updated_lines = updated_lines[:insert_at] + [format_entry(s) for s in win11_missing] + updated_lines[insert_at:]

    updated = newline.join(updated_lines) + (newline if original.endswith(("\n", "\r\n")) else "")
    if not dry_run:
        path.write_text(updated, encoding="utf-8")
    return True


def update_rtl_kernel_switch(wdk_dir: Path, specs: Sequence[BuildSpec], dry_run: bool) -> bool:
    """Add missing `case <build>:` branches in `GetSystemVersion()` inside `Wdk/RtlKernel.inl`."""
    path = wdk_dir / "RtlKernel.inl"
    if not path.exists():
        return False
    original = path.read_text(encoding="utf-8", errors="replace")
    newline = "\r\n" if "\r\n" in original else "\n"
    lines = original.splitlines()

    # Find `switch (vVersion.dwBuildNumber)` block
    start_idx = -1
    end_idx = -1
    for i, line in enumerate(lines):
        if "switch (vVersion.dwBuildNumber)" in line:
            start_idx = i
            continue
        if start_idx >= 0 and line.strip() == "}":
            end_idx = i
            break
    if start_idx < 0 or end_idx < 0:
        return False

    block_text = "\n".join(lines[start_idx:end_idx])
    missing = [s for s in specs if not re.search(rf"\bcase\s+{s.build}\s*:", block_text)]
    if not missing:
        return False

    def format_case(s: BuildSpec) -> List[str]:
        return [
            f"            case {s.build}:",
            f"                NtSystemVersion = SystemVersion::{s.enum_name};",
            "                break;",
        ]

    updated_lines = list(lines)
    win10_missing = [s for s in missing if s.build < 22000]
    win11_missing = [s for s in missing if s.build >= 22000]

    if win10_missing:
        c22000_idx = next((i for i in range(start_idx, end_idx) if re.match(r"^\s*case\s+22000\s*:", updated_lines[i])), end_idx)
        ins: List[str] = []
        for s in win10_missing:
            ins.extend(format_case(s))
        updated_lines = updated_lines[:c22000_idx] + ins + updated_lines[c22000_idx:]
        end_idx += len(ins)

    if win11_missing:
        ins = []
        for s in win11_missing:
            ins.extend(format_case(s))
        updated_lines = updated_lines[:end_idx] + ins + updated_lines[end_idx:]

    updated = newline.join(updated_lines) + (newline if original.endswith(("\n", "\r\n")) else "")
    if not dry_run:
        path.write_text(updated, encoding="utf-8")
    return True


def update_kernel_switches(wdk_dir: Path, filename: str, specs: Sequence[BuildSpec], dry_run: bool) -> int:
    """
    Update `switch (GetSystemVersion())` blocks in `PsKernel.inl` / `TsKernel.inl`
    by cloning the last `case wdk::SystemVersion::...:` arm for each missing BuildSpec.
    Returns number of switch blocks modified.
    """
    path = wdk_dir / filename
    if not path.exists():
        return 0
    original = path.read_text(encoding="utf-8", errors="replace")
    newline = "\r\n" if "\r\n" in original else "\n"
    lines = original.splitlines()

    case_re = re.compile(r"^(\s*)case\s+wdk::SystemVersion::(\w+)\s*:\s*$")
    build_re = re.compile(r"wdk::build_(\d+)::")

    out_lines: List[str] = []
    i = 0
    modified_switches = 0

    while i < len(lines):
        line = lines[i]
        if "switch (GetSystemVersion())" not in line:
            out_lines.append(line)
            i += 1
            continue

        # Collect the entire switch block
        block = [line]
        brace_depth = line.count("{") - line.count("}")
        seen_open = brace_depth > 0
        i += 1
        while i < len(lines):
            cur = lines[i]
            block.append(cur)
            brace_depth += cur.count("{") - cur.count("}")
            if brace_depth > 0:
                seen_open = True
            i += 1
            if seen_open and brace_depth == 0:
                break

        # Find the last `case wdk::SystemVersion::...:` arm that references `wdk::build_NNNNN::`
        last_case_start = -1
        last_case_end = -1
        last_build_num: Optional[str] = None
        last_indent = "            "

        idx = 0
        while idx < len(block):
            m = case_re.match(block[idx])
            if m:
                arm_start = idx
                arm_end = idx + 1
                while arm_end < len(block) and not case_re.match(block[arm_end]) and block[arm_end].strip() != "}":
                    arm_end += 1
                arm_text = "\n".join(block[arm_start:arm_end])
                bm = build_re.search(arm_text)
                if bm:
                    last_case_start = arm_start
                    last_case_end = arm_end
                    last_build_num = bm.group(1)
                    last_indent = m.group(1)
                idx = arm_end
            else:
                idx += 1

        if last_case_start < 0 or last_build_num is None:
            out_lines.extend(block)
            continue

        block_text = "\n".join(block)
        template_body = block[last_case_start + 1 : last_case_end]
        added_arms: List[str] = []

        for s in specs:
            if re.search(rf"\bcase\s+wdk::SystemVersion::{re.escape(s.enum_name)}\s*:", block_text):
                continue
            new_arm = [f"{last_indent}case wdk::SystemVersion::{s.enum_name}:"]
            for tl in template_body:
                new_arm.append(tl.replace(f"wdk::build_{last_build_num}::", f"wdk::build_{s.build}::"))
            if not s.has_x86:
                added_arms.append("#ifdef _WIN64")
                added_arms.extend(new_arm)
                added_arms.append("#endif")
            else:
                added_arms.extend(new_arm)

        if added_arms:
            modified_switches += 1
            block = block[:last_case_end] + added_arms + block[last_case_end:]

        out_lines.extend(block)

    if modified_switches > 0 and not dry_run:
        updated = newline.join(out_lines) + (newline if original.endswith(("\n", "\r\n")) else "")
        path.write_text(updated, encoding="utf-8")

    return modified_switches


def fetch_all_for_specs(
    client: VergiliusClient,
    specs: Sequence[BuildSpec],
    subsystems: Sequence[Tuple[str, List[Tuple[str, str]]]],
    workers: int,
) -> Dict[Tuple[int, str, str], Optional[ParsedType]]:
    """Concurrently fetch all required (build, arch, struct) pages from Vergilius."""
    jobs: List[Tuple[int, str, str, str, str]] = []
    for spec in specs:
        archs = ["x64", "x86"] if spec.has_x86 else ["x64"]
        for arch in archs:
            for _, struct_list in subsystems:
                for vname, sname in struct_list:
                    jobs.append((spec.build, arch, spec.vergilius_path, vname, sname))

    results: Dict[Tuple[int, str, str], Optional[ParsedType]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {
            pool.submit(client.fetch_type, arch, vpath, vname, sname): (build, arch, vname)
            for (build, arch, vpath, vname, sname) in jobs
        }
        for fut in concurrent.futures.as_completed(future_map):
            key = future_map[fut]
            results[key] = fut.result()
    return results


def parse_args(argv: Sequence[str]) -> argparse.Namespace:
    repo_default = Path(__file__).resolve().parent.parent
    parser = argparse.ArgumentParser(
        description="Fetch Windows kernel structures from Vergilius Project and update WDKExt.",
    )
    parser.add_argument(
        "--repo",
        type=Path,
        default=repo_default,
        help=f"Path to WDKExt repository root (default: {repo_default})",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List all configured Windows builds and exit.",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Update all configured builds newer than 19042.",
    )
    parser.add_argument(
        "--versions",
        type=int,
        nargs="+",
        help="Specific build numbers to update (e.g. --versions 19045 22000 26100).",
    )
    parser.add_argument(
        "--subsystems",
        nargs="+",
        choices=[sub for sub, _ in SUBSYSTEM_STRUCTS],
        help="Limit update to specific subsystems (default: all 6 struct subsystems).",
    )
    parser.add_argument(
        "--structs-only",
        action="store_true",
        help="Only generate Wdk/<Sub>/build_<N>.inl; do not modify *Struct.inl or *Kernel.inl.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Fetch and diff, then print summary without writing any repository files.",
    )
    parser.add_argument(
        "--no-cache",
        action="store_true",
        help="Ignore local Vergilius HTTP cache and re-fetch pages.",
    )
    parser.add_argument(
        "--workers",
        type=int,
        default=4,
        help="Concurrent HTTP worker threads (default: 4).",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str]) -> int:
    args = parse_args(argv)

    if args.list:
        print(f"{'Build':<8} {'Enum Name':<18} {'Arch':<10} {'Vergilius Path':<20} Description")
        print("-" * 80)
        for s in [BASELINE_SPEC, *TARGET_SPECS]:
            arch_str = "x64+x86" if s.has_x86 else "x64"
            tag = " (baseline)" if s.build == BASELINE_SPEC.build else ""
            print(f"{s.build:<8} {s.enum_name:<18} {arch_str:<10} {s.vergilius_path:<20} {s.display_name}{tag}")
        return 0

    if not args.all and not args.versions:
        print("Error: specify --all or --versions <build ...> (or --list to view available builds).", file=sys.stderr)
        return 2

    if args.all:
        selected_specs = list(TARGET_SPECS)
    else:
        selected_specs = []
        for b in sorted(set(args.versions)):
            if b not in SPEC_BY_BUILD or b == BASELINE_SPEC.build:
                valid = ", ".join(str(s.build) for s in TARGET_SPECS)
                print(f"Error: unsupported build {b}. Supported target builds: {valid}", file=sys.stderr)
                return 2
            selected_specs.append(SPEC_BY_BUILD[b])

    wdk_dir = args.repo / "Wdk"
    if not wdk_dir.is_dir():
        print(f"Error: Wdk directory not found at {wdk_dir}", file=sys.stderr)
        return 1

    active_subsystems = [
        (sub, slist)
        for (sub, slist) in SUBSYSTEM_STRUCTS
        if not args.subsystems or sub in args.subsystems
    ]

    # Always include baseline (19042) in fetch set so we can emit SameDefine$ against the previous build
    fetch_specs = [BASELINE_SPEC, *selected_specs]
    cache_dir = Path(__file__).resolve().parent / ".vergilius_cache"
    client = VergiliusClient(cache_dir=cache_dir, use_cache=not args.no_cache)

    print(
        f"[*] Fetching {len(fetch_specs)} builds x {sum(len(s) for _, s in active_subsystems)} structs "
        f"from Vergilius Project (cache={'off' if args.no_cache else 'on'})..."
    )
    fetched = fetch_all_for_specs(client, fetch_specs, active_subsystems, workers=args.workers)

    # Generate Wdk/<Subsystem>/build_<Build>.inl
    mode_tag = "[DRY-RUN] " if args.dry_run else ""
    for sub, slist in active_subsystems:
        prev_spec = BASELINE_SPEC
        for spec in selected_specs:
            # Find the immediate predecessor build that actually exists (either prev_spec or baseline)
            type_blocks: List[str] = []
            summary_items: List[str] = []
            redefined_in_file: set[str] = set()

            for vname, sname in slist:
                cur_x64 = fetched.get((spec.build, "x64", vname))
                cur_x86 = fetched.get((spec.build, "x86", vname)) if spec.has_x86 else None
                prev_x64 = fetched.get((prev_spec.build, "x64", vname))
                prev_x86 = fetched.get((prev_spec.build, "x86", vname)) if prev_spec.has_x86 else None

                # Do not emit SameDefine$ if this struct references another struct redefined in this same file
                refs_redefined = any(
                    cur is not None and any(re.search(rf"\b{re.escape(r)}\b", cur.raw_code) for r in redefined_in_file)
                    for cur in (cur_x64, cur_x86)
                )

                # Can reuse via SameDefine$ only when architecture coverage matches AND definitions match
                can_same = (
                    not refs_redefined
                    and spec.has_x86 == prev_spec.has_x86
                    and build_key_for_diff(cur_x64, cur_x86) == build_key_for_diff(prev_x64, prev_x86)
                    and cur_x64 is not None
                )

                if not can_same:
                    redefined_in_file.add(vname)

                block = render_type_block(
                    short_name=sname,
                    x64=cur_x64,
                    x86=cur_x86,
                    prev_build=prev_spec.build,
                    prev_same=can_same,
                )
                type_blocks.append(block)

                if can_same:
                    summary_items.append(f"{sname}=Same({prev_spec.build})")
                else:
                    sz64 = cur_x64.size_hex if cur_x64 else "N/A"
                    sz86 = f"/x86:{cur_x86.size_hex}" if cur_x86 else ""
                    summary_items.append(f"{sname}=NEW(x64:{sz64}{sz86})")

            out_path = wdk_dir / sub / f"build_{spec.build}.inl"
            content = render_build_inl(spec, sub, slist, type_blocks)
            if not args.dry_run:
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_text(content, encoding="utf-8")

            print(f"{mode_tag}Wrote {out_path.relative_to(args.repo)}: {', '.join(summary_items)}")
            prev_spec = spec

    if not args.structs_only:
        builds = [s.build for s in selected_specs]
        for sub, _ in active_subsystems:
            if update_struct_includes(wdk_dir, sub, builds, dry_run=args.dry_run):
                print(f"{mode_tag}Updated Wdk/{sub}Struct.inl (#include build_*.inl)")

        if update_rtl_struct_enum(wdk_dir, selected_specs, dry_run=args.dry_run):
            print(f"{mode_tag}Updated Wdk/RtlStruct.inl (SystemVersion enum)")

        if update_rtl_kernel_switch(wdk_dir, selected_specs, dry_run=args.dry_run):
            print(f"{mode_tag}Updated Wdk/RtlKernel.inl (GetSystemVersion switch)")

        for kfile in ("PsKernel.inl", "TsKernel.inl"):
            cnt = update_kernel_switches(wdk_dir, kfile, selected_specs, dry_run=args.dry_run)
            if cnt > 0:
                print(f"{mode_tag}Updated Wdk/{kfile} ({cnt} switch blocks)")

    print(f"{mode_tag}Done.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
