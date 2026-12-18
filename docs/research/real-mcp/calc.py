#!/usr/bin/env python3
"""Verify ScopeLock real-MCP inventory invariants, compute all counts, and check README.md."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVERS_JSON = HERE / "servers.json"
README_MD = HERE / "README.md"

SERVER_ORDER = [
    "filesystem",
    "git",
    "memory",
    "fetch",
    "time",
    "everything",
    "postgres",
    "sqlite",
    "slack",
    "gdrive",
    "puppeteer",
    "redis",
    "brave-search",
    "google-maps",
    "github-archived",
    "github-mcp-server",
]

VALID_EFFECTS = {"read", "write", "external-communication", "exec"}
VALID_CLASSES = {"AUTO", "LABEL", "UNSUPPORTED"}
VALID_TIERS = {"existing", "v2", "none"}
VALID_STRENGTHS = {"RESTRICTIVE", "OPAQUE", "PERMISSIVE", "UNSUPPORTED"}
VALID_PROTECTIONS = {
    "MEANINGFULLY PROTECTED",
    "WEAKLY PROTECTED",
    "DENY/APPROVAL ONLY",
    "ZERO-ARG READ",
    "ZERO-ARG WRITE",
}

ALLOWED_SCHEMA_KEYWORDS = {
    "type",
    "title",
    "description",
    "format",
    "enum",
    "required",
    "properties",
    "items",
    "additionalProperties",
}

GRANULAR_GH_FILES = ("issues_granular.go", "pullrequests_granular.go", "pull_request_auto_merge.go")


def find_blocked_keywords(schema: object) -> set[str]:
    """Mirror internal/profile/profile.go:checkSchemaKeywords (lines 701-752)."""
    blocked: set[str] = set()
    if not isinstance(schema, dict):
        return blocked
    for key, item in schema.items():
        if key == "type":
            if not isinstance(item, str):
                if not (
                    isinstance(item, list)
                    and len(item) == 2
                    and set(item) == {"array", "null"}
                ):
                    blocked.add("type:union")
        elif key in ("title", "description", "format"):
            if not isinstance(item, str):
                blocked.add(f"{key}:non-string")
        elif key in ("enum", "required"):
            if not isinstance(item, list) or (key == "enum" and len(item) == 0):
                blocked.add(f"{key}:invalid")
            elif any(not isinstance(v, str) for v in item):
                blocked.add(f"{key}:non-string")
        elif key == "properties":
            if isinstance(item, dict):
                for prop in item.values():
                    blocked |= find_blocked_keywords(prop)
            else:
                blocked.add("properties:non-object")
        elif key == "items":
            blocked |= find_blocked_keywords(item)
        elif key == "additionalProperties":
            if item is not False:
                blocked.add("additionalProperties!=false")
        else:
            blocked.add(key)
    return blocked


def pct(num: int, den: int) -> str:
    return f"{(100.0 * num / den):.1f}%" if den else "0.0%"


def is_granular_gh(tool: dict) -> bool:
    if tool["server"] != "github-mcp-server":
        return False
    return any(f in tool["source"] for f in GRANULAR_GH_FILES)


def validate_records(tools: list[dict]) -> None:
    assert len(tools) == 220, f"Expected 220 tools, got {len(tools)}"
    servers_seen = {t["server"] for t in tools}
    assert servers_seen == set(SERVER_ORDER), f"Server mismatch: {servers_seen ^ set(SERVER_ORDER)}"

    seen_keys: set[tuple[str, str]] = set()
    total_args = 0
    for t in tools:
        key = (t["server"], t["tool"])
        assert key not in seen_keys, f"Duplicate tool {key}"
        seen_keys.add(key)

        assert t["effect_class"] in VALID_EFFECTS, f"Bad effect {t['effect_class']} on {key}"
        assert t["protection_today"] in VALID_PROTECTIONS, f"Bad prot_today on {key}"
        assert t["protection_v2"] in VALID_PROTECTIONS, f"Bad prot_v2 on {key}"

        recomputed_blocked = sorted(find_blocked_keywords(t["input_schema"]))
        assert recomputed_blocked == t["schema_blocked_keywords"], (
            f"Blocked keywords mismatch on {key}: {recomputed_blocked} != {t['schema_blocked_keywords']}"
        )
        assert (len(recomputed_blocked) == 0) == t["schema_keywords_pass_today"], (
            f"schema_keywords_pass_today mismatch on {key}"
        )
        if t["loadable_today"]:
            assert t["schema_keywords_pass_today"], f"loadable_today without schema pass on {key}"

        props = t["input_schema"].get("properties", {})
        args = t["arguments"]
        assert set(props.keys()) == {a["name"] for a in args}, f"Arg/schema prop mismatch on {key}"
        total_args += len(args)

        if len(args) == 0:
            expected_zero = "ZERO-ARG READ" if t["effect_class"] == "read" else "ZERO-ARG WRITE"
            assert t["protection_today"] == expected_zero, f"Zero-arg today mismatch on {key}"
            assert t["protection_v2"] == expected_zero, f"Zero-arg v2 mismatch on {key}"

        repo_args = [a["name"] for a in args if a["proposed_primitive"] == "repo"]
        assert len(repo_args) % 2 == 0, f"Unpaired repo primitive on {key}: {repo_args}"

        for a in args:
            assert a["class"] in VALID_CLASSES, f"Bad class on {key}.{a['name']}"
            assert a["existing_or_v2"] in VALID_TIERS, f"Bad tier on {key}.{a['name']}"
            assert a["auth_strength_today"] in VALID_STRENGTHS, f"Bad st_today on {key}.{a['name']}"
            assert a["auth_strength_v2"] in VALID_STRENGTHS, f"Bad st_v2 on {key}.{a['name']}"
            assert isinstance(a["security_relevant"], bool), f"Bad sec_rel on {key}.{a['name']}"
            if a["class"] == "UNSUPPORTED":
                assert a["existing_or_v2"] == "none" and a["proposed_primitive"] == "none"
            else:
                assert a["existing_or_v2"] in ("existing", "v2") and a["proposed_primitive"] != "none"

    assert total_args == 806, f"Expected 806 args, got {total_args}"


def summarize_slice(tools: list[dict]) -> dict:
    args = [a for t in tools for a in t["arguments"]]
    cls_c = Counter(a["class"] for a in args)
    tier_c = Counter(a["existing_or_v2"] for a in args)
    st_today = Counter(a["auth_strength_today"] for a in args)
    st_v2 = Counter(a["auth_strength_v2"] for a in args)
    pt_today = Counter(t["protection_today"] for t in tools)
    pt_v2 = Counter(t["protection_v2"] for t in tools)

    loadable = [t for t in tools if t["loadable_today"]]
    loadable_mp = [t for t in loadable if t["protection_today"] == "MEANINGFULLY PROTECTED"]
    loadable_wp = [t for t in loadable if t["protection_today"] == "WEAKLY PROTECTED"]
    loadable_da = [t for t in loadable if t["protection_today"] == "DENY/APPROVAL ONLY"]
    loadable_z = [t for t in loadable if t["protection_today"].startswith("ZERO-ARG")]

    fully_bindable = sum(1 for t in tools if all(a["class"] != "UNSUPPORTED" for a in t["arguments"]))
    auto_only_tools = sum(1 for t in tools if all(a["class"] == "AUTO" for a in t["arguments"]))
    auto_only_nonzero = sum(
        1 for t in tools if t["arguments"] and all(a["class"] == "AUTO" for a in t["arguments"])
    )
    existing_only_tools = sum(
        1 for t in tools if all(a["existing_or_v2"] == "existing" for a in t["arguments"])
    )
    existing_only_nonzero = sum(
        1 for t in tools if t["arguments"] and all(a["existing_or_v2"] == "existing" for a in t["arguments"])
    )
    schema_blocked = sum(1 for t in tools if not t["schema_keywords_pass_today"])

    # Weak sub-buckets
    def weak_buckets(tier_key: str, detail_key: str) -> Counter:
        c: Counter = Counter()
        for t in tools:
            if t[tier_key] == "WEAKLY PROTECTED":
                d = t[detail_key]
                if d.startswith("repo/channel-scoped"):
                    c["repo_channel_scoped"] += 1
                else:
                    c["unscoped_cross_repo"] += 1
        return c

    wk_today = weak_buckets("protection_today", "protection_today_detail")
    wk_v2 = weak_buckets("protection_v2", "protection_v2_detail")
    assert sum(wk_today.values()) == pt_today["WEAKLY PROTECTED"]
    assert sum(wk_v2.values()) == pt_v2["WEAKLY PROTECTED"]

    # AUTO subcategories (M7: must sum strictly to AUTO total)
    auto_args = [a for a in args if a["class"] == "AUTO"]
    auto_prims = Counter(a["proposed_primitive"] for a in auto_args)
    assert sum(auto_prims.values()) == cls_c["AUTO"], "AUTO subcategories must sum to AUTO total"

    assert sum(pt_today.values()) == len(tools)
    assert sum(pt_v2.values()) == len(tools)
    assert sum(st_today.values()) == len(args)
    assert sum(st_v2.values()) == len(args)

    return {
        "tools": len(tools),
        "args": len(args),
        "cls": cls_c,
        "tier": tier_c,
        "st_today": st_today,
        "st_v2": st_v2,
        "pt_today": pt_today,
        "pt_v2": pt_v2,
        "wk_today": wk_today,
        "wk_v2": wk_v2,
        "loadable": len(loadable),
        "loadable_mp": len(loadable_mp),
        "loadable_wp": len(loadable_wp),
        "loadable_da": len(loadable_da),
        "loadable_z": len(loadable_z),
        "fully_bindable": fully_bindable,
        "auto_only_tools": auto_only_tools,
        "auto_only_nonzero": auto_only_nonzero,
        "existing_only_tools": existing_only_tools,
        "existing_only_nonzero": existing_only_nonzero,
        "schema_blocked": schema_blocked,
        "auto_prims": auto_prims,
        "effects": Counter(t["effect_class"] for t in tools),
    }


def compute_all(tools: list[dict]) -> dict:
    by_server: dict[str, list[dict]] = defaultdict(list)
    for t in tools:
        by_server[t["server"]].append(t)

    server_stats = {s: summarize_slice(by_server[s]) for s in SERVER_ORDER}
    overall = summarize_slice(tools)
    excl_granular = summarize_slice([t for t in tools if not is_granular_gh(t)])
    ref15 = summarize_slice([t for t in tools if t["server"] != "github-mcp-server"])

    # Primitive demand across all 806 args
    prim_counts: dict[str, dict[str, int]] = defaultdict(
        lambda: {"total": 0, "existing": 0, "v2": 0, "sec_true": 0, "sec_false": 0, "auto": 0, "label": 0}
    )
    for t in tools:
        for a in t["arguments"]:
            p = a["proposed_primitive"]
            if p == "none":
                continue
            row = prim_counts[p]
            row["total"] += 1
            row[a["existing_or_v2"]] += 1
            row["sec_true" if a["security_relevant"] else "sec_false"] += 1
            row["auto" if a["class"] == "AUTO" else "label"] += 1

    # Blocked keyword frequency (number of tools affected by each keyword)
    kw_counts: Counter = Counter()
    for t in tools:
        for kw in t["schema_blocked_keywords"]:
            kw_counts[kw] += 1

    # GitHub toolset breakdown
    gh_toolsets: dict[str, list[dict]] = defaultdict(list)
    for t in by_server["github-mcp-server"]:
        gh_toolsets[t["toolset"]].append(t)
    gh_toolset_stats = {ts: summarize_slice(lst) for ts, lst in gh_toolsets.items()}

    # Effect class x protection cross-tabs
    eff_prot_today: dict[str, Counter] = defaultdict(Counter)
    eff_prot_v2: dict[str, Counter] = defaultdict(Counter)
    for t in tools:
        eff_prot_today[t["effect_class"]][t["protection_today"]] += 1
        eff_prot_v2[t["effect_class"]][t["protection_v2"]] += 1

    return {
        "overall": overall,
        "excl_granular": excl_granular,
        "ref15": ref15,
        "by_server": server_stats,
        "primitives": dict(prim_counts),
        "blocked_keywords": kw_counts,
        "gh_toolsets": gh_toolset_stats,
        "eff_prot_today": dict(eff_prot_today),
        "eff_prot_v2": dict(eff_prot_v2),
    }


def format_protection_row(name: str, st: dict) -> str:
    pt = st["pt_today"]
    pv = st["pt_v2"]
    return (
        f"| `{name}` | {st['tools']} | {st['args']} "
        f"| {pt['MEANINGFULLY PROTECTED']} | {pt['WEAKLY PROTECTED']} | {pt['DENY/APPROVAL ONLY']} "
        f"| {pt['ZERO-ARG READ']}/{pt['ZERO-ARG WRITE']} "
        f"| {pv['MEANINGFULLY PROTECTED']} | {pv['WEAKLY PROTECTED']} | {pv['DENY/APPROVAL ONLY']} "
        f"| {st['loadable']} | {st['loadable_mp']} |"
    )


def format_derivation_row(name: str, st: dict) -> str:
    c = st["cls"]
    ti = st["tier"]
    return (
        f"| `{name}` | {st['tools']} | {st['args']} "
        f"| {c['AUTO']} | {c['LABEL']} | {c['UNSUPPORTED']} "
        f"| {ti['existing']} | {ti['v2']} | {ti['none']} "
        f"| {st['fully_bindable']} | {st['auto_only_nonzero']} | {st['schema_blocked']} |"
    )


def print_report(stats: dict, tools: list[dict]) -> None:
    ov = stats["overall"]
    eg = stats["excl_granular"]
    r15 = stats["ref15"]

    print("=== OVERALL SUMMARY (220 tools, 806 args) ===")
    print(
        f"Schema derivation: AUTO={ov['cls']['AUTO']} ({pct(ov['cls']['AUTO'], ov['args'])}), "
        f"LABEL={ov['cls']['LABEL']} ({pct(ov['cls']['LABEL'], ov['args'])}), "
        f"UNSUPPORTED={ov['cls']['UNSUPPORTED']} ({pct(ov['cls']['UNSUPPORTED'], ov['args'])})"
    )
    print(
        f"Primitive tier:    existing={ov['tier']['existing']} ({pct(ov['tier']['existing'], ov['args'])}), "
        f"v2={ov['tier']['v2']} ({pct(ov['tier']['v2'], ov['args'])}), "
        f"none={ov['tier']['none']} ({pct(ov['tier']['none'], ov['args'])})"
    )
    print(f"AUTO breakdown (sums to {ov['cls']['AUTO']}): {dict(sorted(ov['auto_prims'].items()))}")
    print(
        f"Arg strength today: R={ov['st_today']['RESTRICTIVE']} ({pct(ov['st_today']['RESTRICTIVE'], ov['args'])}), "
        f"O={ov['st_today']['OPAQUE']} ({pct(ov['st_today']['OPAQUE'], ov['args'])}), "
        f"P={ov['st_today']['PERMISSIVE']} ({pct(ov['st_today']['PERMISSIVE'], ov['args'])}), "
        f"U={ov['st_today']['UNSUPPORTED']} ({pct(ov['st_today']['UNSUPPORTED'], ov['args'])})"
    )
    print(
        f"Arg strength v2:    R={ov['st_v2']['RESTRICTIVE']} ({pct(ov['st_v2']['RESTRICTIVE'], ov['args'])}), "
        f"O={ov['st_v2']['OPAQUE']} ({pct(ov['st_v2']['OPAQUE'], ov['args'])}), "
        f"P={ov['st_v2']['PERMISSIVE']} ({pct(ov['st_v2']['PERMISSIVE'], ov['args'])}), "
        f"U={ov['st_v2']['UNSUPPORTED']} ({pct(ov['st_v2']['UNSUPPORTED'], ov['args'])})"
    )
    pt = ov["pt_today"]
    pv = ov["pt_v2"]
    print(
        f"Tool protection today: MP={pt['MEANINGFULLY PROTECTED']} ({pct(pt['MEANINGFULLY PROTECTED'], ov['tools'])}), "
        f"WP={pt['WEAKLY PROTECTED']} ({pct(pt['WEAKLY PROTECTED'], ov['tools'])}; "
        f"repo/chan/key={ov['wk_today']['repo_channel_scoped']}, unscoped={ov['wk_today']['unscoped_cross_repo']}), "
        f"DA={pt['DENY/APPROVAL ONLY']} ({pct(pt['DENY/APPROVAL ONLY'], ov['tools'])}), "
        f"0R={pt['ZERO-ARG READ']}, 0W={pt['ZERO-ARG WRITE']}"
    )
    print(
        f"Tool protection v2:    MP={pv['MEANINGFULLY PROTECTED']} ({pct(pv['MEANINGFULLY PROTECTED'], ov['tools'])}), "
        f"WP={pv['WEAKLY PROTECTED']} ({pct(pv['WEAKLY PROTECTED'], ov['tools'])}; "
        f"repo/chan/key={ov['wk_v2']['repo_channel_scoped']}, unscoped={ov['wk_v2']['unscoped_cross_repo']}), "
        f"DA={pv['DENY/APPROVAL ONLY']} ({pct(pv['DENY/APPROVAL ONLY'], ov['tools'])}), "
        f"0R={pv['ZERO-ARG READ']}, 0W={pv['ZERO-ARG WRITE']}"
    )
    print(
        f"LOADABLE TODAY: {ov['loadable']}/{ov['tools']} ({pct(ov['loadable'], ov['tools'])}) "
        f"[MP={ov['loadable_mp']} ({pct(ov['loadable_mp'], ov['tools'])}), "
        f"WP={ov['loadable_wp']}, DA={ov['loadable_da']}, 0-arg={ov['loadable_z']}]; "
        f"schema-keyword-blocked={ov['schema_blocked']}/{ov['tools']} ({pct(ov['schema_blocked'], ov['tools'])})"
    )
    print(
        f"Syntactic tool metrics: fully_bindable={ov['fully_bindable']}/{ov['tools']} ({pct(ov['fully_bindable'], ov['tools'])}), "
        f"auto_only={ov['auto_only_tools']} ({ov['auto_only_nonzero']} non-zero), "
        f"existing_only={ov['existing_only_tools']} ({ov['existing_only_nonzero']} non-zero)"
    )

    print("\n=== SENSITIVITY SLICES ===")
    for label, sl in [("All 16 servers (220)", ov), ("Excl. 36 granular GH (184)", eg), ("15 reference servers (133)", r15)]:
        print(
            f"  {label}: tools={sl['tools']}, args={sl['args']}, "
            f"AUTO={sl['cls']['AUTO']} ({pct(sl['cls']['AUTO'], sl['args'])}), "
            f"LABEL={sl['cls']['LABEL']} ({pct(sl['cls']['LABEL'], sl['args'])}), "
            f"UNSUP={sl['cls']['UNSUPPORTED']} ({pct(sl['cls']['UNSUPPORTED'], sl['args'])}), "
            f"MP_today={sl['pt_today']['MEANINGFULLY PROTECTED']} ({pct(sl['pt_today']['MEANINGFULLY PROTECTED'], sl['tools'])}), "
            f"MP_v2={sl['pt_v2']['MEANINGFULLY PROTECTED']} ({pct(sl['pt_v2']['MEANINGFULLY PROTECTED'], sl['tools'])}), "
            f"WP_v2={sl['pt_v2']['WEAKLY PROTECTED']} ({pct(sl['pt_v2']['WEAKLY PROTECTED'], sl['tools'])}), "
            f"DA_v2={sl['pt_v2']['DENY/APPROVAL ONLY']} ({pct(sl['pt_v2']['DENY/APPROVAL ONLY'], sl['tools'])}), "
            f"loadable={sl['loadable']} (MP={sl['loadable_mp']})"
        )

    print("\n=== TABLE: PER-SERVER AUTHORIZATION STRENGTH & LOADABILITY ===")
    print("| Server | Tools | Args | MP (today) | WP (today) | D/A (today) | 0R/0W | MP (v2) | WP (v2) | D/A (v2) | Loadable | Loadable+MP |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for s in SERVER_ORDER:
        print(format_protection_row(s, stats["by_server"][s]))
    print(format_protection_row("TOTAL", ov).replace("`TOTAL`", "**TOTAL**"))

    print("\n=== TABLE: PER-SERVER SCHEMA DERIVATION ===")
    print("| Server | Tools | Args | AUTO | LABEL | UNSUP | Existing | v2 | None | Full-Bind | AUTO-only (nz) | KW-Blocked |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    for s in SERVER_ORDER:
        print(format_derivation_row(s, stats["by_server"][s]))
    print(format_derivation_row("TOTAL", ov).replace("`TOTAL`", "**TOTAL**"))

    print("\n=== PRIMITIVE DEMAND ===")
    for p, row in sorted(stats["primitives"].items(), key=lambda kv: (-kv[1]["total"], kv[0])):
        print(
            f"  {p:14s}: total={row['total']:3d} (existing={row['existing']:3d}, v2={row['v2']:3d}; "
            f"sec={row['sec_true']:3d}, non-sec={row['sec_false']:3d}; AUTO={row['auto']:3d}, LABEL={row['label']:3d})"
        )

    print("\n=== BLOCKED SCHEMA KEYWORDS (tools affected) ===")
    for kw, cnt in stats["blocked_keywords"].most_common():
        print(f"  {kw}: {cnt}")

    print("\n=== EFFECT CLASSES x PROTECTION ===")
    for eff in ("read", "write", "external-communication", "exec"):
        print(
            f"  {eff:22s}: total={ov['effects'][eff]:3d} | "
            f"today={dict(stats['eff_prot_today'][eff])} | "
            f"v2={dict(stats['eff_prot_v2'][eff])}"
        )

    print("\n=== GITHUB-MCP-SERVER TOOLSETS ===")
    for ts in ("repos", "issues", "pull_requests", "users", "orgs"):
        sl = stats["gh_toolsets"][ts]
        print(
            f"  {ts:14s}: tools={sl['tools']:2d}, args={sl['args']:3d}, "
            f"AUTO={sl['cls']['AUTO']:2d}, LABEL={sl['cls']['LABEL']:3d}, UNSUP={sl['cls']['UNSUPPORTED']:2d}, "
            f"MP_today={sl['pt_today']['MEANINGFULLY PROTECTED']:2d}, MP_v2={sl['pt_v2']['MEANINGFULLY PROTECTED']:2d}, "
            f"WP_v2={sl['pt_v2']['WEAKLY PROTECTED']:2d}, DA_v2={sl['pt_v2']['DENY/APPROVAL ONLY']:2d}, "
            f"loadable={sl['loadable']:2d}"
        )


def parse_md_table_rows(md_text: str, marker: str) -> dict[str, list[str]]:
    """Extract Markdown table rows immediately following an HTML comment marker."""
    idx = md_text.find(marker)
    assert idx != -1, f"Missing marker {marker} in README.md"
    tail = md_text[idx + len(marker) :]
    rows: dict[str, list[str]] = {}
    in_table = False
    for line in tail.splitlines():
        s = line.strip()
        if not s:
            if in_table:
                break
            continue
        if s.startswith("|"):
            in_table = True
            cells = [c.strip() for c in s.strip("|").split("|")]
            if all(re.fullmatch(r":?-+:?", c) for c in cells):
                continue
            if cells[0] in ("Server", "Metric", "Slice", "Primitive", "Effect Class", "Keyword", "Toolset"):
                continue
            key = cells[0].strip("`* ")
            rows[key] = cells[1:]
        elif in_table:
            break
    return rows


def check_readme(stats: dict) -> None:
    assert README_MD.is_file(), f"Missing {README_MD}"
    text = README_MD.read_text(encoding="utf-8")
    ov = stats["overall"]

    # 1. Per-server Authorization Strength & Loadability table
    prot_rows = parse_md_table_rows(text, "<!-- TABLE:PROTECTION_BY_SERVER -->")
    for s in SERVER_ORDER:
        st = stats["by_server"][s]
        pt, pv = st["pt_today"], st["pt_v2"]
        expected = [
            str(st["tools"]),
            str(st["args"]),
            str(pt["MEANINGFULLY PROTECTED"]),
            str(pt["WEAKLY PROTECTED"]),
            str(pt["DENY/APPROVAL ONLY"]),
            f"{pt['ZERO-ARG READ']}/{pt['ZERO-ARG WRITE']}",
            str(pv["MEANINGFULLY PROTECTED"]),
            str(pv["WEAKLY PROTECTED"]),
            str(pv["DENY/APPROVAL ONLY"]),
            str(st["loadable"]),
            str(st["loadable_mp"]),
        ]
        assert s in prot_rows, f"Missing server {s} in PROTECTION_BY_SERVER table"
        assert prot_rows[s] == expected, f"PROTECTION_BY_SERVER mismatch for {s}: {prot_rows[s]} != {expected}"

    pt, pv = ov["pt_today"], ov["pt_v2"]
    expected_total_prot = [
        f"**{ov['tools']}**",
        f"**{ov['args']}**",
        f"**{pt['MEANINGFULLY PROTECTED']}**",
        f"**{pt['WEAKLY PROTECTED']}**",
        f"**{pt['DENY/APPROVAL ONLY']}**",
        f"**{pt['ZERO-ARG READ']}/{pt['ZERO-ARG WRITE']}**",
        f"**{pv['MEANINGFULLY PROTECTED']}**",
        f"**{pv['WEAKLY PROTECTED']}**",
        f"**{pv['DENY/APPROVAL ONLY']}**",
        f"**{ov['loadable']}**",
        f"**{ov['loadable_mp']}**",
    ]
    assert "TOTAL" in prot_rows, "Missing TOTAL row in PROTECTION_BY_SERVER table"
    assert prot_rows["TOTAL"] == expected_total_prot, (
        f"PROTECTION_BY_SERVER TOTAL mismatch: {prot_rows['TOTAL']} != {expected_total_prot}"
    )

    # 2. Per-server Schema Derivation table
    deriv_rows = parse_md_table_rows(text, "<!-- TABLE:DERIVATION_BY_SERVER -->")
    for s in SERVER_ORDER:
        st = stats["by_server"][s]
        c, ti = st["cls"], st["tier"]
        expected = [
            str(st["tools"]),
            str(st["args"]),
            str(c["AUTO"]),
            str(c["LABEL"]),
            str(c["UNSUPPORTED"]),
            str(ti["existing"]),
            str(ti["v2"]),
            str(ti["none"]),
            str(st["fully_bindable"]),
            str(st["auto_only_nonzero"]),
            str(st["schema_blocked"]),
        ]
        assert s in deriv_rows, f"Missing server {s} in DERIVATION_BY_SERVER table"
        assert deriv_rows[s] == expected, f"DERIVATION_BY_SERVER mismatch for {s}: {deriv_rows[s]} != {expected}"

    c, ti = ov["cls"], ov["tier"]
    expected_total_deriv = [
        f"**{ov['tools']}**",
        f"**{ov['args']}**",
        f"**{c['AUTO']}**",
        f"**{c['LABEL']}**",
        f"**{c['UNSUPPORTED']}**",
        f"**{ti['existing']}**",
        f"**{ti['v2']}**",
        f"**{ti['none']}**",
        f"**{ov['fully_bindable']}**",
        f"**{ov['auto_only_nonzero']}**",
        f"**{ov['schema_blocked']}**",
    ]
    assert "TOTAL" in deriv_rows, "Missing TOTAL row in DERIVATION_BY_SERVER table"
    assert deriv_rows["TOTAL"] == expected_total_deriv, (
        f"DERIVATION_BY_SERVER TOTAL mismatch: {deriv_rows['TOTAL']} != {expected_total_deriv}"
    )

    # 3. Sensitivity slices table
    slice_rows = parse_md_table_rows(text, "<!-- TABLE:SENSITIVITY_SLICES -->")
    for label, sl in [
        ("All 16 servers", ov),
        ("Excl. 36 granular GH tools", stats["excl_granular"]),
        ("15 reference servers", stats["ref15"]),
    ]:
        expected = [
            str(sl["tools"]),
            str(sl["args"]),
            f"{sl['cls']['AUTO']} ({pct(sl['cls']['AUTO'], sl['args'])})",
            f"{sl['cls']['LABEL']} ({pct(sl['cls']['LABEL'], sl['args'])})",
            f"{sl['cls']['UNSUPPORTED']} ({pct(sl['cls']['UNSUPPORTED'], sl['args'])})",
            f"{sl['pt_today']['MEANINGFULLY PROTECTED']} ({pct(sl['pt_today']['MEANINGFULLY PROTECTED'], sl['tools'])})",
            f"{sl['pt_v2']['MEANINGFULLY PROTECTED']} ({pct(sl['pt_v2']['MEANINGFULLY PROTECTED'], sl['tools'])})",
            f"{sl['pt_v2']['WEAKLY PROTECTED']} ({pct(sl['pt_v2']['WEAKLY PROTECTED'], sl['tools'])})",
            f"{sl['pt_v2']['DENY/APPROVAL ONLY']} ({pct(sl['pt_v2']['DENY/APPROVAL ONLY'], sl['tools'])})",
            f"{sl['loadable']} ({sl['loadable_mp']} MP)",
        ]
        assert label in slice_rows, f"Missing slice {label!r} in SENSITIVITY_SLICES"
        assert slice_rows[label] == expected, f"SENSITIVITY_SLICES mismatch for {label}: {slice_rows[label]} != {expected}"

    # 4. Primitive demand table
    prim_rows = parse_md_table_rows(text, "<!-- TABLE:PRIMITIVE_DEMAND -->")
    for p, row in stats["primitives"].items():
        expected = [
            str(row["total"]),
            str(row["existing"]),
            str(row["v2"]),
            str(row["sec_true"]),
            str(row["sec_false"]),
            str(row["auto"]),
            str(row["label"]),
        ]
        assert p in prim_rows, f"Missing primitive {p!r} in PRIMITIVE_DEMAND"
        assert prim_rows[p] == expected, f"PRIMITIVE_DEMAND mismatch for {p}: {prim_rows[p]} != {expected}"

    # 5. Effect classes table
    eff_rows = parse_md_table_rows(text, "<!-- TABLE:EFFECT_CLASSES -->")
    for eff in ("read", "write", "external-communication", "exec"):
        et = stats["eff_prot_today"][eff]
        ev = stats["eff_prot_v2"][eff]
        expected = [
            str(ov["effects"][eff]),
            str(et["MEANINGFULLY PROTECTED"]),
            str(et["WEAKLY PROTECTED"]),
            str(et["DENY/APPROVAL ONLY"]),
            str(et["ZERO-ARG READ"] + et["ZERO-ARG WRITE"]),
            str(ev["MEANINGFULLY PROTECTED"]),
            str(ev["WEAKLY PROTECTED"]),
            str(ev["DENY/APPROVAL ONLY"]),
        ]
        assert eff in eff_rows, f"Missing effect {eff!r} in EFFECT_CLASSES"
        assert eff_rows[eff] == expected, f"EFFECT_CLASSES mismatch for {eff}: {eff_rows[eff]} != {expected}"

    # 6. Blocked keywords table
    kw_rows = parse_md_table_rows(text, "<!-- TABLE:BLOCKED_KEYWORDS -->")
    for kw, cnt in stats["blocked_keywords"].items():
        assert kw in kw_rows, f"Missing keyword {kw!r} in BLOCKED_KEYWORDS"
        assert kw_rows[kw][0] == str(cnt), f"BLOCKED_KEYWORDS mismatch for {kw}: {kw_rows[kw][0]} != {cnt}"

    # 7. Tool index completeness (all 220 tools listed)
    idx_marker = "## 7. Complete Tool & Schema Source Index"
    assert idx_marker in text, "Missing Section 7 in README.md"
    idx_text = text[text.index(idx_marker) :]
    index_rows = [ln for ln in idx_text.splitlines() if ln.startswith("| `")]
    assert len(index_rows) == 220, f"Expected 220 tool index rows in Section 7, got {len(index_rows)}"

    print("\nREADME.md verification: ALL TABLES AND COUNTS MATCH servers.json (PASS)")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--no-check-readme", action="store_true", help="Skip README.md table assertions")
    ap.add_argument("--quiet", action="store_true", help="Suppress summary tables")
    args = ap.parse_args()

    with SERVERS_JSON.open("r", encoding="utf-8") as f:
        tools = json.load(f)

    validate_records(tools)
    stats = compute_all(tools)

    if not args.quiet:
        print_report(stats, tools)

    if not args.no_check_readme:
        check_readme(stats)

    return 0


if __name__ == "__main__":
    sys.exit(main())
