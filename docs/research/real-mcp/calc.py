#!/usr/bin/env python3
"""Verify ScopeLock real-MCP inventory invariants, compute all counts, and assert every README.md headline & table."""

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
    "MP (FS-CANON ONLY)",
    "WEAKLY PROTECTED",
    "DENY/APPROVAL ONLY",
    "ZERO-ARG READ",
    "ZERO-ARG WRITE",
}

FS_CANON_SERVERS = {"filesystem", "git"}

BYPASS_DA_KEYS = {
    ("fetch", "fetch"),
    ("everything", "gzip-file-as-resource"),
    ("puppeteer", "puppeteer_navigate"),
    ("everything", "trigger-url-elicitation"),
    ("sqlite", "append_insight"),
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


def fmt_range(lo: int, hi: int, den: int | None = None) -> str:
    base = str(lo) if lo == hi else f"{lo}–{hi}"
    if den is None:
        return base
    if lo == hi:
        return f"{lo} ({pct(lo, den)})"
    return f"{lo}–{hi} ({pct(lo, den)}–{pct(hi, den)})"


def is_granular_gh(tool: dict) -> bool:
    if tool["server"] != "github-mcp-server":
        return False
    return any(f in tool["source"] for f in GRANULAR_GH_FILES)


def tool_badge(prot: str, requires_pres: bool = False, destructive: bool = False) -> str:
    base = {
        "MEANINGFULLY PROTECTED": "MP",
        "MP (FS-CANON ONLY)": "MP-FS",
        "WEAKLY PROTECTED": "WP",
        "DENY/APPROVAL ONLY": "D/A",
        "ZERO-ARG READ": "0R",
        "ZERO-ARG WRITE": "0W",
    }[prot]
    if requires_pres and prot in ("MEANINGFULLY PROTECTED", "MP (FS-CANON ONLY)"):
        base += "*"
    if destructive and prot in ("MEANINGFULLY PROTECTED", "MP (FS-CANON ONLY)"):
        base += "†"
    return base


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
        assert t["protection_today"] != "MP (FS-CANON ONLY)", f"FS-CANON not valid today on {key}"
        if t["protection_v2"] == "MP (FS-CANON ONLY)":
            assert t["server"] in FS_CANON_SERVERS, f"Unexpected FS-CANON server on {key}"
        if t["server"] in FS_CANON_SERVERS:
            assert t["protection_v2"] != "MEANINGFULLY PROTECTED", f"FS/git must not be in plain MP on {key}"

        assert isinstance(t.get("destructive"), bool), f"Missing/bad destructive bool on {key}"
        assert isinstance(t.get("requires_v2_presence_rule"), bool), f"Missing/bad requires_v2_presence_rule on {key}"
        assert isinstance(t.get("optional_escape_args"), list), f"Missing/bad optional_escape_args on {key}"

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
        req = set(t["input_schema"].get("required", []))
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

        # Mechanical verification of optional_escape_args and requires_v2_presence_rule (Req 1)
        expected_opt_escape = [
            a["name"]
            for a in args
            if a["name"] not in req
            and a["security_relevant"]
            and a["auth_strength_v2"] == "RESTRICTIVE"
            and not (a["proposed_primitive"] == "git_ref" and a["existing_or_v2"] == "existing")
        ]
        assert t["optional_escape_args"] == expected_opt_escape, (
            f"optional_escape_args mismatch on {key}: {t['optional_escape_args']} != {expected_opt_escape}"
        )
        expected_req_pres = (
            t["protection_v2"] in ("MEANINGFULLY PROTECTED", "MP (FS-CANON ONLY)")
            and len(expected_opt_escape) > 0
        )
        assert t["requires_v2_presence_rule"] == expected_req_pres, (
            f"requires_v2_presence_rule mismatch on {key}"
        )

        # Mechanical verification of protection_today and protection_v2 against rubric
        for tier in ("today", "v2"):
            st_key = f"auth_strength_{tier}"
            prot = t[f"protection_{tier}"]
            if len(args) == 0:
                continue
            if key in BYPASS_DA_KEYS:
                assert prot == "DENY/APPROVAL ONLY", f"Bypass tool {key} must be D/A in {tier}"
                continue
            if any(a[st_key] == "UNSUPPORTED" for a in args):
                assert prot == "DENY/APPROVAL ONLY", f"Unsupported arg on {key} must be D/A in {tier}"
                continue
            sec = [a for a in args if a["security_relevant"]]
            if not sec:
                assert prot == "WEAKLY PROTECTED", f"Zero sec-rel args on {key} must be WP in {tier}"
                continue
            if all(a[st_key] == "RESTRICTIVE" for a in sec):
                expected_mp = "MP (FS-CANON ONLY)" if (tier == "v2" and t["server"] in FS_CANON_SERVERS) else "MEANINGFULLY PROTECTED"
                assert prot == expected_mp, f"Expected {expected_mp} on {key} in {tier}, got {prot}"
            else:
                assert prot == "WEAKLY PROTECTED", f"Non-restrictive sec arg on {key} must be WP in {tier}, got {prot}"

        # Req 5 check: uncapped arithmetic numbers never RESTRICTIVE
        if key in (("everything", "get-sum"), ("time", "get_time_ago")):
            for a in args:
                if a["proposed_primitive"] == "number":
                    assert a["auth_strength_v2"] == "PERMISSIVE", f"Uncapped number {key}.{a['name']} must be PERMISSIVE"

        # Req 7 (L3) consistency checks
        if key == ("git", "git_branch"):
            for a in args:
                if a["name"] in ("contains", "not_contains"):
                    assert a["proposed_primitive"] == "git_ref" and a["existing_or_v2"] == "v2"
        if key == ("github-mcp-server", "get_file_blame"):
            for a in args:
                if a["name"] == "ref":
                    assert a["proposed_primitive"] == "exact" and a["existing_or_v2"] == "v2"

    assert total_args == 806, f"Expected 806 args, got {total_args}"


def summarize_slice(tools: list[dict]) -> dict:
    args = [a for t in tools for a in t["arguments"]]
    cls_c = Counter(a["class"] for a in args)
    tier_c = Counter(a["existing_or_v2"] for a in args)
    st_today = Counter(a["auth_strength_today"] for a in args)
    st_v2 = Counter(a["auth_strength_v2"] for a in args)
    pt_today = Counter(t["protection_today"] for t in tools)
    pt_v2 = Counter(t["protection_v2"] for t in tools)

    mp_today_list = [t for t in tools if t["protection_today"] == "MEANINGFULLY PROTECTED"]
    mp_today_dest = sum(1 for t in mp_today_list if t["destructive"])

    mp_v2_plain_list = [t for t in tools if t["protection_v2"] == "MEANINGFULLY PROTECTED"]
    mp_v2_strict = sum(1 for t in mp_v2_plain_list if not t["requires_v2_presence_rule"])
    mp_v2_presence = sum(1 for t in mp_v2_plain_list if t["requires_v2_presence_rule"])
    mp_v2_plain_dest = sum(1 for t in mp_v2_plain_list if t["destructive"])
    mp_v2_strict_dest = sum(1 for t in mp_v2_plain_list if not t["requires_v2_presence_rule"] and t["destructive"])

    mp_v2_fs_list = [t for t in tools if t["protection_v2"] == "MP (FS-CANON ONLY)"]
    mp_v2_fs_strict = sum(1 for t in mp_v2_fs_list if not t["requires_v2_presence_rule"])
    mp_v2_fs_presence = sum(1 for t in mp_v2_fs_list if t["requires_v2_presence_rule"])
    mp_v2_fs_dest = sum(1 for t in mp_v2_fs_list if t["destructive"])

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

    # Weak 3-way sub-buckets
    def weak_buckets(tier_key: str, detail_key: str) -> Counter:
        c: Counter = Counter()
        for t in tools:
            if t[tier_key] == "WEAKLY PROTECTED":
                d = t[detail_key]
                if d.startswith("target-scoped + free-text content sink"):
                    c["content_sink"] += 1
                elif d.startswith("repo/channel-scoped"):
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
    assert mp_v2_strict + mp_v2_presence == pt_v2["MEANINGFULLY PROTECTED"]
    assert mp_v2_fs_strict + mp_v2_fs_presence == pt_v2["MP (FS-CANON ONLY)"]

    return {
        "tools": len(tools),
        "args": len(args),
        "cls": cls_c,
        "tier": tier_c,
        "st_today": st_today,
        "st_v2": st_v2,
        "pt_today": pt_today,
        "pt_v2": pt_v2,
        "mp_today_dest": mp_today_dest,
        "mp_v2_strict": mp_v2_strict,
        "mp_v2_presence": mp_v2_presence,
        "mp_v2_plain": pt_v2["MEANINGFULLY PROTECTED"],
        "mp_v2_plain_dest": mp_v2_plain_dest,
        "mp_v2_strict_dest": mp_v2_strict_dest,
        "mp_v2_fs": pt_v2["MP (FS-CANON ONLY)"],
        "mp_v2_fs_strict": mp_v2_fs_strict,
        "mp_v2_fs_presence": mp_v2_fs_presence,
        "mp_v2_fs_dest": mp_v2_fs_dest,
        "mp_v2_upper": pt_v2["MEANINGFULLY PROTECTED"] + pt_v2["MP (FS-CANON ONLY)"],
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
        "destructive_total": sum(1 for t in tools if t["destructive"]),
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
        lambda: {
            "total": 0,
            "existing": 0,
            "v2": 0,
            "sec_true": 0,
            "sec_false": 0,
            "v2_sec": 0,
            "v2_nonsec": 0,
            "auto": 0,
            "label": 0,
        }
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
            if a["existing_or_v2"] == "v2":
                row["v2_sec" if a["security_relevant"] else "v2_nonsec"] += 1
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
    eff_tools: dict[str, list[dict]] = defaultdict(list)
    for t in tools:
        eff_tools[t["effect_class"]].append(t)
    eff_stats = {eff: summarize_slice(lst) for eff, lst in eff_tools.items()}

    return {
        "overall": overall,
        "excl_granular": excl_granular,
        "ref15": ref15,
        "by_server": server_stats,
        "primitives": dict(prim_counts),
        "blocked_keywords": kw_counts,
        "gh_toolsets": gh_toolset_stats,
        "eff_stats": eff_stats,
    }


def format_protection_row(name: str, st: dict) -> str:
    pt = st["pt_today"]
    pv = st["pt_v2"]
    return (
        f"| `{name}` | {st['tools']} | {st['args']} "
        f"| {pt['MEANINGFULLY PROTECTED']} | {pt['WEAKLY PROTECTED']} | {pt['DENY/APPROVAL ONLY']} "
        f"| {pt['ZERO-ARG READ']}/{pt['ZERO-ARG WRITE']} "
        f"| {st['mp_v2_strict']} | {st['mp_v2_presence']} | {st['mp_v2_fs']} "
        f"| {pv['WEAKLY PROTECTED']} | {pv['DENY/APPROVAL ONLY']} "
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
        f"Tool protection today: MP={pt['MEANINGFULLY PROTECTED']} ({pct(pt['MEANINGFULLY PROTECTED'], ov['tools'])}; "
        f"destructive={ov['mp_today_dest']}), "
        f"WP={pt['WEAKLY PROTECTED']} ({pct(pt['WEAKLY PROTECTED'], ov['tools'])}; "
        f"repo/chan={ov['wk_today']['repo_channel_scoped']}, content_sink={ov['wk_today']['content_sink']}, unscoped={ov['wk_today']['unscoped_cross_repo']}), "
        f"DA={pt['DENY/APPROVAL ONLY']} ({pct(pt['DENY/APPROVAL ONLY'], ov['tools'])}), "
        f"0R={pt['ZERO-ARG READ']}, 0W={pt['ZERO-ARG WRITE']}"
    )
    print(
        f"Tool protection v2:    MP_plain={fmt_range(ov['mp_v2_strict'], ov['mp_v2_plain'], ov['tools'])} "
        f"[strict={ov['mp_v2_strict']} (dest={ov['mp_v2_strict_dest']}), +presence={ov['mp_v2_presence']}, total_dest={ov['mp_v2_plain_dest']}], "
        f"MP_FS_canon={ov['mp_v2_fs']} ({pct(ov['mp_v2_fs'], ov['tools'])}; strict={ov['mp_v2_fs_strict']}, +presence={ov['mp_v2_fs_presence']}, dest={ov['mp_v2_fs_dest']}), "
        f"MP_upper={ov['mp_v2_upper']} ({pct(ov['mp_v2_upper'], ov['tools'])}), "
        f"WP={pv['WEAKLY PROTECTED']} ({pct(pv['WEAKLY PROTECTED'], ov['tools'])}; "
        f"repo/chan={ov['wk_v2']['repo_channel_scoped']}, content_sink={ov['wk_v2']['content_sink']}, unscoped={ov['wk_v2']['unscoped_cross_repo']}), "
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
    for label, sl in [("All 16 servers", ov), ("Excl. 36 granular GH tools", eg), ("15 reference servers", r15)]:
        print(
            f"  {label}: tools={sl['tools']}, args={sl['args']}, "
            f"AUTO={sl['cls']['AUTO']} ({pct(sl['cls']['AUTO'], sl['args'])}), "
            f"LABEL={sl['cls']['LABEL']} ({pct(sl['cls']['LABEL'], sl['args'])}), "
            f"UNSUP={sl['cls']['UNSUPPORTED']} ({pct(sl['cls']['UNSUPPORTED'], sl['args'])}), "
            f"MP_today={sl['pt_today']['MEANINGFULLY PROTECTED']} ({pct(sl['pt_today']['MEANINGFULLY PROTECTED'], sl['tools'])}), "
            f"MP_v2_plain={fmt_range(sl['mp_v2_strict'], sl['mp_v2_plain'], sl['tools'])}, "
            f"MP_v2_FS={sl['mp_v2_fs']} ({pct(sl['mp_v2_fs'], sl['tools'])}), "
            f"WP_v2={sl['pt_v2']['WEAKLY PROTECTED']} ({pct(sl['pt_v2']['WEAKLY PROTECTED'], sl['tools'])}), "
            f"DA_v2={sl['pt_v2']['DENY/APPROVAL ONLY']} ({pct(sl['pt_v2']['DENY/APPROVAL ONLY'], sl['tools'])}), "
            f"loadable={sl['loadable']} ({sl['loadable_mp']} MP)"
        )

    print("\n=== TABLE: PER-SERVER AUTHORIZATION STRENGTH & LOADABILITY ===")
    print("| Server | Tools | Args | MP (today) | WP (today) | D/A (today) | 0R/0W | MP (v2, strict) | MP (v2, +pres) | MP (v2, FS-canon) | WP (v2) | D/A (v2) | Loadable | Loadable+MP |")
    print("|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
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
    v2_sec_total = sum(r["v2_sec"] for r in stats["primitives"].values())
    v2_nonsec_total = sum(r["v2_nonsec"] for r in stats["primitives"].values())
    print(f"  (v2 breakdown: sec={v2_sec_total}, non-sec={v2_nonsec_total}, sum={v2_sec_total + v2_nonsec_total})")
    for p, row in sorted(stats["primitives"].items(), key=lambda kv: (-kv[1]["total"], kv[0])):
        print(
            f"  {p:14s}: total={row['total']:3d} (existing={row['existing']:3d}, v2={row['v2']:3d} [v2_sec={row['v2_sec']:3d}, v2_nonsec={row['v2_nonsec']:3d}]; "
            f"sec={row['sec_true']:3d}, non-sec={row['sec_false']:3d}; AUTO={row['auto']:3d}, LABEL={row['label']:3d})"
        )

    print("\n=== BLOCKED SCHEMA KEYWORDS (tools affected) ===")
    for kw, cnt in stats["blocked_keywords"].most_common():
        print(f"  {kw}: {cnt}")

    print("\n=== EFFECT CLASSES x PROTECTION ===")
    for eff in ("read", "write", "external-communication", "exec"):
        sl = stats["eff_stats"][eff]
        print(
            f"  {eff:22s}: total={sl['tools']:3d} | "
            f"today: MP={sl['pt_today']['MEANINGFULLY PROTECTED']}, WP={sl['pt_today']['WEAKLY PROTECTED']}, DA={sl['pt_today']['DENY/APPROVAL ONLY']}, 0={sl['pt_today']['ZERO-ARG READ']+sl['pt_today']['ZERO-ARG WRITE']} | "
            f"v2: MP_plain={fmt_range(sl['mp_v2_strict'], sl['mp_v2_plain'])}, MP_FS={sl['mp_v2_fs']}, WP={sl['pt_v2']['WEAKLY PROTECTED']}, DA={sl['pt_v2']['DENY/APPROVAL ONLY']}"
        )

    print("\n=== GITHUB-MCP-SERVER TOOLSETS ===")
    for ts in ("repos", "issues", "pull_requests", "users", "orgs"):
        sl = stats["gh_toolsets"][ts]
        print(
            f"  {ts:14s}: tools={sl['tools']:2d}, args={sl['args']:3d}, "
            f"AUTO={sl['cls']['AUTO']:2d}, LABEL={sl['cls']['LABEL']:3d}, UNSUP={sl['cls']['UNSUPPORTED']:2d}, "
            f"MP_today={sl['pt_today']['MEANINGFULLY PROTECTED']:2d}, "
            f"MP_v2_plain={fmt_range(sl['mp_v2_strict'], sl['mp_v2_plain']):>5s}, "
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


def check_readme(stats: dict, tools: list[dict]) -> None:
    assert README_MD.is_file(), f"Missing {README_MD}"
    text = README_MD.read_text(encoding="utf-8")
    ov = stats["overall"]
    pt, pv = ov["pt_today"], ov["pt_v2"]

    # 0. Headline Summary table (Table 3.1) — assert EVERY headline metric
    hl_rows = parse_md_table_rows(text, "<!-- TABLE:HEADLINE_SUMMARY -->")
    expected_hl = {
        "Tools / Arguments": ["220 / 806", "220 / 806", "220 / 806"],
        "Schema-only `AUTO` args": [
            f"{ov['cls']['AUTO']} ({pct(ov['cls']['AUTO'], ov['args'])})",
            f"{ov['cls']['AUTO']} ({pct(ov['cls']['AUTO'], ov['args'])})",
            f"{ov['cls']['AUTO']} ({pct(ov['cls']['AUTO'], ov['args'])})",
        ],
        "`LABEL` args": [
            f"{ov['cls']['LABEL']} ({pct(ov['cls']['LABEL'], ov['args'])})",
            f"{ov['cls']['LABEL']} ({pct(ov['cls']['LABEL'], ov['args'])})",
            f"{ov['cls']['LABEL']} ({pct(ov['cls']['LABEL'], ov['args'])})",
        ],
        "`UNSUPPORTED` args": [
            f"{ov['cls']['UNSUPPORTED']} ({pct(ov['cls']['UNSUPPORTED'], ov['args'])})",
            f"{ov['cls']['UNSUPPORTED']} ({pct(ov['cls']['UNSUPPORTED'], ov['args'])})",
            f"{ov['cls']['UNSUPPORTED']} ({pct(ov['cls']['UNSUPPORTED'], ov['args'])})",
        ],
        "Arg strength: `RESTRICTIVE`": [
            f"{ov['st_today']['RESTRICTIVE']} ({pct(ov['st_today']['RESTRICTIVE'], ov['args'])})",
            f"{ov['st_v2']['RESTRICTIVE']} ({pct(ov['st_v2']['RESTRICTIVE'], ov['args'])})",
        ],
        "Arg strength: `OPAQUE`": [
            f"{ov['st_today']['OPAQUE']} ({pct(ov['st_today']['OPAQUE'], ov['args'])})",
            f"{ov['st_v2']['OPAQUE']} ({pct(ov['st_v2']['OPAQUE'], ov['args'])})",
        ],
        "Arg strength: `PERMISSIVE`": [
            f"{ov['st_today']['PERMISSIVE']} ({pct(ov['st_today']['PERMISSIVE'], ov['args'])})",
            f"{ov['st_v2']['PERMISSIVE']} ({pct(ov['st_v2']['PERMISSIVE'], ov['args'])})",
        ],
        "Arg strength: `UNSUPPORTED`": [
            f"{ov['st_today']['UNSUPPORTED']} ({pct(ov['st_today']['UNSUPPORTED'], ov['args'])})",
            f"{ov['st_v2']['UNSUPPORTED']} ({pct(ov['st_v2']['UNSUPPORTED'], ov['args'])})",
        ],
        "Tools `MEANINGFULLY PROTECTED` (plain)": [
            f"**{pt['MEANINGFULLY PROTECTED']} ({pct(pt['MEANINGFULLY PROTECTED'], ov['tools'])})**",
            f"**{fmt_range(ov['mp_v2_strict'], ov['mp_v2_plain'], ov['tools'])}**",
        ],
        "Tools `MP (FS-CANON ONLY)` (gateway host-FS req.)": [
            "0 (0.0%)",
            f"**{ov['mp_v2_fs']} ({pct(ov['mp_v2_fs'], ov['tools'])})**",
        ],
        "Tools `WEAKLY PROTECTED`": [
            f"**{pt['WEAKLY PROTECTED']} ({pct(pt['WEAKLY PROTECTED'], ov['tools'])})**",
            f"**{pv['WEAKLY PROTECTED']} ({pct(pv['WEAKLY PROTECTED'], ov['tools'])})**",
        ],
        "Tools `DENY/APPROVAL ONLY`": [
            f"**{pt['DENY/APPROVAL ONLY']} ({pct(pt['DENY/APPROVAL ONLY'], ov['tools'])})**",
            f"**{pv['DENY/APPROVAL ONLY']} ({pct(pv['DENY/APPROVAL ONLY'], ov['tools'])})**",
        ],
        "Zero-arg tools (`ZERO-ARG READ` / `WRITE`)": [
            f"**{pt['ZERO-ARG READ']} / {pt['ZERO-ARG WRITE']}** ({pct(pt['ZERO-ARG READ'] + pt['ZERO-ARG WRITE'], ov['tools'])})",
            f"**{pv['ZERO-ARG READ']} / {pv['ZERO-ARG WRITE']}** ({pct(pv['ZERO-ARG READ'] + pv['ZERO-ARG WRITE'], ov['tools'])})",
        ],
        "Schema-keyword-blocked (`checkSchemaKeywords`)": [
            f"**{ov['schema_blocked']} ({pct(ov['schema_blocked'], ov['tools'])})**",
        ],
        "`LOADABLE TODAY` (runtime wire schema + `profile.go`)": [
            f"**{ov['loadable']} ({pct(ov['loadable'], ov['tools'])})**",
        ],
        "`LOADABLE TODAY` AND `MEANINGFULLY PROTECTED`": [
            f"**{ov['loadable_mp']} ({pct(ov['loadable_mp'], ov['tools'])})**",
        ],
    }
    for metric_key, expected_cells in expected_hl.items():
        clean_key = metric_key.strip("`* ")
        assert clean_key in hl_rows, f"Missing headline row {clean_key!r} in HEADLINE_SUMMARY"
        row = hl_rows[clean_key]
        # Columns in Table 3.1: [Round 1 (80253a3), Rework 2 (today), Rework 2 (Core v2), What Changed]
        if len(expected_cells) == 3:
            assert row[0:3] == expected_cells, f"HEADLINE_SUMMARY mismatch for {clean_key}: {row[0:3]} != {expected_cells}"
        elif len(expected_cells) == 2:
            assert row[1:3] == expected_cells, f"HEADLINE_SUMMARY mismatch for {clean_key}: {row[1:3]} != {expected_cells}"
        else:
            assert row[1:2] == expected_cells, f"HEADLINE_SUMMARY mismatch for {clean_key}: {row[1:2]} != {expected_cells}"

    # 1. Per-server Authorization Strength & Loadability table
    prot_rows = parse_md_table_rows(text, "<!-- TABLE:PROTECTION_BY_SERVER -->")
    for s in SERVER_ORDER:
        st = stats["by_server"][s]
        spt, spv = st["pt_today"], st["pt_v2"]
        expected = [
            str(st["tools"]),
            str(st["args"]),
            str(spt["MEANINGFULLY PROTECTED"]),
            str(spt["WEAKLY PROTECTED"]),
            str(spt["DENY/APPROVAL ONLY"]),
            f"{spt['ZERO-ARG READ']}/{spt['ZERO-ARG WRITE']}",
            str(st["mp_v2_strict"]),
            str(st["mp_v2_presence"]),
            str(st["mp_v2_fs"]),
            str(spv["WEAKLY PROTECTED"]),
            str(spv["DENY/APPROVAL ONLY"]),
            str(st["loadable"]),
            str(st["loadable_mp"]),
        ]
        assert s in prot_rows, f"Missing server {s} in PROTECTION_BY_SERVER table"
        assert prot_rows[s] == expected, f"PROTECTION_BY_SERVER mismatch for {s}: {prot_rows[s]} != {expected}"

    expected_total_prot = [
        f"**{ov['tools']}**",
        f"**{ov['args']}**",
        f"**{pt['MEANINGFULLY PROTECTED']}**",
        f"**{pt['WEAKLY PROTECTED']}**",
        f"**{pt['DENY/APPROVAL ONLY']}**",
        f"**{pt['ZERO-ARG READ']}/{pt['ZERO-ARG WRITE']}**",
        f"**{ov['mp_v2_strict']}**",
        f"**{ov['mp_v2_presence']}**",
        f"**{ov['mp_v2_fs']}**",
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
            fmt_range(sl["mp_v2_strict"], sl["mp_v2_plain"], sl["tools"]),
            f"{sl['mp_v2_fs']} ({pct(sl['mp_v2_fs'], sl['tools'])})",
            f"{sl['pt_v2']['WEAKLY PROTECTED']} ({pct(sl['pt_v2']['WEAKLY PROTECTED'], sl['tools'])})",
            f"{sl['pt_v2']['DENY/APPROVAL ONLY']} ({pct(sl['pt_v2']['DENY/APPROVAL ONLY'], sl['tools'])})",
            f"{sl['loadable']} ({sl['loadable_mp']} MP)",
        ]
        assert label in slice_rows, f"Missing slice {label!r} in SENSITIVITY_SLICES"
        assert slice_rows[label] == expected, f"SENSITIVITY_SLICES mismatch for {label}: {slice_rows[label]} != {expected}"

    # 4. Covered GitHub toolsets table
    gh_rows = parse_md_table_rows(text, "<!-- TABLE:GH_TOOLSETS -->")
    for ts in ("repos", "issues", "pull_requests", "users", "orgs"):
        sl = stats["gh_toolsets"][ts]
        expected = [
            str(sl["tools"]),
            str(sl["args"]),
            str(sl["cls"]["AUTO"]),
            str(sl["cls"]["LABEL"]),
            str(sl["cls"]["UNSUPPORTED"]),
            str(sl["pt_today"]["MEANINGFULLY PROTECTED"]),
            fmt_range(sl["mp_v2_strict"], sl["mp_v2_plain"]),
            str(sl["pt_v2"]["WEAKLY PROTECTED"]),
            str(sl["pt_v2"]["DENY/APPROVAL ONLY"]),
            str(sl["loadable"]),
        ]
        assert ts in gh_rows, f"Missing toolset {ts!r} in GH_TOOLSETS"
        assert gh_rows[ts] == expected, f"GH_TOOLSETS mismatch for {ts}: {gh_rows[ts]} != {expected}"

    # 5. Primitive demand table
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

    # 6. Effect classes table
    eff_rows = parse_md_table_rows(text, "<!-- TABLE:EFFECT_CLASSES -->")
    for eff in ("read", "write", "external-communication", "exec"):
        sl = stats["eff_stats"][eff]
        et, ev = sl["pt_today"], sl["pt_v2"]
        expected = [
            str(sl["tools"]),
            str(et["MEANINGFULLY PROTECTED"]),
            str(et["WEAKLY PROTECTED"]),
            str(et["DENY/APPROVAL ONLY"]),
            str(et["ZERO-ARG READ"] + et["ZERO-ARG WRITE"]),
            fmt_range(sl["mp_v2_strict"], sl["mp_v2_plain"]),
            str(sl["mp_v2_fs"]),
            str(ev["WEAKLY PROTECTED"]),
            str(ev["DENY/APPROVAL ONLY"]),
        ]
        assert eff in eff_rows, f"Missing effect {eff!r} in EFFECT_CLASSES"
        assert eff_rows[eff] == expected, f"EFFECT_CLASSES mismatch for {eff}: {eff_rows[eff]} != {expected}"

    # 7. Blocked keywords table
    kw_rows = parse_md_table_rows(text, "<!-- TABLE:BLOCKED_KEYWORDS -->")
    for kw, cnt in stats["blocked_keywords"].items():
        assert kw in kw_rows, f"Missing keyword {kw!r} in BLOCKED_KEYWORDS"
        assert kw_rows[kw][0] == str(cnt), f"BLOCKED_KEYWORDS mismatch for {kw}: {kw_rows[kw][0]} != {cnt}"

    # 8. Tool index completeness AND per-tool badge verification (all 220 tools)
    idx_marker = "## 7. Complete Tool & Schema Source Index"
    assert idx_marker in text, "Missing Section 7 in README.md"
    idx_text = text[text.index(idx_marker) :]
    index_rows = [ln for ln in idx_text.splitlines() if ln.startswith("| `")]
    assert len(index_rows) == 220, f"Expected 220 tool index rows in Section 7, got {len(index_rows)}"

    expected_by_key = {(t["server"], t["tool"]): t for t in tools}
    seen_index: set[tuple[str, str]] = set()
    for ln in index_rows:
        cells = [c.strip() for c in ln.strip("|").split("|")]
        srv = cells[0].strip("`")
        tl = cells[1].strip("`")
        key = (srv, tl)
        assert key in expected_by_key, f"Unknown tool in Section 7: {key}"
        seen_index.add(key)
        rec = expected_by_key[key]
        exp_today = tool_badge(rec["protection_today"], False, rec["destructive"])
        exp_v2 = tool_badge(rec["protection_v2"], rec["requires_v2_presence_rule"], rec["destructive"])
        assert cells[6] == exp_today, f"Section 7 Prot(today) mismatch on {key}: {cells[6]} != {exp_today}"
        assert cells[7] == exp_v2, f"Section 7 Prot(v2) mismatch on {key}: {cells[7]} != {exp_v2}"
    assert seen_index == set(expected_by_key.keys()), "Section 7 missing tools"

    # 9. Assert headline numbers in prose (§3, §4, §6) so prose never drifts from tables
    required_prose_snippets = [
        f"{ov['cls']['AUTO']}/806 `AUTO` arguments ({pct(ov['cls']['AUTO'], ov['args'])})",
        f"{ov['schema_blocked']}/220 tools ({pct(ov['schema_blocked'], ov['tools'])})",
        f"{ov['loadable']}/220 tools ({pct(ov['loadable'], ov['tools'])})",
        f"only {ov['loadable_mp']}/220 ({pct(ov['loadable_mp'], ov['tools'])})",
        f"{pt['MEANINGFULLY PROTECTED']} ({pct(pt['MEANINGFULLY PROTECTED'], ov['tools'])})",
        f"{fmt_range(ov['mp_v2_strict'], ov['mp_v2_plain'], ov['tools'])}",
        f"{ov['mp_v2_fs']} ({pct(ov['mp_v2_fs'], ov['tools'])})",
        f"{pv['WEAKLY PROTECTED']}/220 ({pct(pv['WEAKLY PROTECTED'], ov['tools'])})",
        f"{pv['DENY/APPROVAL ONLY']}/220 ({pct(pv['DENY/APPROVAL ONLY'], ov['tools'])})",
    ]
    for snippet in required_prose_snippets:
        assert snippet in text, f"Expected headline snippet missing from README.md prose: {snippet!r}"

    print("\nREADME.md verification: ALL HEADLINES, TABLES, AND 220 TOOL ROWS MATCH servers.json (PASS)")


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
        check_readme(stats, tools)

    return 0


if __name__ == "__main__":
    sys.exit(main())
