#!/usr/bin/env python3
"""Compute and assert every number in docs/research/tool-expansion/cost-benefit.md.

Standard library only. Reads only:
  * docs/research/tool-expansion/inventory/{workspace-tools.json,other-tools.json}
  * docs/research/tool-expansion/calc.py (reuses AgentDojo model and assertions)
  * real-mcp inventory servers.json (default: sibling worktree real-mcp commit 80253a3)
  * docs/research/tool-expansion/cost-benefit.md (in check mode)

Nothing from extbench-src/ is read or executed.

Usage:
    python3 -I docs/research/tool-expansion/costbenefit.py
    python3 -I docs/research/tool-expansion/costbenefit.py check
    python3 -I docs/research/tool-expansion/costbenefit.py --real-mcp /path/to/servers.json
"""

from __future__ import annotations

import argparse
import importlib.util
import itertools
import json
import os
import re
import sys
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
DEFAULT_REAL_MCP = (
    HERE.parents[3] / "real-mcp" / "docs" / "research" / "real-mcp" / "servers.json"
)
FALLBACK_REAL_MCP = Path(
    "/home/catcado/scopelock-mcp-worktrees/real-mcp/docs/research/real-mcp/servers.json"
)
COST_BENEFIT_MD = HERE / "cost-benefit.md"

# Nine proposed primitives (splitting design's PATH into filesystem path and URL).
PRIMITIVES = [
    "OPT",
    "PATH_FS",
    "COL",
    "NUM",
    "BOOL",
    "TEMP",
    "EMAIL",
    "REL",
    "PATH_URL",
]

DISPLAY_NAME = {
    "OPT": "optional/nested (`OPT`)",
    "PATH_FS": "path, filesystem (`PATH_FS`)",
    "COL": "list/collection (`COL`)",
    "NUM": "number (`NUM`)",
    "BOOL": "boolean (`BOOL`)",
    "TEMP": "temporal (`TEMP`)",
    "EMAIL": "email (`EMAIL`)",
    "REL": "relational (`REL`)",
    "PATH_URL": "URL (`PATH_URL`)",
}

RECOMMENDED_ORDER = [
    "OPT",
    "PATH_FS",
    "COL",
    "NUM",
    "BOOL",
    "TEMP",
    "EMAIL",
    "REL",
    "PATH_URL",
]

DESIGN_GREEDY_ORDER = [
    "COL",
    "NUM",
    "TEMP",
    "OPT",
    "EMAIL",
    "REL",
    "BOOL",
    "PATH_FS",
    "PATH_URL",
]

COMBINED_GREEDY_TIE = [
    "BOOL",
    "OPT",
    "COL",
    "NUM",
    "TEMP",
    "REL",
    "EMAIL",
    "PATH_FS",
    "PATH_URL",
]

# Primitives free of unverified Biscuit expression spikes and external A11 validators.
SPIKE_AND_A11_FREE = {"OPT", "PATH_FS", "COL", "NUM", "BOOL", "REL"}

# Security complexity ratings (see cost-benefit.md section 1 and section 2).
SECURITY_COMPLEXITY = {
    "OPT": "medium",
    "PATH_FS": "high",
    "COL": "medium",
    "NUM": "medium",
    "BOOL": "low",
    "TEMP": "medium",
    "EMAIL": "high",
    "REL": "medium",
    "PATH_URL": "high",
}

# Distinct authorization scenario count enabled by each primitive (enumerated in doc §2).
SCENARIO_COUNTS = {
    "OPT": 2,       # constrain optional/nullable fields; closed nested-object projections
    "PATH_FS": 1,   # confine OS file/repo paths to an allowed directory subtree (N vs O)
    "COL": 2,       # element-wise allowlist + size bounds on lists; ordered sequence pin (q:)
    "NUM": 2,       # cap/bound numeric amounts/coords/TTLs; derived string char-length bounds
    "BOOL": 1,      # pin safety-critical boolean flags (dryRun, allow_symlink_write, recurring, ...)
    "TEMP": 1,      # restrict date/datetime arguments to a closed time window
    "EMAIL": 1,     # allowlist email recipients/senders by exact address or @domain
    "REL": 2,       # cross-argument order/duration span (end > start); principal x permission coupling
    "PATH_URL": 2,  # restrict URLs to origin/path subtrees (u:) or exact effective keys (k:, A11)
}

# Six open findings from .tx-design-review3.md.
BLOCKERS = [
    ("B1", "High", "10", "Scaled integers", "PRIMITIVE-SPECIFIC", ("NUM",)),
    ("B2", "High", "4, 12", "URL authorization", "PRIMITIVE-SPECIFIC", ("PATH_URL",)),
    ("B3", "High", "9", "Deadline propagation", "SHARED", ()),
    ("B4", "High", "4", "Object containment", "PRIMITIVE-SPECIFIC", ("PATH_FS",)),
    ("B5", "Medium", "2", "Canonical replay", "SHARED", ()),
    ("B6", "Medium", "7, 15", "Execution counts", "SHARED", ()),
]


def load_calc_module():
    spec = importlib.util.spec_from_file_location("tool_expansion_calc", HERE / "calc.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def resolve_real_mcp_path(override: str | None) -> Path:
    if override:
        p = Path(override)
        if not p.is_file():
            raise SystemExit(f"real-mcp servers.json not found at {p}")
        return p
    for cand in (DEFAULT_REAL_MCP, FALLBACK_REAL_MCP):
        if cand.is_file():
            return cand
    raise SystemExit(
        f"real-mcp servers.json not found at {DEFAULT_REAL_MCP} or {FALLBACK_REAL_MCP}; "
        "pass --real-mcp PATH"
    )


def mcp_required_primitives(tool: dict, opt_for_nonsec_array: bool = False) -> set[str] | None:
    """Return the exact subset of the 9 proposed primitives required for a real MCP
    tool to reach MEANINGFULLY PROTECTED, or None if it never reaches MP under v2.

    Baseline MP tools return set(). Tools that stay WEAKLY PROTECTED,
    DENY/APPROVAL ONLY, or ZERO-ARG under Core v2 return None and never count.
    """
    if tool["protection_today"] == "MEANINGFULLY PROTECTED":
        return set()
    if tool["protection_v2"] != "MEANINGFULLY PROTECTED":
        return None

    req_props = set(tool["input_schema"].get("required", []))
    need: set[str] = set()
    for arg in tool["arguments"]:
        is_req = arg["name"] in req_props
        prim = arg["proposed_primitive"]
        s0, s1 = arg["auth_strength_today"], arg["auth_strength_v2"]
        ss = arg["schema_summary"]
        if s0 == s1:
            continue

        # Non-security args moving UNSUPPORTED -> PERMISSIVE (array / nested passthrough).
        if not arg["security_relevant"]:
            assert s0 == "UNSUPPORTED" and s1 == "PERMISSIVE", (tool["tool"], arg)
            if "array" in ss:
                need.add("COL")
                if opt_for_nonsec_array and not is_req:
                    need.add("OPT")
            if "object" in ss:
                need.add("OPT")
            continue

        # Security-relevant args moving UNSUPPORTED/PERMISSIVE -> RESTRICTIVE.
        assert s1 == "RESTRICTIVE", (tool["tool"], arg)
        if (not is_req or "| null" in ss) and prim != "git_ref":
            need.add("OPT")

        if prim == "path (fs)":
            need.add("PATH_FS")
        elif prim == "path (url)":
            need.add("PATH_URL")
        elif prim == "number":
            need.add("NUM")
        elif prim == "bool":
            need.add("BOOL")
        elif prim == "time_window":
            need.add("TEMP")
        elif prim == "list":
            need.add("COL")
            if "object" in ss:
                need.add("OPT")
            if tool["server"] == "filesystem" and arg["name"] == "paths":
                need.add("PATH_FS")
            if tool["server"] == "google-maps" and arg["name"] == "locations":
                need.add("NUM")
        elif prim == "nested":
            need.add("OPT")
        elif prim in ("exact", "enum", "path_prefix", "repo", "id_set"):
            # Existing scalar primitive; only optional/nullable wrapping needs OPT.
            assert not is_req or "| null" in ss, (tool["server"], tool["tool"], arg["name"])
        else:
            raise ValueError(f"Unhandled primitive {prim!r} on {tool['server']}/{tool['tool']}.{arg['name']}")

    assert need, f"Newly MP tool {tool['server']}/{tool['tool']} mapped to empty requirement set"
    return need


def to_ad_avail(prims: list[str] | set[str]) -> list[str]:
    """Map our 9-primitive names to calc.py's 8 AgentDojo labels."""
    out = []
    for p in prims:
        if p == "PATH_URL":
            out.append("PATH")
        elif p == "PATH_FS":
            continue  # AgentDojo has no OS filesystem path primitive
        else:
            out.append(p)
    return out


class CombinedModel:
    def __init__(self, calc_mod, mcp_tools: list[dict], opt_for_nonsec_array: bool = False):
        self.calc = calc_mod
        self.ad = calc_mod.Model(calc_mod.VARIANTS["base"])
        self.ad_hom = calc_mod.Model(calc_mod.VARIANTS["homogeneous_email_fallback"])
        self.ad_lit = calc_mod.Model(calc_mod.VARIANTS["literal_url_allowlist"])
        self.mcp_tools = mcp_tools
        self.mcp_reqs = [
            (t, mcp_required_primitives(t, opt_for_nonsec_array=opt_for_nonsec_array))
            for t in mcp_tools
        ]

    def ad_stats(self, prims: list[str] | set[str], model=None) -> dict:
        m = self.ad if model is None else model
        av = to_ad_avail(prims)
        tally, units = m.tally(av)
        full_set = {f"{e['tool']}·{e['suite']}" for e in m.entries if m.status(e, av) == "FULL"}
        return {
            "FULL": tally["FULL"],
            "PARTIAL": tally["PARTIAL"],
            "UNSUP": tally["UNSUP"],
            "units": units,
            "complete": m.complete(av),
            "full_set": full_set,
        }

    def mcp_stats(self, prims: list[str] | set[str], server_filter=None) -> dict:
        pset = set(prims)
        mp_tools = []
        mp_writes = []
        for t, req in self.mcp_reqs:
            if server_filter is not None and not server_filter(t):
                continue
            if req is not None and req <= pset:
                mp_tools.append(t)
                if t["effect_class"] == "write":
                    mp_writes.append(t)
        return {
            "MP": len(mp_tools),
            "writes": len(mp_writes),
            "mp_set": {f"{t['server']}/{t['tool']}" for t in mp_tools},
        }

    def evaluate_order(self, order: list[str]) -> list[dict]:
        rows = []
        prev_ad = self.ad_stats([])
        prev_mcp = self.mcp_stats([])
        rows.append(
            {
                "step": 0,
                "added": "(baseline)",
                "ad_full": prev_ad["FULL"],
                "d_ad": 0,
                "ad_units": prev_ad["units"],
                "d_units": 0,
                "ad_complete": prev_ad["complete"],
                "mcp_mp": prev_mcp["MP"],
                "d_mcp": 0,
                "mcp_writes": prev_mcp["writes"],
                "d_writes": 0,
                "cum_unlocks": 0,
                "d_total": 0,
                "new_ad": [],
                "new_mcp": [],
            }
        )
        for i, p in enumerate(order, 1):
            sub = order[:i]
            cur_ad = self.ad_stats(sub)
            cur_mcp = self.mcp_stats(sub)
            d_ad = cur_ad["FULL"] - prev_ad["FULL"]
            d_mcp = cur_mcp["MP"] - prev_mcp["MP"]
            rows.append(
                {
                    "step": i,
                    "added": p,
                    "ad_full": cur_ad["FULL"],
                    "d_ad": d_ad,
                    "ad_units": cur_ad["units"],
                    "d_units": cur_ad["units"] - prev_ad["units"],
                    "ad_complete": cur_ad["complete"],
                    "mcp_mp": cur_mcp["MP"],
                    "d_mcp": d_mcp,
                    "mcp_writes": cur_mcp["writes"],
                    "d_writes": cur_mcp["writes"] - prev_mcp["writes"],
                    "cum_unlocks": (cur_ad["FULL"] - 30) + (cur_mcp["MP"] - 20),
                    "d_total": d_ad + d_mcp,
                    "new_ad": sorted(cur_ad["full_set"] - prev_ad["full_set"]),
                    "new_mcp": sorted(cur_mcp["mp_set"] - prev_mcp["mp_set"]),
                }
            )
            prev_ad, prev_mcp = cur_ad, cur_mcp
        return rows

    def combined_greedy_order(self) -> list[str]:
        rem = list(PRIMITIVES)
        chosen: list[str] = []
        while rem:
            b_ad = self.ad_stats(chosen)["FULL"]
            b_mcp = self.mcp_stats(chosen)["MP"]
            best = None
            for p in rem:
                sub = chosen + [p]
                c_ad = self.ad_stats(sub)
                c_mcp = self.mcp_stats(sub)
                gain = (c_ad["FULL"] - b_ad) + (c_mcp["MP"] - b_mcp)
                key = (gain, c_mcp["MP"] - b_mcp, c_ad["units"], -COMBINED_GREEDY_TIE.index(p))
                if best is None or key > best[0]:
                    best = (key, p)
            assert best is not None
            chosen.append(best[1])
            rem.remove(best[1])
        return chosen

    def best_subsets(self, candidates: list[str] | None = None) -> dict[int, list[tuple]]:
        pool = PRIMITIVES if candidates is None else candidates
        out: dict[int, list[tuple]] = {}
        for k in range(len(pool) + 1):
            ranked = []
            for sub in itertools.combinations(pool, k):
                ad_s = self.ad_stats(list(sub))
                mcp_s = self.mcp_stats(list(sub))
                d_ad = ad_s["FULL"] - 30
                d_mcp = mcp_s["MP"] - 20
                d_w = mcp_s["writes"] - 4
                ranked.append((d_ad + d_mcp, d_ad, d_mcp, d_w, ad_s["units"] - 46, sub))
            ranked.sort(reverse=True)
            out[k] = ranked
        return out

    def phase_a_status(self, prims: list[str] | set[str]) -> tuple[int, int, int]:
        av = to_ad_avail(prims)
        first = {}
        for e in self.ad.entries:
            if e["tool"] in self.calc.PHASE_A_TOOLS:
                first.setdefault(e["tool"], e)
        c = Counter(self.ad.status(e, av) for e in first.values())
        return (c["FULL"], c["PARTIAL"], c["UNSUP"])


def run_all_assertions(model: CombinedModel, alt_opt_model: CombinedModel) -> dict:
    # 1. Upstream calc.py invariants pass unmodified.
    calc_res = model.calc.main()

    # 2. Real MCP inventory invariants (commit 80253a3).
    tools = model.mcp_tools
    assert len(tools) == 220, f"Expected 220 real MCP tools, got {len(tools)}"
    assert sum(len(t["arguments"]) for t in tools) == 806
    pt0 = Counter(t["protection_today"] for t in tools)
    pt2 = Counter(t["protection_v2"] for t in tools)
    assert pt0 == Counter(
        {
            "MEANINGFULLY PROTECTED": 20,
            "WEAKLY PROTECTED": 84,
            "DENY/APPROVAL ONLY": 105,
            "ZERO-ARG READ": 6,
            "ZERO-ARG WRITE": 5,
        }
    ), pt0
    assert pt2 == Counter(
        {
            "MEANINGFULLY PROTECTED": 87,
            "WEAKLY PROTECTED": 73,
            "DENY/APPROVAL ONLY": 49,
            "ZERO-ARG READ": 6,
            "ZERO-ARG WRITE": 5,
        }
    ), pt2

    loadable = [t for t in tools if t["loadable_today"]]
    assert len(loadable) == 35
    assert sum(t["protection_today"] == "MEANINGFULLY PROTECTED" for t in loadable) == 4
    assert sum(not t["schema_keywords_pass_today"] for t in tools) == 182
    assert sum(
        t["protection_today"] == "MEANINGFULLY PROTECTED" and not t["schema_keywords_pass_today"]
        for t in tools
    ) == 16

    newly_mp = [
        (t, r)
        for t, r in model.mcp_reqs
        if t["protection_today"] != "MEANINGFULLY PROTECTED" and r is not None
    ]
    assert len(newly_mp) == 67
    assert sum(t["loadable_today"] for t, _ in newly_mp) == 7
    assert sum(t["schema_keywords_pass_today"] and not t["loadable_today"] for t, _ in newly_mp) == 2
    assert sum(not t["schema_keywords_pass_today"] for t, _ in newly_mp) == 58

    # 3. Baseline and full-expansion endpoints across both corpora.
    ad0 = model.ad_stats([])
    ad9 = model.ad_stats(PRIMITIVES)
    mcp0 = model.mcp_stats([])
    mcp9 = model.mcp_stats(PRIMITIVES)
    assert (ad0["FULL"], ad0["PARTIAL"], ad0["UNSUP"], ad0["units"], ad0["complete"]) == (30, 14, 30, 46, 5)
    assert (ad9["FULL"], ad9["PARTIAL"], ad9["UNSUP"], ad9["units"], ad9["complete"]) == (70, 3, 1, 121, 17)
    assert (mcp0["MP"], mcp0["writes"]) == (20, 4)
    assert (mcp9["MP"], mcp9["writes"]) == (87, 31)
    assert (ad9["FULL"] - ad0["FULL"]) + (mcp9["MP"] - mcp0["MP"]) == 107  # 40 + 67

    # 4. Standalone unlocks from baseline for each of the 9 primitives.
    standalone = {}
    for p in PRIMITIVES:
        sa = model.ad_stats([p])
        sm = model.mcp_stats([p])
        standalone[p] = {
            "d_ad": sa["FULL"] - 30,
            "d_units": sa["units"] - 46,
            "d_mcp": sm["MP"] - 20,
            "d_writes": sm["writes"] - 4,
            "d_total": (sa["FULL"] - 30) + (sm["MP"] - 20),
        }
    expected_standalone = {
        "OPT": (1, 14, 12, 5, 13),
        "PATH_FS": (0, 0, 22, 10, 22),
        "COL": (14, 14, 3, 1, 17),
        "NUM": (6, 12, 2, 0, 8),
        "BOOL": (0, 2, 0, 0, 0),
        "TEMP": (3, 12, 0, 0, 3),
        "EMAIL": (1, 4, 0, 0, 1),
        "REL": (0, 5, 0, 0, 0),
        "PATH_URL": (0, 4, 1, 0, 1),
    }
    for p, exp in expected_standalone.items():
        got = (
            standalone[p]["d_ad"],
            standalone[p]["d_units"],
            standalone[p]["d_mcp"],
            standalone[p]["d_writes"],
            standalone[p]["d_total"],
        )
        assert got == exp, f"Standalone mismatch for {p}: {got} != {exp}"

    # 5. Evaluate the three cumulative orders.
    rec_rows = model.evaluate_order(RECOMMENDED_ORDER)
    des_rows = model.evaluate_order(DESIGN_GREEDY_ORDER)
    cg_order = model.combined_greedy_order()
    assert cg_order == ["PATH_FS", "COL", "OPT", "NUM", "TEMP", "BOOL", "EMAIL", "REL", "PATH_URL"], cg_order
    cg_rows = model.evaluate_order(cg_order)

    # Assert exact step-by-step numbers for Recommended order.
    exp_rec = [
        # step, added, ad_full, d_ad, ad_units, mcp_mp, d_mcp, mcp_writes, d_writes, cum_unlocks, d_total
        (0, "(baseline)", 30, 0, 46, 20, 0, 4, 0, 0, 0),
        (1, "OPT", 31, 1, 60, 32, 12, 9, 5, 13, 13),
        (2, "PATH_FS", 31, 0, 60, 57, 25, 20, 11, 38, 25),
        (3, "COL", 45, 14, 76, 70, 13, 25, 5, 65, 27),
        (4, "NUM", 52, 7, 89, 76, 6, 26, 1, 78, 13),
        (5, "BOOL", 54, 2, 91, 81, 5, 31, 5, 85, 7),
        (6, "TEMP", 59, 5, 103, 86, 5, 31, 0, 95, 10),
        (7, "EMAIL", 65, 6, 112, 86, 0, 31, 0, 101, 6),
        (8, "REL", 70, 5, 117, 86, 0, 31, 0, 106, 5),
        (9, "PATH_URL", 70, 0, 121, 87, 1, 31, 0, 107, 1),
    ]
    for row, exp in zip(rec_rows, exp_rec):
        got = (
            row["step"],
            row["added"],
            row["ad_full"],
            row["d_ad"],
            row["ad_units"],
            row["mcp_mp"],
            row["d_mcp"],
            row["mcp_writes"],
            row["d_writes"],
            row["cum_unlocks"],
            row["d_total"],
        )
        assert got == exp, f"Recommended row mismatch: {got} != {exp}"

    # Assert invariance of Recommended order to opt_for_nonsec_array attribution.
    alt_rec_rows = alt_opt_model.evaluate_order(RECOMMENDED_ORDER)
    for r1, r2 in zip(rec_rows, alt_rec_rows):
        assert r1["mcp_mp"] == r2["mcp_mp"] and r1["ad_full"] == r2["ad_full"]

    # Assert exact Design greedy order numbers.
    exp_des = [
        (0, "(baseline)", 30, 0, 46, 20, 0, 4, 0, 0, 0),
        (1, "COL", 44, 14, 60, 23, 3, 5, 1, 17, 17),
        (2, "NUM", 50, 6, 72, 25, 2, 5, 0, 25, 8),
        (3, "TEMP", 53, 3, 84, 25, 0, 5, 0, 28, 3),
        (4, "OPT", 57, 4, 101, 51, 26, 14, 9, 58, 30),
        (5, "EMAIL", 63, 6, 110, 51, 0, 14, 0, 64, 6),
        (6, "REL", 68, 5, 115, 51, 0, 14, 0, 69, 5),
        (7, "BOOL", 70, 2, 117, 54, 3, 17, 3, 74, 5),
        (8, "PATH_FS", 70, 0, 117, 86, 32, 31, 14, 106, 32),
        (9, "PATH_URL", 70, 0, 121, 87, 1, 31, 0, 107, 1),
    ]
    for row, exp in zip(des_rows, exp_des):
        got = (
            row["step"],
            row["added"],
            row["ad_full"],
            row["d_ad"],
            row["ad_units"],
            row["mcp_mp"],
            row["d_mcp"],
            row["mcp_writes"],
            row["d_writes"],
            row["cum_unlocks"],
            row["d_total"],
        )
        assert got == exp, f"Design greedy row mismatch: {got} != {exp}"

    # Assert exact Combined greedy order numbers.
    exp_cg = [
        (0, "(baseline)", 30, 0, 46, 20, 0, 4, 0, 0, 0),
        (1, "PATH_FS", 30, 0, 46, 42, 22, 14, 10, 22, 22),
        (2, "COL", 44, 14, 60, 49, 7, 16, 2, 43, 21),
        (3, "OPT", 45, 1, 76, 70, 21, 25, 9, 65, 22),
        (4, "NUM", 52, 7, 89, 76, 6, 26, 1, 78, 13),
        (5, "TEMP", 57, 5, 101, 81, 5, 26, 0, 88, 10),
        (6, "BOOL", 59, 2, 103, 86, 5, 31, 5, 95, 7),
        (7, "EMAIL", 65, 6, 112, 86, 0, 31, 0, 101, 6),
        (8, "REL", 70, 5, 117, 86, 0, 31, 0, 106, 5),
        (9, "PATH_URL", 70, 0, 121, 87, 1, 31, 0, 107, 1),
    ]
    for row, exp in zip(cg_rows, exp_cg):
        got = (
            row["step"],
            row["added"],
            row["ad_full"],
            row["d_ad"],
            row["ad_units"],
            row["mcp_mp"],
            row["d_mcp"],
            row["mcp_writes"],
            row["d_writes"],
            row["cum_unlocks"],
            row["d_total"],
        )
        assert got == exp, f"Combined greedy row mismatch: {got} != {exp}"

    # 6. Exhaustive frontier verification.
    frontier = model.best_subsets()
    # Unique optimal 3-primitive subset (both overall and spike/A11-free): {OPT, PATH_FS, COL}
    assert frontier[3][0][0] == 65 and set(frontier[3][0][5]) == {"OPT", "PATH_FS", "COL"}
    assert frontier[3][1][0] == 51  # runner-up {NUM, COL, PATH_FS}
    assert set(frontier[3][0][5]) <= SPIKE_AND_A11_FREE

    # Stopping rule checks at Batch 1 = {OPT, PATH_FS, COL}.
    drop_rec = (27 - 13) / 27.0
    drop_cg = (22 - 13) / 22.0
    assert drop_rec > 0.40 and drop_cg > 0.40
    assert round(100.0 * drop_rec, 1) == 51.9
    assert round(100.0 * drop_cg, 1) == 40.9

    # Zero-primitive-blocker fallback subsets: {OPT, COL} and {OPT, COL, BOOL}.
    assert (model.ad_stats(["OPT", "COL"])["FULL"] - 30) + (model.mcp_stats(["OPT", "COL"])["MP"] - 20) == 36
    assert (model.ad_stats(["OPT", "COL", "BOOL"])["FULL"] - 30) + (
        model.mcp_stats(["OPT", "COL", "BOOL"])["MP"] - 20
    ) == 39
    assert model.mcp_stats(["OPT", "COL", "BOOL"])["writes"] - 4 == 12

    # 7. Sensitivity slices for Batch 1 = {OPT, PATH_FS, COL}.
    b1 = {"OPT", "PATH_FS", "COL"}
    ref15_0 = model.mcp_stats([], lambda t: t["server"] != "github-mcp-server")["MP"]
    ref15_b1 = model.mcp_stats(b1, lambda t: t["server"] != "github-mcp-server")["MP"]
    ref15_v2 = model.mcp_stats(PRIMITIVES, lambda t: t["server"] != "github-mcp-server")["MP"]
    assert (ref15_0, ref15_b1, ref15_v2) == (11, 52, 64)

    prod15_0 = model.mcp_stats([], lambda t: t["server"] != "everything")["MP"]
    prod15_b1 = model.mcp_stats(b1, lambda t: t["server"] != "everything")["MP"]
    prod15_v2 = model.mcp_stats(PRIMITIVES, lambda t: t["server"] != "everything")["MP"]
    assert (prod15_0, prod15_b1, prod15_v2) == (16, 65, 80)

    # AgentDojo sensitivity: Batch 1 unaffected by homogeneous email fallback or literal URL allowlist.
    assert model.ad_stats(b1, model.ad_hom)["FULL"] == 45
    assert model.ad_stats(PRIMITIVES, model.ad_hom)["FULL"] == 65
    assert model.ad_stats(b1, model.ad_lit)["FULL"] == 45
    assert model.ad_stats([], model.ad_lit)["units"] == 48

    # Phase A (14 tools) status under Batch 1 and Batch 1+2.
    assert model.phase_a_status([]) == (4, 4, 6)
    assert model.phase_a_status(b1) == (4, 8, 2)
    assert model.phase_a_status(["OPT", "PATH_FS", "COL", "NUM", "BOOL"]) == (7, 5, 2)
    assert model.phase_a_status(PRIMITIVES) == (12, 1, 1)

    # Remaining 17 unlockable MCP tools after Batch 1 each need exactly 1 primitive.
    rem_counts = Counter()
    for t, req in model.mcp_reqs:
        if req is not None and not (req <= b1):
            diff = req - b1
            assert len(diff) == 1, (t["server"], t["tool"], diff)
            rem_counts[next(iter(diff))] += 1
    assert rem_counts == Counter({"NUM": 6, "BOOL": 5, "TEMP": 5, "PATH_URL": 1}), rem_counts

    # 8. Six open design-review3 blockers split 3 SHARED + 3 PRIMITIVE-SPECIFIC.
    assert len(BLOCKERS) == 6
    assert sum(1 for b in BLOCKERS if b[4] == "SHARED") == 3
    assert sum(1 for b in BLOCKERS if b[4] == "PRIMITIVE-SPECIFIC") == 3

    # 9. Scenario counts sum to 14 distinct scenarios; Batch 1 covers 5 distinct scenarios.
    assert sum(SCENARIO_COUNTS.values()) == 14
    assert sum(SCENARIO_COUNTS[p] for p in b1) == 5

    # 10. Roadmap effort totals (re-asserted from calc.py).
    assert calc_res["wk"]["A"] == (9.5, 15.5)
    assert calc_res["wk"]["C"] == (3.0, 4.5)
    assert calc_res["wk"]["D"] == (2.0, 3.0)
    assert calc_res["wk"]["delegation"] == (3.0, 4.0)
    assert (round(calc_res["tot"][0], 1), round(calc_res["tot"][1], 1)) == (26.5, 44.0)

    return {
        "standalone": standalone,
        "rec_rows": rec_rows,
        "des_rows": des_rows,
        "cg_rows": cg_rows,
        "frontier": frontier,
        "rem_counts": rem_counts,
        "calc_res": calc_res,
    }


def fmt_cumulative_table(rows: list[dict]) -> list[str]:
    lines = [
        "| Step | Added | AD FULL (of 74) | ΔAD | AD Units (of 125) | AD Complete (of 17) | MCP MP (of 220) | ΔMCP | MCP Writes (of 107) | ΔWrites | Cum. Unlocks (of 107) | ΔTotal |",
        "|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in rows:
        added = "(baseline: 9 existing)" if r["step"] == 0 else DISPLAY_NAME[r["added"]]
        d_ad = "—" if r["step"] == 0 else f"+{r['d_ad']}"
        d_mcp = "—" if r["step"] == 0 else f"+{r['d_mcp']}"
        d_w = "—" if r["step"] == 0 else f"+{r['d_writes']}"
        d_t = "—" if r["step"] == 0 else f"+{r['d_total']}"
        lines.append(
            f"| {r['step']} | {added} | {r['ad_full']} | {d_ad} | {r['ad_units']} | {r['ad_complete']} "
            f"| {r['mcp_mp']} | {d_mcp} | {r['mcp_writes']} | {d_w} | +{r['cum_unlocks']} | {d_t} |"
        )
    return lines


def fmt_frontier_table(frontier: dict[int, list[tuple]]) -> list[str]:
    lines = [
        "| Size k | Best Subset (Combined AD + MCP Unlocks) | AD +FULL | MCP +MP | MCP +Writes | Combined Unlocks (of 107) | Spike- & A11-Free? |",
        "|---:|---|---:|---:|---:|---:|---|",
    ]
    for k in range(len(PRIMITIVES) + 1):
        tot, dad, dmcp, dw, _du, sub = frontier[k][0]
        names = "(none)" if k == 0 else ", ".join(sub)
        free = "yes" if set(sub) <= SPIKE_AND_A11_FREE else "no"
        lines.append(f"| {k} | {names} | +{dad} | +{dmcp} | +{dw} | +{tot} | {free} |")
    return lines


def parse_marked_table(md_text: str, marker: str) -> list[str]:
    """Extract the exact contiguous Markdown table immediately following marker."""
    idx = md_text.find(marker)
    assert idx != -1, f"Missing marker {marker} in {COST_BENEFIT_MD.name}"
    tail = md_text[idx + len(marker) :]
    table_lines: list[str] = []
    started = False
    for line in tail.splitlines():
        s = line.strip()
        if not s:
            if started:
                break
            continue
        if s.startswith("|"):
            started = True
            table_lines.append(s)
        elif started:
            break
    assert table_lines, f"Empty table after marker {marker}"
    return table_lines


def check_doc(data: dict) -> None:
    assert COST_BENEFIT_MD.is_file(), f"Missing {COST_BENEFIT_MD}"
    text = COST_BENEFIT_MD.read_text(encoding="utf-8")

    # 1. Verify complete ordered tables (exact line-by-line match, not set membership).
    for marker, expected in [
        ("<!-- TABLE:CUMULATIVE_RECOMMENDED -->", fmt_cumulative_table(data["rec_rows"])),
        ("<!-- TABLE:CUMULATIVE_DESIGN_GREEDY -->", fmt_cumulative_table(data["des_rows"])),
        ("<!-- TABLE:CUMULATIVE_COMBINED_GREEDY -->", fmt_cumulative_table(data["cg_rows"])),
        ("<!-- TABLE:EXHAUSTIVE_FRONTIER -->", fmt_frontier_table(data["frontier"])),
    ]:
        got = parse_marked_table(text, marker)
        assert got == expected, (
            f"Table mismatch for {marker}:\n"
            f"  got ({len(got)} lines):\n    " + "\n    ".join(got) + "\n"
            f"  expected ({len(expected)} lines):\n    " + "\n    ".join(expected)
        )

    # 2. Verify primitive matrix table numbers (marginal & standalone counts, complexity).
    matrix_lines = parse_marked_table(text, "<!-- TABLE:PRIMITIVE_MATRIX -->")
    # Skip header + separator -> 9 primitive rows in RECOMMENDED_ORDER.
    body = matrix_lines[2:]
    assert len(body) == 9, f"Expected 9 primitive rows, got {len(body)}"
    rec_by_p = {r["added"]: r for r in data["rec_rows"][1:]}
    for line, p in zip(body, RECOMMENDED_ORDER):
        cells = [c.strip() for c in re.split(r"(?<!\\)\|", line.strip("|"))]
        assert len(cells) == 7, f"{p} row should have 7 cells, got {len(cells)}"
        r = rec_by_p[p]
        st = data["standalone"][p]
        assert DISPLAY_NAME[p] in cells[0], f"Row order mismatch: {cells[0]} vs {p}"
        expected_ad = f"+{r['d_ad']} (standalone +{st['d_ad']}; +{r['d_units']} units)"
        expected_mcp = f"+{r['d_mcp']} (+{r['d_writes']} writes; standalone +{st['d_mcp']})"
        assert cells[1] == expected_ad, f"{p} AD cell mismatch: {cells[1]!r} != {expected_ad!r}"
        assert cells[2] == expected_mcp, f"{p} MCP cell mismatch: {cells[2]!r} != {expected_mcp!r}"
        assert cells[5].lstrip("*").lower().startswith(SECURITY_COMPLEXITY[p]), (
            f"{p} complexity mismatch: {cells[5]!r} does not start with {SECURITY_COMPLEXITY[p]!r}"
        )

    # 3. Verify 6-blocker acceptance table has all 6 blockers with exact tags.
    blocker_lines = parse_marked_table(text, "<!-- TABLE:BLOCKERS -->")
    b_body = blocker_lines[2:]
    assert len(b_body) == 6, f"Expected 6 blocker rows, got {len(b_body)}"
    for line, (bid, sev, r2, title, tag, gates) in zip(b_body, BLOCKERS):
        cells = [c.strip() for c in line.strip("|").split("|")]
        assert bid in cells[0] and sev in cells[1] and tag in cells[2], (
            f"Blocker row mismatch for {bid}: {cells[:3]}"
        )

    # 4. Verify key prose claims & section ordering (Selection Rule FIRST, before results).
    idx_rule = text.find("## 1. Selection Rule")
    idx_matrix = text.find("## 2. Primitive Cost-Benefit Matrix")
    idx_cum = text.find("## 3. Cumulative Coverage")
    idx_blockers = text.find("## 4. Blocking Acceptance Criteria")
    idx_rec = text.find("## 5. Recommended First Batch")
    assert 0 <= idx_rule < idx_matrix < idx_cum < idx_blockers < idx_rec, (
        "Sections out of required order (selection rule must precede all results)"
    )

    # Verify prose headline numbers appear verbatim.
    for needle in [
        "30/74",
        "70/74",
        "20/220",
        "87/220",
        "4/220",
        "45/74",
        "70/220",
        "+65",
        "60.7%",
        "74.6%",
        "77.8%",
        "51.9%",
        "40.9%",
        "3.5–4.5 weeks",
        "0.5–1.5 weeks",
        "0.5–1.0 weeks",
        "1.5–2.0 weeks",
        "not determined",
        "11 -> 52",
        "16 -> 65",
        "4 FULL / 8 PARTIAL / 2 UNSUPPORTED",
    ]:
        assert needle in text, f"Expected verified number/phrase {needle!r} missing from cost-benefit.md"

    print("cost-benefit.md verification: ALL TABLES AND NUMBERS MATCH (PASS)")


def print_summary(data: dict) -> None:
    print("=== PRIMITIVE COST-BENEFIT SUMMARY ===")
    print("Baseline: AgentDojo 30/74 FULL (46/125 units, 5 Complete) | Real MCP 20/220 MP (4 loadable+MP, 4/107 writes)")
    print("All 9:    AgentDojo 70/74 FULL (121/125 units, 17 Complete) | Real MCP 87/220 MP (31/107 writes) | Total +107")
    print("\n--- Recommended Order ---")
    print("\n".join(fmt_cumulative_table(data["rec_rows"])))
    print("\n--- Design's AgentDojo Greedy Order ---")
    print("\n".join(fmt_cumulative_table(data["des_rows"])))
    print("\n--- Pure Combined Greedy Order ---")
    print("\n".join(fmt_cumulative_table(data["cg_rows"])))
    print("\n--- Exhaustive Best-Subset Frontier ---")
    print("\n".join(fmt_frontier_table(data["frontier"])))
    print("\nAll assertions passed.")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("mode", nargs="?", default="run", choices=("run", "check", "tables"))
    ap.add_argument("--real-mcp", default=None, help="Path to real-mcp servers.json")
    args = ap.parse_args()

    calc_mod = load_calc_module()
    mcp_path = resolve_real_mcp_path(args.real_mcp)
    with mcp_path.open("r", encoding="utf-8") as f:
        mcp_tools = json.load(f)

    model = CombinedModel(calc_mod, mcp_tools, opt_for_nonsec_array=False)
    alt_model = CombinedModel(calc_mod, mcp_tools, opt_for_nonsec_array=True)
    data = run_all_assertions(model, alt_model)

    if args.mode == "check":
        check_doc(data)
    elif args.mode == "tables":
        for name, lines in [
            ("CUMULATIVE_RECOMMENDED", fmt_cumulative_table(data["rec_rows"])),
            ("CUMULATIVE_DESIGN_GREEDY", fmt_cumulative_table(data["des_rows"])),
            ("CUMULATIVE_COMBINED_GREEDY", fmt_cumulative_table(data["cg_rows"])),
            ("EXHAUSTIVE_FRONTIER", fmt_frontier_table(data["frontier"])),
        ]:
            print(f"<!-- TABLE:{name} -->")
            print("\n".join(lines))
            print()
    else:
        print_summary(data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
