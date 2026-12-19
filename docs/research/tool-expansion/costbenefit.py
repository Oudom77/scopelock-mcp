#!/usr/bin/env python3
"""Compute and assert every number in docs/research/tool-expansion/cost-benefit.md.

Standard library only. Reads only:
  * docs/research/tool-expansion/inventory/{workspace-tools.json,other-tools.json}
  * docs/research/tool-expansion/calc.py (reuses AgentDojo model and assertions)
  * real-mcp inventory servers.json (default: sibling worktree real-mcp commit e36f39d)
  * docs/research/tool-expansion/cost-benefit.md (in check mode)

Nothing from extbench-src/ is read or executed.

Usage:
    python3 -I docs/research/tool-expansion/costbenefit.py
    python3 -I docs/research/tool-expansion/costbenefit.py check
    python3 -I docs/research/tool-expansion/costbenefit.py tables
    python3 -I docs/research/tool-expansion/costbenefit.py --real-mcp /path/to/servers.json
"""

from __future__ import annotations

import argparse
import importlib.util
import itertools
import json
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
    "COL",
    "NUM",
    "BOOL",
    "TEMP",
    "EMAIL",
    "REL",
    "PATH_FS",
    "PATH_URL",
]

DISPLAY_NAME = {
    "OPT": "optional/nested (`OPT`)",
    "COL": "list/collection (`COL`)",
    "NUM": "number (`NUM`)",
    "BOOL": "boolean (`BOOL`)",
    "TEMP": "temporal (`TEMP`)",
    "EMAIL": "email (`EMAIL`)",
    "REL": "relational (`REL`)",
    "PATH_FS": "path, filesystem (`PATH_FS`)",
    "PATH_URL": "URL (`PATH_URL`)",
}

# Plain-MP recommended order under real-mcp commit e36f39d:
# OPT -> COL (Batch 1 stop) -> NUM -> BOOL -> TEMP -> EMAIL -> REL -> PATH_FS -> PATH_URL
RECOMMENDED_ORDER = [
    "OPT",
    "COL",
    "NUM",
    "BOOL",
    "TEMP",
    "EMAIL",
    "REL",
    "PATH_FS",
    "PATH_URL",
]

# Design's AgentDojo greedy order (coverage-matrix.md §2.2), splitting PATH -> PATH_FS, PATH_URL.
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

# Tie-break order for greedy search (lower security complexity / risk first).
GREEDY_TIE = [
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
SPIKE_AND_A11_FREE = {"OPT", "COL", "NUM", "BOOL", "REL", "PATH_FS"}

# Security complexity ratings (see cost-benefit.md §1 and §2).
SECURITY_COMPLEXITY = {
    "OPT": "medium",
    "COL": "medium",
    "NUM": "medium",
    "BOOL": "low",
    "TEMP": "medium",
    "EMAIL": "high",
    "REL": "medium",
    "PATH_FS": "high",
    "PATH_URL": "high",
}

# Distinct authorization scenarios enabled per primitive (enumerated in doc §2).
SCENARIO_COUNTS = {
    "OPT": 2,       # constrain optional/nullable fields (+presence rule); closed nested projections
    "COL": 2,       # element-wise allowlist + size bounds on lists; ordered sequence pin (q:)
    "NUM": 2,       # cap/bound numeric amounts/coords/TTLs; derived string char-length bounds
    "BOOL": 1,      # pin safety-critical boolean flags (dryRun, fast_forward_only, private, recurring)
    "TEMP": 1,      # restrict date/datetime arguments to a closed time window
    "EMAIL": 1,     # allowlist email recipients/senders by exact address or @domain
    "REL": 2,       # cross-argument order/duration span (end > start); principal x permission coupling
    "PATH_FS": 1,   # confine OS file/repo paths to an allowed directory subtree (requires host-FS canon)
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

GRANULAR_GH_FILES = (
    "issues_granular.go",
    "pullrequests_granular.go",
    "pull_request_auto_merge.go",
)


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


def is_granular_gh(tool: dict) -> bool:
    if tool["server"] != "github-mcp-server":
        return False
    return any(f in tool["source"] for f in GRANULAR_GH_FILES)


def mcp_required_primitives(
    tool: dict, opt_for_nonsec_array: bool = False
) -> tuple[set[str] | None, str]:
    """Return (required_primitives, category) for a real MCP tool in commit e36f39d.

    Categories:
      * "today": already MEANINGFULLY PROTECTED today (req = set())
      * "plain_strict": newly MEANINGFULLY PROTECTED in Core v2 without presence rule
      * "plain_pres": newly MEANINGFULLY PROTECTED in Core v2 conditional on presence rule
      * "fs_strict": MP (FS-CANON ONLY) without presence rule (separate PATH_FS column)
      * "fs_pres": MP (FS-CANON ONLY) also needing presence rule (separate PATH_FS column)
      * otherwise (None, protection_v2): WEAK / D/A / ZERO-ARG (never counted as unlocked)
    """
    if tool["protection_today"] == "MEANINGFULLY PROTECTED":
        return set(), "today"
    p2 = tool["protection_v2"]
    if p2 not in ("MEANINGFULLY PROTECTED", "MP (FS-CANON ONLY)"):
        return None, p2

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
        if (not is_req or "| null" in ss) and not (
            prim == "git_ref" and arg["existing_or_v2"] == "existing"
        ):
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
        elif prim == "git_ref":
            assert "| null" in ss, (tool["server"], tool["tool"], arg)
        elif prim in ("exact", "enum", "path_prefix", "repo", "id_set"):
            assert not is_req or "| null" in ss, (tool["server"], tool["tool"], arg["name"])
        else:
            raise ValueError(
                f"Unhandled primitive {prim!r} on {tool['server']}/{tool['tool']}.{arg['name']}"
            )

    assert need, f"Newly MP tool {tool['server']}/{tool['tool']} mapped to empty requirement set"
    if p2 == "MEANINGFULLY PROTECTED":
        cat = "plain_pres" if tool["requires_v2_presence_rule"] else "plain_strict"
    else:
        cat = "fs_pres" if tool["requires_v2_presence_rule"] else "fs_strict"
    return need, cat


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
            (t, *mcp_required_primitives(t, opt_for_nonsec_array=opt_for_nonsec_array))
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
        strict_tools = []
        pres_tools = []
        fs_strict_tools = []
        fs_pres_tools = []
        for t, req, cat in self.mcp_reqs:
            if server_filter is not None and not server_filter(t):
                continue
            if req is None or not (req <= pset):
                continue
            if cat in ("today", "plain_strict"):
                strict_tools.append(t)
            elif cat == "plain_pres":
                pres_tools.append(t)
            elif cat == "fs_strict":
                fs_strict_tools.append(t)
            elif cat == "fs_pres":
                fs_pres_tools.append(t)

        plain_tools = strict_tools + pres_tools
        fs_tools = fs_strict_tools + fs_pres_tools
        return {
            "strict": len(strict_tools),
            "pres_add": len(pres_tools),
            "up_to": len(plain_tools),
            "fs": len(fs_tools),
            "fs_strict": len(fs_strict_tools),
            "fs_pres": len(fs_pres_tools),
            "w_strict": sum(t["effect_class"] == "write" for t in strict_tools),
            "w_up_to": sum(t["effect_class"] == "write" for t in plain_tools),
            "w_fs": sum(t["effect_class"] == "write" for t in fs_tools),
            "dest_strict": sum(t["destructive"] for t in strict_tools),
            "dest_up_to": sum(t["destructive"] for t in plain_tools),
            "dest_fs": sum(t["destructive"] for t in fs_tools),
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
                "mcp_strict": prev_mcp["strict"],
                "d_strict": 0,
                "mcp_up_to": prev_mcp["up_to"],
                "d_up_to": 0,
                "mcp_fs": prev_mcp["fs"],
                "d_fs": 0,
                "w_strict": prev_mcp["w_strict"],
                "d_w_strict": 0,
                "w_up_to": prev_mcp["w_up_to"],
                "d_w_up_to": 0,
                "w_fs": prev_mcp["w_fs"],
                "d_w_fs": 0,
                "cum_strict": 0,
                "d_tot_strict": 0,
                "cum_up_to": 0,
                "d_tot_up_to": 0,
            }
        )
        for i, p in enumerate(order, 1):
            sub = order[:i]
            cur_ad = self.ad_stats(sub)
            cur_mcp = self.mcp_stats(sub)
            d_ad = cur_ad["FULL"] - prev_ad["FULL"]
            d_strict = cur_mcp["strict"] - prev_mcp["strict"]
            d_up_to = cur_mcp["up_to"] - prev_mcp["up_to"]
            d_fs = cur_mcp["fs"] - prev_mcp["fs"]
            rows.append(
                {
                    "step": i,
                    "added": p,
                    "ad_full": cur_ad["FULL"],
                    "d_ad": d_ad,
                    "ad_units": cur_ad["units"],
                    "d_units": cur_ad["units"] - prev_ad["units"],
                    "ad_complete": cur_ad["complete"],
                    "mcp_strict": cur_mcp["strict"],
                    "d_strict": d_strict,
                    "mcp_up_to": cur_mcp["up_to"],
                    "d_up_to": d_up_to,
                    "mcp_fs": cur_mcp["fs"],
                    "d_fs": d_fs,
                    "w_strict": cur_mcp["w_strict"],
                    "d_w_strict": cur_mcp["w_strict"] - prev_mcp["w_strict"],
                    "w_up_to": cur_mcp["w_up_to"],
                    "d_w_up_to": cur_mcp["w_up_to"] - prev_mcp["w_up_to"],
                    "w_fs": cur_mcp["w_fs"],
                    "d_w_fs": cur_mcp["w_fs"] - prev_mcp["w_fs"],
                    "cum_strict": (cur_ad["FULL"] - 30) + (cur_mcp["strict"] - 17),
                    "d_tot_strict": d_ad + d_strict,
                    "cum_up_to": (cur_ad["FULL"] - 30) + (cur_mcp["up_to"] - 17),
                    "d_tot_up_to": d_ad + d_up_to,
                }
            )
            prev_ad, prev_mcp = cur_ad, cur_mcp
        return rows

    def combined_greedy_order(self, mode: str = "up_to") -> list[str]:
        """Greedy order maximizing combined plain unlocks (mode: 'strict' or 'up_to')."""
        rem = list(PRIMITIVES)
        chosen: list[str] = []
        while rem:
            b_ad = self.ad_stats(chosen)["FULL"]
            b_m = self.mcp_stats(chosen)[mode]
            best = None
            for p in rem:
                sub = chosen + [p]
                c_ad = self.ad_stats(sub)
                c_m = self.mcp_stats(sub)
                gain = (c_ad["FULL"] - b_ad) + (c_m[mode] - b_m)
                key = (gain, c_m[mode] - b_m, c_ad["units"], -GREEDY_TIE.index(p))
                if best is None or key > best[0]:
                    best = (key, p)
            assert best is not None
            chosen.append(best[1])
            rem.remove(best[1])
        return chosen

    def best_subsets(self, mode: str = "strict", candidates: list[str] | None = None) -> dict[int, list[tuple]]:
        """Exhaustive best subsets of each size for mode in ('strict', 'up_to')."""
        pool = PRIMITIVES if candidates is None else candidates
        out: dict[int, list[tuple]] = {}
        for k in range(len(pool) + 1):
            ranked = []
            for sub in itertools.combinations(pool, k):
                ad_s = self.ad_stats(list(sub))
                mcp_s = self.mcp_stats(list(sub))
                d_ad = ad_s["FULL"] - 30
                d_s = mcp_s["strict"] - 17
                d_p = mcp_s["up_to"] - 17
                d_fs = mcp_s["fs"]
                primary = d_ad + (d_s if mode == "strict" else d_p)
                secondary = d_ad + (d_p if mode == "strict" else d_s)
                ranked.append((primary, secondary, d_ad, d_s, d_p, d_fs, ad_s["units"] - 46, sub))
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
    # 1. Upstream AgentDojo calc.py invariants pass unmodified.
    calc_res = model.calc.main()

    # 2. Real MCP inventory invariants (commit e36f39d).
    tools = model.mcp_tools
    assert len(tools) == 220, f"Expected 220 real MCP tools, got {len(tools)}"
    assert sum(len(t["arguments"]) for t in tools) == 806
    pt0 = Counter(t["protection_today"] for t in tools)
    pt2 = Counter(t["protection_v2"] for t in tools)
    assert pt0 == Counter(
        {
            "MEANINGFULLY PROTECTED": 17,
            "WEAKLY PROTECTED": 87,
            "DENY/APPROVAL ONLY": 105,
            "ZERO-ARG READ": 6,
            "ZERO-ARG WRITE": 5,
        }
    ), pt0
    assert pt2 == Counter(
        {
            "MEANINGFULLY PROTECTED": 47,
            "MP (FS-CANON ONLY)": 32,
            "WEAKLY PROTECTED": 81,
            "DENY/APPROVAL ONLY": 49,
            "ZERO-ARG READ": 6,
            "ZERO-ARG WRITE": 5,
        }
    ), pt2

    loadable = [t for t in tools if t["loadable_today"]]
    assert len(loadable) == 35
    assert sum(t["protection_today"] == "MEANINGFULLY PROTECTED" for t in loadable) == 3
    assert sum(not t["schema_keywords_pass_today"] for t in tools) == 182
    assert sum(
        t["protection_today"] == "MEANINGFULLY PROTECTED" and not t["schema_keywords_pass_today"]
        for t in tools
    ) == 14

    cat_counts = Counter(c for _, _, c in model.mcp_reqs)
    assert cat_counts["today"] == 17
    assert cat_counts["plain_strict"] == 8
    assert cat_counts["plain_pres"] == 22
    assert cat_counts["fs_strict"] == 26
    assert cat_counts["fs_pres"] == 6

    # 3. Baseline and full-expansion endpoints across both corpora.
    ad0 = model.ad_stats([])
    ad9 = model.ad_stats(PRIMITIVES)
    mcp0 = model.mcp_stats([])
    mcp9 = model.mcp_stats(PRIMITIVES)
    assert (ad0["FULL"], ad0["PARTIAL"], ad0["UNSUP"], ad0["units"], ad0["complete"]) == (30, 14, 30, 46, 5)
    assert (ad9["FULL"], ad9["PARTIAL"], ad9["UNSUP"], ad9["units"], ad9["complete"]) == (70, 3, 1, 121, 17)
    assert (mcp0["strict"], mcp0["up_to"], mcp0["fs"], mcp0["w_strict"], mcp0["dest_strict"]) == (17, 17, 0, 2, 2)
    assert (mcp9["strict"], mcp9["up_to"], mcp9["fs"]) == (25, 47, 32)
    assert (mcp9["w_strict"], mcp9["w_up_to"], mcp9["w_fs"]) == (5, 12, 14)
    assert (mcp9["dest_strict"], mcp9["dest_up_to"], mcp9["dest_fs"]) == (4, 5, 7)
    assert (ad9["FULL"] - 30) + (mcp9["strict"] - 17) == 48   # 40 AD + 8 strict plain MCP
    assert (ad9["FULL"] - 30) + (mcp9["up_to"] - 17) == 70    # 40 AD + 30 up-to-pres plain MCP
    assert mcp9["up_to"] + mcp9["fs"] == 79                   # upper bound if BOTH pres & FS-canon hold

    # 4. Standalone unlocks from baseline for each of the 9 primitives.
    standalone = {}
    for p in PRIMITIVES:
        sa = model.ad_stats([p])
        sm = model.mcp_stats([p])
        standalone[p] = {
            "d_ad": sa["FULL"] - 30,
            "d_units": sa["units"] - 46,
            "d_strict": sm["strict"] - 17,
            "d_up_to": sm["up_to"] - 17,
            "d_fs": sm["fs"],
            "d_w_strict": sm["w_strict"] - 2,
            "d_w_up_to": sm["w_up_to"] - 2,
            "d_w_fs": sm["w_fs"],
        }
    expected_standalone = {
        "OPT": (1, 14, 0, 12, 0),
        "COL": (14, 14, 3, 3, 0),
        "NUM": (6, 12, 1, 1, 0),
        "BOOL": (0, 2, 0, 0, 0),
        "TEMP": (3, 12, 0, 0, 0),
        "EMAIL": (1, 4, 0, 0, 0),
        "REL": (0, 5, 0, 0, 0),
        "PATH_FS": (0, 0, 0, 0, 22),
        "PATH_URL": (0, 4, 1, 1, 0),
    }
    for p, exp in expected_standalone.items():
        s = standalone[p]
        got = (s["d_ad"], s["d_units"], s["d_strict"], s["d_up_to"], s["d_fs"])
        assert got == exp, f"Standalone mismatch for {p}: {got} != {exp}"

    # 5. Evaluate the three cumulative orders.
    rec_rows = model.evaluate_order(RECOMMENDED_ORDER)
    des_rows = model.evaluate_order(DESIGN_GREEDY_ORDER)
    cg_up_order = model.combined_greedy_order("up_to")
    assert cg_up_order == ["COL", "OPT", "NUM", "TEMP", "EMAIL", "REL", "BOOL", "PATH_URL", "PATH_FS"], cg_up_order
    cg_rows = model.evaluate_order(cg_up_order)
    cg_strict_order = model.combined_greedy_order("strict")
    assert cg_strict_order == ["COL", "NUM", "OPT", "EMAIL", "TEMP", "REL", "BOOL", "PATH_URL", "PATH_FS"], cg_strict_order

    # Assert exact step-by-step numbers for Recommended order.
    exp_rec = [
        # step, added, ad_full, d_ad, ad_units, mcp_strict, d_strict, mcp_up_to, d_up_to, mcp_fs, d_fs, cum_strict, d_tot_strict, cum_up_to, d_tot_up_to
        (0, "(baseline)", 30, 0, 46, 17, 0, 17, 0, 0, 0, 0, 0, 0, 0),
        (1, "OPT", 31, 1, 60, 17, 0, 29, 12, 0, 0, 1, 1, 13, 13),
        (2, "COL", 45, 14, 76, 22, 5, 37, 8, 0, 0, 20, 19, 35, 22),
        (3, "NUM", 52, 7, 89, 24, 2, 40, 3, 0, 0, 29, 9, 45, 10),
        (4, "BOOL", 54, 2, 91, 24, 0, 42, 2, 0, 0, 31, 2, 49, 4),
        (5, "TEMP", 59, 5, 103, 24, 0, 46, 4, 0, 0, 36, 5, 58, 9),
        (6, "EMAIL", 65, 6, 112, 24, 0, 46, 0, 0, 0, 42, 6, 64, 6),
        (7, "REL", 70, 5, 117, 24, 0, 46, 0, 0, 0, 47, 5, 69, 5),
        (8, "PATH_FS", 70, 0, 117, 24, 0, 46, 0, 32, 32, 47, 0, 69, 0),
        (9, "PATH_URL", 70, 0, 121, 25, 1, 47, 1, 32, 0, 48, 1, 70, 1),
    ]
    for row, exp in zip(rec_rows, exp_rec):
        got = (
            row["step"],
            row["added"],
            row["ad_full"],
            row["d_ad"],
            row["ad_units"],
            row["mcp_strict"],
            row["d_strict"],
            row["mcp_up_to"],
            row["d_up_to"],
            row["mcp_fs"],
            row["d_fs"],
            row["cum_strict"],
            row["d_tot_strict"],
            row["cum_up_to"],
            row["d_tot_up_to"],
        )
        assert got == exp, f"Recommended row mismatch: {got} != {exp}"

    # Assert invariance of Recommended order to opt_for_nonsec_array attribution.
    alt_rec_rows = alt_opt_model.evaluate_order(RECOMMENDED_ORDER)
    for r1, r2 in zip(rec_rows, alt_rec_rows):
        assert (
            r1["mcp_strict"] == r2["mcp_strict"]
            and r1["mcp_up_to"] == r2["mcp_up_to"]
            and r1["mcp_fs"] == r2["mcp_fs"]
            and r1["ad_full"] == r2["ad_full"]
        )

    # Assert exact Design greedy order numbers.
    exp_des = [
        (0, "(baseline)", 30, 0, 46, 17, 0, 17, 0, 0, 0, 0, 0, 0, 0),
        (1, "COL", 44, 14, 60, 20, 3, 20, 3, 0, 0, 17, 17, 17, 17),
        (2, "NUM", 50, 6, 72, 21, 1, 21, 1, 0, 0, 24, 7, 24, 7),
        (3, "TEMP", 53, 3, 84, 21, 0, 21, 0, 0, 0, 27, 3, 27, 3),
        (4, "OPT", 57, 4, 101, 24, 3, 44, 23, 0, 0, 34, 7, 54, 27),
        (5, "EMAIL", 63, 6, 110, 24, 0, 44, 0, 0, 0, 40, 6, 60, 6),
        (6, "REL", 68, 5, 115, 24, 0, 44, 0, 0, 0, 45, 5, 65, 5),
        (7, "BOOL", 70, 2, 117, 24, 0, 46, 2, 0, 0, 47, 2, 69, 4),
        (8, "PATH_FS", 70, 0, 117, 24, 0, 46, 0, 32, 32, 47, 0, 69, 0),
        (9, "PATH_URL", 70, 0, 121, 25, 1, 47, 1, 32, 0, 48, 1, 70, 1),
    ]
    for row, exp in zip(des_rows, exp_des):
        got = (
            row["step"],
            row["added"],
            row["ad_full"],
            row["d_ad"],
            row["ad_units"],
            row["mcp_strict"],
            row["d_strict"],
            row["mcp_up_to"],
            row["d_up_to"],
            row["mcp_fs"],
            row["d_fs"],
            row["cum_strict"],
            row["d_tot_strict"],
            row["cum_up_to"],
            row["d_tot_up_to"],
        )
        assert got == exp, f"Design greedy row mismatch: {got} != {exp}"

    # Assert exact Combined plain-MP (up-to-presence) greedy order numbers.
    exp_cg = [
        (0, "(baseline)", 30, 0, 46, 17, 0, 17, 0, 0, 0, 0, 0, 0, 0),
        (1, "COL", 44, 14, 60, 20, 3, 20, 3, 0, 0, 17, 17, 17, 17),
        (2, "OPT", 45, 1, 76, 22, 2, 37, 17, 0, 0, 20, 3, 35, 18),
        (3, "NUM", 52, 7, 89, 24, 2, 40, 3, 0, 0, 29, 9, 45, 10),
        (4, "TEMP", 57, 5, 101, 24, 0, 44, 4, 0, 0, 34, 5, 54, 9),
        (5, "EMAIL", 63, 6, 110, 24, 0, 44, 0, 0, 0, 40, 6, 60, 6),
        (6, "REL", 68, 5, 115, 24, 0, 44, 0, 0, 0, 45, 5, 65, 5),
        (7, "BOOL", 70, 2, 117, 24, 0, 46, 2, 0, 0, 47, 2, 69, 4),
        (8, "PATH_URL", 70, 0, 121, 25, 1, 47, 1, 0, 0, 48, 1, 70, 1),
        (9, "PATH_FS", 70, 0, 121, 25, 0, 47, 0, 32, 32, 48, 0, 70, 0),
    ]
    for row, exp in zip(cg_rows, exp_cg):
        got = (
            row["step"],
            row["added"],
            row["ad_full"],
            row["d_ad"],
            row["ad_units"],
            row["mcp_strict"],
            row["d_strict"],
            row["mcp_up_to"],
            row["d_up_to"],
            row["mcp_fs"],
            row["d_fs"],
            row["cum_strict"],
            row["d_tot_strict"],
            row["cum_up_to"],
            row["d_tot_up_to"],
        )
        assert got == exp, f"Combined greedy row mismatch: {got} != {exp}"

    # 6. Exhaustive frontier verification (plain MP: strict & up-to-presence).
    fr_strict = model.best_subsets("strict")
    fr_up_to = model.best_subsets("up_to")
    # At k=2: {OPT, COL} is unique best on up-to-presence (+35 vs runner-up {COL, NUM} +24);
    # on strict-only, {COL, NUM} is +24 vs {OPT, COL} +20 (with 1 fewer strict MCP tool and Blocker #1).
    assert fr_up_to[2][0][0] == 35 and set(fr_up_to[2][0][7]) == {"OPT", "COL"}
    assert fr_up_to[2][1][0] == 24 and set(fr_up_to[2][1][7]) == {"COL", "NUM"}
    assert fr_strict[2][0][0] == 24 and set(fr_strict[2][0][7]) == {"COL", "NUM"}
    assert fr_strict[3][0][0] == 29 and set(fr_strict[3][0][7]) == {"OPT", "COL", "NUM"}
    assert fr_up_to[3][0][0] == 45 and set(fr_up_to[3][0][7]) == {"OPT", "COL", "NUM"}

    # Stopping rule checks at Batch 1 = {OPT, COL} (k=2) vs NUM (k=3):
    # In Recommended order OPT -> COL -> NUM:
    drop_strict = (19 - 9) / 19.0
    drop_up_to = (22 - 10) / 22.0
    drop_cg_up_to = (18 - 10) / 18.0
    assert drop_strict > 0.40 and drop_up_to > 0.40 and drop_cg_up_to > 0.40
    assert round(100.0 * drop_strict, 1) == 52.6
    assert round(100.0 * drop_up_to, 1) == 54.5
    assert round(100.0 * drop_cg_up_to, 1) == 44.4

    # Conditional local/FS-canon extension {OPT, COL, PATH_FS} and strict-selector alternative {COL, NUM}:
    b1 = {"OPT", "COL"}
    b1_strict_alt = {"COL", "NUM"}
    b1_fs = {"OPT", "COL", "PATH_FS"}
    b1_mcp = model.mcp_stats(b1)
    b1s_mcp = model.mcp_stats(b1_strict_alt)
    b1fs_mcp = model.mcp_stats(b1_fs)
    assert (b1_mcp["strict"], b1_mcp["up_to"], b1_mcp["fs"]) == (22, 37, 0)
    assert (b1_mcp["w_strict"], b1_mcp["w_up_to"], b1_mcp["dest_strict"], b1_mcp["dest_up_to"]) == (5, 9, 4, 4)
    assert (model.ad_stats(b1_strict_alt)["FULL"], b1s_mcp["strict"], b1s_mcp["up_to"], b1s_mcp["w_strict"], b1s_mcp["dest_strict"]) == (50, 21, 21, 3, 3)
    assert (b1fs_mcp["strict"], b1fs_mcp["up_to"], b1fs_mcp["fs"]) == (22, 37, 29)
    assert (b1fs_mcp["fs_strict"], b1fs_mcp["fs_pres"], b1fs_mcp["w_fs"], b1fs_mcp["dest_fs"]) == (26, 3, 12, 5)
    assert (model.ad_stats(b1_fs)["FULL"] - 30) + (b1fs_mcp["up_to"] - 17) + b1fs_mcp["fs"] == 64

    # Assert exact 3 FS-canon tools missing from {OPT, COL, PATH_FS} (require BOOL x2 or TEMP x1).
    missing_fs = {
        f"{t['server']}/{t['tool']}": tuple(sorted(req - b1_fs))
        for t, req, cat in model.mcp_reqs
        if cat in ("fs_strict", "fs_pres") and not (req <= b1_fs)
    }
    assert missing_fs == {
        "filesystem/edit_file": ("BOOL",),
        "git/git_merge": ("BOOL",),
        "git/git_log": ("TEMP",),
    }, missing_fs

    # 7. Sensitivity slices for Batch 1 = {OPT, COL} (and +PATH_FS).
    slices = {}
    for key_name, filt in [
        ("all16", lambda t: True),
        ("excl_gh_gran", lambda t: not is_granular_gh(t)),
        ("ref15", lambda t: t["server"] != "github-mcp-server"),
        ("prod15", lambda t: t["server"] != "everything"),
    ]:
        s0 = model.mcp_stats([], filt)
        s1 = model.mcp_stats(b1, filt)
        s1f = model.mcp_stats(b1_fs, filt)
        sv2 = model.mcp_stats(PRIMITIVES, filt)
        slices[key_name] = (s0, s1, s1f, sv2)

    assert (slices["ref15"][0]["strict"], slices["ref15"][1]["strict"], slices["ref15"][1]["up_to"], slices["ref15"][3]["strict"], slices["ref15"][3]["up_to"]) == (8, 12, 19, 15, 26)
    assert (slices["prod15"][0]["strict"], slices["prod15"][1]["strict"], slices["prod15"][1]["up_to"], slices["prod15"][3]["strict"], slices["prod15"][3]["up_to"]) == (13, 18, 33, 20, 42)
    assert slices["ref15"][2]["fs"] == 29 and slices["ref15"][3]["fs"] == 32

    # AgentDojo encoding sensitivities: Batch 1 unaffected by homogeneous email fallback or literal URL.
    assert model.ad_stats(b1, model.ad_hom)["FULL"] == 45
    assert model.ad_stats(PRIMITIVES, model.ad_hom)["FULL"] == 65
    assert model.ad_stats(b1, model.ad_lit)["FULL"] == 45
    assert model.ad_stats([], model.ad_lit)["units"] == 48

    # Phase A (14 tools) status under Batch 1 and Batch 1+2.
    assert model.phase_a_status([]) == (4, 4, 6)
    assert model.phase_a_status(b1) == (4, 8, 2)
    assert model.phase_a_status(["OPT", "COL", "NUM", "BOOL"]) == (7, 5, 2)
    assert model.phase_a_status(PRIMITIVES) == (12, 1, 1)

    # Remaining 10 plain MCP unlockable tools after {OPT, COL} (3 strict + 7 pres) each need 1 primitive.
    rem_strict = Counter()
    rem_pres = Counter()
    for t, req, cat in model.mcp_reqs:
        if cat == "plain_strict" and not (req <= b1):
            diff = req - b1
            assert len(diff) == 1, (t["server"], t["tool"], diff)
            rem_strict[next(iter(diff))] += 1
        elif cat == "plain_pres" and not (req <= b1):
            diff = req - b1
            assert len(diff) == 1, (t["server"], t["tool"], diff)
            rem_pres[next(iter(diff))] += 1
    assert rem_strict == Counter({"NUM": 2, "PATH_URL": 1}), rem_strict
    assert rem_pres == Counter({"TEMP": 4, "BOOL": 2, "NUM": 1}), rem_pres

    # 8. Six open design-review3 blockers split 3 SHARED + 3 PRIMITIVE-SPECIFIC.
    assert len(BLOCKERS) == 6
    assert sum(1 for b in BLOCKERS if b[4] == "SHARED") == 3
    assert sum(1 for b in BLOCKERS if b[4] == "PRIMITIVE-SPECIFIC") == 3

    # 9. Scenario counts: 14 total; Batch 1 {OPT, COL} covers 4 distinct scenarios (>= 3).
    assert sum(SCENARIO_COUNTS.values()) == 14
    assert sum(SCENARIO_COUNTS[p] for p in b1) == 4
    assert sum(SCENARIO_COUNTS[p] for p in b1_fs) == 5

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
        "fr_strict": fr_strict,
        "fr_up_to": fr_up_to,
        "slices": slices,
        "rem_strict": rem_strict,
        "rem_pres": rem_pres,
        "calc_res": calc_res,
    }


def fmt_cumulative_table(rows: list[dict]) -> list[str]:
    lines = [
        "| Step | Added | AD FULL (of 74) | ΔAD | AD Units (of 125) | AD Complete (of 17) | MCP Strict MP (of 220) | ΔStrict | MCP Up-To MP (+pres) | ΔUp-To | MCP FS-Canon (separate, of 32) | ΔFS | Cum. Plain Unlocks (strict / up-to) | ΔPlain (strict / up-to) |",
        "|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in rows:
        added = "(baseline: 9 existing)" if r["step"] == 0 else DISPLAY_NAME[r["added"]]
        d_ad = "—" if r["step"] == 0 else f"+{r['d_ad']}"
        d_s = "—" if r["step"] == 0 else f"+{r['d_strict']}"
        d_p = "—" if r["step"] == 0 else f"+{r['d_up_to']}"
        d_fs = "—" if r["step"] == 0 else f"+{r['d_fs']}"
        d_tot = "—" if r["step"] == 0 else f"+{r['d_tot_strict']} / +{r['d_tot_up_to']}"
        lines.append(
            f"| {r['step']} | {added} | {r['ad_full']} | {d_ad} | {r['ad_units']} | {r['ad_complete']} "
            f"| {r['mcp_strict']} | {d_s} | {r['mcp_up_to']} | {d_p} | {r['mcp_fs']} | {d_fs} "
            f"| +{r['cum_strict']} / +{r['cum_up_to']} | {d_tot} |"
        )
    return lines


def fmt_frontier_table(fr_strict: dict[int, list[tuple]], fr_up_to: dict[int, list[tuple]]) -> list[str]:
    lines = [
        "| Size k | Best Subset (Plain Strict: AD + Strict MCP) | Strict Unlocks (of 48) | Best Subset (Plain Up-To: AD + Up-To MCP) | Up-To Unlocks (of 70) | Spike- & A11-Free (Up-To)? |",
        "|---:|---|---:|---|---:|---|",
    ]
    for k in range(len(PRIMITIVES) + 1):
        ps, _sec_s, dad_s, ds_s, _dp_s, _fs_s, _u_s, sub_s = fr_strict[k][0]
        pp, _sec_p, dad_p, ds_p, dp_p, _fs_p, _u_p, sub_p = fr_up_to[k][0]
        names_s = "(none)" if k == 0 else ", ".join(sub_s)
        names_p = "(none)" if k == 0 else ", ".join(sub_p)
        free = "yes" if set(sub_p) <= SPIKE_AND_A11_FREE else "no"
        lines.append(
            f"| {k} | {names_s} | +{ps} (AD +{dad_s}, MCP +{ds_s}) | {names_p} | +{pp} (AD +{dad_p}, MCP +{ds_p} strict / +{dp_p} up-to) | {free} |"
        )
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

    # 1. Verify complete ordered tables (exact line-by-line match).
    for marker, expected in [
        ("<!-- TABLE:CUMULATIVE_RECOMMENDED -->", fmt_cumulative_table(data["rec_rows"])),
        ("<!-- TABLE:CUMULATIVE_DESIGN_GREEDY -->", fmt_cumulative_table(data["des_rows"])),
        ("<!-- TABLE:CUMULATIVE_COMBINED_GREEDY -->", fmt_cumulative_table(data["cg_rows"])),
        ("<!-- TABLE:EXHAUSTIVE_FRONTIER -->", fmt_frontier_table(data["fr_strict"], data["fr_up_to"])),
    ]:
        got = parse_marked_table(text, marker)
        assert got == expected, (
            f"Table mismatch for {marker}:\n"
            f"  got ({len(got)} lines):\n    " + "\n    ".join(got) + "\n"
            f"  expected ({len(expected)} lines):\n    " + "\n    ".join(expected)
        )

    # 2. Verify 9-row primitive matrix (AD, Plain MCP strict/up-to, FS-canon separate column, complexity).
    matrix_lines = parse_marked_table(text, "<!-- TABLE:PRIMITIVE_MATRIX -->")
    body = matrix_lines[2:]
    assert len(body) == 9, f"Expected 9 primitive rows, got {len(body)}"
    rec_by_p = {r["added"]: r for r in data["rec_rows"][1:]}
    for line, p in zip(body, RECOMMENDED_ORDER):
        cells = [c.strip() for c in re.split(r"(?<!\\)\|", line.strip("|"))]
        assert len(cells) == 8, f"{p} row should have 8 cells, got {len(cells)}"
        r = rec_by_p[p]
        st = data["standalone"][p]
        assert DISPLAY_NAME[p] in cells[0], f"Row order mismatch: {cells[0]} vs {p}"
        expected_ad = f"+{r['d_ad']} (standalone +{st['d_ad']}; +{r['d_units']} units)"
        expected_mcp = (
            f"+{r['d_strict']} strict / up to +{r['d_up_to']} (+{r['d_w_strict']} / +{r['d_w_up_to']} writes; "
            f"standalone +{st['d_strict']} / +{st['d_up_to']})"
        )
        expected_fs = (
            f"+{r['d_fs']} (+{r['d_w_fs']} writes; standalone +{st['d_fs']})"
            if (r["d_fs"] or st["d_fs"])
            else "+0"
        )
        assert cells[1] == expected_ad, f"{p} AD cell mismatch: {cells[1]!r} != {expected_ad!r}"
        assert cells[2] == expected_mcp, f"{p} MCP cell mismatch: {cells[2]!r} != {expected_mcp!r}"
        assert cells[3] == expected_fs, f"{p} FS-canon cell mismatch: {cells[3]!r} != {expected_fs!r}"
        assert cells[6].lstrip("*").lower().startswith(SECURITY_COMPLEXITY[p]), (
            f"{p} complexity mismatch: {cells[6]!r} does not start with {SECURITY_COMPLEXITY[p]!r}"
        )

    # 3. Verify 6-blocker acceptance table.
    blocker_lines = parse_marked_table(text, "<!-- TABLE:BLOCKERS -->")
    b_body = blocker_lines[2:]
    assert len(b_body) == 6, f"Expected 6 blocker rows, got {len(b_body)}"
    for line, (bid, sev, _r2, _title, tag, _gates) in zip(b_body, BLOCKERS):
        cells = [c.strip() for c in re.split(r"(?<!\\)\|", line.strip("|"))]
        assert bid in cells[0] and sev in cells[1] and tag in cells[2], (
            f"Blocker row mismatch for {bid}: {cells[:3]}"
        )

    # 4. Verify required section order (Selection Rule FIRST, before results).
    idx_rule = text.find("## 1. Selection Rule")
    idx_matrix = text.find("## 2. Primitive Cost-Benefit Matrix")
    idx_cum = text.find("## 3. Cumulative Coverage")
    idx_blockers = text.find("## 4. Blocking Acceptance Criteria")
    idx_rec = text.find("## 5. Recommended First Batch")
    assert 0 <= idx_rule < idx_matrix < idx_cum < idx_blockers < idx_rec, (
        "Sections out of required order (selection rule must precede all results)"
    )

    # 5. Verify key prose headline numbers appear verbatim.
    for needle in [
        "e36f39d",
        "30/74",
        "70/74",
        "17/220",
        "25/220",
        "up to 47/220",
        "3/220",
        "32/220",
        "45/74",
        "22/220",
        "37/220",
        "+20",
        "41.7%",
        "+35",
        "50.0%",
        "62.5%",
        "66.7%",
        "52.6%",
        "54.5%",
        "29/32",
        "3.5–4.5 weeks",
        "0.5–1.5 weeks",
        "0.5–1.0 weeks",
        "1.5–2.0 weeks",
        "not determined",
        "8 -> 12 strict (up to 19)",
        "13 -> 18 strict (up to 33)",
        "4 FULL / 8 PARTIAL / 2 UNSUPPORTED",
        "post-rework choice, not a pre-registered one",
        "COL-Q",
        "repository.ts:9,30-36",
        "+24/48 strict (50.0%)",
        "100% of strict write unlocks",
        "memory/delete_entities",
        "memory/delete_relations",
    ]:
        assert needle in text, f"Expected verified number/phrase {needle!r} missing from cost-benefit.md"

    print("cost-benefit.md verification: ALL TABLES AND NUMBERS MATCH (PASS)")


def print_summary(data: dict) -> None:
    print("=== PRIMITIVE COST-BENEFIT SUMMARY (real-mcp e36f39d) ===")
    print(
        "Baseline: AgentDojo 30/74 FULL (46/125 units, 5 Complete) | "
        "Real MCP 17/220 plain MP (3 loadable+MP, 2/107 writes, 2 destructive) | FS-canon 0/32"
    )
    print(
        "All 9:    AgentDojo 70/74 FULL (121/125 units, 17 Complete) | "
        "Real MCP 25/220 strict MP (up to 47/220 under presence rule; 5/12 writes, 4/5 destructive) | "
        "FS-canon 32/32 (14 writes, 7 destructive)"
    )
    print("\n--- Recommended Order ---")
    print("\n".join(fmt_cumulative_table(data["rec_rows"])))
    print("\n--- Design's AgentDojo Greedy Order ---")
    print("\n".join(fmt_cumulative_table(data["des_rows"])))
    print("\n--- Combined Plain-MP Greedy Order (Up-To-Presence) ---")
    print("\n".join(fmt_cumulative_table(data["cg_rows"])))
    print("\n--- Exhaustive Best-Subset Frontier ---")
    print("\n".join(fmt_frontier_table(data["fr_strict"], data["fr_up_to"])))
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
            ("EXHAUSTIVE_FRONTIER", fmt_frontier_table(data["fr_strict"], data["fr_up_to"])),
        ]:
            print(f"<!-- TABLE:{name} -->")
            print("\n".join(lines))
            print()
    else:
        print_summary(data)
    return 0


if __name__ == "__main__":
    sys.exit(main())
