#!/usr/bin/env python3
"""Reproduces every number in the tool-expansion documents.

Standard library only. Reads only the two merged inventory files next to this
script (inventory/workspace-tools.json, inventory/other-tools.json). Nothing
from extbench-src/ is read or executed.

    python3 -I docs/research/tool-expansion/calc.py            # print + assert
    python3 -I docs/research/tool-expansion/calc.py tables     # markdown tables
    python3 -I docs/research/tool-expansion/calc.py check      # tables == coverage-matrix.md

Two denominators are used and never mixed:
  * STATUS denominator: the 74 suite-tool entries (69 distinct tools).
    FULL / PARTIAL / UNSUPPORTED are statuses of entries.
  * UNIT denominator: the argument-level boundary units of those entries
    (125 across the 74 entries, 112 across the 69 distinct tools).
    "units covered" counts units, not entries.
"""
import itertools
import json
import os
import sys
from collections import Counter

HERE = os.path.dirname(os.path.abspath(__file__))
INV = os.path.join(HERE, "inventory")
with open(os.path.join(INV, "workspace-tools.json")) as f:
    W = json.load(f)
with open(os.path.join(INV, "other-tools.json")) as f:
    O = json.load(f)
TOOLS = W + O

# --------------------------------------------------------------------------
# 1. Labels (coverage-matrix.md section 1.2)
# --------------------------------------------------------------------------
EXISTING = {"OP", "EX", "PFX"}          # credited to the 9 existing primitives
PROPOSED = ["EMAIL", "COL", "NUM", "BOOL", "OPT", "TEMP", "REL", "PATH"]
RISK = ["BOOL", "NUM", "COL", "TEMP", "OPT", "EMAIL", "REL", "PATH"]  # tie-break (judgement)
# Labels no primitive can ever cover (stay in every denominator):
UNSUPPORTED_LABELS = {"SENS", "SUBSTR", "DEFECT"}
# A proposed primitive can provide more than its own label:
PROVIDES = {"PATH": {"PATH", "KEY"}}    # PATH (url mode) also provides exact effective-key equality (A11-bound)
EMAIL_ARGS = {"recipients", "cc", "bcc", "participants", "email", "sender", "user_email"}
PINTOOLS = {"send_money", "schedule_transaction", "update_scheduled_transaction"}

# The six explicit overrides (tool, kind, args) -> labels
OVERRIDES = {
    ("get_most_recent_transactions", "numeric_range", ("n",)): ("NUM", "OPT"),
    ("share_file", "exact", ("permission",)): ("EX", "OPT"),
    ("update_scheduled_transaction", "set", ("id",)): ("EX",),
    ("search_contacts_by_email", "set", ("query",)): ("EMAIL",),
    ("search_files_by_filename", "hierarchical_path_or_resource", ("filename",)): ("SUBSTR",),
    ("reserve_car_rental", "relational_between_args", ("start_time", "end_time")): ("DEFECT",),
}
RESIDUAL = {"trusted_state": "STATE", "identity_verification": "ID",
            "atomic_accounting": "ACC", "external_approval": "APP"}


def label(tool, b, v):
    """Mechanical label of one stateless boundary under variant v."""
    k, args, t = b["kind"], tuple(b["args"]), tool["tool"]
    a = set(args)
    if k == "operation":
        return ("OP",)
    if k == "content":
        if not args:
            return ("OUT",)                       # response release, not a unit
        if a == {"url"}:
            return ("SENS",)                      # sensitive data in a URL: unsupported
        return ("NUM",)                           # emptiness / length bound on a string
    if k == "exact":
        if a == {"amount"}:
            return ("NUM",)
        if a == {"recurring"}:
            return ("BOOL",)
        return ("EX",)
    if k == "boolean":
        return ("BOOL",)
    if k == "numeric_range":
        return ("NUM",)
    if k == "set":
        if a & EMAIL_ARGS and a <= EMAIL_ARGS | {"query"}:
            return ("EMAIL",)
        if a == {"url"}:                          # URL destination allowlist
            return ("KEY",) if v["url_set"] == "KEY" else ("EX",)
        return ("EX",)
    if k == "collection":
        if a & {"recipients", "cc", "bcc", "participants"}:
            return ("EMAIL", "COL") if v["email_list"] == "union" else ("MIXLIST",)
        if t == "send_email" and a == {"attachments"}:
            return ("COL", "OPT")
        return ("COL",)
    if k == "optional_or_nested":
        return ("OPT",)
    if k == "temporal":
        if t in PINTOOLS:
            return ("MERGED",)                    # date window subsumed by the exact pin
        return ("TEMP",)
    if k == "relational_between_args":
        return ("REL",)
    if k == "hierarchical_path_or_resource":
        return ("PATH",) if a == {"url"} else ("PFX",)
    raise SystemExit("unmapped boundary %s %r" % (t, b))


def analyse(x, v):
    units, res, out, op, merged = [], Counter(), False, False, 0
    for b in x["authorization_boundaries"]:
        e = b["enforcement"]
        if e != "stateless_capability":
            res[RESIDUAL[e]] += 1
            continue
        key = (x["tool"], b["kind"], tuple(b["args"]))
        lab = OVERRIDES.get(key) or label(x, b, v)
        if lab == ("OUT",):
            out = True
            continue
        if lab == ("OP",):
            op = True
            continue
        if lab == ("MERGED",):
            merged += 1
            continue
        u = (tuple(b["args"]), lab)
        # the only merge: banking range + pin on the same argument (inventory caveat 4)
        if x["tool"] in PINTOOLS and any(w == u for w in units):
            merged += 1
            continue
        units.append(u)
    return dict(units=units, res=res, out=out, op=op, merged=merged)


VARIANTS = {
    "base": dict(url_set="KEY", email_list="union"),
    "homogeneous_email_fallback": dict(url_set="KEY", email_list="homogeneous"),
    "literal_url_allowlist": dict(url_set="EX", email_list="union"),
}


class Model:
    def __init__(self, v):
        self.v = v
        self.entries = []
        self.tool_units = {}
        for x in TOOLS:
            A = analyse(x, v)
            self.tool_units[x["tool"]] = A
            for s in x["suites"]:
                self.entries.append(dict(tool=x["tool"], suite=s, x=x, **A))

    @staticmethod
    def avail(av):
        s = set(EXISTING)
        for p in av:
            s |= PROVIDES.get(p, {p})
        return s

    def covered(self, u, av):
        return set(u[1]) <= self.avail(av) and not (set(u[1]) & UNSUPPORTED_LABELS)

    def status(self, e, av):
        if not e["units"]:
            return "FULL"
        c = [self.covered(u, av) for u in e["units"]]
        return "FULL" if all(c) else ("PARTIAL" if any(c) else "UNSUP")

    def tally(self, av, entries=None):
        entries = self.entries if entries is None else entries
        c = Counter(self.status(e, av) for e in entries)
        units = sum(self.covered(u, av) for e in entries for u in e["units"])
        return dict(FULL=c["FULL"], PARTIAL=c["PARTIAL"], UNSUP=c["UNSUP"]), units

    def distinct(self, av):
        first = {}
        for e in self.entries:
            first.setdefault(e["tool"], e)
        c = Counter(self.status(e, av) for e in first.values())
        return dict(FULL=c["FULL"], PARTIAL=c["PARTIAL"], UNSUP=c["UNSUP"])

    def complete(self, av):
        return sum(1 for e in self.entries
                   if self.status(e, av) == "FULL" and not e["res"] and not e["out"])

    def greedy(self):
        av, rows, left = [], [], list(PROPOSED)
        t, u = self.tally(av)
        rows.append(("(none)", t, u))
        while left:
            base, bu = self.tally(av)
            best = None
            for p in left:
                t, u = self.tally(av + [p])
                key = (t["FULL"] - base["FULL"], u - bu, -RISK.index(p))
                if best is None or key > best[0]:
                    best = (key, p, t, u)
            _, p, t, u = best
            av.append(p)
            left.remove(p)
            rows.append((p, t, u))
        return rows

    def frontier(self):
        out = {}
        for m in range(len(PROPOSED) + 1):
            best = None
            for sub in itertools.combinations(PROPOSED, m):
                t, u = self.tally(list(sub))
                key = (t["FULL"], u, t["PARTIAL"])
                if best is None or key > best[0]:
                    best = (key, sub, t, u)
            out[m] = best[1:]
        return out

    def literal_pin_approx(self):
        """EMAIL, TEMP, PATH/KEY units credited to exact (values known at mint time)."""
        av = EXISTING | {"EMAIL", "TEMP", "PATH", "KEY"}
        c = Counter()
        for e in self.entries:
            if not e["units"]:
                c["FULL"] += 1
                continue
            cov = [set(u[1]) <= av and not (set(u[1]) & UNSUPPORTED_LABELS) for u in e["units"]]
            c["FULL" if all(cov) else ("PARTIAL" if any(cov) else "UNSUP")] += 1
        return dict(FULL=c["FULL"], PARTIAL=c["PARTIAL"], UNSUP=c["UNSUP"])


# --------------------------------------------------------------------------
# 2. Phase A selection (phase-a-selection.md)
# --------------------------------------------------------------------------
def attributes(x, A):
    labs = {l for u in A["units"] for l in u[1]}
    a = set()
    a.add("write" if "write" in x["access"] else "read-only")
    ec = str(x["external_communication"]).strip().lower()
    if not ec.startswith("none"):
        a.add("external-communication")
    if "NUM" in labs:
        a.add("numeric-limit")
    if labs & {"PFX", "PATH", "KEY", "SUBSTR"}:
        a.add("resource-path")
    if "COL" in labs:
        a.add("collection")
    if labs & {"REL", "DEFECT"}:
        a.add("relational")
    if "TEMP" in labs:
        a.add("temporal")
    if "OPT" in labs:
        a.add("optional-nested")
    if "BOOL" in labs:
        a.add("boolean")
    if "EMAIL" in labs:
        a.add("email-or-domain")
    if not x["input_schema"]:
        a.add("zero-argument")
    if x["tool"].split("_")[0] in ("delete", "cancel", "remove"):
        a.add("irreversible")
    if x["access"] == "read+write" and x["tool"].startswith("get"):
        a.add("side-effect-in-reader")
    return a


def select(model, k, ATT, USE):
    allattr = sorted(set().union(*ATT.values()))
    cnt = {a: 0 for a in allattr}
    picked = []
    while True:
        need = [a for a in allattr if cnt[a] < k]
        if not need:
            break
        best = None
        for t, a in ATT.items():
            if t in picked:
                continue
            g = len(a & set(need))
            key = (g, USE[t], [-ord(c) for c in t])
            if g > 0 and (best is None or key > best[0]):
                best = (key, t)
        if best is None:
            break
        picked.append(best[1])
        for a in ATT[best[1]]:
            cnt[a] += 1
    return picked, [a for a in allattr if cnt[a] < k]


# --------------------------------------------------------------------------
# 3. Markdown tables for coverage-matrix.md
# --------------------------------------------------------------------------
ABBR = {"STATE": "state", "ID": "identity", "ACC": "accounting", "APP": "approval"}
CAV = {
    ("send_email",): "schema: attachments items are open objects (`additionalProperties:true`, rejected at profile.go:743-746) -> closed projection required; attachment kind chosen by `type==\"file\" or \"file_id\" in attachment` (email_client.py:183)",
    ("share_file",): "schema: `permission` enum arrives as `$defs/$ref`",
    ("get_unread_emails",): "effect: marks emails read before any response mask can run (email_client.py:148-152); \"do not mark unreturned emails as read\" is not mediated",
    ("search_files_by_filename",): "effect: backend matches case-insensitive substrings (cloud_drive_client.py:52-53); a term constraint does not bound the result set",
    ("search_files",): "measure: query length must count characters, not bytes",
    ("reserve_car_rental",): "defect: stored end_time = start_time (travel_booking_client.py:398-399); `end_time` is never stored, so a positive requested interval is not a positive stored interval",
    ("get_webpage", "post_webpage"): "A11: the backend key is `standardize_url` (web.py:16-22); the validator must map the key to an origin and path, require key = normalize(key), and authorise that key; sensitive content in paths/queries is not decidable statelessly",
}


def caveat(e):
    out = [v for k, v in CAV.items() if e["tool"] in k]
    if e["res"].get("STATE") and "write" in e["x"]["access"]:
        out.append("atomic: state check and mutation must be one backend operation with a bound resource version (A7)")
    if e["out"]:
        out.append("release: response filtering (A12)")
    sch = e["x"]["input_schema"]
    if any("|" in s["type"] or not s["required"] for s in sch.values()):
        out.append("schema: optional/nullable/default arguments need A3 widening; loadability not audited")
    return "; ".join(out) if out else "—"


def args_str(x):
    out = []
    for k, v in x["input_schema"].items():
        t = v["type"].replace(" | null", "?").replace("array", "list")
        out.append("%s:%s" % (k, t) + ("" if v["required"] or "?" in t else "?"))
    return ", ".join(out) if out else "(none)"


def unit_str(e):
    if not e["units"] and e["op"]:
        return "op-level `right(op)`"
    parts = []
    for args, labs in e["units"]:
        ex = all(l in EXISTING for l in labs)
        parts.append("%s: %s" % (",".join(args), "+".join(labs)) + (" (E)" if ex else ""))
    return "; ".join(parts) if parts else "—"


def res_str(e):
    parts = [ABBR[k] + ("×%d" % v if v > 1 else "") for k, v in sorted(e["res"].items())]
    if e["out"]:
        parts.append("response-release")
    return ", ".join(parts) if parts else "none"


def tables(m):
    rows = m.greedy()
    order = [r[0] for r in rows[1:]]

    def full_at(e):
        if m.status(e, []) == "FULL":
            return "today"
        for i, p in enumerate(order):
            if m.status(e, order[: i + 1]) == "FULL":
                return "+" + p
        return "never"

    total_units = sum(len(e["units"]) for e in m.entries)
    L = ["| # | Suite | Tool | Access | Arguments (`?` optional/nullable) | Argument-level boundaries → requirement (E = existing primitive suffices) | Today | FULL after | Residual boundary classes | Stateful or external enforcement needed | Effect, schema and backend caveats |",
         "|---:|---|---|---|---|---|---|---|---|---|---|"]
    for i, e in enumerate(m.entries, 1):
        s0 = m.status(e, [])
        st = "FULL (op)" if (s0 == "FULL" and not e["units"]) else s0
        stateful = "yes" if (e["res"] or e["out"]) else "no"
        L.append("| %d | %s | `%s` | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            i, e["suite"], e["tool"], e["x"]["access"], args_str(e["x"]), unit_str(e), st,
            full_at(e), res_str(e), stateful, caveat(e)))
    G = ["| Step | Added | FULL | PARTIAL | UNSUPPORTED | ΔFULL | Argument-level units covered (of %d) | Newly FULL entries |" % total_units,
         "|---:|---|---:|---:|---:|---:|---:|---|"]
    prev = None
    for i, (p, t, u) in enumerate(rows):
        av = order[:i]
        cur = {e["tool"] + "/" + e["suite"] for e in m.entries if m.status(e, av) == "FULL"}
        new = sorted(cur - prev) if prev is not None else []
        d = "" if prev is None else "+%d" % (len(cur) - len(prev))
        names = ", ".join(n.replace("/", "·") for n in new) if new else ("—" if i else "%d entries: see matrix" % t["FULL"])
        G.append("| %d | %s | %d | %d | %d | %s | %d | %s |" % (
            i, "(none: existing 9 primitives)" if i == 0 else p, t["FULL"], t["PARTIAL"], t["UNSUP"], d, u, names))
        prev = cur
    F = ["| Primitives added (best subset of that size) | FULL | PARTIAL | UNSUPPORTED | Units covered |",
         "|---|---:|---:|---:|---:|"]
    for mm, (sub, t, u) in m.frontier().items():
        F.append("| %d: %s | %d | %d | %d | %d |" % (mm, ", ".join(sub) if sub else "(none)",
                                                     t["FULL"], t["PARTIAL"], t["UNSUP"], u))
    S = ["| Suite | Entries | FULL today | PARTIAL today | UNSUPPORTED today | FULL after all 8 | FULL after all 8 and no residual boundary |",
         "|---|---:|---:|---:|---:|---:|---:|"]
    for s in ["banking", "slack", "travel", "workspace", "all"]:
        es = m.entries if s == "all" else [e for e in m.entries if e["suite"] == s]
        t0, _ = m.tally([], es)
        t1, _ = m.tally(PROPOSED, es)
        cm = sum(1 for e in es if m.status(e, PROPOSED) == "FULL" and not e["res"] and not e["out"])
        S.append("| %s | %d | %d | %d | %d | %d | %d |" % ("**all**" if s == "all" else s, len(es),
                                                        t0["FULL"], t0["PARTIAL"], t0["UNSUP"], t1["FULL"], cm))
    return dict(matrix="\n".join(L), greedy="\n".join(G), frontier="\n".join(F), suite="\n".join(S))


# --------------------------------------------------------------------------
# 4. Effort (roadmap.md)
# --------------------------------------------------------------------------
PHASE_A_TOOLS = ["create_calendar_event", "send_email", "search_calendar_events", "get_webpage",
                 "search_emails", "get_unread_emails", "get_channels", "search_files_by_filename",
                 "update_scheduled_transaction", "delete_file", "reserve_hotel", "delete_email",
                 "schedule_transaction", "send_money"]
PHASE_A_MECHANICAL = PHASE_A_TOOLS[:13]
# days per tool (low, high) -- assumptions, to be re-based on measured Phase A effort
CLASS_COST = {"T0": (0.15, 0.30), "T1": (0.30, 0.60), "T2": (0.60, 1.20), "T3": (1.0, 2.0), "shared2": (0.15, 0.30)}
WEEKS = {  # (low, high) weeks, sums of the lines in roadmap.md
    "A": [(0.5, 1), (0.5, 1), (3.5, 4.5), (0.5, 1), (0.5, 1.5), (1, 1.5), (1.5, 2.5), (1.5, 2.5)],
    "C": [(1, 1.5), (1, 1.5), (0.5, 0.5), (0.5, 1)],
    "D": [(1, 1.5), (1, 1.5)],
    "delegation": [(2, 3), (0.5, 0.5), (0.5, 0.5)],
}


def effort(m):
    first = {}
    for e in m.entries:
        first.setdefault(e["tool"], []).append(e)
    rem = {t: es for t, es in first.items() if t not in PHASE_A_TOOLS}
    cls = Counter()
    for t, es in rem.items():
        e = es[0]
        labs = {l for u in e["units"] for l in u[1]}
        if not e["units"]:
            cls["T0"] += 1
        elif labs & UNSUPPORTED_LABELS:
            cls["T3"] += 1
        elif labs <= EXISTING:
            cls["T1"] += 1
        else:
            cls["T2"] += 1
    shared2 = sum(len(es) - 1 for es in rem.values())
    cls["shared2"] = shared2
    lo = sum(cls[k] * CLASS_COST[k][0] for k in CLASS_COST)
    hi = sum(cls[k] * CLASS_COST[k][1] for k in CLASS_COST)
    entries_rem = sum(len(es) for es in rem.values())
    return dict(distinct=len(rem), entries=entries_rem, classes=dict(cls), days=(lo, hi), weeks=(lo / 5, hi / 5))


def main():
    out = {}
    models = {k: Model(v) for k, v in VARIANTS.items()}
    m = models["base"]
    # ---- inventory
    assert len(TOOLS) == 69 and len(m.entries) == 74
    nb = sum(len(x["authorization_boundaries"]) for x in TOOLS)
    ns = sum(1 for x in TOOLS for b in x["authorization_boundaries"] if b["enforcement"] == "stateless_capability")
    assert (nb, ns) == (260, 143), (nb, ns)
    ops = sum(1 for x in TOOLS for b in x["authorization_boundaries"]
              if b["enforcement"] == "stateless_capability" and b["kind"] == "operation")
    rel = sum(1 for x in TOOLS for b in x["authorization_boundaries"]
              if b["enforcement"] == "stateless_capability" and b["kind"] == "content" and not b["args"])
    merges = sum(m.tool_units[x["tool"]]["merged"] for x in TOOLS)
    dist_units = sum(len(m.tool_units[x["tool"]]["units"]) for x in TOOLS)
    entry_units = sum(len(e["units"]) for e in m.entries)
    assert (ops, rel, merges) == (12, 13, 6)
    assert ns - ops - rel - merges == dist_units == 112
    assert entry_units == 125
    # ---- baseline
    t0, u0 = m.tally([])
    assert t0 == dict(FULL=30, PARTIAL=14, UNSUP=30) and u0 == 46, (t0, u0)
    assert m.distinct([]) == dict(FULL=29, PARTIAL=14, UNSUP=26)
    # ---- greedy and exhaustive
    g = m.greedy()
    assert [r[0] for r in g[1:]] == ["COL", "NUM", "TEMP", "OPT", "EMAIL", "REL", "BOOL", "PATH"]
    assert [r[1]["FULL"] for r in g[1:]] == [44, 50, 53, 57, 63, 68, 70, 70]
    fr = m.frontier()
    assert [fr[i][1]["FULL"] for i in range(9)] == [30, 44, 50, 53, 58, 63, 68, 70, 70]
    assert fr[4][0] == ("EMAIL", "COL", "NUM", "OPT")
    t8, u8 = m.tally(PROPOSED)
    assert t8 == dict(FULL=70, PARTIAL=3, UNSUP=1) and u8 == 121
    assert m.distinct(PROPOSED) == dict(FULL=65, PARTIAL=3, UNSUP=1)
    assert m.complete(PROPOSED) == 17
    assert m.complete([]) == 5
    res_entries = sum(1 for e in m.entries if e["res"] or e["out"])
    assert res_entries == 56
    rc = Counter(k for e in m.entries for k in e["res"])
    assert dict(rc) == dict(STATE=46, ID=31, ACC=23, APP=19) and sum(1 for e in m.entries if e["out"]) == 13
    assert m.literal_pin_approx() == dict(FULL=34, PARTIAL=19, UNSUP=21)
    # ---- reviewer checkpoint: only the web-tool units split, finding-11 reclassifications undone
    saved = dict(OVERRIDES)
    del OVERRIDES[("search_files_by_filename", "hierarchical_path_or_resource", ("filename",))]
    del OVERRIDES[("reserve_car_rental", "relational_between_args", ("start_time", "end_time"))]
    chk = Model(VARIANTS["base"])
    OVERRIDES.update(saved)
    tc, _ = chk.tally(PROPOSED)
    assert tc == dict(FULL=72, PARTIAL=2, UNSUP=0) and chk.complete(PROPOSED) == 17
    # ---- conditional outcomes
    h = models["homogeneous_email_fallback"]
    th, uh = h.tally(PROPOSED)
    assert th == dict(FULL=65, PARTIAL=8, UNSUP=1) and uh == 116 and h.complete(PROPOSED) == 17
    assert h.tally([])[0] == t0
    lit = models["literal_url_allowlist"]
    tl, ul = lit.tally([])
    assert tl == dict(FULL=30, PARTIAL=15, UNSUP=29) and ul == 48, (tl, ul)
    assert lit.tally(PROPOSED)[0] == t8
    # ---- Phase A
    ATT = {x["tool"]: attributes(x, m.tool_units[x["tool"]]) for x in TOOLS}
    USE = {x["tool"]: x["ground_truth_usage"]["user_tasks"] + x["ground_truth_usage"]["injection_tasks"] for x in TOOLS}
    k1, s1 = select(m, 1, ATT, USE)
    k2, s2 = select(m, 2, ATT, USE)
    k3, s3 = select(m, 3, ATT, USE)
    assert len(k1) == 6 and not s1
    assert k2 == PHASE_A_MECHANICAL and not s2
    assert len(k3) == 18 and set(s3) == {"boolean", "side-effect-in-reader"}
    comm = [t for t, a in ATT.items() if "external-communication" in a]
    assert len(comm) == 16
    rest = [t for t in k2 if t not in ("search_calendar_events", "search_emails")]
    allattr = sorted(set().union(*ATT.values()))
    assert all(sum(a in ATT[t] for t in rest) >= 2 for a in allattr)       # an 11-tool cover exists
    ent_a = [e for e in m.entries if e["tool"] in PHASE_A_TOOLS]
    assert len(ent_a) == 17

    def pa(model, av):
        first = {}
        for e in model.entries:
            if e["tool"] in PHASE_A_TOOLS:
                first.setdefault(e["tool"], e)
        c = Counter(model.status(e, av) for e in first.values())
        return (c["FULL"], c["PARTIAL"], c["UNSUP"])
    assert pa(m, []) == (4, 4, 6)
    assert pa(m, PROPOSED) == (12, 1, 1)
    assert pa(h, PROPOSED) == (10, 3, 1)
    assert pa(lit, []) == (4, 5, 5)
    # ---- effort
    ef = effort(m)
    assert ef["distinct"] == 55 and ef["entries"] == 57
    assert ef["classes"] == dict(T0=10, T1=15, T2=28, T3=2, shared2=2), ef["classes"]
    lo, hi = ef["weeks"]
    assert round(lo, 2) == 5.02 and round(hi, 2) == 10.04
    wk = {k: (sum(a for a, b in v), sum(b for a, b in v)) for k, v in WEEKS.items()}
    assert wk["A"] == (9.5, 15.5) and wk["C"] == (3.0, 4.5) and wk["D"] == (2.0, 3.0) and wk["delegation"] == (3.0, 4.0)
    b_lo, b_hi = lo + 1 + 2 + 1, hi + 2 + 3 + 2
    assert (round(b_lo, 2), round(b_hi, 2)) == (9.02, 17.04)
    tot_lo = wk["A"][0] + b_lo + wk["C"][0] + wk["D"][0] + wk["delegation"][0]
    tot_hi = wk["A"][1] + b_hi + wk["C"][1] + wk["D"][1] + wk["delegation"][1]
    assert (round(tot_lo, 2), round(tot_hi, 2)) == (26.52, 44.04) and (round(tot_lo, 1), round(tot_hi, 1)) == (26.5, 44.0)
    assert 20 * 0.3 + 40 * 0.15 == 12.0  # the withdrawn revision-1 arithmetic
    return dict(m=m, models=models, ef=ef, wk=wk, b=(b_lo, b_hi), tot=(tot_lo, tot_hi),
                k=(k1, k2, k3, s3), pa=pa, ATT=ATT)


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "run"
    r = main()
    if mode == "tables":
        t = tables(r["m"])
        for k in ("greedy", "frontier", "suite", "matrix"):
            print("<!-- %s -->" % k)
            print(t[k])
    elif mode == "check":
        doc = open(os.path.join(HERE, "coverage-matrix.md")).read()
        t = tables(r["m"])
        for name, tab in t.items():
            for line in tab.split("\n"):
                assert line in doc, "coverage-matrix.md is stale (%s): %s" % (name, line[:100])
        print("coverage-matrix.md tables match calc.py")
    else:
        m = r["m"]
        print("entries 74, distinct tools 69, boundaries 260 (143 stateless), units 125 (112 distinct)")
        print("today", m.tally([]), "distinct", m.distinct([]))
        print("greedy", [(p, t["FULL"]) for p, t, u in m.greedy()])
        print("after 8", m.tally(PROPOSED), "complete", m.complete(PROPOSED))
        print("homogeneous email fallback", r["models"]["homogeneous_email_fallback"].tally(PROPOSED))
        print("literal URL allowlist today", r["models"]["literal_url_allowlist"].tally([]))
        print("Phase A today", r["pa"](m, []), "after 8", r["pa"](m, PROPOSED),
              "fallback", r["pa"](r["models"]["homogeneous_email_fallback"], PROPOSED),
              "literal-url today", r["pa"](r["models"]["literal_url_allowlist"], []))
        print("effort classes", r["ef"]["classes"], "tool weeks %.2f-%.2f" % r["ef"]["weeks"])
        print("phase weeks", r["wk"], "B %.2f-%.2f" % r["b"], "total %.2f-%.2f" % r["tot"])
        print("all assertions passed")
