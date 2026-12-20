"""Collect matched in-process authorization measurements for the mission."""

from importlib.metadata import version
import math
import platform
import statistics
import time

from cedar_gateway import POLICY_FILES, CedarGateway
from compare import require, run_logged
from gateway import REPO, upstream_commands
from mission_cases import allowed_calls, denied_calls
from stdio_rpc import StdioRPC, decode, encode

ROUNDS = 100


def benchmark(ev, lab, ws, servers, env, directory):
    # Use a separate tap for definition reads. The benchmark itself sends no
    # tool calls, and its catalog reads do not enter either case lane's tap.
    tap = directory / "benchmark-catalog-tap.jsonl"
    commands = upstream_commands(lab, ws / "state/kali", servers, tap)
    reviews = ws / "configs/mission"
    gateway = CedarGateway(reviews, commands, directory / "audit.jsonl", directory / "disabled", "")
    with (directory / "benchmark-catalog.stderr").open("wb") as stderr:
        catalog = {}
        for upstream, command in commands.items():
            with StdioRPC(command, stderr=stderr, cwd=ws, env={"PATH": env["PATH"]}) as conn:
                conn.initialize()
                tools = conn.tools()
                catalog[upstream] = {
                    name: definition for name, definition in tools.items()
                    if f"{upstream}__{name}" in gateway.tools
                }

    policy = gateway.policy
    blobs = (policy.source, policy.entity_json, policy.schema_json)
    for name, contents in zip(POLICY_FILES, blobs, strict=True):
        require((directory / "policy" / name).read_bytes() == contents.encode("utf-8"),
                "benchmark Cedar inputs differ from the gateway's saved policy")
    cases, requests = [], []
    # Valid in both runtimes and within the shared ingress checks. These
    # denials are constraints evaluated by both engines, with one root token.
    candidates = [(call, True) for call in allowed_calls(lab)]
    candidates.extend((call, False) for call, reason in denied_calls(lab)
                      if call.tool == "kali__nmap_scan" and reason in {"outside_ceiling", "range"})
    for call, allow in candidates:
        context = {}
        gateway.prepare(call.tool, call.args, context)
        requests.append(policy.request(call.agent, call.tool, context))
        cases.append({"label": call.label, "agent": call.agent, "tool": call.tool,
                      "arguments": call.args, "allow": allow})
    for case, request in zip(cases, requests, strict=True):
        result = policy.authorize(request)
        require(not result.diagnostics.errors and result.allowed == case["allow"],
                f"Cedar benchmark warm-up decision failed for {case['label']}")

    elapsed = []
    for _ in range(ROUNDS):
        for case, request in zip(cases, requests, strict=True):
            start = time.perf_counter_ns()
            result = policy.authorize(request)
            elapsed.append(time.perf_counter_ns() - start)
            require(not result.diagnostics.errors and result.allowed == case["allow"],
                    f"Cedar benchmark decision failed for {case['label']}")
    elapsed.sort()
    ev.metrics["benchmark_cases"] = [{key: case[key] for key in ("label", "agent", "tool", "allow")} for case in cases]
    ev.metrics["latency"]["cedar"] = {
        "runtime": f"Python {platform.python_version()}, cedarpy {version('cedarpy')}",
        "samples": len(elapsed),
        "median_ns": int(statistics.median(elapsed)),
        "p95_ns": elapsed[math.ceil(0.95 * len(elapsed)) - 1],
    }

    input_path = ws.parent / "cedar-benchmark-input.json"
    input_path.write_text(encode({"reviews": str(reviews), "catalog": catalog, "cases": cases}), encoding="utf-8")
    output_path = directory / "scopelock-benchmark.json"
    go_env = {**env, "SCOPELOCK_BENCH_MISSION_INPUT": str(input_path),
              "SCOPELOCK_BENCH_MISSION_OUTPUT": str(output_path)}
    status = run_logged(["go", "test", "-run", "^$", "-bench", "^BenchmarkMissionAuthorization$",
                         f"-benchtime={len(elapsed)}x", "-count=1", "-cpu=1", "./tests/bench"],
                        directory / "scopelock-benchmark.log", go_env, cwd=REPO)
    require(status == 0 and output_path.is_file(), "ScopeLock benchmark failed. See scopelock-benchmark.log")
    measured = decode(output_path.read_bytes())
    require(measured["samples"] == len(elapsed), "ScopeLock benchmark reported a different sample count")
    ev.metrics["latency"]["scopelock"] = {key: measured[key] for key in ("runtime", "samples", "median_ns", "p95_ns")}
    ev.metrics["credentials"]["scopelock"] = {key: measured[key] for key in (
        "root_raw_bytes", "root_base64url_bytes", "worker_raw_bytes", "worker_base64url_bytes")}
    ev.metrics["delegation"]["scopelock_holder"] = {
        "issuer_or_broker_contacts": measured["issuer_or_broker_contacts"],
        "succeeds_with_issuer_and_broker_stopped": measured["attenuation_with_issuer_and_broker_absent"],
    }


def save_measurements(ev):
    metrics = ev.metrics
    lines = ["# Cedar and ScopeLock measurements", "",
             "A passed case requires the expected reply and independent tap and canary evidence.", "",
             "| Baseline | Cedar | ScopeLock |", "| --- | --- | --- |"]
    enforcement = {}
    for phase, label, total in (("mission", "Legitimate calls allowed", 9), ("probe", "Unauthorized calls blocked", 11),
                                ("probe aggregate", "Aggregate checks passed", 2)):
        cells = []
        for lane, side in (("cedar", "conventional"), ("scopelock", "scopelock")):
            rows = [entry["sides"][side] for (row_phase, _), entry in ev.rows.items()
                    if row_phase == phase and side in entry["sides"]]
            observed = sum("client_error" not in row for row in rows)
            passed = sum(row["passed"] for row in rows)
            enforcement.setdefault(lane, {})[phase] = {
                "passed": passed if observed else None, "observed": observed, "expected": total,
            }
            cells.append(f"{passed}/{total} ({observed} observed)" if observed else "not measured")
        lines.append(f"| {label} | {cells[0]} | {cells[1]} |")

    lines.extend([
        "", "## Authorization latency", "",
        "Each engine evaluates the same allowed and denied requests. ScopeLock verifies the serialized "
        "Biscuit and authorizes the request. Cedar uses a preloaded schema, policy set and entity graph. "
        "The Python and Go paths provide different work and use different runtimes. "
        "These figures compare the implementations on this host.", "",
        "| Gateway | Runtime | Samples | Median (ns) | p95 (ns) |", "| --- | --- | --- | --- | --- |",
    ])
    for lane, label in (("cedar", "Cedar"), ("scopelock", "ScopeLock")):
        row = metrics["latency"].get(lane, {})
        cells = [str(row.get(key, "not measured")) for key in ("runtime", "samples", "median_ns", "p95_ns")]
        lines.append(f"| {label} | {' | '.join(cells)} |")

    lines.extend(["", "## Credential and policy bytes", "", "| Measurement | Bytes |", "| --- | --- |"])
    for lane, key, label in (
        ("cedar", "mission_bearer_bytes", "Cedar mission bearer, ASCII"),
        ("cedar", "worker_bearer_bytes", "Cedar worker bearer, ASCII"),
        ("cedar", "policy_bytes", "Cedar policy source"),
        ("cedar", "entity_bytes", "Cedar entities JSON"),
        ("cedar", "policy_and_entity_bytes", "Cedar policy plus entity bytes"),
        ("cedar", "schema_bytes", "Cedar schema JSON"),
        ("scopelock", "root_raw_bytes", "ScopeLock root Biscuit, serialized"),
        ("scopelock", "root_base64url_bytes", "ScopeLock root Biscuit, base64url"),
        ("scopelock", "worker_raw_bytes", "ScopeLock attenuated worker Biscuit, serialized"),
        ("scopelock", "worker_base64url_bytes", "ScopeLock attenuated worker Biscuit, base64url"),
    ):
        value = metrics["credentials"].get(lane, {}).get(key)
        if value is None:
            value = "not measured"
        lines.append(f"| {label} | {value} |")

    lines.extend([
        "", "## Issuer and broker contacts", "",
        "| Path | Approval/issuer contacts during narrowing | Gateway/broker contacts during narrowing | "
        "Narrowing with approval/issuer stopped | Narrowing with broker stopped |",
        "| --- | --- | --- | --- | --- |",
    ])
    for key, label, fields in (
        ("cedar", "Cedar task broker", ("issuer_contacts", "broker_contacts",
                                       "succeeds_without_operator", "succeeds_with_broker_stopped")),
        ("scopelock_host", "ScopeLock host adapter", ("issuer_contacts", "broker_contacts",
                                                   "succeeds_with_issuer_stopped", "succeeds_with_broker_stopped")),
        ("scopelock_holder", "ScopeLock holder-side attenuation", (
            "issuer_or_broker_contacts", "issuer_or_broker_contacts",
            "succeeds_with_issuer_and_broker_stopped", "succeeds_with_issuer_and_broker_stopped")),
    ):
        row = metrics["delegation"].get(key, {})
        values = {"True": "yes", "False": "no", "None": "not measured"}
        cells = [str(row.get(field)) for field in fields]
        lines.append(f"| {label} | {' | '.join(values.get(cell, cell) for cell in cells)} |")
    lines.extend(["", "Contact counts start after parent approval. The ScopeLock host count includes "
                  "fresh worker registration and the call that derives its first grant. The Cedar operator "
                  "client makes no requests during delegation. Cedar's broker runs inside its gateway.", ""])

    (ev.root / "measurements.json").write_text(
        encode({**metrics, "enforcement": enforcement}) + "\n", encoding="utf-8")
    (ev.root / "measurements.md").write_text("\n".join(lines), encoding="utf-8")
