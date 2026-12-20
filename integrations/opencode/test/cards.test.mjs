import test from "node:test"
import assert from "node:assert/strict"
import { createRequire } from "node:module"

// Some distribution builds omit Node's bundled TypeScript support.
async function loadFormatter() {
  try {
    return await import("../src/format.ts")
  } catch (err) {
    if (err.code !== "ERR_NO_TYPESCRIPT") throw err
    const require = createRequire(import.meta.url)
    const { code } = require("@babel/core").transformFileSync("src/format.ts", {
      plugins: [require("@babel/plugin-transform-typescript")],
    })
    return import("data:text/javascript;base64," + Buffer.from(code).toString("base64"))
  }
}
const { formatDiffLines, formatFriendlyLines, formatScopePlain, formatModelDenial, formatModelUnknown, decision, shortDigest, narrowingOptions } = await loadFormatter()

const display = (network, values) => ({
  op: "example/query", verb: "Query",
  fields: [
    { field: "address", primitive: "cidr", display: [network] },
    { field: "numbers", primitive: "int_set", display: values },
  ],
})
const grant = (g) => ({
  tool: { upstream: "example", tool: "query" },
  constraints: Object.fromEntries(g.fields.map((f) => [f.field, { primitive: f.primitive, values: f.display }])),
})
const a = display("192.0.2.0/24", ["1", "2"])
const b = display("198.51.100.10/32", ["3", "4"])
const changes = ["expiry", "delegation depth", "role", "context"].map(field => ({ field, before: "old", after: "new" }))
const proposal = {
  proposal_id: "prop_only_for_operator", digest: "sha256:" + "a".repeat(64),
  diff: { mode: "diff", current: [a], add: [b], changes },
  proposed_scope: { version: 2, grants: [grant(a), grant(b)], max_delegation_depth: 2, not_after: "2030-01-01T00:00:00Z" },
  base_scope: { grants: [grant(a)] },
}

test("typed difference includes only newly granted fields and one line per scalar", () => {
  assert.deepEqual(formatDiffLines(proposal.diff), [
    "+ Query (example/query)", '  address [cidr] ["198.51.100.10/32"]', '  numbers [int_set] ["3","4"]',
    "expiry old → new", "delegation depth old → new", "role old → new", "context old → new",
  ])
  assert.equal(formatScopePlain([a,b]), "Query (example/query) address 192.0.2.0/24 numbers 1, 2 | Query (example/query) address 198.51.100.10/32 numbers 3, 4")
  const denied = JSON.parse(formatModelDenial({ tool: "query", reason: "declined", allowed: [a, b] }))
  assert.deepEqual(denied.allowed, [a,b])
})

test("narrowing preserves the base, needs a second decision and echoes the displayed digest in full", () => {
  const options = narrowingOptions(proposal, 0)
  const edit = options.find((o) => o.label.includes('"3"')).apply()
  assert.deepEqual(edit.grants[0], grant(a))
  assert.deepEqual(edit.grants[1].constraints.numbers.values, ["4"])
  assert.deepEqual(proposal.proposed_scope.grants[1], grant(b))
  assert.equal(options.filter((o) => o.label.startsWith("Remove ")).length, 3)
  assert.throws(() => decision(proposal, true, edit))
  assert.deepEqual(decision(proposal, false, edit), {
    proposal_id: proposal.proposal_id, digest: proposal.digest, approve: false, edited_scope: edit,
  })
  const next = { ...proposal, digest: "sha256:" + "b".repeat(64), proposed_scope: edit }
  assert.equal(shortDigest(next.digest), "sha256:bbbbbbbbbbbb")
  for (const approve of [true, false]) assert.deepEqual(decision(next, approve), {
    proposal_id: next.proposal_id, digest: next.digest, approve,
  })
  assert.throws(() => decision({ ...next, digest: "" }, true))
})

test("full mode shows every byte of the proposal and disables partial edits", () => {
  const full = JSON.stringify(proposal.proposed_scope)
  const p = { ...proposal, diff: { mode: "full", full } }
  assert.deepEqual(formatDiffLines(p.diff), [full])
  assert.deepEqual(narrowingOptions(p), [])
  assert.throws(() => decision(p, false, p.proposed_scope))
  assert.equal(decision(p, true).digest, proposal.digest)
  assert.throws(() => formatDiffLines({ mode: "full" }))
})

test("unknown primitives block approval in diff and full mode, including hidden clauses", () => {
  for (const where of ["current","add","proposed","full"]) {
    const p = structuredClone(proposal)
    if (where === "current" || where === "add") p.diff[where][0].fields[0].primitive = "future"
    else {
      p.proposed_scope.grants[0].constraints.address.primitive = "future"
      if (where === "full") p.diff = {mode: "full", full: JSON.stringify(p.proposed_scope)}
    }
    assert.throws(() => decision(p, true), /primitive/)
    assert.equal(decision(p, false).approve, false)
  }
})

test("exact requires a matching full scope and retains all bytes", () => {
  const p = structuredClone(proposal)
  p.proposed_scope.grants[1].constraints.address = { primitive: "exact", values: ["  ü\n\tend "] }
  assert.throws(() => decision(p, true))
  p.diff = { mode: "full", full: JSON.stringify(proposal.proposed_scope) }
  assert.throws(() => decision(p, true))
  p.diff.full = JSON.stringify(p.proposed_scope)
  assert.equal(decision(p, true).digest, p.digest)
  assert.deepEqual(formatDiffLines(p.diff), [p.diff.full])
})

test("summaries distinguish identical verbs from two upstreams", () => {
  const text = formatScopePlain([a, {...a, op:"other/query"}])
  assert.match(text, /example\/query/)
  assert.match(text, /other\/query/)
})

test("abs_path_prefix grants render on approval cards and unknown primitives still throw", () => {
  const p = {
    proposal_id: "prop_abs_path_prefix", digest: "sha256:" + "c".repeat(64),
    diff: {
      mode: "diff",
      current: [],
      add: [{
        op: "fs/read_text_file", verb: "Read file",
        fields: [{ field: "path", primitive: "abs_path_prefix", display: ["/tmp/lab/evidence"] }],
      }],
      changes: [],
    },
    proposed_scope: {
      version: 2,
      grants: [{
        tool: { upstream: "fs", tool: "read_text_file" },
        constraints: { path: { primitive: "abs_path_prefix", values: ["/tmp/lab/evidence"] } },
      }],
      not_after: "2030-01-01T00:00:00Z",
    },
  }
  const lines = formatDiffLines(p.diff)
  assert.match(lines.join("\n"), /path \[abs_path_prefix\] \["\/tmp\/lab\/evidence"\]/)
  assert.equal(decision(p, true).digest, p.digest)

  const bad = structuredClone(p)
  bad.diff.add[0].fields[0].primitive = "bogus"
  assert.throws(() => formatDiffLines(bad.diff), /Unsupported approval primitive/)
  const badScope = structuredClone(p)
  badScope.proposed_scope.grants[0].constraints.path.primitive = "bogus"
  assert.throws(() => decision(badScope, true), /Unsupported approval primitive/)
})

test("URL prefixes render as plain Site values and can be approved", () => {
  const values = ["http://127.0.0.1:18200/", "https://docs.lab.invalid/api/"]
  const fetch = {
    op: "web/fetch", verb: "Fetch",
    fields: [{ field: "url", primitive: "url_prefix", display: values }],
  }
  const p = {
    ...proposal,
    diff: { mode: "diff", current: [], add: [fetch], changes: [] },
    proposed_scope: { ...proposal.proposed_scope, grants: [grant(fetch)] },
  }
  const lines = formatFriendlyLines(p.diff)
  for (const value of values) {
    assert.ok(lines.some(line => line.includes("Site") && line.includes(value)), lines.join("\n"))
  }
  assert.equal(decision(p, true).digest, p.digest)
})

test("port lists render as plain Ports values and can be approved", () => {
  const scan = {
    op: "kali/nmap_scan", verb: "Scan",
    fields: [{ field: "ports", primitive: "port_list", display: ["18200, 18202"] }],
  }
  const p = {
    ...proposal,
    diff: { mode: "diff", current: [], add: [scan], changes: [] },
    proposed_scope: { ...proposal.proposed_scope, grants: [grant(scan)] },
  }
  assert.ok(formatFriendlyLines(p.diff).includes("    Ports: 18200, 18202"))
  assert.equal(decision(p, true).digest, p.digest)
})

test("friendly mission card shows folders, hides technical scalars and keeps full mode raw", () => {
  const expiry = new Date(Date.now() + 15 * 60000).toISOString()
  const diff = {
    mode: "diff",
    current: [],
    add: [{
      op: "fs/list_directory", verb: "List directory",
      fields: [{ field: "path", primitive: "abs_path_prefix", display: ["/home/u/lab/evidence"] }],
    }],
    changes: [
      { field: "audience", before: "", after: "scopelock-lab-gateway" },
      { field: "expiry", before: "", after: expiry },
      { field: "delegation depth", before: "", after: "1" },
      { field: "role", before: "", after: "unrestricted" },
      { field: "context", before: "", after: '"ctx_abc"' },
    ],
  }
  const lines = formatFriendlyLines(diff, "/home/u")
  assert.equal(lines[0], "The agent is asking permission to:")
  assert.equal(lines[1], "• List directory  (fs/list_directory)")
  assert.equal(lines[2], "    Folder: ~/lab/evidence")
  const text = lines.join("\n")
  assert.match(text, /^Mission ends: \d\d:\d\d \(in [^)]+\)$/m)
  for (const hidden of ["audience", "delegation depth", "role", "context", "scopelock-lab-gateway", "ctx_abc"]) {
    assert.equal(text.includes(hidden), false, "friendly card leaked " + hidden)
  }
  const bad = structuredClone(diff)
  bad.add[0].fields[0].primitive = "bogus"
  assert.throws(() => formatFriendlyLines(bad, "/home/u"), /Unsupported approval primitive/)
  const full = { mode: "full", full: JSON.stringify(proposal.proposed_scope) }
  assert.deepEqual(formatFriendlyLines(full, "/home/u"), formatDiffLines(full))
})

test("friendly mission card shows expiry extension as old → new and expand wording", () => {
  const before = new Date(Date.now() + 5 * 60000).toISOString()
  const after = new Date(Date.now() + 65 * 60000).toISOString()
  const hhmm = (iso) => {
    const d = new Date(iso)
    return String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0")
  }
  const diff = {
    mode: "diff",
    current: [{
      op: "fs/list_directory", verb: "List directory",
      fields: [{ field: "path", primitive: "abs_path_prefix", display: ["/home/u/lab"] }],
    }],
    add: [{
      op: "fs/write_file", verb: "Write file",
      fields: [{ field: "path", primitive: "abs_path_prefix", display: ["/home/u/lab/new.txt"] }],
    }],
    changes: [{ field: "expiry", before, after }],
  }
  const text = formatFriendlyLines(diff, "/home/u").join("\n")
  assert.match(text, /^The agent is asking for more access:$/m)
  assert.match(text, /^• Write file  \(fs\/write_file\)$/m)
  assert.match(text, /^    Folder: ~\/lab\/new\.txt$/m)
  assert.match(text, new RegExp(`^Mission ends: ${hhmm(before)} → ${hhmm(after)} \\(in [^)]+\\)$`, "m"))
})

test("friendly mission card shows real scope modifications but hides new-mission baseline", () => {
  const diff = {
    mode: "diff", current: [], add: [],
    changes: [
      { field: "audience", before: "", after: "scopelock-lab-gateway" },
      { field: "expiry", before: "2026-12-20T07:00:00Z", after: "2026-12-20T07:15:00Z" },
      { field: "delegation depth", before: "1", after: "2" },
      { field: "role", before: '"worker"', after: '"orchestrator"' },
      { field: "context", before: '"/home/u/old"', after: '"/home/u/new"' },
    ],
  }
  const text = formatFriendlyLines(diff, "/home/u").join("\n")
  assert.match(text, /^Changes delegation depth: 1 → 2$/m)
  assert.match(text, /^Changes role: "worker" → "orchestrator"$/m)
  assert.equal(text.split("\n").includes('Changes context: "~/old" → "~/new"'), true, text)
  assert.equal(text.includes("scopelock-lab-gateway"), false)
  assert.equal(text.includes("audience"), false)
})

test("full review accepts Go canonical key order but rejects altered values and grant order", () => {
  const p = structuredClone(proposal)
  p.proposed_scope.grants[1].constraints.address = { primitive: "exact", values: ["one  two\n"] }
  const canonical = (scope) => JSON.stringify(scope, (_, value) =>
    value && typeof value === "object" && !Array.isArray(value)
      ? Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b)))
      : value)
  p.diff = { mode: "full", full: canonical(p.proposed_scope) }
  assert.equal(decision(p, true).digest, p.digest)
  p.proposed_scope.grants.reverse()
  assert.throws(() => decision(p, true), /match/)
  p.proposed_scope.grants.reverse()
  p.proposed_scope.grants[1].constraints.address.values[0] = "one two\n"
  assert.throws(() => decision(p, true), /match/)
})

test("unknown-outcome message states UNKNOWN, may have executed, and no blind retry", () => {
  const msg = formatModelUnknown({
    tool: "create_issue",
    reason: "internal_error",
    message: "Internal error after dispatch; execution outcome unknown, do not blindly retry.",
    extraSecrets: ["adapter-secret-value"],
  })
  const payload = JSON.parse(msg)
  assert.equal(payload.scopelock, "unknown")
  assert.equal(payload.tool, "create_issue")
  assert.equal(payload.reason, "internal_error")
  assert.match(payload.status, /UNKNOWN/)
  assert.match(payload.status, /MAY have executed/)
  assert.match(payload.status, /Do not blindly retry/)
  assert.doesNotMatch(msg, /failing closed/i)
  assert.match(payload.detail, /do not blindly retry/i)
  const fallback = JSON.parse(formatModelUnknown({ tool: "t", reason: "surprise" }))
  assert.equal(fallback.reason, "execution_unknown")
  assert.match(fallback.status, /MAY have executed/)
})
