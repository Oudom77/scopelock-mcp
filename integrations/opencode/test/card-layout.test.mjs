import test from "node:test"
import assert from "node:assert/strict"
import { createRequire } from "node:module"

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

const { formatMissionCardLines, parseVerbNotes, wrapText } = await loadFormatter()

test("collects never-sent arguments in their original order", () => {
  assert.deepEqual(parseVerbNotes("Read files [recursive: never sent; flags: never sent]"), {
    title: "Read files", neverSent: ["recursive", "flags"], notRestricted: [],
  })
})

test("preserves passthrough bounds, including delimiters inside quoted enum values", () => {
  const bounds = 'string max_len=200 enum=["one; two", "[label] (test)", "say \\"hi\\""]'
  const verb = `List files [preview] [prefix: not restricted by ScopeLock (bounded: ${bounds}); limit: not restricted by ScopeLock (bounded: int 1..20); flags: never sent]`
  assert.deepEqual(parseVerbNotes(verb), {
    title: "List files [preview]",
    neverSent: ["flags"],
    notRestricted: [{ name: "prefix", bounds }, { name: "limit", bounds: "int 1..20" }],
  })
})

test("keeps the entire verb when the note suffix is absent or malformed", () => {
  for (const verb of [
    "Read files",
    "Read files [preview]",
    "Read files [flags: never sent; limit: unexpected]",
    "Read files [flags: never sent; limit: not restricted by ScopeLock (bounded: )]",
    'Read files [limit: not restricted by ScopeLock (bounded: string enum=["one])]',
    "Read files [flags: unknown [limit: never sent]",
    "Read files [flags: never sent",
    "Read files [flags: never sent] trailing text",
  ]) {
    assert.deepEqual(parseVerbNotes(verb), { title: verb, neverSent: [], notRestricted: [] })
  }
})

test("wraps complete words and preserves the value column on continuation lines", () => {
  assert.deepEqual(wrapText("alpha beta gamma delta", 16, "Site  ", "      "), [
    "Site  alpha beta",
    "      gamma",
    "      delta",
  ])
  assert.deepEqual(wrapText("alpha  beta gamma", 11), ["alpha  beta", "gamma"])
  assert.deepEqual(wrapText("first\n\nsecond", 16), ["first", "", "second"])
})

test("breaks a long path after slashes and hard-wraps an indivisible token", () => {
  assert.deepEqual(wrapText("~/projects/sample/data.txt", 18, "    Path  ", "          "), [
    "    Path  ~/",
    "          projects",
    "          /sample/",
    "          data.txt",
  ])
  assert.deepEqual(wrapText("/one/two/three.txt", 14, "Path  ", "      "), [
    "Path  /one/",
    "      two/",
    "      three.tx",
    "      t",
  ])
  assert.deepEqual(wrapText("abcdefghij", 4), ["abcd", "efgh", "ij"])
})

test("keeps passthrough disclosures visible and warning-colored through wrapping", () => {
  const now = new Date(2030, 0, 1, 17, 42, 13).getTime()
  const lines = formatMissionCardLines({
    mode: "diff",
    current: [],
    add: [{
      op: "fs/list_directory",
      verb: 'List files [prefix: not restricted by ScopeLock (bounded: string max_len=200); flags: never sent]',
      fields: [{ field: "path", primitive: "abs_path_prefix", display: ["/home/u/project"] }],
    }],
    changes: [{ field: "expiry", before: "", after: new Date(now + 587_000).toISOString() }],
  }, 46, "/home/u", now)
  assert.deepEqual(lines, [
    { text: "The agent is asking permission to:" },
    { text: "" },
    { text: "• List files", op: "fs/list_directory" },
    { text: "    Folder          ~/project", tone: undefined },
    { text: "    Never sent      flags", tone: "muted" },
    { text: "    Not restricted  prefix (bounded: string", tone: "warning" },
    { text: "                    max_len=200)", tone: "warning" },
    { text: "" },
    { text: "Mission ends  17:52 (in 9m 47s)" },
  ])
})
