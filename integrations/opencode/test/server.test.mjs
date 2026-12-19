import test from "node:test"
import assert from "node:assert/strict"
import { createServer } from "node:http"
import { createRequire, registerHooks } from "node:module"
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { fileURLToPath, pathToFileURL } from "node:url"

const SRC_DIR = fileURLToPath(new URL("../src/", import.meta.url))
const ADAPTER_SECRET = "adapter-secret-for-test-only"
const SESSION_TOKEN = "session-token-abcdefghijklmnopqrstuvwxyz0123456789"

// Loads the actual server plugin with a stub for the OpenCode runtime package.
// Uses Node's native TypeScript support when available, otherwise transpiles
// the TypeScript sources with Babel (some distribution builds omit it).
async function loadServerPlugin() {
  const outDir = mkdtempSync(join(tmpdir(), "scopelock-plugin-server-"))
  writeFileSync(join(outDir, "opencode-plugin.mjs"), "export const Plugin = { define: (d) => d }\n")
  const stubUrl = pathToFileURL(join(outDir, "opencode-plugin.mjs")).href
  registerHooks({
    resolve(specifier, context, nextResolve) {
      if (specifier === "@opencode/plugin") return { url: stubUrl, shortCircuit: true }
      return nextResolve(specifier, context)
    },
  })
  try {
    const mod = await import(pathToFileURL(join(SRC_DIR, "server.ts")).href)
    return { mod, cleanup: () => rmSync(outDir, { recursive: true, force: true }) }
  } catch (err) {
    if (err.code !== "ERR_NO_TYPESCRIPT") throw err
  }

  const require = createRequire(import.meta.url)
  const babel = require("@babel/core")
  const tsPlugin = require("@babel/plugin-transform-typescript")
  const files = [
    ["config.ts", "config.mjs"],
    ["format.ts", "format.mjs"],
    ["guard.ts", "guard.mjs"],
    ["types.ts", "types.mjs"],
    ["server.ts", "server.mjs"],
  ]
  const rewrites = new Map([
    ['"./config.ts"', '"./config.mjs"'],
    ["'./config.ts'", "'./config.mjs'"],
    ['"./format.ts"', '"./format.mjs"'],
    ["'./format.ts'", "'./format.mjs'"],
    ['"./guard.ts"', '"./guard.mjs"'],
    ["'./guard.ts'", "'./guard.mjs'"],
    ['"./types.ts"', '"./types.mjs"'],
    ["'./types.ts'", "'./types.mjs'"],
    ['"@opencode/plugin"', '"./opencode-plugin.mjs"'],
    ["'@opencode/plugin'", "'./opencode-plugin.mjs'"],
  ])
  for (const [src, dst] of files) {
    let code = babel.transformFileSync(join(SRC_DIR, src), { plugins: [tsPlugin] }).code
    for (const [from, to] of rewrites) code = code.replaceAll(from, to)
    writeFileSync(join(outDir, dst), code)
  }
  const mod = await import(pathToFileURL(join(outDir, "server.mjs")).href)
  return { mod, cleanup: () => rmSync(outDir, { recursive: true, force: true }) }
}

function startFakeAdapter(callResponse) {
  const calls = { call: 0, closed: 0 }
  const server = createServer(async (req, res) => {
    const chunks = []
    for await (const chunk of req) chunks.push(chunk)
    const send = (status, body) => {
      res.writeHead(status, { "content-type": "application/json" })
      res.end(JSON.stringify(body))
    }
    if (req.url === "/healthz") return send(200, { ok: true })
    if (req.url === "/adapter/v1/tools") {
      return send(200, [
        {
          name: "create_issue",
          description: "Create an issue",
          inputSchema: { type: "object", properties: { title: { type: "string" } } },
        },
      ])
    }
    if (req.url === "/adapter/v1/sessions") {
      return send(200, {
        session_id: "sess_test_1",
        session_token: SESSION_TOKEN,
        context_id: "ctx_test_1",
        role: "orchestrator",
      })
    }
    if (req.url === "/adapter/v1/sessions/close") {
      calls.closed++
      return send(200, { ok: true })
    }
    if (req.url === "/adapter/v1/call") {
      calls.call++
      return send(200, typeof callResponse === "function" ? callResponse() : callResponse)
    }
    send(404, { error: "not found" })
  })
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address()
      resolve({ server, calls, url: `http://127.0.0.1:${addr.port}` })
    })
  })
}

async function setupPlugin(t, callResponse) {
  const { mod, cleanup } = await loadServerPlugin()
  const home = mkdtempSync(join(tmpdir(), "scopelock-home-"))
  const auditLog = join(home, "plugin-audit.log")
  writeFileSync(join(home, "adapter.secret"), ADAPTER_SECRET + "\n", { mode: 0o600 })
  const adapter = await startFakeAdapter(callResponse)

  const storage = new Map()
  let registered
  const noopHook = { dispose: async () => {} }
  const ctx = {
    options: {
      home,
      adapterUrl: adapter.url,
      autostart: false,
      nativeApprovals: true,
      auditLog,
      maxWaitSeconds: 60,
    },
    storage: {
      async get(key) {
        return storage.get(key)
      },
      async set(key, value) {
        storage.set(key, value)
      },
      async remove(key) {
        storage.delete(key)
      },
    },
    session: {
      async get() {
        return { data: { title: "Main Agent" } }
      },
      async hook() {
        return noopHook
      },
    },
    event: {
      async *subscribe({ signal }) {
        await new Promise((resolve) => {
          if (signal?.aborted) return resolve()
          signal?.addEventListener("abort", resolve, { once: true })
        })
      },
    },
    permission: {
      async hook() {
        return noopHook
      },
    },
    tool: {
      async transform(fn) {
        await fn({
          namespace() {},
          add(def) {
            registered = def
          },
        })
        return noopHook
      },
      async hook() {
        return noopHook
      },
    },
  }

  const dispose = await mod.default.setup(ctx)
  t.after(async () => {
    await dispose()
    await new Promise((resolve) => adapter.server.close(resolve))
    cleanup()
    rmSync(home, { recursive: true, force: true })
  })
  return { registered, adapter, auditLog, storage }
}

test("adapter status unknown throws an UNKNOWN-outcome error and never says failing closed", async (t) => {
  const unknownResponse = {
    status: "unknown",
    reason: "internal_error",
    execution_outcome: "unknown",
    backend_attempted: true,
    backend_executed: true,
    request_id: "req_unknown_1",
    message:
      "Internal error after dispatch; execution outcome unknown, do not blindly retry.",
  }
  const { registered, adapter, auditLog } = await setupPlugin(t, unknownResponse)
  assert.ok(registered, "expected protected tool to be registered")

  let thrown
  try {
    await registered.execute({ title: "duplicate" }, { sessionID: "host-session-1" })
  } catch (err) {
    thrown = err
  }
  assert.ok(thrown, "expected unknown status to throw")
  const message = String(thrown.message)
  assert.match(message, /UNKNOWN/)
  assert.match(message, /MAY have executed/)
  assert.match(message, /Do not blindly retry/)
  assert.match(message, /check the current state/i)
  assert.doesNotMatch(message, /failing closed/i)
  assert.ok(!message.includes(ADAPTER_SECRET), "adapter secret leaked to model")
  assert.ok(!message.includes(SESSION_TOKEN), "session token leaked to model")

  const payload = JSON.parse(message)
  assert.equal(payload.scopelock, "unknown")
  assert.equal(payload.tool, "create_issue")
  assert.equal(payload.reason, "internal_error")
  assert.equal(adapter.calls.call, 1)

  const lines = readFileSync(auditLog, "utf-8").trim().split("\n").map((l) => JSON.parse(l))
  const event = lines.find((l) => l.kind === "tool_outcome_unknown")
  assert.ok(event, "expected tool_outcome_unknown audit event")
  assert.equal(event.execution_outcome, "unknown")
  assert.equal(event.tool, "create_issue")
})

test("adapter status unknown with audit_unavailable reason still reports UNKNOWN outcome", async (t) => {
  const { registered } = await setupPlugin(t, {
    status: "unknown",
    reason: "audit_unavailable",
    execution_outcome: "unknown",
    backend_attempted: true,
    backend_executed: true,
    request_id: "req_unknown_2",
  })
  await assert.rejects(
    () => registered.execute({ title: "x" }, { sessionID: "host-session-2" }),
    (err) => {
      const payload = JSON.parse(String(err.message))
      assert.equal(payload.scopelock, "unknown")
      assert.equal(payload.reason, "audit_unavailable")
      assert.match(payload.status, /MAY have executed/)
      assert.doesNotMatch(String(err.message), /failing closed/i)
      return true
    },
  )
})