import test from "node:test"
import assert from "node:assert/strict"
import { createRequire } from "node:module"
import { mkdtempSync, rmSync, writeFileSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"

// Some distribution builds omit Node's bundled TypeScript support.
async function loadGuard() {
  try {
    return await import("../src/guard.ts")
  } catch (err) {
    if (err.code !== "ERR_NO_TYPESCRIPT") throw err
    const require = createRequire(import.meta.url)
    const babel = require("@babel/core")
    const tsPlugin = require("@babel/plugin-transform-typescript")
    const transform = (file) =>
      babel.transformFileSync(file, { plugins: [tsPlugin] }).code
    const cfgCode = transform("src/config.ts").replaceAll(
      "import.meta.url",
      JSON.stringify(new URL("../src/config.ts", import.meta.url).href),
    )
    const cfgUrl =
      "data:text/javascript;base64," +
      Buffer.from(cfgCode).toString("base64")
    const guardCode = transform("src/guard.ts").replace(
      /from\s+["']\.\/config\.ts["']/g,
      `from ${JSON.stringify(cfgUrl)}`,
    )
    return import(
      "data:text/javascript;base64," +
        Buffer.from(guardCode).toString("base64")
    )
  }
}

const { checkBuiltinToolGuard } = await loadGuard()

const baseCfg = {
  home: "/tmp/scopelock-home",
  adapterUrl: "http://127.0.0.1:8090",
  approvalUrl: "http://127.0.0.1:8095",
  adapterPort: 8090,
  approvalPort: 8095,
  autostart: false,
  nativeApprovals: true,
  startCommand: [],
  auditLogPath: "",
  maxWaitMs: 60000,
  urlError: null,
}

test("blocks every secret file name written by the launcher and admin", () => {
  const secretFiles = [
    "adapter.secret",
    "host-ui.secret",
    "approval.secret",
    "gateway-approval.secret",
    "gateway.secret",
    "backend.secret",
    "orch.secret",
    "worker.secret",
    "github.secret",
    "issuer.key",
    "scopelock.secret",
  ]
  for (const fname of secretFiles) {
    const res = checkBuiltinToolGuard("read", { filePath: `secrets/${fname}` }, baseCfg)
    assert.equal(res.blocked, true, `expected ${fname} to be blocked`)
    const bashRes = checkBuiltinToolGuard("bash", { command: `cat ${fname}` }, baseCfg)
    assert.equal(bashRes.blocked, true, `expected bash cat ${fname} to be blocked`)
  }
})

test("blocks workspace secrets/ globs and registry-admin references", () => {
  for (const cmd of [
    "cat secrets/*.secret",
    "ls secrets/registry-admin",
    "cat ./secrets/registry-admin/issuer.key",
    "find . -name '*.secret'",
  ]) {
    const res = checkBuiltinToolGuard("bash", { command: cmd }, baseCfg)
    assert.equal(res.blocked, true, `expected ${cmd} to be blocked`)
  }
})

test("blocks default and configured backend and control ports", () => {
  for (const cmd of [
    "curl http://127.0.0.1:9000/mcp",
    "curl http://127.0.0.1:9001/status",
    "nc 127.0.0.1 9000",
    "python3 -c 'import urllib.request; urllib.request.urlopen(\"http://localhost:9001/status\")'",
  ]) {
    const res = checkBuiltinToolGuard("bash", { command: cmd }, baseCfg)
    assert.equal(res.blocked, true, `expected ${cmd} to be blocked`)
    assert.equal(res.category, "control_port")
  }

  // Configured ports read from workspace .env
  const dir = mkdtempSync(join(tmpdir(), "scopelock-guard-test-"))
  try {
    writeFileSync(
      join(dir, ".env"),
      "SCOPELOCK_BACKEND_PORT=19420\nSCOPELOCK_MOCK_CONTROL_PORT=19421\n",
      "utf-8",
    )
    const envCfg = { ...baseCfg, workspaceRoot: dir }
    const rBackend = checkBuiltinToolGuard("bash", { command: "curl http://127.0.0.1:19420/mcp" }, envCfg)
    assert.equal(rBackend.blocked, true)
    assert.equal(rBackend.category, "control_port")
    const rControl = checkBuiltinToolGuard("bash", { command: "curl http://127.0.0.1:19421/status" }, envCfg)
    assert.equal(rControl.blocked, true)
    assert.equal(rControl.category, "control_port")
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test("allows benign built-in commands and scopelock_* tools", () => {
  assert.equal(checkBuiltinToolGuard("bash", { command: "ls -la src" }, baseCfg).blocked, false)
  assert.equal(checkBuiltinToolGuard("bash", { command: "echo 9000 > note.txt" }, baseCfg).blocked, false)
  assert.equal(checkBuiltinToolGuard("scopelock_scan_tcp", { target: "192.168.56.110", ports: [80] }, baseCfg).blocked, false)
})
