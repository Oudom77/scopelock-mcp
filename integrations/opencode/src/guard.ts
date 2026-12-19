import { readFileSync } from "node:fs"
import { join } from "node:path"
import { resolveHomeRealpath } from "./config.ts"
import type { ScopeLockPluginConfig } from "./types.ts"

const SECRET_FILENAMES = [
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

const SENSITIVE_PATHS = [
  "/adapter/v1/",
  "/operator/decide",
  "/operator/revoke",
  "/operator/proposals",
  "/operator/mission",
  "/api/v1/proposals",
]

const BUILTIN_TOOLS = new Set([
  "shell",
  "bash",
  "read",
  "edit",
  "write",
  "patch",
  "apply_patch",
  "grep",
  "glob",
  "ls",
  "list",
  "find",
  "view",
  "webfetch",
  "web_fetch",
  "fetch",
])

// Glob/wildcard patterns that could reach ScopeLock secrets under ~/.config or workspace secrets/
const SECRET_GLOB_PATTERNS = [
  /\.config\/[^\s"'`]*sco[^\s"'`]*[\*\?\[]/i,
  /\.config\/s[\*\?\[]/i,
  /\.config\/[^/\s"'`]*[\*\?\[]+[^/\s"'`]*\/[^\s"'`]*(?:secret|\.sec)/i,
  /\.config\/[^\s"'`]*\/(?:adapter|host-ui|approval|gateway|scopelock)\.s[\*\?\[]/i,
  /\.config\/[^\s"'`]*\*[^\s"'`]*secret/i,
  /\.config\/[^\s"'`]*\*\.sec/i,
  /scopelock\/[^\s"'`]*[\*\?\[]/i,
  /(?:^|[\s/"'`])\*\.secret(?:\b|$|[\s"'`])/i,
  /(?:^|[\s"'`=:/])secrets\/(?:[^\s"'`]*\.(?:secret|key)|registry-admin(?:\/|$|\b)|[\*\?\[])/i,
  /(?:^|[\s"'`=:/])secrets\/(?:adapter|host-ui|approval|gateway-approval|gateway|backend|orch|worker|github|scopelock)\b/i,
  /\*adapter\*secret/i,
  /\*host-ui\*secret/i,
  /\*approval\*secret/i,
  /\*gateway-approval\*secret/i,
  /\*backend\*secret/i,
  /\*orch\*secret/i,
  /\*worker\*secret/i,
  /\*github\*secret/i,
  /\*issuer\*key/i,
  /\*registry-admin\*key/i,
]

const PORT_ENV_KEYS = [
  "SCOPELOCK_BACKEND_PORT",
  "SCOPELOCK_MOCK_CONTROL_PORT",
  "SCOPELOCK_GATEWAY_PORT",
  "SCOPELOCK_APPROVAL_PORT",
] as const

function parsePortNumber(raw: unknown): number | null {
  if (typeof raw === "number") {
    return Number.isInteger(raw) && raw >= 1 && raw <= 65535 ? raw : null
  }
  if (typeof raw === "string") {
    const trimmed = raw.trim().replace(/^["']|["']$/g, "")
    if (!/^\d{1,5}$/.test(trimmed)) return null
    const n = Number.parseInt(trimmed, 10)
    return n >= 1 && n <= 65535 ? n : null
  }
  return null
}

function readConfiguredServicePorts(cfg: ScopeLockPluginConfig): number[] {
  const out = new Set<number>([
    cfg.adapterPort,
    cfg.approvalPort,
    8090,
    8095,
    18090,
    18095,
    9000,
    9001,
  ])
  const extra = cfg as ScopeLockPluginConfig & {
    backendPort?: number
    controlPort?: number
    workspaceRoot?: string
  }
  for (const cand of [extra.backendPort, extra.controlPort]) {
    const p = parsePortNumber(cand)
    if (p !== null) out.add(p)
  }
  for (const key of PORT_ENV_KEYS) {
    const p = parsePortNumber(process.env[key])
    if (p !== null) out.add(p)
  }
  const envDir = typeof extra.workspaceRoot === "string" && extra.workspaceRoot.trim()
    ? extra.workspaceRoot.trim()
    : process.cwd()
  try {
    const raw = readFileSync(join(envDir, ".env"), "utf-8")
    for (const line of raw.split(/\r?\n/)) {
      const noComment = line.split("#", 1)[0]
      const eq = noComment.indexOf("=")
      if (eq <= 0) continue
      const key = noComment.slice(0, eq).trim()
      if (!(PORT_ENV_KEYS as readonly string[]).includes(key)) continue
      const p = parsePortNumber(noComment.slice(eq + 1))
      if (p !== null) out.add(p)
    }
  } catch {
    // Missing or unreadable .env is ignored; defaults and process.env still apply.
  }
  return Array.from(out)
}

function collectStrings(value: unknown, out: string[], depth = 0): void {
  if (depth > 8 || value === null || value === undefined) return
  if (typeof value === "string") {
    if (value) out.push(value)
    return
  }
  if (Array.isArray(value)) {
    for (const item of value) collectStrings(item, out, depth + 1)
    return
  }
  if (typeof value === "object") {
    for (const v of Object.values(value as Record<string, unknown>)) {
      collectStrings(v, out, depth + 1)
    }
  }
}

export interface GuardResult {
  blocked: boolean
  category?: "secrets_dir" | "secret_file" | "control_port" | "control_api"
  detail?: string
}

/**
 * Best-effort defense-in-depth guard for Threat Model A (not a security boundary).
 * Blocks built-in tool calls whose arguments reference the ScopeLock secrets
 * directory (including common glob forms), secret filenames, or ScopeLock local
 * service ports / control APIs.
 */
export function checkBuiltinToolGuard(
  toolName: string,
  input: unknown,
  cfg: ScopeLockPluginConfig,
): GuardResult {
  const normalizedTool = (toolName || "").toLowerCase()
  if (normalizedTool.startsWith("scopelock_")) {
    return { blocked: false }
  }
  if (!BUILTIN_TOOLS.has(normalizedTool)) {
    return { blocked: false }
  }

  const strings: string[] = []
  collectStrings(input, strings)
  if (strings.length === 0) return { blocked: false }

  const joined = strings.join("\n")
  const joinedLower = joined.toLowerCase()

  // 1. Check secrets directory references
  const homeNormalized = cfg.home.replace(/\/+$/, "")
  const homeReal = resolveHomeRealpath(cfg.home).replace(/\/+$/, "")
  const dirNeedles = Array.from(
    new Set([
      homeNormalized.toLowerCase(),
      homeReal.toLowerCase(),
      ".config/scopelock",
      "scopelock_home",
    ]),
  ).filter(Boolean)

  for (const needle of dirNeedles) {
    if (joinedLower.includes(needle)) {
      return {
        blocked: true,
        category: "secrets_dir",
        detail: "References to the ScopeLock secrets directory are blocked.",
      }
    }
  }

  // 1b. Check glob/wildcard patterns targeting ScopeLock secrets under .config
  for (const pat of SECRET_GLOB_PATTERNS) {
    if (pat.test(joined)) {
      return {
        blocked: true,
        category: "secrets_dir",
        detail: "Glob patterns targeting ScopeLock secrets are blocked.",
      }
    }
  }

  // 2. Check known ScopeLock secret filenames
  for (const fname of SECRET_FILENAMES) {
    if (joinedLower.includes(fname)) {
      return {
        blocked: true,
        category: "secret_file",
        detail: "Access to ScopeLock secret files is blocked.",
      }
    }
  }

  // 3. Check ScopeLock control API paths
  for (const apiPath of SENSITIVE_PATHS) {
    if (joinedLower.includes(apiPath)) {
      return {
        blocked: true,
        category: "control_api",
        detail: "Direct calls to ScopeLock control endpoints are blocked.",
      }
    }
  }

  // 4. Check ScopeLock service ports (configured gateway/approval/backend/control + defaults)
  const ports = readConfiguredServicePorts(cfg)
  const hasNetTool =
    /\/dev\/(?:tcp|udp)\b|\b(?:socket|nc|ncat|netcat|socat|telnet|curl|wget|python3?|perl|ruby|node|bun|urllib|http\.client|requests)\b/i.test(
      joined,
    )
  const hasShellNetTool = /\/dev\/(?:tcp|udp)\b|\b(?:curl|wget|nc|ncat|netcat|socat|telnet)\b/i.test(joined)

  // Block shell arithmetic obfuscation (e.g. `curl 127.0.0.1:$((8000+90))`) next to net tools
  if (hasShellNetTool && /\$\(\([^)]+\)\)/.test(joined)) {
    return {
      blocked: true,
      category: "control_port",
      detail: "Arithmetic port expressions with network tools are blocked.",
    }
  }

  // Don't flag a harmless `echo`/`printf` writing text to a file when no network tool or command chaining is used
  const isSimpleEchoToFile =
    !hasNetTool &&
    /^\s*(?:echo|printf)\b[^|;&`$]*>{1,2}\s*\S+\s*$/i.test(joined.trim())

  if (!isSimpleEchoToFile) {
    for (const port of ports) {
      // Match :PORT (URL/host:port), /dev/tcp/.../PORT, localhost PORT, 127.0.0.1 PORT, -p PORT, --port PORT
      const explicitRe = new RegExp(
        `(?::|\\/dev\\/(?:tcp|udp)\\/[^\\s/]+\\/|localhost\\s+|127\\.0\\.0\\.1\\s+|\\[::1\\]:?|-p\\s+|--port[=\\s]+)${port}(?:\\b|[^0-9])`,
        "i",
      )
      if (explicitRe.test(joined)) {
        return {
          blocked: true,
          category: "control_port",
          detail: "Direct network access to ScopeLock service ports is blocked.",
        }
      }
      // Also block bare port numbers next to network/scripting tools
      if (hasNetTool) {
        const bareRe = new RegExp(`(?:^|[^0-9])${port}(?:$|[^0-9])`)
        if (bareRe.test(joined)) {
          return {
            blocked: true,
            category: "control_port",
            detail: "Direct network access to ScopeLock service ports is blocked.",
          }
        }
      }
    }
  }

  return { blocked: false }
}
