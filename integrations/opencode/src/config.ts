import { existsSync, readFileSync, realpathSync } from "node:fs"
import { homedir } from "node:os"
import { dirname, join, resolve } from "node:path"
import { fileURLToPath } from "node:url"
import type { ScopeLockPluginConfig } from "./types.ts"

const SRC_DIR = dirname(fileURLToPath(import.meta.url))
const DEFAULT_FAKE_SCRIPT = resolve(SRC_DIR, "../dev/fake_scopelock.py")

function parsePort(urlStr: string, fallback: number): number {
  try {
    const u = new URL(urlStr)
    if (u.port) {
      const n = Number.parseInt(u.port, 10)
      if (Number.isFinite(n) && n > 0) return n
    }
    return u.protocol === "https:" ? 443 : 80
  } catch {
    return fallback
  }
}

function parseCommand(raw: unknown): string[] | null {
  if (Array.isArray(raw)) {
    const parts = raw.map((x) => String(x)).filter(Boolean)
    return parts.length > 0 ? parts : null
  }
  if (typeof raw === "string" && raw.trim()) {
    return raw.trim().split(/\s+/)
  }
  return null
}

export function loadConfig(options?: Record<string, unknown>): ScopeLockPluginConfig {
  const opts = options && typeof options === "object" ? options : {}
  const homeRaw =
    (typeof opts.home === "string" && opts.home.trim()) ||
    process.env.SCOPELOCK_HOME?.trim() ||
    join(homedir(), ".config", "scopelock")
  const home = resolve(homeRaw)

  const adapterUrl = (
    (typeof opts.adapterUrl === "string" && opts.adapterUrl.trim()) ||
    process.env.SCOPELOCK_ADAPTER_URL?.trim() ||
    "http://127.0.0.1:8090"
  ).replace(/\/+$/, "")

  const approvalUrl = (
    (typeof opts.approvalUrl === "string" && opts.approvalUrl.trim()) ||
    process.env.SCOPELOCK_APPROVAL_URL?.trim() ||
    "http://127.0.0.1:8095"
  ).replace(/\/+$/, "")

  const adapterPort = parsePort(adapterUrl, 8090)
  const approvalPort = parsePort(approvalUrl, 8095)

  const autostart =
    typeof opts.autostart === "boolean"
      ? opts.autostart
      : process.env.SCOPELOCK_AUTOSTART === "1" || process.env.SCOPELOCK_AUTOSTART === "true"

  const nativeApprovals =
    typeof opts.nativeApprovals === "boolean"
      ? opts.nativeApprovals
      : process.env.SCOPELOCK_NATIVE_APPROVALS !== "0" && process.env.SCOPELOCK_NATIVE_APPROVALS !== "false"

  const customCmd = parseCommand(opts.startCommand) ?? parseCommand(process.env.SCOPELOCK_START_CMD)
  const startCommand = customCmd ?? [
    "python3",
    "-I",
    DEFAULT_FAKE_SCRIPT,
    "--home",
    home,
    "--adapter-port",
    String(adapterPort),
    "--approval-port",
    String(approvalPort),
  ]

  const auditLogPath =
    (typeof opts.auditLog === "string" && opts.auditLog.trim()) ||
    process.env.SCOPELOCK_PLUGIN_AUDIT_LOG?.trim() ||
    ""

  return {
    home,
    adapterUrl,
    approvalUrl,
    adapterPort,
    approvalPort,
    autostart,
    nativeApprovals,
    startCommand,
    auditLogPath,
  }
}

export function resolveHomeRealpath(home: string): string {
  try {
    return realpathSync(home)
  } catch {
    return resolve(home)
  }
}

function readSecretFile(home: string, filename: string): string | null {
  const fullPath = join(home, filename)
  if (!existsSync(fullPath)) return null
  try {
    const val = readFileSync(fullPath, "utf-8").trim()
    return val || null
  } catch {
    return null
  }
}

/** Adapter bearer secret — used by the server plugin and TUI read/pause calls. */
export function readAdapterSecret(home: string): string | null {
  return readSecretFile(home, "adapter.secret")
}

/** Host UI bearer secret — used ONLY by the TUI approval/revoke actions. */
export function readHostUISecret(home: string): string | null {
  return readSecretFile(home, "host-ui.secret")
}
