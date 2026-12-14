import { Plugin } from "@opencode/plugin"
import { appendFileSync } from "node:fs"
import { spawn, type ChildProcess } from "node:child_process"
import { loadConfig, readAdapterSecret } from "./config.ts"
import { formatModelDenial } from "./format.ts"
import { checkBuiltinToolGuard } from "./guard.ts"
import type {
  AdapterCallResponse,
  McpToolDef,
  ScopeLockPluginConfig,
  SessionRegisterResponse,
} from "./types.ts"

interface RegisteredSession {
  hostSessionId: string
  parentHostSessionId: string | null
  sessionId: string
  sessionToken: string
  contextId: string
  role: string
  title: string
}

function makeAudit(cfg: ScopeLockPluginConfig) {
  return (entry: Record<string, unknown>) => {
    if (!cfg.auditLogPath) return
    try {
      appendFileSync(cfg.auditLogPath, JSON.stringify({ t: Date.now() / 1000, ...entry }) + "\n")
    } catch {}
  }
}

async function isAdapterReachable(cfg: ScopeLockPluginConfig): Promise<boolean> {
  try {
    const r = await fetch(`${cfg.adapterUrl}/healthz`, { signal: AbortSignal.timeout(1000) })
    return r.ok
  } catch {
    return false
  }
}

async function ensureServiceStarted(
  cfg: ScopeLockPluginConfig,
  audit: (entry: Record<string, unknown>) => void,
): Promise<ChildProcess | undefined> {
  if (await isAdapterReachable(cfg)) {
    audit({ kind: "service_found", adapter_url: cfg.adapterUrl })
    return undefined
  }
  if (!cfg.autostart) {
    audit({ kind: "service_not_running_autostart_off", adapter_url: cfg.adapterUrl })
    return undefined
  }
  const [cmd, ...args] = cfg.startCommand
  if (!cmd) return undefined

  const child = spawn(cmd, args, {
    stdio: "ignore",
    env: {
      ...process.env,
      SCOPELOCK_HOME: cfg.home,
      SCOPELOCK_ADAPTER_PORT: String(cfg.adapterPort),
      SCOPELOCK_APPROVAL_PORT: String(cfg.approvalPort),
    },
  })
  audit({ kind: "service_started", pid: child.pid ?? null, cmd })

  const deadline = Date.now() + 8000
  while (Date.now() < deadline) {
    if (await isAdapterReachable(cfg)) {
      return child
    }
    await new Promise((r) => setTimeout(r, 150))
  }
  return child
}

function extractPromptText(ev: any): string {
  if (!ev) return ""
  if (typeof ev.text === "string" && ev.text.trim()) return ev.text.trim()
  if (typeof ev.prompt === "string" && ev.prompt.trim()) return ev.prompt.trim()
  if (Array.isArray(ev.parts)) {
    const joined = ev.parts
      .filter((p: any) => p && (p.type === "text" || typeof p.text === "string"))
      .map((p: any) => String(p.text ?? ""))
      .join(" ")
      .trim()
    if (joined) return joined
  }
  if (typeof ev.input?.text === "string" && ev.input.text.trim()) return ev.input.text.trim()
  return ""
}

function canonicalRequestKey(tool: string, args: Record<string, unknown>): string {
  if (tool === "scan_tcp") {
    const target = String(args.target ?? "").trim()
    const rawPorts = Array.isArray(args.ports) ? args.ports : args.port !== undefined ? [args.port] : []
    const ports = rawPorts.map((p) => Number(p)).filter(Number.isFinite).sort((a, b) => a - b)
    return `${tool}:${target}:${ports.join(",")}`
  }
  if (tool === "read_lab_artifact") {
    return `${tool}:${String(args.artifact_id ?? "").trim()}`
  }
  return `${tool}:${JSON.stringify(args)}`
}

function formatMcpResultContent(result: {
  content?: Array<{ type: string; text?: string; [k: string]: unknown }>
  structuredContent?: unknown
}): string {
  if (Array.isArray(result?.content) && result.content.length > 0) {
    const texts = result.content
      .map((item) => (typeof item?.text === "string" ? item.text : JSON.stringify(item)))
      .filter(Boolean)
    if (texts.length > 0) return texts.join("\n")
  }
  if (result?.structuredContent !== undefined) {
    return JSON.stringify(result.structuredContent)
  }
  return JSON.stringify(result ?? { ok: true })
}

export default Plugin.define({
  id: "scopelock.flow.server",
  async setup(ctx: any) {
    const cfg = loadConfig(ctx.options)
    const audit = makeAudit(cfg)

    // Start ScopeLock services only if configured and not already running
    const ownedChild = await ensureServiceStarted(cfg, audit)
    const stopOwnedService = () => {
      if (ownedChild && !ownedChild.killed) {
        try {
          ownedChild.kill("SIGTERM")
        } catch {}
        audit({ kind: "service_stopped", pid: ownedChild.pid ?? null })
      }
    }
    process.once("exit", stopOwnedService)

    const sessions = new Map<string, RegisteredSession>()
    const sessionIntents = new Map<string, string>()
    const registering = new Map<string, Promise<RegisteredSession>>()

    function adapterHeaders(extra?: Record<string, string>): Record<string, string> {
      const secret = readAdapterSecret(cfg.home)
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
        ...(extra ?? {}),
      }
      if (secret) {
        headers.Authorization = `Bearer ${secret}`
      }
      return headers
    }

    async function adapterFetch(
      path: string,
      init?: RequestInit & { sessionToken?: string },
    ): Promise<Response> {
      const extra: Record<string, string> = {}
      if (init?.sessionToken) {
        extra["X-ScopeLock-Session-Token"] = init.sessionToken
      }
      return fetch(`${cfg.adapterUrl}${path}`, {
        ...init,
        headers: {
          ...adapterHeaders(extra),
          ...(init?.headers as Record<string, string> | undefined),
        },
      })
    }

    async function getOpenCodeSessionMeta(hostSessionId: string): Promise<{ parentID: string | null; title: string }> {
      try {
        const sess = await ctx.session.get({ sessionID: hostSessionId })
        const data = sess?.data ?? sess ?? {}
        const parentID = typeof data.parentID === "string" && data.parentID ? data.parentID : null
        const title =
          (typeof data.title === "string" && data.title.trim()) ||
          (parentID ? "Helper Agent" : "Main Agent")
        return { parentID, title }
      } catch {
        return { parentID: null, title: "Main Agent" }
      }
    }

    async function ensureSessionRegistered(
      hostSessionId: string,
      forceRefresh = false,
    ): Promise<RegisteredSession> {
      if (!forceRefresh) {
        const existing = sessions.get(hostSessionId)
        if (existing) return existing
      }
      const inFlight = registering.get(hostSessionId)
      if (inFlight && !forceRefresh) return inFlight

      const promise = (async () => {
        const meta = await getOpenCodeSessionMeta(hostSessionId)
        // Parent MUST be registered before child (FLOW.md contract)
        if (meta.parentID) {
          await ensureSessionRegistered(meta.parentID, false)
        }

        const body: Record<string, unknown> = {
          host: "opencode",
          host_session_id: hostSessionId,
          title: meta.title,
        }
        if (meta.parentID) {
          body.parent_host_session_id = meta.parentID
        }

        const resp = await adapterFetch("/adapter/v1/sessions", {
          method: "POST",
          body: JSON.stringify(body),
          signal: AbortSignal.timeout(5000),
        })
        if (!resp.ok) {
          const text = await resp.text().catch(() => "")
          throw new Error(`ScopeLock session registration failed (${resp.status}): ${text}`)
        }
        const data = (await resp.json()) as SessionRegisterResponse
        const record: RegisteredSession = {
          hostSessionId,
          parentHostSessionId: meta.parentID,
          sessionId: data.session_id,
          sessionToken: data.session_token,
          contextId: data.context_id,
          role: data.role,
          title: meta.title,
        }
        sessions.set(hostSessionId, record)
        audit({
          kind: "session_registered",
          host_session_id: hostSessionId,
          parent_host_session_id: meta.parentID,
          role: data.role,
        })
        return record
      })()

      registering.set(hostSessionId, promise)
      try {
        return await promise
      } finally {
        registering.delete(hostSessionId)
      }
    }

    async function cancelPendingProposal(proposalId: string): Promise<void> {
      try {
        await adapterFetch(`/adapter/v1/proposals/${encodeURIComponent(proposalId)}/cancel`, {
          method: "POST",
          body: JSON.stringify({}),
          signal: AbortSignal.timeout(2500),
        })
      } catch {}
    }

    async function executeProtectedTool(
      toolName: string,
      rawInput: unknown,
      execCtx: any,
    ): Promise<{ content: string }> {
      const hostSessionId: string = execCtx?.sessionID
      if (!hostSessionId) {
        throw new Error(
          formatModelDenial({
            tool: toolName,
            reason: "session_missing",
            message: "Unable to verify caller session identity.",
          }),
        )
      }

      // Strip any untrusted internal keys the model might try to smuggle
      const cleanArgs: Record<string, unknown> =
        rawInput && typeof rawInput === "object" ? { ...(rawInput as Record<string, unknown>) } : {}
      delete cleanArgs._scopelock

      let reg: RegisteredSession
      try {
        reg = await ensureSessionRegistered(hostSessionId)
      } catch {
        throw new Error(
          formatModelDenial({
            tool: toolName,
            reason: "adapter_unreachable",
          }),
        )
      }

      const intent = sessionIntents.get(hostSessionId) || ""
      const reqKey = canonicalRequestKey(toolName, cleanArgs)
      const storageKey = `pending:${hostSessionId}:${reqKey}`

      let proposalId: string | undefined
      try {
        const saved = await ctx.storage.get(storageKey)
        if (saved && typeof saved === "object" && typeof saved.proposal_id === "string") {
          proposalId = saved.proposal_id
        }
      } catch {}

      let cancelled = false
      const cancelActive = async () => {
        if (cancelled) return
        cancelled = true
        if (proposalId) {
          audit({ kind: "proposal_cancel_sent", tool: toolName })
          await cancelPendingProposal(proposalId)
        }
        try {
          await ctx.storage.remove(storageKey)
        } catch {}
      }

      const signal: AbortSignal | undefined = execCtx?.signal
      const onAbort = () => {
        void cancelActive()
      }
      signal?.addEventListener("abort", onAbort, { once: true })

      let retriedAuth = false
      try {
        while (true) {
          if (signal?.aborted) {
            await cancelActive()
            throw new Error(formatModelDenial({ tool: toolName, reason: "cancelled" }))
          }

          let resp: Response
          try {
            const waitS = proposalId ? 25 : 0
            const payload: Record<string, unknown> = {
              tool: toolName,
              args: cleanArgs,
              wait_s: waitS,
            }
            if (intent) payload.intent = intent
            if (proposalId) payload.proposal_id = proposalId

            resp = await adapterFetch("/adapter/v1/call", {
              method: "POST",
              sessionToken: reg.sessionToken,
              body: JSON.stringify(payload),
              signal,
            })
          } catch (err: any) {
            if (signal?.aborted || err?.name === "AbortError") {
              await cancelActive()
              throw new Error(formatModelDenial({ tool: toolName, reason: "cancelled" }))
            }
            throw new Error(formatModelDenial({ tool: toolName, reason: "adapter_unreachable" }))
          }

          // If session token rotated (e.g. plugin/adapter restart), re-register once and retry
          if (resp.status === 401 && !retriedAuth) {
            retriedAuth = true
            try {
              reg = await ensureSessionRegistered(hostSessionId, true)
              continue
            } catch {
              throw new Error(formatModelDenial({ tool: toolName, reason: "adapter_unreachable" }))
            }
          }

          if (!resp.ok) {
            throw new Error(
              formatModelDenial({
                tool: toolName,
                reason: "adapter_error",
                message: `ScopeLock gateway rejected the request (HTTP ${resp.status}).`,
              }),
            )
          }

          const result = (await resp.json()) as AdapterCallResponse

          if (result.status === "ok") {
            try {
              await ctx.storage.remove(storageKey)
            } catch {}
            audit({ kind: "tool_ok", tool: toolName, host_session_id: hostSessionId })
            return { content: formatMcpResultContent(result.result) }
          }

          if (result.status === "needs_approval") {
            if (result.proposal_id && result.proposal_id !== proposalId) {
              proposalId = result.proposal_id
              try {
                await ctx.storage.set(storageKey, {
                  proposal_id: proposalId,
                  tool: toolName,
                  saved_at: Date.now(),
                })
              } catch {}
            }
            // Continue long-polling until human decides or execCtx.signal aborts
            continue
          }

          if (result.status === "denied") {
            try {
              await ctx.storage.remove(storageKey)
            } catch {}
            audit({ kind: "tool_denied", tool: toolName, reason: result.reason, host_session_id: hostSessionId })
            throw new Error(
              formatModelDenial({
                tool: toolName,
                reason: result.reason || "declined",
                message: result.message,
                allowed: result.allowed,
              }),
            )
          }

          throw new Error(formatModelDenial({ tool: toolName, reason: "unknown_response" }))
        }
      } finally {
        signal?.removeEventListener("abort", onAbort)
      }
    }

    // Fetch protected tools from GET /adapter/v1/tools and register as native plugin tools
    let registeredToolNames = new Set<string>()
    let toolTransformHandle: { dispose: () => Promise<void> } | undefined

    async function fetchProtectedTools(): Promise<McpToolDef[]> {
      try {
        const resp = await adapterFetch("/adapter/v1/tools", {
          method: "GET",
          signal: AbortSignal.timeout(3000),
        })
        if (!resp.ok) return []
        const body = (await resp.json()) as any
        if (Array.isArray(body)) return body as McpToolDef[]
        if (Array.isArray(body?.tools)) return body.tools as McpToolDef[]
        return []
      } catch {
        return []
      }
    }

    async function syncProtectedTools(): Promise<boolean> {
      const tools = await fetchProtectedTools()
      if (tools.length === 0) return false

      const nextNames = new Set(tools.map((t) => t.name))
      const unchanged =
        nextNames.size === registeredToolNames.size &&
        Array.from(nextNames).every((n) => registeredToolNames.has(n))
      if (unchanged && toolTransformHandle) return true

      if (toolTransformHandle) {
        await toolTransformHandle.dispose().catch(() => {})
        toolTransformHandle = undefined
      }

      toolTransformHandle = await ctx.tool.transform((reg: any) => {
        if (typeof reg.namespace === "function") {
          try {
            reg.namespace({
              name: "scopelock",
              description: "ScopeLock-protected tools gated by human mission approval.",
            })
          } catch {}
        }
        for (const t of tools) {
          reg.add({
            name: t.name,
            description: t.description ?? t.title ?? `ScopeLock protected tool: ${t.name}`,
            input: t.inputSchema ?? { type: "object", properties: {} },
            options: {
              namespace: "scopelock",
              codemode: false,
            },
            execute: (input: unknown, execCtx: any) => executeProtectedTool(t.name, input, execCtx),
          })
        }
      })

      registeredToolNames = nextNames
      audit({ kind: "tools_registered", tools: Array.from(registeredToolNames) })
      return true
    }

    await syncProtectedTools()

    // Register sessions on first prompt & capture user task intent
    const promptHook = await ctx.session.hook("prompt", async (ev: any) => {
      const sid = ev?.sessionID
      if (typeof sid === "string" && sid) {
        const promptText = extractPromptText(ev)
        if (promptText) {
          sessionIntents.set(sid, promptText.slice(0, 500))
        }
        try {
          await ensureSessionRegistered(sid)
        } catch {}
      }
      if (registeredToolNames.size === 0) {
        await syncProtectedTools()
      }
    })

    // Retry tool discovery briefly on startup if ScopeLock was still booting
    const initTimer = setInterval(() => {
      if (registeredToolNames.size > 0) {
        clearInterval(initTimer)
        return
      }
      void syncProtectedTools().then((ok) => {
        if (ok) clearInterval(initTimer)
      })
    }, 500)

    // Listen for session deletion/close events so we close sessions on the adapter
    const eventAc = new AbortController()
    ;(async () => {
      try {
        for await (const ev of ctx.event.subscribe({ signal: eventAc.signal })) {
          const typ = String(ev?.type ?? "")
          const sid = ev?.properties?.sessionID ?? ev?.sessionID ?? ev?.data?.id
          if ((typ === "session.deleted" || typ === "session.closed") && typeof sid === "string") {
            const reg = sessions.get(sid)
            if (reg) {
              sessions.delete(sid)
              sessionIntents.delete(sid)
              void adapterFetch("/adapter/v1/sessions/close", {
                method: "POST",
                sessionToken: reg.sessionToken,
                body: JSON.stringify({}),
                signal: AbortSignal.timeout(2000),
              }).catch(() => {})
            }
          }
        }
      } catch {}
    })()

    // Auto-allow OpenCode's generic tool prompt for scopelock_* (ScopeLock's Mission Card is the real gate)
    const permHook = await ctx.permission.hook("evaluate", (ev: any) => {
      if (typeof ev?.action === "string" && ev.action.startsWith("scopelock_")) {
        ev.effect = "allow"
      }
    })

    // Best-effort Threat Model A guard on built-in tools
    const beforeHook = await ctx.tool.hook("execute.before", async (ev: any) => {
      const toolName = String(ev?.tool ?? "")
      const check = checkBuiltinToolGuard(toolName, ev?.input, cfg)
      if (check.blocked) {
        audit({
          kind: "builtin_guarded",
          tool: toolName,
          category: check.category ?? "unknown",
          host_session_id: ev?.sessionID ?? null,
        })
        throw new Error(
          formatModelDenial({
            tool: toolName,
            reason: "builtin_guarded",
            message: check.detail,
          }),
        )
      }
    })

    return async () => {
      clearInterval(initTimer)
      eventAc.abort()
      await promptHook.dispose().catch(() => {})
      await beforeHook.dispose().catch(() => {})
      await permHook.dispose().catch(() => {})
      if (toolTransformHandle) await toolTransformHandle.dispose().catch(() => {})
      // Close active sessions cleanly on exit
      await Promise.allSettled(
        Array.from(sessions.values()).map((reg) =>
          adapterFetch("/adapter/v1/sessions/close", {
            method: "POST",
            sessionToken: reg.sessionToken,
            body: JSON.stringify({}),
            signal: AbortSignal.timeout(1000),
          }),
        ),
      )
      process.off("exit", stopOwnedService)
      stopOwnedService()
    }
  },
})
