import { Plugin } from "@opencode/plugin"
import { appendFileSync } from "node:fs"
import { spawn, type ChildProcess } from "node:child_process"
import { loadConfig, readAdapterSecret, readHostUISecret } from "./config.ts"
import { formatModelDenial, formatModelUnknown, redactToolResult } from "./format.ts"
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
  agent: string
}

class SessionMetaError extends Error {
  constructor(message: string) {
    super(message)
    this.name = "SessionMetaError"
  }
}

class AgentChangedError extends Error {}

function registrationDenial(err: unknown): string {
  if (err instanceof AgentChangedError) return "unknown_agent"
  if (err instanceof SessionMetaError) return "session_unavailable"
  return "adapter_unreachable"
}

const POLL_FLOOR_MS = 500

function makeAudit(cfg: ScopeLockPluginConfig) {
  return (entry: Record<string, unknown>) => {
    if (!cfg.auditLogPath) return
    try {
      appendFileSync(cfg.auditLogPath, JSON.stringify({ t: Date.now() / 1000, ...entry }) + "\n")
    } catch {}
  }
}

function abortableSleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0 || signal?.aborted) return Promise.resolve()
  return new Promise((resolve) => {
    const onAbort = () => {
      clearTimeout(timer)
      resolve()
    }
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort)
      resolve()
    }, ms)
    signal?.addEventListener("abort", onAbort, { once: true })
  })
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
  if (cfg.urlError) {
    audit({ kind: "non_local_url_refused", detail: cfg.urlError })
    return undefined
  }
  if (await isAdapterReachable(cfg)) {
    audit({ kind: "service_found", adapter_url: cfg.adapterUrl })
    return undefined
  }
  if (!cfg.autostart) {
    audit({ kind: "service_not_running_autostart_off", adapter_url: cfg.adapterUrl })
    return undefined
  }
  if (cfg.startCommand.length === 0) {
    audit({ kind: "service_autostart_skipped_no_command", adapter_url: cfg.adapterUrl })
    return undefined
  }
  const [cmd, ...args] = cfg.startCommand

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
  return JSON.stringify([tool, Object.keys(args).sort().map((key) => [key, args[key]])])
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

    // Start ScopeLock services only if autostart is enabled AND an explicit command was configured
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

    function knownSecrets(sessionToken?: string): string[] {
      const list: string[] = []
      const adapterSecret = readAdapterSecret(cfg.home)
      if (adapterSecret) list.push(adapterSecret)
      const hostUISecret = readHostUISecret(cfg.home)
      if (hostUISecret) list.push(hostUISecret)
      if (sessionToken) list.push(sessionToken)
      return list
    }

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
      if (cfg.urlError) {
        audit({ kind: "non_local_url_refused", path, detail: cfg.urlError })
        throw new Error(cfg.urlError)
      }
      const extra: Record<string, string> = {}
      if (init?.sessionToken) {
        extra["X-ScopeLock-Session-Token"] = init.sessionToken
      }
      return fetch(`${cfg.adapterUrl}${path}`, {
        ...init,
        redirect: "error",
        headers: {
          ...adapterHeaders(extra),
          ...(init?.headers as Record<string, string> | undefined),
        },
      })
    }

    // Fail closed if OpenCode session metadata cannot be loaded — never silently register as root.
    async function getOpenCodeSessionMeta(hostSessionId: string): Promise<{ parentID: string | null; title: string; agent: string }> {
      let sess: any
      try {
        sess = await ctx.session.get({ sessionID: hostSessionId })
      } catch (err: any) {
        audit({
          kind: "session_meta_failed",
          host_session_id: hostSessionId,
          error: String(err?.message || err),
        })
        throw new SessionMetaError(`Failed to inspect session metadata: ${String(err?.message || err)}`)
      }
      const data = sess && typeof sess === "object" && "data" in sess ? sess.data : sess
      if (data?.id !== hostSessionId ||
          (data.parentID != null && (typeof data.parentID !== "string" || !data.parentID))) {
        audit({ kind: "session_meta_missing", host_session_id: hostSessionId })
        throw new SessionMetaError("Session metadata unavailable")
      }
      const parentID = typeof data.parentID === "string" && data.parentID ? data.parentID : null
      const title =
        (typeof data.title === "string" && data.title.trim()) ||
        (parentID ? "Helper Agent" : "Main Agent")
      const agent = typeof data.agent === "string" ? data.agent : ""
      return { parentID, title, agent }
    }

    /**
     * Serializes both initial registration and forced 401 re-registration through
     * the `registering` map so concurrent 401s on the same session share one rotation.
     */
    async function ensureSessionRegistered(
      hostSessionId: string,
      failedToken?: string,
      toolAgent?: string,
    ): Promise<RegisteredSession> {
      // A tool call without an agent in its execution context can still get
      // the current agent from OpenCode's session metadata.
      const fallbackMeta = toolAgent === "" ? await getOpenCodeSessionMeta(hostSessionId) : undefined
      const observedAgent = fallbackMeta ? fallbackMeta.agent : toolAgent
      const usable = (record: RegisteredSession) =>
        (!failedToken || record.sessionToken !== failedToken) &&
        (observedAgent === undefined || !record.parentHostSessionId || record.agent === observedAgent)
      while (true) {
        const inFlight = registering.get(hostSessionId)
        if (inFlight) {
          const settled = await inFlight
          if (usable(settled)) {
            return settled
          }
          continue
        }

        const existing = sessions.get(hostSessionId)
        if (existing && usable(existing)) {
          return existing
        }

        const promise = (async () => {
          const meta = fallbackMeta ?? await getOpenCodeSessionMeta(hostSessionId)
          const agent = meta.parentID ? observedAgent ?? meta.agent : ""
          // Parent MUST be registered before child (FLOW.md contract)
          if (meta.parentID) {
            await ensureSessionRegistered(meta.parentID)
          }

          const body: Record<string, unknown> = {
            host: "opencode",
            host_session_id: hostSessionId,
            title: meta.title,
          }
          if (meta.parentID) {
            body.parent_host_session_id = meta.parentID
            body.agent = agent
          }

          const resp = await adapterFetch("/adapter/v1/sessions", {
            method: "POST",
            body: JSON.stringify(body),
            signal: AbortSignal.timeout(5000),
          })
          if (!resp.ok) {
            const error = await resp.json().catch(() => null)
            if (resp.status === 409 && error?.error?.code === "unknown_agent") {
              throw new AgentChangedError("The agent identity does not match this child session")
            }
            throw new Error(`ScopeLock session registration failed (${resp.status})`)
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
            agent,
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
          if (registering.get(hostSessionId) === promise) {
            registering.delete(hostSessionId)
          }
        }
      }
    }

    async function cancelPendingProposal(
      proposalId: string,
      sessionToken: string,
      toolName: string,
    ): Promise<void> {
      try {
        const resp = await adapterFetch(`/adapter/v1/proposals/${encodeURIComponent(proposalId)}/cancel`, {
          method: "POST",
          sessionToken,
          body: JSON.stringify({}),
          signal: AbortSignal.timeout(3000),
        })
        if (!resp.ok) {
          const detail = await resp.text().catch(() => "")
          audit({
            kind: "proposal_cancel_failed",
            tool: toolName,
            status: resp.status,
            detail: detail.slice(0, 200),
          })
        } else {
          audit({ kind: "proposal_cancelled", tool: toolName })
        }
      } catch (err: any) {
        audit({
          kind: "proposal_cancel_failed",
          tool: toolName,
          status: null,
          detail: String(err?.message || err).slice(0, 200),
        })
      }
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
            reason: "session_unavailable",
            extraSecrets: knownSecrets(),
          }),
        )
      }

      // Strip any untrusted internal keys the model might try to smuggle
      const cleanArgs: Record<string, unknown> =
        rawInput && typeof rawInput === "object" ? { ...(rawInput as Record<string, unknown>) } : {}
      delete cleanArgs._scopelock

      let reg: RegisteredSession
      const toolAgent = typeof execCtx?.agent === "string" ? execCtx.agent : ""
      try {
        reg = await ensureSessionRegistered(hostSessionId, undefined, toolAgent)
      } catch (err) {
        throw new Error(
          formatModelDenial({
            tool: toolName,
            reason: registrationDenial(err),
            extraSecrets: knownSecrets(),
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
          await cancelPendingProposal(proposalId, reg.sessionToken, toolName)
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
      let retriedStaleProposal = false
      const waitStartedAt = Date.now()

      try {
        while (true) {
          const secrets = knownSecrets(reg.sessionToken)

          if (signal?.aborted) {
            await cancelActive()
            throw new Error(formatModelDenial({ tool: toolName, reason: "cancelled", extraSecrets: secrets }))
          }

          if (Date.now() - waitStartedAt >= cfg.maxWaitMs) {
            await cancelActive()
            audit({ kind: "poll_wait_cap_reached", tool: toolName, host_session_id: hostSessionId })
            throw new Error(formatModelDenial({ tool: toolName, reason: "expired", extraSecrets: secrets }))
          }

          const usedProposalId = proposalId
          const waitS = usedProposalId ? 25 : 0
          const iterStart = Date.now()

          let resp: Response
          try {
            const payload: Record<string, unknown> = {
              tool: toolName,
              args: cleanArgs,
              wait_s: waitS,
            }
            if (intent) payload.intent = intent
            if (usedProposalId) payload.proposal_id = usedProposalId

            resp = await adapterFetch("/adapter/v1/call", {
              method: "POST",
              sessionToken: reg.sessionToken,
              body: JSON.stringify(payload),
              signal,
            })
          } catch (err: any) {
            if (signal?.aborted || err?.name === "AbortError") {
              await cancelActive()
              throw new Error(formatModelDenial({ tool: toolName, reason: "cancelled", extraSecrets: secrets }))
            }
            throw new Error(formatModelDenial({ tool: toolName, reason: "adapter_unreachable", extraSecrets: secrets }))
          }

          // If session token rotated (e.g. plugin/adapter restart), serialize re-register once and retry
          if (resp.status === 401 && !retriedAuth) {
            retriedAuth = true
            try {
              reg = await ensureSessionRegistered(hostSessionId, reg.sessionToken, toolAgent)
              continue
            } catch (err) {
              throw new Error(formatModelDenial({ tool: toolName, reason: registrationDenial(err), extraSecrets: secrets }))
            }
          }

          // Clear stale stored proposal_id on any non-OK response (e.g. 404 unknown_proposal / 400 after restart) and retry once
          if (!resp.ok && usedProposalId && !retriedStaleProposal) {
            retriedStaleProposal = true
            proposalId = undefined
            try {
              await ctx.storage.remove(storageKey)
            } catch {}
            audit({
              kind: "stale_proposal_cleared",
              tool: toolName,
              status: resp.status,
              host_session_id: hostSessionId,
            })
            continue
          }

          if (!resp.ok) {
            const reason = resp.status === 400 ? "invalid_call" : "adapter_error"
            throw new Error(formatModelDenial({ tool: toolName, reason, extraSecrets: secrets }))
          }

          const result = (await resp.json()) as AdapterCallResponse

          if (result.status === "ok") {
            try {
              await ctx.storage.remove(storageKey)
            } catch {}
            const rawText = formatMcpResultContent(result.result)
            const safeText = redactToolResult(rawText, secrets)
            if (result.result?.isError === true) {
              audit({ kind: "tool_result_error", tool: toolName, host_session_id: hostSessionId })
              throw new Error(safeText || "Protected tool returned an error.")
            }
            audit({ kind: "tool_ok", tool: toolName, host_session_id: hostSessionId })
            return { content: safeText }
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
            // Unconditional 500ms floor delay (including wait_s=0 or missing proposal_id) to prevent tight spin loops
            const elapsed = Date.now() - iterStart
            if (elapsed < POLL_FLOOR_MS) {
              await abortableSleep(POLL_FLOOR_MS - elapsed, signal)
            }
            continue
          }

          if (result.status === "denied") {
            // If a stored proposal_id caused invalid_proposal (e.g. gateway restart/mismatch), clear and retry once
            if (result.reason === "invalid_proposal" && usedProposalId && !retriedStaleProposal) {
              retriedStaleProposal = true
              proposalId = undefined
              try {
                await ctx.storage.remove(storageKey)
              } catch {}
              audit({
                kind: "stale_proposal_cleared",
                tool: toolName,
                reason: "invalid_proposal",
                host_session_id: hostSessionId,
              })
              continue
            }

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
                extraSecrets: secrets,
              }),
            )
          }

          if (result.status === "unknown") {
            try {
              await ctx.storage.remove(storageKey)
            } catch {}
            audit({
              kind: "tool_outcome_unknown",
              tool: toolName,
              reason: result.reason,
              execution_outcome: result.execution_outcome ?? "unknown",
              host_session_id: hostSessionId,
            })
            throw new Error(
              formatModelUnknown({
                tool: toolName,
                reason: result.reason,
                message: result.message,
                extraSecrets: secrets,
              }),
            )
          }

          throw new Error(formatModelDenial({ tool: toolName, reason: "adapter_error", extraSecrets: secrets }))
        }
      } finally {
        signal?.removeEventListener("abort", onAbort)
      }
    }

    // Fetch protected tools from GET /adapter/v1/tools and register as native plugin tools
    let registeredToolNames = new Set<string>()
    let registeredCatalog = ""
    let syncing: Promise<boolean> | undefined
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

    function syncProtectedTools(): Promise<boolean> {
      return syncing ??= updateTools().finally(() => { syncing = undefined })
    }

    async function updateTools(): Promise<boolean> {
      const tools = await fetchProtectedTools()
      const catalog = JSON.stringify(tools)
      if (catalog === registeredCatalog && toolTransformHandle) return true

      if (toolTransformHandle) {
        await toolTransformHandle.dispose().catch(() => {})
        toolTransformHandle = undefined
      }

      registeredToolNames.clear()
      if (tools.length === 0) return false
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

      registeredCatalog = catalog
      registeredToolNames = new Set(tools.map((t) => t.name))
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
        } catch (err: any) {
          audit({
            kind: "prompt_register_failed",
            host_session_id: sid,
            error: String(err?.message || err),
          })
        }
      }
      await syncProtectedTools()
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
            extraSecrets: knownSecrets(),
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
