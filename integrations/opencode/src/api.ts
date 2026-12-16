import { readAdapterSecret, readHostUISecret } from "./config.ts"
import type {
  AdapterStateResponse,
  DecisionPayload,
  ProposalView,
  ScopeLockPluginConfig,
  TimelineEvent,
} from "./types.ts"

export interface ApiResult<T> {
  ok: boolean
  data?: T
  error?: string
  status?: number
}

function adapterHeaders(cfg: ScopeLockPluginConfig): Record<string, string> {
  const sec = readAdapterSecret(cfg.home)
  const h: Record<string, string> = { "Content-Type": "application/json" }
  if (sec) h.Authorization = `Bearer ${sec}`
  return h
}

function hostUIHeaders(cfg: ScopeLockPluginConfig): Record<string, string> {
  const sec = readHostUISecret(cfg.home)
  const h: Record<string, string> = { "Content-Type": "application/json" }
  if (sec) h.Authorization = `Bearer ${sec}`
  return h
}

async function parseError(resp: Response): Promise<string> {
  try {
    const body = (await resp.json()) as any
    if (body?.error?.message) return String(body.error.message)
    if (body?.message) return String(body.message)
  } catch {}
  return `Request failed (HTTP ${resp.status})`
}

export async function fetchAdapterState(cfg: ScopeLockPluginConfig): Promise<ApiResult<AdapterStateResponse>> {
  if (cfg.urlError) return { ok: false, error: cfg.urlError }
  try {
    const resp = await fetch(`${cfg.adapterUrl}/adapter/v1/state`, {
      headers: adapterHeaders(cfg),
      redirect: "error",
      signal: AbortSignal.timeout(2000),
    })
    if (!resp.ok) return { ok: false, status: resp.status, error: await parseError(resp) }
    const data = (await resp.json()) as AdapterStateResponse
    return { ok: true, data: { contexts: Array.isArray(data?.contexts) ? data.contexts : [] } }
  } catch (err: any) {
    return { ok: false, error: String(err?.message || "Adapter unreachable") }
  }
}

export async function fetchProposal(
  cfg: ScopeLockPluginConfig,
  proposalId: string,
): Promise<ApiResult<ProposalView>> {
  if (cfg.urlError) return { ok: false, error: cfg.urlError }
  try {
    const resp = await fetch(`${cfg.approvalUrl}/operator/proposals`, {
      headers: hostUIHeaders(cfg),
      redirect: "error",
      signal: AbortSignal.timeout(2000),
    })
    if (!resp.ok) return { ok: false, status: resp.status, error: await parseError(resp) }
    const { proposals } = (await resp.json()) as { proposals: ProposalView[] }
    const data = proposals.find((p) => p.proposal_id === proposalId && p.status === "pending")
    return data ? { ok: true, data } : { ok: false, error: "Proposal is no longer pending" }
  } catch (err: any) {
    return { ok: false, error: String(err?.message || "Failed to load proposal") }
  }
}

export async function fetchEventHistory(
  cfg: ScopeLockPluginConfig,
  limit = 200,
): Promise<ApiResult<TimelineEvent[]>> {
  if (cfg.urlError) return { ok: false, error: cfg.urlError }
  try {
    const resp = await fetch(`${cfg.adapterUrl}/adapter/v1/events?history=${limit}`, {
      headers: { ...adapterHeaders(cfg), Accept: "application/json" },
      redirect: "error",
      signal: AbortSignal.timeout(2500),
    })
    if (!resp.ok) return { ok: false, status: resp.status, error: await parseError(resp) }
    const text = await resp.text()
    const trimmed = text.trim()
    if (!trimmed) return { ok: true, data: [] }

    // Tolerate JSON array, {events:[...]}, {items:[...]}, or SSE data frames
    if (trimmed.startsWith("[") || trimmed.startsWith("{")) {
      const parsed = JSON.parse(trimmed) as any
      if (Array.isArray(parsed)) return { ok: true, data: parsed as TimelineEvent[] }
      if (Array.isArray(parsed?.events)) return { ok: true, data: parsed.events as TimelineEvent[] }
      if (Array.isArray(parsed?.items)) return { ok: true, data: parsed.items as TimelineEvent[] }
      return { ok: true, data: [] }
    }
    const items: TimelineEvent[] = []
    for (const line of trimmed.split("\n")) {
      if (line.startsWith("data:")) {
        try {
          items.push(JSON.parse(line.slice(5).trim()) as TimelineEvent)
        } catch {}
      }
    }
    return { ok: true, data: items }
  } catch (err: any) {
    return { ok: false, error: String(err?.message || "Failed to load activity") }
  }
}

export async function decideProposal(
  cfg: ScopeLockPluginConfig,
  payload: DecisionPayload,
): Promise<ApiResult<ProposalView>> {
  if (cfg.urlError) return { ok: false, error: cfg.urlError }
  try {
    const resp = await fetch(`${cfg.approvalUrl}/operator/decide`, {
      method: "POST",
      headers: hostUIHeaders(cfg),
      redirect: "error",
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(5000),
    })
    if (!resp.ok) return { ok: false, status: resp.status, error: await parseError(resp) }
    return { ok: true, data: (await resp.json()) as ProposalView }
  } catch (err: any) {
    return { ok: false, error: String(err?.message || "Approval service unreachable") }
  }
}

export async function pauseContext(cfg: ScopeLockPluginConfig, contextId: string): Promise<ApiResult<{ ok: boolean }>> {
  if (cfg.urlError) return { ok: false, error: cfg.urlError }
  try {
    const resp = await fetch(`${cfg.adapterUrl}/adapter/v1/pause`, {
      method: "POST",
      headers: adapterHeaders(cfg),
      redirect: "error",
      body: JSON.stringify({ context_id: contextId }),
      signal: AbortSignal.timeout(3000),
    })
    if (!resp.ok) return { ok: false, status: resp.status, error: await parseError(resp) }
    return { ok: true, data: (await resp.json()) as { ok: boolean } }
  } catch (err: any) {
    return { ok: false, error: String(err?.message || "Failed to pause mission") }
  }
}

export async function resumeContext(
  cfg: ScopeLockPluginConfig,
  contextId: string,
): Promise<ApiResult<{ ok: boolean }>> {
  if (cfg.urlError) return { ok: false, error: cfg.urlError }
  try {
    const resp = await fetch(`${cfg.adapterUrl}/adapter/v1/resume`, {
      method: "POST",
      headers: adapterHeaders(cfg),
      redirect: "error",
      body: JSON.stringify({ context_id: contextId }),
      signal: AbortSignal.timeout(3000),
    })
    if (!resp.ok) return { ok: false, status: resp.status, error: await parseError(resp) }
    return { ok: true, data: (await resp.json()) as { ok: boolean } }
  } catch (err: any) {
    return { ok: false, error: String(err?.message || "Failed to resume mission") }
  }
}

export async function revokeMission(
  cfg: ScopeLockPluginConfig,
  params: { context_id?: string; capability_id?: string; reason?: string },
): Promise<ApiResult<{ revoked: boolean }>> {
  if (cfg.urlError) return { ok: false, error: cfg.urlError }
  try {
    const resp = await fetch(`${cfg.approvalUrl}/operator/revoke`, {
      method: "POST",
      headers: hostUIHeaders(cfg),
      redirect: "error",
      body: JSON.stringify(params),
      signal: AbortSignal.timeout(3000),
    })
    if (!resp.ok) return { ok: false, status: resp.status, error: await parseError(resp) }
    return { ok: true, data: (await resp.json()) as { revoked: boolean } }
  } catch (err: any) {
    return { ok: false, error: String(err?.message || "Failed to revoke mission") }
  }
}

/**
 * Subscribe to GET /adapter/v1/events SSE stream until signal aborts.
 */
export async function streamAdapterEvents(
  cfg: ScopeLockPluginConfig,
  signal: AbortSignal,
  onEvent: (ev: TimelineEvent) => void,
): Promise<void> {
  if (cfg.urlError) return
  while (!signal.aborted) {
    try {
      const resp = await fetch(`${cfg.adapterUrl}/adapter/v1/events`, {
        headers: { ...adapterHeaders(cfg), Accept: "text/event-stream" },
        redirect: "error",
        signal,
      })
      if (!resp.ok || !resp.body) {
        await new Promise((r) => setTimeout(r, 1500))
        continue
      }
      const reader = resp.body.getReader()
      const decoder = new TextDecoder()
      let buffer = ""
      while (!signal.aborted) {
        const { done, value } = await reader.read()
        if (done) break
        buffer += decoder.decode(value, { stream: true })
        let idx = buffer.indexOf("\n\n")
        while (idx !== -1) {
          const chunk = buffer.slice(0, idx)
          buffer = buffer.slice(idx + 2)
          for (const line of chunk.split("\n")) {
            if (line.startsWith("data:")) {
              const raw = line.slice(5).trim()
              if (raw) {
                try {
                  onEvent(JSON.parse(raw) as TimelineEvent)
                } catch {}
              }
            }
          }
          idx = buffer.indexOf("\n\n")
        }
      }
    } catch {
      if (signal.aborted) return
      await new Promise((r) => setTimeout(r, 1500))
    }
  }
}
