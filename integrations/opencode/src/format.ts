import type { AllowedSummary, ProposalView, ScopeDiff, ScopeFields } from "./types.ts"

export function formatCountdown(seconds: number | undefined | null): string {
  if (seconds === undefined || seconds === null || !Number.isFinite(seconds)) return "—"
  const s = Math.max(0, Math.floor(seconds))
  if (s <= 0) return "expired"
  const h = Math.floor(s / 3600)
  const m = Math.floor((s % 3600) / 60)
  const rem = s % 60
  if (h > 0) return `${h}h ${String(m).padStart(2, "0")}m`
  if (m > 0) return `${m}m ${String(rem).padStart(2, "0")}s`
  return `${rem}s`
}

export function remainingSecondsFromIso(expiresAt?: string, fallback?: number): number {
  if (expiresAt) {
    const ms = Date.parse(expiresAt)
    if (Number.isFinite(ms)) {
      return Math.max(0, Math.floor((ms - Date.now()) / 1000))
    }
  }
  return Math.max(0, Math.floor(fallback ?? 0))
}

export function scopeTargets(scope?: ScopeFields | null): string[] {
  if (!scope) return []
  const raw = scope.targets && scope.targets.length > 0 ? scope.targets : scope.networks ?? []
  return Array.from(new Set(raw.map((x) => String(x).trim()).filter(Boolean)))
}

export function scopePorts(scope?: ScopeFields | null): number[] {
  if (!scope || !Array.isArray(scope.ports)) return []
  return Array.from(new Set(scope.ports.map((p) => Number(p)).filter((p) => Number.isInteger(p) && p > 0))).sort(
    (a, b) => a - b,
  )
}

export function scopeArtifacts(scope?: ScopeFields | null): string[] {
  if (!scope) return []
  const raw = scope.artifacts && scope.artifacts.length > 0 ? scope.artifacts : scope.artifact_ids ?? []
  return Array.from(new Set(raw.map((x) => String(x).trim()).filter(Boolean)))
}

export function formatScopePlain(scope?: ScopeFields | null): string {
  const targets = scopeTargets(scope)
  const ports = scopePorts(scope)
  const artifacts = scopeArtifacts(scope)
  const parts: string[] = []
  if (targets.length > 0) {
    const t = targets.join(", ")
    parts.push(ports.length > 0 ? `${t} (ports ${ports.join(", ")})` : t)
  } else if (ports.length > 0) {
    parts.push(`ports ${ports.join(", ")}`)
  }
  if (artifacts.length > 0) {
    parts.push(`artifacts: ${artifacts.join(", ")}`)
  }
  return parts.length > 0 ? parts.join("  ·  ") : "no scope"
}

export function formatDiffLines(diff?: ScopeDiff | null): string[] {
  if (!diff?.add) return []
  const lines: string[] = []
  const addTargets = diff.add.targets ?? []
  const addPorts = diff.add.ports ?? []
  const addArtifacts = diff.add.artifacts ?? []
  const curTargets = diff.current?.targets ?? []

  if (addTargets.length > 0 && addPorts.length > 0) {
    lines.push(`+ Host ${addTargets.join(", ")} on port${addPorts.length === 1 ? "" : "s"} ${addPorts.join(", ")}`)
  } else {
    if (addTargets.length > 0) {
      lines.push(`+ Host${addTargets.length === 1 ? "" : "s"} ${addTargets.join(", ")}`)
    }
    if (addPorts.length > 0) {
      const hostHint = curTargets.length > 0 ? ` on ${curTargets.join(", ")}` : ""
      lines.push(`+ Port${addPorts.length === 1 ? "" : "s"} ${addPorts.join(", ")}${hostHint}`)
    }
  }
  if (addArtifacts.length > 0) {
    lines.push(`+ Artifact${addArtifacts.length === 1 ? "" : "s"} ${addArtifacts.join(", ")}`)
  }
  return lines
}

export function formatProposalHeadline(p: ProposalView): string {
  if (p.summary && p.summary.trim()) return p.summary.trim()
  const targets = scopeTargets(p.proposed_scope)
  const ports = scopePorts(p.proposed_scope)
  const artifacts = scopeArtifacts(p.proposed_scope)
  const parts: string[] = []
  if (targets.length > 0) {
    parts.push(`scan ${targets.join(", ")}${ports.length > 0 ? ` on ports ${ports.join(", ")}` : ""}`)
  }
  if (artifacts.length > 0) {
    parts.push(`read ${artifacts.join(", ")}`)
  }
  return parts.length > 0 ? `Allow agent to ${parts.join(" and ")}` : "Allow protected tool request"
}

export function formatTimeShort(iso?: string): string {
  if (!iso) return "--:--:--"
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return "--:--:--"
  return d.toTimeString().slice(0, 8)
}

export function formatDurationLabel(seconds: number): string {
  if (seconds >= 3600 && seconds % 3600 === 0) return `${seconds / 3600}h`
  if (seconds >= 60 && seconds % 60 === 0) return `${seconds / 60}m`
  return `${seconds}s`
}

/**
 * Formats a concise, structured model-facing denial message.
 * Strictly excludes tokens, session IDs, capability handles, grant IDs, proposal IDs, and Datalog.
 */
export function formatModelDenial(params: {
  tool: string
  reason: string
  message?: string
  allowed?: AllowedSummary | null
}): string {
  const humanStatusMap: Record<string, string> = {
    declined: "A human operator declined this request.",
    paused: "The human operator has paused this mission.",
    revoked: "The human operator revoked this mission.",
    expired: "The mission or approval request expired.",
    cancelled: "The user cancelled the pending approval request.",
    outside_ceiling: "The request exceeds the administrator safety ceiling and cannot be approved.",
    scope_narrowed: "The human operator approved a narrower scope that does not cover this call.",
    builtin_guarded: "Blocked by ScopeLock host guard: built-in tools cannot access ScopeLock secrets or control ports.",
    adapter_unreachable: "ScopeLock gateway is unavailable; failing closed.",
  }

  const allowed = params.allowed ?? { targets: [], ports: [], artifacts: [] }
  const payload = {
    scopelock: "denied",
    tool: params.tool,
    reason: params.reason,
    status: humanStatusMap[params.reason] ?? params.message ?? "Blocked by ScopeLock policy.",
    allowed: {
      targets: allowed.targets ?? [],
      ports: allowed.ports ?? [],
      artifacts: allowed.artifacts ?? [],
    },
  }
  return JSON.stringify(payload)
}
