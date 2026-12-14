import type { AllowedSummary, ContextState, GrantView, ProposalView, ScopeDiff, ScopeFields } from "./types.ts"

const ID_PATTERN = /\b(?:ctx|cap|grant|slsess|prop|sess)_[a-zA-Z0-9_-]+\b/g
// Pure hex runs >= 40 chars, preserving explicit sha256:/sha-256: hashes in artifact text
const LONG_HEX_PATTERN = /(?<!sha256:|sha-256:)\b[0-9a-fA-F]{40,}\b/g
// High-entropy opaque tokens (>= 32 chars, no '/', must contain upper + lower + digits)
const HIGH_ENTROPY_TOKEN_PATTERN =
  /(?<![A-Za-z0-9+_=/-])(?=[A-Za-z0-9+_=-]*[A-Z])(?=[A-Za-z0-9+_=-]*[a-z])(?=[A-Za-z0-9+_=-]*[0-9])[A-Za-z0-9+_=-]{32,}={0,2}(?![A-Za-z0-9+_=/-])/g

/**
 * Strip single-host CIDR suffixes (/32 for IPv4, /128 for IPv6) for
 * plain-language display and consistent edit comparisons.
 */
export function normalizeTargetPlain(raw: string): string {
  const t = raw.trim()
  if (!t) return ""
  if (t.endsWith("/32") && !t.includes(":")) {
    return t.slice(0, -3)
  }
  if (t.endsWith("/128") && t.includes(":")) {
    return t.slice(0, -4)
  }
  return t
}

/**
 * Scrub ScopeLock internal identifiers (ctx_, cap_, grant_, slsess_, prop_, sess_)
 * and any known raw secrets from text before it can ever reach the model.
 */
export function redactIdentifiers(text: string, extraSecrets?: string[]): string {
  let out = String(text ?? "")
  if (extraSecrets) {
    for (const sec of extraSecrets) {
      if (sec && sec.length >= 6) {
        out = out.split(sec).join("[redacted]")
      }
    }
  }
  out = out.replace(ID_PATTERN, "[redacted]")
  return out
}

/**
 * Redact identifiers, known secrets (adapter/host-ui/session), and high-entropy
 * opaque tokens (pure hex >= 40 chars or mixed-case+digit tokens >= 32 chars
 * without '/') from tool result text while leaving paths and sha256: hashes intact.
 */
export function redactToolResult(text: string, extraSecrets?: string[]): string {
  let out = redactIdentifiers(text, extraSecrets)
  out = out.replace(LONG_HEX_PATTERN, "[redacted]")
  out = out.replace(HIGH_ENTROPY_TOKEN_PATTERN, "[redacted]")
  return out
}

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
  return Array.from(new Set(raw.map((x) => normalizeTargetPlain(String(x))).filter(Boolean)))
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
  const addTargets = (diff.add.targets ?? []).map(normalizeTargetPlain).filter(Boolean)
  const addPorts = diff.add.ports ?? []
  const addArtifacts = diff.add.artifacts ?? []
  const curTargets = (diff.current?.targets ?? []).map(normalizeTargetPlain).filter(Boolean)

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

function stripHostCidrInText(text: string): string {
  return text.replace(/\b(\d{1,3}(?:\.\d{1,3}){3})\/32\b/g, "$1")
}

export function formatProposalHeadline(p: ProposalView): string {
  if (p.summary && p.summary.trim()) {
    const clean = stripHostCidrInText(p.summary.trim())
    // Real Go gateway returns summary like "scan 192.168.56.10 on ports 22, 443"
    if (/^(?:Allow|Expand)\b/i.test(clean)) return clean
    return p.kind === "expand" ? `Expand mission to ${clean}` : `Allow agent to ${clean}`
  }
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
 * Determine the latest root grant and whether a context has been permanently revoked.
 * On the real Go gateway, revoking a mission makes revoke FINAL for that session tree:
 * there is no active root grant, and the latest root grant (or root session) has status "revoked".
 */
export function getContextMissionState(ctx?: ContextState | null): {
  activeRootGrant?: GrantView
  latestRootGrant?: GrantView
  isRevoked: boolean
  isExpired: boolean
} {
  if (!ctx) return { isRevoked: false, isExpired: false }
  const rootGrants = ctx.grants.filter(
    (g) => g.owner_session_id === ctx.root_session || g.delegation_depth === 0,
  )
  const activeRootGrant = rootGrants.find((g) => g.status === "active")
  const latestRootGrant = rootGrants.length > 0 ? rootGrants[rootGrants.length - 1] : undefined
  const rootSess = ctx.sessions.find((s) => s.session_id === ctx.root_session)
  const isRevoked =
    rootSess?.status === "revoked" ||
    (!activeRootGrant &&
      latestRootGrant?.status === "revoked" &&
      latestRootGrant?.revoked_reason !== "superseded")
  const isExpired = !activeRootGrant && !isRevoked && latestRootGrant?.status === "expired"
  return { activeRootGrant, latestRootGrant, isRevoked, isExpired }
}

const DENIAL_REASON_MESSAGES: Record<string, string> = {
  declined: "A human operator declined this request.",
  paused: "The human operator has paused this mission.",
  revoked: "Revoked. Start a new OpenCode session to begin a new mission.",
  expired: "The mission or approval request expired.",
  superseded: "The mission was replaced while this request was under review.",
  cancelled: "The user cancelled the pending approval request.",
  outside_ceiling: "The request exceeds the administrator safety ceiling and cannot be approved.",
  outside_scope: "The approved mission scope does not cover this call.",
  scope_narrowed: "The human operator approved a narrower scope that does not cover this call.",
  invalid_call: "Unknown protected tool or invalid tool arguments.",
  invalid_proposal: "The pending approval request did not match this call.",
  approval_unavailable: "The ScopeLock approval service is unavailable; failing closed.",
  audit_unavailable: "ScopeLock could not record the audit decision; failing closed.",
  revocation_unavailable: "ScopeLock could not verify revocation status; failing closed.",
  authorization_unavailable: "ScopeLock could not verify authorization; failing closed.",
  tool_contract_mismatch: "The protected tool definition changed from its pinned contract.",
  invalid_grant: "The issued capability failed verification; failing closed.",
  builtin_guarded: "Blocked by ScopeLock host guard: built-in tools cannot access ScopeLock secrets or control ports.",
  adapter_unreachable: "ScopeLock gateway is unavailable; failing closed.",
  session_unavailable: "ScopeLock could not verify this session's identity; failing closed.",
  adapter_error: "ScopeLock gateway could not complete this request; failing closed.",
}

/**
 * Formats a concise, structured model-facing denial message using an explicit
 * allowlist of denial reasons. Strictly excludes tokens, session IDs, capability
 * handles, grant IDs, proposal IDs, and Datalog.
 */
export function formatModelDenial(params: {
  tool: string
  reason: string
  message?: string
  allowed?: AllowedSummary | null
  extraSecrets?: string[]
}): string {
  const rawReason = String(params.reason ?? "").trim().toLowerCase()
  const allowlisted = Object.prototype.hasOwnProperty.call(DENIAL_REASON_MESSAGES, rawReason)
  const reason = allowlisted ? rawReason : "denied"
  const status = allowlisted
    ? DENIAL_REASON_MESSAGES[rawReason]
    : "Blocked by ScopeLock policy."

  const allowed = params.allowed ?? { targets: [], ports: [], artifacts: [] }
  const payload = {
    scopelock: "denied",
    tool: redactIdentifiers(params.tool, params.extraSecrets),
    reason,
    status: redactIdentifiers(status, params.extraSecrets),
    allowed: {
      targets: (allowed.targets ?? []).map((t) => redactIdentifiers(normalizeTargetPlain(String(t)), params.extraSecrets)),
      ports: (allowed.ports ?? []).filter((p) => Number.isInteger(p)),
      artifacts: (allowed.artifacts ?? []).map((a) => redactIdentifiers(String(a), params.extraSecrets)),
    },
  }
  return redactIdentifiers(JSON.stringify(payload), params.extraSecrets)
}
