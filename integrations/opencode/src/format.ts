import { isDeepStrictEqual } from "node:util"
import type { AllowedSummary, ContextState, GrantView, ProposalView, ScopeDiff, GrantDisplay, DecisionPayload, ScopeV2 } from "./types.ts"

const ID_PATTERN = /\b(?:ctx|cap|grant|slsess|prop|sess)_[a-zA-Z0-9_-]+\b/g
// Pure hex runs >= 40 chars, preserving explicit sha256:/sha-256: hashes in artifact text
const LONG_HEX_PATTERN = /(?<!sha256:|sha-256:)\b[0-9a-fA-F]{40,}\b/g
// High-entropy opaque tokens (>= 32 chars, no '/', must contain upper + lower + digits)
const HIGH_ENTROPY_TOKEN_PATTERN =
  /(?<![A-Za-z0-9+_=/-])(?=[A-Za-z0-9+_=-]*[A-Z])(?=[A-Za-z0-9+_=-]*[a-z])(?=[A-Za-z0-9+_=-]*[0-9])[A-Za-z0-9+_=-]{32,}={0,2}(?![A-Za-z0-9+_=/-])/g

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

const primitives = new Set(["cidr", "int_set", "port_list", "id_set", "repo", "path_prefix", "abs_path_prefix", "url_prefix", "git_ref", "hostname", "enum", "exact"])

function checkPrimitive(name: string, full: boolean) {
  if (name === "exact" && !full) throw new Error("This primitive requires full review")
  if (!primitives.has(name)) throw new Error("Unsupported approval primitive")
}

function checkScope(scope: ScopeV2, full: boolean) {
  for (const grant of scope.grants) {
    for (const c of Object.values(grant.constraints)) checkPrimitive(c.primitive, full)
  }
}

function grantLines(g: GrantDisplay): string[] {
  return [
    g.verb + " (" + g.op + ")",
    ...g.fields.map((f) => "  " + f.field + " [" + f.primitive + "] " + JSON.stringify(f.display)),
  ]
}

export function formatScopePlain(grants: GrantDisplay[]): string {
  return grants.map((g) => [g.verb, "(" + g.op + ")", ...g.fields.map((f) => f.field + " " + f.display.join(", "))].join(" ")).join(" | ") || "no scope"
}

export function formatDiffLines(diff: ScopeDiff): string[] {
  if (diff.mode === "full" && diff.full) {
    checkScope(JSON.parse(diff.full), true)
    return [diff.full]
  }
  if (diff.mode !== "diff") throw new Error("Incomplete approval card")
  for (const grant of [...diff.current, ...diff.add]) {
    for (const f of grant.fields) checkPrimitive(f.primitive, false)
  }
  return [
    ...diff.add.flatMap((grant) => {
      const [title, ...fields] = grantLines(grant)
      return ["+ " + title, ...fields]
    }),
    ...diff.changes.map((c) => c.field + " " + (c.before ? c.before + " → " : "") + c.after),
  ]
}

const FRIENDLY_LABELS: Record<string, string> = {
  abs_path_prefix: "Folder",
  path_prefix: "Folder",
  url_prefix: "Site",
  cidr: "Targets",
  hostname: "Targets",
  int_set: "Ports",
  port_list: "Ports",
  repo: "Repository",
  git_ref: "Branch",
}

function friendlyLabel(field: string, primitiveName: string, count: number): string {
  const base = FRIENDLY_LABELS[primitiveName]
  if (base) return base === "Folder" && count > 1 ? "Folders" : base
  return field.charAt(0).toUpperCase() + field.slice(1)
}

function shortenHome(value: string, home?: string): string {
  if (!home) return value
  const quoted = value.length >= 2 && value.startsWith('"') && value.endsWith('"')
  const inner = quoted ? value.slice(1, -1) : value
  const prefix = home.length > 1 ? home.replace(/\/+$/, "") : home
  let out = inner
  if (inner === prefix) out = "~"
  else if (inner.startsWith(prefix + "/")) out = "~" + inner.slice(prefix.length)
  return quoted ? '"' + out + '"' : out
}

function localHHMM(value: string): string | null {
  const ms = Date.parse(value)
  if (!Number.isFinite(ms)) return null
  const d = new Date(ms)
  return String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0")
}

function formatExpiry(before: string, after: string, now: number): string {
  const end = Date.parse(after)
  const start = before ? localHHMM(before) : null
  const newTime = localHHMM(after)
  if (!Number.isFinite(end) || !newTime) return after
  const seconds = Math.max(0, Math.floor((end - now) / 1000))
  const when = start ? `${start} → ${newTime}` : newTime
  return `${when} (in ${formatDurationLabel(seconds)})`
}

function authorityIntro(diff: ScopeDiff): string {
  return diff.current.length > 0 ? "The agent is asking for more access:" : "The agent is asking permission to:"
}

function friendlyFields(grant: GrantDisplay, home?: string) {
  return grant.fields.map((f) => ({
    label: friendlyLabel(f.field, f.primitive, f.display.length),
    value: f.display.map((v) => shortenHome(v, home)).join(", "),
  }))
}

function friendlyChanges(diff: ScopeDiff, home?: string) {
  return diff.changes.filter((c) => c.field !== "expiry" && c.before).map((c) =>
    `Changes ${c.field}: ${shortenHome(c.before, home)} → ${shortenHome(c.after, home)}`)
}

export function formatFriendlyLines(diff: ScopeDiff, home?: string): string[] {
  const raw = formatDiffLines(diff)
  if (diff.mode === "full") return raw
  const homeDir = home ?? process.env.HOME
  const lines: string[] = []
  if (diff.add.length > 0 || diff.current.length > 0) {
    lines.push(authorityIntro(diff))
  }
  for (const grant of diff.add) {
    lines.push("• " + grant.verb + "  (" + grant.op + ")")
    for (const { label, value } of friendlyFields(grant, homeDir)) {
      lines.push(`    ${label}: ${value}`)
    }
  }
  const expiry = diff.changes.find((c) => c.field === "expiry")
  if (expiry) lines.push("Mission ends: " + formatExpiry(expiry.before, expiry.after, Date.now()))
  lines.push(...friendlyChanges(diff, homeDir))
  return lines
}

// Bounds may include Go-quoted enum strings containing delimiters, brackets, or escapes.
const verbNote = /([A-Za-z][A-Za-z0-9_]{0,63}): (?:never sent|not restricted by ScopeLock \(bounded: ((?:[^"();\r\n]|"(?:[^"\\\r\n]|\\.)*")+)\))/
const noteList = new RegExp(`^(?:${verbNote.source})(?:; ${verbNote.source})*$`)

export function parseVerbNotes(verb: string) {
  const neverSent: string[] = []
  const notRestricted: Array<{ name: string; bounds: string }> = []
  let start = -1
  let depth = 0
  for (const { 0: token, index } of verb.matchAll(/"(?:[^"\\]|\\.)*"|\[|\]/g)) {
    if (token === "[") {
      if (depth === 0) start = index
      depth++
    } else if (token === "]" && depth > 0) {
      depth--
      if (depth === 0 && index !== verb.length - 1) start = -1
    }
  }
  if (depth !== 0 || start < 2 || verb[start - 1] !== " ") return { title: verb, neverSent, notRestricted }

  const notes = verb.slice(start + 1, -1)
  if (noteList.exec(notes)?.[0] !== notes) return { title: verb, neverSent, notRestricted }
  for (const [, name, bounds] of notes.matchAll(new RegExp(verbNote, "g"))) {
    if (bounds === undefined) neverSent.push(name)
    else notRestricted.push({ name, bounds })
  }
  return { title: verb.slice(0, start - 1), neverSent, notRestricted }
}

// OpenCode runs on Bun, whose width calculation accounts for wide terminal glyphs.
const bun = (globalThis as { Bun?: { stringWidth: (text: string) => number } }).Bun
const graphemes = new Intl.Segmenter()
export function terminalWidth(text: string): number {
  return bun?.stringWidth(text) ?? Array.from(text).length
}

export function wrapText(text: string, width: number, firstPrefix = "", continuation = firstPrefix): string[] {
  const lines: string[] = []
  let prefix = firstPrefix
  for (const paragraph of text.split(/\r?\n/)) {
    let remaining = paragraph.trimEnd()
    do {
      const available = Math.max(1, width - terminalWidth(prefix))
      if (terminalWidth(remaining) <= available) {
        lines.push(prefix + remaining)
        break
      }
      let end = 0
      let cells = 0
      let space = 0
      let slash = 0
      for (const { segment: char } of graphemes.segment(remaining)) {
        if (/\s/u.test(char) && end > 0) space = end
        cells += terminalWidth(char)
        if (cells > available && end > 0) break
        end += char.length
        if (char === "/" && end > 1) slash = end
      }
      const cut = space || slash || end
      lines.push(prefix + remaining.slice(0, cut).trimEnd())
      remaining = remaining.slice(cut).trimStart()
      prefix = continuation
    } while (remaining)
    prefix = continuation
  }
  return lines
}

export interface MissionCardLine {
  text: string
  tone?: "muted" | "warning"
  op?: string
}

export function formatMissionCardLines(diff: ScopeDiff, width: number, home = process.env.HOME, now = Date.now()): MissionCardLine[] {
  const raw = formatDiffLines(diff)
  if (diff.mode === "full") return raw.map((text) => ({ text }))

  const lines: MissionCardLine[] = []
  if (diff.add.length > 0 || diff.current.length > 0) {
    lines.push(...wrapText(authorityIntro(diff), width).map((text) => ({ text })))
  }
  for (const grant of diff.add) {
    lines.push({ text: "" })
    const { title, neverSent, notRestricted } = parseVerbNotes(grant.verb)
    const heading = wrapText(title, width, "• ", "  ").map((text): MissionCardLine => ({ text }))
    const last = heading[heading.length - 1]
    if (terminalWidth(last.text) + 2 + terminalWidth(grant.op) <= width) {
      last.op = grant.op
    } else {
      heading.push(...wrapText(grant.op, width, "  ").map((text): MissionCardLine => ({ text, tone: "muted" })))
    }
    lines.push(...heading)

    const fields: Array<{ label: string; value: string; tone?: MissionCardLine["tone"] }> = friendlyFields(grant, home)
    if (neverSent.length) fields.push({ label: "Never sent", value: neverSent.join(", "), tone: "muted" })
    for (const { name, bounds } of notRestricted) {
      fields.push({ label: "Not restricted", value: `${name} (bounded: ${bounds})`, tone: "warning" })
    }
    const indent = "    "
    const maxLabelWidth = Math.max(14, Math.floor(width / 2) - indent.length - 2)
    const labelWidths = fields.map(({ label }) => terminalWidth(label))
    const labelWidth = Math.max(0, ...labelWidths.filter((size) => size <= maxLabelWidth))
    const valueColumn = indent.length + labelWidth + 2
    for (const [i, { label, value, tone }] of fields.entries()) {
      // Very long labels get their own row so there is room to read the value.
      if (labelWidths[i] > labelWidth || valueColumn >= width) {
        lines.push(...wrapText(label, width, indent).map((text) => ({ text, tone })))
        lines.push(...wrapText(value, width, indent + "  ").map((text) => ({ text, tone })))
      } else {
        const prefix = indent + label + " ".repeat(labelWidth - labelWidths[i] + 2)
        lines.push(...wrapText(value, width, prefix, " ".repeat(valueColumn)).map((text) => ({ text, tone })))
      }
    }
  }
  const changes = friendlyChanges(diff, home)
  if (lines.length && changes.length) lines.push({ text: "" })
  for (const change of changes) lines.push(...wrapText(change, width).map((text) => ({ text })))
  const expiry = diff.changes.find((c) => c.field === "expiry")
  if (expiry) {
    if (lines.length) lines.push({ text: "" })
    const prefix = "Mission ends  "
    lines.push(...wrapText(formatExpiry(expiry.before, expiry.after, now), width, prefix, " ".repeat(prefix.length)).map((text) => ({ text })))
  }
  return lines
}

export function shortDigest(digest: string): string {
  if (!/^sha256:[0-9a-f]{64}$/.test(digest)) throw new Error("Missing or invalid scope digest")
  return digest.slice(0, 19)
}

export function decision(p: ProposalView, approve: boolean, edited?: ScopeV2): DecisionPayload {
  shortDigest(p.digest)
  if (approve || edited) {
    formatDiffLines(p.diff)
    const full = p.diff.mode === "full"
    checkScope(p.proposed_scope, full)
    if (p.base_scope) checkScope(p.base_scope, full)
    if (edited) checkScope(edited, false)
    // Go sorts object keys in canonical JSON but emits the proposal in struct order.
    if (full && !isDeepStrictEqual(JSON.parse(p.diff.full!), p.proposed_scope)) {
      throw new Error("Full card does not match proposal")
    }
  }
  if (edited) {
    if (approve || p.diff.mode === "full") throw new Error("Review the entire proposal first")
    return { proposal_id: p.proposal_id, digest: p.digest, approve: false, edited_scope: edited }
  }
  return { proposal_id: p.proposal_id, digest: p.digest, approve }
}

// Each option removes authority from a single new grant or tightens one scalar.
// The issuer normalizes the result and returns a new card for a separate decision.
export function narrowingOptions(p: ProposalView, now = Date.now()) {
  const options: Array<{ label: string; apply: () => ScopeV2 }> = []
  if (p.diff.mode !== "diff") return options
  const scope = p.proposed_scope
  function offer(label: string, change: (s: ScopeV2) => void) {
    options.push({ label, apply: () => {
      const draft = structuredClone(scope)
      change(draft)
      return draft
    } })
  }
  scope.grants.forEach((grant, i) => {
    if (p.base_scope?.grants.some((g) => JSON.stringify(g) === JSON.stringify(grant))) return
    const name = grant.tool.upstream + "/" + grant.tool.tool + " #" + (i + 1)
    if (scope.grants.length > 1) offer("Remove " + name, (s) => s.grants.splice(i, 1))
    for (const [key, c] of Object.entries(grant.constraints)) {
      if (c.values.length <= 1) continue
      c.values.forEach((value, j) => offer("Remove " + key + " " + JSON.stringify(value) + " from " + name,
        (s) => s.grants[i].constraints[key].values.splice(j, 1)))
    }
  })
  const depth = scope.max_delegation_depth
  if (depth && depth > 0) offer("Reduce delegation depth to " + (depth - 1), (s) => { s.max_delegation_depth = depth - 1 })
  const shorter = Date.parse(scope.not_after) - 60000
  if (shorter > now + 10000) offer("Shorten expiry by one minute", (s) => { s.not_after = new Date(shorter).toISOString() })
  return options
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
  return seconds >= 60 ? formatCountdown(seconds) : `${seconds}s`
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
  outside_agent_ceiling: "This call exceeds the configured limits for the helper or one of its parent agents.",
  unknown_agent: "ScopeLock could not match this helper to a configured agent ceiling.",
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

  const allowed = params.allowed ?? []
  const payload = {
    scopelock: "denied",
    tool: redactIdentifiers(params.tool, params.extraSecrets),
    reason,
    status: redactIdentifiers(status, params.extraSecrets),
    allowed: allowed.map(({ op, verb, fields }) => ({
      op, verb, fields: fields.map(({ field, primitive, display }) => ({ field, primitive, display })),
    })),
  }
  return redactIdentifiers(JSON.stringify(payload), params.extraSecrets)
}

const UNKNOWN_REASON_MESSAGES: Record<string, string> = {
  internal_error: "ScopeLock hit an internal error after dispatching this call.",
  audit_unavailable: "ScopeLock could not record the post-dispatch audit decision.",
}

/**
 * Formats a model-facing message for an adapter `status: "unknown"`
 * response. The call was dispatched and may have executed; the model must
 * not blindly retry it.
 */
export function formatModelUnknown(params: {
  tool: string
  reason?: string
  message?: string
  extraSecrets?: string[]
}): string {
  const rawReason = String(params.reason ?? "").trim().toLowerCase()
  const reason = Object.prototype.hasOwnProperty.call(UNKNOWN_REASON_MESSAGES, rawReason)
    ? rawReason
    : "execution_unknown"
  const payload = {
    scopelock: "unknown",
    tool: redactIdentifiers(params.tool, params.extraSecrets),
    reason,
    status: "Outcome UNKNOWN: the call MAY have executed. Do not blindly retry; check the current state first or ask the user before retrying.",
    detail: redactIdentifiers(
      (UNKNOWN_REASON_MESSAGES[reason] ?? "ScopeLock could not confirm whether this call executed.") +
        (params.message ? " " + params.message : ""),
      params.extraSecrets,
    ),
  }
  return redactIdentifiers(JSON.stringify(payload), params.extraSecrets)
}
