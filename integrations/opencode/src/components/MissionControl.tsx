import { useKeyboard } from "@opentui/solid"
import { For, Show, createMemo, createSignal, onCleanup, onMount } from "solid-js"
import {
  formatCountdown,
  formatScopePlain,
  formatTimeShort,
  getContextMissionState,
  remainingSecondsFromIso,
} from "../format.ts"
import type { ContextState, GrantView, ProposalView, SessionView, TimelineEvent } from "../types.ts"

const BOLD = 1
const DIM = 2

export interface ActionFeedback {
  ok: boolean
  message: string
}

export interface MissionControlProps {
  contexts: () => ContextState[]
  events: () => TimelineEvent[]
  currentHostSessionId: () => string
  connected: () => boolean
  theme: any
  keymap: any
  onPause: (contextId: string) => Promise<ActionFeedback>
  onResume: (contextId: string) => Promise<ActionFeedback>
  onRevoke: (contextId: string, capabilityId?: string) => Promise<ActionFeedback>
  onReviewPending: (proposal: ProposalView) => void
  onClose: () => void
}

function eventIcon(kind: string): { glyph: string; tone: "success" | "warning" | "error" | "info" | "muted" } {
  switch (kind) {
    case "approved":
    case "proposal_approved":
      return { glyph: "✓", tone: "success" }
    case "executed":
    case "tool_executed":
      return { glyph: "⚡", tone: "info" }
    case "pending":
    case "proposal_created":
      return { glyph: "🛡", tone: "warning" }
    case "delegated":
    case "attenuated":
    case "child_attenuated":
      return { glyph: "↳", tone: "info" }
    case "superseded":
      return { glyph: "↻", tone: "info" }
    case "paused":
    case "context_paused":
      return { glyph: "⏸", tone: "warning" }
    case "resumed":
    case "context_resumed":
      return { glyph: "▶", tone: "success" }
    case "session":
    case "registered":
    case "session_registered":
      return { glyph: "●", tone: "info" }
    case "closed":
    case "session_closed":
      return { glyph: "○", tone: "muted" }
    case "denied":
    case "declined":
    case "revoked":
    case "expired":
    case "cancelled":
    case "outside_ceiling":
    case "outside_scope":
    case "approval_unavailable":
    case "invalid_grant":
    case "revocation_unavailable":
    case "proposal_denied":
    case "proposal_cancelled":
    case "call_denied":
    case "mission_revoked":
    case "grant_expired":
      return { glyph: "✗", tone: "error" }
    default:
      return { glyph: "·", tone: "muted" }
  }
}

function cleanEventSummary(summary: string): string {
  return String(summary ?? "").replace(/\b(\d{1,3}(?:\.\d{1,3}){3})\/32\b/g, "$1")
}

function MissionField(props: { label: string; value: string; color: any; labelColor: any }) {
  return (
    <box flexDirection="row" gap={2}>
      <text fg={props.labelColor} width={15} flexShrink={0}>{props.label}</text>
      <text fg={props.color} flexGrow={1} flexShrink={1} minWidth={0}>{props.value}</text>
    </box>
  )
}

interface TreeNode {
  session: SessionView
  depth: number
  isLast: boolean
  activeGrants: GrantView[]
}

function buildSessionTree(ctx: ContextState): TreeNode[] {
  const byParent = new Map<string, SessionView[]>()
  const roots: SessionView[] = []

  for (const s of ctx.sessions) {
    if (!s.parent_session_id) {
      roots.push(s)
    } else {
      const list = byParent.get(s.parent_session_id) ?? []
      list.push(s)
      byParent.set(s.parent_session_id, list)
    }
  }

  const out: TreeNode[] = []
  const visit = (s: SessionView, depth: number, isLast: boolean) => {
    const activeGrants = ctx.grants.filter(
      (g) => g.owner_session_id === s.session_id && g.status === "active",
    )
    out.push({ session: s, depth, isLast, activeGrants })
    const children = byParent.get(s.session_id) ?? []
    children.forEach((child, i) => visit(child, depth + 1, i === children.length - 1))
  }

  roots.forEach((r, i) => visit(r, 0, i === roots.length - 1))
  // Include any orphan sessions safely
  const visited = new Set(out.map((n) => n.session.session_id))
  for (const s of ctx.sessions) {
    if (!visited.has(s.session_id)) {
      visit(s, 0, true)
    }
  }
  return out
}

export function MissionControl(props: MissionControlProps) {
  const [selectedIdx, setSelectedIdx] = createSignal(0)
  const [showDetails, setShowDetails] = createSignal(false)
  const [confirmRevoke, setConfirmRevoke] = createSignal(false)
  const [scrollOffset, setScrollOffset] = createSignal(0)
  const [actionBusy, setActionBusy] = createSignal(false)
  const [feedback, setFeedback] = createSignal<ActionFeedback | null>(null)
  const [nowTick, setNowTick] = createSignal(Date.now())

  onMount(() => {
    // Select context matching the currently open OpenCode session if present
    const curHostSid = props.currentHostSessionId()
    if (curHostSid) {
      const idx = props.contexts().findIndex((c) =>
        c.sessions.some((s) => s.host_session_id === curHostSid),
      )
      if (idx >= 0) setSelectedIdx(idx)
    }
    const timer = setInterval(() => setNowTick(Date.now()), 1000)
    onCleanup(() => clearInterval(timer))
  })

  const pickColor = (val: unknown, fallback: string): any => {
    if (typeof val === "string" && val.length > 0) return val
    if (val && typeof val === "object") {
      if ("r" in val && "g" in val && "b" in val) return val
      if ("base" in val) return pickColor((val as any).base, fallback)
    }
    return fallback
  }

  const colors = createMemo(() => {
    const t = props.theme
    return {
      text: pickColor(t?.text?.base, "#f8f8f2"),
      muted: pickColor(t?.text?.muted, "#8b949e"),
      border: pickColor(t?.border?.base, "#44475a"),
      bgRaised: pickColor(t?.background?.raised?.base, "#21262d"),
      bgHigh: pickColor(t?.background?.raised?.high, "#2d333b"),
      success: pickColor(t?.text?.feedback?.success?.base, "#3fb950"),
      warning: pickColor(t?.text?.feedback?.warning?.base, "#d29922"),
      error: pickColor(t?.text?.feedback?.error?.base, "#f85149"),
      info: pickColor(t?.text?.feedback?.info?.base, "#58a6ff"),
      accentBg: pickColor(t?.background?.action?.primary?.focused, "#238636"),
      accentFg: pickColor(t?.text?.action?.primary?.focused, "#ffffff"),
      dangerBg: pickColor(t?.background?.action?.destructive, "#da3633"),
    }
  })

  const selectedContext = createMemo<ContextState | undefined>(() => {
    const list = props.contexts()
    if (list.length === 0) return undefined
    const i = Math.min(selectedIdx(), list.length - 1)
    return list[Math.max(0, i)]
  })

  const missionState = createMemo(() => getContextMissionState(selectedContext()))

  const activeRootGrant = createMemo<GrantView | undefined>(() => missionState().activeRootGrant)

  const rootRemaining = createMemo(() => {
    nowTick()
    const g = activeRootGrant()
    if (!g) return 0
    return remainingSecondsFromIso(g.expires_at, g.remaining_seconds)
  })

  const treeNodes = createMemo<TreeNode[]>(() => {
    const ctx = selectedContext()
    return ctx ? buildSessionTree(ctx) : []
  })

  const contextEvents = createMemo<TimelineEvent[]>(() => {
    const ctx = selectedContext()
    const all = props.events()
    const filtered = ctx ? all.filter((e) => !e.context_id || e.context_id === ctx.context_id) : all
    return [...filtered].reverse()
  })

  const VISIBLE_EVENTS = 6
  const visibleEvents = createMemo(() => {
    const list = contextEvents()
    const maxOffset = Math.max(0, list.length - VISIBLE_EVENTS)
    const off = Math.min(scrollOffset(), maxOffset)
    return list.slice(off, off + VISIBLE_EVENTS)
  })

  const missionStatusBadge = createMemo(() => {
    const ctx = selectedContext()
    if (!ctx) return { label: "○ NO SESSION", color: colors().muted }
    if (missionState().isRevoked) return { label: "✗ REVOKED", color: colors().error }
    if (ctx.paused) return { label: "⏸ PAUSED", color: colors().warning }
    if (ctx.pending.length > 0) return { label: `⏳ PENDING (${ctx.pending.length})`, color: colors().warning }
    if (activeRootGrant()) return { label: "● ACTIVE", color: colors().success }
    if (missionState().isExpired) return { label: "○ EXPIRED", color: colors().muted }
    return { label: "○ NO MISSION", color: colors().muted }
  })

  async function togglePause() {
    const ctx = selectedContext()
    if (!ctx || actionBusy() || missionState().isRevoked) return
    setFeedback(null)
    setActionBusy(true)
    try {
      const res = ctx.paused
        ? await props.onResume(ctx.context_id)
        : await props.onPause(ctx.context_id)
      setFeedback(res)
    } finally {
      setActionBusy(false)
    }
  }

  async function doRevoke() {
    const ctx = selectedContext()
    if (!ctx || actionBusy() || missionState().isRevoked) return
    setConfirmRevoke(false)
    setFeedback(null)
    setActionBusy(true)
    try {
      const res = await props.onRevoke(ctx.context_id, activeRootGrant()?.capability_id)
      setFeedback(res)
    } finally {
      setActionBusy(false)
    }
  }

  props.keymap?.layer?.(() => ({
    mode: "modal",
    priority: 10,
    commands: [
      {
        bind: "escape",
        title: "Close Mission Control",
        group: "ScopeLock",
        run: () => {
          if (confirmRevoke()) {
            setConfirmRevoke(false)
            return
          }
          props.onClose()
        },
      },
    ],
  }))

  useKeyboard((ev: any) => {
    const name = String(ev?.name ?? "")

    if (confirmRevoke()) {
      if (name === "y" || name === "return" || name === "enter") {
        void doRevoke()
      } else if (name === "n" || name === "escape") {
        setConfirmRevoke(false)
      }
      return
    }

    if (name === "escape" || name === "q") {
      props.onClose()
      return
    }
    if (name === "d") {
      setShowDetails((v) => !v)
      return
    }
    if (name === "p") {
      if (!missionState().isRevoked) {
        void togglePause()
      }
      return
    }
    if (name === "r") {
      const ctx = selectedContext()
      if (ctx && !missionState().isRevoked && (activeRootGrant() || ctx.pending.length > 0)) {
        setConfirmRevoke(true)
      }
      return
    }
    if (name === "a") {
      const ctx = selectedContext()
      if (ctx && ctx.pending.length > 0) {
        props.onReviewPending(ctx.pending[0])
      }
      return
    }
    if (name === "tab" || name === "]") {
      const count = props.contexts().length
      if (count > 1) {
        setSelectedIdx((i) => (i + 1) % count)
        setScrollOffset(0)
        setFeedback(null)
      }
      return
    }
    if (name === "[") {
      const count = props.contexts().length
      if (count > 1) {
        setSelectedIdx((i) => (i - 1 + count) % count)
        setScrollOffset(0)
        setFeedback(null)
      }
      return
    }
    if (name === "down" || name === "j") {
      const maxOff = Math.max(0, contextEvents().length - VISIBLE_EVENTS)
      setScrollOffset((o) => Math.min(maxOff, o + 1))
      return
    }
    if (name === "up" || name === "k") {
      setScrollOffset((o) => Math.max(0, o - 1))
      return
    }
  })

  return (
    <box flexDirection="column" gap={1} paddingLeft={2} paddingRight={2} paddingTop={1} paddingBottom={1}>
      {/* Header */}
      <box flexDirection="row" justifyContent="space-between" alignItems="center">
        <box flexDirection="row" gap={2} alignItems="center">
          <text fg={colors().info} attributes={BOLD}>
            🛡  ScopeLock Mission Control
          </text>
          <text fg={props.connected() ? colors().success : colors().error}>
            {props.connected() ? "● connected" : "● offline"}
          </text>
        </box>
        <text fg={colors().muted}>[Esc] Close</text>
      </box>
      <box border={["top"]} borderColor={colors().border} height={1} flexShrink={0} />

      {/* Multi-context switcher */}
      <Show when={props.contexts().length > 1}>
        <box flexDirection="row" gap={1}>
          <For each={props.contexts()}>
            {(c, idx) => {
              const root = c.sessions.find((s) => s.session_id === c.root_session)
              const label = root?.title || `Mission ${idx() + 1}`
              const active = () => idx() === selectedIdx()
              return (
                <box
                  paddingLeft={1}
                  paddingRight={1}
                  backgroundColor={active() ? colors().info : colors().bgRaised}
                  onMouseUp={() => {
                    setSelectedIdx(idx())
                    setScrollOffset(0)
                  }}
                >
                  <text fg={active() ? colors().accentFg : colors().muted} attributes={active() ? BOLD : 0}>
                    {label}
                  </text>
                </box>
              )
            }}
          </For>
          <text fg={colors().muted}>[Tab] switch</text>
        </box>
      </Show>

      {/* Current Mission Overview */}
      <Show
        when={selectedContext()}
        fallback={
          <box
            paddingLeft={2}
            paddingRight={2}
            paddingTop={1}
            paddingBottom={1}
            backgroundColor={colors().bgRaised}
            border
            borderStyle="rounded"
            borderColor={colors().border}
          >
            <text fg={colors().muted}>
              No active ScopeLock sessions yet. Send a prompt that uses a protected tool to start a mission.
            </text>
          </box>
        }
      >
        {(ctx) => (
          <>
            <box
              flexDirection="column"
              gap={0}
              paddingLeft={2}
              paddingRight={2}
              paddingTop={0}
              paddingBottom={0}
              backgroundColor={colors().bgRaised}
              border
              borderStyle="rounded"
              borderColor={
                missionState().isRevoked
                  ? colors().error
                  : ctx().paused
                    ? colors().warning
                    : activeRootGrant()
                      ? colors().success
                      : colors().border
              }
            >
              <text fg={missionStatusBadge().color} attributes={BOLD} marginBottom={1}>
                {missionStatusBadge().label}
              </text>
              <Show when={activeRootGrant()}>
                <MissionField label="Time left" value={formatCountdown(rootRemaining())} labelColor={colors().muted} color={colors().text} />
              </Show>
              <Show
                when={!missionState().isRevoked}
                fallback={<text fg={colors().error}>Revoked. Start a new OpenCode session to begin a new mission.</text>}
              >
                <MissionField
                  label="Allowed scope"
                  value={activeRootGrant()
                    ? formatScopePlain(activeRootGrant()!.display)
                    : "none (agent will ask before using protected tools)"}
                  labelColor={colors().muted}
                  color={colors().text}
                />
              </Show>

              <Show when={ctx().pending.length > 0}>
                <MissionField
                  label="Pending request"
                  value={ctx().pending[0].summary}
                  labelColor={colors().warning}
                  color={colors().warning}
                />
              </Show>

              <Show when={feedback()}>
                {(fb) => (
                  <text fg={fb().ok ? colors().success : colors().error} attributes={BOLD}>
                    {fb().ok ? `✓ ${fb().message}` : `✗ ${fb().message}`}
                  </text>
                )}
              </Show>

              <Show when={showDetails()}>
                <box flexDirection="column" paddingTop={1}>
                  <MissionField label="Context ID:" value={ctx().context_id} labelColor={colors().muted} color={colors().muted} />
                  <Show when={activeRootGrant()}>
                    {(grant) => <>
                      <MissionField label="Grant ID:" value={grant().grant_id} labelColor={colors().muted} color={colors().muted} />
                      <MissionField label="Capability ID:" value={grant().capability_id} labelColor={colors().muted} color={colors().muted} />
                    </>}
                  </Show>
                </box>
              </Show>

              {/* Action controls */}
              <Show
                when={!confirmRevoke()}
                fallback={
                  <box flexDirection="row" gap={2} paddingTop={1}>
                    <text fg={colors().error} attributes={BOLD}>
                      Revoke mission and all helper grants?
                    </text>
                    <box
                      paddingLeft={1}
                      paddingRight={1}
                      backgroundColor={colors().dangerBg}
                      onMouseUp={() => void doRevoke()}
                    >
                      <text fg={colors().accentFg} attributes={BOLD}>
                        [y] Yes, revoke
                      </text>
                    </box>
                    <box
                      paddingLeft={1}
                      paddingRight={1}
                      backgroundColor={colors().bgHigh}
                      onMouseUp={() => setConfirmRevoke(false)}
                    >
                      <text fg={colors().text}>[n] Cancel</text>
                    </box>
                  </box>
                }
              >
                <box flexDirection="row" gap={2} paddingTop={1}>
                  <Show when={!missionState().isRevoked}>
                    <box
                      paddingLeft={1}
                      paddingRight={1}
                      backgroundColor={ctx().paused ? colors().accentBg : colors().bgHigh}
                      onMouseUp={() => void togglePause()}
                    >
                      <text fg={ctx().paused ? colors().accentFg : colors().warning} attributes={BOLD}>
                        {ctx().paused ? "[p] Resume" : "[p] Pause"}
                      </text>
                    </box>
                  </Show>
                  <Show when={!missionState().isRevoked && (activeRootGrant() || ctx().pending.length > 0)}>
                    <box
                      paddingLeft={1}
                      paddingRight={1}
                      backgroundColor={colors().bgHigh}
                      onMouseUp={() => setConfirmRevoke(true)}
                    >
                      <text fg={colors().error} attributes={BOLD}>
                        [r] Revoke
                      </text>
                    </box>
                  </Show>
                  <Show when={ctx().pending.length > 0}>
                    <box
                      paddingLeft={1}
                      paddingRight={1}
                      backgroundColor={colors().accentBg}
                      onMouseUp={() => props.onReviewPending(ctx().pending[0])}
                    >
                      <text fg={colors().accentFg} attributes={BOLD}>
                        [a] Review pending
                      </text>
                    </box>
                  </Show>
                  <box
                    paddingLeft={1}
                    paddingRight={1}
                    backgroundColor={colors().bgHigh}
                    onMouseUp={() => setShowDetails((v) => !v)}
                  >
                    <text fg={colors().muted}>
                      {showDetails() ? "[d] Hide IDs" : "[d] Details"}
                    </text>
                  </box>
                </box>
              </Show>
            </box>

            {/* Session Tree (Helpers under Parents) */}
            <box flexDirection="column" paddingLeft={1} paddingRight={1}>
              <text fg={colors().muted} attributes={BOLD}>
                SESSION TREE
              </text>
              <box flexDirection="column">
                <box border={["top"]} borderColor={colors().border} height={1} flexShrink={0} />
                <For each={treeNodes()}>
                  {(node) => {
                    const indent = node.depth === 0 ? "" : "  ".repeat(node.depth - 1) + (node.isLast ? "└─ " : "├─ ")
                    const isWorker = node.session.role === "worker"
                    const dot = node.session.status === "active" ? "●" : "○"
                    const dotColor = node.session.status === "active" ? colors().success : colors().muted
                    const label = node.session.title || (isWorker ? "Helper Agent" : "Main Agent")
                    const primaryGrant = node.activeGrants[0]
                    const rem = () => {
                      nowTick()
                      return primaryGrant
                        ? formatCountdown(remainingSecondsFromIso(primaryGrant.expires_at, primaryGrant.remaining_seconds))
                        : ""
                    }
                    const scopeSummary = primaryGrant
                      ? isWorker
                        ? `narrowed: ${formatScopePlain(primaryGrant.display)} · ${rem()}`
                        : `mission: ${formatScopePlain(primaryGrant.display)} · ${rem()}`
                      : "no active grant"
                    return (
                      <box flexDirection="column">
                        <box flexDirection="row" gap={2}>
                          <box flexDirection="row" width="44%" gap={1}>
                            <Show when={indent}><text fg={colors().muted} flexShrink={0}>{indent}</text></Show>
                            <text fg={dotColor} flexShrink={0}>{dot}</text>
                            <text fg={colors().text} attributes={isWorker ? 0 : BOLD} flexShrink={1} minWidth={0}>
                              {label} {isWorker ? "(helper)" : "(root)"}
                            </text>
                          </box>
                          <text
                            fg={primaryGrant ? (isWorker ? colors().info : colors().success) : colors().muted}
                            flexGrow={1}
                            flexShrink={1}
                            minWidth={0}
                          >
                            {scopeSummary}
                          </text>
                        </box>
                        <Show when={showDetails()}>
                          <text fg={colors().muted} attributes={DIM}>
                            {`${"  ".repeat(node.depth + 1)}session=${node.session.session_id}${primaryGrant ? ` grant=${primaryGrant.grant_id}` : ""}`}
                          </text>
                        </Show>
                      </box>
                    )
                  }}
                </For>
              </box>
            </box>
          </>
        )}
      </Show>

      {/* Plain-Language Activity Timeline */}
      <box flexDirection="column" paddingLeft={1} paddingRight={1}>
        <box flexDirection="row" justifyContent="space-between">
          <text fg={colors().muted} attributes={BOLD}>
            ACTIVITY TIMELINE
          </text>
          <text fg={colors().muted}>
            {contextEvents().length > VISIBLE_EVENTS
              ? `${scrollOffset() + 1}-${Math.min(scrollOffset() + VISIBLE_EVENTS, contextEvents().length)} of ${contextEvents().length} (↑/↓ scroll)`
              : `${contextEvents().length} event${contextEvents().length === 1 ? "" : "s"}`}
          </text>
        </box>
        <box border={["top"]} borderColor={colors().border} height={1} flexShrink={0} />
        <box flexDirection="column">
          <Show
            when={visibleEvents().length > 0}
            fallback={<text fg={colors().muted}>No ScopeLock activity recorded yet.</text>}
          >
            <For each={visibleEvents()}>
              {(ev) => {
                const icon = eventIcon(ev.kind)
                const iconColor = colors()[icon.tone]
                return (
                  <box flexDirection="row" gap={1}>
                    <text fg={colors().muted} width={8} flexShrink={0}>
                      {formatTimeShort(ev.t)}
                    </text>
                    <text fg={iconColor} width={2} flexShrink={0} attributes={BOLD}>
                      {icon.glyph}
                    </text>
                    <text fg={colors().text} flexGrow={1} flexShrink={1} minWidth={0}>{cleanEventSummary(ev.summary)}</text>
                  </box>
                )
              }}
            </For>
          </Show>
        </box>
      </box>

      {/* Footer key legend */}
      <box flexDirection="row" justifyContent="space-between">
        <text fg={colors().muted}>
          p pause/resume · r revoke · d details · j/k scroll · Esc close
        </text>
        <text fg={colors().muted}>Alt+M / /scopelock</text>
      </box>
    </box>
  )
}
