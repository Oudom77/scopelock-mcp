import { Plugin } from "@opencode/plugin/tui"
import { createMemo, createSignal } from "solid-js"
import {
  decideProposal,
  fetchAdapterState,
  fetchProposal,
  fetchEventHistory,
  pauseContext,
  resumeContext,
  revokeMission,
  streamAdapterEvents,
} from "./api.ts"
import { loadConfig } from "./config.ts"
import { formatCountdown, getContextMissionState, remainingSecondsFromIso } from "./format.ts"
import { MissionCard } from "./components/MissionCard.tsx"
import { MissionControl } from "./components/MissionControl.tsx"
import type { ContextState, DecisionPayload, ProposalView, TimelineEvent } from "./types.ts"

export default Plugin.define({
  id: "scopelock.flow.tui",
  setup(ctx: any) {
    const cfg = loadConfig(ctx.options)

    const [contexts, setContexts] = createSignal<ContextState[]>([])
    const [events, setEvents] = createSignal<TimelineEvent[]>([])
    const [connected, setConnected] = createSignal(false)
    const [nowTick, setNowTick] = createSignal(Date.now())

    let stopped = false
    let activeDialogKind: "none" | "card" | "control" = "none"
    let activeProposalId: string | null = null
    let pendingToast: { title: string; message: string; variant: "info" | "success" | "warning" | "error" } | null =
      null
    const dismissedProposalIds = new Set<string>()
    const sseAbort = new AbortController()

    function currentHostSessionId(): string {
      try {
        const cur = ctx.ui.router.current()
        return cur?.type === "session" && typeof cur.sessionID === "string" ? cur.sessionID : ""
      } catch {
        return ""
      }
    }

    function belongsToCurrentRoot(hostSid: string | undefined, activeHostSid: string): boolean {
      if (!hostSid || !activeHostSid) return false
      if (hostSid === activeHostSid) return true
      try {
        return ctx.data.session.root(hostSid) === ctx.data.session.root(activeHostSid)
      } catch {
        return false
      }
    }

    function findContextForSession(list: ContextState[], activeHostSid: string): ContextState | undefined {
      if (!activeHostSid) return list[0]
      // Match exact session or any session sharing the same OpenCode root session
      return list.find((c) => c.sessions.some((s) => belongsToCurrentRoot(s.host_session_id, activeHostSid)))
    }

    const activeContext = createMemo(() => {
      const sid = currentHostSessionId()
      return findContextForSession(contexts(), sid)
    })

    const activeMissionState = createMemo(() => getContextMissionState(activeContext()))

    function showToast(opts: { title: string; message: string; variant: "info" | "success" | "warning" | "error" }) {
      // Never suppress error toasts; defer non-error toasts while any dialog is open so they never overlap
      if (activeDialogKind !== "none" && opts.variant !== "error") {
        pendingToast = opts
        return
      }
      try {
        ctx.ui.toast.show(opts)
      } catch {}
    }

    function flushPendingToast() {
      if (stopped || activeDialogKind !== "none" || !pendingToast) return
      const toast = pendingToast
      pendingToast = null
      try {
        ctx.ui.toast.show(toast)
      } catch {}
    }

    function describeContextState(contextId: string): string {
      if (!connected()) return "unknown (offline)"
      const c = contexts().find((x) => x.context_id === contextId)
      if (!c) return "unknown"
      const ms = getContextMissionState(c)
      if (ms.isRevoked) return "REVOKED"
      if (c.paused) return "PAUSED"
      if (ms.activeRootGrant) return "ACTIVE"
      if (c.pending.length > 0) return "PENDING"
      return "NO MISSION"
    }

    function openMissionCard(proposal: ProposalView) {
      if (stopped) return
      activeDialogKind = "card"
      activeProposalId = proposal.proposal_id
      let decided = false

      ctx.ui.dialog.show(
        () => (
          <MissionCard
            proposal={proposal}
            load={async () => {
              const res = await fetchProposal(cfg, proposal.proposal_id)
              if (!res.data) throw new Error(res.error || "Cannot verify pending card")
              return { ...proposal, ...res.data }
            }}
            theme={ctx.theme}
            keymap={ctx.keymap}
            onDecisionStart={() => {
              decided = true
            }}
            onDecide={async (payload: DecisionPayload) => {
              const res = await decideProposal(cfg, payload)
              if (!res.ok) {
                decided = false
                return res.error || "Decision failed"
              }
              if (res.data?.status === "pending") {
                decided = false
                return { ...proposal, ...res.data }
              }
              decided = true
              activeDialogKind = "none"
              activeProposalId = null
              try {
                ctx.ui.dialog.clear()
              } catch {}
              // Defer the approval toast until after state refreshes so it never overlaps a follow-up card
              if (payload.approve) {
                pendingToast = {
                  title: "ScopeLock",
                  message:
                    proposal.kind === "expand"
                      ? "Mission expanded (new grant issued)"
                      : "Mission approved",
                  variant: "success",
                }
              }
              await refreshState()
              flushPendingToast()
              return null
            }}
            onInterrupt={() => {
              decided = true
              dismissedProposalIds.add(proposal.proposal_id)
              activeDialogKind = "none"
              activeProposalId = null
              try {
                ctx.ui.dialog.clear()
              } catch {}
              const sid = currentHostSessionId()
              if (sid) {
                void ctx.client.session.interrupt({ sessionID: sid }).catch(() => {})
              }
            }}
          />
        ),
        () => {
          const wasSame = activeProposalId === proposal.proposal_id
          if (wasSame) {
            activeDialogKind = "none"
            activeProposalId = null
            flushPendingToast()
          }
          // If dismissed unexpectedly without deciding (e.g. external Esc/Ctrl+C), interrupt the turn
          if (!decided && wasSame && !stopped) {
            const stillPending = contexts().some((c) =>
              c.pending.some((p) => p.proposal_id === proposal.proposal_id),
            )
            if (stillPending) {
              dismissedProposalIds.add(proposal.proposal_id)
              const sid = currentHostSessionId()
              if (sid) {
                void ctx.client.session.interrupt({ sessionID: sid }).catch(() => {})
              }
            }
          }
        },
      )
      try {
        ctx.ui.dialog.set({ size: "large", centered: true })
      } catch {}
    }

    function openMissionControl() {
      if (stopped) return
      void refreshState()
      void refreshEvents()
      activeDialogKind = "control"
      activeProposalId = null

      ctx.ui.dialog.show(
        () => (
          <MissionControl
            contexts={contexts}
            events={events}
            currentHostSessionId={currentHostSessionId}
            connected={connected}
            theme={ctx.theme}
            keymap={ctx.keymap}
            onPause={async (contextId: string) => {
              const r = await pauseContext(cfg, contextId)
              await refreshState()
              if (r.ok) {
                return { ok: true, message: "Mission paused." }
              }
              const stateLabel = describeContextState(contextId)
              const msg = `Pause failed: ${r.error || "request failed"}. Mission is still ${stateLabel}.`
              showToast({ title: "ScopeLock", message: msg, variant: "error" })
              return { ok: false, message: msg }
            }}
            onResume={async (contextId: string) => {
              const r = await resumeContext(cfg, contextId)
              await refreshState()
              if (r.ok) {
                return { ok: true, message: "Mission resumed." }
              }
              const stateLabel = describeContextState(contextId)
              const msg = `Resume failed: ${r.error || "request failed"}. Mission is still ${stateLabel}.`
              showToast({ title: "ScopeLock", message: msg, variant: "error" })
              return { ok: false, message: msg }
            }}
            onRevoke={async (contextId: string, capabilityId?: string) => {
              const r = await revokeMission(cfg, {
                context_id: contextId,
                ...(capabilityId ? { capability_id: capabilityId } : {}),
                reason: "Revoked via OpenCode Mission Control",
              })
              await refreshState()
              if (r.ok) {
                return { ok: true, message: "Mission revoked." }
              }
              const stateLabel = describeContextState(contextId)
              const msg = `Revoke failed: ${r.error || "request failed"}. Mission is still ${stateLabel}.`
              showToast({ title: "ScopeLock", message: msg, variant: "error" })
              return { ok: false, message: msg }
            }}
            onReviewPending={(proposal: ProposalView) => {
              dismissedProposalIds.delete(proposal.proposal_id)
              openMissionCard(proposal)
            }}
            onClose={() => {
              activeDialogKind = "none"
              try {
                ctx.ui.dialog.clear()
              } catch {}
              flushPendingToast()
            }}
          />
        ),
        () => {
          if (activeDialogKind === "control") {
            activeDialogKind = "none"
            flushPendingToast()
          }
        },
      )
      try {
        ctx.ui.dialog.set({ size: "large", centered: true })
      } catch {}
    }

    async function refreshEvents() {
      if (stopped) return
      const res = await fetchEventHistory(cfg, 200)
      if (res.ok && res.data) {
        setEvents(res.data)
      }
    }

    async function refreshState() {
      if (stopped) return
      const res = await fetchAdapterState(cfg)
      if (!res.ok || !res.data) {
        setConnected(false)
        return
      }
      setConnected(true)
      const list = res.data.contexts
      setContexts(list)

      // Check if an open Mission Card was already decided externally (e.g. browser console)
      if (activeDialogKind === "card" && activeProposalId) {
        const stillExists = list.some((c) => c.pending.some((p) => p.proposal_id === activeProposalId))
        if (!stillExists) {
          activeDialogKind = "none"
          activeProposalId = null
          try {
            ctx.ui.dialog.clear()
          } catch {}
        }
      }

      // Auto-open Mission Card for pending proposals belonging to the current session tree
      if (!cfg.nativeApprovals || activeDialogKind !== "none") return

      const sid = currentHostSessionId()
      if (!sid) {
        flushPendingToast()
        return
      }
      const matchingCtx = findContextForSession(list, sid)
      if (!matchingCtx || matchingCtx.pending.length === 0) {
        flushPendingToast()
        return
      }

      const nextProposal = matchingCtx.pending.find((p) => !dismissedProposalIds.has(p.proposal_id))
      if (nextProposal) {
        openMissionCard(nextProposal)
      } else {
        flushPendingToast()
      }
    }

    // Live SSE event stream for instant Mission Card popup and Mission Control updates
    void refreshState()
    void refreshEvents()
    void streamAdapterEvents(cfg, sseAbort.signal, (ev) => {
      if (stopped) return
      setEvents((prev) => {
        // Avoid duplicating identical tail events on reconnect replay
        const exists = prev.some(
          (x) => x.t === ev.t && x.kind === ev.kind && x.summary === ev.summary,
        )
        if (exists) return prev
        const next = [...prev, ev]
        return next.length > 250 ? next.slice(-250) : next
      })
      void refreshState()
    })

    const stateTimer = setInterval(() => {
      void refreshState()
    }, 1000)
    const tickTimer = setInterval(() => {
      setNowTick(Date.now())
    }, 1000)

    // Register global keybind (Ctrl+G) and command palette + /scopelock slash command
    const disposeAppKeymap = ctx.ui.slot({
      append: "app",
      render() {
        ctx.keymap.layer(() => ({
          mode: "global",
          commands: [
            {
              id: "scopelock.mission_control",
              title: "ScopeLock: Mission Control",
              description: "View active missions, session tree, activity timeline, and pause/resume/revoke controls",
              group: "ScopeLock",
              palette: true,
              bind: "alt+m",
              slash: { name: "scopelock" },
              run() {
                openMissionControl()
              },
            },
          ],
        }))
        return null
      },
    })

    // Status slot rendering (shield + state + live countdown)
    const statusView = createMemo(() => {
      nowTick()
      const t = ctx.theme
      const muted = t?.text?.muted ?? "#8b949e"
      const success = t?.text?.feedback?.success?.base ?? "#3fb950"
      const warning = t?.text?.feedback?.warning?.base ?? "#d29922"
      const error = t?.text?.feedback?.error?.base ?? "#f85149"

      if (!connected()) {
        if (cfg.urlError) {
          return { text: `🛡 ScopeLock offline: ${cfg.urlError}`, color: error }
        }
        if (cfg.autostart && cfg.startCommand.length === 0) {
          return { text: "🛡 ScopeLock offline: autostart needs SCOPELOCK_START_CMD", color: error }
        }
        return { text: "🛡 ScopeLock · offline", color: error }
      }
      const c = activeContext()
      if (!c) {
        return { text: "🛡 ScopeLock · no mission", color: muted }
      }
      const ms = activeMissionState()
      if (ms.isRevoked) {
        return { text: "🛡 ScopeLock · REVOKED", color: error }
      }
      if (c.pending.length > 0) {
        return {
          text: `🛡 ScopeLock · PENDING (${c.pending.length})`,
          color: warning,
        }
      }
      if (c.paused) {
        return { text: "🛡 ScopeLock · PAUSED", color: warning }
      }
      const g = ms.activeRootGrant
      if (g) {
        const rem = remainingSecondsFromIso(g.expires_at, g.remaining_seconds)
        return {
          text: `🛡 ScopeLock · ACTIVE ${formatCountdown(rem)}`,
          color: success,
        }
      }
      return { text: "🛡 ScopeLock · no mission", color: muted }
    })

    function onStatusClick() {
      const c = activeContext()
      if (c && c.pending.length > 0 && cfg.nativeApprovals) {
        dismissedProposalIds.delete(c.pending[0].proposal_id)
        openMissionCard(c.pending[0])
      } else {
        openMissionControl()
      }
    }

    const disposeFooter = ctx.ui.slot({
      append: "prompt.footer.status",
      render: () => (
        <box flexShrink={0} onMouseUp={onStatusClick}>
          <text fg={statusView().color}>{statusView().text}</text>
        </box>
      ),
    })

    const disposeSidebar = ctx.ui.slot({
      append: "sidebar.content",
      render: () => (
        <box
          paddingLeft={2}
          paddingRight={2}
          paddingTop={1}
          flexDirection="column"
          onMouseUp={onStatusClick}
        >
          <text fg={statusView().color}>{statusView().text}</text>
        </box>
      ),
    })

    return () => {
      stopped = true
      sseAbort.abort()
      clearInterval(stateTimer)
      clearInterval(tickTimer)
      disposeAppKeymap()
      disposeFooter()
      disposeSidebar()
    }
  },
})
