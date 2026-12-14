import { useKeyboard } from "@opentui/solid"
import { For, Show, createMemo, createSignal, onCleanup, onMount } from "solid-js"
import {
  formatCountdown,
  formatDiffLines,
  formatDurationLabel,
  formatProposalHeadline,
  formatScopePlain,
  normalizeTargetPlain,
  remainingSecondsFromIso,
  scopeArtifacts,
  scopePorts,
  scopeTargets,
} from "../format.ts"
import type { DecisionPayload, ProposalView } from "../types.ts"

const BASE_DURATION_OPTIONS = [
  { label: "5m", seconds: 300 },
  { label: "15m", seconds: 900 },
  { label: "30m", seconds: 1800 },
  { label: "1h", seconds: 3600 },
]

const BOLD = 1
const DIM = 2

type FocusField = "actions" | "targets" | "ports" | "artifacts" | "duration"

export interface MissionCardProps {
  proposal: ProposalView
  theme: any
  keymap: any
  onDecisionStart?: () => void
  onDecide: (payload: DecisionPayload) => Promise<string | null>
  onInterrupt: () => void
}

function parseList(raw: string): string[] {
  return raw
    .split(/[,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean)
}

function parsePorts(raw: string): { ports: number[]; error: string | null } {
  const parts = parseList(raw)
  const out: number[] = []
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return { ports: [], error: `Invalid port "${p}" (use comma-separated numbers)` }
    const n = Number.parseInt(p, 10)
    if (n < 1 || n > 65535) return { ports: [], error: `Port ${n} out of range (1-65535)` }
    if (!out.includes(n)) out.push(n)
  }
  out.sort((a, b) => a - b)
  return { ports: out, error: null }
}

export function MissionCard(props: MissionCardProps) {
  const p = () => props.proposal
  const isExpand = () => p().kind === "expand"
  const isChildRequest = () => p().session_role === "worker"

  const initialTargets = scopeTargets(p().proposed_scope)
  const initialPorts = scopePorts(p().proposed_scope)
  const initialArtifacts = scopeArtifacts(p().proposed_scope)
  const rawProposedTTL = p().proposed_scope?.ttl_seconds
  const initialTTL = typeof rawProposedTTL === "number" && rawProposedTTL > 0 ? rawProposedTTL : 1800

  // Ensure the proposed TTL always has an exact option so an untouched card never appears edited
  const durationOptions = BASE_DURATION_OPTIONS.some((d) => d.seconds === initialTTL)
    ? BASE_DURATION_OPTIONS
    : [...BASE_DURATION_OPTIONS, { label: formatDurationLabel(initialTTL), seconds: initialTTL }].sort(
        (a, b) => a.seconds - b.seconds,
      )
  const initialDurationIdx = Math.max(
    0,
    durationOptions.findIndex((d) => d.seconds === initialTTL),
  )

  const [targetsText, setTargetsText] = createSignal(initialTargets.join(", "))
  const [portsText, setPortsText] = createSignal(initialPorts.join(", "))
  const [artifactsText, setArtifactsText] = createSignal(initialArtifacts.join(", "))
  const [durationIdx, setDurationIdx] = createSignal(initialDurationIdx)
  const [showDetails, setShowDetails] = createSignal(false)
  const [activeAction, setActiveAction] = createSignal<"approve" | "deny">("approve")
  const [focus, setFocus] = createSignal<FocusField>("actions")
  const [busy, setBusy] = createSignal(false)
  const [errorMsg, setErrorMsg] = createSignal<string | null>(null)
  const [nowTick, setNowTick] = createSignal(Date.now())

  onMount(() => {
    const t = setInterval(() => setNowTick(Date.now()), 1000)
    onCleanup(() => clearInterval(t))
  })

  const showNetworkFields = createMemo(
    () => initialTargets.length > 0 || initialPorts.length > 0 || p().tool === "scan_tcp",
  )
  const showArtifactField = createMemo(
    () => initialArtifacts.length > 0 || p().tool === "read_lab_artifact",
  )

  const focusOrder = createMemo<FocusField[]>(() => {
    const order: FocusField[] = ["actions"]
    if (showNetworkFields()) {
      order.push("targets", "ports")
    }
    if (showArtifactField()) {
      order.push("artifacts")
    }
    order.push("duration")
    return order
  })

  const isEdited = createMemo(() => {
    const curTargets = Array.from(new Set(parseList(targetsText()).map(normalizeTargetPlain).filter(Boolean)))
      .sort()
      .join(",")
    const origTargets = Array.from(new Set(initialTargets.map(normalizeTargetPlain).filter(Boolean)))
      .sort()
      .join(",")
    const curPorts = parsePorts(portsText()).ports.join(",")
    const origPorts = [...initialPorts].sort((a, b) => a - b).join(",")
    const curArts = Array.from(new Set(parseList(artifactsText()))).sort().join(",")
    const origArts = Array.from(new Set(initialArtifacts)).sort().join(",")
    const curTTL = durationOptions[durationIdx()]?.seconds ?? initialTTL
    return (
      curTargets !== origTargets ||
      curPorts !== origPorts ||
      curArts !== origArts ||
      curTTL !== initialTTL
    )
  })

  const expiresIn = createMemo(() => {
    nowTick()
    return remainingSecondsFromIso(p().expires_at, p().remaining_seconds)
  })

  const diffLines = createMemo(() => formatDiffLines(p().diff))

  const currentScopeText = createMemo(() => {
    const cur = p().diff?.current
    if (!cur) return ""
    return formatScopePlain({
      targets: cur.targets,
      ports: cur.ports,
      artifacts: cur.artifacts,
    })
  })

  // Safely unwrap OpenCode theme color tokens (string or RGBA object; never raw nested maps)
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
      diffAdd: pickColor(t?.diff?.text?.added, "#3fb950"),
      diffAddBg: pickColor(t?.diff?.background?.added, "#12261e"),
    }
  })

  function moveFocus(delta: number) {
    const order = focusOrder()
    const idx = order.indexOf(focus())
    const next = (idx + delta + order.length) % order.length
    setFocus(order[next])
  }

  async function submitApprove() {
    if (busy()) return
    setErrorMsg(null)

    const targets = showNetworkFields() ? parseList(targetsText()).map(normalizeTargetPlain).filter(Boolean) : initialTargets
    const parsedPorts = showNetworkFields() ? parsePorts(portsText()) : { ports: initialPorts, error: null }
    if (parsedPorts.error) {
      setErrorMsg(parsedPorts.error)
      setFocus("ports")
      return
    }
    const artifacts = showArtifactField() ? parseList(artifactsText()) : initialArtifacts
    const ttlSeconds = durationOptions[durationIdx()]?.seconds ?? initialTTL

    if (!((targets.length > 0 && parsedPorts.ports.length > 0) || artifacts.length > 0)) {
      setErrorMsg("At least one target+port or artifact is required to approve.")
      return
    }

    const edited = isEdited()
    const payload: DecisionPayload = {
      proposal_id: p().proposal_id,
      approve: true,
      ...(edited
        ? {
            use_edited_scope: true,
            targets,
            ports: parsedPorts.ports,
            artifact_ids: artifacts,
            ttl_seconds: ttlSeconds,
          }
        : {}),
    }

    props.onDecisionStart?.()
    setBusy(true)
    const err = await props.onDecide(payload)
    setBusy(false)
    if (err) {
      setErrorMsg(err)
    }
  }

  async function submitDeny() {
    if (busy()) return
    setErrorMsg(null)
    props.onDecisionStart?.()
    setBusy(true)
    const err = await props.onDecide({
      proposal_id: p().proposal_id,
      approve: false,
      reason: "Declined by operator in OpenCode.",
    })
    setBusy(false)
    if (err) {
      setErrorMsg(err)
    }
  }

  // Intercept modal Escape & Ctrl+C before OpenCode's default dialog close layer
  props.keymap?.layer?.(() => ({
    mode: "modal",
    priority: 10,
    commands: [
      {
        bind: "escape",
        title: "Deny ScopeLock request",
        group: "ScopeLock",
        run: () => {
          void submitDeny()
        },
      },
      {
        bind: "ctrl+c",
        title: "Cancel ScopeLock request",
        group: "ScopeLock",
        run: () => {
          props.onInterrupt()
        },
      },
    ],
  }))

  function applyTextKey(
    ev: any,
    getter: () => string,
    setter: (v: string) => void,
    allowedPattern: RegExp,
  ): boolean {
    const name = String(ev?.name ?? "")
    if (name === "backspace") {
      setter(getter().slice(0, -1))
      return true
    }
    if (ev?.ctrl && name === "u") {
      setter("")
      return true
    }
    const seq = typeof ev?.sequence === "string" ? ev.sequence : ""
    if (!ev?.ctrl && !ev?.meta && seq.length === 1 && allowedPattern.test(seq)) {
      setter(getter() + seq)
      return true
    }
    if (name === "space") {
      setter(getter() + " ")
      return true
    }
    return false
  }

  useKeyboard((ev: any) => {
    if (busy()) return
    const name = String(ev?.name ?? "")

    if (ev?.ctrl && name === "c") {
      props.onInterrupt()
      return
    }

    if (name === "escape") {
      void submitDeny()
      return
    }

    if (name === "return" || name === "enter") {
      if (focus() === "actions" && activeAction() === "deny") {
        void submitDeny()
      } else {
        void submitApprove()
      }
      return
    }

    if (name === "tab") {
      moveFocus(ev?.shift ? -1 : 1)
      return
    }
    if (name === "down") {
      moveFocus(1)
      return
    }
    if (name === "up") {
      moveFocus(-1)
      return
    }

    const curFocus = focus()
    if (curFocus === "targets") {
      applyTextKey(ev, targetsText, setTargetsText, /^[0-9a-fA-F.:/, -]$/)
      return
    }
    if (curFocus === "ports") {
      applyTextKey(ev, portsText, setPortsText, /^[0-9, ]$/)
      return
    }
    if (curFocus === "artifacts") {
      applyTextKey(ev, artifactsText, setArtifactsText, /^[0-9a-zA-Z._, -]$/)
      return
    }

    // Non-text-field shortcuts
    if (name === "d") {
      setShowDetails((v) => !v)
      return
    }
    if (curFocus === "duration") {
      if (name === "left" || name === "h") {
        setDurationIdx((i) => Math.max(0, i - 1))
        return
      }
      if (name === "right" || name === "l") {
        setDurationIdx((i) => Math.min(durationOptions.length - 1, i + 1))
        return
      }
    }
    if (curFocus === "actions") {
      if (name === "left" || name === "right" || name === "h" || name === "l") {
        setActiveAction((a) => (a === "approve" ? "deny" : "approve"))
        return
      }
      if (name === "y") {
        void submitApprove()
        return
      }
      if (name === "n") {
        void submitDeny()
        return
      }
    }

    // Quick duration selection with 1-5 when not typing in a text field
    if (["1", "2", "3", "4", "5"].includes(name)) {
      const idx = Number.parseInt(name, 10) - 1
      if (idx >= 0 && idx < durationOptions.length) {
        setDurationIdx(idx)
      }
    }
  })

  const approveLabel = createMemo(() => {
    if (busy()) return "Working…"
    if (isExpand()) {
      return isEdited() ? "Approve Edited" : "Approve & Replace"
    }
    return isEdited() ? "Approve Edited" : "Approve Mission"
  })

  return (
    <box flexDirection="column" gap={1} paddingLeft={2} paddingRight={2} paddingTop={1} paddingBottom={1}>
      {/* Header */}
      <box flexDirection="row" justifyContent="space-between" alignItems="center">
        <box flexDirection="row" gap={1} alignItems="center">
          <text fg={isExpand() ? colors().success : colors().info} attributes={BOLD}>
            {isExpand() ? "🛡  Expand ScopeLock Mission" : "🛡  Approve ScopeLock Mission"}
          </text>
          <text
            fg={isExpand() ? colors().success : colors().warning}
            attributes={BOLD}
          >
            {isExpand() ? "[+ NEW AUTHORITY]" : isChildRequest() ? "[HELPER REQUEST]" : "[NEW MISSION]"}
          </text>
        </box>
        <text fg={colors().muted}>
          {expiresIn() > 0 ? `expires in ${formatCountdown(expiresIn())}` : ""}
        </text>
      </box>

      {/* Plain-language summary */}
      <box
        flexDirection="column"
        paddingLeft={2}
        paddingRight={2}
        paddingTop={0}
        paddingBottom={0}
        backgroundColor={colors().bgRaised}
        border
        borderStyle="rounded"
        borderColor={colors().border}
      >
        <text fg={colors().text} attributes={BOLD}>
          {formatProposalHeadline(p())}
        </text>
        <Show when={p().task_summary && p().task_summary !== p().summary}>
          <text fg={colors().muted}>{`Task: ${p().task_summary}`}</text>
        </Show>
        <Show when={isChildRequest()}>
          <text fg={colors().info}>
            Requested by a helper agent (will receive an automatically narrowed scope).
          </text>
        </Show>
      </box>

      {/* Difference panel (expand cards ONLY) */}
      <Show when={isExpand()}>
        <box
          flexDirection="column"
          paddingLeft={2}
          paddingRight={2}
          paddingTop={0}
          paddingBottom={0}
          backgroundColor={colors().diffAddBg}
          border
          borderStyle="rounded"
          borderColor={colors().diffAdd}
        >
          <text fg={colors().diffAdd} attributes={BOLD}>
            NEW AUTHORITY ONLY
          </text>
          <For each={diffLines()}>
            {(line) => (
              <text fg={colors().diffAdd} attributes={BOLD}>
                {line}
              </text>
            )}
          </For>
          <Show when={currentScopeText()}>
            <text fg={colors().muted}>{`Already approved: ${currentScopeText()}`}</text>
          </Show>
          <text fg={colors().muted} attributes={DIM}>
            Approving signs a fresh mission and supersedes the previous one.
          </text>
        </box>
      </Show>

      {/* Editable Scope Fields */}
      <box flexDirection="column" gap={0}>
        <box flexDirection="row" justifyContent="space-between">
          <text fg={colors().muted} attributes={BOLD}>
            {isExpand() ? "NEW MISSION SCOPE (editable)" : "MISSION SCOPE (editable)"}
          </text>
          <Show when={isEdited()}>
            <text fg={colors().warning} attributes={BOLD}>
              ● edited
            </text>
          </Show>
        </box>

        <Show when={showNetworkFields()}>
          <box
            flexDirection="row"
            gap={1}
            paddingLeft={1}
            paddingRight={1}
            backgroundColor={focus() === "targets" ? colors().bgHigh : undefined}
            onMouseUp={() => setFocus("targets")}
          >
            <text fg={focus() === "targets" ? colors().info : colors().muted} width={12}>
              {focus() === "targets" ? "▸ Targets:" : "  Targets:"}
            </text>
            <text fg={colors().text}>
              {targetsText() || "(none)"}
              {focus() === "targets" ? "█" : ""}
            </text>
          </box>

          <box
            flexDirection="row"
            gap={1}
            paddingLeft={1}
            paddingRight={1}
            backgroundColor={focus() === "ports" ? colors().bgHigh : undefined}
            onMouseUp={() => setFocus("ports")}
          >
            <text fg={focus() === "ports" ? colors().info : colors().muted} width={12}>
              {focus() === "ports" ? "▸ Ports:" : "  Ports:"}
            </text>
            <text fg={colors().text}>
              {portsText() || "(none)"}
              {focus() === "ports" ? "█" : ""}
            </text>
          </box>
        </Show>

        <Show when={showArtifactField()}>
          <box
            flexDirection="row"
            gap={1}
            paddingLeft={1}
            paddingRight={1}
            backgroundColor={focus() === "artifacts" ? colors().bgHigh : undefined}
            onMouseUp={() => setFocus("artifacts")}
          >
            <text fg={focus() === "artifacts" ? colors().info : colors().muted} width={12}>
              {focus() === "artifacts" ? "▸ Artifacts:" : "  Artifacts:"}
            </text>
            <text fg={colors().text}>
              {artifactsText() || "(none)"}
              {focus() === "artifacts" ? "█" : ""}
            </text>
          </box>
        </Show>

        {/* Duration picker */}
        <box
          flexDirection="row"
          gap={1}
          paddingLeft={1}
          paddingRight={1}
          backgroundColor={focus() === "duration" ? colors().bgHigh : undefined}
          onMouseUp={() => setFocus("duration")}
        >
          <text fg={focus() === "duration" ? colors().info : colors().muted} width={12}>
            {focus() === "duration" ? "▸ Duration:" : "  Duration:"}
          </text>
          <box flexDirection="row" gap={1}>
            <For each={durationOptions}>
              {(opt, idx) => {
                const selected = () => durationIdx() === idx()
                return (
                  <box
                    paddingLeft={1}
                    paddingRight={1}
                    backgroundColor={selected() ? colors().info : colors().bgRaised}
                    onMouseUp={() => {
                      setDurationIdx(idx())
                      setFocus("duration")
                    }}
                  >
                    <text
                      fg={selected() ? colors().accentFg : colors().muted}
                      attributes={selected() ? BOLD : 0}
                    >
                      {selected() ? `[${opt.label}]` : ` ${opt.label} `}
                    </text>
                  </box>
                )
              }}
            </For>
          </box>
        </box>
      </box>

      {/* Validation / server error */}
      <Show when={errorMsg()}>
        <box paddingLeft={1} paddingRight={1}>
          <text fg={colors().error} attributes={BOLD}>
            {`✗ ${errorMsg()}`}
          </text>
        </box>
      </Show>

      {/* Details expander (IDs live ONLY here, hidden by default) */}
      <box flexDirection="column">
        <box onMouseUp={() => setShowDetails((v) => !v)}>
          <text fg={colors().muted}>
            {showDetails() ? "▾ Technical details [d]" : "▸ Technical details [d]"}
          </text>
        </box>
        <Show when={showDetails()}>
          <box
            flexDirection="column"
            paddingLeft={2}
            paddingRight={2}
            paddingTop={0}
            paddingBottom={0}
            backgroundColor={colors().bgRaised}
          >
            <text fg={colors().muted}>{`Proposal ID:  ${p().proposal_id}`}</text>
            <text fg={colors().muted}>{`Context ID:   ${p().context_id}`}</text>
            <text fg={colors().muted}>{`Session ID:   ${p().session_id} (${p().session_role || "orchestrator"})`}</text>
            <Show when={p().tool}>
              <text fg={colors().muted}>{`Tool:         ${p().tool}`}</text>
            </Show>
            <text fg={colors().muted}>
              {`Duration:     ${formatDurationLabel(durationOptions[durationIdx()]?.seconds ?? initialTTL)} · Edited scope: ${isEdited() ? "yes" : "no"}`}
            </text>
          </box>
        </Show>
      </box>

      {/* Action buttons + keyboard hints */}
      <box flexDirection="row" justifyContent="space-between" alignItems="center" paddingTop={1}>
        <text fg={colors().muted}>
          Tab edit · ←/→ ttl · d details · Esc deny
        </text>
        <box flexDirection="row" gap={2}>
          <box
            paddingLeft={2}
            paddingRight={2}
            backgroundColor={
              focus() === "actions" && activeAction() === "deny" ? colors().dangerBg : colors().bgRaised
            }
            onMouseUp={() => void submitDeny()}
          >
            <text
              fg={focus() === "actions" && activeAction() === "deny" ? colors().accentFg : colors().muted}
              attributes={focus() === "actions" && activeAction() === "deny" ? BOLD : 0}
            >
              Deny
            </text>
          </box>
          <box
            paddingLeft={2}
            paddingRight={2}
            backgroundColor={
              focus() !== "actions" || activeAction() === "approve" ? colors().accentBg : colors().bgRaised
            }
            onMouseUp={() => void submitApprove()}
          >
            <text
              fg={focus() !== "actions" || activeAction() === "approve" ? colors().accentFg : colors().text}
              attributes={BOLD}
            >
              {approveLabel()}
            </text>
          </box>
        </box>
      </box>
    </box>
  )
}
