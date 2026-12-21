import { useKeyboard } from "@opentui/solid"
import { For, Show, createMemo, createSignal, onCleanup, onMount } from "solid-js"
import {
  decision,
  formatCountdown,
  formatDiffLines,
  formatMissionCardLines,
  narrowingOptions,
  remainingSecondsFromIso,
  shortDigest,
  wrapText,
  type MissionCardLine,
} from "../format.ts"
import type { DecisionPayload, ProposalView } from "../types.ts"

export interface MissionCardProps {
  proposal: ProposalView
  load: () => Promise<ProposalView>
  theme: any
  keymap: any
  onDecisionStart: () => void
  onDecide: (payload: DecisionPayload) => Promise<ProposalView | string | null>
  onInterrupt: () => void
}

export function MissionCard(props: MissionCardProps) {
  const [card, setCard] = createSignal<ProposalView>()
  const [busy, setBusy] = createSignal(true)
  const [error, setError] = createSignal("")
  const [revised, setRevised] = createSignal(false)
  const [deny, setDeny] = createSignal(false)
  const [pageIndex, setPage] = createSignal(0)
  const [details, setDetails] = createSignal(false)
  const [edit, setEdit] = createSignal(-1)
  const [remaining, setRemaining] = createSignal(0)
  const [width, setWidth] = createSignal(76)
  let container: { width: number } | undefined
  const options = createMemo(() => card() ? narrowingOptions(card()!) : [])
  const choice = createMemo(() => options()[edit()])
  const expand = () => !!card()?.base_scope
  const full = () => card()?.diff.mode === "full"
  const pageSize = 9
  const lines = createMemo<MissionCardLine[]>(() => {
    const diff = card()?.diff
    if (!diff) return []
    if (!details() && diff.mode === "diff") return formatMissionCardLines(diff, width())

    // Keep canonical JSON and technical rows verbatim across line breaks.
    const chunks = new RegExp(`[\\s\\S]{1,${Math.min(62, width())}}`, "gu")
    return formatDiffLines(diff).flatMap((line) => (line.match(chunks) ?? [""]).map((text) => ({ text })))
  })
  const pages = () => Math.max(1, Math.ceil(lines().length / pageSize))
  const page = () => Math.min(pageIndex(), pages() - 1)
  const visibleLines = createMemo(() => {
    const rows = lines().slice(page() * pageSize, (page() + 1) * pageSize)
    if (rows[0]?.text === "") rows.shift()
    if (rows[rows.length - 1]?.text === "") rows.pop()
    return rows
  })

  function show(next: ProposalView) {
    if (next.proposal_id !== props.proposal.proposal_id || next.status !== "pending") throw new Error("Invalid proposal")
    shortDigest(next.digest)
    formatDiffLines(next.diff)
    setEdit(-1)
    setPage(0)
    setDeny(false)
    setCard(next)
    setRemaining(remainingSecondsFromIso(next.expires_at))
  }

  onMount(() => {
    // Reload from the issuer so a previously edited card never reopens with the adapter's old digest.
    void props.load().then(show).catch((e) => setError(String(e))).finally(() => setBusy(false))
    const timer = setInterval(() => setRemaining(remainingSecondsFromIso(card()?.expires_at)), 1000)
    onCleanup(() => clearInterval(timer))
  })

  async function submit(approve: boolean) {
    const p = card()
    if (!p || busy()) return
    if (approve && !choice() && page() + 1 < pages()) {
      setPage(page() + 1)
      return
    }
    const edited = approve ? choice()?.apply() : undefined
    setBusy(true)
    setError("")
    props.onDecisionStart()
    try {
      const result = await props.onDecide(decision(p, approve && !edited, edited))
      if (typeof result === "string") setError(result)
      else if (result) {
        show(result)
        setRevised(true)
      }
    } catch (e) {
      setError(String(e))
    } finally {
      setBusy(false)
    }
  }

  props.keymap?.layer?.(() => ({
    mode: "modal", priority: 10,
    commands: [
      { bind: "escape", title: "Deny ScopeLock request", group: "ScopeLock", run: () => void submit(false) },
      { bind: "ctrl+c", title: "Cancel ScopeLock request", group: "ScopeLock", run: props.onInterrupt },
    ],
  }))
  useKeyboard((ev: any) => {
    if (ev.ctrl && ev.name === "c") return props.onInterrupt()
    if (busy() || !card()) return
    switch (ev.name) {
      case "escape": case "n": return void submit(false)
      case "return": case "enter": return void submit(!deny())
      case "left": case "right": setDeny(!deny()); break
      case "d":
        setDetails(!details())
        setPage(page())
        break
      case "down": case "pagedown": setPage(Math.min(pages() - 1, page() + 1)); break
      case "up": case "pageup": setPage(Math.max(0, page() - 1)); break
      case "tab":
        setDeny(false)
        setEdit(edit() === options().length - 1 ? -1 : edit() + 1)
        break
    }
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
      success: pickColor(t?.text?.feedback?.success?.base, "#3fb950"),
      warning: pickColor(t?.text?.feedback?.warning?.base, "#d29922"),
      error: pickColor(t?.text?.feedback?.error?.base, "#f85149"),
      info: pickColor(t?.text?.feedback?.info?.base, "#58a6ff"),
    }
  })
  return (
    <box
      ref={(box) => { container = box }}
      onSizeChange={() => {
        if (container && container.width > 4) setWidth(Math.min(76, container.width - 4))
      }}
      flexDirection="column"
      paddingLeft={2}
      paddingRight={2}
      paddingTop={1}
      paddingBottom={1}
    >
      <Show when={card()}>
        {(current) => <>
          <text fg={colors().info} attributes={1}>
            {expand() ? "Expand ScopeLock Mission" : "Approve ScopeLock Mission"}
          </text>
          <text fg={colors().muted}>
            {[
              current().session_title,
              details() && shortDigest(current().digest),
              (current().session_title ? "review" : "Review") + " expires in " + formatCountdown(remaining()),
            ].filter(Boolean).join(" · ")}
          </text>
          <text fg={colors().border}>{"─".repeat(width())}</text>
          <text fg={colors().warning} attributes={1}>
            {full() ? "FULL SCOPE · Approve as a whole" : expand() ? "NEW AUTHORITY ONLY" : "PROPOSED AUTHORITY"}
          </text>
          <For each={visibleLines()}>
            {(line) => (
              <box flexDirection="row" justifyContent="space-between" width={width()} minHeight={1}>
                <text fg={colors()[line.tone ?? "text"]}>{line.text}</text>
                <Show when={line.op}><text fg={colors().muted}>{line.op}</text></Show>
              </box>
            )}
          </For>
          <Show when={pages() > 1}>
            <text fg={colors().info}>↑ ↓ Page {page() + 1} of {pages()}</text>
          </Show>
          <Show when={revised()}><text fg={colors().warning}>Edited · Review the new scope and digest</text></Show>
          <text fg={colors().border}>{"─".repeat(width())}</text>
          <text fg={colors().muted}>
            {details() ? "▾ Technical details [d]" : "▸ Technical details [d]"}
            {options().length > 0 ? "  ·  Tab  " + (choice()?.label ?? "Choose a narrowing edit") : ""}
          </text>
          <box flexDirection="row" gap={2} marginTop={1}>
            <text attributes={1} fg={deny() ? colors().muted : colors().success}>
              {deny() ? "  " : "› "}{choice() ? "Review edit" : page() + 1 < pages() ? "Review next page" : expand() ? "Approve & Replace" : "Approve Mission"}
            </text>
            <text attributes={1} fg={deny() ? colors().error : colors().muted}>{deny() ? "› Deny" : "  Deny"}</text>
          </box>
          <text fg={colors().muted}>← → Select · Enter Confirm · d Details · Esc Deny · Ctrl+C Cancel</text>
        </>}
      </Show>
      <Show when={busy()}><text fg={colors().muted}>Checking proposal…</text></Show>
      <Show when={error()}><text fg={colors().error}>{error()}</text></Show>
    </box>
  )
}
