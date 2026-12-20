export interface McpToolDef {
  name: string
  title?: string
  description?: string
  inputSchema?: Record<string, unknown>
  outputSchema?: Record<string, unknown>
}

export interface ScopeGrant {
  tool: { upstream: string; tool: string }
  contract: string
  profile: string
  constraints: Record<string, { primitive: string; values: string[] }>
}

export interface ScopeV2 {
  version: 2
  audience: string
  grants: ScopeGrant[]
  not_after: string
  context_id?: string
  allowed_role?: string
  max_delegation_depth?: number
}

export interface GrantDisplay {
  op: string
  verb: string
  fields: Array<{ field: string; primitive: string; display: string[] }>
}

export interface ScopeDiff {
  mode: "diff" | "full"
  current: GrantDisplay[]
  add: GrantDisplay[]
  changes: Array<{ field: string; before: string; after: string }>
  full?: string
}

export interface ProposalView {
  proposal_id: string
  status: string
  kind: "mission" | "expand"
  summary: string
  task_summary?: string
  context_id: string
  session_id: string
  host_session_id?: string
  session_role?: string
  session_title?: string
  tool?: string
  digest: string
  diff: ScopeDiff
  proposed_scope: ScopeV2
  base_scope?: ScopeV2
  approved_scope?: ScopeV2 | null
  created_at?: string
  expires_at?: string
  remaining_seconds?: number
  decided_at?: string | null
  decision_reason?: string
  capability_id?: string
}

export interface GrantView {
  grant_id: string
  context_id: string
  owner_session_id: string
  owner_role: string
  parent_grant_id?: string
  capability_id: string
  root_capability_id: string
  delegation_depth: number
  expires_at?: string
  remaining_seconds?: number
  status: "active" | "expired" | "revoked" | string
  revoked_reason?: string
  scope: ScopeV2
  display: GrantDisplay[]
}

export interface SessionView {
  session_id: string
  host_session_id: string
  parent_session_id?: string
  role: "orchestrator" | "worker" | string
  title?: string
  status: "active" | "closed" | "revoked" | string
}

export interface ContextState {
  context_id: string
  paused: boolean
  root_session: string
  sessions: SessionView[]
  grants: GrantView[]
  pending: ProposalView[]
}

export interface AdapterStateResponse {
  contexts: ContextState[]
}

export interface TimelineEvent {
  t: string
  kind: string
  context_id: string
  session_id?: string
  summary: string
  detail?: Record<string, unknown>
}

export interface SessionRegisterResponse {
  session_id: string
  session_token: string
  context_id: string
  role: "orchestrator" | "worker" | string
}

export type AllowedSummary = GrantDisplay[]

export type AdapterCallResponse =
  | {
      status: "ok"
      result: {
        content?: Array<{ type: string; text?: string; [k: string]: unknown }>
        structuredContent?: unknown
        isError?: boolean
      }
    }
  | {
      status: "needs_approval"
      kind: "mission" | "expand"
      proposal_id: string
      summary: string
      session_title?: string
      diff: ScopeDiff
      digest: string
    }
  | {
      status: "denied"
      reason: string
      message: string
      allowed?: AllowedSummary
    }
  | {
      status: "unknown"
      reason: string
      message?: string
      execution_outcome?: string
      backend_attempted?: boolean
      backend_executed?: boolean
      request_id?: string
    }

export interface DecisionPayload {
  proposal_id: string
  approve: boolean
  reason?: string
  digest: string
  edited_scope?: ScopeV2
}

export interface ScopeLockPluginConfig {
  home: string
  adapterUrl: string
  approvalUrl: string
  adapterPort: number
  approvalPort: number
  autostart: boolean
  nativeApprovals: boolean
  startCommand: string[]
  auditLogPath: string
  maxWaitMs: number
  urlError: string | null
}
