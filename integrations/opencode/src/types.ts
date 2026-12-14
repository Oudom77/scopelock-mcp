export interface McpToolDef {
  name: string
  title?: string
  description?: string
  inputSchema?: Record<string, unknown>
  outputSchema?: Record<string, unknown>
}

export interface ScopeFields {
  targets?: string[]
  networks?: string[]
  ports?: number[]
  artifacts?: string[]
  artifact_ids?: string[]
  ttl_seconds?: number
  not_after?: string
  context_id?: string
  allowed_role?: string
  allow_delegation?: boolean
  max_delegation_depth?: number
  operations?: string[]
}

export interface ScopeDiff {
  add: {
    targets: string[]
    ports: number[]
    artifacts: string[]
  }
  current: {
    targets: string[]
    ports: number[]
    artifacts: string[]
  }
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
  diff?: ScopeDiff
  proposed_scope?: ScopeFields
  approved_scope?: ScopeFields | null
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
  scope: ScopeFields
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

export interface AllowedSummary {
  targets: string[]
  ports: number[]
  artifacts: string[]
}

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
      diff: ScopeDiff
    }
  | {
      status: "denied"
      reason: string
      message: string
      allowed?: AllowedSummary
    }

export interface DecisionPayload {
  proposal_id: string
  approve: boolean
  reason?: string
  use_edited_scope?: boolean
  targets?: string[]
  ports?: number[]
  artifact_ids?: string[]
  ttl_seconds?: number
  allow_delegation?: boolean
  max_delegation_depth?: number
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
