// Package audit records structured authorization events. Events never carry
// capability tokens, capability handles, or key material.
package audit

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// Event categories.
const (
	AuthAllowed              = "AUTH_ALLOWED"
	InvalidCapability        = "INVALID_CAPABILITY"
	CapabilityExpired        = "CAPABILITY_EXPIRED"
	CapabilityRevoked        = "CAPABILITY_REVOKED"
	RevocationUnavailable    = "REVOCATION_UNAVAILABLE"
	SessionDenied            = "SESSION_DENIED"
	RateLimited              = "RATE_LIMITED"
	CapabilityScopeDenied    = "CAPABILITY_SCOPE_DENIED"
	ToolArgumentDenied       = "TOOL_ARGUMENT_DENIED"
	UnknownTool              = "UNKNOWN_TOOL"
	ToolContractMismatch     = "TOOL_CONTRACT_MISMATCH"
	UpstreamUnavailable      = "UPSTREAM_UNAVAILABLE"
	UpstreamError            = "UPSTREAM_ERROR"
	UpstreamResultDenied     = "UPSTREAM_RESULT_DENIED"
	AuditUnavailable         = "AUDIT_UNAVAILABLE"
	DelegationIssued         = "DELEGATION_ISSUED"
	DelegationScopeViolation = "DELEGATION_SCOPE_VIOLATION"
	TaskCapabilityIssued     = "TASK_CAPABILITY_PROVIDED"
	TaskCapabilityMissing    = "TASK_CAPABILITY_UNAVAILABLE"
	CapabilityInspected      = "CAPABILITY_INSPECTED"
	ApprovalPending          = "APPROVAL_PENDING"
	MissionPaused            = "MISSION_PAUSED"
	ApprovalGranted          = "APPROVAL_GRANTED"
	ApprovalDenied           = "APPROVAL_DENIED"
	ApprovalCancelled        = "APPROVAL_CANCELLED"
	ApprovalExpired          = "APPROVAL_EXPIRED"
	ApprovalCeilingDenied    = "APPROVAL_CEILING_DENIED"
	ApprovalUnavailable      = "APPROVAL_UNAVAILABLE"
)

// Outcomes.
const (
	Allow = "allow"
	Deny  = "deny"
)

// Contract describes the tool-contract check for one event.
type Contract struct {
	// Status is "match", "mismatch", "not_pinned", "not_advertised",
	// or "not_checked" when the request was denied before that step.
	Status   string `json:"status"`
	Expected string `json:"expected,omitempty"`
	Actual   string `json:"actual,omitempty"`
}

// Event is one authorization decision.
type Event struct {
	Principal string    `json:"principal,omitempty"`
	Time      time.Time `json:"time"`
	RequestID string    `json:"request_id"`
	Endpoint  string    `json:"endpoint"`
	Tool      string    `json:"tool"`
	Category  string    `json:"category"`
	Outcome   string    `json:"outcome"`
	Reason    string    `json:"reason,omitempty"`
	// Params are the sanitized request parameters (never the capability).
	Params map[string]any `json:"params,omitempty"`
	// CapabilityID / RootCapabilityID are public identifiers derived from
	// Biscuit block signatures; DelegationDepth counts attenuation blocks.
	CapabilityID     string   `json:"capability_id,omitempty"`
	RootCapabilityID string   `json:"root_capability_id,omitempty"`
	SessionID        string   `json:"session_id,omitempty"`
	ContextID        string   `json:"context_id,omitempty"`
	GrantID          string   `json:"grant_id,omitempty"`
	DelegationDepth  *int     `json:"delegation_depth,omitempty"`
	ChecksPassed     []string `json:"checks_passed,omitempty"`
	Contract         Contract `json:"tool_contract"`
	BackendAttempted bool     `json:"backend_attempted"`
}

// SanitizeToolName prevents arbitrary caller strings (such as accidentally
// supplied bearer tokens) from being recorded as tool names.
func SanitizeToolName(name string) string {
	if len(name) == 0 || len(name) > 64 {
		return "(invalid-tool-name)"
	}
	for _, r := range name {
		if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.') {
			return "(invalid-tool-name)"
		}
	}
	return name
}

// Sink receives events. Implementations must be safe for concurrent use and
// return an error if the audit record could not be persisted.
type Sink interface {
	Record(Event) error
}

// JSONSink writes one JSON object per line.
type JSONSink struct {
	mu sync.Mutex
	w  io.Writer
}

// NewJSONSink returns a sink writing JSON lines to w.
func NewJSONSink(w io.Writer) *JSONSink { return &JSONSink{w: w} }

// Record implements Sink.
func (s *JSONSink) Record(e Event) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.w.Write(append(line, '\n'))
	return err
}

// Recorder keeps events in memory, for tests and the demo client.
type Recorder struct {
	mu     sync.Mutex
	events []Event
}

// Record implements Sink.
func (r *Recorder) Record(e Event) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.events = append(r.events, e)
	return nil
}

// Events returns a copy of everything recorded so far.
func (r *Recorder) Events() []Event {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]Event(nil), r.events...)
}

// Last returns the most recent event, if any.
func (r *Recorder) Last() (Event, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.events) == 0 {
		return Event{}, false
	}
	return r.events[len(r.events)-1], true
}

// Multi fans an event out to several sinks, returning the first write error.
type Multi []Sink

// Record implements Sink.
func (m Multi) Record(e Event) error {
	var firstErr error
	for _, s := range m {
		if err := s.Record(e); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
