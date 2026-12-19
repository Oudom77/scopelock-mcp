package audit

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// legacyEvent represents an older audit reader that only knows about fields
// that existed before execution evidence fields were added.
type legacyEvent struct {
	Principal        string         `json:"principal,omitempty"`
	Time             time.Time      `json:"time"`
	RequestID        string         `json:"request_id"`
	Endpoint         string         `json:"endpoint"`
	Tool             string         `json:"tool"`
	Category         string         `json:"category"`
	Outcome          string         `json:"outcome"`
	Reason           string         `json:"reason,omitempty"`
	Params           map[string]any `json:"params,omitempty"`
	CapabilityID     string         `json:"capability_id,omitempty"`
	RootCapabilityID string         `json:"root_capability_id,omitempty"`
	SessionID        string         `json:"session_id,omitempty"`
	ContextID        string         `json:"context_id,omitempty"`
	GrantID          string         `json:"grant_id,omitempty"`
	DelegationDepth  *int           `json:"delegation_depth,omitempty"`
	ChecksPassed     []string       `json:"checks_passed,omitempty"`
	Contract         Contract       `json:"tool_contract"`
	BackendAttempted bool           `json:"backend_attempted"`
}

func TestOldReadersStillParseEventsWithExecutionEvidence(t *testing.T) {
	depth := 1
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	ev := Event{
		Time:             now,
		RequestID:        "0123456789abcdef",
		CallID:           "0123456789abcdef",
		Endpoint:         "worker",
		Tool:             "read_lab_artifact",
		Effect:           EffectRead,
		Category:         UpstreamResultDenied,
		Outcome:          Deny,
		Reason:           "the protected tool returned an invalid or unexpected structured output",
		Params:           map[string]any{"capability": "handle"},
		CapabilityID:     "cap-1",
		DelegationDepth:  &depth,
		Contract:         Contract{Status: "match", Expected: "sha256:aaa", Actual: "sha256:aaa"},
		BackendAttempted: true,
		ExecutionOutcome: ExecutionCompleted,
		ToolError:        true,
	}

	var buf bytes.Buffer
	if err := NewJSONSink(&buf).Record(ev); err != nil {
		t.Fatalf("Record failed: %v", err)
	}
	line := strings.TrimSpace(buf.String())

	// Old reader must parse all pre-existing fields cleanly.
	var old legacyEvent
	if err := json.Unmarshal([]byte(line), &old); err != nil {
		t.Fatalf("legacy reader failed to unmarshal event: %v", err)
	}
	if old.RequestID != ev.RequestID || old.Tool != ev.Tool || old.Category != ev.Category ||
		old.Outcome != ev.Outcome || !old.BackendAttempted || old.Contract.Status != "match" ||
		old.DelegationDepth == nil || *old.DelegationDepth != 1 {
		t.Fatalf("legacy event fields corrupted: %+v", old)
	}

	// New reader must see all execution evidence fields.
	var got Event
	if err := json.Unmarshal([]byte(line), &got); err != nil {
		t.Fatalf("new reader failed to unmarshal event: %v", err)
	}
	if got.CallID != "0123456789abcdef" || got.Effect != EffectRead ||
		got.ExecutionOutcome != ExecutionCompleted || !got.ToolError {
		t.Fatalf("execution evidence fields mismatch: %+v", got)
	}
}

func TestExecutionOutcomeFixedSetSerialization(t *testing.T) {
	cases := []struct {
		outcome   string
		effect    string
		toolError bool
	}{
		{ExecutionDenied, EffectRead, false},
		{ExecutionNotSent, EffectRead, false},
		{ExecutionUnknown, EffectWrite, false},
		{ExecutionCompleted, EffectRead, false},
		{ExecutionCompleted, EffectRead, true},
	}
	for _, tc := range cases {
		ev := Event{
			Time:             time.Unix(1700000000, 0).UTC(),
			RequestID:        "abc123",
			CallID:           "abc123",
			Endpoint:         "worker",
			Tool:             "tool",
			Effect:           tc.effect,
			Category:         AuthAllowed,
			Outcome:          Allow,
			Contract:         Contract{Status: "match"},
			ExecutionOutcome: tc.outcome,
			ToolError:        tc.toolError,
		}
		raw, err := json.Marshal(ev)
		if err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		if m["execution_outcome"] != tc.outcome {
			t.Fatalf("execution_outcome = %v, want %q", m["execution_outcome"], tc.outcome)
		}
		if m["effect"] != tc.effect {
			t.Fatalf("effect = %v, want %q", m["effect"], tc.effect)
		}
		if m["call_id"] != "abc123" {
			t.Fatalf("call_id = %v, want abc123", m["call_id"])
		}
		if tc.toolError {
			if m["tool_error"] != true {
				t.Fatalf("tool_error = %v, want true", m["tool_error"])
			}
		} else {
			if _, present := m["tool_error"]; present {
				t.Fatalf("tool_error should be omitted when false: %s", raw)
			}
		}
	}
}
