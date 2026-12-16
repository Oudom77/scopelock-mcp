// The command is not importable. admin_test.go is a test-only symlink to
// scopelock-admin's source so the actual pin command runs in this process.
package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

var epoch = time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)

type outcome struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

type scenario struct {
	ID          string          `json:"id"`
	Layer       string          `json:"layer"`
	Description string          `json:"description"`
	Inputs      json.RawMessage `json:"inputs"`
	Expected    outcome         `json:"expected"`
	Class       string          `json:"class"`
	Observed    *outcome        `json:"observed,omitempty"`
}

func check(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func decode[T any](t *testing.T, data []byte) T {
	t.Helper()
	var v T
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	check(t, d.Decode(&v))
	if d.Decode(new(any)) != io.EOF {
		t.Fatal("trailing JSON")
	}
	return v
}

func TestBaseline(t *testing.T)     { runCorpus(t, "baseline") }
func TestKnownDefects(t *testing.T) { runCorpus(t, "defect") }

func runCorpus(t *testing.T, class string) {
	runners := map[string]func(*testing.T, json.RawMessage) outcome{
		"auth": runAuth, "firewall": runFirewall, "adapter": runAdapter, "approval": runApproval,
		"delegation": runDelegation, "contract": runContract, "session": runSession,
	}
	files, err := filepath.Glob("testdata/*.json")
	check(t, err)
	seen := map[string]bool{}
	counts := map[string]int{}
	for _, path := range files {
		data, err := os.ReadFile(path)
		check(t, err)
		for _, c := range decode[[]scenario](t, data) {
			if seen[c.ID] || c.ID == "" || c.Description == "" || runners[c.Layer] == nil || len(c.Inputs) == 0 || c.Inputs[0] != '{' || c.Expected.Decision == "" || c.Expected.Reason == "" {
				t.Fatalf("%s: duplicate or incomplete case %q", path, c.ID)
			}
			seen[c.ID] = true
			want := c.Expected
			switch c.Class {
			case "baseline":
				if c.Observed != nil {
					t.Fatalf("%s: baseline with observed result", c.ID)
				}
			case "defect":
				if c.Observed == nil || *c.Observed == want || c.Observed.Decision == "" || c.Observed.Reason == "" {
					t.Fatalf("%s: missing distinct defect observation", c.ID)
				}
				want = *c.Observed
			default:
				t.Fatalf("%s: unknown class %q", c.ID, c.Class)
			}
			if c.Class != class {
				continue
			}
			counts[c.Layer]++
			t.Run(c.Layer+"/"+c.ID, func(t *testing.T) {
				got := runners[c.Layer](t, c.Inputs)
				if got != want {
					t.Fatalf("%s: got %+v, want %+v", c.Description, got, want)
				}
			})
		}
	}
	if len(seen) < 200 {
		t.Fatalf("only %d corpus cases", len(seen))
	}
	if class == "baseline" {
		for layer := range runners {
			if counts[layer] == 0 {
				t.Errorf("missing %s", layer)
			}
		}
	} else if counts["adapter"] < 3 || counts["contract"] < 2 {
		t.Error("missing defect evidence")
	}
	t.Logf("%s: %v", class, counts)
}
