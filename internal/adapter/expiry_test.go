package adapter

import (
	"errors"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"scopelock-mcp/internal/approval"
	"scopelock-mcp/internal/audit"
	"scopelock-mcp/internal/broker"
)

func TestMissionExpiryAsksAgain(t *testing.T) {
	for _, caller := range []string{"root", "helper"} {
		t.Run(caller, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := setup(t)
				root := l.register(t, "root", "")
				who := root
				in := scan(a, 22)
				first := l.approve(t, root, scan(a, 22, 443))
				if caller == "helper" {
					who = l.register(t, "helper", "root")
					l.call(t, who, in, "ok")
				}
				old := l.grants(t, root.Context)
				before := l.mock.TotalExecutions()
				synctest.Sleep(time.Until(old[0].ExpiresAt))
				callerSession, err := l.br.Sessions.Get(who.ID)
				check(t, err)
				if _, _, err := l.br.ResolveForCaller(callerSession, old[len(old)-1].GrantID); !errors.Is(err, broker.ErrGrantExpired) {
					t.Fatalf("broker at expiry: %v", err)
				}
				if caller == "helper" {
					// An event subscriber can observe expiry before the next call.
					l.request(t, "events?history=10", "", nil, nil)
				}

				p := l.call(t, who, in, "needs_approval")
				if p.Kind != "mission" || p.ID == "" || p.ID == first.ID ||
					len(p.Diff.Current) != 0 ||
					!slices.Equal(p.Diff.Add[0].Fields[0].Display, []string{a + "/32"}) || !slices.Equal(p.Diff.Add[0].Fields[1].Display, []string{"22"}) {
					t.Fatalf("expected fresh scope: %+v", p)
				}
				if again := l.call(t, who, in, "needs_approval"); again.ID != p.ID {
					t.Fatal("repeat call created another mission")
				}
				if ev, _ := l.log.Last(); ev.Category != audit.ApprovalPending || l.mock.TotalExecutions() != before {
					t.Fatalf("call at expiry reached backend or was not pending: %+v", ev)
				}
				for _, g := range l.grants(t, root.Context) {
					if g.Status != "expired" {
						t.Fatalf("old grant still usable: %+v", g)
					}
				}

				l.decide(t, who, in, p.ID, object{"approve": true}, "ok")
				grants := l.grants(t, root.Context)
				if len(grants) != 2*len(old) || l.mock.TotalExecutions() != before+1 {
					t.Fatalf("unexpected grants or execution count: %+v", grants)
				}
				fresh, used := grants[len(old)], grants[len(grants)-1]
				if fresh.OwnerSessionID != root.ID || fresh.DelegationDepth != 0 || fresh.CapabilityID == old[0].CapabilityID ||
					fresh.Status != "active" || !slices.Equal(fresh.Scope.Grants[0].Constraints["ports"].Values, []string{"22"}) || l.svc.IsRevoked(old[0].CapabilityID, root.Context) {
					t.Fatalf("incorrect new root: %+v", fresh)
				}
				if ev, _ := l.log.Last(); ev.GrantID != used.GrantID || used.OwnerSessionID != who.ID || used.RootCapabilityID != fresh.CapabilityID {
					t.Fatalf("wrong grant used: %+v", ev)
				}
				var history struct{ Events []event }
				l.request(t, "events?history=50", "", nil, &history)
				expired := 0
				for _, ev := range history.Events {
					if ev.Kind == "expired" && ev.Detail["grant_id"] == old[0].GrantID {
						expired++
					}
				}
				if expired != 1 {
					t.Fatalf("got %d mission expiry events", expired)
				}
			})
		})
	}
}

func TestMissionExpiryRespectsControls(t *testing.T) {
	for _, control := range []string{"pause", "context_id", "capability_id", "broker"} {
		t.Run(control, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				l := setup(t)
				root := l.register(t, "root", "")
				child := l.register(t, "child", "root")
				in := artifact()
				l.approve(t, root, in)
				g := l.grants(t, root.Context)[0]
				want := "revoked"
				switch control {
				case "pause":
					want = "paused"
					l.request(t, "pause", "", object{"context_id": root.Context}, nil)
				case "context_id":
					l.request(t, "operator/revoke", "", object{"context_id": root.Context}, nil)
				case "capability_id":
					l.request(t, "operator/revoke", "", object{"capability_id": g.CapabilityID}, nil)
				case "broker":
					check(t, l.br.RevokeGrant(g.GrantID, "operator"))
				}
				synctest.Sleep(time.Until(g.ExpiresAt) + 6*time.Minute)
				l.br.PurgeExpired(5 * time.Minute)
				l.request(t, "events?history=10", "", nil, nil)
				for _, who := range []identity{root, child} {
					if got := l.call(t, who, in, "denied"); got.Reason != want {
						t.Fatalf("want %s, got %+v", want, got)
					}
				}
				if len(l.svc.List()) != 1 || l.mock.TotalExecutions() != 1 {
					t.Fatal("blocked call proposed or executed")
				}
				if control == "pause" {
					l.request(t, "resume", "", object{"context_id": root.Context}, nil)
					l.approve(t, root, in)
				}
			})
		})
	}
}

func TestMissionExpiryRequiresValidSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := setup(t)
		root := l.register(t, "root", "")
		child := l.register(t, "child", "root")
		l.approve(t, root, artifact())
		synctest.Sleep(sessionTTL)
		for _, token := range []string{root.Token, child.Token, "unknown"} {
			code, _, err := send(l.http, base+"call", secret, token, artifact())
			check(t, err)
			if code != 401 {
				t.Fatalf("invalid session got HTTP %d", code)
			}
		}
		if len(l.svc.List()) != 1 || l.mock.TotalExecutions() != 1 {
			t.Fatal("invalid session proposed or executed")
		}
	})
}

func TestMissionExpiryRetiresPendingExpansion(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := setup(t)
		root := l.register(t, "root", "")
		l.approve(t, root, scan(a, 22))
		expires := l.grants(t, root.Context)[0].ExpiresAt
		synctest.Sleep(time.Until(expires) - time.Second)
		in := scan(a, 443)
		expand := l.call(t, root, in, "needs_approval")
		if expand.Kind != "expand" {
			t.Fatal("expected expansion before expiry")
		}
		// The long poll crosses the deadline. A second poll with the old ID
		// must find the same replacement card.
		in.ProposalID = expand.ID
		in.Wait = 1
		p := l.call(t, root, in, "needs_approval")
		if p.Kind != "mission" || p.ID == expand.ID || len(p.Diff.Current) != 0 {
			t.Fatalf("stale expansion reused: %+v", p)
		}
		in.Wait = 0
		if again := l.call(t, root, in, "needs_approval"); again.ID != p.ID {
			t.Fatal("poll created another replacement")
		}
		synctest.Wait()
		if old, ok := l.svc.Get(expand.ID); !ok || old.Status != approval.StatusCancelled {
			t.Fatalf("stale expansion still available: %+v", old)
		}
		var state struct {
			Contexts []struct{ Pending []proposalView }
		}
		l.request(t, "state", "", nil, &state)
		pending := state.Contexts[0].Pending
		if len(pending) != 1 || pending[0].ID != p.ID || pending[0].Kind != "mission" {
			t.Fatalf("unexpected cards: %+v", pending)
		}
		l.decide(t, root, in, p.ID, object{"approve": true}, "ok")
	})
}

func TestMissionExpiryDoesNotRestoreOlderProposal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := setup(t)
		root := l.register(t, "root", "")
		other := l.call(t, root, artifact(), "needs_approval")
		in := scan(a, 22)
		p := l.call(t, root, in, "needs_approval")
		l.decide(t, root, in, p.ID, object{"approve": true, "use_edited_scope": true,
			"targets": []string{a}, "ports": []int{22}, "ttl_seconds": 30}, "ok")
		synctest.Sleep(30 * time.Second)
		in.ProposalID = p.ID
		if retry := l.call(t, root, in, "needs_approval"); retry.ID == p.ID || retry.Kind != "mission" {
			t.Fatal("resuming an expired approval did not ask again")
		}
		fresh := l.call(t, root, artifact(), "needs_approval")
		if fresh.ID == other.ID {
			t.Fatal("reused proposal from before the expired mission")
		}
		l.decide(t, root, artifact(), fresh.ID, object{"approve": true}, "ok")
	})
}

func TestExpansionApprovedAfterMissionExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := setup(t)
		root := l.register(t, "root", "")
		l.approve(t, root, scan(a, 22))
		expires := l.grants(t, root.Context)[0].ExpiresAt
		synctest.Sleep(time.Until(expires) - time.Second)
		in := scan(a, 443)
		expand := l.call(t, root, in, "needs_approval")
		synctest.Sleep(time.Second)
		// The approval arrives before a call or timeline read observes expiry.
		l.request(t, "operator/decide", "", object{"proposal_id": expand.ID, "digest": expand.Digest, "approve": true}, nil)
		synctest.Wait()
		in.ProposalID = expand.ID
		fresh := l.call(t, root, in, "needs_approval")
		if fresh.Kind != "mission" || l.mock.TotalExecutions() != 1 || len(l.grants(t, root.Context)) != 1 {
			t.Fatal("late expansion restored expired authority")
		}
		l.decide(t, root, in, fresh.ID, object{"approve": true}, "ok")
	})
}
