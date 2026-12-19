package primitive_test

import (
	"crypto/ed25519"
	cryptorand "crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/datalog"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"

	"scopelock-mcp/internal/primitive"
)

const propertyCases = 10000

func testKeypair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	priv := ed25519.NewKeyFromSeed(seed[:])
	return priv.Public().(ed25519.PublicKey), priv
}

var (
	sharedParser = parser.New()
	allowAllPol  = sharedParser.Must().Policy("allow if true", nil)
)

func checkBlock(t *testing.T, p primitive.Primitive, field string, constraint []string) biscuit.ParsedBlock {
	t.Helper()
	branches, err := p.CompileConstraint(field, "p0", constraint)
	if err != nil {
		t.Fatalf("CompileConstraint(%s, %v): %v", p.Name(), constraint, err)
	}
	params := parser.ParametersMap{}
	alts := make([]string, 0, len(branches))
	for _, b := range branches {
		alts = append(alts, b.Datalog)
		for k, v := range b.Params {
			params[k] = v
		}
	}
	src := "check if " + strings.Join(alts, " or ") + ";\n"
	blk, err := sharedParser.Block(src, params)
	if err != nil {
		t.Fatalf("parse block %q: %v", src, err)
	}
	return blk
}

func buildCheckToken(t *testing.T, priv ed25519.PrivateKey, p primitive.Primitive, field string, constraint []string) *biscuit.Biscuit {
	t.Helper()
	blk := checkBlock(t, p, field, constraint)
	builder := biscuit.NewBuilder(priv)
	if err := builder.AddBlock(blk); err != nil {
		t.Fatalf("AddBlock: %v", err)
	}
	tok, err := builder.Build()
	if err != nil {
		t.Fatalf("Build: %v", err)
	}
	return tok
}

func evalCheckToken(t *testing.T, pub ed25519.PublicKey, tok *biscuit.Biscuit, facts []primitive.Fact) bool {
	t.Helper()
	a, err := tok.Authorizer(pub, biscuit.WithWorldOptions(
		datalog.WithMaxDuration(100*time.Millisecond),
		datalog.WithMaxFacts(256),
		datalog.WithMaxIterations(64),
	))
	if err != nil {
		t.Fatalf("Authorizer: %v", err)
	}
	for _, f := range facts {
		a.AddFact(f.ToBiscuit())
	}
	a.AddPolicy(allowAllPol)
	return a.Authorize() == nil
}

// --- Generators for seeded property tests ---

func genCIDRConstraintVal(rng *rand.Rand) string {
	if rng.Intn(4) == 0 {
		// IPv6 prefix (avoid /0)
		var b [16]byte
		switch rng.Intn(3) {
		case 0:
			b[0] = 0xfd
			b[15] = byte(rng.Intn(16))
		case 1:
			b[0], b[1] = 0x20, 0x01
			b[2], b[3] = 0x0d, 0xb8
			b[15] = byte(rng.Intn(8))
		default:
			for i := range b {
				b[i] = byte(rng.Intn(256))
			}
		}
		bits := 1 + rng.Intn(128)
		if rng.Intn(5) == 0 {
			return netip.AddrFrom16(b).String() // bare IP
		}
		return netip.PrefixFrom(netip.AddrFrom16(b), bits).String()
	}
	// IPv4 prefix (pool of overlapping subnets so Covers/SubsetOf hit both true and false often)
	var b [4]byte
	switch rng.Intn(3) {
	case 0:
		b = [4]byte{192, 168, byte(rng.Intn(4)), byte(rng.Intn(16))}
	case 1:
		b = [4]byte{10, byte(rng.Intn(4)), byte(rng.Intn(4)), byte(rng.Intn(16))}
	default:
		b = [4]byte{byte(1 + rng.Intn(223)), byte(rng.Intn(256)), byte(rng.Intn(256)), byte(rng.Intn(256))}
	}
	if rng.Intn(5) == 0 {
		return netip.AddrFrom4(b).String()
	}
	bits := 1 + rng.Intn(32)
	if rng.Intn(2) == 0 {
		choices := []int{8, 16, 24, 28, 30, 32}
		bits = choices[rng.Intn(len(choices))]
	}
	return netip.PrefixFrom(netip.AddrFrom4(b), bits).String()
}

func genCIDRArgRaw(rng *rand.Rand) json.RawMessage {
	var s string
	switch rng.Intn(5) {
	case 0:
		s = fmt.Sprintf("192.168.%d.%d", rng.Intn(4), rng.Intn(16))
	case 1:
		s = fmt.Sprintf("10.%d.%d.%d", rng.Intn(4), rng.Intn(4), rng.Intn(16))
	case 2:
		// IPv4-mapped IPv6
		s = fmt.Sprintf("::ffff:192.168.%d.%d", rng.Intn(4), rng.Intn(16))
	case 3:
		s = fmt.Sprintf("fd00::%x", rng.Intn(16))
	default:
		s = fmt.Sprintf("2001:0db8::%x", rng.Intn(8))
	}
	raw, _ := json.Marshal(s)
	return raw
}

var intPool = []int{22, 53, 80, 443, 8080, 8443, 1, 65535, 3000, 5432, 6379, 9000}

func genIntSetConstraintVal(rng *rand.Rand) string {
	if rng.Intn(3) == 0 {
		return strconv.Itoa(1 + rng.Intn(65535))
	}
	return strconv.Itoa(intPool[rng.Intn(len(intPool))])
}

func genIntSetArgRaw(rng *rand.Rand) json.RawMessage {
	n := 1 + rng.Intn(5)
	arr := make([]int, n)
	for i := range arr {
		if rng.Intn(4) == 0 {
			arr[i] = 1 + rng.Intn(65535)
		} else {
			arr[i] = intPool[rng.Intn(len(intPool))]
		}
	}
	raw, _ := json.Marshal(arr)
	return raw
}

var idPool = []string{"auth-log-01", "web-access-01", "web_access_2", "db_audit-2", "metrics", "a", "0", "svc-9_prod"}

func genIDSetConstraintVal(rng *rand.Rand) string {
	if rng.Intn(3) == 0 {
		const alnum = "abcdefghijklmnopqrstuvwxyz0123456789"
		const body = alnum + "-_"
		l := 1 + rng.Intn(12)
		var sb strings.Builder
		sb.WriteByte(alnum[rng.Intn(len(alnum))])
		for i := 1; i < l; i++ {
			sb.WriteByte(body[rng.Intn(len(body))])
		}
		return sb.String()
	}
	return idPool[rng.Intn(len(idPool))]
}

func genIDSetArgRaw(rng *rand.Rand) json.RawMessage {
	raw, _ := json.Marshal(genIDSetConstraintVal(rng))
	return raw
}

var (
	ownerPool = []string{"acme", "AcMe", "beta-org", "org_1", "x.y"}
	repoPool  = []string{"site", "Site", "api-v2", "tools_1", "a.b", "docs"}
)

func genRepoConstraintVal(rng *rand.Rand) string {
	o := ownerPool[rng.Intn(len(ownerPool))]
	if rng.Intn(3) == 0 {
		return o + "/*"
	}
	r := repoPool[rng.Intn(len(repoPool))]
	return o + "/" + r
}

func genRepoArgRaw(rng *rand.Rand) json.RawMessage {
	o := ownerPool[rng.Intn(len(ownerPool))]
	r := repoPool[rng.Intn(len(repoPool))]
	raw, _ := json.Marshal(map[string]string{"owner": o, "repo": r})
	return raw
}

var segPool = []string{"docs", "Docs", "src", "api", "v1", "README.md", "sub-1", "a_b", "pkg"}

func genPathVal(rng *rand.Rand) string {
	depth := rng.Intn(6) // 0 => "" (repo root)
	if depth == 0 {
		return ""
	}
	segs := make([]string, depth)
	for i := range segs {
		segs[i] = segPool[rng.Intn(len(segPool))]
	}
	return strings.Join(segs, "/")
}

func genPathArgRaw(rng *rand.Rand) json.RawMessage {
	raw, _ := json.Marshal(genPathVal(rng))
	return raw
}

var (
	absRootPool = []string{"lab", "Lab", "tmp"}
	absSegPool  = []string{"ev", "evidence", "evidence2", "Evidence", "reports", "sub-1", "a_b", "README.md", "my file.txt"}
)

func genAbsPathVal(rng *rand.Rand) string {
	depth := 1 + rng.Intn(5) // 1..5 segments (root "/" is forbidden)
	segs := make([]string, depth)
	segs[0] = absRootPool[rng.Intn(len(absRootPool))]
	for i := 1; i < depth; i++ {
		segs[i] = absSegPool[rng.Intn(len(absSegPool))]
	}
	return "/" + strings.Join(segs, "/")
}

func genAbsPathArgRaw(rng *rand.Rand) json.RawMessage {
	raw, _ := json.Marshal(genAbsPathVal(rng))
	return raw
}

var refPool = []string{
	"refs/heads/main",
	"refs/heads/release/v1",
	"refs/heads/Main",
	"refs/tags/v1.0.0",
	"refs/tags/v2.0.0-rc1",
	"0123456789abcdef0123456789abcdef01234567",
	"ABCDEF0123456789ABCDEF0123456789ABCDEF01",
}

func genGitRefConstraintVal(rng *rand.Rand) string {
	if rng.Intn(5) == 0 {
		return "default"
	}
	if rng.Intn(4) == 0 {
		var b [20]byte
		for i := range b {
			b[i] = byte(rng.Intn(256))
		}
		h := hex.EncodeToString(b[:])
		if rng.Intn(2) == 0 {
			return strings.ToUpper(h)
		}
		return h
	}
	return refPool[rng.Intn(len(refPool))]
}

func genGitRefArgRaw(rng *rand.Rand) json.RawMessage {
	if rng.Intn(5) == 0 {
		return nil // absent optional ref => "default"
	}
	s := refPool[rng.Intn(len(refPool))]
	raw, _ := json.Marshal(s)
	return raw
}

type propSpec struct {
	prim     primitive.Primitive
	genVal   func(*rand.Rand) string
	genArg   func(*rand.Rand) json.RawMessage
	genSubOf func(*rand.Rand, []string) []string
}

func genSlice(rng *rand.Rand, gen func(*rand.Rand) string, maxN int) []string {
	n := 1 + rng.Intn(maxN)
	out := make([]string, n)
	for i := range out {
		out[i] = gen(rng)
	}
	return out
}

func TestPropertiesAllPrimitives(t *testing.T) {
	pub, priv := testKeypair(t)

	specs := []propSpec{
		{
			prim:   primitive.CIDR{},
			genVal: genCIDRConstraintVal,
			genArg: genCIDRArgRaw,
		},
		{
			prim:   primitive.IntSet{},
			genVal: genIntSetConstraintVal,
			genArg: genIntSetArgRaw,
		},
		{
			prim:   primitive.IDSet{},
			genVal: genIDSetConstraintVal,
			genArg: genIDSetArgRaw,
		},
		{
			prim:   primitive.Repo{},
			genVal: genRepoConstraintVal,
			genArg: genRepoArgRaw,
		},
		{
			prim:   primitive.PathPrefix{},
			genVal: genPathVal,
			genArg: genPathArgRaw,
		},
		{
			prim:   primitive.AbsPathPrefix{},
			genVal: genAbsPathVal,
			genArg: genAbsPathArgRaw,
		},
		{
			prim:   primitive.GitRef{},
			genVal: genGitRefConstraintVal,
			genArg: genGitRefArgRaw,
		},
	}

	for _, tc := range []struct {
		name              string
		constraints, args []string
	}{
		{"hostname", []string{"*.example.org", "*.dev.example.org", "BÜCHER.example.org", "app.test"}, []string{"A.dev.example.org", "a.example.org", "other.test", "xn--bcher-kva.example.org", "app.test", "example.org"}},
		{"enum", []string{"red", "green", "Blue"}, []string{"red", "green", "Blue", "blue"}},
		{"exact", []string{"", "--mode=A", "multi word", "\n", "é", "a\\b"}, []string{"", "--mode=A", "--mode=a", "multi  word", "e\u0301", "a\\b", "\n"}},
	} {
		prim, ok := primitive.Lookup(tc.name)
		if !ok {
			t.Errorf("missing %s", tc.name)
			continue
		}
		specs = append(specs, propSpec{prim: prim, genVal: func(r *rand.Rand) string { return tc.constraints[r.Intn(len(tc.constraints))] }, genArg: func(r *rand.Rand) json.RawMessage { b, _ := json.Marshal(tc.args[r.Intn(len(tc.args))]); return b }})
	}
	for idx, sp := range specs {
		sp := sp
		t.Run(sp.prim.Name(), func(t *testing.T) {
			rng := rand.New(rand.NewSource(int64(20261216 + idx*1009)))
			const field = "f"

			var (
				subsetTrueCount  int
				coversTrueCount  int
				coversFalseCount int
			)

			// 1. Canonical idempotence & SubsetOf soundness across >= 10,000 cases.
			for i := 0; i < propertyCases; i++ {
				raw := sp.genVal(rng)
				c1, err := sp.prim.Canonical(raw)
				if err != nil {
					t.Fatalf("case %d: Canonical(%q) failed: %v", i, raw, err)
				}
				c2, err := sp.prim.Canonical(c1)
				if err != nil || c2 != c1 {
					t.Fatalf("case %d: Canonical not idempotent: %q -> %q -> %q (%v)", i, raw, c1, c2, err)
				}

				parent := genSlice(rng, sp.genVal, 4)
				var child []string
				if rng.Intn(2) == 0 {
					// Frequently construct a slice drawn from parent so SubsetOf==true is heavily exercised.
					child = []string{parent[rng.Intn(len(parent))]}
					if sp.prim.Name() == "repo" && strings.HasSuffix(child[0], "/*") && rng.Intn(2) == 0 {
						owner := strings.TrimSuffix(child[0], "/*")
						child[0] = owner + "/" + repoPool[rng.Intn(len(repoPool))]
					}
					if sp.prim.Name() == "path_prefix" && rng.Intn(2) == 0 {
						if child[0] == "" {
							child[0] = segPool[rng.Intn(len(segPool))]
						} else {
							child[0] = child[0] + "/" + segPool[rng.Intn(len(segPool))]
						}
					}
					if sp.prim.Name() == "abs_path_prefix" && rng.Intn(2) == 0 {
						child[0] = child[0] + "/" + absSegPool[rng.Intn(len(absSegPool))]
					}
					if sp.prim.Name() == "cidr" && rng.Intn(2) == 0 {
						if canonP, err := sp.prim.Canonical(child[0]); err == nil {
							if pfx, err := netip.ParsePrefix(canonP); err == nil && pfx.Bits() < pfx.Addr().BitLen() {
								narrow := netip.PrefixFrom(pfx.Addr(), pfx.Bits()+1).Masked()
								child[0] = narrow.String()
							}
						}
					}
				} else {
					child = genSlice(rng, sp.genVal, 3)
				}

				argRaw := sp.genArg(rng)
				arg, err := sp.prim.CanonicalArg(argRaw)
				if err != nil {
					t.Fatalf("case %d: CanonicalArg(%s) failed: %v", i, string(argRaw), err)
				}
				facts := sp.prim.Facts(field, arg)
				if len(facts) == 0 || len(facts) > sp.prim.MaxFacts() {
					t.Fatalf("case %d: len(Facts)=%d outside 1..%d", i, len(facts), sp.prim.MaxFacts())
				}

				if sp.prim.SubsetOf(child, parent) {
					subsetTrueCount++
					if sp.prim.Covers(child, arg) && !sp.prim.Covers(parent, arg) {
						t.Fatalf("case %d: SubsetOf unsound! child=%v parent=%v arg=%+v", i, child, parent, arg)
					}
				}
			}

			// 2. Agreement between Covers() and compiled Datalog evaluated by a real Biscuit authorizer
			// across >= 10,000 (constraint, arg) pairs per primitive.
			// Build 2,000 distinct signed tokens and evaluate 5 random args each = 10,000 real Biscuit evaluations.
			const tokensPerPrim = 2000
			const argsPerToken = propertyCases / tokensPerPrim
			for ti := 0; ti < tokensPerPrim; ti++ {
				constraint := genSlice(rng, sp.genVal, 4)
				tok := buildCheckToken(t, priv, sp.prim, field, constraint)
				var attenuated *biscuit.Biscuit
				var child []string
				switch sp.prim.Name() {
				case "hostname", "enum", "exact", "abs_path_prefix":
					// Include both valid narrowing and arbitrary holder checks.
					// The latter must never authorize anything outside the parent.
					child = []string{constraint[rng.Intn(len(constraint))]}
					if sp.prim.Name() == "abs_path_prefix" && ti%4 == 0 {
						// Narrow to a child path absent from the parent's symbol table.
						child[0] = child[0] + "/" + absSegPool[rng.Intn(len(absSegPool))]
					} else if ti%2 == 1 {
						child = genSlice(rng, sp.genVal, 3)
					}
					block := tok.CreateBlock()
					if err := block.AddBlock(checkBlock(t, sp.prim, field, child)); err != nil {
						t.Fatal(err)
					}
					var err error
					attenuated, err = tok.Append(cryptorand.Reader, block.Build())
					if err != nil {
						t.Fatal(err)
					}
				}
				for ai := 0; ai < argsPerToken; ai++ {
					argRaw := sp.genArg(rng)
					arg, err := sp.prim.CanonicalArg(argRaw)
					if err != nil {
						t.Fatalf("biscuit case (%d,%d): CanonicalArg(%s): %v", ti, ai, string(argRaw), err)
					}
					facts := sp.prim.Facts(field, arg)
					if len(facts) > sp.prim.MaxFacts() {
						t.Fatalf("biscuit case (%d,%d): len(Facts)=%d > MaxFacts=%d", ti, ai, len(facts), sp.prim.MaxFacts())
					}
					want := sp.prim.Covers(constraint, arg)
					got := evalCheckToken(t, pub, tok, facts)
					if got != want {
						t.Fatalf("biscuit disagreement on %s: constraint=%v arg=%+v Covers=%v Biscuit=%v",
							sp.prim.Name(), constraint, arg, want, got)
					}
					if attenuated != nil {
						allowed := evalCheckToken(t, pub, attenuated, facts)
						if allowed != (want && sp.prim.Covers(child, arg)) {
							t.Fatalf("attenuation mismatch: parent=%q child=%q arg=%q allowed=%v", constraint, child, arg.Canonical, allowed)
						}
					}
					if want {
						coversTrueCount++
					} else {
						coversFalseCount++
					}
				}
			}

			if subsetTrueCount == 0 {
				t.Fatalf("expected SubsetOf==true cases to be exercised")
			}
			if coversTrueCount == 0 || coversFalseCount == 0 {
				t.Fatalf("expected both Covers==true (%d) and Covers==false (%d) cases", coversTrueCount, coversFalseCount)
			}
			t.Logf("%s: 10000 property cases + 10000 real Biscuit evals (subsetTrue=%d, allow=%d, deny=%d)",
				sp.prim.Name(), subsetTrueCount, coversTrueCount, coversFalseCount)
		})
	}
}

func TestCanonicalArgRejectsNonCanonicalAndAmbiguous(t *testing.T) {
	t.Run("cidr", func(t *testing.T) {
		p := primitive.CIDR{}
		badArgs := []string{
			``, `null`, `123`, `true`, `[]`, `{}`,
			`""`, `"0.0.0.0/0"`, `"192.168.56.0/24"`, `"192.168.56.1/32"`,
			`"fe80::1%eth0"`, `" 192.168.56.1"`, `"192.168.56.1 "`,
			`"010.0.0.1"`, `"127.1"`, `"0x7f000001"`, `"example.com"`,
			`"192.168.56.1" "10.0.0.1"`,
		}
		for _, raw := range badArgs {
			if _, err := p.CanonicalArg(json.RawMessage(raw)); err == nil {
				t.Errorf("cidr.CanonicalArg(%s) should fail", raw)
			}
		}
		badConstraints := []string{
			"", "0.0.0.0/0", "::/0", "::ffff:0.0.0.0/96", "::ffff:10.0.0.0/64",
			"fe80::1%eth0/64", "10.0.0.0/33", "::1/129", " 10.0.0.0/24", "10.0.0.0/24 ",
			"example.com/24",
		}
		for _, raw := range badConstraints {
			if _, err := p.Canonical(raw); err == nil {
				t.Errorf("cidr.Canonical(%q) should fail", raw)
			}
		}
		// Unmap ::ffff:10.0.0.1 -> 10.0.0.1
		arg, err := p.CanonicalArg(json.RawMessage(`"::ffff:10.0.0.1"`))
		if err != nil || arg.Canonical != "10.0.0.1" {
			t.Fatalf("expected unmapped 10.0.0.1, got %+v %v", arg, err)
		}
		if len(p.Facts("target", arg)) != 33 {
			t.Fatalf("IPv4 facts = %d, want 33", len(p.Facts("target", arg)))
		}
		arg6, err := p.CanonicalArg(json.RawMessage(`"2001:0db8::0001"`))
		if err != nil || arg6.Canonical != "2001:db8::1" {
			t.Fatalf("expected 2001:db8::1, got %+v %v", arg6, err)
		}
		if len(p.Facts("target", arg6)) != 129 {
			t.Fatalf("IPv6 facts = %d, want 129", len(p.Facts("target", arg6)))
		}
		// Item 3: host-bit masking flag + special addresses allowed by policy.
		canon, masked, err := p.CanonicalWithMaskInfo("192.168.56.10/24")
		if err != nil || canon != "192.168.56.0/24" || !masked {
			t.Fatalf("CanonicalWithMaskInfo(192.168.56.10/24) = (%q, %v, %v), want (192.168.56.0/24, true, nil)", canon, masked, err)
		}
		canon2, masked2, err := p.CanonicalWithMaskInfo("192.168.56.0/24")
		if err != nil || canon2 != "192.168.56.0/24" || masked2 {
			t.Fatalf("CanonicalWithMaskInfo(192.168.56.0/24) = (%q, %v, %v), want (192.168.56.0/24, false, nil)", canon2, masked2, err)
		}
		for _, special := range []string{`"127.0.0.1"`, `"::1"`, `"::ffff:127.0.0.1"`} {
			if _, err := p.CanonicalArg(json.RawMessage(special)); err != nil {
				t.Errorf("special address %s should be syntactically accepted by policy: %v", special, err)
			}
		}
	})

	t.Run("int_set", func(t *testing.T) {
		p := primitive.IntSet{}
		over64 := make([]string, 65)
		for i := range over64 {
			over64[i] = strconv.Itoa(i + 1)
		}
		badArgs := []string{
			``, `null`, `80`, `"80"`, `{}`, `[]`,
			`[0]`, `[-1]`, `[65536]`, `[65616]`,
			`["80"]`, `[80.0]`, `[80.5]`, `[8e1]`, `[true]`, `[null]`,
			`[` + strings.Join(over64, ",") + `]`,
			`[80] [443]`,
		}
		for _, raw := range badArgs {
			if _, err := p.CanonicalArg(json.RawMessage(raw)); err == nil {
				t.Errorf("int_set.CanonicalArg(%s) should fail", raw)
			}
		}
		badConstraints := []string{"", "0", "-1", "65536", "080", "+80", " 80", "80 ", "80.0", "8e1", "abc"}
		for _, raw := range badConstraints {
			if _, err := p.Canonical(raw); err == nil {
				t.Errorf("int_set.Canonical(%q) should fail", raw)
			}
		}
		arg, err := p.CanonicalArg(json.RawMessage(`[443, 80, 443]`))
		if err != nil || len(arg.Ints) != 2 || arg.Ints[0] != 80 || arg.Ints[1] != 443 {
			t.Fatalf("got %+v %v", arg, err)
		}
	})

	t.Run("id_set", func(t *testing.T) {
		p := primitive.IDSet{}
		// Item 9: match v1 ValidArtifactID exactly ([a-z0-9] first, then [a-z0-9_-], 1..64).
		for _, ok := range []string{`"auth-log-01"`, `"web_access_2"`, `"a"`, `"0"`, `"a_b-c"`} {
			if _, err := p.CanonicalArg(json.RawMessage(ok)); err != nil {
				t.Errorf("id_set.CanonicalArg(%s) should succeed: %v", ok, err)
			}
		}
		tooLong := `"` + strings.Repeat("a", 65) + `"`
		badArgs := []string{
			``, `null`, `123`, `[]`, `""`,
			`"A"`, `"Auth-Log-01"`, `"-leading"`, `"_leading"`, `"a/b"`, `"../etc/passwd"`,
			`"a.txt"`, `"a b"`, `"a\u0000b"`, tooLong,
		}
		for _, raw := range badArgs {
			if _, err := p.CanonicalArg(json.RawMessage(raw)); err == nil {
				t.Errorf("id_set.CanonicalArg(%s) should fail", raw)
			}
		}
	})

	t.Run("repo", func(t *testing.T) {
		p := primitive.Repo{}
		longOwner := strings.Repeat("a", 40)
		longName := strings.Repeat("b", 101)
		badArgs := []string{
			``, `null`, `"acme/site"`, `[]`, `{}`,
			`{"owner":"acme"}`,
			`{"repo":"site"}`,
			`{"owner":"acme","repo":"site","extra":"x"}`,
			`{"owner":"acme","Owner":"evil","repo":"site"}`,
			`{"owner":123,"repo":"site"}`,
			`{"owner":"acme","repo":"*"}`,
			`{"owner":".","repo":"site"}`,
			`{"owner":"..","repo":"site"}`,
			`{"owner":"acme","repo":"."}`,
			`{"owner":"acme","repo":".."}`,
			`{"owner":"acme","repo":"site.git"}`,
			`{"owner":"acme","repo":"site.GIT"}`,
			`{"owner":"acme.git","repo":"site"}`,
			`{"owner":"acme/sub","repo":"site"}`,
			`{"owner":"` + longOwner + `","repo":"site"}`,
			`{"owner":"acme","repo":"` + longName + `"}`,
		}
		for _, raw := range badArgs {
			if _, err := p.CanonicalArg(json.RawMessage(raw)); err == nil {
				t.Errorf("repo.CanonicalArg(%s) should fail", raw)
			}
		}
		badConstraints := []string{
			"", "acme", "acme/", "/site", "a/b/c", "*/*", "*/site", "acme/*x", "acme/x*",
			"acme/..", "acme/.", "./site", "../site", "acme/site.git", "acme/site.GIT",
			longOwner + "/site", "acme/" + longName, "acme/site ", "acme/s ite",
		}
		for _, raw := range badConstraints {
			if _, err := p.Canonical(raw); err == nil {
				t.Errorf("repo.Canonical(%q) should fail", raw)
			}
		}
	})

	t.Run("path_prefix", func(t *testing.T) {
		p := primitive.PathPrefix{}
		seg33 := strings.Repeat("a/", 32) + "a"
		long1025 := strings.Repeat("a", 1025)
		badArgs := []string{
			``, `null`, `123`, `[]`,
			`"/docs"`, `"docs/"`, `"/"`, `"a//b"`, `"a/./b"`, `"a/../b"`, `"."`, `".."`,
			`"a\\b"`, `"docs\u0000"`, `"docs\n"`, `"docs\t"`, `"docs\u007f"`, `"café"`,
			`"docs/%2e%2e"`, `"100%"`, `"%2f"`,
			`" docs"`, `"docs "`, `"docs/ sub"`, `"docs/sub "`, `" "`,
			`"` + seg33 + `"`, `"` + long1025 + `"`,
		}
		for _, raw := range badArgs {
			if _, err := p.CanonicalArg(json.RawMessage(raw)); err == nil {
				t.Errorf("path_prefix.CanonicalArg(%s) should fail", raw)
			}
		}
		// Item 2: .git is not special-cased by path_prefix (documented behavior).
		if _, err := p.CanonicalArg(json.RawMessage(`".git/config"`)); err != nil {
			t.Errorf(".git/config should be accepted syntactically by path_prefix: %v", err)
		}
		// Internal spaces inside a segment (not leading/trailing) remain valid printable ASCII.
		if _, err := p.CanonicalArg(json.RawMessage(`"docs/my file.md"`)); err != nil {
			t.Errorf("internal space should be allowed: %v", err)
		}
		// "" is repo root (1 fact), 32 segments is 33 facts == MaxFacts.
		rootArg, err := p.CanonicalArg(json.RawMessage(`""`))
		if err != nil || rootArg.Canonical != "" {
			t.Fatalf("empty string should be valid repo root, got %+v %v", rootArg, err)
		}
		if len(p.Facts("path", rootArg)) != 1 {
			t.Fatalf("root path facts = %d, want 1", len(p.Facts("path", rootArg)))
		}
		seg32 := strings.Repeat("a/", 31) + "a"
		arg32, err := p.CanonicalArg(json.RawMessage(`"` + seg32 + `"`))
		if err != nil {
			t.Fatalf("32 segments should be valid: %v", err)
		}
		if len(p.Facts("path", arg32)) != 33 || len(p.Facts("path", arg32)) != p.MaxFacts() {
			t.Fatalf("32-segment facts = %d, want 33", len(p.Facts("path", arg32)))
		}
		// Boundary prefix safety: "docs/sub" must NOT cover "docs/sub2".
		sub2, _ := p.CanonicalArg(json.RawMessage(`"docs/sub2"`))
		if p.Covers([]string{"docs/sub"}, sub2) {
			t.Fatal("docs/sub must not cover docs/sub2")
		}
		// Case-sensitive: "Docs/a" must NOT be covered by "docs".
		upper, _ := p.CanonicalArg(json.RawMessage(`"Docs/a"`))
		if p.Covers([]string{"docs"}, upper) {
			t.Fatal("path_prefix must be case-sensitive")
		}
	})

	t.Run("abs_path_prefix", func(t *testing.T) {
		p := primitive.AbsPathPrefix{}
		seg33 := strings.Repeat("/a", 33)
		long1025 := "/" + strings.Repeat("a", 1024)
		badInputs := []string{
			``, `null`, `123`, `[]`, `{}`,
			`""`, `"/"`, `"//"`, `"//lab"`, `"//lab/evidence"`,
			`"/lab/evidence/"`, `"/lab//evidence"`, `"/lab/./evidence"`, `"/lab/../etc"`,
			`"/."`, `"/.."`, `"."`, `".."`,
			`"~/x"`, `"/~/x"`, `"/lab/~user"`, `"/lab/file~"`, `"~"`,
			`"relative/x"`, `"lab/evidence"`,
			`"\\"`, `"/lab\\evidence"`, `"/lab/a\\b"`,
			`"%2e"`, `"/lab/%2e"`, `"/lab/%2e%2e"`, `"/lab/100%"`, `"/lab/%2f"`,
			`"/lab/café"`, `"/lab/α"`, `"/lab/日本語"`,
			`"/lab/a\u0000b"`, `"/lab/a\nb"`, `"/lab/a\rb"`, `"/lab/a\tb"`, `"/lab/a\u007fb"`,
			`"/ lab"`, `"/lab "`, `"/lab/ evidence"`, `"/lab/evidence "`, `"/ "`,
			`"` + seg33 + `"`, `"` + long1025 + `"`,
		}
		for _, raw := range badInputs {
			if _, err := p.CanonicalArg(json.RawMessage(raw)); err == nil {
				t.Errorf("abs_path_prefix.CanonicalArg(%s) should fail", raw)
			}
			var s string
			if err := json.Unmarshal([]byte(raw), &s); err == nil {
				if _, err := p.Canonical(s); err == nil {
					t.Errorf("abs_path_prefix.Canonical(%q) should fail", s)
				}
			}
		}

		// Valid internal space inside a segment.
		if _, err := p.CanonicalArg(json.RawMessage(`"/lab/my file.txt"`)); err != nil {
			t.Errorf("internal space should be allowed: %v", err)
		}

		// Exact 1024-byte boundary accepted; 1025 rejected above.
		exact1024 := "/" + strings.Repeat("a", 1023)
		if len(exact1024) != 1024 {
			t.Fatalf("len=%d", len(exact1024))
		}
		if _, err := p.Canonical(exact1024); err != nil {
			t.Fatalf("1024-byte path should be valid: %v", err)
		}
		if _, err := p.CanonicalArg(json.RawMessage(`"` + exact1024 + `"`)); err != nil {
			t.Fatalf("1024-byte arg should be valid: %v", err)
		}

		// Exact 32-segment boundary accepted (32 facts == MaxFacts); 33 rejected above.
		seg32 := strings.Repeat("/a", 32)
		arg32, err := p.CanonicalArg(json.RawMessage(`"` + seg32 + `"`))
		if err != nil {
			t.Fatalf("32 segments should be valid: %v", err)
		}
		if got := len(p.Facts("path", arg32)); got != 32 || got != p.MaxFacts() {
			t.Fatalf("32-segment facts = %d, want 32 (MaxFacts=%d)", got, p.MaxFacts())
		}

		// Single segment emits 1 fact (never root "/").
		arg1, err := p.CanonicalArg(json.RawMessage(`"/lab"`))
		if err != nil {
			t.Fatalf("/lab should be valid: %v", err)
		}
		facts1 := p.Facts("path", arg1)
		if len(facts1) != 1 {
			t.Fatalf("/lab facts = %d, want 1", len(facts1))
		}

		// Segment-aligned boundary safety:
		// /lab/evidence covers /lab/evidence and /lab/evidence/file.txt, NOT /lab/evidence2.
		evExact, _ := p.CanonicalArg(json.RawMessage(`"/lab/evidence"`))
		evChild, _ := p.CanonicalArg(json.RawMessage(`"/lab/evidence/report.txt"`))
		evSibling, _ := p.CanonicalArg(json.RawMessage(`"/lab/evidence2"`))
		evSiblingChild, _ := p.CanonicalArg(json.RawMessage(`"/lab/evidence2/report.txt"`))
		if !p.Covers([]string{"/lab/evidence"}, evExact) {
			t.Fatal("/lab/evidence must cover /lab/evidence")
		}
		if !p.Covers([]string{"/lab/evidence"}, evChild) {
			t.Fatal("/lab/evidence must cover /lab/evidence/report.txt")
		}
		if p.Covers([]string{"/lab/evidence"}, evSibling) {
			t.Fatal("/lab/evidence must not cover /lab/evidence2")
		}
		if p.Covers([]string{"/lab/evidence"}, evSiblingChild) {
			t.Fatal("/lab/evidence must not cover /lab/evidence2/report.txt")
		}
		if p.Covers([]string{"/lab/ev"}, evExact) {
			t.Fatal("/lab/ev must not cover /lab/evidence")
		}
		// Case-sensitive: /Lab/evidence must not be covered by /lab/evidence.
		upper, _ := p.CanonicalArg(json.RawMessage(`"/Lab/evidence"`))
		if p.Covers([]string{"/lab/evidence"}, upper) {
			t.Fatal("abs_path_prefix must be case-sensitive")
		}

		// Attenuation (SubsetOf): narrowing allowed, widening refused.
		if !p.SubsetOf([]string{"/lab/evidence"}, []string{"/lab"}) {
			t.Fatal("narrowing /lab -> /lab/evidence must be allowed")
		}
		if !p.SubsetOf([]string{"/lab/evidence/sub", "/lab/reports"}, []string{"/lab"}) {
			t.Fatal("narrowing /lab -> {/lab/evidence/sub, /lab/reports} must be allowed")
		}
		if p.SubsetOf([]string{"/lab"}, []string{"/lab/evidence"}) {
			t.Fatal("widening /lab/evidence -> /lab must be refused")
		}
		if p.SubsetOf([]string{"/lab/evidence2"}, []string{"/lab/evidence"}) {
			t.Fatal("sibling widening /lab/evidence -> /lab/evidence2 must be refused")
		}
		if p.SubsetOf([]string{"/lab/evidence", "/etc"}, []string{"/lab"}) {
			t.Fatal("partial widening adding /etc must be refused")
		}
		if p.SubsetOf([]string{"/"}, []string{"/lab"}) || p.SubsetOf([]string{"/lab"}, []string{"/"}) {
			t.Fatal("root '/' must never participate in SubsetOf")
		}

		// Describe is lossless and sorted.
		desc := p.Describe([]string{"/lab/reports", "/lab/evidence", "/lab/evidence"})
		if len(desc) != 2 || desc[0] != "/lab/evidence" || desc[1] != "/lab/reports" {
			t.Fatalf("unexpected Describe: %v", desc)
		}

		// Real Biscuit attenuation where narrowed child path is absent from parent's symbol table.
		pub, priv := testKeypair(t)
		parentTok := buildCheckToken(t, priv, p, "path", []string{"/lab"})
		childBlock := parentTok.CreateBlock()
		if err := childBlock.AddBlock(checkBlock(t, p, "path", []string{"/lab/evidence/sub"})); err != nil {
			t.Fatalf("AddBlock child: %v", err)
		}
		narrowTok, err := parentTok.Append(cryptorand.Reader, childBlock.Build())
		if err != nil {
			t.Fatalf("Append child: %v", err)
		}
		subFile, err := p.CanonicalArg(json.RawMessage(`"/lab/evidence/sub/file.txt"`))
		if err != nil {
			t.Fatal(err)
		}
		if !evalCheckToken(t, pub, narrowTok, p.Facts("path", subFile)) {
			t.Fatal("narrowed Biscuit token must allow /lab/evidence/sub/file.txt")
		}
		if evalCheckToken(t, pub, narrowTok, p.Facts("path", evExact)) {
			t.Fatal("narrowed Biscuit token must deny /lab/evidence outside child")
		}
		// Widening block appended by holder cannot escape parent /lab.
		wideBlock := parentTok.CreateBlock()
		if err := wideBlock.AddBlock(checkBlock(t, p, "path", []string{"/etc"})); err != nil {
			t.Fatalf("AddBlock wide: %v", err)
		}
		wideTok, err := parentTok.Append(cryptorand.Reader, wideBlock.Build())
		if err != nil {
			t.Fatalf("Append wide: %v", err)
		}
		etcArg, _ := p.CanonicalArg(json.RawMessage(`"/etc/passwd"`))
		if evalCheckToken(t, pub, wideTok, p.Facts("path", etcArg)) {
			t.Fatal("widened Biscuit token must still deny /etc/passwd")
		}
	})

	t.Run("git_ref", func(t *testing.T) {
		p := primitive.GitRef{}
		badArgs := []string{
			`null`, `123`, `""`,
			`"main"`, `"v1.0.0"`, `"HEAD"`, `"default"`,
			`"refs/pull/1/head"`, `"refs/heads/"`, `"refs/tags/"`,
			`"refs/heads/a..b"`, `"refs/heads/a@{b}"`, `"refs/heads/.hidden"`,
			`"refs/heads/-dash"`, `"refs/heads/a/-dash"`, `"refs/tags/-v1"`,
			`"refs/heads/a."`, `"refs/heads/main.lock"`, `"refs/heads/a//b"`,
			`"refs/heads/a b"`, `"refs/heads/a~1"`, `"refs/heads/a^2"`,
			`"refs/heads/a:b"`, `"refs/heads/a?b"`, `"refs/heads/a*b"`,
			`"refs/heads/a[b"`, `"refs/heads/a\\b"`, `"refs/heads/a%2fb"`,
			`"refs/heads/refs/tags/v1"`, `"refs/tags/refs/heads/main"`,
			`"refs/heads/a\u0001b"`, `"refs/heads/a\u007fb"`,
			`"refs/heads/@"`, `"0123456789abcdef"`,
			`"0123456789abcdef0123456789abcdef0123456g"`,
		}
		for _, raw := range badArgs {
			if _, err := p.CanonicalArg(json.RawMessage(raw)); err == nil {
				t.Errorf("git_ref.CanonicalArg(%s) should fail", raw)
			}
		}
		// Absent (nil/empty) maps to default and is only covered if "default" is in constraint.
		absentArg, err := p.CanonicalArg(nil)
		if err != nil || !absentArg.Absent || absentArg.Canonical != "default" {
			t.Fatalf("absent git_ref got %+v %v", absentArg, err)
		}
		if _, ok := absentArg.ForwardValue(); ok {
			t.Fatal("absent git_ref must not emit a forward value")
		}
		if p.Covers([]string{"refs/heads/main"}, absentArg) {
			t.Fatal("absent git_ref must be denied when 'default' is not in constraint")
		}
		if !p.Covers([]string{"default"}, absentArg) {
			t.Fatal("absent git_ref must be allowed when 'default' is in constraint")
		}
	})
}

func TestZeroArgAndInvalidConstraintsFailClosed(t *testing.T) {
	for _, name := range primitive.Names() {
		p, ok := primitive.Lookup(name)
		if !ok {
			t.Fatalf("Lookup(%q) failed", name)
		}
		if p.Covers([]string{"invalid!!!"}, primitive.Arg{}) {
			t.Errorf("%s: Covers must fail closed on zero Arg", name)
		}
		if p.SubsetOf(nil, nil) {
			t.Errorf("%s: SubsetOf must fail closed on empty slices", name)
		}
		if facts := p.Facts("f", primitive.Arg{}); len(facts) != 0 {
			t.Errorf("%s: Facts must return nil on zero Arg, got %v", name, facts)
		}
		if _, err := p.CompileConstraint("f", "bad-param", []string{"x"}); err == nil {
			t.Errorf("%s: CompileConstraint must reject invalid param name", name)
		}
	}
}

func TestHostnameAndByteIdentity(t *testing.T) {
	h, ok := primitive.Lookup("hostname")
	if !ok {
		t.Fatal("missing hostname")
	}
	for _, s := range []string{"127.0.0.1", "::1", "127.1", "2130706433", "0x7f000001", "foo:42", "*.example.org", "foo..com", "xn--", "a b", "a_2.org", "-example.org", "*.", "bad/host", "a\u0000b"} {
		b, _ := json.Marshal(s)
		if _, err := h.CanonicalArg(b); err == nil {
			t.Errorf("accepted host %q", s)
		}
	}
	a, err := h.CanonicalArg([]byte(`"BÜCHER.Example.ORG"`))
	if err != nil || a.Canonical != "xn--bcher-kva.example.org" || !h.Covers([]string{"*.example.org"}, a) || h.Covers([]string{"*.ample.org"}, a) {
		t.Fatal(a, err)
	}
	if !h.SubsetOf([]string{"*.dev.example.org"}, []string{"*.example.org"}) || h.SubsetOf([]string{"example.org"}, []string{"*.example.org"}) {
		t.Fatal("suffix boundary")
	}
	e, _ := primitive.Lookup("exact")
	a, err = e.CanonicalArg([]byte(`"é"`))
	if err != nil || e.Covers([]string{"e\u0301"}, a) || !e.Covers([]string{"é"}, a) {
		t.Fatal("exact normalized")
	}
	if _, err = e.CanonicalArg([]byte(`"\ud800"`)); err == nil {
		t.Fatal("surrogate accepted")
	}
	if _, err = e.Canonical("hello\x00world"); err == nil {
		t.Fatal("exact Canonical accepted NUL byte")
	}
	if _, err = e.CanonicalArg([]byte(`"hello\u0000world"`)); err == nil {
		t.Fatal("exact CanonicalArg accepted NUL byte")
	}
	en, _ := primitive.Lookup("enum")
	if _, err = en.Canonical("a\x00b"); err == nil {
		t.Fatal("enum Canonical accepted NUL byte")
	}
	if _, err = en.CanonicalArg([]byte(`"a\u0000b"`)); err == nil {
		t.Fatal("enum CanonicalArg accepted NUL byte")
	}
}
