"""Build a temporary specialization of the lab-only Cedar comparator."""

import json
import os
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
EVAL = HERE.parents[1]


def change(source, old, new, count=1):
    if source.count(old) != count:
        raise ValueError(f"Cedar baseline changed, review adapter for {old!r}")
    return source.replace(old, new)


def build(temp):
    # Go's read-only overlay applies only to this build. Keep IssueRoot,
    # verifyJWT, policy compilation, hardened extraction and Authorize in eval.
    corpus = change((EVAL / "corpus.go").read_text(), 'type GrantSpec struct {',
                    'type GrantSpec struct {\n\tExact map[string][]string `json:"exact,omitempty"`')
    model = (EVAL / "model_cedar.go").read_text()
    model = change(model, 'Upstream: "lab"', 'Upstream: "slack"', 2)
    model = change(model, 'switch primName {\n\t\t\tcase "cidr":\n\t\t\t\tif len(gs.Target) == 0 {', '''switch primName {
            case "exact":
                values := gs.Exact[field]
                if len(values) == 0 { return "", nil, errors.New("missing exact constraint") }
                parts := make([]string, len(values))
                for i, value := range values {
                    parts[i] = string(cedar.String(value).MarshalCedar())
                }
                conds = append(conds, fmt.Sprintf("[%s].contains(context.%s)", strings.Join(parts,", "), field))
            case "cidr":
                if len(gs.Target) == 0 {''')
    model = change(model, 'switch arg.Primitive {', '''switch arg.Primitive {
            case "exact":
                ctxMap[cedar.String(field)] = cedar.String(arg.Canonical)''')
    model += '''
func NewSlackPDP(aud string, key ed25519.PrivateKey, pm *policy.ProfileMap) *CedarPDP {
    p := NewCedarPDPWithMode("slack", aud, true, nil)
    p.priv, p.pub, p.profiles = key, key.Public().(ed25519.PublicKey), pm
    return p
}
'''
    replace = {}
    for name, data in (("corpus.go", corpus), ("model_cedar.go", model)):
        (temp / name).write_text(data)
        replace[str(EVAL / name)] = str(temp / name)
    overlay = temp / "overlay.json"
    overlay.write_text(json.dumps({"Replace": replace}))
    binary = temp / "driver"
    for args in (["vet"], ["build", "-o", binary]):
        subprocess.run(["go", *args, "-tags=agentdojo", "-overlay", overlay, "./driver"],
                       cwd=HERE, env=dict(os.environ, GOPROXY="off", GOSUMDB="off"), check=True)
    return binary
