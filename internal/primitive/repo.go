package primitive

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/eclipse-biscuit/biscuit-go/v2"
	"github.com/eclipse-biscuit/biscuit-go/v2/parser"

	"scopelock-mcp/internal/strictjson"
)

const (
	maxRepoOwnerLen = 39
	maxRepoNameLen  = 100
)

// Repo authorizes composite (owner, repo) repository selectors against exact
// "owner/name" or owner-wildcard "owner/*" constraints.
type Repo struct{}

func (Repo) Name() string  { return "repo" }
func (Repo) MaxFacts() int { return 2 }

func validRepoSegment(s string, maxLen int) (string, error) {
	if len(s) == 0 || len(s) > maxLen {
		return "", fmt.Errorf("repo: segment length must be 1..%d", maxLen)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
			return "", errors.New("repo: invalid character in repository segment")
		}
	}
	lower := strings.ToLower(s)
	if lower == "." || lower == ".." {
		return "", errors.New("repo: dot segments are forbidden")
	}
	if strings.HasSuffix(lower, ".git") {
		return "", errors.New("repo: names ending in .git are forbidden")
	}
	return lower, nil
}

func parseRepoConstraint(raw string) (owner, name string, wildcard bool, err error) {
	parts := strings.Split(raw, "/")
	if len(parts) != 2 {
		return "", "", false, errors.New("repo: constraint must be owner/name or owner/*")
	}
	owner, err = validRepoSegment(parts[0], maxRepoOwnerLen)
	if err != nil {
		return "", "", false, err
	}
	if parts[1] == "*" {
		return owner, "*", true, nil
	}
	name, err = validRepoSegment(parts[1], maxRepoNameLen)
	if err != nil {
		return "", "", false, err
	}
	return owner, name, false, nil
}

func (Repo) Canonical(raw string) (string, error) {
	owner, name, _, err := parseRepoConstraint(raw)
	if err != nil {
		return "", err
	}
	return owner + "/" + name, nil
}

// CanonicalArg expects a strict JSON object with exactly two string fields:
// {"owner": "...", "repo": "..."}.
func (Repo) CanonicalArg(arg json.RawMessage) (Arg, error) {
	val, err := strictjson.Value(arg)
	if err != nil {
		return Arg{}, fmt.Errorf("repo: %w", err)
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return Arg{}, errors.New("repo: expected JSON object with owner and repo fields")
	}
	if len(obj) != 2 {
		return Arg{}, errors.New("repo: composite object must have exactly owner and repo fields")
	}
	rawOwner, okOwner := obj["owner"].(string)
	rawRepo, okRepo := obj["repo"].(string)
	if !okOwner || !okRepo {
		return Arg{}, errors.New("repo: owner and repo must be JSON strings")
	}
	owner, err := validRepoSegment(rawOwner, maxRepoOwnerLen)
	if err != nil {
		return Arg{}, err
	}
	name, err := validRepoSegment(rawRepo, maxRepoNameLen)
	if err != nil {
		return Arg{}, err
	}
	return Arg{
		Primitive: "repo",
		Canonical: owner + "/" + name,
		Owner:     owner,
		Repo:      name,
		valid:     true,
	}, nil
}

func splitRepoConstraints(c []string) (exact []string, owners []string, err error) {
	if len(c) == 0 {
		return nil, nil, errors.New("repo: empty constraint")
	}
	exactSeen := map[string]struct{}{}
	ownerSeen := map[string]struct{}{}
	for _, raw := range c {
		owner, name, wild, perr := parseRepoConstraint(raw)
		if perr != nil {
			return nil, nil, perr
		}
		if wild {
			if _, dup := ownerSeen[owner]; !dup {
				ownerSeen[owner] = struct{}{}
				owners = append(owners, owner)
			}
		} else {
			full := owner + "/" + name
			if _, dup := exactSeen[full]; !dup {
				exactSeen[full] = struct{}{}
				exact = append(exact, full)
			}
		}
	}
	slices.Sort(exact)
	slices.Sort(owners)
	return exact, owners, nil
}

func (Repo) Covers(c []string, a Arg) bool {
	if !a.valid || a.Primitive != "repo" || a.Absent {
		return false
	}
	if _, err := validRepoSegment(a.Owner, maxRepoOwnerLen); err != nil {
		return false
	}
	if _, err := validRepoSegment(a.Repo, maxRepoNameLen); err != nil {
		return false
	}
	if a.Canonical != a.Owner+"/"+a.Repo {
		return false
	}
	exact, owners, err := splitRepoConstraints(c)
	if err != nil {
		return false
	}
	if slices.Contains(exact, a.Canonical) {
		return true
	}
	return slices.Contains(owners, a.Owner)
}

func (Repo) SubsetOf(child, parent []string) bool {
	cExact, cOwners, err := splitRepoConstraints(child)
	if err != nil {
		return false
	}
	pExact, pOwners, err := splitRepoConstraints(parent)
	if err != nil {
		return false
	}
	pExactSet := make(map[string]struct{}, len(pExact))
	for _, v := range pExact {
		pExactSet[v] = struct{}{}
	}
	pOwnerSet := make(map[string]struct{}, len(pOwners))
	for _, o := range pOwners {
		pOwnerSet[o] = struct{}{}
	}
	for _, co := range cOwners {
		if _, ok := pOwnerSet[co]; !ok {
			return false
		}
	}
	for _, ce := range cExact {
		if _, ok := pExactSet[ce]; ok {
			continue
		}
		owner, _, _ := strings.Cut(ce, "/")
		if _, ok := pOwnerSet[owner]; !ok {
			return false
		}
	}
	return true
}

func (Repo) Facts(field string, a Arg) []Fact {
	if !a.valid || a.Primitive != "repo" || a.Absent || field == "" {
		return nil
	}
	if _, err := validRepoSegment(a.Owner, maxRepoOwnerLen); err != nil {
		return nil
	}
	if _, err := validRepoSegment(a.Repo, maxRepoNameLen); err != nil {
		return nil
	}
	fieldTerm := biscuit.String(field)
	return []Fact{
		{Name: "arg_repo", Args: []biscuit.Term{fieldTerm, biscuit.String(a.Owner + "/" + a.Repo)}},
		{Name: "arg_owner", Args: []biscuit.Term{fieldTerm, biscuit.String(a.Owner)}},
	}
}

func (Repo) Check(field, param string) string {
	return fmt.Sprintf("arg_repo({%s_f}, $v_%s), {%s}.contains($v_%s)", param, param, param, param)
}

func (Repo) CompileConstraint(field, param string, c []string) ([]CheckBranch, error) {
	if err := validateFieldAndParam(field, param); err != nil {
		return nil, err
	}
	exact, owners, err := splitRepoConstraints(c)
	if err != nil {
		return nil, err
	}
	fieldParam := param + "_f"
	var branches []CheckBranch
	switch {
	case len(exact) > 0 && len(owners) == 0:
		branches = append(branches, singleSetBranch("arg_repo", field, param, stringSetTerm(exact)))
	case len(exact) == 0 && len(owners) > 0:
		ownerParam := param + "_owner"
		varName := "$v_" + ownerParam
		branches = append(branches, CheckBranch{
			Datalog: fmt.Sprintf("arg_owner({%s}, %s), {%s}.contains(%s)", fieldParam, varName, ownerParam, varName),
			Params: parser.ParametersMap{
				fieldParam: biscuit.String(field),
				ownerParam: stringSetTerm(owners),
			},
		})
	default:
		exactParam := param + "_exact"
		exactVar := "$v_" + exactParam
		ownerParam := param + "_owner"
		ownerVar := "$v_" + ownerParam
		branches = append(branches,
			CheckBranch{
				Datalog: fmt.Sprintf("arg_repo({%s}, %s), {%s}.contains(%s)", fieldParam, exactVar, exactParam, exactVar),
				Params: parser.ParametersMap{
					fieldParam: biscuit.String(field),
					exactParam: stringSetTerm(exact),
				},
			},
			CheckBranch{
				Datalog: fmt.Sprintf("arg_owner({%s}, %s), {%s}.contains(%s)", fieldParam, ownerVar, ownerParam, ownerVar),
				Params: parser.ParametersMap{
					fieldParam: biscuit.String(field),
					ownerParam: stringSetTerm(owners),
				},
			},
		)
	}
	return branches, nil
}

func (p Repo) Describe(c []string) []string {
	vals, err := canonicalizeConstraintSlice(p, c)
	if err != nil {
		return nil
	}
	return vals
}
