package primitive

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/eclipse-biscuit/biscuit-go/v2"
)

const (
	maxPortListItems = 64
	maxPortListPorts = 1024
)

// PortList authorizes strings of decimal ports and inclusive ranges.
// Bounds apply across the entire list, including all parts of a constraint.
type PortList struct{}

func (PortList) Name() string  { return "port_list" }
func (PortList) MaxFacts() int { return 1 }

func parsePortList(values []string) ([]int64, error) {
	if len(values) == 0 {
		return nil, errors.New("port_list: expected a non-empty list")
	}
	var ports []int64
	itemCount := 0
	for _, value := range values {
		itemCount += strings.Count(value, ",") + 1
		if itemCount > maxPortListItems {
			return nil, fmt.Errorf("port_list: more than %d items", maxPortListItems)
		}
		items := strings.Split(value, ",")
		for i, item := range items {
			if i > 0 {
				item = strings.TrimLeft(item, " ")
			}
			if i < len(items)-1 {
				item = strings.TrimRight(item, " ")
			}
			first, last, err := parsePortRange(item)
			if err != nil {
				return nil, err
			}
			if last-first+1 > int64(maxPortListPorts-len(ports)) {
				return nil, fmt.Errorf("port_list: expansion exceeds %d ports", maxPortListPorts)
			}
			for port := first; port <= last; port++ {
				ports = append(ports, port)
			}
		}
	}
	slices.Sort(ports)
	return slices.Compact(ports), nil
}

func parsePortRange(item string) (int64, int64, error) {
	start, end, isRange := strings.Cut(item, "-")
	first, err := parseStrictPositiveInt(start)
	if err != nil {
		return 0, 0, errors.New("port_list: expected a decimal port in 1..65535 without a sign or leading zeros")
	}
	if !isRange {
		return first, first, nil
	}
	last, err := parseStrictPositiveInt(end)
	if err != nil || last < first {
		return 0, 0, errors.New("port_list: expected an ascending inclusive port range")
	}
	return first, last, nil
}

// formatPortList coalesces consecutive ports while keeping gaps in the set.
func formatPortList(ports []int64, separator string) string {
	var items []string
	for i := 0; i < len(ports); {
		first := ports[i]
		end := i + 1
		for end < len(ports) && ports[end] == ports[end-1]+1 {
			end++
		}
		item := strconv.FormatInt(first, 10)
		if end > i+1 {
			item += "-" + strconv.FormatInt(ports[end-1], 10)
		}
		items = append(items, item)
		i = end
	}
	return strings.Join(items, separator)
}

func (PortList) Canonical(raw string) (string, error) {
	ports, err := parsePortList([]string{raw})
	if err != nil {
		return "", err
	}
	return formatPortList(ports, ", "), nil
}

// CanonicalValues validates and represents the complete allowed set as one
// canonical list so that splitting it across values cannot evade the bounds.
func (PortList) CanonicalValues(values []string) ([]string, error) {
	ports, err := parsePortList(values)
	if err != nil {
		return nil, err
	}
	return []string{formatPortList(ports, ", ")}, nil
}

func (p PortList) CanonicalArg(raw json.RawMessage) (Arg, error) {
	value, err := decodeStrictString(raw)
	if err != nil {
		return Arg{}, fmt.Errorf("port_list: %w", err)
	}
	ports, err := parsePortList([]string{value})
	if err != nil {
		return Arg{}, err
	}
	return Arg{Primitive: p.Name(), Canonical: formatPortList(ports, ","), valid: true}, nil
}

func (p PortList) argumentPorts(a Arg) []int64 {
	if !a.valid || a.Absent || a.Primitive != p.Name() {
		return nil
	}
	ports, _ := parsePortList([]string{a.Canonical})
	return ports
}

func portListSubset(child, parent []int64) bool {
	if len(child) == 0 || len(parent) == 0 {
		return false
	}
	for _, port := range child {
		if _, found := slices.BinarySearch(parent, port); !found {
			return false
		}
	}
	return true
}

func (p PortList) Covers(c []string, a Arg) bool {
	parent, err := parsePortList(c)
	return err == nil && portListSubset(p.argumentPorts(a), parent)
}

func (PortList) SubsetOf(child, parent []string) bool {
	childPorts, err := parsePortList(child)
	if err != nil {
		return false
	}
	parentPorts, err := parsePortList(parent)
	return err == nil && portListSubset(childPorts, parentPorts)
}

func portListTerm(ports []int64) biscuit.Set {
	set := make(biscuit.Set, len(ports))
	for i, port := range ports {
		set[i] = biscuit.Integer(port)
	}
	return set
}

func (p PortList) Facts(field string, a Arg) []Fact {
	ports := p.argumentPorts(a)
	if field == "" || len(ports) == 0 {
		return nil
	}
	return []Fact{{Name: "arg_ports", Args: []biscuit.Term{biscuit.String(field), portListTerm(ports)}}}
}

func (PortList) Check(_, param string) string {
	return fmt.Sprintf("arg_ports({%s_f}, $v_%s), {%s}.contains($v_%s)", param, param, param, param)
}

func (PortList) CompileConstraint(field, param string, c []string) ([]CheckBranch, error) {
	if err := validateFieldAndParam(field, param); err != nil {
		return nil, err
	}
	ports, err := parsePortList(c)
	if err != nil {
		return nil, err
	}
	return []CheckBranch{singleSetBranch("arg_ports", field, param, portListTerm(ports))}, nil
}

func (p PortList) Describe(c []string) []string {
	values, _ := p.CanonicalValues(c)
	return values
}
