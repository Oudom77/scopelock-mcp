// Package launcher builds arguments and environments for child processes.
package launcher

import "strings"

// OpenCodeArgs selects standalone mode unless the caller specified a mode or help.
func OpenCodeArgs(args []string) []string {
	// Strip a leading "--" separator if passed (e.g. `scopelock opencode -- --model ...`).
	if len(args) > 0 && args[0] == "--" {
		args = args[1:]
	}
	for _, a := range args {
		if a == "--standalone" || a == "--server" || strings.HasPrefix(a, "--server=") ||
			a == "--help" || a == "-h" || a == "--version" || a == "-v" {
			return args
		}
	}
	return append([]string{"--standalone"}, args...)
}

// StripEnv removes all SCOPELOCK_* environment variables so child
// processes never accidentally inherit unrelated secrets from the caller shell.
func StripEnv(base []string) []string {
	out := make([]string, 0, len(base))
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if ok && strings.HasPrefix(k, "SCOPELOCK_") {
			continue
		}
		out = append(out, kv)
	}
	return out
}

// OpenCodeEnv strips every SCOPELOCK_* variable from the caller's
// environment and injects only non-secret Flow configuration derived from the
// launcher's own loopback addresses (SCOPELOCK_HOME, SCOPELOCK_ADAPTER_URL,
// SCOPELOCK_APPROVAL_URL). Caller-supplied SCOPELOCK_* URL overrides are
// ignored so an untrusted environment cannot redirect plugin credentials off
// loopback. No ScopeLock secret or bearer token is ever placed in OpenCode's
// environment.
func OpenCodeEnv(base []string, home, gateway, approval string) []string {
	out := StripEnv(base)
	if home != "" {
		out = append(out, "SCOPELOCK_HOME="+home)
	}
	if gateway != "" {
		out = append(out, "SCOPELOCK_ADAPTER_URL=http://"+gateway)
	}
	if approval != "" {
		out = append(out, "SCOPELOCK_APPROVAL_URL=http://"+approval)
	}
	return out
}
