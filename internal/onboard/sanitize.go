package onboard

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// safe replaces every control character (C0 0x00..0x1F including ESC/CR/LF/TAB,
// DEL 0x7F, C1 U+0080..U+009F including 8-bit CSI U+009B) and invalid UTF-8
// byte in s with a visible escape sequence so untrusted upstream strings cannot
// inject terminal escape sequences or spoof layout.
func safe(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&b, `\x%02x`, s[i])
			i++
			continue
		}
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r >= 0x80 && r <= 0x9f:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
		i += size
	}
	return b.String()
}

// safeMultiline sanitizes each line of a multi-line string (such as
// pretty-printed JSON or captured command output) while preserving only clean
// LF ('\n') line breaks inserted by our own formatter.
func safeMultiline(s string) string {
	lines := strings.Split(s, "\n")
	for i, line := range lines {
		lines[i] = safe(line)
	}
	return strings.Join(lines, "\n")
}

// safeError wraps an error so its Error() output is always passed through safe
// while preserving Unwrap() for errors.Is / errors.As.
type safeError struct {
	err error
}

func (e safeError) Error() string { return safe(e.err.Error()) }
func (e safeError) Unwrap() error { return e.err }

func sanitizeErr(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := err.(safeError); ok {
		return err
	}
	return safeError{err: err}
}
