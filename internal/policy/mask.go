package policy

import "strings"

const fullMask = "****"

// Mask returns the masked form of a decrypted value (D36): "email" keeps the
// domain ("***@<domain>"), "last4" keeps the last four characters, anything
// else ("full", "" or unknown) hides everything. Values of four characters or
// fewer are hidden entirely under "last4" (D48). This is a deliberate partial
// leak.
func Mask(kind, plaintext string) string {
	switch kind {
	case "email":
		at := strings.LastIndexByte(plaintext, '@')
		if at < 0 || at == len(plaintext)-1 {
			return fullMask
		}
		return "***@" + plaintext[at+1:]
	case "last4":
		r := []rune(plaintext)
		if len(r) <= 4 {
			return fullMask
		}
		return fullMask + string(r[len(r)-4:])
	default:
		return fullMask
	}
}
