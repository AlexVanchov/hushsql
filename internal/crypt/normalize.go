package crypt

import (
	"errors"
	"strings"
)

var errUnknownNormalizer = errors.New("crypt: unknown normalizer")

// Normalize prepares a value for BlindIndex (D18): "email" trims and
// lower-cases, "digits" keeps ASCII digits only, "none" or "" leaves the value
// unchanged. Any other kind is an error.
func Normalize(kind, value string) (string, error) {
	switch kind {
	case "email":
		return strings.ToLower(strings.TrimSpace(value)), nil
	case "digits":
		var b strings.Builder
		for i := 0; i < len(value); i++ {
			if c := value[i]; c >= '0' && c <= '9' {
				b.WriteByte(c)
			}
		}
		return b.String(), nil
	case "none", "":
		return value, nil
	default:
		return "", errUnknownNormalizer
	}
}
