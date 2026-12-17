package wire

import "github.com/AlexVanchov/hushsql/internal/sqlx"

// blindIndex: lookups under a key ring name their key, writes use the current one.
func (e *hushEngine) blindIndex(a sqlx.Arg, normalized []byte) ([]byte, error) {
	if a.KeyID != 0 {
		return e.sh.cr.BlindIndexKey(a.KeyID, a.Col.Table, a.Col.Column, normalized)
	}
	return e.sh.cr.BlindIndex(a.Col.Table, a.Col.Column, normalized)
}
