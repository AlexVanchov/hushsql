package audit

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"syscall"
)

// The head file is one line, padded with spaces to headSize bytes so that
// every update overwrites the previous one in place:
//
//	{"seq":N,"hash":"<chain value of line N>"[,"kid":"...","mac":"..."]}
//
// mac = hex(HMAC-SHA256(head key, the object without mac)). seq 0 with the
// genesis hash is the head of a log that has no line yet.
const headSize = 256

// HeadSuffix is appended to the log path to name its head file.
const HeadSuffix = ".head"

func headPath(logPath string) string { return logPath + HeadSuffix }

type head struct {
	Seq  uint64
	Hash string
}

func headBody(seq uint64, hash, kid string) []byte {
	var b bytes.Buffer
	b.WriteString(`{"seq":`)
	b.WriteString(strconv.FormatUint(seq, 10))
	b.WriteString(`,"hash":`)
	b.Write(quote(hash))
	if kid != "" {
		b.WriteString(`,"kid":`)
		b.Write(quote(kid))
	}
	b.WriteByte('}')
	return b.Bytes()
}

func renderHead(seq uint64, hash string, keys *chainKeys) []byte {
	var body []byte
	if keys == nil {
		body = headBody(seq, hash, "")
	} else {
		body = headBody(seq, hash, keys.kid)
		m := hmac.New(sha256.New, keys.head)
		m.Write(body)
		body = append(body[:len(body)-1], `,"mac":`...)
		body = append(body, quote(hex.EncodeToString(m.Sum(nil)))...)
		body = append(body, '}')
	}
	out := bytes.Repeat([]byte{' '}, headSize)
	copy(out, body)
	out[headSize-1] = '\n'
	return out
}

func (l *Log) writeHead(seq uint64, hash string) error {
	b := renderHead(seq, hash, l.keys)
	n, err := l.hf.WriteAt(b, 0)
	if err == nil && n != len(b) {
		err = io.ErrShortWrite
	}
	return err
}

// readHead returns nil when there is no head file (or an empty one, which a
// crash during creation leaves). With keys the head must carry a valid MAC;
// without, it must be unkeyed.
func readHead(path string, keys *chainKeys) (*head, error) {
	// Without blocking: a FIFO here must not hang the start.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if err := regular(f); err != nil {
		return nil, fmt.Errorf("head file %s: %w", path, err)
	}
	data, err := io.ReadAll(io.LimitReader(f, headSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) == 0 {
		return nil, nil
	}
	bad := func(why string) (*head, error) {
		return nil, fmt.Errorf("head file %s: %s", path, why)
	}
	var h struct {
		Seq  uint64  `json:"seq"`
		Hash string  `json:"hash"`
		Kid  *string `json:"kid"`
		Mac  *string `json:"mac"`
	}
	text := bytes.TrimRight(data, " \n")
	if len(data) > headSize || json.Unmarshal(text, &h) != nil || !isHash(h.Hash) {
		return bad("malformed")
	}
	if (h.Kid == nil) != (h.Mac == nil) {
		return bad("malformed")
	}
	if h.Seq == 0 && h.Hash != Genesis {
		return bad("malformed")
	}
	switch {
	case keys == nil && h.Kid != nil:
		return nil, fmt.Errorf("head file %s: %w", path, keyNeeded(*h.Kid))
	case keys != nil && h.Kid == nil:
		return nil, fmt.Errorf("head file %s: %w (log rewritten, or an unkeyed log)", path, ErrNotKeyed)
	case keys != nil && *h.Kid != keys.kid:
		return nil, fmt.Errorf("head file %s: %w", path, wrongKey(*h.Kid, keys.kid))
	}
	// Byte-exact: rejects duplicate keys and anything the MAC does not cover.
	if !hmac.Equal(text, bytes.TrimRight(renderHead(h.Seq, h.Hash, keys), " \n")) {
		if keys != nil {
			return bad("MAC mismatch (head was modified)")
		}
		return bad("malformed")
	}
	return &head{Seq: h.Seq, Hash: h.Hash}, nil
}

func isHash(s string) bool {
	if len(s) != 2*sha256.Size {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
