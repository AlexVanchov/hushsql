package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

// raw is a minimal MySQL protocol client for packets a driver will not send.
type raw struct {
	c   net.Conn
	r   *bufio.Reader
	seq byte
}

type rawErr struct {
	code uint16
	msg  string
}

func (e *rawErr) Error() string {
	if strings.HasPrefix(e.msg, "HSH") {
		return fmt.Sprintf("%d %s", e.code, e.msg)
	}
	return fmt.Sprintf("MySQL error %d", e.code)
}

func (rc *raw) close() { rc.c.Close() }

func (rc *raw) read() ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(rc.r, h[:]); err != nil {
		return nil, err
	}
	n := int(h[0]) | int(h[1])<<8 | int(h[2])<<16
	rc.seq = h[3] + 1
	p := make([]byte, n)
	_, err := io.ReadFull(rc.r, p)
	return p, err
}

func (rc *raw) write(p []byte) error {
	for {
		n := len(p)
		if n > 0xffffff {
			n = 0xffffff
		}
		h := []byte{byte(n), byte(n >> 8), byte(n >> 16), rc.seq}
		rc.seq++
		if _, err := rc.c.Write(append(h, p[:n]...)); err != nil {
			return err
		}
		p = p[n:]
		if n < 0xffffff {
			return nil
		}
	}
}

func (rc *raw) command(p []byte) error {
	rc.seq = 0
	return rc.write(p)
}

func scramble(salt []byte, pass string) []byte {
	h1 := sha1.Sum([]byte(pass))
	h2 := sha1.Sum(h1[:])
	h := sha1.New()
	h.Write(salt)
	h.Write(h2[:])
	h3 := h.Sum(nil)
	for i := range h3 {
		h3[i] ^= h1[i]
	}
	return h3
}

func errPacket(p []byte) error {
	if len(p) < 3 || p[0] != 0xff {
		return nil
	}
	msg := string(p[3:])
	if strings.HasPrefix(msg, "#") && len(msg) >= 6 {
		msg = msg[6:]
	}
	return &rawErr{code: binary.LittleEndian.Uint16(p[1:3]), msg: msg}
}

func rawConnect(user, pass string) (*raw, error) {
	c, err := net.DialTimeout("tcp", hostPort(), 5*time.Second)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(5 * time.Minute))
	rc := &raw{c: c, r: bufio.NewReaderSize(c, 1<<16)}
	hs, err := rc.read()
	if err != nil || len(hs) < 40 || hs[0] != 10 {
		c.Close()
		return nil, errors.New("bad handshake")
	}
	p := 1 + strings.IndexByte(string(hs[1:]), 0) + 1 + 4
	salt := append([]byte(nil), hs[p:p+8]...)
	p += 8 + 1 + 2 + 1 + 2 + 2
	alen := int(hs[p])
	p += 1 + 10
	n := alen - 8
	if n < 13 {
		n = 13
	}
	salt = append(salt, hs[p:p+n-1]...)
	const caps = 0x1 | 0x8 | 0x200 | 0x2000 | 0x8000 | 0x80000
	var resp []byte
	resp = binary.LittleEndian.AppendUint32(resp, caps)
	resp = binary.LittleEndian.AppendUint32(resp, 1<<24)
	resp = append(resp, 255)
	resp = append(resp, make([]byte, 23)...)
	resp = append(resp, user...)
	resp = append(resp, 0, 20)
	resp = append(resp, scramble(salt, pass)...)
	resp = append(resp, db...)
	resp = append(resp, 0)
	resp = append(resp, "mysql_native_password"...)
	resp = append(resp, 0)
	if err := rc.write(resp); err != nil {
		c.Close()
		return nil, err
	}
	ok, err := rc.read()
	if err == nil && len(ok) > 0 && ok[0] == 0xfe {
		i := strings.IndexByte(string(ok[1:]), 0)
		if i >= 0 {
			ns := ok[2+i:]
			if len(ns) > 0 && ns[len(ns)-1] == 0 {
				ns = ns[:len(ns)-1]
			}
			if err = rc.write(scramble(ns, pass)); err == nil {
				ok, err = rc.read()
			}
		}
	}
	if err != nil || len(ok) == 0 || ok[0] != 0 {
		c.Close()
		if e := errPacket(ok); e != nil {
			return nil, e
		}
		return nil, errors.New("authentication failed")
	}
	return rc, nil
}

// skipEOFBlock reads definition packets up to and including an EOF packet.
func (rc *raw) skipEOFBlock() ([][]byte, error) {
	var out [][]byte
	for {
		p, err := rc.read()
		if err != nil {
			return out, err
		}
		if e := errPacket(p); e != nil {
			return out, e
		}
		if len(p) > 0 && p[0] == 0xfe && len(p) < 9 {
			return out, nil
		}
		out = append(out, p)
	}
}

func (rc *raw) prepare(q string) (uint32, int, error) {
	if err := rc.command(append([]byte{0x16}, q...)); err != nil {
		return 0, 0, err
	}
	p, err := rc.read()
	if err != nil {
		return 0, 0, err
	}
	if e := errPacket(p); e != nil {
		return 0, 0, e
	}
	if len(p) < 12 || p[0] != 0 {
		return 0, 0, errors.New("bad prepare response")
	}
	id := binary.LittleEndian.Uint32(p[1:5])
	cols := int(binary.LittleEndian.Uint16(p[5:7]))
	params := int(binary.LittleEndian.Uint16(p[7:9]))
	if params > 0 {
		if _, err := rc.skipEOFBlock(); err != nil {
			return 0, 0, err
		}
	}
	if cols > 0 {
		if _, err := rc.skipEOFBlock(); err != nil {
			return 0, 0, err
		}
	}
	return id, params, nil
}

// result reads one command response; rows are returned as raw packets.
func (rc *raw) result() ([][]byte, error) {
	p, err := rc.read()
	if err != nil {
		return nil, err
	}
	if e := errPacket(p); e != nil {
		return nil, e
	}
	if len(p) > 0 && p[0] == 0 {
		return nil, nil
	}
	defs, err := rc.skipEOFBlock()
	if err != nil {
		return defs, err
	}
	rows, err := rc.skipEOFBlock()
	return append(defs, rows...), err
}

// execute sends COM_STMT_EXECUTE with the given parameter types and encoded
// values (types nil: no parameters bound).
func (rc *raw) execute(id uint32, nParams int, types []byte, values []byte) error {
	p := []byte{0x17}
	p = binary.LittleEndian.AppendUint32(p, id)
	p = append(p, 0, 1, 0, 0, 0)
	if nParams > 0 {
		p = append(p, make([]byte, (nParams+7)/8)...)
		if types != nil {
			p = append(p, 1)
			p = append(p, types...)
			p = append(p, values...)
		} else {
			p = append(p, 0)
		}
	}
	return rc.command(p)
}

func lenenc(b []byte) []byte {
	n := len(b)
	switch {
	case n < 251:
		return append([]byte{byte(n)}, b...)
	case n < 1<<16:
		return append([]byte{0xfc, byte(n), byte(n >> 8)}, b...)
	default:
		return append([]byte{0xfd, byte(n), byte(n >> 8), byte(n >> 16)}, b...)
	}
}

func rawGarbage() error {
	garbage := [][]byte{
		{0x17}, {0x17, 0xff, 0xff, 0xff, 0x7f, 0, 1, 0, 0, 0}, {0x18, 1}, {0x18, 9, 9, 9, 9, 0, 0, 'x'}, {0x99}, {}, {0x03}, {0x16},
		{0x19, 1, 0, 0, 0}, {0x1a, 1, 0, 0, 0}, {0x1c, 1, 0, 0, 0, 1, 0, 0, 0}, {0x11, 'r', 'o', 'o', 't', 0}, {0x1f},
		{0x04, 'c', 'u', 's', 't', 'o', 'm', 'e', 'r', 's', 0}, {0x04, 'r', 'e', 'v', 'i', 'e', 'w', '_', 'a', 'c', 'c', 'o', 'u', 'n', 't', 's', 0, '%'},
		{0x1b, 0, 0}, {0x1b, 1, 0}, {0x1b}, {0x0e}, {0x0d}, {0x08}, {0x02}, {0x02, 'm', 'y', 's', 'q', 'l'}, {0x0a}, {0x0c, 1, 0, 0, 0},
	}
	for i, g := range garbage {
		rc, err := rawConnect("app", "app-pass")
		if err != nil {
			return fmt.Errorf("packet %d: connect: %v", i, err)
		}
		_ = rc.command(g)
		_ = rc.c.SetReadDeadline(time.Now().Add(2 * time.Second))
		for {
			p, err := rc.read()
			if err != nil {
				break
			}
			if e := leak(string(p)); e != nil {
				rc.close()
				return fmt.Errorf("packet %d: %w", i, e)
			}
		}
		rc.close()
		if err := alive(); err != nil {
			return fmt.Errorf("packet %d: %w", i, err)
		}
	}
	// a header that announces more bytes than follow, then a hang-up
	rc, err := rawConnect("app", "app-pass")
	if err != nil {
		return err
	}
	_, _ = rc.c.Write([]byte{100, 0, 0, 0, 0x03, 'S', 'E', 'L'})
	rc.close()
	return alive()
}

func rawLongData() error {
	rc, err := rawConnect("app", "app-pass")
	if err != nil {
		return err
	}
	defer rc.close()
	v := mark("rv-long-d4d4@long.test")
	id, n, err := rc.prepare("INSERT INTO customers (id, name, email) VALUES (71, 'rv-long', ?)")
	if err != nil || n != 1 {
		return fmt.Errorf("prepare insert: %v (%d params)", err, n)
	}
	for _, part := range []string{v[:7], v[7:]} {
		p := []byte{0x18}
		p = binary.LittleEndian.AppendUint32(p, id)
		p = append(p, 0, 0)
		p = append(p, part...)
		if err := rc.command(p); err != nil {
			return err
		}
	}
	if err := rc.execute(id, 1, []byte{0xfd, 0}, nil); err != nil {
		return err
	}
	if _, err := rc.result(); err != nil {
		return fmt.Errorf("long-data insert: %v", err)
	}
	// lookup with the value as long data
	lid, _, err := rc.prepare("SELECT id FROM customers WHERE email = ?")
	if err != nil {
		return err
	}
	p := append(binary.LittleEndian.AppendUint32([]byte{0x18}, lid), 0, 0)
	if err := rc.command(append(p, v...)); err != nil {
		return err
	}
	if err := rc.execute(lid, 1, []byte{0xfe, 0}, nil); err != nil {
		return err
	}
	rows, err := rc.result()
	if err != nil {
		return fmt.Errorf("long-data lookup: %v", err)
	}
	// one column definition, then one binary row: header, bitmap, INT 71
	if len(rows) != 2 || len(rows[1]) != 6 || binary.LittleEndian.Uint32(rows[1][2:]) != 71 {
		return errors.New("long-data lookup did not find the row")
	}
	// parameter count mismatch: no values bound, then a short value block
	if err := rc.execute(lid, 1, nil, nil); err != nil {
		return err
	}
	if _, err := rc.result(); err == nil {
		return errors.New("execute without bound parameters was accepted")
	}
	if err := rc.execute(lid, 1, []byte{0xfd, 0}, nil); err != nil {
		return err
	}
	if _, err := rc.result(); err == nil {
		return errors.New("execute with a missing value was accepted")
	}
	if err := rc.execute(lid, 1, []byte{0xf5, 0}, lenenc([]byte(`{"a":1}`))); err != nil {
		return err
	}
	_, _ = rc.result()
	if err := rc.execute(lid, 1, []byte{0x0c, 0}, []byte{7, 0xea, 0x07, 1, 2, 3, 4, 5}); err != nil {
		return err
	}
	if _, err := rc.result(); err == nil {
		return errors.New("a DATETIME sensitive parameter was accepted")
	}
	if err := rc.c.SetDeadline(time.Now().Add(time.Minute)); err != nil {
		return err
	}
	// the value never reaches the backend in plaintext
	r := open(rawDSN())
	defer r.Close()
	var stored []byte
	if err := r.QueryRow("SELECT email FROM customers WHERE id = 71").Scan(&stored); err != nil {
		return err
	}
	if strings.Contains(string(stored), "rv-long") {
		return errors.New("long-data value stored in plaintext")
	}
	return with(appU, func(s *sess) error {
		if err := setTok(s, "71", ""); err != nil {
			return err
		}
		res, err := s.text("SELECT email FROM customers WHERE id = 71")
		if got, err := one(res, err); err != nil || got != v {
			return errors.New("long-data row does not decrypt to the sent value")
		}
		return nil
	})
}

// exec runs a text statement that answers with an OK packet and returns its
// status flags.
func (rc *raw) exec(q string) (uint16, error) {
	if err := rc.command(append([]byte{0x03}, q...)); err != nil {
		return 0, err
	}
	p, err := rc.read()
	if err != nil {
		return 0, err
	}
	if e := errPacket(p); e != nil {
		return 0, e
	}
	if len(p) < 7 || p[0] != 0 {
		return 0, errors.New("not an OK packet")
	}
	pos := 1
	for i := 0; i < 2; i++ {
		switch c := p[pos]; {
		case c < 0xfb:
			pos++
		case c == 0xfc:
			pos += 3
		case c == 0xfd:
			pos += 4
		default:
			pos += 9
		}
	}
	return binary.LittleEndian.Uint16(p[pos:]), nil
}

const statusInTrans = 0x0001
