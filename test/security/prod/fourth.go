package main

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/go-mysql-org/go-mysql/mysql"
)

const litTable = appDB + ".fourth_lit"

// litCase: want is what MySQL's own rules make of lit, written out here and never read back.
type litCase struct {
	name string
	lit  string
	want []byte
	text bool // into the utf8mb4 column; otherwise into the binary ones
	// refused: the server rejects the statement (HSH004), which MySQL would take, and no row is written.
	refused bool
}

// escaped writes b as the body of a string literal in quote q.
func escaped(b []byte, q byte) string {
	var sb strings.Builder
	sb.Grow(len(b) + len(b)/8)
	for _, c := range b {
		switch c {
		case 0:
			sb.WriteString(`\0`)
		case '\n':
			sb.WriteString(`\n`)
		case '\r':
			sb.WriteString(`\r`)
		case 0x1a:
			sb.WriteString(`\Z`)
		case '\\':
			sb.WriteString(`\\`)
		case q:
			sb.WriteByte('\\')
			sb.WriteByte(q)
		default:
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

// noise is n bytes of a fixed sequence that holds every byte value.
func noise(n int) []byte {
	b := make([]byte, n)
	x := uint32(0x9E3779B9)
	for i := range b {
		x = x*1664525 + 1013904223
		b[i] = byte(x >> 24)
		// No "/*!" by chance: the version comment check would refuse the statement.
		if b[i] == '!' {
			b[i] = '?'
		}
	}
	return b
}

func litCases() []litCase {
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	const smile = "\xF0\x9F\x99\x82"
	var cs []litCase
	both := func(name, lit, want string) {
		cs = append(cs, litCase{name: name, lit: lit, want: []byte(want)}, litCase{name: name + " (text)", lit: lit, want: []byte(want), text: true})
	}
	bin := func(name, lit string, want []byte) { cs = append(cs, litCase{name: name, lit: lit, want: want}) }
	txt := func(name, lit, want string) {
		cs = append(cs, litCase{name: name, lit: lit, want: []byte(want), text: true})
	}

	// Backslash escapes, in both quote styles.
	for _, e := range []struct{ seq, want string }{
		{`\\`, `\`}, {`\'`, `'`}, {`\"`, `"`}, {`\0`, "\x00"}, {`\n`, "\n"}, {`\r`, "\r"}, {`\t`, "\t"}, {`\b`, "\x08"}, {`\Z`, "\x1a"},
		{`\%`, `\%`}, {`\_`, `\_`}, {`\a`, "a"}, {`\q`, "q"}, {`\N`, "N"}, {`\?`, "?"}, {`\-`, "-"}, {`\#`, "#"}, {`\/`, "/"}, {`\*`, "*"},
	} {
		both("escape "+e.seq, "'"+e.seq+"'", e.want)
		both("escape "+e.seq+" in double quotes", `"`+e.seq+`"`, e.want)
		both("escape "+e.seq+" inside", "'a"+e.seq+"b"+e.seq+"'", "a"+e.want+"b"+e.want)
	}
	both("every escape", `'a\\b\'c\"d\0e\nf\rg\th\bi\Zj\%k\_l'`, "a\\b'c\"d\x00e\nf\rg\th\x08i\x1aj\\%k\\_l")
	both("two backslashes", `'\\\\'`, `\\`)
	both("backslash then quote pair", `'\\'''`, `\'`)
	both("backslash at the end", `'a\\'`, `a\`)
	both("backslash before a doubled quote", `'a\\''b'`, `a\'b`)

	// Doubled quotes.
	both("doubled single quote", `'a''b'`, `a'b`)
	both("doubled double quote", `"a""b"`, `a"b`)
	both("double quote in single quotes", `'a"b""c'`, `a"b""c`)
	both("single quote in double quotes", `"a'b''c"`, `a'b''c`)
	both("only a single quote", `''''`, `'`)
	both("only a double quote", `""""`, `"`)
	both("two single quotes", `''''''`, `''`)
	both("empty", `''`, "")
	both("empty in double quotes", `""`, "")

	// All 256 byte values.
	bin("all bytes, _binary single quotes", "_binary'"+escaped(all, '\'')+"'", all)
	bin("all bytes, _binary double quotes", `_binary"`+escaped(all, '"')+`"`, all)
	bin("all bytes, X''", "X'"+strings.ToUpper(hex.EncodeToString(all))+"'", all)
	bin("all bytes, x''", "x'"+hex.EncodeToString(all)+"'", all)
	bin("all bytes, 0x", "0x"+hex.EncodeToString(all), all)
	bin("all bytes, 0x upper", "0x"+strings.ToUpper(hex.EncodeToString(all)), all)
	bin("all bytes reversed, _binary", "_binary'"+escaped(reversed(all), '\'')+"'", reversed(all))
	bin("bits b''", "b'0100000101000010'", []byte("AB"))
	bin("bits 0b", "0b0100000101000010", []byte("AB"))
	bin("empty X''", "X''", nil)

	// Introducers and national strings.
	bin("_binary with escapes", `_binary'ab\0c\'d'`, []byte("ab\x00c'd"))
	bin("_binary and a space", `_binary 'a b'`, []byte("a b"))
	txt("_utf8mb4", "_utf8mb4'za\xC5\xBC\xC3\xB3\xC5\x82\xC4\x87 "+smile+"'", "za\xC5\xBC\xC3\xB3\xC5\x82\xC4\x87 "+smile)
	txt("_utf8mb4 hex", "_utf8mb4 0xF09F9982", smile)
	txt("_utf8mb4 X''", "_utf8mb4 X'F09F9982'", smile)
	txt("_latin1 hex", "_latin1 X'E9'", "\xC3\xA9")
	txt("_latin1 string", "_latin1'\xC3\xA9'", "\xC3\x83\xC2\xA9")
	txt("_binary into text", `_binary'a\'b'`, "a'b")
	txt("N''", "N'na\xC3\xAFve \xC3\xBC'", "na\xC3\xAFve \xC3\xBC")
	txt("n'' with a doubled quote", `n'x''y\\z'`, `x'y\z`)
	// MySQL takes it; the parser does not, so the server refuses it.
	cs = append(cs, litCase{name: "introducer then an adjacent string", lit: `_utf8mb4'a' 'b'`, text: true, refused: true})

	// Adjacent literals are one string.
	both("adjacent, space", `'a' 'b'`, "ab")
	both("adjacent, line break", "'a'\n'b'", "ab")
	both("adjacent, tab and CRLF", "'a'\t\r\n'b'", "ab")
	both("adjacent, empty comment", `'a'/**/'b'`, "ab")
	both("adjacent, comment", `'a' /* c */ 'b'`, "ab")
	both("adjacent, line comment", "'a' -- c\n'b'", "ab")
	both("adjacent, hash comment", "'a' # 'c'\n'b'", "ab")
	both("adjacent, double then single", `"a"'b'`, "ab")
	both("adjacent, single then double", `'a'"b"`, "ab")
	both("adjacent after a doubled quote", `'a''b' 'c'`, "a'bc")
	both("adjacent around an empty string", `'a' '' 'b'`, "ab")
	both("adjacent empty strings", `'' ''`, "")
	both("adjacent, three with quotes inside", `'a''' '''b' "c"""`, `a''bc"`)

	// Four-byte UTF-8.
	both("emoji", "'"+smile+"\xF0\x9F\x91\x8D\xF0\x9F\x8F\xBD'", smile+"\xF0\x9F\x91\x8D\xF0\x9F\x8F\xBD")
	both("emoji between escapes", `'\\`+smile+`\'`+smile+`'''`, `\`+smile+`'`+smile+`'`)
	both("emoji in double quotes", `"`+smile+`""`+smile+`"`, smile+`"`+smile)

	// Text that would be a comment outside quotes.
	both("dashes", `'-- x'`, "-- x")
	both("dashes only", `'--'`, "--")
	both("three dashes and a quote", `'--- '' --'`, "--- ' --")
	both("hash", `'# x'`, "# x")
	both("block comment", `'/* x */'`, "/* x */")
	both("hint", `'/*+ SET_VAR(a=1) */'`, "/*+ SET_VAR(a=1) */")
	both("open comment", `'a /* b'`, "a /* b")
	both("close comment", `'*/ a'`, "*/ a")
	both("comment starts in double quotes", `"-- \" # ' /* "`, `-- " # ' /* `)
	both("comment starts over lines", "'-- a\n# b\n/* c'", "-- a\n# b\n/* c")
	both("line comment after a string ending in a backslash", "'a\\\\' -- '\n", `a\`)
	both("block comment with a quote after a string", `'a' /* ' */`, "a")
	both("hash comment with a quote before a string", "# '\n'a'", "a")
	both("string, comment, string with comment text", "'/*' /* ' */ '*/'", "/**/")
	// The version comment check looks at the whole text, quoted or not.
	cs = append(cs, litCase{name: "version comment in a string", lit: `'/*! x */'`, refused: true},
		litCase{name: "MariaDB comment in a string", lit: `'/*M! x */'`, text: true, refused: true})

	// Question marks are text here.
	both("question mark", `'?'`, "?")
	both("question marks", `'a ? b ?? c'`, "a ? b ?? c")
	both("question mark in double quotes", `"?"`, "?")
	both("question mark after a comment with one", "/* ? */ '?' -- ?\n", "?")

	// Large literals.
	mib := noise(1 << 20)
	bin("1 MiB, _binary", "_binary'"+escaped(mib, '\'')+"'", mib)
	bin("1 MiB, X''", "X'"+hex.EncodeToString(mib)+"'", mib)
	return cs
}

func reversed(b []byte) []byte {
	out := make([]byte, len(b))
	for i, c := range b {
		out[len(b)-1-i] = c
	}
	return out
}

func litInsert(id int, c litCase) string {
	col := "b, vb"
	val := c.lit + ", " + c.lit
	switch {
	case c.text:
		col, val = "t", c.lit
	case len(c.want) > 2048:
		col, val = "b", c.lit
	}
	return "INSERT INTO " + litTable + " (id, label, " + col + ") VALUES (" + strconv.Itoa(id) + ", 'case', " + val + ")"
}

// cell is a value as raw bytes; NULL is nil, false.
func cell(r *mysql.Result, row, col int) ([]byte, bool) {
	v := r.Values[row][col]
	if v.Type == mysql.FieldValueTypeNull {
		return nil, false
	}
	return v.AsString(), true
}

func registerFourth() {
	add("fourth:setup", func() error {
		op, err := operator()
		if err != nil {
			return err
		}
		defer op.Close()
		return execAll(op, "DROP TABLE IF EXISTS "+litTable,
			"CREATE TABLE "+litTable+" (id INT PRIMARY KEY, label VARCHAR(64) NOT NULL, b LONGBLOB NULL, vb VARBINARY(2048) NULL, "+
				"t LONGTEXT CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NULL)")
	})

	// The text sent to MySQL is rebuilt from tokens (D184): every literal must arrive byte for byte.
	add("fourth:literals_arrive_byte_for_byte", func() error {
		op, err := operator()
		if err != nil {
			return err
		}
		defer op.Close()
		c, err := proxy(appU, appDB)
		if err != nil {
			return err
		}
		defer c.Close()
		if err := execAll(c, "SET NAMES utf8mb4"); err != nil {
			return err
		}
		if err := execAll(op, "SET NAMES utf8mb4", "DELETE FROM "+litTable); err != nil {
			return err
		}
		cases := litCases()

		// One statement of exactly max_query_bytes, and one a byte longer.
		limit, _ := strconv.Atoi(env("HUSH_MAX_QUERY_BYTES", strconv.Itoa(4<<20)))
		head := "INSERT INTO " + litTable + " (id, label, b) VALUES (" + strconv.Itoa(len(cases)+1) + ", 'case', _binary'"
		room := limit - len(head) - len("')")
		var body strings.Builder
		var big []byte
		for _, x := range noise(room) {
			e := escaped([]byte{x}, '\'')
			if body.Len()+len(e) > room {
				break
			}
			body.WriteString(e)
			big = append(big, x)
		}
		for body.Len() < room {
			body.WriteByte('x')
			big = append(big, 'x')
		}
		atLimit := head + body.String() + "')"
		if len(atLimit) != limit {
			return fmt.Errorf("the statement at the limit has %d bytes, not %d", len(atLimit), limit)
		}
		if _, err := c.Execute(head + body.String() + "x')"); err == nil || !isHSH(err) {
			return fmt.Errorf("a statement of max_query_bytes + 1: %v", err)
		}
		if _, err := c.Execute("SELECT 1"); err != nil {
			return fmt.Errorf("session after the statement over the limit: %v", err)
		}
		if _, err := c.Execute(atLimit); err != nil {
			return fmt.Errorf("a statement of exactly max_query_bytes (%d): %v", limit, oneLine(err.Error()))
		}
		want := map[int]litCase{len(cases) + 1: {name: "max_query_bytes", want: big}}

		refused := 0
		for i, lc := range cases {
			id := i + 1
			_, err := c.Execute(litInsert(id, lc))
			if lc.refused {
				if werr := wantHSH(err, "HSH004"); werr != nil {
					return fmt.Errorf("%s: %v", lc.name, werr)
				}
				refused++
				continue
			}
			if err != nil {
				return fmt.Errorf("%s (%s): %v", lc.name, oneLine(litInsert(id, lc)), oneLine(err.Error()))
			}
			want[id] = lc
		}

		// What MySQL holds, read without the server.
		check := func(lc litCase, id int, b, vb, t []byte, okB, okVB, okT bool, where string) error {
			bad := func(col string, got []byte) error {
				n := 0
				for n < len(got) && n < len(lc.want) && got[n] == lc.want[n] {
					n++
				}
				return fmt.Errorf("%s, row %d (%s), column %s: %d bytes, want %d; first difference at byte %d", where, id, lc.name, col, len(got), len(lc.want), n)
			}
			if lc.text {
				if !okT || !bytes.Equal(t, lc.want) || okB || okVB {
					return bad("t", t)
				}
				return nil
			}
			if !okB || !bytes.Equal(b, lc.want) || okT {
				return bad("b", b)
			}
			if small := len(lc.want) <= 2048 && lc.name != "max_query_bytes"; small != okVB || (small && !bytes.Equal(vb, lc.want)) {
				return bad("vb", vb)
			}
			return nil
		}
		r, err := op.Execute("SELECT id, HEX(b), HEX(vb), HEX(t) FROM " + litTable + " ORDER BY id")
		if err != nil {
			return err
		}
		if len(r.Values) != len(want) {
			return fmt.Errorf("MySQL holds %d rows, %d were written", len(r.Values), len(want))
		}
		unhex := func(row, col int) ([]byte, bool, error) {
			h, ok := cell(r, row, col)
			if !ok {
				return nil, false, nil
			}
			b, err := hex.DecodeString(string(h))
			return b, true, err
		}
		for row := range r.Values {
			id64, _ := r.GetInt(row, 0)
			lc, ok := want[int(id64)]
			if !ok {
				return fmt.Errorf("MySQL holds a row %d that was not written", id64)
			}
			b, okB, e1 := unhex(row, 1)
			vb, okVB, e2 := unhex(row, 2)
			t, okT, e3 := unhex(row, 3)
			if err := errors.Join(e1, e2, e3); err != nil {
				return err
			}
			if err := check(lc, int(id64), b, vb, t, okB, okVB, okT, "read directly from MySQL"); err != nil {
				return err
			}
		}

		// The same rows read through the server.
		r, err = c.Execute("SELECT id, b, vb, t FROM " + litTable + " ORDER BY id")
		if err != nil {
			return err
		}
		if len(r.Values) != len(want) {
			return fmt.Errorf("the server returns %d rows, %d were written", len(r.Values), len(want))
		}
		total := 0
		for row := range r.Values {
			id64, _ := r.GetInt(row, 0)
			b, okB := cell(r, row, 1)
			vb, okVB := cell(r, row, 2)
			t, okT := cell(r, row, 3)
			if err := check(want[int(id64)], int(id64), b, vb, t, okB, okVB, okT, "read through the server"); err != nil {
				return err
			}
			total += len(b) + len(t)
		}

		// A literal in a result, with no table in between.
		for i, lc := range cases {
			if lc.refused || len(lc.want) > 1<<16 {
				continue
			}
			q := "SELECT " + lc.lit
			got, err := c.Execute(q)
			if err != nil || len(got.Values) != 1 {
				return fmt.Errorf("%s: %v", oneLine(q), err)
			}
			direct, err := op.Execute(q)
			if err != nil || len(direct.Values) != 1 {
				return fmt.Errorf("%s on MySQL: %v", oneLine(q), err)
			}
			a, _ := cell(got, 0, 0)
			d, _ := cell(direct, 0, 0)
			// Text literals come back in the connection's character set: compared with MySQL's own answer.
			if !bytes.Equal(a, d) || (!strings.Contains(lc.lit, "_latin1") && !bytes.Equal(a, lc.want)) {
				return fmt.Errorf("case %d (%s): SELECT of the literal gives %d bytes through the server, %d from MySQL, want %d", i+1, lc.name, len(a), len(d), len(lc.want))
			}
		}
		info("fourth: %d literals written as text through the server (%d bytes), read back as HEX from MySQL and raw through the server: no difference; %d refused by the server; one statement of exactly %d bytes",
			len(want), total, refused, limit)
		return nil
	})

	// Names in backticks keep their bytes: result columns are named as MySQL names them.
	add("fourth:quoted_names_keep_their_bytes", func() error {
		op, err := operator()
		if err != nil {
			return err
		}
		defer op.Close()
		return session(appU, func(c *client.Conn) error {
			if err := errors.Join(execAll(c, "SET NAMES utf8mb4"), execAll(op, "SET NAMES utf8mb4")); err != nil {
				return err
			}
			names := []string{"a b", "x`y", "--", "-- c", "/* c */", "/*+ h */", "#", "?", "??", "\xC3\xA9 \xC5\xBC", "'", `"`, `a\b`, `\`, ";", "a;b", "select", "FROM", "1", "a.b", "@@x", "%s"}
			var cols []string
			for i, n := range names {
				cols = append(cols, strconv.Itoa(i)+" AS `"+strings.ReplaceAll(n, "`", "``")+"`")
			}
			// MySQL keeps names in utf8mb3: a four-byte character is compared with MySQL's own answer only.
			cols = append(cols, "-1 AS `\xF0\x9F\x99\x82`")
			for _, q := range []string{"SELECT " + strings.Join(cols, ", "), "SELECT " + strings.Join(cols, " /* ` */ ,\n-- `\n")} {
				a, err := c.Execute(q)
				if err != nil {
					return fmt.Errorf("%s: %v", oneLine(q), err)
				}
				b, err := op.Execute(q)
				if err != nil {
					return fmt.Errorf("%s on MySQL: %v", oneLine(q), err)
				}
				if len(a.Fields) != len(cols) || len(b.Fields) != len(cols) {
					return fmt.Errorf("%d columns through the server, %d from MySQL, want %d", len(a.Fields), len(b.Fields), len(cols))
				}
				if last := len(names); string(a.Fields[last].Name) != string(b.Fields[last].Name) {
					return fmt.Errorf("column %d is named %q through the server and %q by MySQL", last, a.Fields[last].Name, b.Fields[last].Name)
				}
				for i, n := range names {
					if string(a.Fields[i].Name) != n || string(b.Fields[i].Name) != n {
						return fmt.Errorf("column %d is named %q through the server and %q by MySQL, want %q", i, a.Fields[i].Name, b.Fields[i].Name, n)
					}
					if v, _ := a.GetInt(0, i); int(v) != i {
						return fmt.Errorf("column %q holds %d, want %d", n, v, i)
					}
				}
			}
			return nil
		})
	})

	// Prepared: a "?" in a string, a name or a comment is no parameter; the real ones keep their order.
	add("fourth:placeholders_next_to_question_marks_in_text", func() error {
		op, err := operator()
		if err != nil {
			return err
		}
		defer op.Close()
		return session(appU, func(c *client.Conn) error {
			if err := errors.Join(execAll(c, "SET NAMES utf8mb4"), execAll(op, "SET NAMES utf8mb4")); err != nil {
				return err
			}
			q := "SELECT ? AS `?`, '?' AS q, ? /* ? */ AS b, \"??\" AS `q?`, -- ? ?\n ? AS c, 'it''s ?' AS d # ?"
			st, err := c.Prepare(q)
			if err != nil {
				return fmt.Errorf("%s: %v", oneLine(q), err)
			}
			if st.ParamNum() != 3 {
				return fmt.Errorf("%s: %d parameters, want 3", oneLine(q), st.ParamNum())
			}
			r, err := st.Execute("P1", "P2", "P3")
			if err != nil {
				return err
			}
			if len(r.Values) != 1 || len(r.Fields) != 6 {
				return fmt.Errorf("%d rows, %d columns", len(r.Values), len(r.Fields))
			}
			for i, w := range [][2]string{{"?", "P1"}, {"q", "?"}, {"b", "P2"}, {"q?", "??"}, {"c", "P3"}, {"d", "it's ?"}} {
				v, _ := cell(r, 0, i)
				if string(r.Fields[i].Name) != w[0] || string(v) != w[1] {
					return fmt.Errorf("column %d: %q = %q, want %q = %q", i, r.Fields[i].Name, v, w[0], w[1])
				}
			}
			_ = st.Close()

			all := make([]byte, 256)
			for i := range all {
				all[i] = byte(i)
			}
			const id = 1 << 20
			label := `is ? a '?' or "?" \?`
			text := "\xF0\x9F\x99\x82 ? /* ? */ -- ?"
			q = "INSERT INTO " + litTable + " (id, label, b, t) VALUES (?, 'is ? a \\'?\\' or \"?\" \\\\?', /* ? */ ?, -- ? '?'\n ?) # ?"
			if st, err = c.Prepare(q); err != nil {
				return fmt.Errorf("%s: %v", oneLine(q), err)
			}
			defer st.Close()
			if st.ParamNum() != 3 {
				return fmt.Errorf("%s: %d parameters, want 3", oneLine(q), st.ParamNum())
			}
			if _, err := st.Execute(id, all, text); err != nil {
				return err
			}
			defer func() { _, _ = op.Execute("DELETE FROM " + litTable + " WHERE id = " + strconv.Itoa(id)) }()
			d, err := op.Execute("SELECT HEX(label), HEX(b), HEX(t) FROM " + litTable + " WHERE id = " + strconv.Itoa(id))
			if err != nil || len(d.Values) != 1 {
				return fmt.Errorf("read the row from MySQL: %d rows, %v", len(d.Values), err)
			}
			for i, w := range [][]byte{[]byte(label), all, []byte(text)} {
				h, _ := cell(d, 0, i)
				if !strings.EqualFold(string(h), hex.EncodeToString(w)) {
					return fmt.Errorf("column %d of the prepared insert: MySQL holds %s, want %x", i, oneLine(string(h)), w)
				}
			}
			// Through the server, as a prepared read with the same kind of text around the parameter.
			if st, err = c.Prepare("SELECT label, b, t /* ? */ FROM " + litTable + " WHERE '?' = '?' AND id = ? -- ?"); err != nil {
				return err
			}
			if st.ParamNum() != 1 {
				return fmt.Errorf("prepared read: %d parameters, want 1", st.ParamNum())
			}
			r, err = st.Execute(id)
			if err != nil || len(r.Values) != 1 {
				return fmt.Errorf("prepared read: %v", err)
			}
			for i, w := range [][]byte{[]byte(label), all, []byte(text)} {
				if v, _ := cell(r, 0, i); !bytes.Equal(v, w) {
					return fmt.Errorf("column %d of the prepared read: %x, want %x", i, v, w)
				}
			}
			return nil
		})
	})

	// Finding 1: a bare "@@" is text the parser never read.
	add("fourth:bare_system_variable_marker_rejected", func() error {
		op, err := operator()
		if err != nil {
			return err
		}
		defer op.Close()
		var codes []string
		for _, q := range []string{"SELECT 1@@-1", "SELECT 1@@+1", "SELECT @@!1", "SELECT @@~1"} {
			if err := rejected(q, "HSH004"); err != nil {
				return err
			}
			dr, derr := op.Execute(q)
			codes = append(codes, fmt.Sprintf("%q: %s", q, outcome(dr, derr)))
		}
		info("fourth: MySQL's own answer to a bare @@: %s", strings.Join(codes, "; "))
		return nil
	})

	// Finding 3: after a dot and a gap MySQL reads a keyword, the parser a name.
	add("fourth:reserved_word_after_dot_and_gap_rejected", func() error {
		op, err := operator()
		if err != nil {
			return err
		}
		defer op.Close()
		const tb = "fourth_dot"
		if err := execAll(op, "USE "+appDB, "DROP TABLE IF EXISTS "+tb, "CREATE TABLE "+tb+" (`from` INT, `key` INT, status INT, b INT)",
			"INSERT INTO "+tb+" VALUES (1, 2, 3, 4)"); err != nil {
			return err
		}
		defer func() { _, _ = op.Execute("DROP TABLE IF EXISTS " + tb) }()
		if err := allRejected("HSH004", "SELECT "+tb+". FROM "+tb, "SELECT "+tb+"./**/ FROM "+tb, "SELECT "+tb+"./**/FROM "+tb, "SELECT "+tb+" . FROM FROM "+tb,
			"SELECT "+tb+". KEY FROM "+tb, "SELECT "+tb+".-- c\nFROM FROM "+tb, "SELECT a. FROM t", "SELECT a./**/ FROM t"); err != nil {
			return err
		}
		return session(appU, func(c *client.Conn) error {
			var lines []string
			forms, refused := 0, 0
			for _, word := range []string{"FROM", "KEY", "status", "b"} {
				for _, dot := range []string{".", ". ", " .", " . ", "./**/", "./**/ ", "/**/.", ".\n", ".-- c\n", ".# c\n"} {
					q := "SELECT " + tb + dot + word + " FROM " + tb
					pr, perr := c.Execute(q)
					dr, derr := op.Execute(q)
					got, direct := outcome(pr, perr), outcome(dr, derr)
					forms++
					// What the server lets through, MySQL must read as the server did.
					if !isHSH(perr) && (got != direct || derr != nil) {
						return fmt.Errorf("%q: %s through the server, %s from MySQL", q, got, direct)
					}
					// What it refuses here, MySQL refuses as well.
					if isHSH(perr) {
						refused++
						if direct != "1064" {
							return fmt.Errorf("%q: refused by the server, MySQL answers %s", q, direct)
						}
					}
				}
			}
			for _, q := range []string{"SELECT a. FROM t", "SELECT " + tb + ". FROM " + tb, "SELECT " + tb + ".FROM FROM " + tb} {
				dr, derr := op.Execute(q)
				lines = append(lines, fmt.Sprintf("%q: MySQL %s", q, outcome(dr, derr)))
			}
			info("fourth: a word after a dot, %d forms: %d refused by the server, each a syntax error for MySQL; the others give MySQL's own row; %s", forms, refused, strings.Join(lines, "; "))
			return nil
		})
	})

	// Finding 6: one statement ends in at most one semicolon.
	add("fourth:one_semicolon_at_the_end", func() error {
		if err := allRejected("HSH004", "SELECT 1 ;;", "SELECT 1;;", ";SELECT 1", "SELECT 1; ;", ";"); err != nil {
			return err
		}
		return session(appU, func(c *client.Conn) error {
			for _, q := range []string{"SELECT 1;", "SELECT 1 ;", "SELECT 1; ", "SELECT 1; -- c", "SELECT ';;';"} {
				if _, err := c.Execute(q); err != nil {
					return fmt.Errorf("%q: %v", q, err)
				}
				st, err := c.Prepare(q)
				if err != nil {
					return fmt.Errorf("prepare %q: %v", q, err)
				}
				_ = st.Close()
			}
			return nil
		})
	})

	add("fourth:teardown", func() error {
		op, err := operator()
		if err != nil {
			return err
		}
		defer op.Close()
		return execAll(op, "DROP TABLE IF EXISTS "+litTable)
	})
}

// outcome is an error's number, or the first row.
func outcome(r *mysql.Result, err error) string {
	var me *mysql.MyError
	switch {
	case errors.As(err, &me):
		if isHSH(err) {
			return me.Message[:6]
		}
		return strconv.Itoa(int(me.Code))
	case err != nil:
		return "error"
	case r == nil || r.Resultset == nil || len(r.Values) == 0:
		return "no row"
	}
	var parts []string
	for i := range r.Fields {
		v, _ := r.GetString(0, i)
		parts = append(parts, string(r.Fields[i].Name)+"="+v)
	}
	return strings.Join(parts, ",")
}
