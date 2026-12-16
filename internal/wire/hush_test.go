package wire

import (
	"bytes"
	"testing"

	"github.com/go-mysql-org/go-mysql/mysql"

	"github.com/AlexVanchov/hushsql/internal/crypt"
	"github.com/AlexVanchov/hushsql/internal/policy"
	"github.com/AlexVanchov/hushsql/internal/sqlx"
)

type testKeys struct{}

func (testKeys) Current() (uint32, []byte, error) { return 1, bytes.Repeat([]byte{7}, 32), nil }
func (testKeys) Key(id uint32) ([]byte, error)    { return bytes.Repeat([]byte{7}, 32), nil }

func field(name string, tp uint8, flag uint16, charset uint16) *mysql.Field {
	f := &mysql.Field{Name: []byte(name), OrgName: []byte(name), Type: tp, Flag: flag, Charset: charset}
	f.Data = f.Dump()
	return f
}

func testEngine() *hushEngine {
	return &hushEngine{sh: &shared{pol: &policy.Policy{}, cr: crypt.NewEngine(testKeys{})}}
}

func TestMaskBinaryAndText(t *testing.T) {
	e := testEngine()
	ct, err := e.sh.cr.Encrypt("customers", "email", "7", []byte("alice@example.com"))
	if err != nil {
		t.Fatal(err)
	}
	fields := []*mysql.Field{
		field("id", mysql.MYSQL_TYPE_LONGLONG, mysql.NOT_NULL_FLAG|mysql.PRI_KEY_FLAG, 63),
		field("email", mysql.MYSQL_TYPE_VAR_STRING, mysql.BINARY_FLAG, 63),
		field("created_at", mysql.MYSQL_TYPE_DATETIME, mysql.BINARY_FLAG, 63),
		field("note", mysql.MYSQL_TYPE_BLOB, mysql.BLOB_FLAG, 255),
		field("phone", mysql.MYSQL_TYPE_VAR_STRING, mysql.BINARY_FLAG, 63),
		field("__hush_subj", mysql.MYSQL_TYPE_VAR_STRING, 0, 255),
	}
	email := &sqlx.Sensitive{Table: "customers", Column: "email", Mask: "email", Type: "varchar(255)"}
	phone := &sqlx.Sensitive{Table: "customers", Column: "phone", Mask: "last4", Type: "varchar(32)"}
	res := &sqlx.Result{Cols: []*sqlx.Sensitive{nil, email, nil, nil, phone}, Hidden: 5}

	date := []byte{7, 0xe8, 0x07, 1, 2, 3, 4, 5}
	// binary row: id=7, email=ct, created_at, note NULL, phone garbage, subject "7"
	bin := []byte{0}
	bitmap := make([]byte, (6+7+2)/8)
	bitmap[(3+2)/8] |= 1 << ((3 + 2) % 8)
	bin = append(bin, bitmap...)
	bin = append(bin, 7, 0, 0, 0, 0, 0, 0, 0)
	bin = append(bin, mysql.PutLengthEncodedString(ct)...)
	bin = append(bin, date...)
	bin = append(bin, mysql.PutLengthEncodedString([]byte("garbage-not-ciphertext"))...)
	bin = append(bin, mysql.PutLengthEncodedString([]byte("7"))...)

	r := &mysql.Result{Status: mysql.SERVER_STATUS_AUTOCOMMIT, Resultset: &mysql.Resultset{Fields: fields, RowDatas: []mysql.RowData{bin}}}
	out, err := e.mask(r, res, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Fields) != 5 || out.Fields[1].Type != mysql.MYSQL_TYPE_VAR_STRING || out.Fields[1].Charset != 255 ||
		out.Fields[1].Flag&mysql.BINARY_FLAG != 0 || out.Fields[1].ColumnLength != 1020 || out.Fields[0] != fields[0] {
		t.Fatalf("fields %+v", out.Fields)
	}
	cells, err := splitRow(out.RowDatas[0], out.Fields, true)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(cells[0].raw, []byte{7, 0, 0, 0, 0, 0, 0, 0}) || string(cells[1].val) != "***@example.com" ||
		!bytes.Equal(cells[2].raw, date) || !cells[3].null || string(cells[4].val) != "****" {
		t.Fatalf("binary cells %+v", cells)
	}

	text := mysql.PutLengthEncodedString([]byte("7"))
	text = append(text, mysql.PutLengthEncodedString(ct)...)
	text = append(text, mysql.PutLengthEncodedString([]byte("2024-01-02 03:04:05"))...)
	text = append(text, 0xfb, 0xfb)
	text = append(text, mysql.PutLengthEncodedString([]byte("8"))...)
	r = &mysql.Result{Resultset: &mysql.Resultset{Fields: fields, RowDatas: []mysql.RowData{text}}}
	out, err = e.mask(r, res, false)
	if err != nil {
		t.Fatal(err)
	}
	cells, err = splitRow(out.RowDatas[0], out.Fields, false)
	if err != nil {
		t.Fatal(err)
	}
	// wrong subject: decryption fails, full mask; NULL stays NULL
	if string(cells[0].val) != "7" || string(cells[1].val) != "****" || string(cells[2].val) != "2024-01-02 03:04:05" ||
		!cells[3].null || !cells[4].null {
		t.Fatalf("text cells %+v", cells)
	}
	if out.RawPkg != nil {
		t.Fatal("raw packet must be cleared")
	}
}

func TestSplitRowRejectsMalformed(t *testing.T) {
	fields := []*mysql.Field{field("a", mysql.MYSQL_TYPE_LONG, 0, 63)}
	if _, err := splitRow([]byte{0, 0, 1, 2}, fields, true); err == nil {
		t.Error("short binary row accepted")
	}
	if _, err := splitRow([]byte{5, 'a'}, fields, false); err == nil {
		t.Error("short text row accepted")
	}
	if _, err := splitRow([]byte{1, 'a', 'b'}, fields, false); err == nil {
		t.Error("trailing bytes accepted")
	}
}

func TestCellValue(t *testing.T) {
	e := testEngine()
	col := &sqlx.Sensitive{Table: "customers", Column: "phone", Mask: "last4"}
	ct, _ := e.sh.cr.Encrypt("customers", "phone", "12", []byte("+1 555 000 1234"))
	for _, c := range []struct {
		subject string
		stored  []byte
		want    string
	}{
		{"12", ct, "****1234"}, {"13", ct, "****"}, {"", ct, "****"}, {"12", nil, "****"}, {"12", []byte{}, "****"},
	} {
		if got := e.cellValue(col, c.subject, c.stored); got != c.want {
			t.Errorf("subject %q: %q want %q", c.subject, got, c.want)
		}
	}
}

func TestFactoryPassThroughWithoutTables(t *testing.T) {
	f := NewEngineFactory(&policy.Policy{}, nil)
	if _, ok := any(f).(EngineFactory); !ok {
		t.Fatal("not a factory")
	}
}
