package wire

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/go-mysql-org/go-mysql/mysql"
	"github.com/go-mysql-org/go-mysql/server"

	"github.com/AlexVanchov/hushsql/internal/backend"
	"github.com/AlexVanchov/hushsql/internal/policy"
)

type fakeBackend struct {
	addr    string
	dials   atomic.Int32
	mu      sync.Mutex
	queries []string
	dbs     []string
	caps    []uint32 // client capability flags of each backend login
	sqlMode string   // the session's sql_mode; empty: MySQL's default
	stop    func()
}

// modeQuery is how the server reads a backend session's sql_mode.
const modeQuery = "SELECT @@SESSION.sql_mode"

func (f *fakeBackend) log(q string) {
	f.mu.Lock()
	f.queries = append(f.queries, q)
	f.mu.Unlock()
}

func startFake(t *testing.T) *fakeBackend {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	f := &fakeBackend{addr: ln.Addr().String()}
	var conns sync.Map
	f.stop = func() {
		_ = ln.Close()
		conns.Range(func(k, _ any) bool {
			_ = k.(net.Conn).Close()
			return true
		})
	}
	srv := server.NewServer("8.4.0", mysql.DEFAULT_COLLATION_ID, mysql.AUTH_NATIVE_PASSWORD, nil, nil)
	_ = srv.SetInitialStatus(mysql.SERVER_STATUS_AUTOCOMMIT)
	_ = srv.SetCapability(mysql.CLIENT_FOUND_ROWS)
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			f.dials.Add(1)
			conns.Store(nc, true)
			go func() {
				h := &fakeHandler{f: f}
				ah := server.NewInMemoryAuthenticationHandler(mysql.AUTH_NATIVE_PASSWORD)
				_ = ah.AddUser("root", "pw")
				c, err := srv.NewCustomizedConn(nc, ah, h)
				if err != nil {
					return
				}
				h.c = c
				f.mu.Lock()
				f.caps = append(f.caps, c.Capability())
				f.mu.Unlock()
				for c.HandleCommand() == nil {
				}
			}()
		}
	}()
	return f
}

type fakeHandler struct {
	f *fakeBackend
	c *server.Conn
}

func (h *fakeHandler) UseDB(db string) error {
	h.f.mu.Lock()
	h.f.dbs = append(h.f.dbs, db)
	h.f.mu.Unlock()
	if db == "missing" {
		return mysql.NewDefaultError(mysql.ER_BAD_DB_ERROR, db)
	}
	return nil
}

func (h *fakeHandler) HandleQuery(q string) (*mysql.Result, error) {
	h.f.log(q)
	h.c.SetWarnings(0)
	switch {
	case q == "BEGIN":
		h.c.SetInTransaction()
	case q == "COMMIT":
		h.c.ClearInTransaction()
	case strings.HasPrefix(q, "SELECT slow"):
		time.Sleep(3 * time.Second)
	case q == modeQuery:
		h.f.mu.Lock()
		mode := h.f.sqlMode
		h.f.mu.Unlock()
		if mode == "" {
			mode = "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION"
		}
		rs, err := mysql.BuildSimpleResultset([]string{"@@SESSION.sql_mode"}, [][]any{{mode}}, false)
		if err != nil {
			return nil, err
		}
		return mysql.NewResult(rs), nil
	case q == "SELECT DATABASE()":
		h.f.mu.Lock()
		var db any
		if n := len(h.f.dbs); n > 0 {
			db = h.f.dbs[n-1]
		}
		h.f.mu.Unlock()
		rs, err := mysql.BuildSimpleResultset([]string{"DATABASE()"}, [][]any{{db}}, false)
		if err != nil {
			return nil, err
		}
		return mysql.NewResult(rs), nil
	case q == "SELECT BIG":
		rows := make([][]any, 200)
		for i := range rows {
			rows[i] = []any{strings.Repeat("x", 1000)}
		}
		rs, err := mysql.BuildSimpleResultset([]string{"big"}, rows, false)
		if err != nil {
			return nil, err
		}
		return mysql.NewResult(rs), nil
	case strings.HasPrefix(q, "UPDATE info"):
		return &mysql.Result{AffectedRows: 1, StatusMessage: "Rows matched: 1  Changed: 0  Warnings: 0"}, nil
	case q == "DELETE FROM dup":
		return nil, mysql.NewError(mysql.ER_DUP_ENTRY, "Duplicate entry '1' for key 'PRIMARY'")
	case strings.HasPrefix(q, "SELECT"):
		rs, err := mysql.BuildSimpleResultset([]string{"a", "b"}, [][]any{{int64(1), nil}, {int64(2), "x"}}, false)
		if err != nil {
			return nil, err
		}
		h.c.SetWarnings(3)
		return mysql.NewResult(rs), nil
	case strings.HasPrefix(q, "INSERT"):
		return &mysql.Result{AffectedRows: 2, InsertId: 41, Warnings: 1}, nil
	}
	return nil, nil
}

func (h *fakeHandler) HandleFieldList(string, string) ([]*mysql.Field, error) {
	return []*mysql.Field{{Name: []byte("a"), Type: mysql.MYSQL_TYPE_LONG}}, nil
}

func (h *fakeHandler) HandleStmtPrepare(q string) (int, int, any, error) {
	if strings.Contains(q, "bad") {
		return 0, 0, nil, mysql.NewError(mysql.ER_BAD_FIELD_ERROR, "Unknown column 'bad'")
	}
	return 3, 3, nil, nil
}

func (h *fakeHandler) HandleStmtExecute(_ any, _ string, args []any) (*mysql.Result, error) {
	row := make([]any, len(args))
	for i, a := range args {
		switch v := a.(type) {
		case mysql.TypedBytes:
			row[i] = string(v.Bytes)
		default:
			row[i] = v
		}
	}
	rs, err := mysql.BuildSimpleResultset([]string{"p0", "p1", "p2"}, [][]any{row}, true)
	if err != nil {
		return nil, err
	}
	return mysql.NewResult(rs), nil
}

func (h *fakeHandler) HandleStmtClose(any) error { return nil }

func (h *fakeHandler) HandleOtherCommand(byte, []byte) error {
	return mysql.NewDefaultError(mysql.ER_UNKNOWN_COM_ERROR)
}

func startProxy(t *testing.T, backendAddr string, maxConns int) string {
	pol, err := policy.Parse([]byte(`
backend: {dsn: "root:pw@tcp(` + backendAddr + `)/"}
users: {app: {password: app-pass, role: app}}
roles: {app: {plaintext_budget: 0}}
`))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := backend.ParseDSN(pol.Backend.DSN)
	if err != nil {
		t.Fatal(err)
	}
	cfg.MaxConns = maxConns
	srv, err := New(pol, backend.NewPool(cfg), nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Errorf("shutdown: %v", err)
		}
	})
	return ln.Addr().String()
}

func classicEOF(c *client.Conn) error {
	c.UnsetCapability(mysql.CLIENT_DEPRECATE_EOF)
	return nil
}

func myErr(t *testing.T, err error, code uint16) {
	t.Helper()
	var me *mysql.MyError
	if !errors.As(err, &me) || me.Code != code {
		t.Fatalf("want error %d, got %v", code, err)
	}
}

func TestAuth(t *testing.T) {
	f := startFake(t)
	addr := startProxy(t, f.addr, 10)
	_, err := client.Connect(addr, "app", "wrong", "")
	myErr(t, err, mysql.ER_ACCESS_DENIED_ERROR)
	_, err = client.Connect(addr, "nobody", "app-pass", "")
	myErr(t, err, mysql.ER_ACCESS_DENIED_ERROR)
	if n := f.dials.Load(); n != 0 {
		t.Fatalf("failed logins dialed the backend %d times", n)
	}
	_, err = client.Connect(addr, "app", "app-pass", "missing")
	myErr(t, err, mysql.ER_BAD_DB_ERROR)
	c, err := client.Connect(addr, "app", "app-pass", "shop")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	f.mu.Lock()
	dbs := strings.Join(f.dbs, ",")
	f.mu.Unlock()
	if !strings.HasSuffix(dbs, "shop") {
		t.Fatalf("backend databases %q", dbs)
	}
}

func TestPoolExhausted(t *testing.T) {
	f := startFake(t)
	addr := startProxy(t, f.addr, 1)
	c, err := client.Connect(addr, "app", "app-pass", "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Connect(addr, "app", "app-pass", "")
	myErr(t, err, mysql.ER_CON_COUNT_ERROR)
	c.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, err = client.Connect(addr, "app", "app-pass", "")
		if err == nil {
			c.Close()
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("backend slot not released: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestTextRelay(t *testing.T) {
	f := startFake(t)
	addr := startProxy(t, f.addr, 10)
	for _, opts := range [][]client.Option{nil, {classicEOF}} {
		c, err := client.Connect(addr, "app", "app-pass", "", opts...)
		if err != nil {
			t.Fatal(err)
		}
		if !c.IsAutoCommit() || c.IsInTransaction() {
			t.Fatal("initial status")
		}
		if _, err := c.Execute("BEGIN"); err != nil || !c.IsInTransaction() {
			t.Fatalf("begin: %v", err)
		}
		r, err := c.Execute("SELECT a, b")
		if err != nil {
			t.Fatal(err)
		}
		if !c.IsInTransaction() || r.RowNumber() != 2 {
			t.Fatal("select inside tx")
		}
		if v, _ := r.GetInt(0, 0); v != 1 || r.Values[0][1].Value() != nil {
			t.Fatalf("row 0: %v", r.Values[0])
		}
		if s, _ := r.GetString(1, 1); s != "x" {
			t.Fatalf("row 1: %q", s)
		}
		if opts != nil && r.Warnings != 3 {
			t.Fatalf("result set warnings %d", r.Warnings)
		}
		if _, err := c.Execute("COMMIT"); err != nil || c.IsInTransaction() {
			t.Fatalf("commit: %v", err)
		}
		r, err = c.Execute("INSERT INTO t VALUES (1)")
		if err != nil || r.AffectedRows != 2 || r.InsertId != 41 || r.Warnings != 1 {
			t.Fatalf("insert: %v %+v", err, r)
		}
		_, err = c.Execute("DELETE FROM dup")
		var me *mysql.MyError
		if !errors.As(err, &me) || me.Code != mysql.ER_DUP_ENTRY || me.State != "23000" || !strings.Contains(me.Message, "Duplicate entry") {
			t.Fatalf("dup: %v", err)
		}
		fs, err := c.FieldList("t", "")
		if err != nil || len(fs) != 1 || string(fs[0].Name) != "a" {
			t.Fatalf("field list: %v", err)
		}
		if err := c.UseDB("other"); err != nil {
			t.Fatal(err)
		}
		if err := c.Ping(); err != nil {
			t.Fatal(err)
		}
		c.Close()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.queries) == 0 || f.queries[0] != "SET NAMES utf8mb4 COLLATE utf8mb4_0900_ai_ci" {
		t.Fatalf("session setup %q", f.queries)
	}
}

func TestPreparedRelay(t *testing.T) {
	f := startFake(t)
	addr := startProxy(t, f.addr, 10)
	c, err := client.Connect(addr, "app", "app-pass", "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.Prepare("SELECT bad FROM t WHERE id = ?")
	myErr(t, err, mysql.ER_BAD_FIELD_ERROR)
	st, err := c.Prepare("SELECT ?, ?, ?")
	if err != nil {
		t.Fatal(err)
	}
	if st.ParamNum() != 3 || st.ColumnNum() != 3 {
		t.Fatalf("counts %d %d", st.ParamNum(), st.ColumnNum())
	}
	big := strings.Repeat("z", 1<<20)
	r, err := st.Execute(int64(7), big, nil)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := r.GetInt(0, 0); v != 7 {
		t.Fatalf("int param %d", v)
	}
	if s, _ := r.GetString(0, 1); s != big {
		t.Fatalf("string param len %d", len(s))
	}
	if r.Values[0][2].Value() != nil {
		t.Fatal("null param")
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Execute(int64(1), "a", nil); err == nil {
		t.Fatal("closed statement executed")
	}
}

func TestLongDataAndReset(t *testing.T) {
	f := startFake(t)
	addr := startProxy(t, f.addr, 10)
	c, err := client.Connect(addr, "app", "app-pass", "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	st, err := c.Prepare("SELECT ?, ?, ?")
	if err != nil {
		t.Fatal(err)
	}
	id := []byte{byte(st.ID), byte(st.ID >> 8), byte(st.ID >> 16), byte(st.ID >> 24)}
	sendLong := func(chunk string) {
		c.ResetSequence()
		pkt := append(append([]byte{0, 0, 0, 0, mysql.COM_STMT_SEND_LONG_DATA}, id...), 1, 0)
		if err := c.WritePacket(append(pkt, chunk...)); err != nil {
			t.Fatal(err)
		}
	}
	sendLong("lo")
	sendLong("ng")
	r, err := st.Execute(int64(1), "inline", nil)
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := r.GetString(0, 1); s != "long" {
		t.Fatalf("long data param %q", s)
	}
	sendLong("dropped")
	c.ResetSequence()
	if err := c.WritePacket(append([]byte{0, 0, 0, 0, mysql.COM_STMT_RESET}, id...)); err != nil {
		t.Fatal(err)
	}
	if data, err := c.ReadPacket(); err != nil || data[0] != mysql.OK_HEADER {
		t.Fatalf("reset: %v %x", err, data)
	}
	r, err = st.Execute(int64(1), "inline", nil)
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := r.GetString(0, 1); s != "inline" {
		t.Fatalf("after reset %q", s)
	}
}

func TestMultiStatementsOptionRejected(t *testing.T) {
	f := startFake(t)
	addr := startProxy(t, f.addr, 10)
	c, err := client.Connect(addr, "app", "app-pass", "")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for _, tc := range []struct {
		opt  byte
		want byte
	}{{0, mysql.ERR_HEADER}, {1, mysql.EOF_HEADER}} {
		c.ResetSequence()
		if err := c.WritePacket([]byte{0, 0, 0, 0, mysql.COM_SET_OPTION, tc.opt, 0}); err != nil {
			t.Fatal(err)
		}
		data, err := c.ReadPacket()
		if err != nil || data[0] != tc.want {
			t.Fatalf("option %d: %v %x", tc.opt, err, data)
		}
	}
	if err := c.Ping(); err != nil {
		t.Fatal(err)
	}
}
