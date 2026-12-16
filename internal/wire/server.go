package wire

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"regexp"
	"runtime/debug"
	"sync"

	"github.com/go-mysql-org/go-mysql/mysql"
	"github.com/go-mysql-org/go-mysql/server"
	"github.com/go-mysql-org/go-mysql/stmt"
	"github.com/pingcap/tidb/pkg/parser/charset"

	"github.com/AlexVanchov/hushsql/internal/backend"
	"github.com/AlexVanchov/hushsql/internal/policy"
	"github.com/AlexVanchov/hushsql/internal/sqlx"
)

const ServerVersion = "8.4.0-hushsql"

// Session-level status flags mirrored from the backend; the rest describe a
// single response.
const (
	sessionStatus = mysql.SERVER_STATUS_IN_TRANS | mysql.SERVER_STATUS_AUTOCOMMIT |
		mysql.SERVER_STATUS_IN_TRANS_READONLY | mysql.SERVER_STATUS_NO_BACKSLASH_ESCAPED
	foreignStatus = mysql.SERVER_MORE_RESULTS_EXISTS | mysql.SERVER_STATUS_CURSOR_EXISTS |
		mysql.SERVER_STATUS_LAST_ROW_SEND | mysql.SERVER_SESSION_STATE_CHANGED | mysql.SERVER_PS_OUT_PARAMS
	responseStatus = ^uint16(sessionStatus | foreignStatus)
)

type Server struct {
	pol       *policy.Policy
	pool      *backend.Pool
	newEngine EngineFactory
	mysql     *server.Server

	mu     sync.Mutex
	ln     net.Listener
	conns  map[net.Conn]struct{}
	closed bool
	wg     sync.WaitGroup
}

func New(pol *policy.Policy, pool *backend.Pool, newEngine EngineFactory) (*Server, error) {
	if newEngine == nil {
		newEngine = PassThrough
	}
	ms := server.NewServer(ServerVersion, mysql.DEFAULT_COLLATION_ID, mysql.AUTH_NATIVE_PASSWORD, nil, nil)
	if err := ms.SetInitialStatus(mysql.SERVER_STATUS_AUTOCOMMIT); err != nil {
		return nil, err
	}
	return &Server{pol: pol, pool: pool, newEngine: newEngine, mysql: ms, conns: map[net.Conn]struct{}{}}, nil
}

func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = ln.Close()
		return net.ErrClosed
	}
	s.ln = ln
	s.mu.Unlock()
	for {
		nc, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = nc.Close()
			return nil
		}
		s.conns[nc] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go s.handle(nc)
	}
}

// Shutdown stops accepting, closes every client connection (which releases
// its backend connection) and waits for the sessions to end.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	if s.ln != nil {
		_ = s.ln.Close()
	}
	for nc := range s.conns {
		_ = nc.Close()
	}
	s.mu.Unlock()
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) handle(nc net.Conn) {
	sess := &session{srv: s, stmts: map[*stmt.PreparedStmt]*Prepared{}}
	defer func() {
		if r := recover(); r != nil {
			log.Printf("wire: session panic: %v\n%s", r, debug.Stack())
		}
		_ = nc.Close()
		sess.release()
		s.mu.Lock()
		delete(s.conns, nc)
		s.mu.Unlock()
		s.wg.Done()
	}()
	c, err := s.mysql.NewCustomizedConn(nc, &authHandler{sess: sess}, sess)
	if err != nil {
		return
	}
	for !c.Closed() && !sess.broken {
		if err := c.HandleCommand(); err != nil {
			return
		}
	}
}

type authHandler struct {
	sess *session
}

func (a *authHandler) GetCredential(username string) (server.Credential, bool, error) {
	u, ok := a.sess.srv.pol.Users[username]
	if !ok {
		return server.Credential{}, false, nil
	}
	return server.Credential{Passwords: []string{u.Password}, AuthPluginName: mysql.AUTH_NATIVE_PASSWORD}, true, nil
}

func (a *authHandler) OnAuthSuccess(c *server.Conn) error {
	return a.sess.open(c)
}

func (a *authHandler) OnAuthFailure(*server.Conn, error) {}

type session struct {
	srv    *Server
	conn   *server.Conn
	be     *backend.Conn
	eng    Engine
	db     string
	stmts  map[*stmt.PreparedStmt]*Prepared
	broken bool
}

func (s *session) open(c *server.Conn) error {
	s.conn = c
	u := s.srv.pol.Users[c.GetUser()]
	if u == nil {
		return server.ErrAccessDenied
	}
	be, err := s.srv.pool.Acquire(s.db)
	if err != nil {
		if errors.Is(err, backend.ErrPoolExhausted) {
			return mysql.NewDefaultError(mysql.ER_CON_COUNT_ERROR)
		}
		var me *mysql.MyError
		if errors.As(err, &me) {
			return me
		}
		return mysql.NewError(mysql.ER_UNKNOWN_ERROR, "hushsql: backend unavailable")
	}
	s.be = be
	if err := s.setCollation(c.CollationID()); err != nil {
		return err
	}
	eng, err := s.srv.newEngine(&Session{User: u.Name, Role: u.Role, ConnID: c.ConnectionID(), Backend: be})
	if err != nil {
		return err
	}
	s.eng = eng
	return nil
}

var collationName = regexp.MustCompile(`^[a-z0-9_]+$`)

func (s *session) setCollation(id uint16) error {
	col, err := charset.GetCollationByID(int(id))
	if len(s.srv.pol.Tables) > 0 && (err != nil || !sqlx.AllowedCharset(col.CharsetName)) {
		return mysql.NewError(mysql.ER_UNKNOWN_ERROR, "HSH004: character set not allowed")
	}
	if err != nil || !collationName.MatchString(col.Name) || !collationName.MatchString(col.CharsetName) {
		return nil
	}
	r, err := s.be.Execute(fmt.Sprintf("SET NAMES %s COLLATE %s", col.CharsetName, col.Name))
	if err != nil {
		return s.backendErr(err)
	}
	s.sync(r)
	return nil
}

func (s *session) release() {
	if s.be != nil {
		s.be.Release()
		s.be = nil
	}
}

// backendErr relays MySQL errors unchanged; anything else means the backend
// connection is unusable, so the session is ended.
func (s *session) backendErr(err error) error {
	var me *mysql.MyError
	if errors.As(err, &me) {
		return me
	}
	s.broken = true
	return mysql.NewError(mysql.ER_UNKNOWN_ERROR, "hushsql: backend connection lost")
}

func (s *session) begin() {
	if s.conn != nil {
		s.conn.UnsetStatus(responseStatus)
		s.conn.SetWarnings(0)
	}
}

func (s *session) sync(r *mysql.Result) {
	if r == nil || s.conn == nil {
		return
	}
	r.Status &^= foreignStatus
	s.conn.UnsetStatus(sessionStatus | responseStatus)
	s.conn.SetStatus(r.Status)
	r.Warnings = resultWarnings(r)
	s.conn.SetWarnings(r.Warnings)
}

// resultWarnings recovers the warning count of a result set: the client
// library does not read it from an OK-style (CLIENT_DEPRECATE_EOF) terminator,
// which is the last packet in RawPkg.
func resultWarnings(r *mysql.Result) uint16 {
	if r.Warnings != 0 || r.Resultset == nil || len(r.Fields) == 0 {
		return r.Warnings
	}
	n := 0
	for _, f := range r.Fields {
		n += len(f.Data)
	}
	for _, row := range r.RowDatas {
		n += len(row)
	}
	if n > len(r.RawPkg) {
		return 0
	}
	t := r.RawPkg[n:]
	if len(t) < 7 || t[0] != mysql.EOF_HEADER {
		return 0
	}
	_, _, a := mysql.LengthEncodedInt(t[1:])
	_, _, b := mysql.LengthEncodedInt(t[1+a:])
	p := 1 + a + b
	if len(t) < p+4 {
		return 0
	}
	return binary.LittleEndian.Uint16(t[p+2:])
}

func (s *session) result(r *mysql.Result, err error) (*mysql.Result, error) {
	if err != nil {
		return nil, s.backendErr(err)
	}
	s.sync(r)
	return r, nil
}

func (s *session) UseDB(db string) error {
	if s.be == nil {
		s.db = db
		return nil
	}
	s.begin()
	r, err := s.be.UseDBWithResult(db)
	_, err = s.result(r, err)
	if d, ok := s.eng.(interface{ DBChanged() }); ok && err == nil {
		d.DBChanged()
	}
	return err
}

func (s *session) HandleQuery(q string) (*mysql.Result, error) {
	s.begin()
	return s.result(s.eng.Query(q))
}

func (s *session) HandleFieldList(table, wildcard string) ([]*mysql.Field, error) {
	s.begin()
	fs, err := s.eng.FieldList(table, wildcard)
	if err != nil {
		return nil, s.backendErr(err)
	}
	return fs, nil
}

func (s *session) HandleStmtPrepare(q string) (int, int, any, error) {
	s.begin()
	p, err := s.eng.Prepare(q)
	if err != nil {
		return 0, 0, nil, s.backendErr(err)
	}
	ps := &stmt.PreparedStmt{
		Params:          p.Params,
		Columns:         p.Columns,
		RawParamFields:  p.ParamFields,
		RawColumnFields: p.ColumnFields,
	}
	s.stmts[ps] = p
	return p.Params, p.Columns, ps, nil
}

func (s *session) HandleStmtExecute(ctx any, _ string, args []any) (*mysql.Result, error) {
	s.begin()
	ps, _ := ctx.(*stmt.PreparedStmt)
	p := s.stmts[ps]
	if p == nil {
		return nil, mysql.NewDefaultError(mysql.ER_UNKNOWN_STMT_HANDLER, 1, "?", "stmt_execute")
	}
	return s.result(s.eng.Execute(p, args))
}

func (s *session) HandleStmtClose(ctx any) error {
	ps, _ := ctx.(*stmt.PreparedStmt)
	p := s.stmts[ps]
	if p == nil {
		return nil
	}
	delete(s.stmts, ps)
	if err := s.eng.CloseStmt(p); err != nil {
		_ = s.backendErr(err)
	}
	return nil
}

func (s *session) HandleOtherCommand(cmd byte, data []byte) error {
	if cmd == mysql.COM_SET_OPTION && len(data) >= 2 {
		switch binary.LittleEndian.Uint16(data) {
		case 1:
			return nil
		case 0:
			return mysql.NewDefaultError(mysql.ER_NOT_SUPPORTED_YET, "multi-statements")
		}
	}
	return mysql.NewDefaultError(mysql.ER_UNKNOWN_COM_ERROR)
}
