package wire

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"regexp"
	"runtime/debug"
	"sync"
	"time"

	"github.com/go-mysql-org/go-mysql/mysql"
	"github.com/go-mysql-org/go-mysql/packet"
	"github.com/go-mysql-org/go-mysql/server"
	"github.com/go-mysql-org/go-mysql/stmt"
	"github.com/pingcap/tidb/pkg/parser/charset"

	"github.com/AlexVanchov/hushsql/internal/authn"
	"github.com/AlexVanchov/hushsql/internal/backend"
	"github.com/AlexVanchov/hushsql/internal/metrics"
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

	lim        policy.Limits
	auth       *authState
	certs      *certStore // nil: no TLS
	requireTLS bool

	mu      sync.Mutex
	ln      net.Listener
	conns   map[net.Conn]*session
	perUser map[string]int
	preAuth map[string]int // connections per source that have not logged in
	unauth  int            // their total
	closed  bool
	wg      sync.WaitGroup
}

func New(pol *policy.Policy, pool *backend.Pool, newEngine EngineFactory) (*Server, error) {
	if newEngine == nil {
		newEngine = PassThrough
	}
	s := &Server{pol: pol, pool: pool, newEngine: newEngine, lim: pol.Limits.WithDefaults(),
		conns: map[net.Conn]*session{}, perUser: map[string]int{}, preAuth: map[string]int{}}
	var err error
	if s.auth, err = newAuthState(pol); err != nil {
		return nil, err
	}
	method := mysql.AUTH_NATIVE_PASSWORD
	var tlsConf *tls.Config
	var rsaKey *rsa.PrivateKey
	if pol.TLS.Enabled() {
		if s.certs, tlsConf, err = serverTLS(pol.TLS); err != nil {
			return nil, err
		}
		s.requireTLS = pol.TLS.Required()
		method = mysql.AUTH_CACHING_SHA2_PASSWORD
		rsaKey = unusedRSAKey()
	}
	ms := server.NewServerWithAuth(ServerVersion, mysql.DEFAULT_COLLATION_ID, method, rsaKey, tlsConf, &authProvider{srv: s})
	if err := ms.SetInitialStatus(mysql.SERVER_STATUS_AUTOCOMMIT); err != nil {
		return nil, err
	}
	// Checked against the declared length, before the payload is read. A
	// handshake needs little; open() raises it once the client is known.
	ms.MaxAllowedPacket = preAuthPacketBytes
	if n := s.lim.MaxPacketBytes; n > 0 && n < preAuthPacketBytes {
		ms.MaxAllowedPacket = n
	}
	// A cursor would keep a whole result per open statement.
	ms.SetCursorsEnabled(false)
	if err := ms.SetCapability(mysql.CLIENT_FOUND_ROWS); err != nil {
		return nil, err
	}
	s.mysql = ms
	return s, nil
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
		if policy.Over(len(s.conns)+1, s.lim.MaxConnections) {
			s.mu.Unlock()
			metrics.ConnectionsRejected.Inc("limit")
			metrics.LimitsHit.Inc("connections")
			refuse(nc, mysql.ER_CON_COUNT_ERROR, CodeLimit+": resource limit exceeded: "+limitText["connections"])
			continue
		}
		src := authn.SourceKey(nc.RemoteAddr())
		// Before the handshake: a locked-out source costs no hashing.
		if s.auth.limiter.Blocked(src) {
			s.mu.Unlock()
			metrics.ConnectionsRejected.Inc("lockout")
			refuse(nc, mysql.ER_HOST_IS_BLOCKED, blockedText)
			continue
		}
		// One address cannot hold every slot without logging in.
		if policy.Over(s.preAuth[src]+1, s.lim.MaxUnauthenticatedPerSource) {
			s.mu.Unlock()
			metrics.ConnectionsRejected.Inc("limit")
			metrics.LimitsHit.Inc("unauthenticated")
			refuse(nc, mysql.ER_CON_COUNT_ERROR, CodeLimit+": resource limit exceeded: "+limitText["unauthenticated"])
			continue
		}
		// Nor can several together: logged-in sessions keep the other slots.
		if policy.Over(s.unauth+1, s.lim.MaxUnauthenticated) {
			s.mu.Unlock()
			metrics.ConnectionsRejected.Inc("limit")
			metrics.LimitsHit.Inc("unauthenticated")
			refuse(nc, mysql.ER_CON_COUNT_ERROR, CodeLimit+": resource limit exceeded: "+limitText["unauthenticated_total"])
			continue
		}
		s.preAuth[src]++
		s.unauth++
		sess := &session{srv: s, stmts: map[*stmt.PreparedStmt]*Prepared{}, src: src,
			nc: &clientConn{Conn: nc, writeTimeout: time.Duration(s.lim.ClientWriteTimeout)}}
		s.conns[nc] = sess
		s.wg.Add(1)
		s.mu.Unlock()
		metrics.Connections.Inc()
		go s.handle(nc, sess)
	}
}

// Shutdown stops accepting and closes idle sessions at once. A session in
// the middle of a command finishes it and is then closed; when ctx ends,
// the rest are closed too (an open transaction is rolled back by MySQL).
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	if s.ln != nil {
		_ = s.ln.Close()
	}
	for _, sess := range s.conns {
		sess.drain()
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
	}
	s.mu.Lock()
	for nc, sess := range s.conns {
		_ = nc.Close()
		// A command stuck on the backend ends with its connection.
		sess.abort()
	}
	s.mu.Unlock()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
	return ctx.Err()
}

// Sessions is the number of open client connections.
func (s *Server) Sessions() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns)
}

func (s *Server) handle(nc net.Conn, sess *session) {
	// A packet refused from its header: its body may still be on the way.
	tooLarge := false
	defer func() {
		if r := recover(); r != nil {
			metrics.Panics.Inc()
			// The value of a panic can quote statement data: log its type only.
			slog.Error("session panic", "type", fmt.Sprintf("%T", r), "stack", string(debug.Stack()))
		}
		if tooLarge {
			sess.nc.linger()
		}
		_ = nc.Close()
		sess.release()
		s.loggedIn(sess)
		s.mu.Lock()
		delete(s.conns, nc)
		s.mu.Unlock()
		s.wg.Done()
	}()
	// One deadline for the whole handshake, TLS and login included.
	_ = nc.SetReadDeadline(time.Now().Add(time.Duration(s.lim.HandshakeTimeout)))
	c, err := s.mysql.NewCustomizedConn(sess.nc, &authHandler{sess: sess}, sess)
	if err != nil {
		var me *mysql.MyError
		tooLarge = errors.As(err, &me) && me.Code == mysql.ER_NET_PACKET_TOO_LARGE
		return
	}
	for !c.Closed() && !sess.broken {
		_ = nc.SetReadDeadline(time.Now().Add(time.Duration(s.lim.IdleTimeout)))
		if err := c.HandleCommand(); err != nil {
			tooLarge = errors.Is(err, packet.ErrPacketTooLarge)
			return
		}
		if !sess.leaveCommand() {
			return
		}
	}
}

type authHandler struct {
	sess *session
}

func (a *authHandler) GetCredential(username string) (server.Credential, bool, error) {
	return a.sess.srv.credential(username, a.sess.nc)
}

func (a *authHandler) OnAuthSuccess(c *server.Conn) error {
	return a.sess.open(c)
}

func (a *authHandler) OnAuthFailure(*server.Conn, error) {}

type session struct {
	srv    *Server
	src    string // limiter key of the client address
	authed bool   // no longer counted as unauthenticated
	nc     *clientConn
	conn   *server.Conn
	be     *backend.Conn
	eng    Engine
	db     string
	user   *policy.User // counted against the per-user limit while set
	stmts  map[*stmt.PreparedStmt]*Prepared
	broken bool

	stMu     sync.Mutex
	busy     bool
	draining bool
}

// open runs after a successful login, and again after COM_CHANGE_USER.
func (s *session) open(c *server.Conn) error {
	u := s.srv.pol.Users[c.GetUser()]
	if u == nil {
		return server.ErrAccessDenied
	}
	s.srv.loggedIn(s)
	c.MaxAllowedPacket = max(s.srv.lim.MaxPacketBytes, 0)
	if s.conn != nil {
		// COM_CHANGE_USER: nothing of the previous user's session survives.
		s.stmts = map[*stmt.PreparedStmt]*Prepared{}
		s.release()
		s.eng = nil
		s.db = ""
	}
	s.conn = c
	if !s.srv.enter(u.Name) {
		metrics.ConnectionsRejected.Inc("user_limit")
		return conCountErr("user_connections")
	}
	s.user = u
	if err := s.acquire(s.db); err != nil {
		return err
	}
	if err := s.setup(); err != nil {
		return err
	}
	eng, err := s.srv.newEngine(&Session{User: u.Name, Role: u.Role, ConnID: c.ConnectionID(), Backend: s.be})
	if err != nil {
		return err
	}
	s.eng = eng
	metrics.Sessions.Inc(u.Role)
	return nil
}

var collationName = regexp.MustCompile(`^[a-z0-9_]+$`)

func (s *session) setCollation(id uint16) error {
	col, err := charset.GetCollationByID(int(id))
	// The deny list relies on the parser reading the bytes as MySQL does.
	if err != nil || !sqlx.AllowedCharset(col.CharsetName) {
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

// closeBackend ends the backend connection and keeps the login.
func (s *session) closeBackend() {
	s.stMu.Lock()
	be := s.be
	s.be = nil
	s.stMu.Unlock()
	if be != nil {
		be.Release()
	}
}

func (s *session) release() {
	s.closeBackend()
	if s.user != nil {
		s.srv.leave(s.user.Name)
		s.user = nil
	}
}

// abort closes the backend connection under a running command.
func (s *session) abort() {
	s.stMu.Lock()
	defer s.stMu.Unlock()
	if s.be != nil {
		s.be.Abort()
	}
}

// backendErr relays MySQL errors unchanged; anything else means the backend
// connection is unusable, so the session is ended.
func (s *session) backendErr(err error) error {
	var me *mysql.MyError
	if errors.As(err, &me) {
		if backend.IsTimeout(err) {
			metrics.LimitsHit.Inc("statement_timeout")
		}
		return me
	}
	s.broken = true
	if s.be != nil {
		switch s.be.Limit() {
		case backend.LimitTimeout:
			// Before the socket closes: MySQL may let a statement finish
			// and commit when it only sees its client gone.
			if !s.srv.pool.Kill(s.be.GetConnectionID()) {
				slog.Warn("statement over its deadline could not be killed on the backend", "user", s.userName())
			}
			return limitErr("statement_timeout")
		case backend.LimitBytes:
			return limitErr("result_bytes")
		}
	}
	metrics.BackendErrors.Inc()
	return mysql.NewError(mysql.ER_UNKNOWN_ERROR, "hushsql: backend connection lost")
}

func (s *session) userName() string {
	if s.user == nil {
		return ""
	}
	return s.user.Name
}

// begin starts a client command; it fails once the server is shutting down.
func (s *session) begin() error {
	if !s.enterCommand() {
		return errDraining
	}
	if s.conn != nil {
		s.conn.UnsetStatus(responseStatus)
		s.conn.SetWarnings(0)
	}
	s.arm()
	return nil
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
		err = s.backendErr(err)
		metrics.Statements.Inc(outcome(err))
		return nil, err
	}
	metrics.Statements.Inc("ok")
	s.sync(r)
	return r, nil
}

var errAdminDB = mysql.NewError(mysql.ER_UNKNOWN_ERROR, sqlx.CodeAdmin+": administrative statement or system schema not permitted")

func (s *session) UseDB(db string) error {
	// Covers the handshake database and COM_INIT_DB, which are never parsed.
	if sqlx.ReservedDatabase(db) {
		return errAdminDB
	}
	if s.be == nil {
		s.db = db
		return nil
	}
	if err := s.begin(); err != nil {
		return err
	}
	r, err := s.be.UseDBWithResult(db)
	_, err = s.result(r, err)
	if d, ok := s.eng.(interface{ DBChanged() }); ok && err == nil {
		d.DBChanged()
	}
	return err
}

func (s *session) HandleQuery(q string) (*mysql.Result, error) {
	if err := s.begin(); err != nil {
		return nil, err
	}
	// After the read: the packet limit is the one that applies before it.
	if policy.Over(len(q), s.srv.lim.MaxQueryBytes) {
		return s.result(nil, limitErr("query_bytes"))
	}
	r, err := s.eng.Query(q)
	return s.modeAfter(sqlx.SetsSQLMode(q), r, err)
}

func (s *session) HandleFieldList(table, wildcard string) ([]*mysql.Field, error) {
	if err := s.begin(); err != nil {
		return nil, err
	}
	if !sqlx.FieldListAllowed(table) {
		return nil, errAdminDB
	}
	fs, err := s.eng.FieldList(table, wildcard)
	if err != nil {
		return nil, s.backendErr(err)
	}
	return fs, nil
}

func (s *session) HandleStmtPrepare(q string) (int, int, any, error) {
	if err := s.begin(); err != nil {
		return 0, 0, nil, err
	}
	if policy.Over(len(q), s.srv.lim.MaxQueryBytes) {
		_, err := s.result(nil, limitErr("query_bytes"))
		return 0, 0, nil, err
	}
	if policy.Over(len(s.stmts)+1, s.srv.lim.MaxPreparedStatements) {
		_, err := s.result(nil, limitErr("prepared_statements"))
		return 0, 0, nil, err
	}
	p, err := s.eng.Prepare(q)
	if err != nil {
		_, err = s.result(nil, err)
		return 0, 0, nil, err
	}
	ps := &stmt.PreparedStmt{
		Params:          p.Params,
		Columns:         p.Columns,
		RawParamFields:  p.ParamFields,
		RawColumnFields: p.ColumnFields,
	}
	p.Mode = sqlx.SetsSQLMode(q)
	s.stmts[ps] = p
	return p.Params, p.Columns, ps, nil
}

func (s *session) HandleStmtExecute(ctx any, _ string, args []any) (*mysql.Result, error) {
	if err := s.begin(); err != nil {
		return nil, err
	}
	ps, _ := ctx.(*stmt.PreparedStmt)
	p := s.stmts[ps]
	if p == nil {
		return nil, mysql.NewDefaultError(mysql.ER_UNKNOWN_STMT_HANDLER, 1, "?", "stmt_execute")
	}
	r, err := s.eng.Execute(p, args)
	return s.modeAfter(p.Mode, r, err)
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
	if cmd == mysql.COM_RESET_CONNECTION {
		if err := s.begin(); err != nil {
			return err
		}
		return s.reset()
	}
	// COM_STATISTICS, COM_DEBUG, COM_PROCESS_INFO, COM_PROCESS_KILL and the
	// rest fall through to "unknown command": none reaches the backend.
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
