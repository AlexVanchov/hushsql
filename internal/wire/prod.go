package wire

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/AlexVanchov/hushsql/internal/fsafe"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/go-mysql-org/go-mysql/mysql"
	"github.com/go-mysql-org/go-mysql/server"
	"github.com/go-mysql-org/go-mysql/stmt"

	"github.com/AlexVanchov/hushsql/internal/authn"
	"github.com/AlexVanchov/hushsql/internal/backend"
	"github.com/AlexVanchov/hushsql/internal/metrics"
	"github.com/AlexVanchov/hushsql/internal/policy"
	"github.com/AlexVanchov/hushsql/internal/sqlx"
)

// CodeLimit rejects what exceeds a resource limit of the policy.
const CodeLimit = "HSH008"

const (
	erSecureTransportRequired = 3159
	// maxPasswordBytes bounds what a login may make the server hash.
	maxPasswordBytes = 1024
	// authParallel bounds concurrent password hashing (19 MiB each).
	authParallel = 4
	// preAuthPacketBytes is the packet limit until a client has logged in.
	preAuthPacketBytes = 64 << 10

	blockedText = "hushsql: too many failed logins from this address, try again later"
)

// deadlineSlack lets MySQL's own max_execution_time error arrive first.
var deadlineSlack = 5 * time.Second

// authSlotWait is how long a login waits for a free hashing slot.
var authSlotWait = 5 * time.Second

var errInsecureTransport = mysql.NewError(erSecureTransportRequired,
	"Connections using insecure transport are prohibited: this server requires TLS")

func limitErr(what string) error {
	metrics.LimitsHit.Inc(what)
	return mysql.NewError(mysql.ER_UNKNOWN_ERROR, CodeLimit+": resource limit exceeded: "+limitText[what])
}

var limitText = map[string]string{
	"connections":           "too many connections",
	"user_connections":      "too many connections for this user",
	"unauthenticated":       "too many connections from this address that have not logged in",
	"unauthenticated_total": "too many connections that have not logged in",
	"logins":                "too many logins in progress",
	"query_bytes":           "statement too long",
	"prepared_statements":   "too many prepared statements in this session",
	"parameters":            "too many parameters",
	"in_list":               "too many values compared with a sensitive column",
	"result_rows":           "result has too many rows",
	"result_bytes":          "result too large",
	"mail_json_bytes":       "SEND_MAIL variables too large",
	"statement_timeout":     "statement timeout",
}

// certStore holds the listener certificate; Reload swaps it for new
// handshakes while established sessions go on.
type certStore struct {
	cert, key string
	cur       atomic.Pointer[tls.Certificate]
}

func (c *certStore) Reload() error {
	// Read here, not by the library: the permission check and the read
	// use one handle, also on a reload.
	certPEM, err := fsafe.ReadPrivate(c.cert)
	if err != nil {
		return fmt.Errorf("tls: cert: %w", err)
	}
	keyPEM, err := fsafe.ReadPrivate(c.key)
	if err != nil {
		return fmt.Errorf("tls: key: %w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		// The library's error can name PEM details but never key bytes.
		return fmt.Errorf("tls: certificate or key not usable: %w", err)
	}
	c.cur.Store(&pair)
	return nil
}

func tlsVersion(v string) uint16 {
	if v == "1.3" {
		return tls.VersionTLS13
	}
	return tls.VersionTLS12
}

// serverTLS builds the listener configuration from the policy.
func serverTLS(t policy.TLS) (*certStore, *tls.Config, error) {
	store := &certStore{cert: t.Cert, key: t.Key}
	if err := store.Reload(); err != nil {
		return nil, nil, err
	}
	cfg := &tls.Config{
		MinVersion: tlsVersion(t.MinVersion),
		// Not Certificates: that list would win over a reloaded certificate
		// for clients that send no server name.
		GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
			return store.cur.Load(), nil
		},
		GetConfigForClient: func(chi *tls.ClientHelloInfo) (*tls.Config, error) {
			if cc, ok := chi.Conn.(*clientConn); ok {
				cc.tls.Store(true)
			}
			return nil, nil
		},
	}
	if t.ClientCA != "" {
		pem, err := fsafe.ReadPrivate(t.ClientCA)
		if err != nil {
			return nil, nil, fmt.Errorf("tls: client_ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, nil, errors.New("tls: client_ca holds no certificate")
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return store, cfg, nil
}

// The library wants an RSA key before it advertises caching_sha2_password.
// It is never used: passwords are only accepted over TLS.
var unusedRSAKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic("wire: rsa key generation failed")
	}
	return k
})

// clientConn is the client socket: it records whether a TLS handshake was
// started on it and bounds every write.
type clientConn struct {
	net.Conn
	tls          atomic.Bool
	writeTimeout time.Duration
}

// Close ends the write side only: a full close with unread input resets the answer away.
func (c *clientConn) Close() error {
	if hc, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return hc.CloseWrite()
	}
	return c.Conn.Close()
}

// Bounds for reading off the rest of a refused packet before the close.
const (
	lingerBytes = 64 << 20
	lingerTime  = 5 * time.Second
)

// linger discards what the client is still sending, within the bounds.
func (c *clientConn) linger() {
	_ = c.Conn.SetReadDeadline(time.Now().Add(lingerTime))
	_, _ = io.CopyN(io.Discard, c.Conn, lingerBytes)
}

func (c *clientConn) Write(b []byte) (int, error) {
	if c.writeTimeout > 0 {
		_ = c.Conn.SetWriteDeadline(time.Now().Add(c.writeTimeout))
	}
	return c.Conn.Write(b)
}

// authState is the server's login state.
type authState struct {
	verifiers map[string]*authn.Verifier
	decoy     *authn.Verifier
	// nativeDecoy is the password no client knows, offered for accounts
	// that cannot log in over this transport.
	nativeDecoy string
	limiter     *authn.Limiter
	sem         chan struct{}
	cacheKey    []byte
	cache       sync.Map // user -> HMAC of the last accepted password
}

func newAuthState(pol *policy.Policy) (*authState, error) {
	a := &authState{
		verifiers: map[string]*authn.Verifier{},
		decoy:     authn.Decoy(),
		sem:       make(chan struct{}, authParallel),
		cacheKey:  make([]byte, 32),
		limiter: authn.NewLimiter(pol.Auth.MaxFailures, time.Duration(pol.Auth.FailureWindow),
			time.Duration(pol.Auth.Lockout), nil),
	}
	decoy := make([]byte, 32)
	if _, err := rand.Read(a.cacheKey); err != nil {
		return nil, err
	}
	if _, err := rand.Read(decoy); err != nil {
		return nil, err
	}
	a.nativeDecoy = hex.EncodeToString(decoy)
	custom := false
	for name, u := range pol.Users {
		if u.PasswordHash == "" {
			continue
		}
		v, err := authn.Parse(u.PasswordHash)
		if err != nil {
			return nil, fmt.Errorf("user %q: password_hash: %w", name, err)
		}
		a.verifiers[name] = v
		// LoadStrict makes all verifiers agree; otherwise the costliest.
		m, t, _ := v.Params()
		if dm, dt, _ := a.decoy.Params(); !custom || uint64(m)*uint64(t) > uint64(dm)*uint64(dt) {
			a.decoy, custom = authn.DecoyLike(v), true
		}
	}
	return a, nil
}

// errBusy: every hashing slot stayed taken; nothing was learned about the password.
var errBusy = errors.New("wire: no free hashing slot")

// verify checks a cleartext password received over TLS. An unknown user
// costs the same hash as a wrong password.
func (s *Server) verify(user string, password []byte) bool {
	ok, _ := s.verifySlot(user, password)
	return ok
}

func (s *Server) verifySlot(user string, password []byte) (bool, error) {
	a := s.auth
	u := s.pol.Users[user]
	m := hmac.New(sha256.New, a.cacheKey)
	m.Write([]byte(user))
	m.Write([]byte{0})
	m.Write(password)
	tag := m.Sum(nil)
	if u != nil {
		// A password that already passed the slow hash is recognised by
		// its keyed tag, so reconnecting clients do not pay for it again.
		if v, ok := a.cache.Load(user); ok && subtle.ConstantTimeCompare(v.([]byte), tag) == 1 {
			return true, nil
		}
	}
	select {
	case a.sem <- struct{}{}:
		defer func() { <-a.sem }()
	case <-time.After(authSlotWait):
		return false, errBusy
	}
	ok := false
	switch {
	case u == nil || len(password) == 0:
		a.decoy.Verify(password)
	case u.PasswordHash != "":
		ok = a.verifiers[user].Verify(password)
	default:
		want := sha256.Sum256([]byte(u.Password))
		got := sha256.Sum256(password)
		ok = subtle.ConstantTimeCompare(want[:], got[:]) == 1
		if !ok {
			// A wrong password costs the same for every kind of user.
			a.decoy.Verify(password)
		}
	}
	if ok {
		a.cache.Store(user, tag)
	}
	return ok, nil
}

// loggedIn ends a connection's time as an unauthenticated one; it also runs
// when the connection closes without a login.
func (s *Server) loggedIn(sess *session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess.authed {
		return
	}
	sess.authed = true
	s.unauth--
	if s.preAuth[sess.src]--; s.preAuth[sess.src] <= 0 {
		delete(s.preAuth, sess.src)
	}
}

// authFailed counts and logs a refused login: user name and source only.
func (s *Server) authFailed(user string, src net.Addr) {
	metrics.AuthFailures.Inc()
	if len(user) > 64 {
		user = user[:64]
	}
	key := authn.SourceKey(src)
	slog.Warn("login failed", "user", user, "source", key)
	if s.auth.limiter.Fail(key) {
		metrics.AuthLockouts.Inc()
		slog.Warn("source locked out after failed logins", "source", key,
			"lockout", time.Duration(s.pol.Auth.Lockout).String())
	}
}

func overTLS(c *server.Conn) bool {
	tc, ok := c.Conn.Conn.(*tls.Conn)
	return ok && tc.ConnectionState().HandshakeComplete
}

// authProvider verifies logins. Over TLS it asks for the password itself
// (caching_sha2_password full authentication) and checks it against the
// stored verifier; the default provider would need the plaintext password.
type authProvider struct {
	server.DefaultAuthenticationProvider
	srv *Server
}

func (p *authProvider) Validate(name string) bool {
	return name == mysql.AUTH_NATIVE_PASSWORD || name == mysql.AUTH_CACHING_SHA2_PASSWORD
}

func (p *authProvider) Authenticate(c *server.Conn, plugin string, data []byte) error {
	s := p.srv
	// Also here: the connection may be older than the lockout, and
	// COM_CHANGE_USER never passes the check at accept.
	if s.auth.limiter.Blocked(authn.SourceKey(c.RemoteAddr())) {
		metrics.ConnectionsRejected.Inc("lockout")
		return mysql.NewError(mysql.ER_HOST_IS_BLOCKED, blockedText)
	}
	switch plugin {
	case mysql.AUTH_NATIVE_PASSWORD:
		// Only reachable in plaintext, for accounts with a policy password.
		if overTLS(c) || s.requireTLS {
			return server.ErrAccessDenied
		}
		if err := p.DefaultAuthenticationProvider.Authenticate(c, plugin, data); err != nil {
			if errors.Is(err, server.ErrAccessDenied) {
				s.authFailed(c.GetUser(), c.RemoteAddr())
			}
			return err
		}
		return nil
	case mysql.AUTH_CACHING_SHA2_PASSWORD:
		if !overTLS(c) {
			return errInsecureTransport
		}
		var password []byte
		if len(data) > 1 || (len(data) == 1 && data[0] != 0) {
			// 0x01 0x04: perform full authentication.
			if err := c.WritePacket([]byte{0, 0, 0, 0, mysql.MORE_DATE_HEADER, mysql.CACHE_SHA2_FULL_AUTH}); err != nil {
				return err
			}
			pkt, err := c.ReadPacket()
			if err != nil {
				return err
			}
			if n := len(pkt); n > 0 && pkt[n-1] == 0 {
				pkt = pkt[:n-1]
			}
			password = pkt
		}
		ok := false
		if len(password) <= maxPasswordBytes {
			var err error
			if ok, err = s.verifySlot(c.GetUser(), password); err != nil {
				// Not a wrong password: the address is not charged for it.
				return conCountErr("logins")
			}
		}
		if !ok {
			s.authFailed(c.GetUser(), c.RemoteAddr())
			if len(password) == 0 {
				return server.ErrAccessDeniedNoPassword
			}
			return server.ErrAccessDenied
		}
		return nil
	}
	return server.ErrAccessDenied
}

// credential is what the library is told about a user. It never learns
// whether the user exists: an unknown one gets the same exchange.
func (s *Server) credential(user string, cc *clientConn) (server.Credential, bool, error) {
	if cc != nil && cc.tls.Load() {
		return server.Credential{Passwords: []string{s.auth.nativeDecoy}, AuthPluginName: mysql.AUTH_CACHING_SHA2_PASSWORD}, true, nil
	}
	if s.requireTLS {
		// Before any challenge or comparison: nothing a client sent in
		// plaintext is evaluated.
		return server.Credential{}, false, errInsecureTransport
	}
	pw := s.auth.nativeDecoy
	if u := s.pol.Users[user]; u != nil && u.Password != "" {
		pw = u.Password
	}
	return server.Credential{Passwords: []string{pw}, AuthPluginName: mysql.AUTH_NATIVE_PASSWORD}, true, nil
}

// refuse answers a connection that gets no handshake with one error
// packet, as MySQL does for "too many connections".
func refuse(nc net.Conn, code uint16, msg string) {
	go func() {
		defer nc.Close()
		_ = nc.SetDeadline(time.Now().Add(2 * time.Second))
		n := 3 + len(msg)
		pkt := append([]byte{byte(n), byte(n >> 8), byte(n >> 16), 0, mysql.ERR_HEADER, byte(code), byte(code >> 8)}, msg...)
		_, _ = nc.Write(pkt)
	}()
}

// enter counts a session of user against the per-user limit.
func (s *Server) enter(user string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if policy.Over(s.perUser[user]+1, s.lim.MaxUserConnections) {
		return false
	}
	s.perUser[user]++
	return true
}

func (s *Server) leave(user string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.perUser[user]--; s.perUser[user] <= 0 {
		delete(s.perUser, user)
	}
}

// ReloadTLS re-reads the certificate and key files (SIGHUP).
func (s *Server) ReloadTLS() error {
	if s.certs == nil {
		return nil
	}
	return s.certs.Reload()
}

// TLSEnabled reports whether the listener offers TLS.
func (s *Server) TLSEnabled() bool { return s.certs != nil }

// arm starts the proxy-side clock and byte budget of one client command.
func (s *session) arm() {
	if s.be == nil {
		return
	}
	lim := s.srv.lim
	var deadline time.Time
	if lim.StatementTimeout > 0 {
		deadline = time.Now().Add(time.Duration(lim.StatementTimeout) + deadlineSlack)
	}
	s.be.Arm(deadline, int64(lim.MaxResultBytes))
}

// setup prepares a fresh backend connection for this session.
func (s *session) setup() error {
	s.arm()
	if err := s.setCollation(s.conn.CollationID()); err != nil {
		return err
	}
	if err := s.checkMode(); err != nil {
		return err
	}
	if t := time.Duration(s.srv.lim.StatementTimeout); t > 0 {
		// MySQL interrupts a SELECT itself; the proxy deadline covers the rest.
		if _, err := s.be.Execute(fmt.Sprintf("SET SESSION max_execution_time=%d", t.Milliseconds())); err != nil {
			return s.backendErr(err)
		}
	}
	return nil
}

var errBackendMode = mysql.NewError(mysql.ER_UNKNOWN_ERROR, "HSH004: the backend's sql_mode is not supported")

// A session that starts in a sql_mode the parser does not share would be read differently.
func (s *session) checkMode() error {
	r, err := s.be.Execute("SELECT @@SESSION.sql_mode")
	if err != nil {
		return s.backendErr(err)
	}
	if r.Resultset == nil || len(r.Values) != 1 {
		return errBackendMode
	}
	mode, err := r.GetString(0, 0)
	if err != nil || !sqlx.AllowedSQLMode(mode) {
		backendModeOnce.Do(func() {
			slog.Error("the backend's sql_mode holds a flag the server does not support; no session can open",
				"supported", "strict and date flags only; not ANSI, ANSI_QUOTES, NO_BACKSLASH_ESCAPES, PIPES_AS_CONCAT, HIGH_NOT_PRECEDENCE, IGNORE_SPACE, REAL_AS_FLOAT")
		})
		return errBackendMode
	}
	return nil
}

var backendModeOnce sync.Once

// modeAfter: DEFAULT takes the backend's global mode as it is now, so a SET of sql_mode is followed by a new read (D200).
func (s *session) modeAfter(set bool, r *mysql.Result, err error) (*mysql.Result, error) {
	r, err = s.result(r, err)
	if !set || s.broken || s.be == nil {
		return r, err
	}
	if merr := s.checkMode(); merr != nil {
		// The session may be in a mode the parser does not share: it ends here.
		s.broken = true
		return nil, merr
	}
	return r, err
}

// acquire opens the session's backend connection with the client's flags.
func (s *session) acquire(db string) error {
	var caps uint32 = mysql.CLIENT_SESSION_TRACK
	if s.conn.HasCapability(mysql.CLIENT_FOUND_ROWS) {
		caps |= mysql.CLIENT_FOUND_ROWS
	}
	be, err := s.srv.pool.AcquireWith(db, caps)
	if err != nil {
		if errors.Is(err, backend.ErrPoolExhausted) {
			metrics.ConnectionsRejected.Inc("limit")
			return conCountErr("connections")
		}
		var me *mysql.MyError
		if errors.As(err, &me) {
			switch me.Code {
			case mysql.ER_BAD_DB_ERROR, mysql.ER_DBACCESS_DENIED_ERROR:
				// About the database the client named.
				return me
			case mysql.ER_CON_COUNT_ERROR:
				metrics.ConnectionsRejected.Inc("backend_full")
				return mysql.NewError(mysql.ER_CON_COUNT_ERROR, "hushsql: the backend has no free connections")
			}
		}
		// Other connect errors can name the backend account or host.
		metrics.BackendErrors.Inc()
		return mysql.NewError(mysql.ER_UNKNOWN_ERROR, "hushsql: backend unavailable")
	}
	s.stMu.Lock()
	s.be = be
	s.stMu.Unlock()
	return nil
}

// conCountErr is HSH008 under MySQL's own "too many connections" number,
// which connection pools recognise.
func conCountErr(what string) error {
	metrics.LimitsHit.Inc(what)
	return mysql.NewError(mysql.ER_CON_COUNT_ERROR, CodeLimit+": resource limit exceeded: "+limitText[what])
}

// reset implements COM_RESET_CONNECTION with a new backend connection:
// transaction, locks, variables, temporary tables and prepared statements
// of the old one are gone with it, and so is the subject token. Any failure
// ends the session.
func (s *session) reset() error {
	fail := func() error {
		s.broken = true
		return mysql.NewError(mysql.ER_UNKNOWN_ERROR, "hushsql: connection reset failed")
	}
	if s.be == nil {
		return fail()
	}
	s.arm()
	r, err := s.be.Execute("SELECT DATABASE()")
	if err != nil || r.Resultset == nil || len(r.Values) != 1 {
		return fail()
	}
	db := ""
	if null, _ := r.IsNull(0, 0); !null {
		if db, err = r.GetString(0, 0); err != nil {
			return fail()
		}
	}
	_ = s.conn.ResetStmts()
	s.stmts = map[*stmt.PreparedStmt]*Prepared{}
	user := s.user
	s.closeBackend()
	s.eng = nil
	if user == nil || s.acquire(db) != nil {
		return fail()
	}
	if s.setup() != nil {
		return fail()
	}
	eng, err := s.srv.newEngine(&Session{User: user.Name, Role: user.Role, ConnID: s.conn.ConnectionID(), Backend: s.be})
	if err != nil {
		return fail()
	}
	s.eng = eng
	return nil
}

// HandleChangeUser runs after the library has authenticated the new user
// and open() has replaced the backend connection and engine.
func (s *session) HandleChangeUser(_ string, db string) error {
	if db == "" {
		return nil
	}
	return s.UseDB(db)
}

// enterCommand marks the session busy; a draining session takes no more.
func (s *session) enterCommand() bool {
	s.stMu.Lock()
	defer s.stMu.Unlock()
	if s.draining {
		return false
	}
	s.busy = true
	return true
}

// leaveCommand reports whether the session may read another command.
func (s *session) leaveCommand() bool {
	s.stMu.Lock()
	defer s.stMu.Unlock()
	s.busy = false
	return !s.draining
}

// drain closes an idle session at once and lets a busy one finish its command.
func (s *session) drain() {
	s.stMu.Lock()
	defer s.stMu.Unlock()
	s.draining = true
	if !s.busy {
		// The half close of clientConn would not end the read.
		_ = s.nc.Conn.Close()
	}
}

var errDraining = mysql.NewError(mysql.ER_SERVER_SHUTDOWN, "hushsql: server shutdown in progress")

// outcome is the metrics label of a finished statement.
func outcome(err error) string {
	if err == nil {
		return "ok"
	}
	var me *mysql.MyError
	if errors.As(err, &me) && (me.Code == mysql.ER_UNKNOWN_ERROR || me.Code == mysql.ER_CON_COUNT_ERROR) &&
		len(me.Message) > 7 && me.Message[6] == ':' && outcomeCodes[me.Message[:6]] {
		return me.Message[:6]
	}
	return "error"
}

// outcomeCodes are the rejection codes a statement can end with. A backend
// message is client-influenced text and must not become a label.
var outcomeCodes = map[string]bool{
	"HSH001": true, "HSH002": true, "HSH004": true, "HSH005": true, "HSH006": true, "HSH007": true, "HSH008": true,
}
