package wire

import (
	"errors"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/go-mysql-org/go-mysql/mysql"

	"github.com/AlexVanchov/hushsql/internal/backend"
	"github.com/AlexVanchov/hushsql/internal/sqlx"
)

// Prepared describes a statement as the client sees it. ParamFields and
// ColumnFields are raw column-definition packet payloads.
type Prepared struct {
	Params       int
	Columns      int
	ParamFields  [][]byte
	ColumnFields [][]byte
	Handle       any
	// Mode: a SET that names sql_mode; the backend's mode is read again after each execution.
	Mode bool
}

// Engine executes one session's statements. Every COM_QUERY, COM_FIELD_LIST
// and COM_STMT_* goes through it.
type Engine interface {
	Query(sql string) (*mysql.Result, error)
	FieldList(table, wildcard string) ([]*mysql.Field, error)
	Prepare(sql string) (*Prepared, error)
	Execute(st *Prepared, args []any) (*mysql.Result, error)
	CloseStmt(st *Prepared) error
}

type Session struct {
	User    string
	Role    string
	ConnID  uint32
	Backend *backend.Conn
}

type EngineFactory func(s *Session) (Engine, error)

// PassThrough forwards statements unchanged once the deny list accepts them.
func PassThrough(s *Session) (Engine, error) {
	return &passThrough{be: s.Backend.Conn, guard: true}, nil
}

type passThrough struct {
	be *client.Conn
	// guard is off only for statements the caller has already classified.
	guard bool
}

// check returns the text to send.
func (p *passThrough) check(sql string) (string, error) {
	if !p.guard {
		return sql, nil
	}
	pass, r := sqlx.Guard(sql)
	if r != nil {
		return "", hshErr(r)
	}
	return pass, nil
}

func (p *passThrough) Query(sql string) (*mysql.Result, error) {
	sql, err := p.check(sql)
	if err != nil {
		return nil, err
	}
	return p.be.Execute(sql)
}

func (p *passThrough) FieldList(table, wildcard string) ([]*mysql.Field, error) {
	return p.be.FieldList(table, wildcard)
}

func (p *passThrough) Prepare(sql string) (*Prepared, error) {
	sql, err := p.check(sql)
	if err != nil {
		return nil, err
	}
	st, err := p.be.Prepare(sql)
	if err != nil {
		return nil, err
	}
	return &Prepared{
		Params:       st.Params,
		Columns:      st.Columns,
		ParamFields:  st.RawParamFields,
		ColumnFields: st.RawColumnFields,
		Handle:       st,
	}, nil
}

func (p *passThrough) Execute(ps *Prepared, args []any) (*mysql.Result, error) {
	st, ok := ps.Handle.(*client.Stmt)
	if !ok {
		return nil, errors.New("wire: foreign statement handle")
	}
	return st.Execute(args...)
}

func (p *passThrough) CloseStmt(ps *Prepared) error {
	st, ok := ps.Handle.(*client.Stmt)
	if !ok {
		return nil
	}
	return st.Close()
}
