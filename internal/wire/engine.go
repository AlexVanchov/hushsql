package wire

import (
	"errors"

	"github.com/go-mysql-org/go-mysql/client"
	"github.com/go-mysql-org/go-mysql/mysql"

	"github.com/AlexVanchov/hushsql/internal/backend"
)

// Prepared describes a statement as the client sees it. ParamFields and
// ColumnFields are raw column-definition packet payloads.
type Prepared struct {
	Params       int
	Columns      int
	ParamFields  [][]byte
	ColumnFields [][]byte
	Handle       any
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

func PassThrough(s *Session) (Engine, error) {
	return &passThrough{be: s.Backend.Conn}, nil
}

type passThrough struct {
	be *client.Conn
}

func (p *passThrough) Query(sql string) (*mysql.Result, error) {
	return p.be.Execute(sql)
}

func (p *passThrough) FieldList(table, wildcard string) ([]*mysql.Field, error) {
	return p.be.FieldList(table, wildcard)
}

func (p *passThrough) Prepare(sql string) (*Prepared, error) {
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
