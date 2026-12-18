package sqlx

import (
	"strings"

	"github.com/pingcap/tidb/pkg/parser/ast"
	"github.com/pingcap/tidb/pkg/parser/charset"
	"github.com/pingcap/tidb/pkg/parser/mysql"
	"github.com/pingcap/tidb/pkg/parser/types"
)

// cipherOverhead is version + key id + nonce + tag (D16).
const cipherOverhead = 45

// createTable is D20.
func (c *classifier) createTable(s *ast.CreateTableStmt) error {
	key := strings.ToLower(s.Table.Name.L)
	t := c.touched[key]
	if t == nil || s.ReferTable != nil || s.Select != nil || s.Partition != nil || len(c.touched) != 1 || c.f.subquery {
		return unsupported("CREATE TABLE form not supported for a protected table")
	}
	if err := c.tableOptions(s.Options, createOptions); err != nil {
		return err
	}
	if err := c.restrictingKeys(); err != nil {
		return err
	}
	subj := strings.ToLower(t.Subject)
	hasSubj := false
	var cols []*ast.ColumnDef
	bidxIndexed := map[string]bool{}
	var extra []*ast.Constraint
	for _, cd := range s.Cols {
		l := cd.Name.Name.L
		if l == HiddenSubject || strings.HasSuffix(l, BidxSuffix) {
			return unsupported("reserved column")
		}
		if l == subj {
			hasSubj = true
		}
		col := t.Column(l)
		if col == nil {
			cols = append(cols, cd)
			continue
		}
		c.accepted[cd.Name] = true
		c.touch(&Sensitive{Table: key, Column: strings.ToLower(col.Name)})
		tp := cd.Tp
		if tp == nil || (tp.GetType() != mysql.TypeVarchar && tp.GetType() != mysql.TypeString) ||
			tp.GetCharset() != "" || tp.GetCollate() != "" || tp.GetFlen() <= 0 || mysql.HasBinaryFlag(tp.GetFlag()) {
			return unsupported("sensitive column must be VARCHAR(n) or CHAR(n) without charset")
		}
		var opts []*ast.ColumnOption
		unique := false
		for _, o := range cd.Options {
			switch o.Tp {
			case ast.ColumnOptionNotNull, ast.ColumnOptionNull, ast.ColumnOptionComment:
				opts = append(opts, o)
			case ast.ColumnOptionUniqKey:
				unique = true
			case ast.ColumnOptionDefaultValue:
				if v, ok := o.Expr.(ast.ValueExpr); !ok || v.GetValue() != nil {
					return unsupported("sensitive column cannot have a default")
				}
				opts = append(opts, o)
			default:
				return unsupported("column option not supported on a sensitive column")
			}
		}
		vb := types.NewFieldType(mysql.TypeVarchar)
		vb.SetFlen(tp.GetFlen()*4 + cipherOverhead)
		vb.SetCharset(charset.CharsetBin)
		vb.SetCollate(charset.CollationBin)
		vb.AddFlag(mysql.BinaryFlag)
		cd.Tp = vb
		cd.Options = opts
		cols = append(cols, cd)

		bname := &ast.ColumnName{Name: ast.NewCIStr(cd.Name.Name.O + BidxSuffix)}
		c.accepted[bname] = true
		bt := types.NewFieldType(mysql.TypeString)
		bt.SetFlen(16)
		bt.SetCharset(charset.CharsetBin)
		bt.SetCollate(charset.CollationBin)
		bt.AddFlag(mysql.BinaryFlag)
		cols = append(cols, &ast.ColumnDef{Name: bname, Tp: bt,
			Options: []*ast.ColumnOption{{Tp: ast.ColumnOptionNull}}})
		if unique {
			bidxIndexed[l] = true
			extra = append(extra, c.bidxIndex(bname, ast.ConstraintUniq, ""))
		}
	}
	if !hasSubj {
		return unsupported("protected table must have its subject column")
	}
	for _, con := range s.Constraints {
		var sensPart *ast.IndexPartSpecification
		parts := 0
		for _, k := range con.Keys {
			parts++
			if k.Column != nil && t.Column(k.Column.Name.L) != nil {
				sensPart = k
			}
		}
		if sensPart == nil {
			continue
		}
		l := sensPart.Column.Name.L
		switch con.Tp {
		case ast.ConstraintKey, ast.ConstraintIndex, ast.ConstraintUniq, ast.ConstraintUniqKey, ast.ConstraintUniqIndex:
		default:
			return unsupported("constraint type not supported on a sensitive column")
		}
		if parts != 1 || sensPart.Expr != nil || sensPart.Length > 0 || bidxIndexed[l] {
			return unsupported("index on a sensitive column must be a single full column")
		}
		bname := &ast.ColumnName{Name: ast.NewCIStr(sensPart.Column.Name.O + BidxSuffix)}
		c.accepted[bname] = true
		sensPart.Column = bname
		bidxIndexed[l] = true
	}
	for _, cd := range s.Cols {
		l := cd.Name.Name.L
		if t.Column(l) != nil && !bidxIndexed[l] {
			bname := &ast.ColumnName{Name: ast.NewCIStr(cd.Name.Name.O + BidxSuffix)}
			c.accepted[bname] = true
			extra = append(extra, c.bidxIndex(bname, ast.ConstraintIndex, cd.Name.Name.O+BidxSuffix))
		}
	}
	s.Cols = cols
	s.Constraints = append(s.Constraints, extra...)
	if err := c.scan(s); err != nil {
		return err
	}
	return c.single(s, nil)
}

func (c *classifier) bidxIndex(col *ast.ColumnName, tp ast.ConstraintType, name string) *ast.Constraint {
	ref := &ast.ColumnName{Name: col.Name}
	c.accepted[ref] = true
	return &ast.Constraint{Tp: tp, Name: name, Keys: []*ast.IndexPartSpecification{{Column: ref}}}
}

// alterTable is D21: specs that name a sensitive, blind-index or subject
// column, renames and partitioning are rejected.
func (c *classifier) alterTable(s *ast.AlterTableStmt) error {
	if len(c.touched) != 1 || c.f.subquery {
		return unsupported("ALTER form not supported on a protected table")
	}
	t := c.touched[strings.ToLower(s.Table.Name.L)]
	if t == nil {
		return unsupported("ALTER form not supported on a protected table")
	}
	if err := c.restrictingKeys(); err != nil {
		return err
	}
	subj := strings.ToLower(t.Subject)
	var indexes []string
	for _, spec := range s.Specs {
		switch spec.Tp {
		case ast.AlterTableOption:
			if err := c.tableOptions(spec.Options, alterOptions); err != nil {
				return err
			}
		case ast.AlterTableDropIndex:
			indexes = append(indexes, spec.Name)
		case ast.AlterTableRenameIndex:
			if isBidxName(spec.ToKey.L) {
				return unsupported("reserved index name")
			}
			indexes = append(indexes, spec.FromKey.O)
		case ast.AlterTableIndexInvisible:
			indexes = append(indexes, spec.IndexName.O)
		}
		switch spec.Tp {
		case ast.AlterTableAddColumns, ast.AlterTableDropColumn, ast.AlterTableModifyColumn,
			ast.AlterTableChangeColumn, ast.AlterTableRenameColumn, ast.AlterTableAlterColumn,
			ast.AlterTableAddConstraint, ast.AlterTableDropIndex, ast.AlterTableDropForeignKey,
			ast.AlterTableRenameIndex, ast.AlterTableOption, ast.AlterTableIndexInvisible,
			ast.AlterTableLock, ast.AlterTableAlgorithm:
		default:
			return unsupported("ALTER operation not supported on a protected table")
		}
		for _, cn := range collect(spec).cols {
			if cn.Name.L == subj || c.forbidden(cn.Name.L) {
				return unsupported("ALTER touching a protected column")
			}
		}
	}
	if err := c.indexCheck(s.Table, indexes); err != nil {
		return err
	}
	return c.plain()
}

// Table options a protected table may be created or altered with. Another
// engine or a character set conversion can drop or damage stored values.
var (
	createOptions = map[ast.TableOptionType]bool{
		ast.TableOptionEngine: true, ast.TableOptionCharset: true, ast.TableOptionCollate: true,
		ast.TableOptionAutoIncrement: true, ast.TableOptionComment: true,
	}
	alterOptions = map[ast.TableOptionType]bool{
		ast.TableOptionEngine: true, ast.TableOptionAutoIncrement: true, ast.TableOptionComment: true,
	}
)

func (c *classifier) tableOptions(opts []*ast.TableOption, allowed map[ast.TableOptionType]bool) error {
	for _, o := range opts {
		if !allowed[o.Tp] || (o.Tp == ast.TableOptionEngine && !strings.EqualFold(o.StrValue, "innodb")) {
			return unsupported("table option not supported on a protected table")
		}
	}
	return nil
}

// restrictingKeys rejects foreign keys that let a change in another table
// delete or rewrite rows of the protected one without an audit entry.
func (c *classifier) restrictingKeys() error {
	for _, r := range c.f.refs {
		opts := []ast.ReferOptionType{ast.ReferOptionNoOption, ast.ReferOptionNoOption}
		if r.OnDelete != nil {
			opts[0] = r.OnDelete.ReferOpt
		}
		if r.OnUpdate != nil {
			opts[1] = r.OnUpdate.ReferOpt
		}
		for _, opt := range opts {
			switch opt {
			case ast.ReferOptionNoOption, ast.ReferOptionRestrict, ast.ReferOptionNoAction:
			default:
				return unsupported("foreign key action not supported on a protected table")
			}
		}
	}
	return nil
}

func isBidxName(name string) bool {
	return strings.HasSuffix(strings.ToLower(name), BidxSuffix)
}

// indexCheck refuses a blind-index index and the primary key by name and
// leaves the others for the server to look up: a moved UNIQUE KEY keeps
// the client's name (D20).
func (c *classifier) indexCheck(tn *ast.TableName, names []string) error {
	if len(names) == 0 {
		return nil
	}
	for _, n := range names {
		if isBidxName(n) || strings.EqualFold(n, "primary") {
			return unsupported("this index of a protected table cannot be changed")
		}
	}
	c.plan.Indexes = &IndexCheck{Schema: tn.Schema.O, Table: tn.Name.O, Names: names}
	return nil
}

func (c *classifier) dropIndex(s *ast.DropIndexStmt) error {
	if c.touched[strings.ToLower(s.Table.Name.L)] == nil || len(c.touched) != 1 {
		return unsupported("DROP INDEX form not supported on a protected table")
	}
	if err := c.indexCheck(s.Table, []string{s.IndexName}); err != nil {
		return err
	}
	return c.plain()
}

func (c *classifier) createIndex(s *ast.CreateIndexStmt) error {
	t := c.touched[strings.ToLower(s.Table.Name.L)]
	if t == nil || len(c.touched) != 1 {
		return unsupported("CREATE INDEX form not supported on a protected table")
	}
	for _, k := range s.IndexPartSpecifications {
		if k.Expr != nil {
			return unsupported("expression index on a protected table")
		}
	}
	return c.plain()
}
