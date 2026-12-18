package rotate

import (
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/go-mysql-org/go-mysql/mysql"

	"github.com/AlexVanchov/hushsql/internal/crypt"
	"github.com/AlexVanchov/hushsql/internal/policy"
	"github.com/AlexVanchov/hushsql/internal/sqlx"
)

// minStored is the length of the ciphertext of an empty value (D16).
const minStored = 1 + 4 + 24 + 16

// Execer sends arguments as binary parameters, never spliced into the text.
type Execer interface {
	Execute(sql string, args ...any) (*mysql.Result, error)
}

// MySQL is the Store on a direct connection; each Swap is one autocommit statement, so one transaction per value.
type MySQL struct {
	DB Execer
}

var _ Store = (*MySQL)(nil)

// scrub drops backend messages: they can quote stored or index bytes.
func scrub(err error) error {
	var me *mysql.MyError
	if errors.As(err, &me) {
		return fmt.Errorf("rotate: backend error %d", me.Code)
	}
	return err
}

func quote(s string) string {
	return "`" + strings.ReplaceAll(s, "`", "``") + "`"
}

func tableName(t Target) string { return quote(t.Schema) + "." + quote(t.Table) }

// subjectArg binds integer subjects as numbers: a string would be compared as a double.
func subjectArg(t Target, subject string) any {
	if t.SubjectInt {
		if v, err := strconv.ParseInt(subject, 10, 64); err == nil {
			return v
		}
		if v, err := strconv.ParseUint(subject, 10, 64); err == nil {
			return v
		}
	}
	return subject
}

func keyPrefix(id uint32) []byte {
	return binary.BigEndian.AppendUint32([]byte{crypt.FormatVersion}, id)
}

func (m *MySQL) Pending(t Target, c Column, current uint32, after Cursor, limit int) ([]Cell, error) {
	subj, col := quote(t.Subject), quote(c.Name)
	q := "SELECT CAST(" + subj + " AS CHAR)," + col + " FROM " + tableName(t) +
		" WHERE " + col + " IS NOT NULL AND " + subj + " IS NOT NULL" +
		" AND (SUBSTRING(" + col + ",1,5)<>? OR LENGTH(" + col + ")<" + strconv.Itoa(minStored) + ")"
	args := []any{keyPrefix(current)}
	if after.Set {
		q += " AND (" + subj + ">? OR (" + subj + "=? AND " + col + ">?))"
		s := subjectArg(t, after.Subject)
		args = append(args, s, s, after.Stored)
	}
	q += " ORDER BY " + subj + "," + col + " LIMIT " + strconv.Itoa(limit)
	return m.cells(q, args...)
}

func (m *MySQL) Reload(t Target, c Column, subject string) ([]Cell, error) {
	subj, col := quote(t.Subject), quote(c.Name)
	q := "SELECT CAST(" + subj + " AS CHAR)," + col + " FROM " + tableName(t) +
		" WHERE " + subj + "=? AND " + col + " IS NOT NULL"
	return m.cells(q, subjectArg(t, subject))
}

func (m *MySQL) cells(q string, args ...any) ([]Cell, error) {
	r, err := m.DB.Execute(q, args...)
	if err != nil {
		return nil, scrub(err)
	}
	if r.Resultset == nil {
		return nil, errors.New("rotate: backend returned no result set")
	}
	out := make([]Cell, 0, len(r.Values))
	for i, row := range r.Values {
		if len(row) != 2 || row[0].Type == mysql.FieldValueTypeNull || row[1].Type != mysql.FieldValueTypeString {
			return nil, errors.New("rotate: unexpected row from the backend")
		}
		subject, err := r.GetString(i, 0)
		if err != nil {
			return nil, errors.New("rotate: unexpected row from the backend")
		}
		out = append(out, Cell{
			// Copies: the result's memory is reused by the next statement.
			Subject: strings.Clone(subject),
			Stored:  append([]byte(nil), row[1].AsString()...),
		})
	}
	return out, nil
}

func (m *MySQL) Swap(t Target, c Column, subject string, old, stored, bidx []byte) (bool, error) {
	subj, col := quote(t.Subject), quote(c.Name)
	q := "UPDATE " + tableName(t) + " SET " + col + "=?," + quote(c.Name+sqlx.BidxSuffix) + "=?" +
		" WHERE " + subj + "=? AND " + col + "=?"
	r, err := m.DB.Execute(q, stored, bidx, subjectArg(t, subject), old)
	if err != nil {
		var me *mysql.MyError
		if errors.As(err, &me) && me.Code == mysql.ER_DUP_ENTRY {
			return false, ErrDuplicate
		}
		return false, scrub(err)
	}
	return r.AffectedRows > 0, nil
}

func (m *MySQL) Counts(t Target, c Column) (Counts, error) {
	subj, col := quote(t.Subject), quote(c.Name)
	out := Counts{ByKey: map[uint32]uint64{}}
	noSubject := subj + " IS NULL"
	if t.Subject == "" {
		noSubject = "0"
	}
	q := "SELECT SUBSTRING(" + col + ",1,5),LENGTH(" + col + ")>=" + strconv.Itoa(minStored) + "," + noSubject + ",COUNT(*)" +
		" FROM " + tableName(t) + " WHERE " + col + " IS NOT NULL"
	var args []any
	if c.NoIndex {
		// Such a column may hold plain text: only what looks like a ciphertext is read.
		q += " AND LENGTH(" + col + ")>=" + strconv.Itoa(minStored) + " AND SUBSTRING(" + col + ",1,1)=?"
		args = append(args, []byte{crypt.FormatVersion})
	}
	r, err := m.DB.Execute(q+" GROUP BY 1,2,3", args...)
	if err != nil {
		return out, scrub(err)
	}
	if r.Resultset == nil {
		return out, errors.New("rotate: backend returned no result set")
	}
	for i := range r.Values {
		prefix, err1 := r.GetString(i, 0)
		long, err2 := r.GetInt(i, 1)
		noSubj, err3 := r.GetInt(i, 2)
		n, err4 := r.GetUint(i, 3)
		if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
			return out, errors.New("rotate: unexpected row from the backend")
		}
		switch {
		case noSubj != 0:
			out.NoSubject += n
		case long == 0 || len(prefix) != 5 || prefix[0] != crypt.FormatVersion:
			out.Malformed += n
		default:
			out.ByKey[binary.BigEndian.Uint32([]byte(prefix[1:]))] += n
		}
	}
	return out, nil
}

// Filter narrows discovery; empty fields match everything.
type Filter struct {
	Database string
	Table    string
}

// Discover searches every schema: the proxy protects a policy table name wherever it is.
func Discover(db Execer, pol *policy.Policy, f Filter) (targets []Target, notes []string, err error) {
	if f.Table != "" && pol.Table(f.Table) == nil {
		return nil, nil, fmt.Errorf("rotate: table %q is not protected by the policy", f.Table)
	}
	const system = "('mysql','performance_schema','sys','information_schema')"
	r, err := db.Execute("SELECT TABLE_SCHEMA,TABLE_NAME FROM information_schema.TABLES" +
		" WHERE TABLE_TYPE='BASE TABLE' AND TABLE_SCHEMA NOT IN " + system)
	if err != nil {
		return nil, nil, scrub(err)
	}
	type key struct{ schema, table string }
	var found []key
	if r.Resultset != nil {
		for i := range r.Values {
			schema, err1 := r.GetString(i, 0)
			table, err2 := r.GetString(i, 1)
			if err1 != nil || err2 != nil {
				return nil, nil, errors.New("rotate: schema lookup failed")
			}
			if pol.Table(table) == nil {
				continue
			}
			if f.Database != "" && !strings.EqualFold(f.Database, schema) {
				continue
			}
			if f.Table != "" && !strings.EqualFold(f.Table, table) {
				continue
			}
			found = append(found, key{schema, table})
		}
	}
	sort.Slice(found, func(i, j int) bool {
		if found[i].schema != found[j].schema {
			return found[i].schema < found[j].schema
		}
		return found[i].table < found[j].table
	})
	for _, k := range found {
		r, err := db.Execute("SELECT COLUMN_NAME,DATA_TYPE FROM information_schema.COLUMNS"+
			" WHERE TABLE_SCHEMA=? AND TABLE_NAME=? ORDER BY ORDINAL_POSITION", k.schema, k.table)
		if err != nil {
			return nil, nil, scrub(err)
		}
		cols := map[string][2]string{}
		if r.Resultset != nil {
			for i := range r.Values {
				name, err1 := r.GetString(i, 0)
				typ, err2 := r.GetString(i, 1)
				if err1 != nil || err2 != nil {
					return nil, nil, errors.New("rotate: schema lookup failed")
				}
				cols[strings.ToLower(name)] = [2]string{name, typ}
			}
		}
		t, note := target(pol.Table(k.table), k.schema, k.table, cols)
		if note != "" {
			notes = append(notes, note)
		}
		if len(t.Columns)+len(t.Unrotated) > 0 {
			targets = append(targets, t)
		}
	}
	return targets, notes, nil
}

// target maps a policy table onto a backend table; cols is lower-case name to actual name and data type.
func target(pt *policy.Table, schema, table string, cols map[string][2]string) (Target, string) {
	t := Target{Schema: schema, Table: table, Policy: strings.ToLower(pt.Name)}
	subj, hasSubject := cols[strings.ToLower(pt.Subject)]
	if hasSubject {
		t.Subject = subj[0]
		switch strings.ToLower(subj[1]) {
		case "tinyint", "smallint", "mediumint", "int", "bigint":
			t.SubjectInt = true
		}
	}
	names := make([]string, 0, len(pt.Sensitive))
	for name := range pt.Sensitive {
		names = append(names, name)
	}
	sort.Strings(names)
	var missing []string
	for _, name := range names {
		c, ok := cols[name]
		_, okIdx := cols[name+sqlx.BidxSuffix]
		col := Column{Name: c[0], Policy: name, Normalize: pt.Sensitive[name].Normalize}
		switch {
		case ok && okIdx && hasSubject:
			t.Columns = append(t.Columns, col)
			continue
		case ok:
			// Still counted: values here are lost when their key is retired.
			col.NoIndex = true
			t.Unrotated = append(t.Unrotated, col)
		}
		missing = append(missing, name)
	}
	if !hasSubject {
		return t, fmt.Sprintf("%s.%s skipped: no subject column", schema, table)
	}
	if len(missing) > 0 {
		return t, fmt.Sprintf("%s.%s: columns skipped, not present with a blind-index column: %s", schema, table, strings.Join(missing, ", "))
	}
	return t, ""
}
