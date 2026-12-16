package wire

import (
	"errors"

	"github.com/go-mysql-org/go-mysql/mysql"
)

var errRow = errors.New("wire: malformed row")

// cell is one encoded column value of a row: raw holds its full encoding
// (length prefix included), val its payload when it is length-encoded.
type cell struct {
	null bool
	raw  []byte
	val  []byte
}

func splitRow(row []byte, fields []*mysql.Field, binary bool) ([]cell, error) {
	if binary {
		return splitBinary(row, fields)
	}
	cells := make([]cell, len(fields))
	pos := 0
	for i := range fields {
		if pos >= len(row) {
			return nil, errRow
		}
		if row[pos] == 0xfb {
			cells[i] = cell{null: true}
			pos++
			continue
		}
		v, _, n, err := mysql.LengthEncodedString(row[pos:])
		if err != nil {
			return nil, errRow
		}
		cells[i] = cell{raw: row[pos : pos+n], val: v}
		pos += n
	}
	if pos != len(row) {
		return nil, errRow
	}
	return cells, nil
}

func splitBinary(row []byte, fields []*mysql.Field) ([]cell, error) {
	n := len(fields)
	nb := (n + 7 + 2) >> 3
	if len(row) < 1+nb || row[0] != mysql.OK_HEADER {
		return nil, errRow
	}
	bitmap := row[1 : 1+nb]
	pos := 1 + nb
	cells := make([]cell, n)
	for i, f := range fields {
		if bitmap[(i+2)>>3]&(1<<(uint(i+2)&7)) != 0 {
			cells[i] = cell{null: true}
			continue
		}
		size := 0
		switch f.Type {
		case mysql.MYSQL_TYPE_NULL:
			cells[i] = cell{null: true}
			continue
		case mysql.MYSQL_TYPE_TINY:
			size = 1
		case mysql.MYSQL_TYPE_SHORT, mysql.MYSQL_TYPE_YEAR:
			size = 2
		case mysql.MYSQL_TYPE_INT24, mysql.MYSQL_TYPE_LONG, mysql.MYSQL_TYPE_FLOAT:
			size = 4
		case mysql.MYSQL_TYPE_LONGLONG, mysql.MYSQL_TYPE_DOUBLE:
			size = 8
		case mysql.MYSQL_TYPE_DATE, mysql.MYSQL_TYPE_NEWDATE, mysql.MYSQL_TYPE_DATETIME,
			mysql.MYSQL_TYPE_TIMESTAMP, mysql.MYSQL_TYPE_TIME:
			if pos >= len(row) {
				return nil, errRow
			}
			size = 1 + int(row[pos])
		default:
			v, _, m, err := mysql.LengthEncodedString(row[pos:])
			if err != nil {
				return nil, errRow
			}
			cells[i] = cell{raw: row[pos : pos+m], val: v}
			pos += m
			continue
		}
		if pos+size > len(row) {
			return nil, errRow
		}
		cells[i] = cell{raw: row[pos : pos+size]}
		pos += size
	}
	if pos != len(row) {
		return nil, errRow
	}
	return cells, nil
}

// joinRow encodes cells as a text or binary protocol row.
func joinRow(cells []cell, binary bool) []byte {
	size := 0
	for _, c := range cells {
		size += len(c.raw) + 1
	}
	if !binary {
		out := make([]byte, 0, size)
		for _, c := range cells {
			if c.null {
				out = append(out, 0xfb)
				continue
			}
			out = append(out, c.raw...)
		}
		return out
	}
	nb := (len(cells) + 7 + 2) >> 3
	out := make([]byte, 1+nb, 1+nb+size)
	out[0] = mysql.OK_HEADER
	for i, c := range cells {
		if c.null {
			out[1+(i+2)>>3] |= 1 << (uint(i+2) & 7)
			continue
		}
		out = append(out, c.raw...)
	}
	return out
}

func stringCell(s string) cell {
	return cell{raw: mysql.PutLengthEncodedString([]byte(s)), val: []byte(s)}
}
