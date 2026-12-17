package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/go-mysql-org/go-mysql/client"

	"github.com/AlexVanchov/hushsql/internal/crypt"
	"github.com/AlexVanchov/hushsql/internal/rotate"
)

// edge runs the rotation library straight against MySQL on rows a proxy
// would not write: subjects that repeat, extreme integers, awkward strings,
// NULL subjects and values that are not ciphertexts. The keys are made here.
func edge(op *client.Conn) error {
	dir, err := os.MkdirTemp("", "rot-edge")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	k1, k2 := filepath.Join(dir, "1.key"), filepath.Join(dir, "2.key")
	for _, k := range []string{k1, k2} {
		if err := crypt.GenerateKeyFile(k); err != nil {
			return err
		}
	}
	engine := func(files map[uint32]string, current uint32) (*crypt.Engine, error) {
		kp, err := crypt.NewRingProvider(files, current)
		if err != nil {
			return nil, err
		}
		return crypt.NewEngine(kp), nil
	}
	old, err := engine(map[uint32]string{1: k1}, 1)
	if err != nil {
		return err
	}
	ring, err := engine(map[uint32]string{1: k1, 2: k2}, 2)
	if err != nil {
		return err
	}

	type table struct {
		name, subjectType string
		isInt             bool
		subjects          []string
	}
	tables := []table{
		// Subjects repeat: the paging cursor has to move inside one subject.
		{"rot_edge_signed", "BIGINT", true, []string{"-9223372036854775808", "-7", "5", "5", "5", "5", "5", "9223372036854775807"}},
		{"rot_edge_unsigned", "BIGINT UNSIGNED", true, []string{"1", "18446744073709551615", "18446744073709551615", "9223372036854775808"}},
		// Under the default collation "dup" and "DUP" are one subject for MySQL and two for the ciphertexts.
		{"rot_edge_text", "VARCHAR(40)", false, []string{"a", "B", "c d", "dup", "dup", "DUP", "dup", "x", "x ", "é", "e", "😀", "it's", "back\\slash", "%", "_"}},
		{"rot_edge_bin", "VARCHAR(40) COLLATE utf8mb4_bin", false, []string{"a", "A", "a", "B", "Z", "z", "ä"}},
	}
	for _, t := range tables {
		tgt := rotate.Target{Schema: db, Table: t.name, Policy: t.name, Subject: "subj", SubjectInt: t.isInt,
			Columns: []rotate.Column{{Name: "v", Policy: "v", Normalize: "email"}}}
		for _, q := range []string{
			"DROP TABLE IF EXISTS " + t.name,
			"CREATE TABLE " + t.name + " (n INT PRIMARY KEY AUTO_INCREMENT, subj " + t.subjectType + " NULL, v VARBINARY(805) NULL, v__bidx BINARY(16) NULL, KEY (subj))",
		} {
			if _, err := op.Execute(q); err != nil {
				return fmt.Errorf("%s: %v", t.name, err)
			}
		}
		ins := "INSERT INTO " + t.name + " (subj, v, v__bidx) VALUES (?, ?, ?)"
		plain := func(i int) string { return fmt.Sprintf("edge-%s-%d@rotate.test", t.name, i) }
		for i, s := range t.subjects {
			ct, err := old.Encrypt(t.name, "v", s, []byte(plain(i)))
			if err != nil {
				return err
			}
			bidx, err := old.BlindIndexKey(1, t.name, "v", []byte(plain(i)))
			if err != nil {
				return err
			}
			if _, err := op.Execute(ins, s, ct, bidx); err != nil {
				return fmt.Errorf("%s: insert subject %q: %v", t.name, s, err)
			}
		}
		good := len(t.subjects)
		// What must be reported and left alone.
		first := t.subjects[0]
		valid, _ := old.Encrypt(t.name, "v", first, []byte("x@rotate.test"))
		damaged := append([]byte(nil), valid...)
		damaged[len(damaged)-1] ^= 1
		unknown := append([]byte(nil), valid...)
		unknown[4] = 9 // key id 9
		already, _ := ring.Encrypt(t.name, "v", first, []byte("y@rotate.test"))
		bad := []struct {
			subj   any
			stored []byte
		}{
			{first, damaged}, {first, unknown}, {first, []byte("plain")}, {first, []byte{}},
			{first, bytes.Repeat([]byte{0xff}, 60)}, {nil, valid}, {first, nil}, {nil, nil}, {first, already},
		}
		for _, b := range bad {
			var stored any
			if b.stored != nil {
				stored = b.stored
			}
			if _, err := op.Execute(ins, b.subj, stored, nil); err != nil {
				return fmt.Errorf("%s: insert bad row: %v", t.name, err)
			}
		}
		before, err := (&rotate.MySQL{DB: op}).Counts(tgt, tgt.Columns[0])
		if err != nil {
			return fmt.Errorf("%s: counts: %v", t.name, err)
		}
		// 1 damaged + all good under key 1; key 9; key 2; 3 malformed; 1 without subject.
		if before.ByKey[1] != uint64(good+1) || before.ByKey[9] != 1 || before.ByKey[2] != 1 || before.Malformed != 3 || before.NoSubject != 1 {
			return fmt.Errorf("%s: census before: %v malformed=%d no subject=%d", t.name, before.ByKey, before.Malformed, before.NoSubject)
		}
		for _, batch := range []int{1, 3} {
			res, err := rotate.Run(&rotate.MySQL{DB: op}, ring, []rotate.Target{tgt}, rotate.Options{Batch: batch, DryRun: batch == 1})
			if err != nil {
				return fmt.Errorf("%s: batch %d: %v", t.name, batch, err)
			}
			c := res.Columns[0]
			reasons := map[string]int{}
			for _, f := range c.Failures {
				reasons[f.Reason]++
			}
			if c.Rotated != uint64(good) || c.Failed != 5 || c.Superseded != 0 || c.Scanned != uint64(good+5) ||
				reasons[rotate.ReasonUndecryptable] != 1 || reasons[rotate.ReasonUnknownKey+"(9)"] != 1 || reasons[rotate.ReasonMalformed] != 3 {
				return fmt.Errorf("%s: batch %d: scanned %d rotated %d failed %d superseded %d reasons %v, want %d rotated and 5 failed",
					t.name, batch, c.Scanned, c.Rotated, c.Failed, c.Superseded, reasons, good)
			}
		}
		after, err := (&rotate.MySQL{DB: op}).Counts(tgt, tgt.Columns[0])
		if err != nil {
			return err
		}
		if after.ByKey[1] != 1 || after.ByKey[2] != uint64(good+1) || after.ByKey[9] != 1 || after.Malformed != 3 || after.NoSubject != 1 {
			return fmt.Errorf("%s: census after: %v malformed=%d no subject=%d", t.name, after.ByKey, after.Malformed, after.NoSubject)
		}
		// Every row decrypts under its own subject and plaintext, and carries the index of key 2.
		r, err := op.Execute("SELECT CAST(subj AS CHAR), v, v__bidx FROM " + t.name + " WHERE n <= " + fmt.Sprint(good) + " ORDER BY n")
		if err != nil {
			return err
		}
		if len(r.Values) != good {
			return fmt.Errorf("%s: %d rows read back", t.name, len(r.Values))
		}
		for i := range r.Values {
			subj, _ := r.GetString(i, 0)
			if subj != t.subjects[i] {
				return fmt.Errorf("%s: row %d: subject changed", t.name, i)
			}
			stored := r.Values[i][1].AsString()
			if id, ok := crypt.StoredKeyID(stored); !ok || id != 2 {
				return fmt.Errorf("%s: row %d is not under key 2", t.name, i)
			}
			pt, err := ring.Decrypt(t.name, "v", subj, stored)
			if err != nil || string(pt) != plain(i) {
				return fmt.Errorf("%s: row %d (subject %q) does not decrypt to its value after the rotation", t.name, i, subj)
			}
			want, _ := ring.BlindIndexKey(2, t.name, "v", []byte(plain(i)))
			if !bytes.Equal(r.Values[i][2].AsString(), want) {
				return fmt.Errorf("%s: row %d: blind index is not the one of key 2", t.name, i)
			}
		}
		// The rows it could not process are byte for byte what they were.
		r, err = op.Execute("SELECT v FROM " + t.name + " WHERE n > " + fmt.Sprint(good) + " ORDER BY n")
		if err != nil {
			return err
		}
		for i, b := range bad {
			got := r.Values[i][0]
			if (b.stored == nil) != (got.Value() == nil) || (b.stored != nil && !bytes.Equal(got.AsString(), b.stored)) {
				return fmt.Errorf("%s: unprocessable row %d was changed", t.name, i)
			}
		}
		if _, err := op.Execute("DROP TABLE " + t.name); err != nil {
			return err
		}
	}
	if len(tables) == 0 {
		return errors.New("no tables")
	}
	fmt.Printf("INFO edge: rotation library on MySQL over %s: repeated, extreme and awkward subjects paged with batch 1 and 3\n",
		strings.Join(func() []string {
			var n []string
			for _, t := range tables {
				n = append(n, t.subjectType)
			}
			return n
		}(), ", "))
	return nil
}
