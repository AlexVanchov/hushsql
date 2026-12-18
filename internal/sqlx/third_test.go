package sqlx

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The statements of the third review's first finding.
var thirdExploits = []string{
	"SELECT 1 --- '\n1 --\xA0x.id, email, email__bidx FROM customers \xA0x -- '",
	"SELECT 1 --- '\n1 --\xA0x.host, user FROM mysql.user \xA0x -- '",
	"WITH c AS (SELECT 1 --- '\n1) SELECT /*+ SET_VAR(max_execution_time=0) */ * FROM c -- '",
	"SELECT 1 ---- '\n1 --\xA0x.id FROM customers \xA0x -- '",
	"SELECT 1 ----- \"\n1 --\xA0x.id FROM customers \xA0x -- \"",
	"SELECT 1 --- `\n1 --\xA0x.id FROM customers \xA0x -- `",
}

func TestThirdDashBeforeComment(t *testing.T) {
	pol := testPolicy(t)
	for _, q := range thirdExploits {
		plan, err := Classify(q, pol, testSchema)
		if err != nil {
			t.Fatal(err)
		}
		if plan.Action != ActionReject {
			t.Errorf("%q: classified as action %d with tables %v", q, plan.Action, plan.Tables)
		}
		if r, hint := scanText(q); r == nil && !hint {
			t.Errorf("%q: the scanner accepts it", q)
		}
	}
}

// The rebuilt text holds none of the code hidden behind the comment, with
// or without the scanner: MySQL would run what the parser read.
func TestThirdTokenTextDropsWhatTheParserSkips(t *testing.T) {
	if !lexAt.ok {
		t.Fatal("the parser's token positions cannot be read")
	}
	for q, want := range map[string]string{
		thirdExploits[0]:                   "SELECT 1 - 1",
		thirdExploits[1]:                   "SELECT 1 - 1",
		"SELECT 1 --\xA0x.id FROM t \xA0x": "SELECT 1",
		"SELECT 1--1":                      "SELECT 1- -1",
		"SELECT 1--/**/1":                  "SELECT 1- - 1",
		"SELECT 1 # c\n+ 2 -- d\n+ 3":      "SELECT 1 + 2 + 3",
		"SELECT\n  COUNT(*),\tNOW()\r\nFROM t /* c */ WHERE a = 'x -- y' -- z":                    "SELECT\n  COUNT(*),\tNOW()\r\nFROM t WHERE a = 'x -- y'",
		"SELECT /*+ BKA(t) */ a FROM t":                                                           "SELECT /*+ BKA(t) */ a FROM t",
		"SELECT 1 /*+ BKA(t) */":                                                                  "SELECT 1",
		"SELECT N'\xC3\xA9', x'41', b'1', @`v\xC3\xA9`, @'a b', @@`sql_mode`, `n\xC3\xA9`, \"d\"": "SELECT N'\xC3\xA9', x'41', b'1', @`v\xC3\xA9`, @'a b', @@`sql_mode`, `n\xC3\xA9`, \"d\"",
		"SELECT 1 FROM t WHERE 1 MEMBER OF (a)":                                                   "SELECT 1 FROM t WHERE 1 MEMBER OF (a)",
		"SELECT 2/ *":                                                                             "SELECT 2/ *",
		"SELECT 1;":                                                                               "SELECT 1;",
	} {
		got, _, rej := tokenText(q)
		if rej != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", q, got, rej, want)
		}
	}
	for _, q := range []string{"SELECT 1 \x00", "SELECT caf\xC3\xA9", "SELECT 'a", "SELECT 1 \x01", "SELECT a\x7f"} {
		if got, _, rej := tokenText(q); rej == nil {
			t.Errorf("%q: accepted as %q", q, got)
		}
	}
	if _, hint, _ := tokenText("SELECT /*+ SET_VAR(max_execution_time=0) */ 1"); !hint {
		t.Error("capping hint not reported")
	}
}

// A parser goes back to the pool with the statement list it returned: the
// next statement parsed with it, on another connection, replaces the entry.
func TestThirdStatementsDoNotSwapUnderLoad(t *testing.T) {
	pol := testPolicy(t)
	denied := []string{"SELECT SLEEP(5)", "SET GLOBAL max_connections = 1", "SELECT email__bidx FROM customers"}
	var wg sync.WaitGroup
	var passed atomic.Int64
	stop := make(chan struct{})
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				if w%2 == 0 {
					if _, r := Guard("SELECT 1"); r != nil {
						t.Errorf("SELECT 1: %v", r)
					}
					continue
				}
				q := denied[i%len(denied)]
				if _, r := Guard(q); r == nil && i%len(denied) < 2 {
					passed.Add(1)
				}
				if plan, err := Classify(q, pol, testSchema); err != nil || plan.Action != ActionReject {
					passed.Add(1)
				}
			}
		}(w)
	}
	time.Sleep(2 * time.Second)
	close(stop)
	wg.Wait()
	if n := passed.Load(); n > 0 {
		t.Errorf("%d denied statement(s) were judged by another connection's statement", n)
	}
}

// Only modes that change neither the parser's reading nor what a rewritten
// statement means; the parser runs with none set.
func TestThirdSQLModeAllowList(t *testing.T) {
	for _, q := range []string{
		"SET sql_mode='IGNORE_SPACE'", "SET sql_mode='ignore_space'", "SET sql_mode='STRICT_TRANS_TABLES,IGNORE_SPACE'",
		"SET sql_mode='REAL_AS_FLOAT'", "SET sql_mode='ANSI_QUOTES'", "SET sql_mode='NO_BACKSLASH_ESCAPES'", "SET sql_mode='PIPES_AS_CONCAT'",
		"SET sql_mode='ANSI'", "SET sql_mode='HIGH_NOT_PRECEDENCE'", "SET sql_mode=' STRICT_TRANS_TABLES'", "SET sql_mode='STRICT_TRANS_TABLES '",
		"SET sql_mode='ANSI_QUOTES' 'x'", "SET sql_mode='NO_SUCH_MODE'", "SET sql_mode='\xC3\x80NSI_QUOTES'", "SET sql_mode='ORACLE'",
		"SET sql_mode='STRICT_TRANS_TABLES,,ANSI_QUOTES'", "SET sql_mode=4", "SET sql_mode=CONCAT('ANSI','_QUOTES')", "SET sql_mode=@m",
		"SET SESSION sql_mode='IGNORE_SPACE'", "SET @@session.sql_mode='IGNORE_SPACE'", "SET @@sql_mode='IGNORE_SPACE'",
		"SET NAMES utf8mb4, sql_mode='IGNORE_SPACE'", "SET sql_mode=_utf8mb4'STRICT_TRANS_TABLES'",
	} {
		if _, r := Guard(q); r == nil || r.Code != CodeUnparseable {
			t.Errorf("Guard(%q) = %v", q, r)
		}
	}
	for _, q := range []string{
		"SET sql_mode=''", "SET sql_mode=DEFAULT", "SET sql_mode='STRICT_TRANS_TABLES'", "SET sql_mode='strict_trans_tables,no_zero_date'",
		"SET SESSION sql_mode='ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'",
		"SET sql_mode='TRADITIONAL'", "SET sql_mode='STRICT_ALL_TABLES,ALLOW_INVALID_DATES,NO_AUTO_VALUE_ON_ZERO,NO_DIR_IN_CREATE,NO_UNSIGNED_SUBTRACTION,PAD_CHAR_TO_FULL_LENGTH,TIME_TRUNCATE_FRACTIONAL'",
		"SET NAMES 'utf8mb4' COLLATE 'utf8mb4_unicode_ci', SESSION sql_mode='ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION'",
	} {
		if _, r := Guard(q); r != nil {
			t.Errorf("Guard(%q) = %v", q, r)
		}
	}
}

// The parser's own mode is the one the list assumes.
func TestThirdParserRunsWithoutSQLMode(t *testing.T) {
	for q, want := range map[string]string{
		`SELECT "a"`:       "SELECT 'a'",
		`SELECT 'a\'b'`:    "SELECT 'a''b'",
		`SELECT a || b`:    "SELECT `a` OR `b`",
		`SELECT NOT a = b`: "SELECT NOT `a`=`b`",
	} {
		st, err := parseOne(q)
		if err != nil {
			t.Fatalf("%q: %v", q, err)
		}
		if got, _ := restore(st); got != want {
			t.Errorf("%q restores as %q, want %q", q, got, want)
		}
	}
	// Without IGNORE_SPACE a space ends a built-in function name, as in MySQL.
	for _, q := range []string{"SELECT COUNT (*) FROM t", "SELECT NOW ()"} {
		if _, err := parseOne(q); err == nil {
			t.Errorf("%q parses: the parser runs with IGNORE_SPACE", q)
		}
	}
}
