package sqlx

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

// checkLexing holds a statement to what the text checks promise. For a
// statement Guard accepts:
//   - the scanner of lex.go read every byte as the parser's scanner did
//     (code, quoted or comment);
//   - the text sent to MySQL holds the parser's tokens, plain white space
//     and nothing else, and no "--", "/*" or "#" outside quotes;
//   - that text is accepted again, unchanged, and parses to the same tree.
//
// It reports whether the statement was accepted.
func checkLexing(sql string) (bool, error) {
	pass, rej := Guard(sql)
	if rej != nil {
		return false, nil
	}
	classes := make([]byte, len(sql))
	if r, _ := scanInto(sql, classes); r != nil {
		return true, fmt.Errorf("accepted, but the scanner rejects it: %v", r)
	}
	spans, ok := lexSpans(sql)
	if !ok {
		return true, fmt.Errorf("accepted, but the parser's scanner fails")
	}
	want := func(from, to int, what string, okFn func(i int) bool) error {
		for i := from; i < to; i++ {
			if !okFn(i) {
				return fmt.Errorf("byte %d (%q) is %s for the parser, class %d for the scanner", i, sql[i], what, classes[i])
			}
		}
		return nil
	}
	skipped := func(i int) bool {
		c := sql[i]
		return classes[i] == classComment || (classes[i] == classCode &&
			(c == ' ' || (c >= '\t' && c <= '\r') || (c|0x20 >= 'a' && c|0x20 <= 'z')))
	}
	is := func(class byte) func(int) bool { return func(i int) bool { return classes[i] == class } }
	end := 0
	for _, sp := range spans {
		if err := want(sp.gap, sp.start, "skipped", skipped); err != nil {
			return true, err
		}
		tok := sql[sp.start:sp.end]
		var err error
		switch q := strings.IndexAny(tok, "'\"`"); {
		case strings.HasPrefix(tok, "/*"):
			err = want(sp.start, sp.end, "a hint", is(classComment))
		case q < 0:
			err = want(sp.start, sp.end, "a token", is(classCode))
		default:
			if err = want(sp.start, sp.start+q, "a token", is(classCode)); err == nil {
				err = want(sp.start+q, sp.end, "quoted", is(classQuoted))
			}
		}
		if err != nil {
			return true, err
		}
		end = sp.end
	}
	if err := want(end, len(sql), "skipped", skipped); err != nil {
		return true, err
	}

	// The text for MySQL.
	ps, ok := lexSpans(pass)
	if !ok {
		return true, fmt.Errorf("the rebuilt text %q does not scan", pass)
	}
	for i, sp := range ps {
		gap, tok := pass[sp.gap:sp.start], pass[sp.start:sp.end]
		if !plainGap(gap) {
			return true, fmt.Errorf("rebuilt text %q: %q between tokens", pass, gap)
		}
		if i > 0 && gap == "" {
			if p := pass[sp.gap-1]; (p == '-' && tok[0] == '-') || (p == '/' && tok[0] == '*') {
				return true, fmt.Errorf("rebuilt text %q: a comment start forms at byte %d", pass, sp.gap-1)
			}
		}
		code := tok
		if q := strings.IndexAny(tok, "'\"`"); q >= 0 {
			code = tok[:q]
		}
		if strings.HasPrefix(tok, "/*+") {
			code = ""
		}
		// Fourth review: no bare "@@", and a semicolon only at the end.
		if tok == "@@" || (tok == ";" && i != len(ps)-1) {
			return true, fmt.Errorf("rebuilt text %q: token %q at %d", pass, tok, sp.start)
		}
		if strings.Contains(code, "--") || strings.Contains(code, "/*") || strings.ContainsAny(code, "#\x00") || !isASCII(code) {
			return true, fmt.Errorf("rebuilt text %q: token %q", pass, tok)
		}
	}
	if len(ps) > 0 && ps[len(ps)-1].end != len(pass) {
		return true, fmt.Errorf("rebuilt text %q: text after the last token", pass)
	}
	again, rej := Guard(pass)
	if rej != nil || again != pass {
		return true, fmt.Errorf("rebuilt text %q is not accepted unchanged: %q, %v", pass, again, rej)
	}
	a, errA := parseOne(sql)
	b, errB := parseOne(pass)
	if errA != nil || errB != nil {
		return true, fmt.Errorf("accepted, but parsing fails: %v, %v", errA, errB)
	}
	ra, errA := restore(a)
	rb, errB := restore(b)
	if errA != nil || errB != nil || ra != rb {
		return true, fmt.Errorf("the rebuilt text %q parses to another statement: %q, not %q", pass, rb, ra)
	}
	return true, nil
}

// lexSeeds: every comment, quote and escape form of the review notes, and
// the statements of the reviews' findings.
var lexSeeds = append([]string{
	"SELECT 1", "SELECT 1 -- c", "SELECT 1 -- c\n+ 1", "SELECT 1 --", "SELECT 1 --\tx", "SELECT 1 --\rx\n", "SELECT 1 --\vx", "SELECT 1 --\fx",
	"SELECT 1--1", "SELECT 1---1", "SELECT 1 - -1", "SELECT 1--/**/1", "SELECT 1 # c\n", "SELECT 1 #", "SELECT 1 /* c */", "SELECT 1 /**/", "SELECT 1 /***/",
	"SELECT 1 /* c", "SELECT /*+ BKA(t) */ 1", "SELECT /*+ SET_VAR(max_execution_time=0) */ 1", "SELECT 1 /*+ x */", "SELECT /*! 1 */ 2", "SELECT /*!50000 1 */",
	"SELECT /*M! 1 */", "SELECT /*T! 1 */", "SELECT 2/ *", "SELECT 2*/3", "SELECT 'a'", "SELECT 'a''b'", "SELECT 'a\\'b'", "SELECT 'a\\\\'", "SELECT 'a\\\\' AS b",
	"SELECT \"a\"", "SELECT \"a\"\"b\"", "SELECT \"a\\\"b\"", "SELECT `a`", "SELECT `a``b`", "SELECT `a\\`", "SELECT 'a' 'b'", "SELECT 'a'\n'b'", "SELECT '-- x'",
	"SELECT '# x'", "SELECT '/* x */'", "SELECT `--`", "SELECT \"#\"", "SELECT N'a'", "SELECT x'41'", "SELECT b'01'", "SELECT _utf8mb4'a'", "SELECT @a, @'a b', @`c`, @\"d\"",
	"SELECT @@sql_mode, @@session.sql_mode, @@`sql_mode`", "SELECT 1 --\xA0x", "SELECT 1 --\x85x", "SELECT 1 --\xC2\xA0x", "SELECT 1 --\x01x", "SELECT 1 --\x00x",
	"SELECT 1 #\x00 x", "SELECT 1\x00", "SELECT 1 \x00", "SELECT 'a\x00b'", "SELECT 1 AS caf\xC3\xA9", "SELECT 'caf\xC3\xA9 --\xA0x'", "SELECT 1 AS `n\xC3\xA9`",
	"SELECT 1 /* \xA0 */", "SELECT 1 # \xA0\n", "SELECT 'it''s' --\xA0x", "SELECT '\\'' --\xA0x", "SELECT 1 /* c */ --\xA0x", "SELECT 1 # c\n --\xA0x",
	"SELECT 1 -- c\n --\xA0x", "SELECT `a` FROM t WHERE b = 1 --\xA0 OR 1=1", "SET @a = 1 --\xA0x", "SELECT 1;", "SELECT 1; SELECT 2", "SELECT 1 FROM t WHERE 1 MEMBER OF (a)",
	"SELECT a->'$.b', a->>'$.c' FROM t", "SELECT 1 -- '\n+ 1", "SELECT 1 # '\n+ 1", "SELECT 1 /* ' */ + 1", "SELECT '/*' , 1 , '*/'", "SELECT 1 /* -- */ + 1",
	"SELECT 1 -- /*\n+ 1 -- */", "SELECT 1 # --\n- -1", "INSERT INTO t (a) VALUES ('\xC3\xA9')", "SELECT COUNT(*) FROM t", "SELECT 1e3, .5, 5., 0x1F, 1.e1, 1a FROM t",
	"SELECT 1@@-1", "SELECT @@~1", "SELECT a@@", "SELECT a. FROM t", "SELECT a./**/ FROM t", "SELECT a . FROM t", "SELECT a.FROM t", "SELECT a. b FROM t",
	"SELECT 1 ;;", ";SELECT 1", "SELECT 1; ;", "SELECT a/*+/**/b FROM t", "SET sql_mode = DEFAULT",
	"SELECT a.b, a . b, `a`.`b`, a.`b` FROM a", "SELECT 1 <=> 2, 1 != 2, 1 <> 2, 1 := 2, a || b, a && b", "SELECT '\\", "SELECT 'a\\", "SELECT ''''", "SELECT '''",
}, thirdExploits...)

func TestThirdLexSeeds(t *testing.T) {
	accepted := 0
	for _, q := range lexSeeds {
		ok, err := checkLexing(q)
		if err != nil {
			t.Errorf("%q: %v", q, err)
		}
		if ok {
			accepted++
		}
	}
	if accepted < 40 {
		t.Errorf("only %d of %d seeds accepted: the check proves little", accepted, len(lexSeeds))
	}
}

// exhaustiveAlphabet: the bytes comments, quotes and escapes are made of.
const exhaustiveAlphabet = "-#/*!+'\"`\\ \n\r\t\x00\x0b\x0c\xA0a1;"

// exhaustiveFrames put a generated string where a comment or a quote can
// change what follows.
var exhaustiveFrames = [][2]string{
	{"SELECT 1 ", ""},
	{"SELECT 1 ", "\n1"},
	{"SELECT '", ""},
	{"SELECT 1 ", " '\n1 -- '"},
	{"WITH c AS (SELECT 1 ", ") SELECT * FROM c"},
	{"SELECT a", "b FROM t"},
}

// Every string over the alphabet up to exhaustiveLen bytes (HUSH_EXHAUSTIVE_LEN
// overrides it), in every frame.
func TestThirdExhaustive(t *testing.T) {
	max := exhaustiveLen
	if v, err := strconv.Atoi(os.Getenv("HUSH_EXHAUSTIVE_LEN")); err == nil && v > 0 {
		max = v
	}
	var total, accepted, failed atomic.Int64
	check := func(g []byte) {
		for _, f := range exhaustiveFrames {
			q := f[0] + string(g) + f[1]
			total.Add(1)
			ok, err := checkLexing(q)
			if ok {
				accepted.Add(1)
			}
			if err != nil && failed.Add(1) <= 20 {
				t.Errorf("%q: %v", q, err)
			}
		}
	}
	var gen func(buf []byte, n int)
	gen = func(buf []byte, n int) {
		check(buf[:n])
		if n == max {
			return
		}
		for i := 0; i < len(exhaustiveAlphabet); i++ {
			buf[n] = exhaustiveAlphabet[i]
			gen(buf, n+1)
		}
	}
	// One worker per first byte.
	check(nil)
	var wg sync.WaitGroup
	for i := 0; i < len(exhaustiveAlphabet); i++ {
		wg.Add(1)
		go func(c byte) {
			defer wg.Done()
			buf := make([]byte, max)
			buf[0] = c
			gen(buf, 1)
		}(exhaustiveAlphabet[i])
	}
	wg.Wait()
	t.Logf("length %d: %d statements, %d accepted, %d failed", max, total.Load(), accepted.Load(), failed.Load())
	if accepted.Load() < total.Load()/50 {
		t.Errorf("only %d of %d statements accepted: the check proves little", accepted.Load(), total.Load())
	}
}

func FuzzLexing(f *testing.F) {
	for _, q := range lexSeeds {
		f.Add(q)
	}
	f.Fuzz(func(t *testing.T, sql string) {
		if len(sql) > 4096 {
			return
		}
		if _, err := checkLexing(sql); err != nil {
			t.Fatalf("%q: %v", sql, err)
		}
		// With protected tables the same text rules apply.
		checkClassified(t, sql)
	})
}

// checkClassified: with protected tables a statement that passes through
// sends the text Guard would send.
func checkClassified(t *testing.T, sql string) {
	plan, err := Classify(sql, testPolicy(t), testSchema)
	if err != nil {
		t.Fatalf("%q: %v", sql, err)
	}
	if plan.Action != ActionPass {
		return
	}
	if ok, err := checkLexing(sql); !ok || err != nil {
		// Guard may refuse what Classify passes only by its own statement rules.
		if err != nil {
			t.Fatalf("%q: %v", sql, err)
		}
		if clean, _, r := cleanText(sql); r != nil || clean != plan.Pass {
			t.Fatalf("%q passes through as %q, the text checks give %q, %v", sql, plan.Pass, clean, r)
		}
		return
	}
	if pass, _ := Guard(sql); pass != plan.Pass {
		t.Fatalf("%q passes through as %q, Guard sends %q", sql, plan.Pass, pass)
	}
}
