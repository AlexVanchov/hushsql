package subject

import (
	"os"
	"strings"
	"testing"
	"time"
)

// A list without its count line may be half written: it must not load.
func TestSecondRevocationListNeedsItsEndLine(t *testing.T) {
	_, _, key := keyFile(t)
	for name, content := range map[string]string{
		"empty file":              "",
		"comment only":            "# revoked tokens\n",
		"no end line":             "j1\nsub:7\n",
		"count too high":          "j1\n#end 2\n",
		"count too low":           "j1\nj2\n#end 1\n",
		"entry after the end":     "j1\n#end 1\nj2\n",
		"second end line":         "j1\n#end 1\n#end 1\n",
		"end without a count":     "j1\n#end\n",
		"end with a word":         "j1\n#end one\n",
		"end with a sign":         "j1\n#end +1\n",
		"end with spaces":         "j1\n#end  1\n",
		"end in capitals":         "j1\n#END 1\n",
		"truncated end line":      "j1\nj2\nj3\nj4\nj5\nj6\nj7\nj8\nj9\nj10\n#end 1",
		"sub with a space":        "sub: 999\n#end 1\n",
		"sub with trailing space": "sub:999 \n#end 1\n",
		"sub with a tab":          "sub:\t999\n#end 1\n",
		"sub in capitals":         "SUB:999\n#end 1\n",
		"sub mixed case":          "Sub:999\n#end 1\n",
		"space before the colon":  "sub :999\n#end 1\n",
		"empty sub":               "sub:\n#end 1\n",
		"indented entry":          "  j1\n#end 1\n",
		"entry trailing space":    "j1 \n#end 1\n",
		"entry with a space":      "j1 j2\n#end 1\n",
		"entry with a tab":        "j1\tj2\n#end 1\n",
		"indented comment":        " # note\n#end 0\n",
		"inner carriage return":   "j1\rj2\n#end 1\n",
		"NUL byte":                "j1\x00\n#end 1\n",
	} {
		if _, err := New(Config{PublicKey: key, Options: Options{RevokedFile: revFile(t, content)}}); err == nil {
			t.Errorf("%s: list accepted", name)
		} else if strings.Contains(err.Error(), "j1") || strings.Contains(err.Error(), "999") {
			t.Errorf("%s: the error quotes the file: %v", name, err)
		}
	}
	for name, content := range map[string]string{
		"empty list":            "#end 0\n",
		"no final newline":      "j1\n#end 1",
		"comments and blanks":   "# a\n\nj1\n\n# b\nsub:7\n#end 2\n\n",
		"CRLF":                  "j1\r\nsub:7\r\n#end 2\r\n",
		"duplicates counted":    "j1\nj1\n#end 2\n",
		"subject with a space":  "sub:john smith\n#end 1\n",
		"comment looks like it": "#ending soon\n#endless\nj1\n#end 1\n",
	} {
		if _, err := New(Config{PublicKey: key, Options: Options{RevokedFile: revFile(t, content)}}); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// An entry appended in place, or a list cut short, refuses every token
// until the whole file is replaced.
func TestSecondPartialRevocationListRefusesEveryToken(t *testing.T) {
	path := revFile(t, "j-old\n#end 1\n")
	priv, v := withOptions(t, Options{RevokedFile: path})
	at := now
	c, err := v.Verify(tok(priv, "1", "j-session"), at)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		"truncated to nothing":  "",
		"entries, no end yet":   "j-old\nj-new\n",
		"appended after end":    "j-old\n#end 1\nj-new\n",
		"malformed sub":         "j-old\nsub: 7\n#end 2\n",
		"count not yet updated": "j-old\nj-new\n#end 1\n",
	} {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		at = at.Add(time.Second)
		if _, err := v.Verify(tok(priv, "1", "j-fresh"), at); err != ErrInvalid {
			t.Errorf("%s: a token was accepted", name)
		}
		if !v.Revoked(c, at) {
			t.Errorf("%s: a session stayed valid", name)
		}
	}
	if err := os.WriteFile(path, []byte("j-old\nj-new\n#end 2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	at = at.Add(time.Second)
	if v.Revoked(c, at) {
		t.Fatal("session not restored by a complete list")
	}
	if _, err := v.Verify(tok(priv, "1", "j-new"), at); err != ErrInvalid {
		t.Fatal("listed jti accepted")
	}
}

// A jti no line of the list could name is not accepted.
func TestSecondUnlistableJti(t *testing.T) {
	priv, v := withOptions(t, Options{RevokedFile: revFile(t, "#end 0\n")})
	for name, jti := range map[string]string{
		"inner space": "j 1", "inner tab": `j\t1`, "capital sub prefix": "SUB:1", "mixed sub prefix": "Sub:1",
		"NUL": `j\u00001`, "DEL": `j\u007f1`, "no-break space": "j 1",
	} {
		if c, err := v.Verify(tok(priv, "1", jti), now); err == nil && c != nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := v.Verify(tok(priv, "john smith", "j1"), now); err != nil {
		t.Errorf("subject with an inner space: %v", err)
	}
}
