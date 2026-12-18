package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/AlexVanchov/hushsql/internal/policy"
)

// The environment may tighten shapes.mode, never loosen it.
func TestSecondShapesModeOverride(t *testing.T) {
	for _, c := range []struct {
		file, env, want string
		changed, fail   bool
	}{
		{policy.ShapesLearn, "", policy.ShapesLearn, false, false},
		{policy.ShapesEnforce, "", policy.ShapesEnforce, false, false},
		{policy.ShapesLearn, policy.ShapesLearn, policy.ShapesLearn, false, false},
		{policy.ShapesEnforce, policy.ShapesEnforce, policy.ShapesEnforce, false, false},
		{policy.ShapesLearn, policy.ShapesEnforce, policy.ShapesEnforce, true, false},
		{policy.ShapesEnforce, policy.ShapesLearn, "", false, true},
		{policy.ShapesEnforce, "Learn", "", false, true},
		{policy.ShapesLearn, "off", "", false, true},
		{policy.ShapesEnforce, " ", "", false, true},
	} {
		got, changed, err := shapesMode(c.file, c.env)
		if (err != nil) != c.fail || got != c.want || changed != c.changed {
			t.Errorf("file %q env %q: %q changed=%v err=%v", c.file, c.env, got, changed, err)
		}
		if err != nil && c.env != "" && strings.TrimSpace(c.env) != "" && strings.Contains(err.Error(), c.env) && c.env != policy.ShapesLearn {
			t.Errorf("file %q env %q: the error quotes the value: %v", c.file, c.env, err)
		}
	}
}

func TestPlaintextSMTPIsNamedAtStartup(t *testing.T) {
	doc := "backend: {dsn: \"u@tcp(h:3306)/\"}\nsmtp: {host: \"relay:25\", from: a@b.test%s}\n"
	for tls, want := range map[string]bool{"": true, ", tls: none": true, ", tls: starttls": false, ", tls: implicit": false} {
		pol, err := policy.Parse([]byte(fmt.Sprintf(doc, tls)))
		if err != nil {
			t.Fatal(err)
		}
		got := false
		for _, w := range insecureWarnings(pol) {
			got = got || strings.Contains(w, "insecure.allow_plaintext_smtp")
		}
		if got != want {
			t.Errorf("smtp%s: warning %v, want %v", tls, got, want)
		}
	}
}
