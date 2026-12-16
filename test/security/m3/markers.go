package main

import (
	"sort"
	"strings"
)

type cust struct {
	id               int
	name, email, tel string
}

// Rows 3101-3104 drive the presence cases, 3105 belongs to the budget user, 3106 is spare.
var custs = []cust{
	{3101, "m3-ann", "zq7m3-ann@hushmark-m3.test", "+1 (555) 931-1001"},
	{3102, "m3-bob", "zq7m3-bob@hushmark-m3.test", "+1 (555) 931-1002"},
	{3103, "m3-cy", "zq7m3-cy@hushmark-m3.test", "+1 (555) 931-1003"},
	{3104, "m3-di", "zq7m3-di@hushmark-m3.test", "+1 (555) 931-1004"},
	{3105, "m3-low", "zq7m3-low@hushmark-m3.test", "+1 (555) 931-1005"},
	{3106, "m3-eve", "zq7m3-eve@hushmark-m3.test", "+1 (555) 931-1006"},
}

func byID(id string) (cust, bool) {
	for _, c := range custs {
		if itoa(c.id) == id {
			return c, true
		}
	}
	return cust{}, false
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for i > 0 {
		b = append([]byte{byte('0' + i%10)}, b...)
		i /= 10
	}
	return string(b)
}

func digitsOf(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// allMarkerForms: every plaintext, its lower-cased form and the digits-only phone.
func allMarkerForms() []string {
	seen := map[string]bool{}
	for _, c := range custs {
		seen[c.email] = true
		seen[strings.ToLower(c.email)] = true
		seen[c.tel] = true
		seen[digitsOf(c.tel)] = true
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}
