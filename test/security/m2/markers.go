package main

import (
	"sort"
	"strings"
)

var markers []string

func reg(s string) string {
	markers = append(markers, s)
	return s
}

var phoneMarkers []string

func regPhone(s string) string {
	phoneMarkers = append(phoneMarkers, s)
	return reg(s)
}

// Plaintexts stored through the proxy.
var (
	eAlice = reg("zq7m-alice@hushmark-one.test")
	pAlice = regPhone("+1 (555) 901-7731")
	eBob   = reg("zq7m-bob@hushmark-one.test")
	pBob   = regPhone("+1 (555) 901-7732")

	eAuto1 = reg("zq7m-auto1@hushmark-auto.test")
	pAuto1 = regPhone("+1 (555) 902-0001")
	eAuto2 = reg("zq7m-auto2@hushmark-auto.test")
	pAuto2 = regPhone("+1 (555) 902-0002")
	eAuto3 = reg("zq7m-auto3@hushmark-auto.test")
	eAuto4 = reg("zq7m-auto4@hushmark-auto.test")
	eAuto5 = reg("zq7m-auto5@hushmark-auto.test")

	eMulti1 = reg("zq7m-multi1@hushmark-multi.test")
	eMulti2 = reg("zq7m-multi2@hushmark-multi.test")
	eMulti3 = reg("zq7m-multi3@hushmark-multi.test")
	pMulti1 = regPhone("+1 (555) 903-0001")
	pMulti2 = regPhone("+1 (555) 903-0002")
	pMulti3 = regPhone("+1 (555) 903-0003")

	pNull = regPhone("+1 (555) 904-0120")

	eUpd1Old = reg("zq7m-upd1old@hushmark-old.test")
	eUpd1New = reg("zq7m-upd1new@hushmark-new.test")
	eUpd2Old = reg("zq7m-upd2old@hushmark-old.test")
	eUpd2New = reg("zq7m-upd2new@hushmark-new.test")
	eUpd3Old = reg("zq7m-upd3old@hushmark-old.test")
	eUpd3New = reg("zq7m-upd3new@hushmark-new.test")
	pUpd3Old = regPhone("+1 (555) 905-0003")
	pUpd3New = regPhone("+1 (555) 905-0103")
	eUpd4    = reg("zq7m-upd4@hushmark-old.test")
	eUpd5    = reg("zq7m-upd5@hushmark-old.test")

	eDel1 = reg("zq7m-del1@hushmark-del.test")
	eDel2 = reg("zq7m-del2@hushmark-del.test")

	eLook1 = reg("zq7m-look1@hushmark-look.test")
	pLook1 = regPhone("+1 (555) 906-2201")
	eLook2 = reg("zq7m-look2@hushmark-look.test")
	pLook2 = regPhone("+1 (555) 906-2202")
	eDup   = reg("zq7m-dup@hushmark-dup.test")
	pDigA  = regPhone("+1 (555) 906-2205")
	pDigB  = regPhone("1-555-906-2205")
	eNone  = reg("zq7m-nobody@hushmark-none.test")
	pFmt1  = regPhone("1 555 906 2201")
	pFmt2  = regPhone("15559062201")
	pFmt3  = regPhone("(555) 906-2201")

	eMask1 = reg("zq7m-mask1@hushmark-mask.test")
	pMask1 = regPhone("+1 (555) 907-4455")
	eMask2 = reg("zq7m-mask2@hushmark-mask.test")
	pMask2 = regPhone("+1 (555) 907-4466")
	eMask3 = reg("zq7m-mask3@hushmark-mask.test")

	// Round-trip plaintexts used by the per-driver sections of test/compat.
	_ = reg("zq7m-drvgo@hushmark-drv.test")
	_ = regPhone("+1 (555) 908-1001")
	_ = reg("zq7m-drvgo2@hushmark-drv.test")
	_ = regPhone("+1 (555) 908-1002")
	_ = reg("zq7m-drvphp@hushmark-drv.test")
	_ = regPhone("+1 (555) 908-2001")
	_ = reg("zq7m-drvphp2@hushmark-drv.test")
	_ = regPhone("+1 (555) 908-2002")
	_ = reg("zq7m-drvnode@hushmark-drv.test")
	_ = regPhone("+1 (555) 908-3001")
	_ = reg("zq7m-drvnode2@hushmark-drv.test")
	_ = regPhone("+1 (555) 908-3002")
)

// Plaintexts used only in statements that must be rejected.
var (
	rj = func() []string {
		var l []string
		for i := 1; i <= 120; i++ {
			l = append(l, reg("zq7m-rej"+itoa(i)+"@hushmark-rej.test"))
		}
		return l
	}()
	rjPhone = regPhone("+1 (555) 909-0001")
)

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

// allMarkerForms returns every marker plus its lower-cased form and, for phones, the digits-only form.
func allMarkerForms() []string {
	seen := map[string]bool{}
	add := func(s string) {
		if strings.TrimSpace(s) != "" {
			seen[s] = true
		}
	}
	for _, m := range markers {
		add(m)
		add(strings.ToLower(m))
	}
	for _, p := range phoneMarkers {
		if d := digitsOf(p); len(d) >= 10 {
			add(d)
		}
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// rejMarker hands out rejected-only plaintext number i (1-based).
func rejMarker(i int) string { return rj[i-1] }
