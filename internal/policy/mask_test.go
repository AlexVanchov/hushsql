package policy

import "testing"

func TestMask(t *testing.T) {
	cases := []struct {
		kind, in, want string
	}{
		{"email", "alice@example.com", "***@example.com"},
		{"email", "a@b", "***@b"},
		{"email", "@example.com", "***@example.com"},
		{"email", `"a@b"@example.com`, "***@example.com"},
		{"email", "zoë@exämple.de", "***@exämple.de"},
		{"email", "no-at-sign", "****"},
		{"email", "alice@", "****"},
		{"email", "", "****"},
		{"last4", "4111111111111111", "****1111"},
		{"last4", "1234", "****"},
		{"last4", "12345", "****2345"},
		{"last4", "123", "****"},
		{"last4", "", "****"},
		{"last4", "ab東京都庁", "****東京都庁"},
		{"last4", "東京都", "****"},
		{"last4", "東京都庁", "****"},
		{"last4", "x€€€€", "****€€€€"},
		{"full", "secret", "****"},
		{"", "secret", "****"},
		{"unknown", "secret", "****"},
		{"EMAIL", "alice@example.com", "****"},
	}
	for _, tc := range cases {
		t.Run(tc.kind+"/"+tc.in, func(t *testing.T) {
			if got := Mask(tc.kind, tc.in); got != tc.want {
				t.Fatalf("Mask(%q, %q) = %q, want %q", tc.kind, tc.in, got, tc.want)
			}
		})
	}
}
