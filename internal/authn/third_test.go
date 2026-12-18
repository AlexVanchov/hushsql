package authn

import (
	"net"
	"testing"
)

type strAddr string

func (a strAddr) Network() string { return "tcp" }
func (a strAddr) String() string  { return string(a) }

// Link-local neighbours choose their own interface id: one key per /64 and zone.
func TestThirdSourceKeyOfZonedAddresses(t *testing.T) {
	key := func(s string) string { return SourceKey(strAddr(s)) }
	if a, b := key("[fe80::1%eth0]:5000"), key("[fe80::dead:beef%eth0]:6000"); a != b {
		t.Errorf("two addresses of one link-local /64 have the keys %q and %q", a, b)
	}
	if a, b := key("[fe80::1%eth0]:5000"), key("[fe80::1%eth1]:5000"); a == b {
		t.Errorf("two zones share the key %q", a)
	}
	if a, b := key("[fe80::1%eth0]:5000"), key("[fe80::1]:5000"); a == b {
		t.Errorf("a zoned and an unzoned address share the key %q", a)
	}
	tcp := &net.TCPAddr{IP: net.ParseIP("fe80::1234"), Port: 1, Zone: "eth0"}
	if a, b := SourceKey(tcp), key("[fe80::1%eth0]:5000"); a != b {
		t.Errorf("TCPAddr with a zone: %q, want %q", a, b)
	}
	for in, want := range map[string]string{
		"192.0.2.7:1": "192.0.2.7", "[2001:db8:1:2:3:4:5:6]:1": "2001:db8:1:2::", "[::ffff:192.0.2.7]:1": "192.0.2.7",
	} {
		if got := key(in); got != want {
			t.Errorf("%s: %q, want %q", in, got, want)
		}
	}
}
