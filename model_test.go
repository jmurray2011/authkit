package authkit

import (
	"strings"
	"testing"
)

func TestEmailDomain(t *testing.T) {
	tests := []struct {
		addr string
		want string
	}{
		{"ann@acme.com", "acme.com"},
		{"Ann@ACME.Com", "acme.com"},
		{"a+tag@sub.acme.com", "sub.acme.com"},
		{"", ""},
		{"acme.com", ""},
		{"@acme.com", ""},
		{"ann@", ""},
		{"ann@acme.com@evil.example", ""},
		{"ann@acme.com.", ""},
		{"ann@.acme.com", ""},
		{"ann@acme..com", ""},
		{" ann@acme.com", ""},
		{"ann@acme.com\n", ""},
		{"Ann <ann@acme.com>", ""},
		{`"ann@x"@acme.com`, ""},
		{"ann@[127.0.0.1]", ""},
		{"ann@Kcme.com", ""}, // Kelvin sign folds to "k"
		{"ann@xn--bcher-kva.example", "xn--bcher-kva.example"},
	}
	for _, tt := range tests {
		if got := emailDomain(tt.addr); got != tt.want {
			t.Errorf("emailDomain(%q) = %q, want %q", tt.addr, got, tt.want)
		}
	}
}

func FuzzEmailDomain(f *testing.F) {
	for _, s := range []string{"ann@acme.com", "a@b@c", "Ann <a@b>", "a@b.", "x@K.com"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, addr string) {
		d := emailDomain(addr)
		if d == "" {
			return
		}
		if strings.Count(addr, "@") != 1 {
			t.Fatalf("emailDomain(%q) = %q, but address has %d @ signs", addr, d, strings.Count(addr, "@"))
		}
		if d != strings.ToLower(d) {
			t.Fatalf("emailDomain(%q) = %q, not lower-cased", addr, d)
		}
		if !strings.EqualFold(addr[strings.IndexByte(addr, '@')+1:], d) {
			t.Fatalf("emailDomain(%q) = %q, not the address's domain", addr, d)
		}
	})
}

func TestControlsEmail(t *testing.T) {
	o := Org{Domains: []string{"acme.com", "ACME.io"}}
	tests := []struct {
		addr string
		want bool
	}{
		{"ann@acme.com", true},
		{"ann@acme.io", true},
		{"ann@eu.acme.com", false},
		{"ann@acme.com.evil.example", false},
		{"ann@notacme.com", false},
		{"not-an-email", false},
	}
	for _, tt := range tests {
		if got := o.ControlsEmail(tt.addr); got != tt.want {
			t.Errorf("ControlsEmail(%q) = %v, want %v", tt.addr, got, tt.want)
		}
	}
	if (Org{}).ControlsEmail("ann@acme.com") {
		t.Error("zero Org controls an email")
	}
	if (Org{Domains: []string{"K.com"}}).ControlsEmail("ann@k.com") {
		t.Error("non-ASCII verified domain folded onto an ASCII one")
	}
}
