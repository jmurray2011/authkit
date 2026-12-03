package passkey

import (
	"encoding/hex"
	"errors"
	"testing"
)

func TestDecodeCBOR(t *testing.T) {
	ok := []struct {
		hex  string
		want any
	}{
		{"00", int64(0)},
		{"1864", int64(100)},
		{"20", int64(-1)},
		{"3903e7", int64(-1000)},
		{"4401020304", []byte{1, 2, 3, 4}},
		{"6161", "a"},
		{"f4", false},
		{"f5", true},
		{"f6", nil},
	}
	for _, tt := range ok {
		b, _ := hex.DecodeString(tt.hex)
		v, n, err := decodeCBOR(b)
		if err != nil || n != len(b) {
			t.Errorf("decodeCBOR(%s) = %v, %d, %v", tt.hex, v, n, err)
			continue
		}
		if bs, isBytes := tt.want.([]byte); isBytes {
			if string(v.([]byte)) != string(bs) {
				t.Errorf("decodeCBOR(%s) = %v", tt.hex, v)
			}
		} else if v != tt.want {
			t.Errorf("decodeCBOR(%s) = %v, want %v", tt.hex, v, tt.want)
		}
	}

	bad := map[string]string{
		"empty":                      "",
		"truncated length":           "19",
		"byte string past end":       "4501",
		"indefinite byte string":     "5f4101ff",
		"indefinite map":             "bf6161 01ff",
		"half float 20 is not false": "f90014",
		"single float":               "fa3f800000",
		"tag":                        "c0 6161",
		"duplicate int keys":         "a2 01 00 01 00",
		"duplicate text keys":        "a2 6161 00 6161 00",
		"array key":                  "a1 80 00",
		"invalid UTF-8":              "62 c3 28",
		"huge array":                 "9b ffffffffffffffff",
		"huge map":                   "bb 7fffffffffffffff",
		"integer overflow":           "1b ffffffffffffffff",
		"deep nesting":               "81818181818181818181 00",
	}
	for name, h := range bad {
		b, err := hex.DecodeString(stripSpaces(h))
		if err != nil {
			t.Fatalf("%s: bad hex", name)
		}
		if _, _, err := decodeCBOR(b); !errors.Is(err, errCBOR) {
			t.Errorf("%s: decodeCBOR error = %v, want errCBOR", name, err)
		}
	}
}

func stripSpaces(s string) string {
	out := make([]byte, 0, len(s))
	for i := range len(s) {
		if s[i] != ' ' {
			out = append(out, s[i])
		}
	}
	return string(out)
}

func FuzzDecodeCBOR(f *testing.F) {
	for _, h := range []string{"a201020326", "a3636677646e6f6e65", "9f01ff", "5bffffffffffffffff", "f90014"} {
		b, _ := hex.DecodeString(h)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		_, n, err := decodeCBOR(b)
		if err == nil && (n <= 0 || n > len(b)) {
			t.Fatalf("decodeCBOR used %d of %d bytes", n, len(b))
		}
	})
}

func FuzzParseAuthData(f *testing.F) {
	f.Add(make([]byte, 37), true)
	f.Add(make([]byte, 60), false)
	f.Fuzz(func(t *testing.T, b []byte, attested bool) {
		ad, err := parseAuthData(b, attested)
		if err != nil {
			return
		}
		if attested && (len(ad.credID) == 0 || len(ad.publicKey) == 0) {
			t.Fatal("attested data parsed without a credential")
		}
		_, _ = parseCOSEKey(ad.publicKey)
	})
}
