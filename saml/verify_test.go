package saml

import (
	"testing"

	"github.com/beevik/etree"
)

// TestText pins the contract of text. Signed values arrive here only after
// canonicalization, which goxmldsig strips of comments, so no end-to-end
// input reaches the refusals below. They stay as defense in depth, and this
// test keeps them honest.
func TestText(t *testing.T) {
	tests := []struct {
		xml     string
		want    string
		wantErr bool
	}{
		{`<a>ann@acme.com</a>`, "ann@acme.com", false},
		{`<a>  padded  </a>`, "padded", false},
		{`<a>one<![CDATA[two]]></a>`, "onetwo", false},
		{`<a/>`, "", false},
		{`<a>ann@acme.com<!---->.evil.example</a>`, "", true},
		{`<a>ann<b/>@acme.com</a>`, "", true},
		{`<a>ann<?pi x?></a>`, "", true},
	}
	for _, tt := range tests {
		doc := etree.NewDocument()
		if err := doc.ReadFromString(tt.xml); err != nil {
			t.Fatal(err)
		}
		got, err := text(doc.Root())
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("text(%s) = %q, %v; want %q, error %v", tt.xml, got, err, tt.want, tt.wantErr)
		}
	}
}
