package interpreter

import (
	"testing"

	"github.com/ysugimoto/falco/v2/interpreter/context"
	"github.com/ysugimoto/falco/v2/interpreter/value"
)

// The parser decodes %XX in "..." literals but not in long strings, so the
// same text reaches urlencode/urldecode as different bytes. The long-string
// cases are Fastly's results from https://fiddle.fastly.dev/fiddle/7a8cc8d1
func TestUrlCodecStringLiterals(t *testing.T) {
	vcl := `
sub vcl_recv {
	set req.http.enc-quoted = urlencode("%41");
	set req.http.enc-long = urlencode({"%41"});
	set req.http.dec-long = urldecode({"hello%20world+!"});
	set req.http.dec-cut = urldecode({"%41%2"});
	set req.http.dec-invalid = urldecode({"a%zz"});
	set req.http.round-trip = urldecode(urlencode({"a%26b c+"}));
}`
	assertInterpreter(t, vcl, context.RecvScope, map[string]value.Value{
		// Derived: the parser turns "%41" into "A", which urlencode leaves alone
		"req.http.enc-quoted":  &value.String{Value: "A"},
		"req.http.enc-long":    &value.String{Value: "%2541"},
		"req.http.dec-long":    &value.String{Value: "hello world !"},
		"req.http.dec-cut":     &value.String{Value: "A"},
		"req.http.dec-invalid": &value.String{IsNotSet: true},
		"req.http.round-trip":  &value.String{Value: "a%26b c+"},
	}, false)
}
