package interpreter

import (
	"testing"

	"github.com/ysugimoto/falco/v2/interpreter/context"
	"github.com/ysugimoto/falco/v2/interpreter/value"
)

// A whitespace-only header value is not trimmed, so the header stays set
// wherever falco could otherwise lose track of an empty one: when copied by
// header.set, read in another case, and copied from req to bereq or from
// beresp to resp. Fastly keeps it set in all of these.
// ref: https://fiddle.fastly.dev/fiddle/096611c9
// ref: https://fiddle.fastly.dev/fiddle/6f58e09f
func TestWhitespaceOnlyHeaderStaysSet(t *testing.T) {
	vcl := `
sub vcl_recv {
  set req.http.W1 = "   ";
  header.set(req, "W2", "   ");
  header.set(req, "Copy", req.http.W1);
  if (req.http.Copy) { set req.http.P1 = "PRESENT"; } else { set req.http.P1 = "ABSENT"; }
  set req.http.x-w3 = "   ";
  if (req.http.X-W3) { set req.http.P2 = "PRESENT"; } else { set req.http.P2 = "ABSENT"; }
  return(pass);
}
sub vcl_pass {
  if (bereq.http.W1) { set bereq.http.P3 = "PRESENT"; } else { set bereq.http.P3 = "ABSENT"; }
  if (bereq.http.W2) { set bereq.http.P4 = "PRESENT"; } else { set bereq.http.P4 = "ABSENT"; }
}
sub vcl_fetch {
  set beresp.http.P3 = bereq.http.P3;
  set beresp.http.P4 = bereq.http.P4;
  header.set(beresp, "W5", "   ");
}
sub vcl_deliver {
  if (resp.http.W5) { set resp.http.P5 = "PRESENT"; } else { set resp.http.P5 = "ABSENT"; }
}`
	present := &value.String{Value: "PRESENT"}
	assertInterpreter(t, vcl, context.DeliverScope, map[string]value.Value{
		"req.http.P1":  present,
		"req.http.P2":  present,
		"resp.http.P3": present,
		"resp.http.P4": present,
		"resp.http.P5": present,
	}, false)
}
