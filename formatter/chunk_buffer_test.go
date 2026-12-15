package formatter

import (
	"bytes"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/ysugimoto/falco/v2/config"
)

func TestChunkBuffer(t *testing.T) {
	tests := []struct {
		name      string
		maxLength int
		input     []string
		expect    string
	}{
		{
			name:      "basic chunked string",
			maxLength: 80,
			input: []string{
				"lorem",
				"ipsum",
				"dolor",
				"sit",
				"amet,",
				"consectetur",
				"adipiscing",
				"elit,",
				"sed",
				"do",
				"eiusmod",
				"tempor",
				"incididunt",
				"ut",
				"labore",
				"et",
				"dolore",
				"magna",
				"aliqua",
			},
			expect: `lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor
incididunt ut labore et dolore magna aliqua`,
		},
		{
			name:      "no linefeed",
			maxLength: 80,
			input: []string{
				"lorem",
				"ipsum",
				"dolor",
				"sit",
				"amet,",
				"consectetur",
				"adipiscing",
				"elit,",
			},
			expect: `lorem ipsum dolor sit amet, consectetur adipiscing elit,`,
		},
		{
			// A chunk can carry its own line feeds: a long string like {"..."} spans as
			// many lines as it was written with. Its length is not a width on the line
			// it started on, so charging the whole of it against the line width folds
			// what comes after it for no reason.
			name:      "multi-line chunk does not consume the line width",
			maxLength: 40,
			input: []string{
				`{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
cc"}`,
				"var.x",
				"var.y",
			},
			expect: `{"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
cc"} var.x var.y`,
		},
		{
			// The column a multi-line chunk leaves behind is the width of the text
			// after its last line feed, so what follows is folded against that.
			// Counting the whole chunk folds here too, so this does not guard the
			// over-count; it guards against counting only the chunk's first line.
			name:      "multi-line chunk leaves the column at its last line",
			maxLength: 40,
			input: []string{
				`{"aaaa
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}`,
				"var.x",
			},
			expect: `{"aaaa
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
var.x`,
		},
		{
			// Whether a multi-line chunk fits is decided by its first line alone. It
			// has to follow another token to test that: a chunk first on the line
			// that is wrongly folded only gains a leading line feed, which
			// ChunkedString trims.
			name:      "multi-line chunk fits by its first line",
			maxLength: 40,
			input: []string{
				"var.y",
				`{"aaaa
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}`,
			},
			expect: `var.y {"aaaa
bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cb := newBuffer(&config.FormatConfig{
				LineWidth:   tt.maxLength,
				IndentWidth: 2,
			})
			for _, c := range tt.input {
				cb.Write(c, Token)
			}
			chunk := cb.ChunkedString(0, 0)
			if diff := cmp.Diff(tt.expect, chunk); diff != "" {
				t.Errorf("Result mismatch, diff=%s", diff)
			}
		})
	}
}

// Group and prefix chunks are the two that consume the chunks after them, and both
// have to consume all of them: a group up to the parenthesis that closes it, a prefix
// operator up to the end of its operand. A parenthesis left in the buffer is printed
// by nobody.
func TestChunkBufferGroupedExpression(t *testing.T) {
	type chunk struct {
		buffer string
		kind   ChunkType
	}
	tests := []struct {
		name   string
		input  []chunk
		expect string
	}{
		{
			name: "group",
			input: []chunk{
				{"(", Group},
				{"req.http.X-Foo", Token},
				{")", Group},
			},
			expect: `(req.http.X-Foo)`,
		},
		{
			name: "negated group",
			input: []chunk{
				{"!", Prefix},
				{"(", Group},
				{"req.http.X-Foo", Token},
				{")", Group},
			},
			expect: `!(req.http.X-Foo)`,
		},
		{
			name: "nested groups",
			input: []chunk{
				{"(", Group},
				{"(", Group},
				{"req.http.X-Foo", Token},
				{")", Group},
				{")", Group},
			},
			expect: `((req.http.X-Foo))`,
		},
		{
			name: "negated group followed by an infix operator",
			input: []chunk{
				{"!", Prefix},
				{"(", Group},
				{"req.http.X-Foo", Token},
				{")", Group},
				{"&&", Infix},
				{"req.http.X-Bar", Token},
			},
			expect: `!(req.http.X-Foo) && req.http.X-Bar`,
		},
		{
			name: "prefix operator on a single token",
			input: []chunk{
				{"!", Prefix},
				{"req.http.X-Foo", Token},
			},
			expect: `!req.http.X-Foo`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cb := newBuffer(&config.FormatConfig{
				LineWidth:   120,
				IndentWidth: 2,
			})
			for _, c := range tt.input {
				cb.Write(c.buffer, c.kind)
			}
			if diff := cmp.Diff(tt.expect, cb.ChunkedString(0, 0)); diff != "" {
				t.Errorf("Result mismatch, diff=%s", diff)
			}
		})
	}
}

func TestChunkBufferInExpression(t *testing.T) {
	tests := []struct {
		name      string
		maxLength int
		prefix    string
		input     []string
		expect    string
	}{
		{
			name:      "in set statement expression",
			maxLength: 80,
			prefix:    "set req.http.Value = ",
			input: []string{
				"req.http.Host",
				"req.http.X-Forwarded-Host",
				`if(req.http.Foo, "foo", "bar")`,
				`{"lorem ipsum dolor sit amet"}`,
			},
			expect: `set req.http.Value = req.http.Host req.http.X-Forwarded-Host
                     if(req.http.Foo, "foo", "bar")
                     {"lorem ipsum dolor sit amet"};`,
		},
		{
			// The last line of the string is exactly as wide as the prefix, so the
			// column it leaves equals the head width. Something is still on the line,
			// so what follows needs its separating space.
			name:      "multi-line chunk ending at the head column",
			maxLength: 80,
			prefix:    "set req.http.X = ",
			input: []string{
				`{"a
xxxxxxxxxxxxxxx"}`,
				"var.x",
			},
			expect: `set req.http.X = {"a
xxxxxxxxxxxxxxx"} var.x;`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			buf.WriteString(tt.prefix)
			cb := newBuffer(&config.FormatConfig{
				LineWidth:   tt.maxLength,
				IndentWidth: 2,
			})
			for _, c := range tt.input {
				cb.Write(c, Token)
			}
			chunk := cb.ChunkedString(0, buf.Len())
			buf.WriteString(chunk)
			buf.WriteString(";")
			if diff := cmp.Diff(tt.expect, buf.String()); diff != "" {
				t.Errorf("Result mismatch, diff=%s", diff)
			}
		})
	}
}
