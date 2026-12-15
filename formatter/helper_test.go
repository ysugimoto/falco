package formatter

import (
	"testing"

	"github.com/google/go-cmp/cmp"
)

func TestSplitChunkLines(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		lines    []string
		inString []bool
	}{
		{
			name:     "plain lines",
			input:    "a &&\nb",
			lines:    []string{"a &&", "b"},
			inString: []bool{false, false},
		},
		{
			name:     "long string spanning lines",
			input:    "a == {\"x\n  y\n\"} &&\nb",
			lines:    []string{"a == {\"x", "  y", "\"} &&", "b"},
			inString: []bool{false, true, true, false},
		},
		{
			name:     "custom delimiter is not closed by a bare quote and brace",
			input:    "a == {EOF\"x\n\"}\n\"EOF} &&\nb",
			lines:    []string{"a == {EOF\"x", "\"}", "\"EOF} &&", "b"},
			inString: []bool{false, true, true, false},
		},
		{
			name:     "short string containing a long string opener",
			input:    "a == \"{\" &&\nb",
			lines:    []string{"a == \"{\" &&", "b"},
			inString: []bool{false, false},
		},
		{
			// The trailing real long string fails the case if either comment
			// leaks past its line feed.
			name:     "line comments hide long string openers",
			input:    "a && // {\"\nb && # {\"\nc == {\"x\ny\"}",
			lines:    []string{"a && // {\"", "b && # {\"", "c == {\"x", "y\"}"},
			inString: []bool{false, false, false, true},
		},
		{
			name:     "block comment spanning lines hides long string openers",
			input:    "a && /* {\"\n {\" */ b &&\nc",
			lines:    []string{"a && /* {\"", " {\" */ b &&", "c"},
			inString: []bool{false, false, false},
		},
		{
			name:     "long string opened after a block comment closes",
			input:    "/* x */ {\"a\n\"}",
			lines:    []string{"/* x */ {\"a", "\"}"},
			inString: []bool{false, true},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lines, inString := splitChunkLines(tt.input)
			if diff := cmp.Diff(tt.lines, lines); diff != "" {
				t.Errorf("lines mismatch, diff=%s", diff)
			}
			if diff := cmp.Diff(tt.inString, inString); diff != "" {
				t.Errorf("inString mismatch, diff=%s", diff)
			}
		})
	}
}

func TestTrimMultipleLineFeeds(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		expect string
	}{
		{
			name:   "trim multiple line feed",
			input:  "\n\n\nfoo\n\nbar\n\n\nbaz",
			expect: "\n\nfoo\n\nbar\n\nbaz",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ret := trimMultipleLineFeeds(tt.input)
			if diff := cmp.Diff(ret, tt.expect); diff != "" {
				t.Errorf("result mismatch, diff=%s", diff)
			}
		})
	}
}

func TestFormatCommentCharacter(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		char   rune
		expect string
	}{
		{
			name:   "slash-style comment to sharp-style ",
			input:  "// foo bar baz",
			char:   '#',
			expect: "## foo bar baz",
		},
		{
			name:   "slash-style comment to slash-style ",
			input:  "// foo bar baz",
			char:   '/',
			expect: "// foo bar baz",
		},
		{
			name:   "inline-style comment to sharp-style ",
			input:  "/* foo bar baz */",
			char:   '#',
			expect: "/* foo bar baz */",
		},
		{
			name:   "mixed-style comment to sharp-style ",
			input:  "//# foo bar baz",
			char:   '#',
			expect: "### foo bar baz",
		},
		{
			name:   "sharp-style comment to slash-style ",
			input:  "## foo bar baz",
			char:   '/',
			expect: "// foo bar baz",
		},
		{
			name:   "sharp-style comment to sharp-style ",
			input:  "## foo bar baz",
			char:   '#',
			expect: "## foo bar baz",
		},
		{
			name:   "inline-style comment to slash-style ",
			input:  "/* foo bar baz */",
			char:   '/',
			expect: "/* foo bar baz */",
		},
		{
			name:   "mixed-style comment to slash-style ",
			input:  "//# foo bar baz",
			char:   '/',
			expect: "//# foo bar baz",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ret := formatCommentCharacter(tt.input, tt.char)
			if diff := cmp.Diff(ret, tt.expect); diff != "" {
				t.Errorf("result mismatch, diff=%s", diff)
			}
		})
	}
}
