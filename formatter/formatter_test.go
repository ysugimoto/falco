package formatter

import (
	"io/ioutil"
	"os"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/ysugimoto/falco/v2/config"
	"github.com/ysugimoto/falco/v2/lexer"
	"github.com/ysugimoto/falco/v2/parser"
)

func assert(t *testing.T, input, expect string, conf *config.FormatConfig) string {
	c := &config.FormatConfig{
		IndentWidth:          2,
		IndentStyle:          "space",
		TrailingCommentWidth: 2,
		LineWidth:            120,
	}
	if conf != nil {
		c = conf
	}
	vcl, err := parser.New(lexer.NewFromString(input)).ParseVCL()
	if err != nil {
		t.Errorf("Unexpected parser error: %s", err)
		return ""
	}
	ret := New(c).Format(vcl)
	v, _ := ioutil.ReadAll(ret)
	if diff := cmp.Diff(string(v), expect); diff != "" {
		t.Errorf("Format result has diff: %s", diff)
	}
	return string(v) // return formatted result for debugging
}

// Same as assert, for a snippet: statements with no declaration around them, which
// the parser recognizes and reports as ast.VCL.IsSnippet.
func assertSnippet(t *testing.T, input, expect string, conf *config.FormatConfig) string {
	c := &config.FormatConfig{
		IndentWidth:          2,
		IndentStyle:          "space",
		TrailingCommentWidth: 2,
		LineWidth:            120,
	}
	if conf != nil {
		c = conf
	}
	vcl, err := parser.New(lexer.NewFromString(input)).ParseVCLOrSnippet()
	if err != nil {
		t.Errorf("Unexpected parser error: %s", err)
		return ""
	}
	if !vcl.IsSnippet {
		t.Errorf("Input was not parsed as a snippet")
		return ""
	}
	ret := New(c).Format(vcl)
	if ret == nil {
		t.Errorf("Format returned nil for a snippet")
		return ""
	}
	v, _ := ioutil.ReadAll(ret)
	if diff := cmp.Diff(string(v), expect); diff != "" {
		t.Errorf("Format result has diff: %s", diff)
	}
	return string(v) // return formatted result for debugging
}

func BenchmarkFormatter(b *testing.B) {
	b.ResetTimer()

	c := &config.FormatConfig{
		IndentWidth:              2,
		TrailingCommentWidth:     2,
		IndentStyle:              "space",
		SortDeclarationProperty:  true,
		AlignDeclarationProperty: true,
		AlwaysNextLineElseIf:     true,
	}
	fp, err := os.Open("../examples/formatter/formatter.vcl")
	if err != nil {
		b.Errorf("File open error: %s", err)
		return
	}
	defer fp.Close()

	vcl, err := parser.New(lexer.New(fp)).ParseVCL()
	if err != nil {
		b.Errorf("Unexpected parser error: %s", err)
		return
	}

	for b.Loop() {
		New(c).Format(vcl)
	}
}

func TestFormatComment(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		conf   *config.FormatConfig
		expect string
	}{
		{
			name: "Regular comment",
			input: `sub recv {
// This is a single comment
return(pass);
}`,
			expect: `sub recv {
  // This is a single comment
  return(pass);
}
`,
			conf: &config.FormatConfig{
				CommentStyle:               "slash",
				IndentWidth:                2,
				IndentStyle:                "space",
				ReturnStatementParenthesis: true,
			},
		},
		{
			name: "Sharp comment restyled as a slash comment",
			input: `sub recv {
# This is a sharp comment
return(pass);
}`,
			expect: `sub recv {
  // This is a sharp comment
  return(pass);
}
`,
			conf: &config.FormatConfig{
				CommentStyle:               "slash",
				IndentWidth:                2,
				IndentStyle:                "space",
				ReturnStatementParenthesis: true,
			},
		},
		{
			name: "#FASTLY macro keeps its sharp under slash style",
			input: `sub vcl_recv {
#FASTLY recv
# This is a sharp comment
return(pass);
}`,
			expect: `sub vcl_recv {
#FASTLY recv
  // This is a sharp comment
  return(pass);
}
`,
			conf: &config.FormatConfig{
				CommentStyle:               "slash",
				IndentWidth:                2,
				IndentStyle:                "space",
				ReturnStatementParenthesis: true,
			},
		},
		{
			name: "Comment starting with #FASTLY",
			input: `sub recv {
#FASTLY recv
return(pass);
}`,
			expect: `sub recv {
#FASTLY recv
  return(pass);
}
`,
			conf: &config.FormatConfig{
				CommentStyle:               "sharp",
				IndentWidth:                2,
				IndentStyle:                "space",
				ReturnStatementParenthesis: true,
			},
		},
		{
			name: "Multiple comments",
			input: `sub recv {
# Regular comment 1
#FASTLY recv
  # Regular comment 2
return(pass);
}`,
			expect: `sub recv {
  ## Regular comment 1
#FASTLY recv
  ## Regular comment 2
  return(pass);
}
`,
			conf: &config.FormatConfig{
				CommentStyle:               "sharp",
				IndentWidth:                2,
				IndentStyle:                "space",
				ReturnStatementParenthesis: true,
			},
		},
		{
			name: "#FASTLY macro with blank line after",
			input: `sub vcl_hit {
#FASTLY hit

  if (!obj.cacheable) {
    return(pass);
  }
  return(deliver);
}`,
			expect: `sub vcl_hit {
#FASTLY hit

  if (!obj.cacheable) {
    return(pass);
  }
  return(deliver);
}
`,
			conf: &config.FormatConfig{
				CommentStyle:               "sharp",
				IndentWidth:                2,
				IndentStyle:                "space",
				ReturnStatementParenthesis: true,
			},
		},
		{
			name: "Comment at block start with blank line after",
			input: `sub test {
  # First comment

  set req.http.Foo = "bar";
}`,
			expect: `sub test {
  ## First comment

  set req.http.Foo = "bar";
}
`,
			conf: &config.FormatConfig{
				CommentStyle:               "sharp",
				IndentWidth:                2,
				IndentStyle:                "space",
				ReturnStatementParenthesis: true,
			},
		},
		{
			name: "Blank line between statements preserved",
			input: `sub test {
  set req.http.Foo = "bar";

  set req.http.Baz = "qux";
}`,
			expect: `sub test {
  set req.http.Foo = "bar";

  set req.http.Baz = "qux";
}
`,
			conf: &config.FormatConfig{
				CommentStyle:               "sharp",
				IndentWidth:                2,
				IndentStyle:                "space",
				ReturnStatementParenthesis: true,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert(t, tt.input, tt.expect, tt.conf)
		})
	}
}

func TestFormatMultiLineStringConcatenation(t *testing.T) {
	// A long string spans the lines it was written with, so its length is not a
	// width on the line it started on. Charging the whole of it against the line
	// width folds the concatenation that follows, and in embedded HTML that puts
	// a line break in the middle of a tag.
	input := `sub vcl_error {
  declare local var.url STRING;
  declare local var.html STRING;
  set var.url = "https://example.com";
  set var.html = {"<!DOCTYPE html>
<html lang="en">
<head>
  <meta http-equiv="Refresh" content="0; url="} var.url {""/>
</head>
</html>"};
  synthetic var.html;
}`
	expect := `sub vcl_error {
  declare local var.url STRING;
  declare local var.html STRING;
  set var.url = "https://example.com";
  set var.html = {"<!DOCTYPE html>
<html lang="en">
<head>
  <meta http-equiv="Refresh" content="0; url="} + var.url + {""/>
</head>
</html>"};
  synthetic var.html;
}
`
	conf := &config.FormatConfig{
		IndentWidth:          2,
		IndentStyle:          "space",
		LineWidth:            120,
		ExplicitStringConcat: true,
	}
	formatted := assert(t, input, expect, conf)
	assert(t, formatted, expect, conf)
}

func TestFormatBoilerplateFile(t *testing.T) {
	// Test that formatting boilerplate.vcl doesn't change it, as
	// it's already formatted in the official Fastly style.
	//
	// comment_style is left unset here on purpose. Fastly writes that file with a
	// single "#", and a line comment's mark is two characters, so asking for either
	// style rewrites those comments by design -- which is what
	// TestFormatBoilerplateFileCommentStyle covers. Coercion off, the file is a
	// fixed point.
	c := &config.FormatConfig{
		IndentWidth:                2,
		IndentStyle:                "space",
		TrailingCommentWidth:       1,
		LineWidth:                  -1,
		ReturnStatementParenthesis: true,
	}

	fp, err := os.Open("../examples/formatter/boilerplate.vcl")
	if err != nil {
		t.Fatalf("File open error: %s", err)
	}
	defer fp.Close()

	originalContent, err := ioutil.ReadAll(fp)
	if err != nil {
		t.Fatalf("Failed to read file: %s", err)
	}

	// Reset file pointer for parsing
	fp.Seek(0, 0)

	vcl, err := parser.New(lexer.New(fp)).ParseVCL()
	if err != nil {
		t.Fatalf("Unexpected parser error: %s", err)
	}

	formatted := New(c).Format(vcl)
	formattedContent, err := ioutil.ReadAll(formatted)
	if err != nil {
		t.Fatalf("Failed to read formatted output: %s", err)
	}

	if diff := cmp.Diff(string(originalContent), string(formattedContent)); diff != "" {
		t.Errorf("Formatting boilerplate.vcl changed the file (should be idempotent):\n%s", diff)
	}
}

func TestFormatBoilerplateFileCommentStyle(t *testing.T) {
	// Fastly's boilerplate holds both kinds of sharp -- ordinary comments and
	// #FASTLY macros -- so it is the file to state the property on: after
	// formatting, every comment carries the configured mark and every macro is
	// exactly as it was written.
	tests := []struct {
		style string
		mark  string
	}{
		{style: config.CommentStyleSharp, mark: "##"},
		{style: config.CommentStyleSlash, mark: "//"},
	}

	for _, tt := range tests {
		t.Run(tt.style, func(t *testing.T) {
			c := &config.FormatConfig{
				IndentWidth:                2,
				IndentStyle:                "space",
				TrailingCommentWidth:       1,
				LineWidth:                  -1,
				CommentStyle:               tt.style,
				ReturnStatementParenthesis: true,
			}

			raw, err := os.ReadFile("../examples/formatter/boilerplate.vcl")
			if err != nil {
				t.Fatalf("File open error: %s", err)
			}

			vcl, err := parser.New(lexer.NewFromString(string(raw))).ParseVCL()
			if err != nil {
				t.Fatalf("Unexpected parser error: %s", err)
			}
			formatted, err := ioutil.ReadAll(New(c).Format(vcl))
			if err != nil {
				t.Fatalf("Failed to read formatted output: %s", err)
			}

			comments := 0
			macros := 0
			for line := range strings.SplitSeq(string(formatted), "\n") {
				trimmed := strings.TrimSpace(line)
				switch {
				case strings.HasPrefix(trimmed, "#FASTLY"):
					macros++
					if !strings.Contains(string(raw), trimmed) {
						t.Errorf("macro was rewritten: %q", trimmed)
					}
				case strings.HasPrefix(trimmed, "#"), strings.HasPrefix(trimmed, "/"):
					comments++
					if !strings.HasPrefix(trimmed, tt.mark+" ") {
						t.Errorf("comment does not carry the %q mark: %q", tt.mark, trimmed)
					}
				}
			}
			if comments == 0 || macros == 0 {
				t.Fatalf("expected comments and macros, got %d and %d", comments, macros)
			}

			// The output has to be VCL the parser accepts, which a mark of one
			// character is not, and formatting it again has to be a no-op.
			again, err := parser.New(lexer.NewFromString(string(formatted))).ParseVCL()
			if err != nil {
				t.Fatalf("Formatted output does not parse: %s", err)
			}
			twice, err := ioutil.ReadAll(New(c).Format(again))
			if err != nil {
				t.Fatalf("Failed to read formatted output: %s", err)
			}
			if diff := cmp.Diff(string(formatted), string(twice)); diff != "" {
				t.Errorf("Formatting is not idempotent:\n%s", diff)
			}
		})
	}
}

func TestFormatGeneratedFile(t *testing.T) {
	// Test that formatting generated.vcl produces the expected output.
	// The original file is Fastly "generated VCL" which uses different conventions,
	// so we compare against a pre-formatted expected output file.
	c := &config.FormatConfig{
		IndentWidth:                2,
		IndentStyle:                "space",
		TrailingCommentWidth:       1,
		LineWidth:                  120,
		CommentStyle:               "sharp",
		ReturnStatementParenthesis: true,
	}

	fp, err := os.Open("../examples/formatter/generated.vcl")
	if err != nil {
		t.Fatalf("File open error: %s", err)
	}
	defer fp.Close()

	vcl, err := parser.New(lexer.New(fp)).ParseVCL()
	if err != nil {
		t.Fatalf("Unexpected parser error: %s", err)
	}

	formatted := New(c).Format(vcl)
	formattedContent, err := ioutil.ReadAll(formatted)
	if err != nil {
		t.Fatalf("Failed to read formatted output: %s", err)
	}

	expectedPath := "../examples/formatter/generated-formatted.vcl"
	expectedContent, err := os.ReadFile(expectedPath)
	if err != nil {
		// If expected file doesn't exist, create it
		if os.IsNotExist(err) {
			if err := os.WriteFile(expectedPath, formattedContent, 0644); err != nil {
				t.Fatalf("Failed to write expected file: %s", err)
			}
			t.Logf("Created expected file: %s", expectedPath)
			return
		}
		t.Fatalf("Failed to read expected file: %s", err)
	}

	if diff := cmp.Diff(string(expectedContent), string(formattedContent)); diff != "" {
		t.Errorf("Formatting generated.vcl produced unexpected output:\n%s", diff)
	}
}

// A Fastly custom snippet is a piece of VCL with no declaration around it. The
// parser has recognized that shape since ParseVCLOrSnippet was added, but the
// formatter did not, and returned a nil io.Reader for it.
func TestFormatSnippet(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		expect string
		conf   *config.FormatConfig
	}{
		{
			name: "statements at the top level",
			input: `set req.http.Foo    =  "bar";
   set req.http.Bar = "baz";`,
			expect: `set req.http.Foo = "bar";
set req.http.Bar = "baz";
`,
		},
		{
			name: "nested statements are indented from zero",
			input: `if (req.http.Foo == "bar") {
set req.http.Bar = "baz";
}`,
			expect: `if (req.http.Foo == "bar") {
  set req.http.Bar = "baz";
}
`,
		},
		{
			name: "empty line between statements is kept",
			input: `set req.http.Foo = "bar";

set req.http.Bar = "baz";`,
			expect: `set req.http.Foo = "bar";

set req.http.Bar = "baz";
`,
		},
		{
			name: "comments are kept, including the one after the last statement",
			input: `# START SNIPPET redirect.vcl

set req.http.Foo = "bar";  // why

# END SNIPPET redirect.vcl`,
			expect: `# START SNIPPET redirect.vcl

set req.http.Foo = "bar";  // why

# END SNIPPET redirect.vcl
`,
		},
		{
			// Fastly accepts a label as the last statement of a snippet:
			// https://fiddle.fastly.dev/fiddle/29bee221
			name: "goto label as the last statement is kept",
			input: `if (req.http.Foo) {
  goto done;
}
set req.http.Bar = "baz";
done:`,
			expect: `if (req.http.Foo) {
  goto done;
}
set req.http.Bar = "baz";
done:
`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assertSnippet(t, tt.input, tt.expect, tt.conf)
		})
	}
}

// A comment at the end of a file has no statement to be the leading comment of, so
// it was dropped. Snippets commonly end with one.
func TestFormatKeepsCommentAfterTheLastDeclaration(t *testing.T) {
	input := `sub vcl_recv {
  set req.http.Foo = "bar";
}

# END SNIPPET redirect.vcl`

	expect := `sub vcl_recv {
  set req.http.Foo = "bar";
}

# END SNIPPET redirect.vcl
`

	assert(t, input, expect, nil)
}

// A file with only comments has no declaration for its comments to follow, so no
// empty line should be put before them.
func TestFormatCommentOnlyFile(t *testing.T) {
	input := `# @scope: recv
# nothing here yet
`

	assert(t, input, input, nil)
}
