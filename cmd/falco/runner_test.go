package main

import (
	"bytes"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"testing/iotest"

	"github.com/ysugimoto/falco/v2/config"
	"github.com/ysugimoto/falco/v2/interpreter"
	icontext "github.com/ysugimoto/falco/v2/interpreter/context"
	"github.com/ysugimoto/falco/v2/linter"
	"github.com/ysugimoto/falco/v2/resolver"
	"github.com/ysugimoto/falco/v2/snippet/terraform"
)

type RepoExampleTestMetadata struct {
	name     string
	fileName string
	errors   int
	warnings int
	infos    int
	runError bool
}

func loadRepoExampleTestMetadata() []RepoExampleTestMetadata {
	ret := []RepoExampleTestMetadata{
		{
			name:     "example 1",
			fileName: "../../examples/linter/default01.vcl",
			errors:   0,
			warnings: 0,
			infos:    0,
		},
		{
			name:     "example 2",
			fileName: "../../examples/linter/default02.vcl",
			errors:   1,
			warnings: 0,
			infos:    0,
			runError: true,
		},
		{
			name:     "example 3",
			fileName: "../../examples/linter/default03.vcl",
			errors:   0,
			warnings: 0,
			infos:    2,
		},
		{
			name:     "example 4",
			fileName: "../../examples/linter/default04.vcl",
			errors:   0,
			warnings: 0,
			infos:    1,
		},
		{
			name:     "undocumented",
			fileName: "../../examples/linter/undocumented.vcl",
			errors:   0,
			warnings: 0,
			infos:    0,
		},
	}

	// Run custom linter testing only in CI env
	if v := os.Getenv("CI"); v != "" {
		ret = append(ret, RepoExampleTestMetadata{
			name:     "run custom linter",
			fileName: "../../examples/linter/custom_linter.vcl",
			errors:   0,
			warnings: 0,
			infos:    0,
		})
	}

	return ret
}

func loadFromTfJson(fileName string, t *testing.T) ([]resolver.Resolver, *terraform.TerraformFetcher) {
	buf, err := os.ReadFile(fileName)
	if err != nil {
		t.Fatalf("Unexpected error %s reading file %s ", fileName, err)
	}

	services, err := terraform.ParseStdin(bytes.NewReader(buf))
	if err != nil {
		t.Fatalf("Unexpected error %s unarshalling %s ", fileName, err)
	}

	rslv := resolver.NewTerraformResolver(services)
	f := terraform.NewTerraformFetcher(services)
	return rslv, f
}

func TestResolveExternalWithExternalProperties(t *testing.T) {
	files := []string{
		"../../snippet/terraform/data/terraform-valid.json",
		"../../snippet/terraform/data/terraform-valid-weird-name.json",
	}
	for _, fileName := range files {
		rslv, f := loadFromTfJson(fileName, t)
		c := &config.Config{
			Linter: &config.LinterConfig{
				VerboseWarning: true,
			},
		}
		ret, err := NewRunner(c, f).Run(rslv[0])
		if err != nil {
			t.Fatalf("Unexpected Run() error: %s", err)
		}
		if ret.Infos > 0 {
			t.Errorf("Infos expects 0, got %d", ret.Infos)
		}
		if ret.Warnings != 0 {
			t.Errorf("Warning expects 0, got %d", ret.Warnings)
		}
		if ret.Errors > 0 {
			t.Errorf("Errors expects 0, got %d", ret.Errors)
		}
	}
}

func TestResolveExternalWithNoExternalProperties(t *testing.T) {
	fileName := "../../snippet/terraform/data/terraform-empty.json"
	rslv, f := loadFromTfJson(fileName, t)
	c := &config.Config{
		Linter: &config.LinterConfig{
			VerboseWarning: true,
		},
	}
	ret, err := NewRunner(c, f).Run(rslv[0])
	if err != nil {
		t.Fatalf("Unexpected Run() error: %s", err)
	}
	if ret.Infos > 0 {
		t.Errorf("Infos expects 0, got %d", ret.Infos)
	}
	if ret.Warnings != 0 {
		t.Errorf("Warning expects 0, got %d", ret.Warnings)
	}
	if ret.Errors > 0 {
		t.Errorf("Errors expects 0, got %d", ret.Errors)
	}
}

func TestResolveWithDuplicateDeclarations(t *testing.T) {
	fileName := "../../snippet/terraform/data/terraform-duplicate.json"
	rslv, f := loadFromTfJson(fileName, t)
	c := &config.Config{
		Linter: &config.LinterConfig{
			VerboseWarning: true,
		},
	}
	ret, err := NewRunner(c, f).Run(rslv[0])
	if err != nil {
		t.Fatalf("Unexpected Run() error: %s", err)
	}

	if ret.Errors != 1 {
		t.Errorf("Errors expects 1, got %d", ret.Errors)
	}
}

func TestResolveModulesWithVCLExtension(t *testing.T) {
	fileName := "../../snippet/terraform/data/terraform-modules-extension.json"
	rslv, f := loadFromTfJson(fileName, t)
	c := &config.Config{
		Linter: &config.LinterConfig{
			VerboseWarning: true,
		},
	}

	ret, err := NewRunner(c, f).Run(rslv[0])
	if err != nil {
		t.Fatalf("Unexpected Run() error: %s", err)
	}

	if ret.Errors > 0 {
		t.Errorf("Errors expects 0, got %d", ret.Errors)
	}
}

func TestResolveModulesWithoutVCLExtension(t *testing.T) {
	fileName := "../../snippet/terraform/data/terraform-modules-without-extension.json"
	rslv, f := loadFromTfJson(fileName, t)
	c := &config.Config{
		Linter: &config.LinterConfig{
			VerboseWarning: true,
		},
	}

	ret, err := NewRunner(c, f).Run(rslv[0])
	if err != nil {
		t.Fatalf("Unexpected Run() error: %s", err)
	}

	if ret.Errors > 0 {
		t.Errorf("Errors expects 0, got %d", ret.Errors)
	}
}

func TestTesterWithTerraform(t *testing.T) {
	fileName := "../../snippet/terraform/data/terraform-valid.json"
	rslv, f := loadFromTfJson(fileName, t)
	c := &config.Config{
		Linter: &config.LinterConfig{
			VerboseWarning: true,
		},
		Testing: &config.TestConfig{
			IncludePaths: []string{"../../snippet/terraform/testing/"},
			Filter:       "*.test.vcl",
		},
	}

	res, err := NewRunner(c, f).Test(rslv[0])
	if err != nil {
		t.Fatalf("Unexpected Run() error: %s", err)
	}
	if res.Statistics.Fails > 0 || res.Statistics.Passes != 1 {
		t.Errorf("Expected 0 failures and 1 pass, got %d failures and %d passes", res.Statistics.Fails, res.Statistics.Passes)
	}
}

func TestResolveModulesWithAclEntriesAndDictionaryItems(t *testing.T) {
	fileName := "../../snippet/terraform/data/terraform-entry-items.json"
	rslv, f := loadFromTfJson(fileName, t)
	c := &config.Config{
		Linter: &config.LinterConfig{
			VerboseWarning: true,
		},
	}

	ret, err := NewRunner(c, f).Run(rslv[0])
	if err != nil {
		t.Fatalf("Unexpected Run() error: %s", err)
	}

	if ret.Errors > 0 {
		t.Errorf("Errors expects 0, got %d", ret.Errors)
	}
}

// Tests for all the example code in the repo to make sure we don't accidentally
// break those as they are the first thing someone might try on the repo.

// Test cases for when the command runs in stdout mode (no -json flag set)
func TestRepositoryExamples(t *testing.T) {
	tests := loadRepoExampleTestMetadata()
	c := &config.Config{
		Linter: &config.LinterConfig{
			VerboseWarning:    true,
			IgnoreSubroutines: []string{"vcl_pipe"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolvers, err := resolver.NewFileResolvers(tt.fileName, c.IncludePaths)
			if err != nil {
				t.Errorf("Unexpected resolver creation error: %s", err)
				return
			}

			ret, err := NewRunner(c, nil).Run(resolvers[0])
			if err != nil {
				if !tt.runError {
					t.Errorf("Unexpected runner error: %s", err)
				}
				return
			}

			if ret.Infos != tt.infos {
				t.Errorf("Infos expects %d, got %d", tt.infos, ret.Infos)
			}
			if ret.Warnings != tt.warnings {
				t.Errorf("Warning expects %d, got %d", tt.warnings, ret.Warnings)
			}
			if ret.Errors != tt.errors {
				t.Errorf("Errors expects %d, got %d", tt.errors, ret.Errors)
			}
		})
	}
}

// Test cases for JSON mode (-json flag set)
func TestRepositoryExamplesJSONMode(t *testing.T) {
	tests := loadRepoExampleTestMetadata()
	c := &config.Config{
		Json: true,
		Linter: &config.LinterConfig{
			VerboseWarning:    true,
			IgnoreSubroutines: []string{"vcl_pipe"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			resolvers, err := resolver.NewFileResolvers(tt.fileName, c.IncludePaths)
			if err != nil {
				t.Errorf("Unexpected runner creation error: %s", err)
				return
			}
			ret, err := NewRunner(c, nil).Run(resolvers[0])
			if tt.errors != 0 {
				if err != nil {
					t.Errorf("Unexpected error running Run(): %s", err)
				}
				return
			}
			if ret.Infos != tt.infos {
				t.Errorf("Infos expects %d, got %d", tt.infos, ret.Infos)
			}
			if ret.Warnings != tt.warnings {
				t.Errorf("Warning expects %d, got %d", tt.warnings, ret.Warnings)
			}
			if ret.Errors != tt.errors {
				t.Errorf("Errors expects %d, got %d", tt.errors, ret.Errors)
			}
			var c int
			for _, v := range ret.LintErrors {
				c += len(v)
			}
			if c != tt.infos+tt.warnings+tt.errors {
				t.Errorf("Expected %d linting errors, got %d", tt.infos+tt.warnings+tt.errors, c)
			}

			countLintErrorsWithSeverity := func(sev linter.Severity) int {
				var counter int = 0
				for result := range ret.LintErrors {
					for _, issue := range ret.LintErrors[result] {
						if issue.Severity == sev {
							counter++
						}
					}
				}
				return counter
			}
			testIssuesWithSeverity := func(sev linter.Severity, expected int) {
				var issueCount = countLintErrorsWithSeverity(sev)
				if issueCount != expected {
					t.Errorf("Expected %d linting errors with severity %s, got %d", expected, sev, issueCount)
				}
			}
			testIssuesWithSeverity("Info", tt.infos)
			testIssuesWithSeverity("Warning", tt.warnings)
			testIssuesWithSeverity("Error", tt.errors)
		})
	}
}

func TestTester(t *testing.T) {
	tests := []struct {
		name   string
		main   string
		filter string
		passes int
	}{
		{
			name:   "table manipulation test",
			main:   "../../examples/testing/table_manipulation/table_manipulation.vcl",
			filter: "*table_*.test.vcl",
			passes: 2,
		},
		{
			name:   "empty and notset value test",
			main:   "../../examples/testing/default_values/default_values.vcl",
			filter: "*values.test.vcl",
			passes: 17,
		},
		{
			name:   "assertions test",
			main:   "../../examples/testing/assertion/assertion.vcl",
			filter: "*assertion.test.vcl",
			passes: 6,
		},
		{
			name:   "grouping test",
			main:   "../../examples/testing/group/group.vcl",
			filter: "*group.test.vcl",
			passes: 3,
		},
		{
			name:   "mockging test",
			main:   "../../examples/testing/mock_subroutine/mock_subroutine.vcl",
			filter: "*mock_subroutine.test.vcl",
			passes: 6,
		},
		{
			name:   "overriding variables test",
			main:   "../../examples/testing/override_variables/override_variables.vcl",
			filter: "*override_variables.test.vcl",
			passes: 6,
		},
		{
			name:   "base64 functional test",
			main:   "../../examples/testing/base64/main.vcl",
			filter: "*base64.test.vcl",
			passes: 12,
		},
		{
			name:   "regex grouped variables test",
			main:   "../../examples/testing/regex/regex.vcl",
			filter: "*regex.test.vcl",
			passes: 73,
		},
		{
			name:   "header subfield dealing test",
			main:   "../../examples/testing/subfield-header-dealing/default.vcl",
			filter: "*default.test.vcl",
			passes: 24,
		},
		{
			name:   "synthetic vs obj.response",
			main:   "../../examples/testing/synthetic_response/default.vcl",
			filter: "*default.test.vcl",
			passes: 2,
		},
		{
			name:   "rate limiting",
			main:   "../../examples/testing/rate_limiting/main.vcl",
			filter: "*main.test.vcl",
			passes: 1,
		},
		{
			name:   "origin host header",
			main:   "../../examples/testing/origin_host_header/main.vcl",
			filter: "*main.test.vcl",
			passes: 5,
		},
		{
			name:   "notset variable test",
			main:   "../../examples/testing/notset/default.vcl",
			filter: "*notset/default.test.vcl",
			passes: 52,
		},
		{
			name:   "do not omit query sign",
			main:   "../../examples/testing/query_sign/default.vcl",
			filter: "*default.test.vcl",
			passes: 2,
		},
		{
			name:   "request byte-count reads with no body",
			main:   "../../examples/testing/request_byte_reads/request_byte_reads.vcl",
			filter: "*request_byte_reads.test.vcl",
			passes: 2,
		},
		{
			name:   "string coercion in equality operators",
			main:   "../../examples/testing/string_coercion/default.vcl",
			filter: "*string_coercion/default.test.vcl",
			passes: 21,
		},
		{
			name:   "return upgrade in vcl_recv",
			main:   "../../examples/testing/websocket_upgrade/default.vcl",
			filter: "*websocket_upgrade/default.test.vcl",
			passes: 3,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			main, err := filepath.Abs(tt.main)
			if err != nil {
				t.Errorf("Unexpected making absolute path error: %s", err)
				return
			}
			c := &config.Config{
				Linter: &config.LinterConfig{
					VerboseWarning: true,
				},
				Testing: &config.TestConfig{
					Filter: tt.filter,
					YamlOverrideVariables: map[string]any{
						"tls.client.certificate.is_cert_missing": true,
						"client.geo.area_code":                   100,
						"req.digest.ratio":                       0.8,
						"client.as.name":                         "Foobar",
					},
					CLIOverrideVariables: []string{
						"client.geo.area_code=200", // will be overridden
					},
				},
				Commands: config.Commands{"test", main},
			}
			resolvers, err := resolver.NewFileResolvers(tt.main, c.IncludePaths)
			if err != nil {
				t.Errorf("Unexpected runner creation error: %s", err)
				return
			}
			ret, err := NewRunner(c, nil).Test(resolvers[0])
			if err != nil {
				t.Errorf("Unexpected runner creation error: %s", err)
				return
			}
			for _, v := range ret.Results {
				for _, c := range v.Cases {
					if c.Error != nil {
						t.Errorf(`Test case "%s" raises error: %s`, c.Name, c.Error)
						return
					}
				}
			}
			if ret.Statistics.Fails > 0 {
				t.Errorf("Testing fails should be zero, got: %d", ret.Statistics.Fails)
				return
			}
			if ret.Statistics.Passes != tt.passes {
				t.Errorf("Testing passes should be %d, got: %d", tt.passes, ret.Statistics.Passes)
				return
			}
		})
	}
}

func TestFastlyGeneratedVCLLinting(t *testing.T) {
	c, err := config.New([]string{"--generated"})
	if err != nil {
		t.Errorf("Unexpected config pointer generation error: %s", err)
		return
	}

	resolvers, err := resolver.NewFileResolvers("../../examples/linter/fastly_generated.vcl", c.IncludePaths)
	if err != nil {
		t.Errorf("Unexpected runner creation error: %s", err)
		return
	}
	ret, err := NewRunner(c, nil).Run(resolvers[0])
	if err != nil {
		t.Errorf("Unexpected linting error: %s", err)
		return
	}
	if ret.Infos != 2 {
		t.Errorf("Infos expects 2, got %d", ret.Infos)
	}
	if ret.Warnings != 6 {
		t.Errorf("Warning expects 6, got %d", ret.Warnings)
	}
	if ret.Errors > 0 {
		t.Errorf("Errors expects 0, got %d", ret.Errors)
	}
}

func TestInjectDictionaryTesting(t *testing.T) {
	tests := []struct {
		name    string
		main    string
		inject  bool
		passes  int
		isError bool
	}{
		{
			name:   "inject dictionary",
			main:   "../../examples/testing/inject_dictionary/inject_dictionary.vcl",
			inject: true,
			passes: 1,
		},
		{
			name:    "inject dictionary",
			main:    "../../examples/testing/inject_dictionary/inject_dictionary.vcl",
			passes:  0,
			isError: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			main, err := filepath.Abs(tt.main)
			if err != nil {
				t.Errorf("Unexpected making absolute path error: %s", err)
				return
			}
			c := &config.Config{
				Linter: &config.LinterConfig{
					VerboseWarning: true,
				},
				Testing: &config.TestConfig{
					Filter: "*.test.vcl",
				},
				Commands: config.Commands{"test", main},
			}
			if tt.inject {
				c.Testing.OverrideEdgeDictionaries = map[string]config.EdgeDictionary{
					"injected_dictionary": map[string]string{
						"is_maintenance": "1",
					},
				}
			}
			resolvers, err := resolver.NewFileResolvers(main, c.IncludePaths)
			if err != nil {
				t.Errorf("Unexpected runner creation error: %s", err)
				return
			}
			ret, err := NewRunner(c, nil).Test(resolvers[0])
			if err != nil {
				t.Errorf("Unexpected runner creation error: %s", err)
			}
			for _, v := range ret.Results {
				for _, c := range v.Cases {
					if c.Error != nil {
						if !tt.isError {
							t.Errorf(`Test case "%s" raises error: %s`, c.Name, c.Error)
						}
						return
					}
				}
			}
			if ret.Statistics.Passes != tt.passes {
				t.Errorf("Testing passes should be %d, got: %d", tt.passes, ret.Statistics.Passes)
				return
			}
		})
	}
}

func TestSkippingTests(t *testing.T) {
	tests := []struct {
		name    string
		main    string
		tags    []string
		skipped int
	}{
		{
			name:    "no tags are provided",
			main:    "../../examples/testing/skipping_tests/default.vcl",
			tags:    []string{},
			skipped: 2,
		},
		{
			name:    "provide prod tag",
			main:    "../../examples/testing/skipping_tests/default.vcl",
			tags:    []string{"prod"},
			skipped: 2,
		},
		{
			name:    "provide dev tag",
			main:    "../../examples/testing/skipping_tests/default.vcl",
			tags:    []string{"dev"},
			skipped: 2,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			main, err := filepath.Abs(tt.main)
			if err != nil {
				t.Errorf("Unexpected making absolute path error: %s", err)
				return
			}
			c := &config.Config{
				Linter: &config.LinterConfig{
					VerboseWarning: true,
				},
				Testing: &config.TestConfig{
					Filter: "*/skipping_tests/*.test.vcl",
					Tags:   tt.tags,
				},
				Commands: config.Commands{"test", main},
			}
			resolvers, err := resolver.NewFileResolvers(main, c.IncludePaths)
			if err != nil {
				t.Errorf("Unexpected runner creation error: %s", err)
				return
			}
			ret, err := NewRunner(c, nil).Test(resolvers[0])
			if err != nil {
				t.Errorf("Unexpected runner creation error: %s", err)
			}
			for _, v := range ret.Results {
				for _, c := range v.Cases {
					if c.Error != nil {
						t.Errorf(`Test case "%s" raises error: %s`, c.Name, c.Error)
						return
					}
				}
			}
			if ret.Statistics.Skips != tt.skipped {
				t.Errorf("Testing skipped count should be %d, got: %d", tt.skipped, ret.Statistics.Skips)
				return
			}
		})
	}
}

func TestParseOverrideVariables(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		expectKey string
		expectVal any
		parsed    bool
	}{
		{
			name:      "parse bool true",
			input:     "feature.enabled=true",
			expectKey: "feature.enabled",
			expectVal: true,
			parsed:    true,
		},
		{
			name:      "parse bool false",
			input:     "feature.enabled=false",
			expectKey: "feature.enabled",
			expectVal: false,
			parsed:    true,
		},
		{
			name:      "parse int64",
			input:     "client.geo.area_code=200",
			expectKey: "client.geo.area_code",
			expectVal: int64(200),
			parsed:    true,
		},
		{
			name:      "parse float64",
			input:     "req.digest.ratio=0.8",
			expectKey: "req.digest.ratio",
			expectVal: float64(0.8),
			parsed:    true,
		},
		{
			name:      "parse string",
			input:     "client.as.name=Foobar",
			expectKey: "client.as.name",
			expectVal: "Foobar",
			parsed:    true,
		},
		{
			name:   "invalid override format",
			input:  "invalid",
			parsed: false,
		},
	}

	r := &Runner{}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, val, parsed := r.parseOverrideVariables(tt.input)
			if parsed != tt.parsed {
				t.Errorf("parsed expects %v, got %v", tt.parsed, parsed)
				return
			}
			if !tt.parsed {
				return
			}
			if key != tt.expectKey {
				t.Errorf("key expects %s, got %s", tt.expectKey, key)
			}
			if val != tt.expectVal {
				t.Errorf("value expects %v (%T), got %v (%T)", tt.expectVal, tt.expectVal, val, val)
			}
		})
	}
}

// TestSimulatorPreservesRawPath is a regression test for a bug where
// `falco simulate` (and the debugger console) wrapped the interpreter in an
// http.ServeMux, which calls path.Clean on every request and 301-redirects
// whenever the cleaned path differs (collapsing `//`, resolving `.`/`..`).
// Real Fastly preserves those path oddities in req.url, so the simulator must
// too. The fix serves the interpreter as the root handler directly instead of
// wrapping it in an http.ServeMux; this test exercises that handler and fails
// with a 301 if a ServeMux is reintroduced in front of it.
func TestSimulatorPreservesRawPath(t *testing.T) {
	// Minimal VCL that echoes the raw req.url observed in vcl_recv into a
	// synthetic 200 response body, mirroring the probe VCL from the original
	// bug report. Using `error` + synthetic means we don't need a backend and
	// we get a deterministic 200 OK whose body is the path VCL saw.
	const probeVCL = `
sub vcl_recv {
#FASTLY recv
  set req.http.X-Probe-Url = req.url;
  error 600;
}

sub vcl_error {
#FASTLY error
  if (obj.status == 600) {
    set obj.status = 200;
    set obj.response = "OK";
    synthetic {"req.url="} + req.http.X-Probe-Url;
    return(deliver);
  }
}
`
	rslv := resolver.NewStaticResolver("main", probeVCL)
	i := interpreter.New(
		icontext.WithResolver(rslv),
		icontext.WithActualResponse(true),
	)

	// Serve the interpreter directly, exactly as runner.go and the debugger
	// console do. No http.ServeMux in front of it.
	srv := httptest.NewServer(i)
	defer srv.Close()

	// Cases that the ServeMux-wrapped handler previously 301'd. We do not
	// include a %2F case here: ServeMux does not percent-decode, so %2F was
	// never affected by the bug, and the interpreter's trace rendering of
	// req.url is a separate concern from routing.
	cases := []string{
		"/search//search/bar",
		"/a/./b",
		"/a/../b",
		"/search/bar/.",
	}

	// http.Client follows redirects by default; disable that so a regression
	// which reintroduces ServeMux is caught as a 301 rather than silently
	// following to the cleaned path.
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	for _, raw := range cases {
		t.Run(raw, func(t *testing.T) {
			u, err := url.Parse(srv.URL)
			if err != nil {
				t.Fatalf("parse base URL: %s", err)
			}
			// Set Path and RawPath so net/http sends the raw form without
			// collapsing `//` or resolving dot-segments.
			u.Path = raw
			u.RawPath = raw

			req, err := http.NewRequest(http.MethodGet, u.String(), nil)
			if err != nil {
				t.Fatalf("build request: %s", err)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatalf("do request: %s", err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read body: %s", err)
			}

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200 (mux would 301); body=%s", resp.StatusCode, body)
			}
			want := "req.url=" + raw
			if got := string(body); got != want {
				t.Errorf("body = %q, want %q", got, want)
			}
		})
	}
}

func formatConfig() *config.Config {
	return &config.Config{
		Linter: &config.LinterConfig{},
		Format: &config.FormatConfig{
			Overwrite:                  true,
			IndentWidth:                2,
			IndentStyle:                "space",
			LineWidth:                  120,
			TrailingCommentWidth:       1,
			ExplicitStringConcat:       true,
			ReturnStatementParenthesis: true,
			BreakCompoundConditions:    true,
			CommentStyle:               "none",
		},
	}
}

func formatFile(t *testing.T, path string) error {
	t.Helper()

	resolvers, err := resolver.NewFileResolvers(path, nil)
	if err != nil {
		t.Fatalf("resolve %s: %s", path, err)
	}
	return NewRunner(formatConfig(), nil).Format(resolvers[0])
}

func TestFormatOverwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "main.vcl")
	const src = "sub vcl_recv {\n#FASTLY recv\nset req.http.X-Foo = \"bar\";\n}\n"
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatalf("write: %s", err)
	}
	// Set the initial mode independently of the process umask.
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}

	if err := formatFile(t, path); err != nil {
		t.Fatalf("format: %s", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %s", err)
	}
	if !bytes.Contains(got, []byte("\n  set req.http.X-Foo = \"bar\";\n")) {
		t.Errorf("file was not formatted: %q", got)
	}

	// The temporary file is created with 0600, so without an explicit chmod the
	// rename would change the file's permissions.
	stat, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %s", err)
	}
	if perm := stat.Mode().Perm(); perm != 0o640 {
		t.Errorf("mode = %o, want 640", perm)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %s", err)
	}
	if len(entries) != 1 {
		t.Errorf("%d file(s) in the directory, want only the formatted one: %v", len(entries), entries)
	}
}

func TestFormatOverwriteFollowsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target.vcl")
	if err := os.WriteFile(target, []byte("sub vcl_recv {\nreturn(pass);\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "main.vcl")
	if err := os.Symlink(filepath.Base(target), link); err != nil {
		t.Fatal(err)
	}

	if err := formatFile(t, link); err != nil {
		t.Fatal(err)
	}
	if got, err := os.Readlink(link); err != nil || got != filepath.Base(target) {
		t.Errorf("readlink = %q, %v; want %q", got, err, filepath.Base(target))
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(got, []byte("\n  return(pass);\n")) {
		t.Errorf("target was not formatted: %q", got)
	}
}

func TestFormatOverwriteRejectsReadOnlyFile(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write read-only files")
	}
	path := filepath.Join(t.TempDir(), "main.vcl")
	const src = "sub vcl_recv {\nreturn(pass);\n}\n"
	if err := os.WriteFile(path, []byte(src), 0o444); err != nil {
		t.Fatal(err)
	}

	if err := formatFile(t, path); !errors.Is(err, os.ErrPermission) {
		t.Errorf("format error = %v, want permission denied", err)
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != src {
		t.Errorf("read-only file was changed: %q", got)
	}
}

func TestWriteFormattedFilePreservesOriginalOnCopyError(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "snippet.vcl")
	const src = "set req.http.X-Foo = \"bar\";\n"
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatalf("write: %s", err)
	}

	readErr := errors.New("formatted output interrupted")
	formatted := io.MultiReader(bytes.NewBufferString("partial output"), iotest.ErrReader(readErr))
	if err := writeFormattedFile(path, formatted); !errors.Is(err, readErr) {
		t.Fatalf("write error = %v, want %v", err, readErr)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read back: %s", err)
	}
	if string(got) != src {
		t.Errorf("original file changed: %q", got)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("readdir: %s", err)
	}
	if len(entries) != 1 {
		t.Errorf("%d file(s) in the directory, want no temporary left behind: %v", len(entries), entries)
	}
}

func formatResolver(t *testing.T, content string, args ...string) (*config.Config, resolver.Resolver, string) {
	t.Helper()

	path := writeVCL(t, t.TempDir(), "default.vcl", content)
	c, err := config.New(append(append([]string{"fmt"}, args...), path))
	if err != nil {
		t.Fatal(err)
	}
	rslv, err := resolver.NewGlobResolver(path)
	if err != nil {
		t.Fatal(err)
	}
	return c, rslv[0], path
}

// The passing case is covered end to end by TestFormatVisitsEveryFile.
func TestFormatCheckFailsOnUnformattedFile(t *testing.T) {
	c, rslv, path := formatResolver(t, unformattedVCL, "--check")

	var err error
	stdout := captureStdout(t, func() {
		err = NewRunner(c, nil).Format(rslv)
	})
	if err == nil || err.Error() != path+" requires formatting" {
		t.Errorf("expected a requires formatting error, got %v", err)
	}
	if stdout != "" {
		t.Errorf("expected nothing on stdout, got %q", stdout)
	}
	if got := readFile(t, path); got != unformattedVCL {
		t.Errorf("file was modified: %q", got)
	}
}

func TestFormatRejectsCheckWithWrite(t *testing.T) {
	buf := captureOutput(t)

	c, rslv, path := formatResolver(t, unformattedVCL, "--check", "-w")
	if err := runFormat(NewRunner(c, nil), rslv); err != ErrExit {
		t.Errorf("expected ErrExit, got %v", err)
	}
	if !bytes.Contains(buf.Bytes(), []byte("both --check and --write")) {
		t.Errorf("expected a flag conflict message, got %q", buf.String())
	}
	if got := readFile(t, path); got != unformattedVCL {
		t.Errorf("file was modified: %q", got)
	}
}
