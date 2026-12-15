package console

import (
	"strings"
	"testing"

	"github.com/ysugimoto/falco/v2/interpreter"
	"github.com/ysugimoto/falco/v2/interpreter/context"
)

func newConsoleInterpreter(t *testing.T) *interpreter.Interpreter {
	t.Helper()
	ip := interpreter.New()
	if err := ip.ConsoleProcessInit(); err != nil {
		t.Fatalf("Failed to initialize interpreter: %s", err)
	}
	ip.SetScope(context.RecvScope)
	return ip
}

func TestEvaluateInput(t *testing.T) {
	tests := []struct {
		name   string
		inputs []string // all but the last are setup, and must succeed
		output string
		err    string // substring of the expected error, empty for none
	}{
		{
			name:   "variable",
			inputs: []string{`set req.http.Foo = "bar";`, `req.http.Foo`},
			output: "(STRING)bar",
		},
		{
			// A subfield has a colon in it like a goto destination, but is not one
			name:   "header subfield",
			inputs: []string{`set req.http.VARS:VALUE = "present";`, `req.http.VARS:VALUE`},
			output: "(STRING)present",
		},
		{
			name:   "undefined variable reports the evaluation error",
			inputs: []string{`var.undeclared`},
			err:    "undefined variable var.undeclared",
		},
		{
			name:   "incomplete statement reports the parse error",
			inputs: []string{`set`},
			// Only the statement parser says this; the expression parser reports an
			// undefined prefix
			err: "expects IDENT",
		},
		{
			name:   "goto destination",
			inputs: []string{`done:`},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ip := newConsoleInterpreter(t)
			last := len(tt.inputs) - 1
			for _, in := range tt.inputs[:last] {
				if _, err := evaluateInput(ip, in); err != nil {
					t.Fatalf("Setup input %q failed: %s", in, err)
				}
			}

			output, err := evaluateInput(ip, tt.inputs[last])
			switch {
			case tt.err == "" && err != nil:
				t.Fatalf("Unexpected error: %s", err)
			case tt.err != "" && err == nil:
				t.Fatalf("Expected an error containing %q, got output %q", tt.err, output)
			case tt.err != "" && !strings.Contains(err.Error(), tt.err):
				t.Fatalf("Error is %q, want it to contain %q", err, tt.err)
			}
			if output != tt.output {
				t.Errorf("Output is %q, want %q", output, tt.output)
			}
		})
	}
}
