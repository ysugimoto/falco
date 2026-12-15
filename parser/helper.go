package parser

import (
	"strings"

	"github.com/ysugimoto/falco/v2/ast"
	"github.com/ysugimoto/falco/v2/token"
)

var assignmentOperators = map[token.TokenType]struct{}{
	token.ASSIGN:         {},
	token.ADDITION:       {},
	token.SUBTRACTION:    {},
	token.MULTIPLICATION: {},
	token.DIVISION:       {},
	token.REMAINDER:      {},
	token.BITWISE_AND:    {},
	token.BITWISE_OR:     {},
	token.BITWISE_XOR:    {},
	token.LEFT_SHIFT:     {},
	token.RIGHT_SHIFT:    {},
	token.LEFT_ROTATE:    {},
	token.RIGHT_ROTATE:   {},
	token.LOGICAL_AND:    {},
	token.LOGICAL_OR:     {},
}

var assignmentOperatorLiterals = []string{
	"=",
	"+=",
	"-=",
	"*=",
	"/=",
	"%=",
	"|=",
	"&=",
	"^=",
	"<<=",
	">>=",
	"rol=",
	"ror=",
	"&&=",
	"||=",
}

func isAssignmentOperator(t token.Token) bool {
	if _, ok := assignmentOperators[t.Type]; ok {
		return true
	}
	return false
}

// Comment control helper
func SwapLeadingTrailing(from, to *ast.Meta) {
	to.Trailing = append(to.Trailing, from.Leading...)
	from.Leading = ast.Comments{}
}

func SwapLeadingInfix(from, to *ast.Meta) {
	to.Infix = append(to.Infix, from.Leading...)
	from.Leading = ast.Comments{}
}

func clearComments(m *ast.Meta) *ast.Meta {
	mm := *m
	mm.Leading = ast.Comments{}
	mm.Trailing = ast.Comments{}
	return &mm
}

// The colon must end the literal: a header subfield like req.http.A:B also has
// exactly one colon in it.
func isGotoDestination(t token.Token) bool {
	name, ok := strings.CutSuffix(t.Literal, ":")

	return ok && name != "" && !strings.Contains(name, ":")
}
