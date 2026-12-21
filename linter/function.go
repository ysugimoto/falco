package linter

import (
	"fmt"
	"slices"
	"strings"

	"github.com/ysugimoto/falco/v2/ast"
	"github.com/ysugimoto/falco/v2/linter/context"
	"github.com/ysugimoto/falco/v2/linter/types"
	"github.com/ysugimoto/falco/v2/token"
)

type functionMeta struct {
	name      string
	token     token.Token
	arguments []ast.Expression
	meta      *ast.Meta
}

var implicitCoersionTable = map[types.Type][]types.Type{
	types.TimeType:  {types.StringType},
	types.RTimeType: {types.TimeType, types.StringType},
	types.IPType:    {types.StringType},
	types.IDType:    {types.StringType},
	types.StringType: {
		types.StringType, types.ReqBackendType, types.BackendType, types.IntegerType, types.FloatType, types.BoolType,
		types.IDType, types.RTimeType, types.IPType, types.TimeType,
	},
}

func (l *Linter) lintFunctionArguments(fn *context.BuiltinFunction, calledFn functionMeta, ctx *context.Context) types.Type {
	// lint empty arguments
	if len(fn.Arguments) == 0 {
		if len(calledFn.arguments) > 0 {
			err := &LintError{
				Severity: ERROR,
				Token:    calledFn.token,
				Message: fmt.Sprintf(
					"function %s has 0 arity, but %d arguments provided",
					calledFn.name, len(calledFn.arguments),
				),
			}
			l.Error(err.Match(FUNCTION_ARGUMENTS).Ref(fn.Reference))
			return types.NeverType
		}
		return fn.Return
	}

	var argTypes []types.Type
	for _, a := range fn.Arguments {
		if slices.Contains(a, types.StringListType) {
			// For variadic StringListType variants, the caller must provide
			// at least as many arguments as the non-variadic prefix
			// (i.e. all positions before the StringListType slot).
			nonVariadic := slices.Index(a, types.StringListType)
			if len(calledFn.arguments) >= nonVariadic {
				argTypes = a
				break
			}
		} else if len(a) == len(calledFn.arguments) {
			argTypes = a
			break
		}
	}
	if len(argTypes) == 0 {
		l.Error(FunctionArgumentMismatch(
			calledFn.meta, calledFn.name,
			len(fn.Arguments), len(calledFn.arguments),
		).Match(FUNCTION_ARGUMENTS).Ref(fn.Reference))
		return fn.Return
	}

	for i, v := range argTypes {
		if v == types.StringListType {
			// Variadic arguments linting, at least one argument must be provided and must be a StringType
			if i == len(calledFn.arguments) {
				err := &LintError{
					Severity: ERROR,
					Token:    calledFn.token,
					Message: fmt.Sprintf(
						"Function %s requires at least one argument",
						calledFn.name,
					),
				}
				l.Error(err.Match(FUNCTION_ARGUMENTS).Ref(fn.Reference))
				return fn.Return
			}

			for j := i; j < len(calledFn.arguments); j++ {
				arg := l.lint(calledFn.arguments[j], ctx)
				if !expectType(arg, types.StringType) {
					l.Error(FunctionArgumentTypeMismatch(
						calledFn.meta, calledFn.name, j+1, types.StringType, arg,
					).Match(FUNCTION_ARGUMENT_TYPE).Ref(fn.Reference))
				}
			}
		} else {
			arg := l.lint(calledFn.arguments[i], ctx)
			if t, ok := implicitCoersionTable[v]; ok {
				if !expectType(arg, append(t, v)...) {
					l.Error(FunctionArgumentTypeMismatch(
						calledFn.meta, calledFn.name, i+1, v, arg,
					).Match(FUNCTION_ARGUMENT_TYPE).Ref(fn.Reference))
				}
			} else {
				// Otherwise, strict type check
				if v != arg {
					l.Error(FunctionArgumentTypeMismatch(
						calledFn.meta, calledFn.name, i+1, v, arg,
					).Match(FUNCTION_ARGUMENT_TYPE).Ref(fn.Reference))
				}
			}
		}
	}

	// Special cases
	if calledFn.name == "accept.encoding_lookup" {
		encodings, listLiteral := calledFn.arguments[0].(*ast.String)
		fallback, fallbackLiteral := calledFn.arguments[1].(*ast.String)
		if listLiteral && fallbackLiteral && fallback.Value == "identity" &&
			slices.Contains(strings.Split(encodings.Value, ":"), fallback.Value) {
			l.Error((&LintError{
				Severity: ERROR,
				Token:    encodings.Token,
				Message:  "Remove identity from the encoding list when it is the fallback for accept.encoding_lookup.",
			}).Match(FUNCTION_ARGUMENTS).Ref(fn.Reference))
		}
	}

	if calledFn.name == "regsub" || calledFn.name == "regsuball" {
		if !isTypeLiteral(calledFn.arguments[1]) {
			l.Error(&LintError{
				Severity: ERROR,
				Token:    calledFn.arguments[1].GetMeta().Token,
				Message:  "Regex patterns must be string literals.",
			})
		}
	}

	return fn.Return
}
