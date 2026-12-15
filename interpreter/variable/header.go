package variable

import (
	ghttp "net/http"
	"net/textproto"
	"strings"

	"github.com/pkg/errors"
	"github.com/ysugimoto/falco/v2/interpreter/http"
	"github.com/ysugimoto/falco/v2/interpreter/value"
)

// assignHeaderValue stores val into a header, honoring the assignment operator.
// "=" overwrites, while "+=" (and the other compound operators) read the current
// value and apply the operation, so on Fastly `set req.http.X += "y"` appends to
// the header rather than overwriting it. The current value is read lazily so the
// common "=" case stays cheap. get and set adapt this to request or response
// headers.
func assignHeaderValue(operator string, val value.Value, get func() *value.String, set func(value.Value)) error {
	if operator == "=" {
		set(val)
		return nil
	}
	left := get()
	if err := doAssign(left, operator, val); err != nil {
		return errors.WithStack(err)
	}
	// A compound assignment always leaves the header set.
	left.IsNotSet = false
	set(left)
	return nil
}

func assignRequestHeaderValue(r *http.Request, name, operator string, val value.Value) error {
	return assignHeaderValue(operator, val,
		func() *value.String { return getRequestHeaderValue(r, name) },
		func(v value.Value) { setRequestHeaderValue(r, name, v) },
	)
}

func assignResponseHeaderValue(r *http.Response, name, operator string, val value.Value) error {
	return assignHeaderValue(operator, val,
		func() *value.String { return getResponseHeaderValue(r, name) },
		func(v value.Value) { setResponseHeaderValue(r, name, v) },
	)
}

// Fastly drops leading spaces and tabs, but no other whitespace, when it
// stores a header value as the first line of a header.
// ref: https://fiddle.fastly.dev/fiddle/e939e879
//
// A whitespace-only value is kept as it is, although Fastly stores it as "".
// falco does not yet track reliably whether an empty header is set, so an
// empty value could read as not set where the whitespace kept it set.
func TrimLeadingHeaderWhitespace(v string) string {
	if t := strings.TrimLeft(v, " \t"); t != "" {
		return t
	}
	return v
}

// Leading whitespace is kept when the header already has a line, even an
// empty one, because Fastly only strips it from the first line.
func addHeaderValue(h ghttp.Header, name string, val value.Value) {
	v := val.String()
	if len(h.Values(name)) == 0 {
		v = TrimLeadingHeaderWhitespace(v)
	}
	h.Add(name, v)
}

func addRequestHeaderValue(r *http.Request, name string, val value.Value) {
	addHeaderValue(r.Header, name, val)
}

func addResponseHeaderValue(r *http.Response, name string, val value.Value) {
	addHeaderValue(r.Header, name, val)
}

func isNotSetValue(v value.Value) bool {
	switch t := v.(type) {
	case *value.String:
		return t.IsNotSet
	case *value.IP:
		return t.IsNotSet
	}
	return false
}

func getRequestHeaderValue(r *http.Request, name string) *value.String {
	var key string
	name, key, _ = strings.Cut(name, ":")
	v := r.Header.Get(name)

	if key == "" {
		if v == "" {
			return &value.String{IsNotSet: !r.IsAssigned(name)}
		}
		return &value.String{Value: v}
	}

	// Request header can modify cookie, then we need to retrieve value from Cookie pointer
	if strings.EqualFold(name, "cookie") {
		for _, c := range r.Cookies() {
			if c.Name == key {
				return &value.String{Value: c.Value}
			}
		}
	}

	// Handle reading RFC-8941 dictionary value
	return GetField(v, key, ",")
}

func getResponseHeaderValue(r *http.Response, name string) *value.String {
	var key string
	name, key, _ = strings.Cut(name, ":")
	v := r.Header.Get(name)

	if key == "" {
		if v == "" {
			return &value.String{IsNotSet: !r.IsAssigned(name)}
		}
		return &value.String{Value: v}
	}

	// Handle reading RFC-8941 dictionary value
	return GetField(v, key, ",")
}

func setRequestHeaderValue(r *http.Request, name string, val value.Value) {
	name, key, found := strings.Cut(name, ":")
	if !found {
		// Setting header to undefined value is equivalent to deleting it
		if isNotSetValue(val) {
			r.Header.Del(name)
			r.Unassign(name)
			return
		}

		// Fastly truncates header values at newlines.
		sVal, _, _ := strings.Cut(val.String(), "\n")
		r.Header.Set(name, TrimLeadingHeaderWhitespace(sVal))
		r.Assign(name)
		return
	}

	if strings.EqualFold(name, "cookie") {
		c := http.CreateCookie(key, val.String())
		r.AddCookie(c)
		return
	}

	// Handle setting RFC-8941 dictionary value
	r.Header.Set(name, setField(r.Header.Get(name), key, val, ","))
	r.Assign(name)
}

func setResponseHeaderValue(r *http.Response, name string, val value.Value) {
	name, key, found := strings.Cut(name, ":")
	if !found {
		// Setting header to undefined value is equivalent to deleting it
		if isNotSetValue(val) {
			r.Header.Del(name)
			r.Unassign(name)
			return
		}

		// Fastly truncates header values at newlines.
		sVal, _, _ := strings.Cut(val.String(), "\n")
		r.Header.Set(name, TrimLeadingHeaderWhitespace(sVal))
		r.Assign(name)
		return
	}

	// Handle setting RFC-8941 dictionary value
	r.Header.Set(name, setField(r.Header.Get(name), key, val, ","))
	r.Assign(name)
}

func unsetRequestHeaderValue(r *http.Request, name string) {
	// If unset header name ends with "*", remove all matched headers
	if name, ok := strings.CutSuffix(name, "*"); ok {
		// Note that the wildcard does not work for header subfield
		// ref: https://fiddle.fastly.dev/fiddle/288403c5
		for key := range r.Header {
			if strings.HasPrefix(key, name) {
				r.Header.Del(key)
			}
		}
		return
	}

	name, key, found := strings.Cut(name, ":")
	if !found {
		r.Header.Del(name)
		r.Unassign(name)
		return
	}

	// Request header can modify cookie, then we need to unset value from Cookie pointer
	if strings.EqualFold(name, "cookie") {
		removeCookieByName(r, key)
		return
	}

	// Handle removing RFC-8941 dictionary value
	t := unsetField(r.Header.Get(name), key, ",")
	if t == "" {
		r.Header.Del(name)
		r.Unassign(name)
		return
	}
	r.Header.Set(name, t)
	r.Unassign(name)
}

// removeCookieByName removes a part of Cookie headers that name is matched.
// Go does not have DeleteCookie() method, so we need to modify actual header value.
// This logic refers to readCookies() in net/http package.
func removeCookieByName(r *http.Request, cookieName string) {
	lines := r.Header["Cookie"]
	if len(lines) == 0 {
		return
	}

	var filtered []string
	for _, line := range lines {
		line = textproto.TrimString(line)

		var sub []string
		var part string
		for line != "" { // continue since we have rest
			part, line, _ = strings.Cut(line, ";")
			trimmedPart := textproto.TrimString(part)
			if trimmedPart == "" {
				continue
			}
			name, _, _ := strings.Cut(trimmedPart, "=")
			name = textproto.TrimString(name)
			if name == cookieName {
				continue
			}
			sub = append(sub, part)
		}

		if len(sub) > 0 {
			filtered = append(filtered, strings.Join(sub, ";"))
		}
	}
	if len(filtered) > 0 {
		r.Header["Cookie"] = filtered
	} else {
		r.Header.Del("Cookie")
	}
}

func unsetResponseHeaderValue(r *http.Response, name string) {
	// If unset header name ends with "*", remove all matched headers
	if name, ok := strings.CutSuffix(name, "*"); ok {
		// Note that the wildcard does not work for header subfield
		// ref: https://fiddle.fastly.dev/fiddle/288403c5
		for key := range r.Header {
			if strings.HasPrefix(key, name) {
				r.Header.Del(key)
			}
		}
		return
	}

	name, key, found := strings.Cut(name, ":")
	if !found {
		r.Header.Del(name)
		r.Unassign(name)
		return
	}

	t := unsetField(r.Header.Get(name), key, ",")
	if t == "" {
		r.Header.Del(name)
		r.Unassign(name)
		return
	}
	r.Header.Set(name, t)
	r.Unassign(name)
}
