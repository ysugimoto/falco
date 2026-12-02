package shared

import (
	"testing"

	"github.com/google/go-cmp/cmp"
)

// Expectations are Fastly's results from https://fiddle.fastly.dev/fiddle/7a8cc8d1
// Inputs are the bytes the function receives at runtime. The fiddle passes
// them as long strings ({"..."}), or builds raw bytes with urldecode(), so
// the VCL parser never decodes %XX before the call.
var urlEncodeTests = []struct {
	input  string
	expect string
}{
	{input: "", expect: ""},
	{input: "abc", expect: "abc"},
	{input: "a%26b c+", expect: "a%2526b%20c%2B"},
	{input: "%25", expect: "%2525"},
	{input: "%7F", expect: "%257F"},
	{input: "x%C3%A9y", expect: "x%25C3%25A9y"},
	{input: "%80x", expect: "%2580x"},
	{input: "100%", expect: "100%25"},
	{input: "%2", expect: "%252"},
	{input: "a%zz", expect: "a%25zz"},
	{input: "%00", expect: "%2500"},
	{input: "ab%00c", expect: "ab%2500c"},
	{input: "%", expect: "%25"},
	{input: "%%", expect: "%25%25"},
	{input: "%%41", expect: "%25%2541"},
	{input: "%41", expect: "%2541"},
	{input: "%2f", expect: "%252f"},
	{input: "-._~", expect: "-._~"},
	{input: "!*'()", expect: "%21%2A%27%28%29"},
	{input: "a/b?c=d&e#f", expect: "a%2Fb%3Fc%3Dd%26e%23f"},
	{input: "hello world", expect: "hello%20world"},
	{input: "a+b", expect: "a%2Bb"},
	{input: " !\"#$%&'()*+,-./", expect: "%20%21%22%23%24%25%26%27%28%29%2A%2B%2C-.%2F"},
	{input: "0123456789:;<=>?", expect: "0123456789%3A%3B%3C%3D%3E%3F"},
	{input: "@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_", expect: "%40ABCDEFGHIJKLMNOPQRSTUVWXYZ%5B%5C%5D%5E_"},
	{input: "`abcdefghijklmnopqrstuvwxyz{|}~", expect: "%60abcdefghijklmnopqrstuvwxyz%7B%7C%7D~"},
	{input: "é", expect: "%C3%A9"},
	{input: "あ", expect: "%E3%81%82"},
	{input: "𠮷😯", expect: "%F0%A0%AE%B7%F0%9F%98%AF"},
	// Raw bytes, built on Fastly with urldecode()
	{input: "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f", expect: "%01%02%03%04%05%06%07%08%09%0A%0B%0C%0D%0E%0F"},
	{input: "\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f", expect: "%10%11%12%13%14%15%16%17%18%19%1A%1B%1C%1D%1E%1F"},
	{input: "\x7f", expect: "%7F"},
	// Invalid UTF-8 is encoded byte by byte
	{input: "\x80", expect: "%80"},
	{input: "\xff", expect: "%FF"},
	{input: "\xc3", expect: "%C3"},
	{input: "\xc3x", expect: "%C3x"},
	{input: "\xe3\x81", expect: "%E3%81"},
	{input: "\xe3\x81x", expect: "%E3%81x"},
	{input: "\xc0\xaf", expect: "%C0%AF"},
	{input: "\xed\xa0\x80", expect: "%ED%A0%80"},
	{input: "\xf4\x90\x80\x80", expect: "%F4%90%80%80"},
	{input: "\xf0\x9f\x98", expect: "%F0%9F%98"},
	{input: "a\x80b", expect: "a%80b"},
}

func TestUrlEncode(t *testing.T) {
	for _, tt := range urlEncodeTests {
		if diff := cmp.Diff(tt.expect, UrlEncode(tt.input)); diff != "" {
			t.Errorf("UrlEncode(%q) mismatch (-want +got):\n%s", tt.input, diff)
		}
	}
}

// A VCL string can't hold a NUL byte on Fastly (it ends the string), so
// falco ignores everything after a raw NUL in the input, e.g. from req.body.
// Not observable on Fastly, hence no fiddle. A decoded %00 is different: see
// the "%00" cases in TestUrlDecode.
func TestUrlCodecStopsAtRawNul(t *testing.T) {
	for input, expect := range map[string]string{
		"\x00":     "",
		"ab\x00c":  "ab",
		"a b\x00%": "a%20b",
	} {
		if diff := cmp.Diff(expect, UrlEncode(input)); diff != "" {
			t.Errorf("UrlEncode(%q) mismatch (-want +got):\n%s", input, diff)
		}
	}
	for input, expect := range map[string]string{
		"\x00%zz":  "",
		"a+b\x00c": "a b",
		"a\x00%zz": "a",
		"%41\x00%": "A",
	} {
		ret, ok := UrlDecode(input)
		if !ok {
			t.Errorf("UrlDecode(%q) is not set", input)
			continue
		}
		if diff := cmp.Diff(expect, ret); diff != "" {
			t.Errorf("UrlDecode(%q) mismatch (-want +got):\n%s", input, diff)
		}
	}
}

func TestUrlDecode(t *testing.T) {
	tests := []struct {
		input  string
		expect string
		notSet bool
	}{
		{input: "", expect: ""},
		{input: "abc", expect: "abc"},
		{input: "hello%20world", expect: "hello world"},
		{input: "%20%21%22%23%24%25%26%27%28%29%2A%2B%2C-.%2F", expect: " !\"#$%&'()*+,-./"},
		{input: "%40ABCDEFGHIJKLMNOPQRSTUVWXYZ%5B%5C%5D%5E_", expect: "@ABCDEFGHIJKLMNOPQRSTUVWXYZ[\\]^_"},
		{input: "%60abcdefghijklmnopqrstuvwxyz%7B%7C%7D~", expect: "`abcdefghijklmnopqrstuvwxyz{|}~"},
		{input: "%41", expect: "A"},
		{input: "%25", expect: "%"},
		{input: "%2541", expect: "%41"},
		{input: "%2525", expect: "%25"},
		// Hex digits are case-insensitive
		{input: "%2f", expect: "/"},
		{input: "%2F", expect: "/"},
		{input: "%aB", expect: "\xab"},
		{input: "%7f", expect: "\x7f"},
		{input: "%0a", expect: "\x0a"},
		{input: "%c3%a9", expect: "é"},
		// "+" decodes to a space
		{input: "a+b", expect: "a b"},
		{input: "+", expect: " "},
		{input: "++", expect: "  "},
		{input: "%20+%20", expect: "   "},
		{input: "%2B", expect: "+"},
		{input: "hello%20world+!", expect: "hello world !"},
		// An escape cut short by the end of the input is dropped
		{input: "%", expect: ""},
		{input: "%2", expect: ""},
		{input: "a%", expect: "a"},
		{input: "a%2", expect: "a"},
		{input: "100%", expect: "100"},
		{input: "%41%", expect: "A"},
		{input: "%41%2", expect: "A"},
		// Any non-hex digit after "%" makes the result not set
		{input: "%z", notSet: true},
		{input: "%zz", notSet: true},
		{input: "a%zz", notSet: true},
		{input: "a%zzb", notSet: true},
		{input: "a%2g", notSet: true},
		{input: "%g2", notSet: true},
		{input: "%%", notSet: true},
		{input: "%%41", notSet: true},
		{input: "a%zz%41", notSet: true},
		{input: "%41%zz", notSet: true},
		{input: "a%20b%zz", notSet: true},
		{input: "%u0041", notSet: true},
		{input: "%é", notSet: true},
		{input: "%4é", notSet: true},
		// The result ends at a decoded NUL, but later escapes are still checked
		{input: "%00", expect: ""},
		{input: "a%00x", expect: "a"},
		{input: "a%00+", expect: "a"},
		{input: "a%00%", expect: "a"},
		{input: "a%00%2", expect: "a"},
		{input: "a%00%zz", notSet: true},
		{input: "%zz%00", notSet: true},
		// Bytes are not checked for valid UTF-8
		{input: "é", expect: "é"},
		{input: "%C3%A9", expect: "é"},
		{input: "%E3%81%82", expect: "あ"},
		{input: "%F0%A0%AE%B7%F0%9F%98%AF", expect: "𠮷😯"},
		{input: "x%80y", expect: "x\x80y"},
		{input: "%FF", expect: "\xff"},
		{input: "%C3", expect: "\xc3"},
		{input: "%C3x", expect: "\xc3x"},
		{input: "%E3%81", expect: "\xe3\x81"},
		{input: "%C0%AF", expect: "\xc0\xaf"},
		{input: "%ED%A0%80", expect: "\xed\xa0\x80"},
		{input: "%F4%90%80%80", expect: "\xf4\x90\x80\x80"},
		{input: "%01%02%03%04%05%06%07%08%09%0A%0B%0C%0D%0E%0F", expect: "\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f"},
		{input: "%10%11%12%13%14%15%16%17%18%19%1A%1B%1C%1D%1E%1F", expect: "\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f"},
	}

	for _, tt := range tests {
		ret, ok := UrlDecode(tt.input)
		if ok == tt.notSet {
			t.Errorf("UrlDecode(%q) set=%t, want set=%t", tt.input, ok, !tt.notSet)
			continue
		}
		if diff := cmp.Diff(tt.expect, ret); diff != "" {
			t.Errorf("UrlDecode(%q) mismatch (-want +got):\n%s", tt.input, diff)
		}
	}
}

// Fastly gives back every urlencode input byte for byte through urldecode
// (https://fiddle.fastly.dev/fiddle/7a8cc8d1). The reverse doesn't hold:
// urldecode({"a+b"}) re-encodes as "a%20b".
func TestUrlDecodeReversesUrlEncode(t *testing.T) {
	for _, tt := range urlEncodeTests {
		ret, ok := UrlDecode(UrlEncode(tt.input))
		if !ok {
			t.Errorf("UrlDecode(UrlEncode(%q)) is not set", tt.input)
			continue
		}
		if diff := cmp.Diff(tt.input, ret); diff != "" {
			t.Errorf("UrlDecode(UrlEncode(%q)) mismatch (-want +got):\n%s", tt.input, diff)
		}
	}
}
