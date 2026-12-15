package shared

import (
	"strings"
)

// Fastly's urlencode and urldecode differ from RFC 3986 and net/url, so they
// are implemented here to match Fastly's observed behavior:
// https://fiddle.fastly.dev/fiddle/7a8cc8d1
//
// Both functions ignore input after a raw NUL byte: Fastly strings are
// NUL-terminated, so it can't be there on Fastly, but falco strings such as
// req.body can hold one.

const upperHex = "0123456789ABCDEF"

func isUnreservedByte(b byte) bool {
	return isAlphanumeric(b) || b == '-' || b == '.' || b == '_' || b == '~'
}

func isAlphanumeric(b byte) bool {
	return ('A' <= b && b <= 'Z') || ('a' <= b && b <= 'z') || ('0' <= b && b <= '9')
}

func unhex(b byte) (byte, bool) {
	switch {
	case '0' <= b && b <= '9':
		return b - '0', true
	case 'A' <= b && b <= 'F':
		return b - 'A' + 10, true
	case 'a' <= b && b <= 'f':
		return b - 'a' + 10, true
	}
	return 0, false
}

// UrlEncode implements urlencode(). Every byte outside [A-Za-z0-9-._~] is
// percent-encoded, including "%", so existing escapes are encoded again.
// Bytes are encoded one at a time whether or not they are valid UTF-8.
func UrlEncode(src string) string {
	src, _, _ = strings.Cut(src, "\x00")
	var encoded strings.Builder
	for i := range len(src) {
		if b := src[i]; isUnreservedByte(b) {
			encoded.WriteByte(b)
		} else {
			encoded.Write([]byte{'%', upperHex[b>>4], upperHex[b&0x0F]})
		}
	}
	return encoded.String()
}

// UrlDecode implements urldecode(). It returns false when the result is not
// set, which Fastly does for any "%" followed by a non-hex digit. An escape
// cut short by the end of the input is dropped, "+" decodes to a space, and
// decoded bytes are not checked for valid UTF-8.
func UrlDecode(src string) (string, bool) {
	src, _, _ = strings.Cut(src, "\x00")
	decoded := make([]byte, 0, len(src))
loop:
	for i := 0; i < len(src); i++ {
		switch src[i] {
		case '+':
			decoded = append(decoded, ' ')
		case '%':
			if i+1 >= len(src) {
				break loop
			}
			hi, ok := unhex(src[i+1])
			if !ok {
				return "", false
			}
			if i+2 >= len(src) {
				break loop
			}
			lo, ok := unhex(src[i+2])
			if !ok {
				return "", false
			}
			decoded = append(decoded, hi<<4|lo)
			i += 2
		default:
			decoded = append(decoded, src[i])
		}
	}
	// A decoded %00 ends the string on Fastly, but the escapes after it are
	// still validated, so truncation waits until decoding has finished.
	return string(terminateNullByte(decoded)), true
}
