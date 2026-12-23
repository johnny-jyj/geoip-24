package textenc

import "unicode/utf8"

// ToUTF8 keeps valid UTF-8 sequences and rewrites leftover bytes as Latin-1.
// RIR WHOIS dumps such as RIPE's ripe.db.inetnum.gz are ISO-8859-1.
func ToUTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	buf := make([]byte, 0, len(s)+8)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if r == utf8.RuneError && size == 1 {
			buf = utf8.AppendRune(buf, rune(s[i]))
			i++
			continue
		}
		buf = append(buf, s[i:i+size]...)
		i += size
	}
	return string(buf)
}

func Fields(in []string) []string {
	for i, s := range in {
		in[i] = ToUTF8(s)
	}
	return in
}
