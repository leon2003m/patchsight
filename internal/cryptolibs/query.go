package cryptolibs

import (
	"strings"
	"unicode"
)

// MaxQueryRunes bounds the search text.
const MaxQueryRunes = 100

// Query is a parsed search of the crypto library page: a name part (a part of
// a library family or of a package name, any case) and an optional version test.
type Query struct {
	Text string // lower case; "" = every library
	Op   string // "", "<", "<=", ">", ">=" or "="
	Ver  string
}

// ParseQuery reads "openssl", "openssl < 3.0.13", "openssl<=3.0.13",
// "openssl = 3.0.11", "openssl 3.0.11" (a last word that starts with a digit
// is an exact version) or "< 3.0.13" (every library). Input is cut at
// MaxQueryRunes.
func ParseQuery(q string) Query {
	q = strings.TrimSpace(q)
	if r := []rune(q); len(r) > MaxQueryRunes {
		q = string(r[:MaxQueryRunes])
	}
	var out Query
	if i := strings.IndexAny(q, "<>="); i >= 0 {
		out.Text = q[:i]
		rest := q[i:]
		for _, op := range []string{"<=", ">=", "==", "<", ">", "="} {
			if strings.HasPrefix(rest, op) {
				out.Op = op
				if op == "==" {
					out.Op = "="
				}
				out.Ver = strings.TrimSpace(rest[len(op):])
				break
			}
		}
		if out.Ver == "" {
			out.Op = ""
		}
	} else if f := strings.Fields(q); len(f) >= 2 && startsDigit(f[len(f)-1]) {
		out.Text = strings.Join(f[:len(f)-1], " ")
		out.Op, out.Ver = "=", f[len(f)-1]
	} else {
		out.Text = q
	}
	out.Text = strings.ToLower(strings.TrimSpace(out.Text))
	return out
}

func startsDigit(s string) bool { return s != "" && unicode.IsDigit(rune(s[0])) }
