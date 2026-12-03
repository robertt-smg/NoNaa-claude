package detect

import (
	"strings"
)

// Rule IDs of the finance finders.
const (
	CreditCardRuleID = "nonaa-credit-card"
	IBANRuleID       = "nonaa-iban"
)

// The finance finders are hand-written scanners, not regexes. A greedy
// regex for grouped numbers takes a neighbouring group ("0000 4111 1111 …")
// or the next word after an IBAN and then misses the number. The scanners
// try each start position after a boundary and read at most a few dozen
// characters from there, so the cost stays linear.

// findCreditCards returns the card numbers in text: as written, and also as
// digits only, so the number is masked where it is written without
// separators too.
func findCreditCards(text string) []string {
	var out []string
	for i := 0; i < len(text); i++ {
		if !isDigit(text[i]) || !cardStartOK(text, i) {
			continue
		}
		if end, digits, ok := readCard(text, i); ok {
			out = append(out, text[i:end])
			if digits != text[i:end] {
				out = append(out, digits)
			}
			i = end - 1
		}
	}
	return out
}

// cardStartOK reports whether a card number may start at text[i]. The
// character before must not be part of a word or a number. A comma, a
// label with a dash, and GDS form of payment codes such as "CCVI4111…" or
// "VI4111…" are allowed.
func cardStartOK(text string, i int) bool {
	if i == 0 {
		return true
	}
	c := text[i-1]
	switch {
	case c == ',':
		// A field in a CSV row.
		return true
	case c == '-':
		// "order-4111…" is a label. After a digit, as in "2026-4111…", the
		// dash joins the parts of a date or of a longer number.
		return i < 2 || !isDigit(text[i-2])
	case isDigit(c) || c == '.' || c == '+' || c == '_':
		return false
	case !isUpper(c):
		return !isLetter(c)
	}
	// A run of upper-case letters that ends with a brand code.
	j := i
	for j > 0 && isUpper(text[j-1]) {
		j--
	}
	run := text[j:i]
	if len(run) < 2 || len(run) > 6 || !gdsBrands[run[len(run)-2:]] {
		return false
	}
	return j == 0 || !isLetter(text[j-1]) && !isDigit(text[j-1])
}

// gdsBrands are the two-letter card codes in GDS form of payment entries.
var gdsBrands = map[string]bool{"VI": true, "CA": true, "MC": true, "AX": true, "DC": true,
	"DS": true, "JC": true, "TP": true, "UP": true, "CU": true}

// readCard reads a card number at text[i]: one run of digits, groups of 4
// (the last group 1 to 4 digits), or the groups 4-6-5 and 4-6-4. The
// groups are separated by one blank or one "-", the same throughout. It
// tries the longest grouping first. It returns the end of the number and
// its digits.
func readCard(text string, i int) (end int, digits string, ok bool) {
	var groups []int // end index of each group
	var lens []int   // digits in each group
	var sep byte     // separator, 0 before the second group
	var b strings.Builder
	for j := i; j < len(text) && b.Len() <= 19; {
		k := j
		for k < len(text) && isDigit(text[k]) && b.Len()+(k-j) < 20 {
			k++
		}
		if k == j {
			break
		}
		b.WriteString(text[j:k])
		groups = append(groups, k)
		lens = append(lens, k-j)
		if k+1 >= len(text) || !isDigit(text[k+1]) || (text[k] != ' ' && text[k] != '-') {
			break
		}
		if sep == 0 {
			sep = text[k]
		} else if text[k] != sep {
			break
		}
		j = k + 1
	}
	all := b.String()
	n := 0
	for g := len(groups); g >= 1; g-- {
		n = 0
		for _, l := range lens[:g] {
			n += l
		}
		if n > 19 || !cardGrouping(lens[:g]) || !cardEndOK(text, groups[g-1], g < len(groups)) {
			continue
		}
		d := all[:n]
		if isCardNumber(d) {
			return groups[g-1], d, true
		}
	}
	return 0, "", false
}

// cardGrouping reports whether the group lengths form a card number layout.
func cardGrouping(lens []int) bool {
	switch {
	case len(lens) == 1:
		return lens[0] >= 14 && lens[0] <= 19
	case len(lens) == 3 && lens[0] == 4 && lens[1] == 6 && (lens[2] == 5 || lens[2] == 4):
		return true
	case len(lens) >= 4 && len(lens) <= 5:
		for _, l := range lens[:len(lens)-1] {
			if l != 4 {
				return false
			}
		}
		last := lens[len(lens)-1]
		return last >= 1 && last <= 4 && (len(lens) == 4) == (last == 4)
	}
	return false
}

// cardEndOK reports whether a card number may end at text[end]. A blank
// before another group is fine when the number has fewer groups than were
// read; otherwise no letter, digit or number continuation may follow.
func cardEndOK(text string, end int, shorter bool) bool {
	if end >= len(text) {
		return true
	}
	c := text[end]
	if shorter {
		return c == ' '
	}
	if isLetter(c) || isDigit(c) || c == '_' {
		return false
	}
	// A "/" may follow: GDS entries write the expiry date as "/1228". A ","
	// may follow too: the next field of a CSV row, such as the security code.
	if (c == '.' || c == '-' || c == '+') && end+1 < len(text) && isDigit(text[end+1]) {
		return false
	}
	return true
}

// isCardNumber checks the brand prefix and length, and the Luhn sum. A
// number of one repeated digit never passes both.
func isCardNumber(d string) bool {
	if !cardBrand(d) {
		return false
	}
	sum := 0
	for i := len(d) - 1; i >= 0; i-- {
		v := int(d[i] - '0')
		if (len(d)-i)%2 == 0 {
			v *= 2
			if v > 9 {
				v -= 9
			}
		}
		sum += v
	}
	return sum%10 == 0
}

// cardBrand reports whether d has the prefix and the length of a card
// brand. Visa numbers with 13 digits are no longer issued and look like
// German phone numbers and EAN-13 codes, so they are left out. Maestro and
// Mir are not covered.
func cardBrand(d string) bool {
	n := len(d)
	p := func(k int) int {
		v := 0
		for _, c := range d[:k] {
			v = v*10 + int(c-'0')
		}
		return v
	}
	in := func(lo, hi int) bool { return n >= lo && n <= hi }
	switch p2, p3, p4 := p(2), p(3), p(4); {
	case d[0] == '4':
		return n == 16 || n == 19 // Visa
	case p2 >= 51 && p2 <= 55, p4 >= 2221 && p4 <= 2720:
		return n == 16 // Mastercard
	case p2 == 34 || p2 == 37:
		return n == 15 // American Express
	case p4 == 6011, p3 >= 644 && p3 <= 649, p2 == 65:
		return in(16, 19) // Discover
	case p4 >= 3528 && p4 <= 3589:
		return in(16, 19) // JCB
	case p2 == 36:
		return in(14, 19) // Diners Club
	case p3 >= 300 && p3 <= 305, p2 == 38, p2 == 39:
		return in(16, 19) // Diners Club
	case p2 == 62:
		return in(16, 19) // UnionPay
	}
	return false
}

// findIBANs returns the IBANs in text, as written and in the compact form.
func findIBANs(text string) []string {
	var out []string
	for i := 0; i+4 <= len(text); i++ {
		if !isUpper(text[i]) || i > 0 && (isLetter(text[i-1]) || isDigit(text[i-1]) || text[i-1] == '_') {
			continue
		}
		if end, compact, ok := readIBAN(text, i); ok {
			out = append(out, text[i:end])
			if compact != text[i:end] {
				out = append(out, compact)
			}
			i = end - 1
		}
	}
	return out
}

// readIBAN reads an IBAN at text[i]: the country code, two check digits,
// and exactly the rest of the length for that country, compact or in groups
// of four separated by one blank.
func readIBAN(text string, i int) (end int, compact string, ok bool) {
	if !isUpper(text[i+1]) || !isDigit(text[i+2]) || !isDigit(text[i+3]) {
		return 0, "", false
	}
	length, known := ibanLengths[text[i:i+2]]
	if !known {
		return 0, "", false
	}
	var b strings.Builder
	b.WriteString(text[i : i+4])
	j := i + 4
	grouped := j < len(text) && text[j] == ' '
	for b.Len() < length {
		if grouped && b.Len()%4 == 0 {
			if j >= len(text) || text[j] != ' ' {
				return 0, "", false
			}
			j++
		}
		if j >= len(text) || !isUpper(text[j]) && !isDigit(text[j]) {
			return 0, "", false
		}
		b.WriteByte(text[j])
		j++
	}
	if j < len(text) && (isLetter(text[j]) || isDigit(text[j]) || text[j] == '_') {
		return 0, "", false
	}
	compact = b.String()
	if !ibanChecksumOK(compact) {
		return 0, "", false
	}
	return j, compact, true
}

// ibanChecksumOK runs the ISO 7064 mod-97 check: the result must be 1.
func ibanChecksumOK(iban string) bool {
	rearranged := iban[4:] + iban[:4]
	rem := 0
	for i := 0; i < len(rearranged); i++ {
		c := rearranged[i]
		if isDigit(c) {
			rem = (rem*10 + int(c-'0')) % 97
		} else {
			v := int(c-'A') + 10
			rem = (rem*100 + v) % 97
		}
	}
	return rem == 1
}

// ibanLengths are the IBAN lengths per country, from the ISO 13616 registry.
var ibanLengths = map[string]int{
	"AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22, "BH": 22,
	"BI": 27, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22, "DJ": 27,
	"DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FK": 18, "FO": 18, "FR": 27,
	"GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HN": 28, "HR": 21, "HU": 28,
	"IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28,
	"LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "LY": 25, "MC": 27, "MD": 24, "ME": 22,
	"MK": 19, "MN": 20, "MR": 27, "MT": 31, "MU": 30, "NI": 28, "NL": 18, "NO": 15, "OM": 23,
	"PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22, "RU": 33, "SA": 24,
	"SC": 31, "SD": 18, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "SO": 23, "ST": 25, "SV": 28,
	"TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20, "YE": 30,
}

// compactNumber removes blanks and "-" from a card number or IBAN, so a
// never-mask entry covers every way of writing it.
func compactNumber(s string) string {
	return strings.NewReplacer(" ", "", "-", "").Replace(s)
}

func isDigit(c byte) bool  { return c >= '0' && c <= '9' }
func isUpper(c byte) bool  { return c >= 'A' && c <= 'Z' }
func isLetter(c byte) bool { return isUpper(c) || c >= 'a' && c <= 'z' || c >= 0x80 }
