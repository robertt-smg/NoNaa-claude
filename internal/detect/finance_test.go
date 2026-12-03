package detect

import (
	"fmt"
	"math/rand"
	"slices"
	"strings"
	"testing"
	"time"
)

// luhnComplete appends the Luhn check digit to prefix and fills it up to n
// digits with a fixed pattern.
func luhnComplete(prefix string, n int) string {
	d := prefix
	for i := 0; len(d) < n-1; i++ {
		d += string(rune('0' + (i*7+3)%10))
	}
	for c := byte('0'); c <= '9'; c++ {
		if cand := d + string(c); luhnOK(cand) {
			return cand
		}
	}
	panic("no check digit")
}

func luhnOK(d string) bool {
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

// group writes d in groups of the given sizes, joined by sep.
func group(d, sep string, sizes ...int) string {
	var parts []string
	for _, s := range sizes {
		parts = append(parts, d[:s])
		d = d[s:]
	}
	return strings.Join(parts, sep)
}

// makeIBAN builds a valid IBAN for country with the given BBAN.
func makeIBAN(country, bban string) string {
	for c := 2; c <= 98; c++ {
		iban := fmt.Sprintf("%s%02d%s", country, c, bban)
		if ibanChecksumOK(iban) {
			return iban
		}
	}
	panic("no check digits")
}

func groupIBAN(iban string) string {
	var parts []string
	for len(iban) > 4 {
		parts = append(parts, iban[:4])
		iban = iban[4:]
	}
	return strings.Join(append(parts, iban), " ")
}

func TestCreditCardsFound(t *testing.T) {
	visa := luhnComplete("4", 16)
	for name, c := range map[string]struct{ text, want string }{
		"visa run":           {"card " + visa + " ok", visa},
		"visa blanks":        {"card " + group(visa, " ", 4, 4, 4, 4) + ".", group(visa, " ", 4, 4, 4, 4)},
		"visa dashes":        {"(" + group(visa, "-", 4, 4, 4, 4) + ")", group(visa, "-", 4, 4, 4, 4)},
		"visa 19":            {"x " + group(luhnComplete("4", 19), " ", 4, 4, 4, 4, 3), group(luhnComplete("4", 19), " ", 4, 4, 4, 4, 3)},
		"mastercard 5x":      {"n=" + luhnComplete("53", 16), luhnComplete("53", 16)},
		"mastercard 2x":      {"n " + luhnComplete("2500", 16), luhnComplete("2500", 16)},
		"amex 4-6-5":         {"amex " + group(luhnComplete("37", 15), " ", 4, 6, 5), group(luhnComplete("37", 15), " ", 4, 6, 5)},
		"diners 4-6-4":       {"d " + group(luhnComplete("36", 14), " ", 4, 6, 4), group(luhnComplete("36", 14), " ", 4, 6, 4)},
		"discover":           {"d " + luhnComplete("6011", 16), luhnComplete("6011", 16)},
		"jcb":                {"j " + luhnComplete("3530", 16), luhnComplete("3530", 16)},
		"unionpay 19":        {"u " + luhnComplete("62", 19), luhnComplete("62", 19)},
		"in JSON":            {`{"card":"` + visa + `"}`, visa},
		"text start":         {visa, visa},
		"after a group":      {"0000 " + group(visa, " ", 4, 4, 4, 4), group(visa, " ", 4, 4, 4, 4)},
		"after a phone":      {"tel 030 1234567 " + group(visa, " ", 4, 4, 4, 4), group(visa, " ", 4, 4, 4, 4)},
		"before a year":      {group(visa, " ", 4, 4, 4, 4) + " 2026", group(visa, " ", 4, 4, 4, 4)},
		"GDS CCVI":           {"FP CCVI" + visa + "/1228", visa},
		"GDS VI":             {"FP VI" + visa, visa},
		"GDS FPCCVI":         {"FPCCVI" + visa, visa},
		"csv field":          {"name," + visa + ",12/28", visa},
		"csv, code after":    {visa + ",123", visa},
		"csv, number before": {"17," + visa + ";x", visa},
		"label with dash":    {"order-" + visa, visa},
		"sentence end":       {"the card is " + visa + ".", visa},
	} {
		got := findCreditCards(c.text)
		if !slices.Contains(got, c.want) {
			t.Errorf("%s: %d digits not found; found lengths %v", name, len(c.want), lengths(got))
		}
		if compact := compactNumber(c.want); !slices.Contains(got, compact) {
			t.Errorf("%s: compact form not found", name)
		}
	}
}

func TestCreditCardsNotFound(t *testing.T) {
	visa := luhnComplete("4", 16)
	bad := visa[:15] + string('0'+(visa[15]-'0'+1)%10)
	for name, text := range map[string]string{
		"luhn wrong":             "card " + bad,
		"visa 13":                "tel " + luhnComplete("4", 13),
		"amex length 16":         luhnComplete("37", 16),
		"imei 15":                "imei " + luhnComplete("35", 15),
		"jcb outside range":      luhnComplete("3500", 16),
		"one digit":              strings.Repeat("4", 16),
		"inside a number":        "1" + visa,
		"before a digit":         visa + "1",
		"after a letter":         "x" + visa,
		"lower before code":      "aVI" + visa,
		"digit before code":      "9CCVI" + visa,
		"long upper run":         "ABCDEVI" + visa,
		"letter after":           visa + "x",
		"underscore after":       visa + "_id",
		"decimal":                visa + ".5",
		"version":                "v1." + visa,
		"date before":            "2026-" + visa,
		"number and dash before": "12-" + visa,
		"date after":             visa + "-01",
		"plus before":            "+" + visa,
		"mixed separators":       group(visa, " ", 4, 4) + "-" + group(visa[8:], " ", 4, 4),
		"two blanks":             group(visa, "  ", 4, 4, 4, 4),
		"order id 3-groups":      group(visa, " ", 4, 4, 8),
		"uuid digits":            "12345678-1234-1234-1234-123456789012",
		"20 digits":              visa + "0000",
	} {
		if got := findCreditCards(text); len(got) != 0 {
			t.Errorf("%s: found lengths %v", name, lengths(got))
		}
	}
}

func TestIBANs(t *testing.T) {
	for name, iban := range map[string]string{
		"DE": makeIBAN("DE", "370400440532013000"),
		"AT": makeIBAN("AT", "1904300234573201"),
		"CH": makeIBAN("CH", "00762011623852957"),
		"GB": makeIBAN("GB", "NWBK60161331926819"),
		"FR": makeIBAN("FR", "20041010050500013M02606"),
		"NL": makeIBAN("NL", "ABNA0417164300"),
		"ES": makeIBAN("ES", "21000418450200051332"),
		"IT": makeIBAN("IT", "X0542811101000000123456"),
	} {
		grouped := groupIBAN(iban)
		for _, text := range []string{
			"IBAN: " + iban + " BIC COBADEFFXXX",
			"IBAN " + grouped + " BIC COBADEFFXXX",
			grouped + " BLZ 37040044",
			`{"iban":"` + iban + `"}`,
		} {
			got := findIBANs(text)
			if !slices.Contains(got, iban) {
				t.Errorf("%s: not found in %d-character text; lengths %v", name, len(text), lengths(got))
			}
		}
	}
	good := makeIBAN("DE", "370400440532013000")
	wrongCheck := good[:2] + fmt.Sprintf("%02d", (int(good[2]-'0')*10+int(good[3]-'0'))%97+1) + good[4:]
	for name, text := range map[string]string{
		"wrong check digits": wrongCheck,
		"wrong length":       makeIBAN("DE", "37040044053201300"),
		"lower case":         strings.ToLower(good),
		"unknown country":    makeIBAN("ZZ", "370400440532013000"),
		"after a letter":     "x" + good,
		"letter after":       good + "A",
		"digit after":        good + "1",
		"group of 5":         good[:4] + " " + good[4:9] + " " + good[9:],
	} {
		if got := findIBANs(text); len(got) != 0 {
			t.Errorf("%s: found lengths %v", name, lengths(got))
		}
	}
}

// TestRandomNumbersRarelyCards checks the false positive rate of random
// 16-digit numbers that are no cards: about 1 in 40 has a card prefix and
// passes the Luhn check.
func TestRandomNumbersRarelyCards(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	found := 0
	for range 20000 {
		d := fmt.Sprintf("%d%015d", 1+r.Intn(9), r.Int63n(1e15))
		if len(findCreditCards("id "+d)) > 0 {
			found++
		}
	}
	if found > 20000/25 {
		t.Errorf("%d of 20000 random numbers found as cards", found)
	}
}

func TestFinanceFindersAreLinear(t *testing.T) {
	visa := luhnComplete("4", 16)
	for name, text := range map[string]string{
		"digit groups":  strings.Repeat("1234 ", 220000),
		"digit run":     strings.Repeat("7", 1<<20),
		"dash groups":   strings.Repeat("4111-", 220000),
		"cards":         strings.Repeat(group(visa, " ", 4, 4, 4, 4)+"; ", 50000),
		"country codes": strings.Repeat("DE89 ", 220000),
		"upper words":   strings.Repeat("CCVI ", 220000),
	} {
		start := time.Now()
		findCreditCards(text)
		findIBANs(text)
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s: took %s for %d KB", name, d, len(text)>>10)
		}
	}
}

func TestFinanceInFind(t *testing.T) {
	visa := luhnComplete("4", 16)
	iban := makeIBAN("DE", "370400440532013000")
	got := findValues(t, "pay with "+group(visa, " ", 4, 4, 4, 4)+" or to "+groupIBAN(iban))
	for _, want := range []string{visa, group(visa, " ", 4, 4, 4, 4), iban, groupIBAN(iban)} {
		if !slices.Contains(got, want) {
			t.Errorf("value of %d characters not found; lengths %v", len(want), lengths(got))
		}
	}
}
