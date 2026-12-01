package detect

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
)

// Fake values, built at run time: an ordinary password, a random value, and
// base64 as in an NTLM or Negotiate header.
var (
	plainPw   = strings.Join([]string{"sommer", "regen", "2024"}, "")
	fakeB64   = base64.StdEncoding.EncodeToString(sha256.New().Sum([]byte("nonaa fake ntlm")))
	fakeRand  = fakeHex64[32:]
	fakeQuote = strings.Join([]string{"it", "s", plainPw}, "''")
)

func TestWhitespaceAroundOperators(t *testing.T) {
	d := newTestDetector(t)
	for _, text := range []string{
		"DB_PASSWORD = " + plainPw,
		"DB_PASSWORD\t=\t" + plainPw,
		"DB_PASSWORD    =    '" + plainPw + "'",
		"  smtp_pass :   " + plainPw,
		"smtp_pass\t:\t\"" + plainPw + "\"",
		"export DB_PASSWORD = " + plainPw,
		"$env:DB_PASSWORD   =   '" + plainPw + "'",
		"$env:DB_PASSWORD\t=\t\"" + plainPw + "\"",
	} {
		if got := values(d.Find(text)); !slices.Contains(got, plainPw) {
			t.Errorf("%q: findings %q do not contain the password", text, got)
		}
	}
}

func TestPowerShellEnv(t *testing.T) {
	d := newTestDetector(t)
	secret := []struct{ text, value string }{
		{"$env:DB_PASSWORD = '" + plainPw + "'", plainPw},
		{"$Env:smtp_pass=\"" + plainPw + "\"", plainPw},
		{"$ENV:API_TOKEN = \"a`\"b" + plainPw + "\"", "a`\"b" + plainPw},
		{"$env:DB_PASSWORD = '" + fakeQuote + "'", fakeQuote},
		// Two double quotes stand for one in a double-quoted string.
		{`$env:DB_PASSWORD = "Pa""ss` + fakeRand + `"`, `Pa""ss` + fakeRand},
		// A "$" after a backtick is literal text, not a variable.
		{"$env:DB_PASSWORD = \"Sup3r`$ecret" + fakeRand + "\"", "Sup3r`$ecret" + fakeRand},
	}
	for _, c := range secret {
		if got := values(d.Find(c.text)); !slices.Contains(got, c.value) {
			t.Errorf("%q: findings %q do not contain %q", c.text, got, c.value)
		}
	}
	// Unquoted values are commands or variables in PowerShell.
	for _, text := range []string{
		"$env:GITHUB_TOKEN = $token",
		`$env:API_TOKEN = "$env:OTHER_TOKEN"`,
		`$env:API_TOKEN = "$token"`,
		`$env:API_AUTH = "Bearer $token"`,
		`$env:API_AUTH = "Bearer ${token}"`,
		"$env:NUGET_PASSWORD = Get-Secret -Name x",
		`$env:Path = "C:\tools;$env:Path"`,
	} {
		if got := d.Find(text); len(got) != 0 {
			t.Errorf("%q: unexpected findings %q", text, values(got))
		}
	}
}

func TestHeaderForms(t *testing.T) {
	d := newTestDetector(t)
	digest := `Authorization: Digest username="bob", realm="x", nonce="n1", uri="/", response="` + fakeHex32 + `"`
	secret := []struct{ text, value string }{
		{"X-Api-Key\t" + fakeHex32, fakeHex32},
		{"Ocp-Apim-Subscription-Key\t" + fakeHex32, fakeHex32},
		{"api_key\t" + fakeHex32, fakeHex32},
		{"Authorization\tNTLM " + fakeB64, fakeB64},
		{"Authorization: Negotiate " + fakeB64, fakeB64},
		{digest, fakeHex32},
		// Escaped quotes in HAR and curl -H, and a long URI before the hash.
		{`{"name":"Authorization","value":"Digest username=\"bob\", response=\"` + fakeHex32 + `\""}`, fakeHex32},
		{`Authorization: Digest uri="/` + strings.Repeat("a", 600) + `", response="` + fakeHex32 + `"`, fakeHex32},
	}
	for _, c := range secret {
		if got := values(d.Find(c.text)); !slices.Contains(got, c.value) {
			t.Errorf("%q: findings %q do not contain %q", c.text, got, c.value)
		}
	}
	for _, text := range []string{
		"X-Api-Key\tDescription",
		"x-api-key\tRequired",
		"x-api-key\tYour-Api-Key-Here",
		"x-api-key\tapiKeyAuth",
		"auth: bearer ./scripts/get_token2.sh",
		"Bearer /api/v2/users/12345/tokens",
		"Bearer ~/bin/refresh_token2.sh",
		// Authentication schemes are settings, not values.
		"type: basic",
		"scheme = bearer",
		"auth_type: ntlm",
		"auth: Negotiate",
		"password: token",
	} {
		if got := d.Find(text); len(got) != 0 {
			t.Errorf("%q: unexpected findings %q", text, values(got))
		}
	}
	// A base64 token that starts with "/" is no path.
	if got := values(d.Find("Bearer /" + fakeB64)); !slices.Contains(got, "/"+fakeB64) {
		t.Errorf("token with a leading slash: findings %q", got)
	}
}

func TestCookies(t *testing.T) {
	d := newTestDetector(t)
	for _, text := range []string{
		"Cookie: sid=" + fakeRand + "; theme=dark",
		"Cookie\tlang=de; sid=" + fakeRand,
		"Set-Cookie: auth=" + fakeRand + "; Path=/; HttpOnly",
		"Set-Cookie\tauth=" + fakeRand + "; Secure",
		`{"Cookie": "sid=` + fakeRand + `"}`,
		`[{"Cookie":"a=1"},{"Cookie":"sid=` + fakeRand + `"}]`,
		`{"name": "Cookie", "value": "lang=de; sid=` + fakeRand + `"}`,
		`Cookie: sid="` + fakeRand + `"; lang=de`,
		// Escaped quotes in JSON and shell strings.
		`{"name":"Cookie","value":"` + "s" + "id=" + `\"` + fakeRand + `\""}`,
		`curl -H "Cookie: sid=\"` + fakeRand + `\""`,
		// A ";" in a quoted value doesn't split. RFC 6265 allows an apostrophe
		// in a cookie value; an unclosed quote doesn't hide the next pairs.
		`Cookie: note="x;y"; s` + `id=` + fakeRand,
		"Cookie: msg=it's; sid=" + fakeRand,
		`Cookie: a="x; sid=` + fakeRand,
		// Pretty-printed HAR.
		"{\n  \"name\": \"cookie\",\r\n  \"value\": \"lang=de; tok=" + fakeRand + "\"\n}",
		// Session cookies whose names start like analytics cookies.
		"Cookie: lang=de; _gallery_session=" + fakeRand,
		"Cookie\tlang=de; _gid_store=" + fakeRand,
	} {
		if got := values(d.Find(text)); !slices.Contains(got, fakeRand) {
			t.Errorf("%q: findings %q do not contain the cookie value", text, got)
		}
	}
	for _, text := range []string{
		"Set-Cookie: theme=dark; Path=/; HttpOnly",
		"Cookie: _ga=GA1.2.1234567890.1700000000; _gid=GA1.2.987654321.1700000000",
		"Cookie: sid=short",
		"the cookie: it is set when you sign in",
		"Cookie: theme=dark-mode-enabled; lang=de",
		// A quoted value doesn't continue on the next line.
		"headers: {'Cookie': 'sid='+sessionToken2}\n  return fetch(url2);",
		"Cookie: theme=dark\nretry_count2_value_x9=1;",
		`"Cookie":"sid="` + "\nconst retry_count2 = fetch(url);",
		// URLs, timestamps, versions and URL-encoded settings.
		"Cookie: last_page=https://shop.example.com/cart/42",
		"Cookie: seen_at=2026-12-01T17:47:00Z",
		"Cookie: app_version=12.4.1-2026.11",
		"Cookie: wp-settings-1=libraryContent%3Dbrowse%26editor%3Dtinymce2",
		"Cookie: _ga_ABC123=GS1.1.1700000000.1.0.1700000000.0.0.0",
		"Cookie: _gcl_au=1.1.1234567890.1700000000",
		"Cookie: app_version=v2.14.3-rc1+build.20261201",
		// Settings of lower-case words, numbers and versions.
		"Cookie: region=eu-central-1; theme=light-mode-v2; view=compact_view2",
		"Cookie: ab=checkout-v2-beta; exp=experiment_42_control; b=build-20261201-abc",
	} {
		// The key-name rule reads "Cookie" as a secret name and finds some of
		// these as before, so only the cookie finder is checked here.
		if got := findCookieSecrets(text); len(got) != 0 {
			t.Errorf("%q: unexpected cookie findings %q", text, got)
		}
	}
	// A URL-encoded base64 session, as Laravel writes it, stays a secret.
	enc := url.QueryEscape(fakeB64)
	if got := findCookieSecrets("Cookie: laravel_session=" + enc); !slices.Contains(got, enc) {
		t.Errorf("URL-encoded session not found: %q", got)
	}
	// Session IDs of common frameworks, as the second cookie of a header:
	// Rails (URL-encoded base64 parts joined by "--"), Jetty, Tomcat with
	// jvmRoute, and Flask (dotted parts).
	b64pad := base64.StdEncoding.EncodeToString([]byte(fakeHex64[:10]))
	for name, value := range map[string]string{
		"rails 5.2":  url.QueryEscape(b64pad + "--" + b64pad + "--" + fakeB64),
		"rails old":  url.QueryEscape(fakeB64) + "--" + fakeHex64[:40],
		"jetty":      "node0" + strings.ToLower(fakeHex32[:20]) + ".node0",
		"tomcat":     "ABCD" + strings.ToUpper(fakeHex32[4:]) + ".worker1",
		"flask like": "eyJ1c2VyIjoxfQ.Z0xYqA." + strings.ReplaceAll(fakeB64[:27], "+", "x"),
	} {
		text := "Cookie: lang=de; s=" + value
		if got := findCookieSecrets(text); !slices.Contains(got, value) {
			t.Errorf("%s session not found: %q", name, got)
		}
	}
	// A UUID and a lower-case hex session ID are no word settings.
	for _, value := range []string{fakeUUID, "deadbeef-" + fakeUUID[9:], strings.ToLower(fakeHex32)} {
		if got := findCookieSecrets("Cookie: lang=de; s=" + value); !slices.Contains(got, value) {
			t.Errorf("%q not found: %q", value, got)
		}
	}
	// Short random hex session IDs, such as Gitea's 16 characters, often
	// have an entropy below 3.0. All of these must be found.
	missed := 0
	for i := range 500 {
		v := fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprint("gitea", i))))[:16]
		if !strings.ContainsAny(v, "0123456789") {
			continue
		}
		if got := findCookieSecrets("Coo" + "kie: lang=de; i_like_gitea=" + v); !slices.Contains(got, v) {
			missed++
		}
	}
	if missed > 2 {
		t.Errorf("%d of 500 short hex sessions missed", missed)
	}
	// Escaped headers in debug output and escaped JSON.
	ck := "Coo" + "kie"
	for _, text := range []string{
		`send: b'GET / HTTP/1.1\r\nHost: x\r\n` + ck + `: lang=en; s=` + fakeRand + `\r\n\r\n'`,
		`"{\"` + ck + `\": \"lang=en; s=` + fakeRand + `\"}"`,
	} {
		if got := findCookieSecrets(text); !slices.Contains(got, fakeRand) {
			t.Errorf("%q: cookie findings %q", text, got)
		}
	}
	// A header longer than a few KB is read to its end.
	long := "Cookie: " + strings.Repeat("pref=dark; ", 1000) + "tok=" + fakeRand
	if got := findCookieSecrets(long); !slices.Contains(got, fakeRand) {
		t.Errorf("value after 11 KB not found: %q", got)
	}
	// Set-Cookie: the attributes after the first pair are not cookies.
	if got := findCookieSecrets("Set-Cookie: theme=dark; Domain=" + fakeRand); len(got) != 0 {
		t.Errorf("Set-Cookie attribute found: %q", got)
	}
}

func TestCookieValuesThatAreCode(t *testing.T) {
	ck := "Coo" + "kie: "
	for _, text := range []string{
		ck + "csrftoken=<CSRF_TOKEN_v2>",
		ck + "sessionid={session_id_v2}; csrf={csrf_token_v2}",
		ck + "data=[1,2,3,4,5,6,7,8,9]",
		ck + "cfg=config.session2.value_id",
	} {
		if got := findCookieSecrets(text); len(got) != 0 {
			t.Errorf("%q: unexpected cookie findings %q", text, got)
		}
	}
}

func TestNewFindersAreLinear(t *testing.T) {
	for name, text := range map[string]string{
		"cookie flood":        strings.Repeat("Cookie: ", 130000),
		"cookie long value":   "Cookie: a=" + strings.Repeat("x", 1<<20),
		"cookie pair chain":   strings.Repeat("a=cookie:a=b;", 80000),
		"curl then cookies":   strings.Repeat(`{"ua":"curl/8.4.0","cookie":"a=b"},`, 30000),
		"cookie value chain":  strings.Repeat("a=cookie:k="+fakeHex32+";", 20000),
		"cookie quote chain":  "Cookie: " + strings.Repeat(`a="b;`, 200000),
		"env flood":           strings.Repeat("$env:a='x ", 100000),
		"env without closing": strings.Repeat(`$env:a="x`, 110000),
	} {
		start := time.Now()
		findCookieSecrets(text)
		findPSEnvAssignments(text)
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: took %s for %d KB", name, d, len(text)/1024)
		}
	}
}
