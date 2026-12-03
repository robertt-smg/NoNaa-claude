package detect

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/zricethezav/gitleaks/v8/logging"
)

// Test tokens are built at run time, so that secret scanners do not flag
// this file.
var (
	fakeGitHubPAT = "ghp" + "_" + "aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5"
	fakeAnthropic = "sk-ant" + "-api03-" + strings.Repeat("Xy7_k2Lm9-Pq", 8)[:93] + "AA"
	fakeVaultRoot = "hv" + "s." + "CAESIJ1n7pX9qR4tU6wZ8yB2dF5h"
	fakeHex       = "a1b2c3" + "d4e5f6"
)

func newTestDetector(t *testing.T) *Detector {
	t.Helper()
	d, err := New()
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func values(fs []Finding) []string {
	var out []string
	for _, f := range fs {
		out = append(out, f.Value)
	}
	return out
}

func TestFindGitleaksAndNoNaaRules(t *testing.T) {
	d := newTestDetector(t)
	cases := map[string]string{
		"github pat":      "token is " + fakeGitHubPAT + " ok",
		"anthropic":       "ANTHROPIC=" + fakeAnthropic,
		"vault short":     "root token: " + fakeVaultRoot,
		"url credentials": "DATABASE=postgres://app:Xq9-zP4wLm@db.local:5432/app",
	}
	want := map[string]string{
		"github pat":      fakeGitHubPAT,
		"anthropic":       fakeAnthropic,
		"vault short":     fakeVaultRoot,
		"url credentials": "Xq9-zP4wLm",
	}
	for name, text := range cases {
		if got := values(d.Find(text)); !slices.Contains(got, want[name]) {
			t.Errorf("%s: findings %q do not contain %q", name, got, want[name])
		}
	}
}

// Fake passwords that contain secret words. They are built at run time, so
// secret scanners don't flag the test file.
var (
	wordPw   = strings.Join([]string{"my", "secret", "pass", "word"}, "")
	snakePw  = strings.Join([]string{"my", "db", "password"}, "_")
	camelKey = strings.Join([]string{"prod", "Api", "Key"}, "")
)

func TestKeyNameRule(t *testing.T) {
	d := newTestDetector(t)
	secret := []struct{ text, value string }{
		{"DB_PASSWORD=Sommer2026!", "Sommer2026!"},
		{"export API_KEY='abc 123 def'", "abc 123 def"},
		{`  smtp_pass: "p@ss:word"`, "p@ss:word"},
		{`{"clientSecret": "s3cr3t-value"}`, "s3cr3t-value"},
		{"vault_secret_id = 8f1e2d3c", "8f1e2d3c"},
		{"dbpassword: hunter2", "hunter2"},
		{"DB_PASS=$ecretP4ss", "$ecretP4ss"},
		{`key: "` + fakeHex + `"`, fakeHex},
		{"JWT_SIGNING_KEY := k9", ""}, // too short: not a finding
		// Still secrets: a PASS key in config, and identifier-like passwords
		// without code punctuation after them.
		{"PASS: Wint3rGarden9", "Wint3rGarden9"},
		{"DB_PASSWORD=myPassword", "myPassword"},
		{"api_key: deployApiKey", "deployApiKey"},
		// Secret words inside real passwords, followed by config punctuation.
		{"Server=db;User Id=sa;Password=" + wordPw + ";", wordPw},
		{"environment: {POSTGRES_PASSWORD: " + wordPw + "}", wordPw},
		{"{user: bob, password: " + wordPw + ", port: 5432}", wordPw},
		{"environment: [POSTGRES_PASSWORD=" + wordPw + ", PGDATA=/x]", wordPw},
		{"export DB_PASSWORD=" + wordPw + "; ./run.sh", wordPw},
		// Not go test output (no blank after the colon): PASS is a key, and
		// the whole value, secret included, is masked.
		{"--- PASS:password=" + wordPw + "", "password=" + wordPw + ""},
		// Identifier-like passwords in flow maps and lists. NoNaa can't tell
		// them from a Go variable such as "AuthKey: authKey,", so it masks both.
		{"environment: {POSTGRES_PASSWORD: " + snakePw + "}", snakePw},
		{"connect user=bob, password=" + snakePw + ", host=db", snakePw},
		{"{api_key: " + camelKey + "}", camelKey},
	}
	for _, c := range secret {
		got := values(d.Find(c.text))
		if c.value == "" {
			if len(got) != 0 {
				t.Errorf("%q: unexpected findings %q", c.text, got)
			}
			continue
		}
		if !slices.Contains(got, c.value) {
			t.Errorf("%q: findings %q do not contain %q", c.text, got, c.value)
		}
	}

	notSecret := []string{
		`password: "{{ vault_db_password }}"`,
		"API_KEY=${API_KEY}",
		"DB_PASSWORD=$DB_PASSWORD",
		"TOKEN_URL=https://login.example.com/token",
		"SSH_KEY_FILE=/home/u/.ssh/id_ed25519",
		"password: string",
		"api_key = config.api_key",
		"secret = os.getenv('SECRET')",
		"KEYCLOAK_REALM=main",
		"PASSWORD=********",
		"private_key: |",
		"token = NONAA_ABCDEFGHIJ",
		`secret: " ; "`,
		"lruEntry{key: key, findings: f}",
		`CACHE_KEY = "user-42-profile"`,
		"id-token: write",
		"for example key = value.",
		"postgres://user:password@host",
		`API_KEY = "value"`,
		"--- PASS: TestOrdinaryName (0.00s)",
		"ok\n    --- FAIL: TestOtherName/sub_case (0.01s)",
	}
	for _, text := range notSecret {
		if got := d.Find(text); len(got) != 0 {
			t.Errorf("%q: unexpected findings %q", text, values(got))
		}
	}
}

// Fake tokens, built at run time: a 64-character hex API token, a short hex
// token, a UUID token and Basic credentials.
var (
	fakeHex64 = fmt.Sprintf("%x", sha256.Sum256([]byte("nonaa fake bearer")))
	fakeHex32 = fakeHex64[:32]
	fakeUUID  = strings.Join([]string{fakeHex64[:8], fakeHex64[8:12], fakeHex64[12:16], fakeHex64[16:20], fakeHex64[20:32]}, "-")
	fakeBasic = base64.StdEncoding.EncodeToString([]byte("bob:" + fakeHex64[:12]))
)

func TestBearerTokens(t *testing.T) {
	d := newTestDetector(t)
	secret := []struct{ text, value string }{
		{"Authorization: Bearer " + fakeHex64, fakeHex64},
		{"curl -H 'Authorization: Bearer " + fakeHex64 + "' https://api.example.com", fakeHex64},
		// A bearer token without its header name.
		{"Bearer " + fakeHex64, fakeHex64},
		{"token was: Bearer " + fakeHex64 + ".", fakeHex64},
		{"Bearer " + fakeHex32, fakeHex32},
		{"Bearer " + fakeUUID, fakeUUID},
		// A UUID whose first block looks like a lower-case word, and a UUID
		// with a prefix (HubSpot private app). The word allowlist of the
		// bare rule drops both; nonaa-bearer-uuid finds them.
		{"Bearer deadbeef-" + fakeUUID[9:], "deadbeef-" + fakeUUID[9:]},
		{"Bearer pat-na1-" + fakeUUID, "pat-na1-" + fakeUUID},
	}
	for _, c := range secret {
		if got := values(d.Find(c.text)); !slices.Contains(got, c.value) {
			t.Errorf("%q: findings %q do not contain %q", c.text, got, c.value)
		}
	}

	// The header rule itself, also in the form "name<TAB>value" that browser
	// DevTools and Bruno copy. Basic and Token are only found by this rule.
	for _, c := range []struct{ text, value string }{
		// 18 characters: too short for the bare rule, so only this rule finds it.
		{"Authorization\tBearer " + fakeHex64[:18], fakeHex64[:18]},
		{"Authorization\tBasic " + fakeBasic, fakeBasic},
		{"Proxy-Authorization\tBasic " + fakeBasic, fakeBasic},
		{"Authorization\tToken " + fakeHex64, fakeHex64},
		{"Authorization: Token " + fakeHex64 + ".", fakeHex64},
	} {
		fs := d.Find(c.text)
		if !hasFinding(fs, "nonaa-authorization-header") || !slices.Contains(values(fs), c.value) {
			t.Errorf("%q: Authorization rule did not find %q, findings %q", c.text, c.value, values(fs))
		}
	}

	// A bare "Bearer" and its token must be on the same line.
	if fs := d.Find("Bearer\n" + fakeHex64); hasFinding(fs, "nonaa-bearer-token") {
		t.Errorf("bearer rule read across a line break: %q", values(fs))
	}

	notSecret := []string{
		"the authorization token https://login.example.com/common/oauth2/v2.0/token",
		"## Authorization\n\nToken refresh_interval_v2_seconds",
		"// Authorization token\nauthorizationTokenHeader := \"X-Auth\"",
		"// Set the authorization bearer\n\theaders.Authorization = value",
		"authorization bearer oauth2-proxy-v7.4.0-linux-amd64",
		"level=info scheme=bearer trace_id=" + fakeHex32,
		"bearer spring-security-oauth2-jose-6.2.1",
		"bearer github.com/golang-jwt/jwt/v5",
		"Bearer OAuth2AuthorizedClientManager",
		"Bearer authentication is described in RFC 6750.",
		"Authorization: Bearer ${TOKEN}",
		"Authorization: Bearer <token>",
		"Authorization: Bearer ************************",
		"Bearer AuthenticationHeaderProvider",
		"Bearer NONAA_ABCDEFGHIJ",
		`req.Header.Set("Authorization", "Bearer "+token)`,
		`fmt.Sprintf("Bearer %s", token)`,
	}
	for _, text := range notSecret {
		if got := d.Find(text); len(got) != 0 {
			t.Errorf("%q: unexpected findings %q", text, values(got))
		}
	}
}

func hasFinding(fs []Finding, rule string) bool {
	return slices.ContainsFunc(fs, func(f Finding) bool { return f.RuleID == rule })
}

func TestPlaceholderIsNotDetectedAgain(t *testing.T) {
	d := newTestDetector(t)
	text := "API_KEY=NONAA_K3J5M7Q2XA\nauth_token: NONAA_ZZZZZZZZZZ"
	if got := d.Find(text); len(got) != 0 {
		t.Errorf("placeholders detected: %q", values(got))
	}
}

func TestFindIsCachedAndStable(t *testing.T) {
	d := newTestDetector(t)
	text := "DB_PASSWORD=Sommer2026!"
	first, second := d.Find(text), d.Find(text)
	if !slices.Equal(values(first), values(second)) {
		t.Errorf("cached result differs: %v vs %v", first, second)
	}
}

func TestGitleaksLogsNothing(t *testing.T) {
	d := newTestDetector(t)
	var buf bytes.Buffer
	logging.Logger = logging.Logger.Output(&buf)
	d.Find("fresh text " + fakeGitHubPAT)
	if buf.Len() != 0 {
		t.Errorf("gitleaks wrote to its logger: %q", buf.String())
	}
}

func TestIsSecretName(t *testing.T) {
	for name, want := range map[string]bool{
		"DB_PASSWORD": true, "apiKey": true, "secret_id": true, "AUTH": true,
		"PASSWORD_FILE": false, "TOKEN_TTL": false, "KEYCLOAK_URL": false, "USER": false,
		"auth_user": false, "Description": false, "key": true, "cacheKey": false,
		"SECRET_KEY": true, "sshKey": true, "KeyNameRuleID": false, "keyId": false,
		"PWD": true, "DB_PWD": true, "DB-PWD": true, "AQ_FILE_SERVER_NETPWD": true, "netPwd": true,
		"NETPWD": true, "NETPASSWORD": true, "PWD_FILE": false, "NETPWD_FILE": false, "PWDHASH": false,
		"OLDPWD": false, "NETPWD2": true, "DB_PWD2": true, "PWD12": true, "PWD2HASH": false,
	} {
		if got := IsSecretName(name); got != want {
			t.Errorf("IsSecretName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestPWDPathValues(t *testing.T) {
	const pw = "Xq7vR2mK9pLs"
	for text, want := range map[string]string{
		"PWD=/var/lib/app":         "",
		"ORIGPWD=~/work":           "",
		`NETPWD=C:\Users\bob`:      "",
		"NETPWD=D:/data":           "",
		`SHARE_PWD=\\server\share`: "",
		"PWD=./build":              "",
		"NETPWD=" + pw:             pw,
		"NETPWD2=" + pw:            pw,
		"DB_PWD2=" + pw:            pw,
		"DB_PASSWORD_PWD=/" + pw:   "/" + pw,
		"PASSWORD=/" + pw:          "/" + pw,
		"ORIGPWD=./out/bin":        "",
		`NETPWD=..\share`:          "",
		"NETPWD=~bob/" + pw:        "~bob/" + pw,
		"PWD_KEY=/" + pw:           "/" + pw,
	} {
		got := findKeyNameSecrets(text)
		if want == "" {
			if len(got) != 0 {
				t.Errorf("%q: unexpected findings %q", text, got)
			}
			continue
		}
		if !slices.Contains(got, want) {
			t.Errorf("%q: findings %q do not contain %q", text, got, want)
		}
	}
}

func TestFindAssignmentsIsLinear(t *testing.T) {
	for name, c := range map[string]struct {
		text string
		n    int
	}{
		"many lines":           {strings.Repeat("name: value line here\n", 8000), 8000},
		"one long line":        {strings.Repeat("a:b ", 100000), 100000},
		"minified JSON":        {"{" + strings.Repeat(`"ab":1,`, 50000) + `"z":2}`, 50001},
		"log style, no breaks": {strings.Repeat(`{"ab": 1}, `, 50000), 50000},
		"long indent":          {strings.Repeat(" ", 10000) + strings.Repeat("a:b ", 50000), 50000},
	} {
		start := time.Now()
		if n := len(FindAssignments(c.text)); n != c.n {
			t.Errorf("%s: assignments = %d, want %d", name, n, c.n)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: FindAssignments took %s for %d KB", name, d, len(c.text)/1024)
		}
	}
}
