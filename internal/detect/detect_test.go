package detect

import (
	"bytes"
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
	} {
		if got := IsSecretName(name); got != want {
			t.Errorf("IsSecretName(%q) = %v, want %v", name, got, want)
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
