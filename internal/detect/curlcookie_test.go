package detect

import (
	"slices"
	"strings"
	"testing"
	"time"
)

func TestCookieOptions(t *testing.T) {
	// The texts are joined at run time, so this file holds no text that
	// looks like a real cookie.
	sid := kv("sid", "=", fakeRand)
	lang := kv("lang", "=", "en")
	opt, long := "-"+"b", "--"+"cookie"
	for name, text := range map[string]string{
		"chrome bash":         "curl 'https://x.example/' \\\n  -H 'accept: */*' \\\n  " + opt + " '" + lang + "; " + sid + "' \\\n  -H 'user-agent: x'",
		"chrome bash $'":      "curl 'https://x.example/' \\\n  " + opt + " $'" + kv("note", "=", `it\'s`) + "; " + sid + "'",
		"chrome cmd":          "curl ^\"https://x.example/^\" ^\n  " + opt + " ^\"" + lang + "; " + sid + "^\" ^\n  -H ^\"accept: */*^\"",
		"powershell":          "curl.exe 'https://x.example/' `\r\n  " + opt + " '" + sid + "'",
		"double quotes":       "curl " + opt + ` "` + sid + `" https://x.example`,
		"combined":            "curl -s" + "b '" + sid + "' https://x.example",
		"no blank":            "curl " + opt + "'" + sid + "' https://x.example",
		"no quotes":           "curl " + opt + " " + sid + " https://x.example",
		"line start":          "curl https://x.example \\\n" + opt + " '" + sid + "'",
		"long":                "curl " + long + ` "` + sid + `" https://x.example`,
		"long with =":         "curl " + long + `="` + sid + `" https://x.example`,
		"long, no quotes":     "sqlmap -u https://x.example " + long + "=" + sid,
		"argument list":       `["curl", "` + opt + `", "` + lang + "; " + sid + `", "https://x.example"]`,
		"python list":         "['curl','" + opt + "','" + sid + "']",
		"quoted value":        "curl " + opt + " '" + kv("JSESSIONID", "=", `"ajax:123"`) + "; " + sid + "'",
		"bad pair between":    "curl " + opt + " '" + kv("a b", "=", "1") + "; flag; " + sid + "'",
		"second option":       "tar " + opt + " 20 -cf x.tar . && curl " + opt + " '" + sid + "'",
		"cmd quoted value":    "curl " + opt + " ^" + `"` + kv("JSESSIONID", "=", `^\^"ajax:123^\^"`) + "; " + sid + `^"`,
		"pretty list":         `["curl",` + "\n  " + `"` + opt + `",` + "\n  " + `"` + sid + `"` + "\n]",
		"pretty list CRLF":    `"` + opt + `",` + "\r\n  " + `"` + sid + `"`,
		"compact JSON":        `{"command":"curl https://x.example ` + opt + " " + sid + `","description":"Fetch page"}`,
		"quoted value, bare":  "curl " + opt + " " + kv("sid", "=", `"`+fakeRand+`"`) + " https://x.example",
		"single quoted, bare": "curl " + opt + " " + kv("a", "=", "1") + ";" + kv("sid", "=", "'"+fakeRand+"'") + " https://x.example",
		"quoted value, long":  "curl " + long + "=" + kv("sid", "=", `"`+fakeRand+`"`) + " https://x.example",
		"quoted value, JSON":  `{"command":"curl ` + opt + " " + kv("sid", "=", `\"`+fakeRand+`\"`) + ` https://x.example"}`,
		"padded, JSON":        `{"command":"curl https://x.example ` + opt + " " + kv("sid", "=", fakeRand+"==") + `","description":"Fetch"}`,
		"padded, JSON list":   `[{"command":"curl ` + opt + " " + kv("sid", "=", fakeRand+"==") + `"},{"command":"ls"}]`,
		"padded, second pair": "curl " + opt + " " + kv("a", "=", "1") + ";" + kv("sid", "=", fakeRand+"=") + `","x":"y"`,
		"after quoted value":  "curl " + opt + " " + kv("a", "=", `"x y"`) + ";" + sid + " https://x.example",
		"before &&":           "curl " + opt + " " + sid + "&&echo done",
		"before a pipe":       "curl " + opt + " " + sid + "|jq .",
		"with a digit":        "curl -s4" + "b '" + sid + "'",
		"other tool":          "ffuf -u https://x.example/FUZZ " + opt + " '" + sid + "'",
	} {
		// The padding "=" of a value is part of the value.
		isValue := func(v string) bool { return strings.TrimRight(v, "=") == fakeRand }
		if got := findCookieSecrets(text); !slices.ContainsFunc(got, isValue) {
			t.Errorf("%s: cookie value not found; value lengths %v", name, lengths(got))
		}
	}
}

func TestCookieOptionsOfOtherTools(t *testing.T) {
	opt := "-" + "b"
	random := fakeRand
	for name, text := range map[string]string{
		"go test bench":     "go test -" + "bench=BenchmarkDetect64KB ./...",
		"go test bench 2":   "go test -run x -" + "bench=" + random,
		"java":              "java -" + "bootclasspath=/opt/jdk-17.0.2/lib/rt.jar Main",
		"terraform":         "terraform init -" + "backend-config=" + kv("key", "=", random),
		"ldapsearch":        "ldapsearch -x -H ldap://dc01 " + opt + ` "OU=Users,OU=SMG2,DC=corp,DC=example,DC=com" "(sAMAccountName=bob)"`,
		"rsync":             "rsync -av " + opt + " --backup-dir=/srv/backup/2026-12-01 src/ dst/",
		"pg_dump":           "pg_dump " + opt + " --file=/var/backups/prod_2026-12-01.dump mydb",
		"ansible":           "ansible-playbook " + opt + " --extra-vars=" + kv("build", "=", random),
		"mvn upper case":    "mvn -" + "B -D" + kv("build", "=", random),
		"upper case option": "tool -" + "B " + kv("sid", "=", random),
		"cookie file":       "curl " + opt + " cookies-2026-12-01.txt https://x.example",
		"git branch":        "git checkout " + opt + " feature/login-2026-12-01",
		"word settings":     "curl " + opt + " '" + kv("lang", "=", "en") + "; " + kv("theme", "=", "light-mode-v2") + "'",
		"cookie jar":        "curl --" + "cookie-jar=" + kv("jar", "=", random),
		"cookies":           "wget --" + "cookies=" + kv("on", "=", random),
		"long, no argument": "curl --" + "cookie",
		"option at the end": "curl " + opt,
		"next line":         "curl " + opt + "\n" + kv("sid", "=", random),
		"open value quote":  "curl " + opt + ` a="x` + "\n" + kv("sid", "=", random) + `"`,
		"next JSON field":   "curl " + opt + " " + kv("lang", "=", "en") + `","next":"` + kv("x", "=", random) + `"`,
		"double dash":       "tool --" + "verb " + kv("sid", "=", random),
	} {
		if got := findCookieOptionSecrets(text); len(got) != 0 {
			t.Errorf("%s: found values of lengths %v, want none", name, lengths(got))
		}
	}
}

func TestCookieOptionsAreLinear(t *testing.T) {
	opt := "-" + "b"
	for name, text := range map[string]string{
		"option flood":     strings.Repeat(opt+" ", 350000),
		"open quote":       strings.Repeat(opt+" 'a=b; ", 130000),
		"open cmd quote":   strings.Repeat(opt+` ^"a=b; `, 110000),
		"quoted options":   strings.Repeat(`"`+opt+`", `, 170000),
		"long flood":       strings.Repeat("--"+"cookie=", 110000),
		"no white space":   strings.Repeat(",--"+"cookie=a=1;", 70000),
		"open value quote": strings.Repeat(opt+" a='x ", 150000),
		"value quotes":     strings.Repeat(opt+` a="`, 200000),
		"brackets":         strings.Repeat("[--"+"cookie=", 100000),
		"escaped":          `\` + strings.Repeat(",--"+"cookie=a=1;", 70000),
		"in open quote":    opt + " '" + strings.Repeat(",--"+"cookie=a=1;", 70000),
		"pairs":            opt + " '" + strings.Repeat("a=b;", 250000),
	} {
		start := time.Now()
		findCookieSecrets(text)
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s: took %s for %d KB", name, d, len(text)/1024)
		} else {
			t.Logf("%s: %s", name, d.Round(time.Millisecond))
		}
	}
}
