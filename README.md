# NoNaaClaude

The grandmotherly proxy between your secrets and Claude. Because someone has to
tell Claude what not to share.

<p align="center">
  <img src="docs/nonaa-garden.jpg" width="320"
       alt="A smiling grandmother in Nonna's Garden watches a child build a sand castle with flags and seashells; a sunburst and a padlock are pressed into the sand">
</p>

When you work with Claude Code, your secrets can travel to the Anthropic API
without you noticing: Claude reads a `.env` file, you paste a config snippet,
or VS Code adds the open file to your prompt. NoNaa runs on your own PC, between
Claude Code and the Anthropic API. It replaces every secret with a placeholder
before a request leaves your PC, and it puts the real value back into the
answer. Claude Code works as before; Claude only ever sees the placeholders.

```
Claude Code  ──►  NoNaa on 127.0.0.1  ──►  api.anthropic.com
  sk-live-4f9…                  NONAA_K3J5M7Q2XA
```

- Runs locally on Windows. No Docker, no WSL, no server, no cloud scanner.
- Works with a Claude subscription (Pro, Max, Team) and with an API key.
- Works with the Claude Code CLI and the VS Code extension.
- Needs no admin rights.

## Install

Open **PowerShell** (not as administrator) and run this one line:

```powershell
irm https://github.com/robertt-smg/NoNaa-claude/releases/latest/download/install.ps1 | iex
```

Then close all VS Code windows and Claude Code terminals and open them again.
That's it.

The script downloads `nonaa.exe` from the latest GitHub release, checks its
SHA-256 checksum, and runs `nonaa.exe install`. The installer does three
things:

1. It copies `nonaa.exe` to `%LOCALAPPDATA%\Programs\NoNaa\`.
2. It adds two entries to your Claude Code user settings
   (`%USERPROFILE%\.claude\settings.json`). The first time, it saves the
   original file as `settings.json.nonaa-backup` next to it:
   - `env.ANTHROPIC_BASE_URL`, which sends Claude Code's requests to NoNaa.
   - A `SessionStart` hook, which starts NoNaa when a Claude Code session
     opens and tells Claude about the placeholders.
3. It starts NoNaa.

### Why a PowerShell line instead of a download link

`nonaa.exe` isn't signed with a Windows code-signing certificate yet. Such a
certificate costs money every year, and the free option for open-source
projects (the SignPath Foundation) needs a project with some history first.

When you download an unsigned program with a browser, Windows marks the file as
"from the internet", and SmartScreen shows a blue "Windows protected your PC"
warning. A download through PowerShell doesn't get this mark, so you see no
warning. That doesn't make the program less safe to check:

- The script compares the SHA-256 checksum of `nonaa.exe` with the
  `SHA256SUMS` file of the release, and stops if they differ. This proves
  that the download is complete and unchanged. It doesn't prove the origin,
  because both files come from the same place; for that, use
  [Verify a release](#verify-a-release).
- `SHA256SUMS` is signed with Sigstore. The signature proves that the GitHub
  Actions release workflow of this repository created it. See
  [Verify a release](#verify-a-release).
- Each release also has a GitHub build attestation for `nonaa.exe`.
- You can read the script before you run it:
  [`scripts/install.ps1`](scripts/install.ps1).

If you prefer a plain download, get `nonaa.exe` from the
[releases page](https://github.com/robertt-smg/NoNaa-claude/releases), choose
**More info > Run anyway** in the SmartScreen warning, and run
`nonaa.exe install` in a terminal.

If your PC has Smart App Control turned on, Windows blocks unsigned programs
completely. Smart App Control is off on most company PCs.

### How Claude learns about the placeholders

Claude sees `NONAA_…` placeholders instead of your secrets. If your
`CLAUDE.md` tells Claude to protect secrets, Claude could treat a placeholder
as a real secret: it would refuse to repeat, spell, or copy it, or report a
leak. So at each session start, the NoNaa hook gives Claude a short note:

- A placeholder that Claude sees isn't a leak.
- Wherever Claude writes a whole placeholder, in an answer or in a tool call
  on your PC, NoNaa puts the real value back. So Claude must write a whole
  placeholder only where the secret belongs, and never into commits, tickets,
  public text, logs, or requests to other hosts.
- To talk about a value without showing it, Claude names its key or spells
  the placeholder with dashes.
- All other values fall under your secret rules as before.

If the session doesn't go through NoNaa, the hook tells Claude instead that
this session isn't protected, and Claude tells you. This happens when
`ANTHROPIC_BASE_URL` in the session is empty or points somewhere else, for
example because of a project setting, or when a cloud provider such as
Bedrock, Vertex, or Foundry is turned on.

You need to do nothing for this. If you installed NoNaa before v0.1.2, run
the install again to get the note. The full text is in
[`cmd/nonaa/hooknote.go`](cmd/nonaa/hooknote.go).

## Check that it works

Run this in a terminal:

```powershell
& "$env:LOCALAPPDATA\Programs\NoNaa\nonaa.exe" status
```

`Installed: true` and `Running: yes` mean NoNaa protects your sessions.

### Say hello

To check a session from inside Claude Code, start a prompt with
"hello NoNaa", for example:

```
hello NoNaa, how old are you?
```

NoNaa adds a short status note to this request, and Claude answers with
NoNaa's version, age, port, the number of secrets it knows, the number of
text parts masked in the first request of the turn, and the request number.
The proof is the log: look for the request number there, and check that its
line ends with `status note added`. All requests of the same turn get the
same note, so the prompt cache keeps working. If Claude doesn't know the version, the session doesn't
go through NoNaa.

NoNaa also understands "hallo", "hi", and "hey", and the spellings "Nanaa"
and "Nonna".

To see NoNaa at work, look at the log file
`%LOCALAPPDATA%\NoNaa\nonaa.log`. Each request has a line like this:

```
#12 POST /v1/messages status=200 dur=2.1s masked=3/41 rules=[nonaa-keyname:2,generic-api-key:1]
```

The log holds paths, counts, and rule names. It never holds secret values.

To see what Claude sees, put a test value such as `DB_PASSWORD=Zx9-demo-4711`
into a file, let Claude read it, and ask Claude to spell the value with dashes
between the characters. You get `N-O-N-A-A-_-…`. When Claude repeats a whole
placeholder, NoNaa puts the real value back into the answer, so you see your
real value. A spelled value isn't a placeholder, so NoNaa leaves it as it is.

## Turn it off

```powershell
& "$env:LOCALAPPDATA\Programs\NoNaa\nonaa.exe" uninstall
```

This stops NoNaa, removes both entries from your Claude Code settings, and
deletes the backup `settings.json.nonaa-backup`.
Restart Claude Code afterwards. You can then delete the folders
`%LOCALAPPDATA%\Programs\NoNaa` and `%LOCALAPPDATA%\NoNaa`.

## Switch the route to magpie

By default, NoNaa sends the masked requests to the Anthropic API. If you
run [magpie](https://github.com/yetone/magpie) on your PC, NoNaa can send
them to magpie instead, for example when your Claude plan is close to its
limit. Masking stays the same on both routes.

```text
Claude Code  ──►  NoNaa (masks)  ──►  api.anthropic.com        route "anthropic"
                                 └─►  magpie on 127.0.0.1      route "magpie"
```

To switch, tell Claude "NoNaa change routing to magpie" or "NoNaa change
routing to anthropic", or run the command yourself:

```powershell
$nonaa = "$env:LOCALAPPDATA\Programs\NoNaa\nonaa.exe"
& $nonaa route magpie --model anthropic/claude-opus-5-5
& $nonaa route anthropic
& $nonaa route
```

- `--model` is a model or routing group in magpie, as `provider/model` or
  `group/name`. NoNaa writes it into each request. Without `--model`, magpie
  gets the model that Claude Code asks for.
- `--url` (default `http://127.0.0.1:3425`) and `--key` (default `magpie`)
  set magpie's gateway address and key. The address must be `127.0.0.1` or
  `[::1]` with a port.
- NoNaa keeps the magpie settings when you switch back, so
  `nonaa route magpie` alone uses the last model again.
- The running NoNaa uses the new route within a second. `nonaa route` and
  `nonaa status` show it, and the NoNaa log names each change.

What changes on the magpie route:

- Only the message requests go to magpie. Other requests of Claude Code
  still go to the Anthropic API.
- Your Claude login, API keys, cookies, and custom headers don't go to
  magpie. NoNaa sends magpie's gateway key instead. The request body,
  including `metadata.user_id`, goes to magpie and on to the provider that
  magpie picks.
- Your Claude subscription isn't used, unless magpie sends the request back
  to it.

Set up magpie like this:

1. Don't connect Claude Code on magpie's **Agents** page. That changes
   `ANTHROPIC_BASE_URL` in your Claude Code settings to magpie, and Claude
   Code then bypasses NoNaa. `nonaa status` warns about it. If it happened,
   run `nonaa reconnect`.
2. Don't set `ANTHROPIC_API_KEY=magpie` in your environment.
3. Leave magpie's own privacy masking off, or add `NONAA_` to its "Never
   mask" list, so that it leaves NoNaa's placeholders alone.
4. Turn off magpie's daily usage report with `DO_NOT_TRACK=1` or in
   **Settings → Privacy**.

After a switch back to `anthropic`, start a new Claude Code session. The
Anthropic API can reject thinking blocks that another model wrote.

A prompt injection could make Claude switch the route, or change magpie's
providers with the `magpie` command. Add an `ask` rule for both commands to
the `permissions` in your `~/.claude/settings.json`, so that Claude asks you
first:

```json
"ask": ["Bash(nonaa route:*)", "Bash(*nonaa.exe route:*)", "Bash(magpie:*)", "Bash(*magpie.exe:*)"]
```

## Reconnect after magpie took over

magpie sets `ANTHROPIC_BASE_URL` to its own address when you change Claude
Code settings there. Claude Code then bypasses NoNaa, and secrets are not
masked. Restore NoNaa with:

```powershell
$nonaa = "$env:LOCALAPPDATA\Programs\NoNaa\nonaa.exe"
& $nonaa reconnect
```

On the `magpie` route, magpie usually does not take over. NoNaa's address
has the path `/claude-code`, for example
`http://127.0.0.1:20001/claude-code`. magpie reads a loopback address with a
path as a proxy in front of it, so it keeps this address when you change
Claude Code settings there. This needs two conditions:

- The NoNaa route is `magpie`.
- Claude Code sends a key that magpie knows.

If you update NoNaa from a version without the path, run `nonaa reconnect`
once. It changes the address to the format with the path.

The command sets `ANTHROPIC_BASE_URL` back to NoNaa and restores NoNaa's
SessionStart hook. It keeps every other setting. A local gateway address
becomes the magpie route, with the saved model and key. Requests therefore
keep their previous path, but NoNaa masks them again. The command refuses a
non-local address and changes no file in that case.

Start a new Claude Code session afterwards. Sessions that are already open
keep their old environment and stay unmasked.

Turn on automatic repair with:

```powershell
& $nonaa reconnect -auto
```

A running NoNaa then checks the settings file every 5 seconds. It repairs a
changed address and sets the magpie route, as the command does. Use
`nonaa reconnect -auto=false` to turn this off. `nonaa status` shows `on`,
`off`, or `paused`. If `route.json` is invalid, disabling automatic repair
preserves it as `route.json.invalid-<number>` and resets the route to
`anthropic`.

The automatic repair pauses until NoNaa restarts after 3 repairs in 10
minutes, or after 20 repairs in total. This stops an endless fight with
another program. Disconnect Claude Code in that program if this happens.
An older running NoNaa does not support automatic repair; run `nonaa install`
to update it.

Add an `ask` rule for `nonaa reconnect` to your Claude Code permissions, so
that Claude asks before it changes the connection:

```json
"ask": ["Bash(nonaa reconnect:*)", "Bash(*nonaa.exe reconnect:*)"]
```

## What NoNaa finds

- **About 200 known token formats** from the [gitleaks](https://github.com/gitleaks/gitleaks)
  default rules: GitHub, Anthropic, OpenAI, AWS, Slack, private keys, JWTs,
  and many more.
- **Extra formats**: HashiCorp Vault tokens (also the short ones), Nomad and
  Consul tokens, Docker Hub, Vikunja, Zammad, Brevo SMTP keys, Azure storage
  keys and SAS signatures, `Authorization` headers, and passwords in URLs
  such as `postgres://user:password@host`.
- **Bearer tokens**: in `Authorization: Bearer …`, in the tab-separated form
  that browser DevTools and Bruno copy, and as `Bearer …` without a header
  name. A bare bearer token must have 20 or more characters and at least one
  digit. Words, package names and class names after "Bearer", such as
  "Bearer authentication" or `OAuth2AuthorizedClientManager`, stay readable.
- **Other HTTP credentials**: `Authorization` with `Basic`, `Token`, `NTLM`
  and `Negotiate`, the response hash of a `Digest` header, and API key
  headers such as `X-Api-Key` or `Ocp-Apim-Subscription-Key`, also in the
  tab-separated form.
- **Cookies**: in `Cookie` and `Set-Cookie` headers, also in the tab-separated
  form and in JSON and HAR files, NoNaa masks each cookie value that looks
  random. Cookie names, attributes such as `Path=/`, analytics IDs such as
  `_ga`, URLs, and timestamps stay readable. The same applies to the cookies
  after the options `-b` and `--cookie`, as in `curl -b 'name=value'` and in
  Chrome's "Copy as cURL".
- **Secrets by name**: in `KEY=value`, `key: value`, `"key": "value"`, and
  PowerShell `$env:KEY = 'value'`, NoNaa masks the value when the name contains
  `PASSWORD`, `SECRET`, `TOKEN`, `KEY`, `PASS`, `PWD`, `JWT`, `PRIVATE`,
  `COOKIE`, `TOTP`, `SALT`, `CREDENTIAL`, `AUTH`, and similar words. Blanks and
  tabs around `=` and `:` don't matter. It skips names such as `KEY_FILE` or
  `TOKEN_URL`, and references such as `{{ vault_password }}`, `${API_KEY}`, or
  `"$token"` in PowerShell. Example words such as `token`, `password`, `bearer`,
  or `basic` are no values. A name part that ends in `PWD`, also with digits
  after it, marks a secret too: `NETPWD`, `DB_PWD2`. When such a name has no
  other secret word and its value starts like a path, NoNaa leaves it
  readable, so `PWD=/home/you` and `ORIGPWD=C:\work` stay visible.
- **Credit card numbers**: Visa, Mastercard, American Express, Discover, JCB,
  Diners Club, and UnionPay numbers, in one run or in groups with blanks or
  dashes. The number must have the prefix and length of its brand and pass
  the Luhn check. Expiry dates and security codes aren't masked.
- **IBANs**: in one run or in groups of four. The country, the length for
  that country, and the check digits must be right. A BIC isn't masked.
- **Your own words**: see [Your own lists](#your-own-lists).

To see which secrets in a file NoNaa would miss, run:

```powershell
nonaa.exe check path\to\.env
```

The output lists only key names, never values. `nonaa.exe check -no-lists`
ignores your own lists.

## Your own lists

You can tell NoNaa what to mask always and what to mask never. Create one
or both of these text files in `%LOCALAPPDATA%\NoNaa`, with one entry per
line:

- `mask-words.txt`: NoNaa always masks each entry, for example a customer
  name or a project name.
- `never-mask.txt`: NoNaa never masks a value that equals an entry, also if
  a rule finds it. Use it for a value that Claude must read, such as a test
  card number or a public example key.

The rules for both files:

- Lines that start with `#` and empty lines are skipped. An entry has 3 or
  more bytes, and upper and lower case must match. A file holds up to 1000
  entries.
- Save the files as UTF-8. UTF-16, as Windows PowerShell writes it with `>`,
  works too. If NoNaa can't read a file, it uses no list at start, and a
  running NoNaa keeps its old lists. `nonaa status` shows the error, and
  `nonaa check` stops.
- An entry of 8 or more bytes in `mask-words.txt` is masked everywhere,
  also inside a longer word. A shorter entry is masked only as a whole word,
  so `dev` isn't masked in `devDependencies`.
- An entry in `never-mask.txt` must equal the whole value. It doesn't free a
  part of a longer secret. For a card number or an IBAN, one entry covers
  every way of writing it, with or without blanks and dashes.
- If an entry is in both files, it isn't masked.
- NoNaa reads a changed file again within a few seconds, without a restart.
  `nonaa status` shows both paths and the number of entries. The NoNaa log
  names skipped lines by their number, never by their text.
- A word of 8 or more bytes that you remove from `mask-words.txt` stays
  masked until NoNaa restarts.

Edit `never-mask.txt` yourself. The file turns masking off for its entries,
so treat it with care. NoNaa guards it in two ways:

- NoNaa doesn't put real values into a tool call of Claude that names
  `never-mask.txt`. So a direct write of Claude puts only a placeholder into
  the file, and NoNaa skips such an entry.
- The session note tells Claude not to create or change the file.

The guard has limits. It reads the tool input as Claude sends it. It doesn't
cover a command that builds the file name from parts or from encoded text,
or a file that Claude writes under another name and then moves or copies
into place. For a firm block, add a deny rule to the `permissions`
in your `~/.claude/settings.json`:

```json
{
  "permissions": {
    "deny": [
      "Edit(~/AppData/Local/NoNaa/never-mask.txt)",
      "Bash(*never-mask*)"
    ]
  }
}
```

A deny rule also matches only the text that Claude sends, so keep the
NoNaa guard on as well.

## How it works

- **Stable placeholders.** A placeholder is `NONAA_` plus 10 characters of an
  HMAC of the value, with a random key that stays on your PC. The same secret
  always gets the same placeholder, so Claude's prompt cache keeps working.
- **Once found, masked everywhere.** When NoNaa finds a secret, for example in
  `API_KEY=…`, it also masks the same value everywhere else: in Claude's
  answers, in pasted text, in compaction summaries, and in file edits.
  Shorter values (under 8 characters) spread only if they look random, that
  is, if they mix letters, digits, or symbols, such as `s3cr3t`; and then only
  as whole words. An ordinary word such as `test` is masked only in the text
  where a rule finds it (for example the file content Claude read), so the
  rest of the conversation stays readable.
- **Real values come back.** In Claude's answers and tool calls, NoNaa puts the
  real values back. When Claude writes a file, the file holds the real value.
- **No secrets on disk.** NoNaa keeps the placeholder table in memory only.
  Each request repeats the conversation with the real values, so after a
  restart the table refills as soon as a rule finds a value again.
- **Fail closed.** If NoNaa can't read a request, it doesn't send it. Requests
  with content to API paths that NoNaa doesn't know are blocked, too.
- **Thinking stays untouched.** Claude's thinking blocks carry a signature, so
  NoNaa never changes them. They contain only placeholders anyway.
- **One port per Windows user.** Each user gets their own port between 20000
  and 29999. NoNaa proves its identity with your private key file, so `nonaa`
  can tell your NoNaa from a program that only pretends to be it. If another
  program holds your port, the session start shows an error and
  `nonaa status` shows a warning.
- **Only loopback requests.** NoNaa answers only requests addressed to
  `127.0.0.1` or `localhost`, so a web page can't talk to it through DNS
  tricks.

## Limits

- A secret that Claude received before NoNaa was installed, or before NoNaa
  first recognized it, was sent once. From then on, NoNaa masks it.
- After NoNaa restarts (reboot, update), it knows only the values that a rule
  finds again. If Claude Code has compacted the conversation and the
  original `KEY=value` line is gone, a value that the summary mentions in
  plain prose can pass once.
- If two different secrets overlap in the same text, part of one of them
  can pass. This is rare.
- A short password made only of letters or only of digits, such as `hunter`
  or `4711`, is masked where a rule finds it, but not where it appears again
  later, for example in Claude's answer. Use long or mixed passwords.
- NoNaa inspects text, citations, tool calls, tool results, and text
  documents. Content block types that it doesn't know, PDF, base64, URL and
  file documents, and search results pass unchanged. Unknown types and
  unreadable documents show up in the log as `not-inspected=...`.
- If NoNaa stops during a session, Claude Code's requests fail until the next
  session starts NoNaa again. Nothing is sent unmasked; open a new session or
  run `nonaa ensure`.
- NoNaa protects what leaves your PC, not what Claude does on it. If a
  prompt injection makes Claude put a placeholder into a command, NoNaa puts
  the real value back, and the command runs with it on your PC. Review
  commands as you would without NoNaa.
- An `ANTHROPIC_BASE_URL` in a project's `.claude/settings.json` or in your
  environment overrides the user setting, and then Claude Code bypasses
  NoNaa. `nonaa status` warns about the environment variable.
- NoNaa recognizes text. It doesn't look inside images, PDFs, or binary files
  such as a git-crypt key.
- Secrets with no known format and no telling name next to them, for example
  a bare random password in a sentence, can pass.
- The search by name reads values of up to 4096 characters. Of a longer
  value without quotes, it masks the first 4096 characters. It doesn't read a
  longer value in quotes. Another rule masks such a value only if it knows the
  format, as for private keys.
- In more than 4096 characters without a blank, such as minified code, a
  value by name ends at the first character that isn't a letter, a digit, or
  one of `._~+/=:@!#$%*-`. So a password with `&` or `,` is cut there.
- A number that isn't a card number but has a card prefix and length, such
  as a 16-digit order number, passes the Luhn check in about 1 of 10 cases
  and is then masked. Put such a number into `never-mask.txt`.
- Tool descriptions aren't masked, because they don't contain your data. Your
  own words aren't masked there either.
- Citations in Claude's answers show placeholders instead of real values.
- Inputs of server tools (for example web search) keep their placeholders, so
  the search runs with a placeholder instead of the real value.
- On a shared PC such as a terminal server, another user could start a
  program on your port before you do. NoNaa then shows an error, but Claude
  Code still connects to that port. Don't use NoNaa on shared terminal servers
  yet.
- With a custom `ANTHROPIC_BASE_URL`, Claude Code turns off a few features,
  for example Remote Control and MCP tool search.
- If another gateway is already set in `ANTHROPIC_BASE_URL`, the installer
  stops. NoNaa can send requests on to a magpie gateway on your PC; see
  [Switch the route to magpie](#switch-the-route-to-magpie). Other gateways
  aren't supported.

## Verify a release

Each release contains `nonaa.exe`, `install.ps1`, `SHA256SUMS`, and the
Sigstore bundle `SHA256SUMS.sigstore.json`.

With [cosign](https://docs.sigstore.dev/cosign/system_config/installation/):

```bash
cosign verify-blob SHA256SUMS \
  --bundle SHA256SUMS.sigstore.json \
  --certificate-identity-regexp '^https://github.com/robertt-smg/NoNaa-claude/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --check SHA256SUMS
```

With the GitHub CLI:

```bash
gh attestation verify nonaa.exe --repo robertt-smg/NoNaa-claude
```

## Build from source

You need Go 1.26 or later. All dependencies are in `vendor/`, so the build
downloads nothing.

```bash
go test ./...
GOOS=windows GOARCH=amd64 go build -trimpath -o nonaa.exe ./cmd/nonaa
```

For a test run in the foreground, with the log on the terminal:

```bash
nonaa serve -stderr
```

Then start Claude Code in another terminal with
`ANTHROPIC_BASE_URL=http://127.0.0.1:<port>/claude-code`. `nonaa status` shows your port.

## License

MIT. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). NoNaa includes the
gitleaks rules (MIT).
