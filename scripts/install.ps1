# Installs NoNaaClaude for the current user. No admin rights are needed.
#
#   irm https://github.com/robertt-smg/NoNaa-claude/releases/latest/download/install.ps1 | iex
#
# To install a specific version, set $env:NONAA_VERSION = "v0.1.0" first.
#
# The script downloads nonaa.exe and SHA256SUMS from the GitHub release,
# checks the checksum, and runs "nonaa.exe install". Everything runs inside
# a script block, so your PowerShell session settings stay unchanged.

& {
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'
    $oldProtocols = [Net.ServicePointManager]::SecurityProtocol
    [Net.ServicePointManager]::SecurityProtocol = $oldProtocols -bor [Net.SecurityProtocolType]::Tls12

    $repo = 'robertt-smg/NoNaa-claude'
    if ($env:NONAA_VERSION) {
        $base = "https://github.com/$repo/releases/download/$($env:NONAA_VERSION)"
    } else {
        $base = "https://github.com/$repo/releases/latest/download"
    }

    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("nonaa-install-" + [guid]::NewGuid())
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        $exe = Join-Path $tmp 'nonaa.exe'
        $sums = Join-Path $tmp 'SHA256SUMS'
        Write-Host "Downloading NoNaa from $base ..."
        Invoke-WebRequest -UseBasicParsing -Uri "$base/nonaa.exe" -OutFile $exe
        Invoke-WebRequest -UseBasicParsing -Uri "$base/SHA256SUMS" -OutFile $sums

        $line = Get-Content $sums | Where-Object { $_ -match '\s\*?nonaa\.exe$' } | Select-Object -First 1
        if (-not $line) { throw 'SHA256SUMS has no entry for nonaa.exe.' }
        $expected = ($line -split '\s+')[0].ToLowerInvariant()
        $actual = (Get-FileHash -Algorithm SHA256 -Path $exe).Hash.ToLowerInvariant()
        if ($actual -ne $expected) {
            throw "Checksum mismatch for nonaa.exe. Expected $expected, got $actual. Nothing was installed."
        }
        Write-Host 'Checksum OK.'

        & $exe install
        if ($LASTEXITCODE -ne 0) { throw "nonaa.exe install failed with exit code $LASTEXITCODE." }
    } finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
        [Net.ServicePointManager]::SecurityProtocol = $oldProtocols
    }
}
