<#
.SYNOPSIS
  ScopeLock MCP developer tasks for Windows (PowerShell 5.1+). Mirrors the Makefile.

.EXAMPLE
  .\scripts\dev.ps1 setup
  .\scripts\dev.ps1 run
  .\scripts\dev.ps1 demo
#>
param(
    [Parameter(Position = 0)]
    [ValidateSet('help', 'setup', 'build', 'test', 'test-race', 'vet', 'run', 'issue', 'demo', 'demo-live', 'clean')]
    [string]$Task = 'help'
)

$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$Bin = Join-Path $Root 'bin'
$Admin = Join-Path $Bin 'scopelock-admin.exe'
$Gateway = Join-Path $Bin 'scopelock-gateway.exe'
$Mock = Join-Path $Bin 'mock-tool-server.exe'
$Demo = Join-Path $Bin 'scopelock-demo.exe'

function Invoke-Checked {
    param([string]$Exe, [string[]]$Arguments)
    & $Exe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Exe exited with code $LASTEXITCODE" }
}

function Build {
    New-Item -ItemType Directory -Force $Bin | Out-Null
    Invoke-Checked go @('build', '-o', "$Bin\", './cmd/...')
    Write-Host "built binaries in $Bin"
}

function Wait-Http {
    param([string]$Url, [string]$Bearer)
    $headers = @{ Authorization = "Bearer $Bearer" }
    for ($i = 0; $i -lt 50; $i++) {
        try { Invoke-WebRequest -UseBasicParsing -Uri $Url -Headers $headers -TimeoutSec 2 | Out-Null; return } catch { Start-Sleep -Milliseconds 200 }
    }
    throw "timed out waiting for $Url"
}

function Start-Mock {
    $secret = (Get-Content 'secrets\backend.secret' -Raw).Trim()
    $p = Start-Process -FilePath $Mock -PassThru -WindowStyle Hidden `
        -ArgumentList @('--listen', '127.0.0.1:9000', '--control-listen', '127.0.0.1:9001', '--secret-file', 'secrets\backend.secret')
    Wait-Http 'http://127.0.0.1:9001/status' $secret
    return $p
}

function Setup {
    Invoke-Checked go @('mod', 'download')
    Build
    if (-not (Test-Path 'secrets\issuer.key')) {
        Invoke-Checked $Admin @('keygen', '--dir', 'secrets')
    } else {
        Write-Host 'issuer key already exists in secrets\ (kept)'
    }
    Invoke-Checked $Admin @('secrets', '--dir', 'secrets')
    $mockProc = Start-Mock
    try {
        Invoke-Checked $Admin @('pin', '--upstream', 'http://127.0.0.1:9000/mcp', '--backend-secret-file', 'secrets\backend.secret', '--out', 'state\contracts.pinned.json')
    } finally {
        Stop-Process -Id $mockProc.Id -Force
    }
    Invoke-Checked $Admin @('issue', '--key', 'secrets\issuer.key', '--policy', 'configs\root-policy.json', '--out', 'state\task.cap')
    Write-Host ''
    Write-Host 'setup complete. Next: .\scripts\dev.ps1 run'
}

switch ($Task) {
    'help' {
        Write-Host @'
ScopeLock MCP tasks:
  setup      download deps, build, generate keys & secrets, pin tool contracts, issue the task capability
  build      build all binaries into .\bin
  test       go test ./...
  test-race  go test -race ./...   (needs cgo + a C compiler, or use Docker)
  vet        go vet ./...
  run        start the mock backend (background) and the gateway (foreground) on loopback
  issue      re-issue the 30-minute task capability (no restart needed)
  demo       deterministic end-to-end demo against an in-process lab (no setup needed)
  demo-live  the same demo against the services started by "run"
  clean      remove bin\, state\ and audit.log (keeps secrets\)
'@
    }
    'setup' { Setup }
    'build' { Build }
    'test' { Invoke-Checked go @('test', './...') }
    'test-race' { Invoke-Checked go @('test', '-race', './...') }
    'vet' { Invoke-Checked go @('vet', './...') }
    'issue' {
        Invoke-Checked $Admin @('issue', '--key', 'secrets\issuer.key', '--policy', 'configs\root-policy.json', '--out', 'state\task.cap')
    }
    'run' {
        if (-not (Test-Path 'state\contracts.pinned.json')) { Setup }
        Invoke-Checked $Admin @('issue', '--key', 'secrets\issuer.key', '--policy', 'configs\root-policy.json', '--out', 'state\task.cap')
        $mockProc = Start-Mock
        Write-Host "mock backend running (pid $($mockProc.Id)); starting gateway. Ctrl+C to stop both."
        try {
            & $Gateway --listen 127.0.0.1:8090 --upstream http://127.0.0.1:9000/mcp --audit-log audit.log
        } finally {
            Stop-Process -Id $mockProc.Id -Force -ErrorAction SilentlyContinue
        }
    }
    'demo' { Invoke-Checked go @('run', './cmd/scopelock-demo') }
    'demo-live' {
        if (-not (Test-Path $Demo)) { Build }
        Invoke-Checked $Demo @('--gateway', 'http://127.0.0.1:8090', '--control', 'http://127.0.0.1:9001')
    }
    'clean' {
        foreach ($p in @('bin', 'state', 'audit.log')) {
            if (Test-Path $p) { Remove-Item -Recurse -Force $p }
        }
        Write-Host 'removed bin\, state\ and audit.log (secrets\ kept; delete it yourself to rotate keys/secrets)'
    }
}
