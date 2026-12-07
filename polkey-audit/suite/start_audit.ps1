param(
  [string]$SuiteDir = $PSScriptRoot,
  [int]$HttpPort = 8000,
  [int]$DebugPort = 9222,
  [string]$ProfileDir = "C:\polkey-audit\profile",
  [string]$ChromePath = "",
  [string]$ExtensionPath = ""
)

$ErrorActionPreference = "Stop"

function Resolve-Chrome {
  param([string]$Explicit)
  if ($Explicit -and (Test-Path -LiteralPath $Explicit)) { return $Explicit }
  # Chrome for Testing is required to load unpacked extensions via command line
  # (Chrome Stable 137+ ignores --load-extension / --disable-extensions-except).
  $candidates = @(
    "C:\polkey-audit\cft\chrome-win64\chrome.exe",
    "$env:ProgramFiles\Google\Chrome for Testing\chrome.exe",
    "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
    "$env:ProgramFiles(x86)\Google\Chrome\Application\chrome.exe",
    "$env:LocalAppData\Google\Chrome\Application\chrome.exe"
  )
  foreach ($c in $candidates) {
    if ($c -and (Test-Path -LiteralPath $c)) { return $c }
  }
  $cmd = Get-Command chrome.exe -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  throw "chrome.exe not found. Pass -ChromePath."
}

function Resolve-Python {
  $candidates = @("python", "py")
  foreach ($c in $candidates) {
    $cmd = Get-Command $c -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
  }
  throw "Python not found in PATH."
}

$chrome = Resolve-Chrome -Explicit $ChromePath
$python = Resolve-Python

if (-not $ExtensionPath) {
  $candidates = @(
    (Join-Path $env:TEMP "polkey-audit-work\plugin"),
    (Join-Path $SuiteDir "..\..\..\plugin")
  )
  foreach ($c in $candidates) {
    if (Test-Path -LiteralPath $c) { $ExtensionPath = (Resolve-Path -LiteralPath $c).Path; break }
  }
}
if (-not $ExtensionPath -or -not (Test-Path -LiteralPath $ExtensionPath)) {
  throw "Polkey extension directory not found. Clone the repo and pass -ExtensionPath <repo>\plugin."
}
if ($chrome -notmatch "chrome-for-testing|cft") {
  Write-Warning "Using '$chrome'. Chrome Stable 137+ ignores --load-extension; use Chrome for Testing (C:\polkey-audit\cft\chrome-win64\chrome.exe) for the extension to load."
}

$index = Join-Path $SuiteDir "index.html"
$hook = Join-Path $SuiteDir "hook.js"
$cdp = Join-Path $SuiteDir "cdp_virtual_esp32.py"

foreach ($p in @($index, $hook, $cdp)) {
  if (-not (Test-Path -LiteralPath $p)) { throw "Missing required file: $p" }
}

if (-not (Test-Path -LiteralPath $ProfileDir)) {
  New-Item -ItemType Directory -Force -Path $ProfileDir | Out-Null
}

Write-Host "[*] Suite dir: $SuiteDir"
Write-Host "[*] Starting Python HTTP server on http://localhost:$HttpPort"
$httpArgs = @("-m", "http.server", "$HttpPort", "--bind", "127.0.0.1")
$httpProc = Start-Process -FilePath $python -ArgumentList $httpArgs -WorkingDirectory $SuiteDir -PassThru -WindowStyle Normal
Start-Sleep -Milliseconds 800

$chromeArgs = @(
  "--user-data-dir=`"$ProfileDir`"",
  "--remote-debugging-port=$DebugPort",
  "--load-extension=`"$ExtensionPath`"",
  "--disable-extensions-except=`"$ExtensionPath`"",
  "--no-first-run",
  "--no-default-browser-check",
  "--disable-component-update",
  "--disable-background-networking",
  "http://localhost:$HttpPort/index.html"
)
Write-Host "[*] Extension: $ExtensionPath"
Write-Host "[*] Launching Chrome: $chrome"
Write-Host "[*] Remote debugging: http://127.0.0.1:$DebugPort"
$chromeProc = Start-Process -FilePath $chrome -ArgumentList ($chromeArgs -join ' ') -PassThru

Write-Host "[*] Running CDP virtual ESP32 controller (cdp_virtual_esp32.py)"
Write-Host "[*] Press Ctrl+C to stop the controller. Chrome/server stay running."
try {
  & $python (Join-Path $SuiteDir "cdp_virtual_esp32.py") --cdp "http://127.0.0.1:$DebugPort" --hook (Join-Path $SuiteDir "hook.js") --origin "http://localhost:$HttpPort"
}
finally {
  Write-Host "[*] Controller exited."
  Write-Host "[*] HTTP server PID: $($httpProc.Id)  Chrome PID: $($chromeProc.Id)"
  Write-Host "[*] To stop server: Stop-Process -Id $($httpProc.Id)"
}
