param(
  [string]$Python = "python",
  [switch]$SkipCodeQL
)
$ErrorActionPreference = "Stop"
$analyzerRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
$analyzerTools = Join-Path $analyzerRoot ".tools"
New-Item -ItemType Directory -Force -Path $analyzerTools | Out-Null
$analyzerVenv = Join-Path $analyzerTools "semgrep"
if (-not (Test-Path -LiteralPath (Join-Path $analyzerVenv "Scripts/python.exe"))) {
  & $Python -m venv $analyzerVenv
  if ($LASTEXITCODE -ne 0) { throw "Python 3.12+ is required." }
}
$analyzerPython = Join-Path $analyzerVenv "Scripts/python.exe"
& $analyzerPython -m pip install --index-url https://pypi.org/simple -r (Join-Path $PSScriptRoot "semgrep-requirements.txt")
if ($LASTEXITCODE -ne 0) { throw "Semgrep installation failed." }
$analyzerNodeTools = Join-Path $analyzerTools "node-analyzers"
New-Item -ItemType Directory -Force -Path $analyzerNodeTools | Out-Null
Copy-Item -LiteralPath (Join-Path $PSScriptRoot "analyzers/package.json") -Destination $analyzerNodeTools
Copy-Item -LiteralPath (Join-Path $PSScriptRoot "analyzers/package-lock.json") -Destination $analyzerNodeTools
& npm.cmd --prefix $analyzerNodeTools ci --ignore-scripts --no-audit --no-fund
if ($LASTEXITCODE -ne 0) { throw "npm/Snyk CLI installation failed." }
& node (Join-Path $analyzerNodeTools "node_modules/snyk/bin/snyk") --version
if ($LASTEXITCODE -ne 0) { throw "Snyk CLI bootstrap failed." }
if (-not $SkipCodeQL -and -not (Test-Path -LiteralPath (Join-Path $analyzerTools "codeql-2.27.2/codeql/codeql.exe"))) {
  & node (Join-Path $PSScriptRoot "install-codeql.mjs") $analyzerPython
  if ($LASTEXITCODE -ne 0) { throw "CodeQL installation failed." }
}
Write-Output "Local analyzer installation completed. Restart npm run web:dev."
