# Builds the OpenBSD release bundle from Windows:
#   .\build.ps1 -Version 1.0.0
# Result in build\release\:
#   patchgate-openbsd-amd64\                  binary and deploy files
#   patchgate-openbsd-amd64.tar.gz            release asset for install.sh
#   patchgate-openbsd-amd64.tar.gz.sha256     checksum in the format of sha256(1)
#   install.sh                                installer, release asset for the download link
param([string]$Version = "dev")

$ErrorActionPreference = "Stop"
$release = Join-Path $PSScriptRoot "build\release"
$name = "patchgate-openbsd-amd64"
$bundle = Join-Path $release $name
$archive = Join-Path $release "$name.tar.gz"

go vet ./...
if ($LASTEXITCODE -ne 0) { throw "go vet failed" }
$env:CGO_ENABLED = "0"
go test ./...
if ($LASTEXITCODE -ne 0) { throw "tests failed" }

if (Test-Path $release) { Remove-Item -Recurse -Force $release }
New-Item -ItemType Directory -Force $bundle | Out-Null
$previousOS, $previousArch = $env:GOOS, $env:GOARCH
try {
    $env:GOOS = "openbsd"
    $env:GOARCH = "amd64"
    go build -trimpath -ldflags "-s -w -X main.version=$Version" -o (Join-Path $bundle "patchgate") ./cmd/patchgate
    if ($LASTEXITCODE -ne 0) { throw "build failed" }
}
finally {
    $env:GOOS, $env:GOARCH = $previousOS, $previousArch
}
Copy-Item -Recurse -Force (Join-Path $PSScriptRoot "deploy\*") $bundle

& "$env:SystemRoot\System32\tar.exe" -czf $archive -C $release $name
if ($LASTEXITCODE -ne 0) { throw "tar failed" }
$hash = (Get-FileHash -Algorithm SHA256 $archive).Hash.ToLowerInvariant()
[System.IO.File]::WriteAllText("$archive.sha256", "SHA256 ($name.tar.gz) = $hash`n")
Copy-Item -Force (Join-Path $PSScriptRoot "deploy\install.sh") (Join-Path $release "install.sh")
Write-Host "Release bundle: $bundle"
Write-Host "Release asset:  $archive"
