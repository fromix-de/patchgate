# Builds the release of patchGate with the scripts of libgate. Development uses the
# libgate of the workspace, a release the version pinned in go.mod.
param([string]$Version = 'dev', [string]$DevelopmentOutput)
$ErrorActionPreference = 'Stop'
$workspace = $env:GOWORK
try {
    if ($Version -ne 'dev') { $env:GOWORK = 'off' }
    $libgate = & go -C $PSScriptRoot list -m -f '{{.Dir}}' github.com/fromix-de/libgate
    if ($LASTEXITCODE -ne 0 -or -not $libgate) { throw 'libgate not found: pin a published version in go.mod and run go mod download.' }
    & (Join-Path $libgate 'release\product.ps1') -Root $PSScriptRoot -Product patchGate -Version $Version -DevelopmentOutput $DevelopmentOutput
}
finally { $env:GOWORK = $workspace }
