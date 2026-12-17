# Build the Jpieck.s static site from the sec-writeups markdown.
#
# Local:   powershell -File .\publish.ps1
# CI:      runs automatically in GitHub Actions (see .github/workflows/pages.yml)
#
# Editing workflow: change posts in ..\..\sec-writeups\*.md, then re-run this.
# The dist/ folder is what GitHub Pages serves.

param(
  [switch]$NoBuild
)

$ErrorActionPreference = 'Stop'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here

if (-not (Test-Path 'node_modules')) {
  Write-Host 'installing build dependencies...'
  npm install --silent
}

if (-not $NoBuild) {
  Write-Host 'building...'
  node build.mjs
}

Write-Host ''
Write-Host "output: $here\dist"
