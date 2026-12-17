# Copy the writeup sources (markdown + images + YARA rules) from the GitBook
# repo into content/, so this site builds on its own inside the new repo.
#
# Run this after editing posts in ..\..\sec-writeups\, then commit content/.

param(
  [string]$From = (Join-Path $PSScriptRoot '..\..\sec-writeups')
)

$ErrorActionPreference = 'Stop'
$here = $PSScriptRoot
$dest = Join-Path $here 'content'

if (-not (Test-Path $From)) { throw "source repo not found: $From" }

Write-Host "syncing from $From"

# start clean so deleted pages disappear from the site too
if (Test-Path $dest) { Remove-Item $dest -Recurse -Force }
New-Item -ItemType Directory -Force $dest | Out-Null

$files = @('README.md', 'SUMMARY.md', 'LICENSE.md')
foreach ($f in $files) {
  $src = Join-Path $From $f
  if (Test-Path $src) { Copy-Item $src $dest }
}

foreach ($dir in @('malware-analysis', 'windows', 'ctf', 'blogs', 'assets', 'detections')) {
  $src = Join-Path $From $dir
  if (Test-Path $src) { Copy-Item $src (Join-Path $dest $dir) -Recurse }
}

# never ship the owner-only docs or the branding README
foreach ($junk in @('SETUP.md', 'STYLE-GUIDE.md', 'templates', 'assets\branding\README.md')) {
  $p = Join-Path $dest $junk
  if (Test-Path $p) { Remove-Item $p -Recurse -Force }
}

$count = (Get-ChildItem $dest -Recurse -Filter *.md | Measure-Object).Count
Write-Host "content/ ready: $count markdown files"
