# Download every page of the 0xSec GitBook as markdown, plus its images,
# into content/ so the static site can be built from it.
$ErrorActionPreference = 'Stop'
$root = 'C:\Users\bpiec\OneDrive\Documents\Default Project\sites\jpiecks'
$content = Join-Path $root 'content'
$imgDir = Join-Path $content 'assets\gitbook'
New-Item -ItemType Directory -Force $imgDir | Out-Null

$base = 'https://0xsec.gitbook.io/0xsec'

$pages = @(
  @{ sec = 'malware-analysis'; slug = '2025-12-18-wannacry' },
  @{ sec = 'malware-analysis'; slug = '2025-12-23-nanocore_rat' },
  @{ sec = 'malware-analysis'; slug = '2026-01-01-agenttesla' },
  @{ sec = 'malware-analysis'; slug = '2026-01-09-mirai' },
  @{ sec = 'malware-analysis'; slug = '2026-01-19-remcos' },
  @{ sec = 'malware-analysis'; slug = '2026-02-01-androrat' },
  @{ sec = 'malware-analysis'; slug = '2026-02-09-gonepostal' },
  @{ sec = 'malware-analysis'; slug = '2026-02-14-apt36' },
  @{ sec = 'malware-analysis'; slug = '2026-03-04-lnk_malware' },
  @{ sec = 'malware-analysis'; slug = '2026-04-23-rustywater' },
  @{ sec = 'malware-analysis'; slug = 'sakdriver-reversing-a-kernel-driver-rootkit' },
  @{ sec = 'windows';          slug = 'uac-bypass-cmstplua-com-exploitation' },
  @{ sec = 'ctf-writeups';     slug = '2025-08-12-gameboy' },
  @{ sec = 'ctf-writeups';     slug = 'layer-eight-z0d1ak-ctf-2026' },
  @{ sec = 'blogs';            slug = '2026-04-29-mt7902_installation_guide' },
  @{ sec = 'blogs';            slug = 'understanding-macos-binaries' },
  @{ sec = 'blogs';            slug = 'cve-2026-64600-refluxfs-linux-kernel-flaw-leads-to-root-privilege-escalation' }
)

$imgMap = @{}
$downloaded = 0
$failed = @()

foreach ($p in $pages) {
  $url = "$base/$($p.sec)/$($p.slug).md"
  try {
    $resp = Invoke-WebRequest -Uri $url -UseBasicParsing
    $md = [System.Text.Encoding]::UTF8.GetString($resp.RawContentStream.ToArray())
  } catch {
    $failed += $url
    Write-Host "FAIL $url"
    continue
  }

  # strip the gitbook "agents" banner
  $md = $md -replace '(?m)^> For the complete documentation index.*$', ''
  $md = $md -replace '(?m)^> Agents can also search.*$', ''
  $md = $md.Trim()

  # localise images
  $matches2 = [regex]::Matches($md, 'src="(https://[^"]*gitbook[^"]*)"')
  foreach ($m in $matches2) {
    $remote = $m.Groups[1].Value
    if ($imgMap.ContainsKey($remote)) { continue }
    $clean = ($remote -split '\?')[0]
    $name = [System.IO.Path]::GetFileName($clean)
    if (-not $name) { $name = 'img.png' }
    # same file name in two sections would collide, so prefix on a clash
    $baseName = [System.IO.Path]::GetFileNameWithoutExtension($name)
    $ext = [System.IO.Path]::GetExtension($name)
    $i = 1
    while ((Test-Path (Join-Path $imgDir $name)) -and ($imgMap.Values -contains "assets/gitbook/$name")) {
      $name = "$baseName-$($p.sec)-$i$ext"
      $i++
    }
    $target = Join-Path $imgDir $name
    try {
      Invoke-WebRequest -Uri $remote -OutFile $target -UseBasicParsing
      $imgMap[$remote] = "assets/gitbook/$name"
      $downloaded++
    } catch {
      Write-Host "  img fail $remote"
    }
  }

  foreach ($k in $imgMap.Keys) { $md = $md.Replace($k, $imgMap[$k]) }

  # front matter: source, author, section
  $title = ([regex]::Match($md, '(?m)^#\s+(.+)$')).Groups[1].Value.Trim()
  $fm = @(
    '---',
    "title: `"$($title -replace '"', '\"')`"",
    "source: `"$base/$($p.sec)/$($p.slug)`"",
    'author: "0xSec"',
    "section: `"$($p.sec)`"",
    '---',
    ''
  ) -join "`n"

  $outDir = Join-Path $content $p.sec
  New-Item -ItemType Directory -Force $outDir | Out-Null
  $out = Join-Path $outDir "$($p.slug).md"
  [System.IO.File]::WriteAllText($out, $fm + $md, [System.Text.UTF8Encoding]::new($false))
  Write-Host "ok  $($p.sec)/$($p.slug)"
}

Write-Host ""
Write-Host "pages: $(($pages.Count))  images: $downloaded  failed: $($failed.Count)"
if ($failed) { $failed | ForEach-Object { "  $_" } }
