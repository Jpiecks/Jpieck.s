# Rename the mirrored GitBook images to short, URL-safe names and rewrite every
# markdown reference to match.
$ErrorActionPreference = 'Stop'
$imgDir = 'C:\Users\bpiec\OneDrive\Documents\Default Project\sites\jpiecks\content\assets\gitbook'
$contentDir = 'C:\Users\bpiec\OneDrive\Documents\Default Project\sites\jpiecks\content'

$map = @{}
$files = Get-ChildItem $imgDir -File | Sort-Object Name
$i = 0
foreach ($f in $files) {
  $i++
  # decode %2F etc., then keep only the trailing file name
  $decoded = [System.Uri]::UnescapeDataString($f.Name)
  $leaf = ($decoded -split '[\\/]')[-1]
  $leaf = $leaf -replace '[^A-Za-z0-9._-]', '-'
  if ([string]::IsNullOrWhiteSpace($leaf) -or $leaf -eq '-') { $leaf = 'image.png' }
  $newName = ('{0:d3}-{1}' -f $i, $leaf)
  $map[$f.Name] = $newName
  if ($newName -ne $f.Name) {
    Rename-Item $f.FullName $newName
  }
}
Write-Host "renamed $($map.Count) images"
$map.Values | Select-Object -First 4

# rewrite markdown
$mdFiles = Get-ChildItem $contentDir -Recurse -Filter *.md
$changed = 0
foreach ($md in $mdFiles) {
  $text = [System.IO.File]::ReadAllText($md.FullName)
  $orig = $text
  foreach ($k in $map.Keys) {
    if ($text.Contains($k)) { $text = $text.Replace($k, $map[$k]) }
  }
  if ($text -ne $orig) {
    [System.IO.File]::WriteAllText($md.FullName, $text, [System.Text.UTF8Encoding]::new($false))
    $changed++
  }
}
Write-Host "rewrote $changed markdown files"
