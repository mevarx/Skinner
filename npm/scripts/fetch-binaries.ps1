param([string]$Version)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$vendor = Join-Path $root 'vendor'
if (-not $Version) {
  $tag = & gh release view --repo mevarx/Skinner --json tagName --jq .tagName 2>$null
  if ($LASTEXITCODE -eq 0 -and $tag) { $Version = $tag }
}
$Version = $Version.TrimStart('v')
if (-not $Version) { throw "could not resolve release version; pass -Version" }
# keep package.json in lockstep with the fetched binaries
$pkgPath = Join-Path $root 'package.json'
$pkg = Get-Content $pkgPath | ConvertFrom-Json
$pkg.version = $Version
$pkg | ConvertTo-Json -Depth 10 | Set-Content $pkgPath
$version = $Version
$base = "https://github.com/mevarx/Skinner/releases/download/v$version"

$assets = @{
  'linux-amd64'   = "skinner_${version}_linux_amd64.tar.gz"
  'linux-arm64'   = "skinner_${version}_linux_arm64.tar.gz"
  'darwin-amd64'  = "skinner_${version}_darwin_amd64.tar.gz"
  'darwin-arm64'  = "skinner_${version}_darwin_arm64.tar.gz"
  'windows-amd64' = "skinner_${version}_windows_amd64.zip"
  'windows-arm64' = "skinner_${version}_windows_arm64.zip"
}

# tar comes from PATH (present on Linux/macOS runners); never hardcode a Windows path.
$tarCmd = Get-Command tar -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $tarCmd) { throw "tar executable not found on PATH" }
$tarPath = $tarCmd.Source

# Per-run temp directory under the platform temp root (TMPDIR on Linux, %TEMP% on Windows).
$tmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("skinner-fetch-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $tmpRoot | Out-Null

try {
  # GoReleaser checksums.txt: "<sha256>  <filename>" per line.
  $checksumsPath = Join-Path $tmpRoot 'checksums.txt'
  Invoke-WebRequest "$base/checksums.txt" -OutFile $checksumsPath
  $checksums = @{}
  foreach ($line in Get-Content -Path $checksumsPath) {
    $line = $line.Trim()
    if (-not $line) { continue }
    $parts = $line -split '\s+'
    if ($parts.Count -lt 2) { continue }
    $hash = $parts[0]
    $name = $parts[-1].TrimStart('*')
    if ($hash -match '^[0-9a-fA-F]{64}$' -and $name) {
      $checksums[$name] = $hash.ToLowerInvariant()
    }
  }
  if ($checksums.Count -eq 0) { throw "no checksums parsed from $base/checksums.txt" }

  if (Test-Path -LiteralPath $vendor) {
    Get-ChildItem -LiteralPath $vendor -Force | Remove-Item -Recurse -Force
  }
  New-Item -ItemType Directory -Force -Path $vendor | Out-Null

  foreach ($dir in $assets.Keys) {
    $asset = $assets[$dir]
    if (-not $checksums.ContainsKey($asset)) {
      throw "no checksum entry for $asset in checksums.txt; refusing to extract"
    }
    $dest = Join-Path $vendor $dir
    New-Item -ItemType Directory -Force $dest | Out-Null
    $url = "$base/$asset"
    $tmp = Join-Path $tmpRoot $asset
    Invoke-WebRequest $url -OutFile $tmp

    $expected = $checksums[$asset]
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::OpenRead($tmp)
    try {
      $actual = ([BitConverter]::ToString($sha.ComputeHash($stream)) -replace '-', '').ToLowerInvariant()
    } finally {
      $stream.Dispose()
      $sha.Dispose()
    }
    if ($actual -ne $expected) {
      throw "checksum mismatch for $asset`: expected $expected, got $actual; refusing to extract"
    }

    $binName = if ($dir.StartsWith('windows')) { 'skinner.exe' } else { 'skinner' }
    $binPath = Join-Path $dest $binName
    if ($asset.EndsWith('.zip')) {
        Expand-Archive $tmp -DestinationPath $dest -Force
    } else {
        # bsdtar on Windows treats the "C:" of an absolute archive path as a
        # remote host ("Cannot connect to C:"); invoke tar from $tmpRoot with
        # the relative asset filename instead of copying into the repo.
        Push-Location $tmpRoot
        try {
            & $tarPath -xzf $asset -C $dest $binName 2>$null
            if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $binPath)) {
                & $tarPath -xzf $asset -C $dest
                if ($LASTEXITCODE -ne 0) {
                    throw "tar failed to extract $asset (exit code $LASTEXITCODE)"
                }
            }
        } finally {
            Pop-Location
        }
        if (-not (Test-Path -LiteralPath $binPath)) {
            throw "expected binary $binPath not found after extracting $asset"
        }
    }
  }
  Write-Host "binaries ready in $vendor"
} finally {
  if (Test-Path -LiteralPath $tmpRoot) {
    Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
  }
}
