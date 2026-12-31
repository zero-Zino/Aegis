<#
Builds a portable test ZIP in target\package with checksums and the licences of
everything that is compiled in. It does not publish anything.
#>
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

cargo build --release --locked -p aegis-cli -p aegis-studio
if ($LASTEXITCODE -ne 0) { throw 'The build failed.' }

$metadata = cargo metadata --format-version 1 --locked --filter-platform x86_64-pc-windows-msvc | Out-String | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed.' }
$version = ($metadata.packages | Where-Object name -eq 'aegis-studio').version

# Only what is compiled in, without test and build tools.
$shipped = @{}
foreach ($line in cargo tree --locked -p aegis-cli -p aegis-studio -e normal --prefix none --format '{p}' --target x86_64-pc-windows-msvc) {
    if ($line -match '^(\S+) v(\S+)') { $shipped["$($Matches[1]) $($Matches[2])"] = $true }
}
if ($LASTEXITCODE -ne 0) { throw 'cargo tree failed.' }

$notices = New-Object System.Text.StringBuilder
[void]$notices.AppendLine("Aegis $version contains the following third-party software.`r`n")
$without = @()
foreach ($package in $metadata.packages | Sort-Object name, version) {
    if (-not $package.source -or -not $shipped["$($package.name) $($package.version)"]) { continue }
    [void]$notices.AppendLine('=' * 78)
    [void]$notices.AppendLine("$($package.name) $($package.version)  $($package.license)`r`n$($package.repository)`r`n")
    $files = Get-ChildItem (Split-Path $package.manifest_path) -Recurse -File |
        Where-Object { $_.Name -match '^(LICEN[SC]E|COPYING|NOTICE|UNLICENSE|OFL)' -and $_.Length -lt 200KB }
    if (-not $files) { $without += "$($package.name) $($package.version) ($($package.license))" }
    foreach ($file in $files) {
        [void]$notices.AppendLine("--- $($file.Name)`r`n")
        [void]$notices.AppendLine([IO.File]::ReadAllText($file.FullName))
    }
}
[void]$notices.AppendLine('=' * 78)
[void]$notices.AppendLine("Fonts in Aegis Studio: Rubik and Spline Sans Mono (OFL-1.1)`r`n")
foreach ($file in Get-ChildItem crates\aegis-studio\ui\fonts\OFL-*.txt) {
    [void]$notices.AppendLine("--- $($file.Name)`r`n")
    [void]$notices.AppendLine([IO.File]::ReadAllText($file.FullName))
}
# MPL-2.0 asks that people who get the program can find these packages' source.
$mpl = @($metadata.packages | Where-Object { $_.license -match 'MPL-2\.0' -and $shipped["$($_.name) $($_.version)"] })
if ($mpl) {
    [void]$notices.AppendLine('=' * 78)
    [void]$notices.AppendLine("These packages are under MPL-2.0 (https://www.mozilla.org/MPL/2.0/) and unchanged. Their source code:`r`n")
    $mpl | ForEach-Object { [void]$notices.AppendLine("https://crates.io/api/v1/crates/$($_.name)/$($_.version)/download") }
    [void]$notices.AppendLine()
}
if ($without) {
    [void]$notices.AppendLine('=' * 78)
    [void]$notices.AppendLine("These packages name a licence but include no text of it:`r`n")
    $without | ForEach-Object { [void]$notices.AppendLine($_) }
}

$output = Join-Path $root 'target\package'
$name = "aegis-$version-windows-x64"
$folder = Join-Path $output $name
if (Test-Path $folder) { Remove-Item $folder -Recurse -Force }
New-Item -ItemType Directory -Force $folder | Out-Null
Copy-Item target\release\aegis.exe, target\release\aegis-studio.exe, README.md, DESIGN.md, LICENSE-MIT, LICENSE-APACHE $folder
Copy-Item docs, examples $folder -Recurse
[IO.File]::WriteAllText((Join-Path $folder 'THIRD-PARTY-LICENSES.txt'), $notices.ToString())

$zip = Join-Path $output "$name.zip"
if (Test-Path $zip) { Remove-Item $zip }
Compress-Archive $folder $zip
$hash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
[IO.File]::WriteAllText("$zip.sha256", "$hash  $name.zip`n")
"Created $zip"
"SHA-256 $hash"
"$($shipped.Count) packages shipped; $($without.Count) without a licence file"
