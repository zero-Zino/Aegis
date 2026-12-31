<#
Starts Studio twice and lists every connection it or its browser component makes
to another computer. The second start matters: the browser component does more
when its data folder already exists. Run it before each release, because Windows
updates that component on its own.

It looks several times a second, so a very short connection could be missed.
#>
param(
    [string]$Program = (Join-Path (Split-Path -Parent $PSScriptRoot) 'target\release\aegis-studio.exe'),
    [string]$Log,
    [int]$Seconds = 25
)
$ErrorActionPreference = 'Stop'
$local = '127.0.0.1', '0.0.0.0', '::', '::1'
$found = @{}
foreach ($round in 1, 2) {
    $start = @{ FilePath = $Program; PassThru = $true }
    if ($Log) { $start.ArgumentList = "`"$Log`"" }
    $studio = Start-Process @start
    $end = (Get-Date).AddSeconds($Seconds)
    $browser = $null
    while ((Get-Date) -lt $end) {
        if ($studio.HasExited) { throw 'Studio closed during the check.' }
        $all = Get-CimInstance Win32_Process -Filter "Name='msedgewebview2.exe'"
        $main = @($all | Where-Object ParentProcessId -eq $studio.Id).ProcessId
        if ($main) { $browser = $main }
        $children = @($all | Where-Object { $main -contains $_.ParentProcessId }).ProcessId
        $tree = @($studio.Id) + @($main) + @($children)
        Get-NetTCPConnection -ErrorAction SilentlyContinue |
            Where-Object { $tree -contains $_.OwningProcess -and $local -notcontains $_.RemoteAddress } |
            ForEach-Object { $found["$($_.RemoteAddress):$($_.RemotePort)"] = $round }
        Start-Sleep -Milliseconds 200
    }
    if (-not $browser) { throw 'The browser component did not start, so nothing was checked.' }
    # Closes the window as a person would.
    [void]$studio.CloseMainWindow()
    if (-not $studio.WaitForExit(5000)) { throw 'Studio did not close.' }
    Start-Sleep -Seconds 1
}
if ($found.Count) {
    $found.GetEnumerator() | ForEach-Object { "Start $($_.Value): connected to $($_.Key)" }
    exit 1
}
"No connections seen in 2 starts of $Seconds seconds."
