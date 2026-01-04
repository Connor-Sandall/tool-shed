<#
.SYNOPSIS
    Wi-Fi Connection Metrics Analyzer

.DESCRIPTION
    Collects current Wi-Fi connection details and adapter statistics from the local machine.
    Uses:
      - netsh wlan show interfaces
      - netsh wlan show networks mode=bssid
      - Get-NetAdapter
      - Get-NetAdapterStatistics

    Outputs a human-readable summary and can optionally export metrics to CSV.

.NOTES
    This script is intended for local use on Windows with Wi-Fi.
#>

Write-Host "Wi-Fi Connection Metrics Analyzer" -ForegroundColor Cyan
Write-Host "================================" -ForegroundColor Cyan
Write-Host ""

# ------------- Helper: run netsh and trim ------------- #

function Invoke-NetshCommand {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Arguments
    )
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = "netsh"
    $psi.Arguments = $Arguments
    $psi.RedirectStandardOutput = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $output = $proc.StandardOutput.ReadToEnd()
    $proc.WaitForExit()

    return $output
}

# ------------- Helper: parse netsh wlan show interfaces ------------- #

function Get-WifiInterfaceInfo {
    $output = Invoke-NetshCommand -Arguments "wlan show interfaces"

    if ([string]::IsNullOrWhiteSpace($output)) {
        Write-Warning "No output from 'netsh wlan show interfaces'. Is Wi-Fi present?"
        return $null
    }

    # Handle case where there are no wireless interfaces
    if ($output -match "There is no wireless interface on the system") {
        Write-Warning "No wireless interface found on this system."
        return $null
    }

    # We'll just take the first interface block (most systems have 1 active)
    $info = @{
        Name        = $null
        State       = $null
        SSID        = $null
        BSSID       = $null
        RadioType   = $null
        Authentication = $null
        Cipher      = $null
        Channel     = $null
        Signal      = $null
        RxRateMbps  = $null
        TxRateMbps  = $null
        InterfaceDescription = $null
        MacAddress  = $null
    }

    foreach ($line in $output.Split("`n")) {
        $trim = $line.Trim()
        if ($trim -match '^Name\s*:\s*(.+)$') {
            $info.Name = $matches[1].Trim()
        }
        elseif ($trim -match '^Description\s*:\s*(.+)$') {
            $info.InterfaceDescription = $matches[1].Trim()
        }
        elseif ($trim -match '^Physical address\s*:\s*(.+)$') {
            $info.MacAddress = $matches[1].Trim()
        }
        elseif ($trim -match '^State\s*:\s*(.+)$') {
            $info.State = $matches[1].Trim()
        }
        elseif ($trim -match '^SSID\s*:\s*(.+)$') {
            # Avoid "SSID name" or "BSSID" collisions by exact label
            if ($trim -like 'SSID *: *') {
                $info.SSID = $matches[1].Trim()
            }
        }
        elseif ($trim -match '^BSSID\s*:\s*(.+)$') {
            $info.BSSID = $matches[1].Trim()
        }
        elseif ($trim -match '^Radio type\s*:\s*(.+)$') {
            $info.RadioType = $matches[1].Trim()
        }
        elseif ($trim -match '^Authentication\s*:\s*(.+)$') {
            $info.Authentication = $matches[1].Trim()
        }
        elseif ($trim -match '^Cipher\s*:\s*(.+)$') {
            $info.Cipher = $matches[1].Trim()
        }
        elseif ($trim -match '^Channel\s*:\s*(.+)$') {
            $chan = $matches[1].Trim()
            if ([int]::TryParse($chan, [ref]0)) {
                $info.Channel = [int]$chan
            }
            else {
                $info.Channel = $chan
            }
        }
        elseif ($trim -match '^Signal\s*:\s*(.+)%') {
            $sig = $matches[1].Trim()
            if ([int]::TryParse($sig, [ref]0)) {
                $info.Signal = [int]$sig
            }
            else {
                $info.Signal = $sig
            }
        }
        elseif ($trim -match '^Receive rate \(Mbps\)\s*:\s*(.+)$') {
            $rx = $matches[1].Trim()
            if ([int]::TryParse($rx, [ref]0)) {
                $info.RxRateMbps = [int]$rx
            }
            else {
                $info.RxRateMbps = $rx
            }
        }
        elseif ($trim -match '^Transmit rate \(Mbps\)\s*:\s*(.+)$') {
            $tx = $matches[1].Trim()
            if ([int]::TryParse($tx, [ref]0)) {
                $info.TxRateMbps = [int]$tx
            }
            else {
                $info.TxRateMbps = $tx
            }
        }
    }

    # Infer band from channel
    $band = $null
    if ($info.Channel -is [int]) {
        if ($info.Channel -ge 1 -and $info.Channel -le 14) {
            $band = "2.4 GHz"
        }
        elseif ($info.Channel -ge 36 -and $info.Channel -le 165) {
            $band = "5 GHz"
        }
        elseif ($info.Channel -ge 1 -and $info.Channel -le 233) {
            $band = "6 GHz"
        }
    }
    $info["Band"] = $band

    return [PSCustomObject]$info
}

# ------------- Helper: parse netsh wlan show networks mode=bssid ------------- #

function Get-NearbyWifiNetworks {
    $output = Invoke-NetshCommand -Arguments "wlan show networks mode=bssid"

    if ([string]::IsNullOrWhiteSpace($output)) {
        return @()
    }

    $networks = @()
    $currentSsid = $null
    $currentBand = $null

    foreach ($line in $output.Split("`n")) {
        $trim = $line.Trim()
        if ($trim -match '^SSID\s+\d+\s*:\s*(.+)$') {
            $currentSsid = $matches[1].Trim()
            $currentBand = $null
        }
        elseif ($trim -match '^Network type\s*:\s*(.+)$') {
            # not strictly needed
        }
        elseif ($trim -match '^Radio type\s*:\s*(.+)$') {
            # can infer band from radio or later from channel
        }
        elseif ($trim -match '^Channel\s*:\s*(.+)$') {
            $chanText = $matches[1].Trim()
            $chan = $null
            [int]::TryParse($chanText, [ref]$chan) | Out-Null
            if ($chan -ge 1 -and $chan -le 14) {
                $currentBand = "2.4 GHz"
            }
            elseif ($chan -ge 36 -and $chan -le 165) {
                $currentBand = "5 GHz"
            }
            elseif ($chan -ge 1 -and $chan -le 233) {
                $currentBand = "6 GHz"
            }
        }
        elseif ($trim -match '^Signal\s*:\s*(\d+)%') {
            $sig = [int]$matches[1]
            if ($currentSsid) {
                $networks += [PSCustomObject]@{
                    SSID   = $currentSsid
                    Band   = $currentBand
                    Signal = $sig
                }
            }
        }
    }

    # Collapse by SSID -> best signal
    $collapsed = @()
    $groups = $networks | Group-Object SSID
    foreach ($g in $groups) {
        $best = $g.Group | Sort-Object Signal -Descending | Select-Object -First 1
        $collapsed += [PSCustomObject]@{
            SSID   = $g.Name
            Band   = $best.Band
            Signal = $best.Signal
        }
    }

    # Top 5 by signal
    return $collapsed | Sort-Object Signal -Descending | Select-Object -First 5
}

# ------------- Get adapter statistics ------------- #

function Get-WifiAdapterStats {
    param(
        [Parameter(Mandatory = $true)]
        [string]$InterfaceName
    )

    try {
        $adapter = Get-NetAdapter -Name $InterfaceName -ErrorAction Stop
        $stats   = Get-NetAdapterStatistics -Name $InterfaceName -ErrorAction Stop
    }
    catch {
        Write-Warning ("Failed to get adapter statistics for '{0}': {1}" -f $InterfaceName, $_.Exception.Message)
        return $null
    }

    return [PSCustomObject]@{
        InterfaceName  = $adapter.Name
        Status         = $adapter.Status
        LinkSpeed      = $adapter.LinkSpeed
        BytesReceived  = $stats.ReceivedBytes
        BytesSent      = $stats.SentBytes
        UnicastPacketsIn  = $stats.ReceivedUnicastPackets
        UnicastPacketsOut = $stats.SentUnicastPackets
        NonUnicastPacketsIn  = $stats.ReceivedNonUnicastPackets
        NonUnicastPacketsOut = $stats.SentNonUnicastPackets
        InErrors       = $stats.InErrors
        OutErrors      = $stats.OutErrors
        InDiscards     = $stats.InDiscards
        OutDiscards    = $stats.OutDiscards
    }
}

# ------------- Collect metrics ------------- #

$wifiInfo = Get-WifiInterfaceInfo

if (-not $wifiInfo) {
    Write-Host ""
    Write-Host "No Wi-Fi metrics available." -ForegroundColor Yellow
    return
}

$stats = $null
if ($wifiInfo.Name) {
    $stats = Get-WifiAdapterStats -InterfaceName $wifiInfo.Name
}

$nearby = Get-NearbyWifiNetworks

$timestamp = Get-Date

# ------------- Print summary to console ------------- #

# ------------- Print summary to console ------------- #

Write-Host ""
Write-Host "Current Wi-Fi Connection" -ForegroundColor Cyan
Write-Host ("-" * 80)

# Prepare safe display values (no inline ifs inside -f)
$ifaceName   = if ($wifiInfo.Name) { $wifiInfo.Name } else { "N/A" }
$ifaceDesc   = if ($wifiInfo.InterfaceDescription) { $wifiInfo.InterfaceDescription } else { "N/A" }
$ifaceMac    = if ($wifiInfo.MacAddress) { $wifiInfo.MacAddress } else { "N/A" }
$ifaceState  = if ($wifiInfo.State) { $wifiInfo.State } else { "N/A" }
$ssid        = if ($wifiInfo.SSID) { $wifiInfo.SSID } else { "N/A" }
$bssid       = if ($wifiInfo.BSSID) { $wifiInfo.BSSID } else { "N/A" }
$radioType   = if ($wifiInfo.RadioType) { $wifiInfo.RadioType } else { "N/A" }
$band        = if ($wifiInfo.Band) { $wifiInfo.Band } else { "N/A" }
$channel     = if ($wifiInfo.Channel -ne $null) { $wifiInfo.Channel } else { "N/A" }
$signalText  = if ($wifiInfo.Signal -ne $null) { "$($wifiInfo.Signal) %" } else { "N/A" }
$rxText      = if ($wifiInfo.RxRateMbps -ne $null) { "$($wifiInfo.RxRateMbps) Mbps" } else { "N/A" }
$txText      = if ($wifiInfo.TxRateMbps -ne $null) { "$($wifiInfo.TxRateMbps) Mbps" } else { "N/A" }

if ($wifiInfo.Authentication -or $wifiInfo.Cipher) {
    $authPart   = if ($wifiInfo.Authentication) { $wifiInfo.Authentication } else { "N/A" }
    $cipherPart = if ($wifiInfo.Cipher) { $wifiInfo.Cipher } else { "N/A" }
    $authCipherText = "{0} / {1}" -f $authPart, $cipherPart
} else {
    $authCipherText = "N/A"
}

Write-Host ("  Interface:       {0}" -f $ifaceName)
Write-Host ("  Description:     {0}" -f $ifaceDesc)
Write-Host ("  MAC Address:     {0}" -f $ifaceMac)
Write-Host ("  State:           {0}" -f $ifaceState)
Write-Host ""
Write-Host ("  SSID:            {0}" -f $ssid)
Write-Host ("  BSSID:           {0}" -f $bssid)
Write-Host ("  Radio Type:      {0}" -f $radioType)
Write-Host ("  Band:            {0}" -f $band)
Write-Host ("  Channel:         {0}" -f $channel)
Write-Host ("  Signal:          {0}" -f $signalText)
Write-Host ("  Rx Rate:         {0}" -f $rxText)
Write-Host ("  Tx Rate:         {0}" -f $txText)
Write-Host ("  Auth / Cipher:   {0}" -f $authCipherText)
Write-Host ""

# ------------- Optional CSV export ------------- #

$exportAnswer = Read-Host "Export primary metrics to CSV? (Y/N)"

if ($exportAnswer -match '^(y|yes)$') {
    $defaultCsv = ".\wifi_metrics_{0}.csv" -f $timestamp.ToString("yyyyMMdd_HHmmss")
    $csvInput   = Read-Host "Enter CSV output path or press Enter for default [$defaultCsv]"

    if ([string]::IsNullOrWhiteSpace($csvInput)) {
        $csvPath = $defaultCsv
    }
    else {
        $csvPath = $csvInput
    }

    $row = [PSCustomObject]@{
        Timestamp       = $timestamp
        InterfaceName   = $wifiInfo.Name
        InterfaceState  = $wifiInfo.State
        InterfaceMAC    = $wifiInfo.MacAddress
        SSID            = $wifiInfo.SSID
        BSSID           = $wifiInfo.BSSID
        RadioType       = $wifiInfo.RadioType
        Band            = $wifiInfo.Band
        Channel         = $wifiInfo.Channel
        SignalPercent   = $wifiInfo.Signal
        RxRateMbps      = $wifiInfo.RxRateMbps
        TxRateMbps      = $wifiInfo.TxRateMbps
        AuthCipher      = if ($wifiInfo.Authentication -or $wifiInfo.Cipher) {
                            "{0} / {1}" -f (
                                if ($wifiInfo.Authentication) { $wifiInfo.Authentication } else { "N/A" },
                                if ($wifiInfo.Cipher) { $wifiInfo.Cipher } else { "N/A" }
                            )
                        } else { $null }
        BytesReceived   = if ($stats) { $stats.BytesReceived } else { $null }
        BytesSent       = if ($stats) { $stats.BytesSent } else { $null }
        InErrors        = if ($stats) { $stats.InErrors } else { $null }
        OutErrors       = if ($stats) { $stats.OutErrors } else { $null }
        InDiscards      = if ($stats) { $stats.InDiscards } else { $null }
        OutDiscards     = if ($stats) { $stats.OutDiscards } else { $null }
    }

    try {
        $row | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
        Write-Host ""
        Write-Host ("CSV export written to: {0}" -f $csvPath) -ForegroundColor Green
    }
    catch {
        Write-Warning ("Failed to write CSV to {0}: {1}" -f $csvPath, $_.Exception.Message)
    }
}

Write-Host ""
Write-Host "Wi-Fi metrics collection complete." -ForegroundColor Cyan
