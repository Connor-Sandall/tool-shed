<#
.SYNOPSIS
    Installed Software Inventory Auditor

.DESCRIPTION
    Interactively collects installed software information from the local or a remote Windows computer
    using registry uninstall keys (HKLM/HKCU, 32- and 64-bit).

    Prompts for:
      - Run on local machine vs remote hostname
      - Whether to export results to CSV (and optional path)

    Outputs a human-readable table to the console and optionally a CSV file.

.NOTES
    Requires PowerShell remoting enabled for remote computers.
#>

Write-Host "Installed Software Inventory Auditor" -ForegroundColor Cyan
Write-Host "===================================" -ForegroundColor Cyan
Write-Host ""

# -------------- Interactive prompts --------------

$localAnswer = Read-Host "Run on local machine '$($env:COMPUTERNAME)'? (Y/N)"

if ([string]::IsNullOrWhiteSpace($localAnswer) -or $localAnswer -match '^(y|yes)$') {
    $targetComputer = $env:COMPUTERNAME
} else {
    $targetComputer = Read-Host "Enter remote computer name"
    if ([string]::IsNullOrWhiteSpace($targetComputer)) {
        Write-Warning "No computer name entered. Exiting."
        return
    }
}

$exportAnswer = Read-Host "Export results to CSV? (Y/N)"

$doExport = $false
if ($exportAnswer -match '^(y|yes)$') {
    $doExport = $true
}

$csvPath = $null
if ($doExport) {
    $defaultCsv = ".\software_inventory_{0}_{1}.csv" -f $targetComputer, (Get-Date -Format 'yyyyMMdd_HHmmss')
    $csvInput  = Read-Host "Enter CSV output path or press Enter to use default [$defaultCsv]"
    if ([string]::IsNullOrWhiteSpace($csvInput)) {
        $csvPath = $defaultCsv
    } else {
        $csvPath = $csvInput
    }
}

# -------------- Core function: gather installed software --------------

function Get-InstalledSoftware {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ComputerName
    )

    # ScriptBlock executed locally or via remoting
    $scriptBlock = {
        $paths = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
        )

        $results = @()

        foreach ($path in $paths) {
            try {
                $items = Get-ItemProperty -Path $path -ErrorAction SilentlyContinue
                foreach ($item in $items) {
                    if (-not $item.DisplayName) { continue }

                    $psPath = $item.PSPath
                    $source = 'Unknown'

                    if ($psPath -like '*HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall*' -and
                        $psPath -notlike '*WOW6432Node*') {
                        $source = 'HKLM-64'
                    }
                    elseif ($psPath -like '*HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall*') {
                        $source = 'HKLM-32'
                    }
                    elseif ($psPath -like '*HKEY_CURRENT_USER\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall*') {
                        $source = 'HKCU'
                    }

                    # Parse InstallDate if present (usually yyyyMMdd)
                    $installDate = $null
                    if ($item.PSObject.Properties.Name -contains 'InstallDate' -and $item.InstallDate) {
                        $raw = [string]$item.InstallDate
                        if ($raw -match '^\d{8}$') {
                            try {
                                $installDate = [datetime]::ParseExact($raw, 'yyyyMMdd', $null)
                            } catch {
                                $installDate = $raw
                            }
                        } else {
                            $installDate = $raw
                        }
                    }

                    # Determine if it's likely a system component / update
                    $isSystem = $false
                    if ($item.PSObject.Properties.Name -contains 'SystemComponent') {
                        if ($item.SystemComponent -eq 1 -or $item.SystemComponent -eq '1') {
                            $isSystem = $true
                        }
                    }

                    if (-not $isSystem -and $item.PSObject.Properties.Name -contains 'ReleaseType') {
                        if ($item.ReleaseType -match 'Update' -or $item.ReleaseType -match 'Hotfix') {
                            $isSystem = $true
                        }
                    }

                    $dn = [string]$item.DisplayName
                    if (-not $isSystem) {
                        if ($dn -like 'Update for *' -or
                            $dn -like 'Security Update*' -or
                            $dn -like 'Hotfix*') {
                            $isSystem = $true
                        }
                    }

                    # Convert EstimatedSize (KB) → MB if available
                    $sizeMB = $null
                    if ($item.PSObject.Properties.Name -contains 'EstimatedSize' -and $item.EstimatedSize) {
                        try {
                            $sizeMB = [math]::Round(($item.EstimatedSize / 1024), 2)
                        } catch {
                            $sizeMB = $item.EstimatedSize
                        }
                    }

                    $results += [PSCustomObject]@{
                        ComputerName      = $env:COMPUTERNAME
                        DisplayName       = $dn
                        DisplayVersion    = $item.DisplayVersion
                        Publisher         = $item.Publisher
                        InstallDate       = $installDate
                        Source            = $source
                        SizeMB            = $sizeMB
                        UninstallString   = $item.UninstallString
                        IsSystemComponent = $isSystem
                    }

                }
            }
            catch {
                # Ignore individual path errors
            }
        }

        return $results
    }

    if ($ComputerName -eq $env:COMPUTERNAME -or
        $ComputerName -eq 'localhost' -or
        $ComputerName -eq '.') {

        & $scriptBlock
    }
    else {
        Invoke-Command -ComputerName $ComputerName -ScriptBlock $scriptBlock
    }
}

# -------------- Run collection --------------

Write-Host ""
Write-Host ("Collecting installed software from {0}..." -f $targetComputer) -ForegroundColor Yellow

try {
    $software = Get-InstalledSoftware -ComputerName $targetComputer
}
catch {
    Write-Error ("Failed to collect software inventory from {0}: {1}" -f $targetComputer, $_)
    return
}

if (-not $software -or $software.Count -eq 0) {
    Write-Warning ("No software entries were found for {0}." -f $targetComputer)
    return
}

# -------------- Console summary output --------------

$total = $software.Count
$userApps = ($software | Where-Object { -not $_.IsSystemComponent }).Count
$systemApps = $total - $userApps

Write-Host ""
Write-Host ("Installed Software Inventory for {0}" -f $targetComputer) -ForegroundColor Cyan
Write-Host ("=" * 80)
Write-Host ""
Write-Host ("  Total entries found:        {0}" -f $total)
Write-Host ("  User-installed software:    {0}" -f $userApps)
Write-Host ("  System/runtime components:  {0}" -f $systemApps)
Write-Host ""

Write-Host "Showing installed software (sorted by name):"
Write-Host ""

$software |
    Sort-Object DisplayName |
    Select-Object `
        DisplayName,
        DisplayVersion,
        Publisher,
        InstallDate,
        Source,
        SizeMB,
        @{ Name = 'System'; Expression = { $_.IsSystemComponent } } |
    Format-Table -AutoSize

# -------------- CSV export (optional) --------------

if ($doExport -and $csvPath) {
    try {
        $software | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
        Write-Host ""
        Write-Host ("CSV export written to: {0}" -f $csvPath) -ForegroundColor Green
    }
    catch {
        Write-Warning ("Failed to write CSV export to {0}: {1}" -f $csvPath, $_)
    }
}

Write-Host ""
Write-Host "Inventory complete." -ForegroundColor Cyan
