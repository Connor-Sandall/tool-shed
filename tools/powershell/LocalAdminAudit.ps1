<#
.DESCRIPTION
    Audits the local "Administrators" group on one or more Windows computers.
    For each member, it:
      - Identifies whether it is a local user, local group, domain user, domain group, or unknown
      - For local users, collects Enabled, PasswordNeverExpires, LastLogon
      - Computes a simple risk score and risk notes
    Produces a human-readable report and optional text file output.
.EXAMPLE
    .\LocalAdminAudit.ps1 -ComputerName HOST1,HOST2 -ReportPath .\LocalAdminReport.txt
#>

[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [string[]]$ComputerName = $env:COMPUTERNAME,

    [string]$ReportPath
)

# ---------------- Helper Functions ----------------

function Test-CommandExists {
    param(
        [Parameter(Mandatory)]
        [string]$Name
    )
    return [bool](Get-Command -Name $Name -ErrorAction SilentlyContinue)
}

function Invoke-OnComputer {
    param(
        [Parameter(Mandatory)]
        [string]$ComputerName,
        [Parameter(Mandatory)]
        [ScriptBlock]$ScriptBlock
    )

    if ($ComputerName -eq '.' -or $ComputerName -eq 'localhost' -or $ComputerName -eq $env:COMPUTERNAME) {
        & $ScriptBlock
    }
    else {
        Invoke-Command -ComputerName $ComputerName -ScriptBlock $ScriptBlock
    }
}

# ---------------- Core Data Collection ----------------

function Get-LocalAdminsRaw {
    param(
        [Parameter(Mandatory)]
        [string]$ComputerName
    )

    Invoke-OnComputer -ComputerName $ComputerName -ScriptBlock {
        $result = @()

        if (Get-Command -Name Get-LocalGroupMember -ErrorAction SilentlyContinue) {
            try {
                $admins = Get-LocalGroupMember -Group 'Administrators' -ErrorAction Stop
                foreach ($a in $admins) {
                    $result += [PSCustomObject]@{
                        Name           = $a.Name
                        ObjectClass    = $a.ObjectClass
                        PrincipalSource= $a.PrincipalSource
                        SID            = $a.SID.Value
                    }
                }
            }
            catch {
                Write-Error "Failed to query local Administrators group: $_"
            }
        }
        else {
            # Fallback using 'net localgroup', very basic parsing
            $output = net localgroup Administrators 2>$null
            if ($LASTEXITCODE -eq 0 -and $output) {
                $start = $false
                foreach ($line in $output) {
                    $trim = $line.Trim()
                    if ($trim -eq 'Members') { continue }
                    if ($trim -eq '----') { $start = $true; continue }
                    if ($start -and $trim -ne '') {
                        if ($trim -match '^The command completed successfully') { break }
                        $result += [PSCustomObject]@{
                            Name           = $trim
                            ObjectClass    = 'Unknown'
                            PrincipalSource= 'Unknown'
                            SID            = $null
                        }
                    }
                }
            }
        }

        return $result
    }
}

function Get-LocalUsersRaw {
    param(
        [Parameter(Mandatory)]
        [string]$ComputerName
    )

    Invoke-OnComputer -ComputerName $ComputerName -ScriptBlock {
        $result = @()

        if (Get-Command -Name Get-LocalUser -ErrorAction SilentlyContinue) {
            $users = Get-LocalUser
            foreach ($u in $users) {
                $result += [PSCustomObject]@{
                    Name                 = $u.Name
                    Enabled              = $u.Enabled
                    PasswordNeverExpires = $u.PasswordNeverExpires
                    LastLogon            = $u.LastLogon
                }
            }
        }
        else {
            # Fallback via WMI
            $users = Get-WmiObject -Class Win32_UserAccount -Filter "LocalAccount = TRUE"
            foreach ($u in $users) {
                $result += [PSCustomObject]@{
                    Name                 = $u.Name
                    Enabled              = -not $u.Disabled
                    PasswordNeverExpires = $null   # not easily available here
                    LastLogon            = $null   # not easily available here
                }
            }
        }

        return $result
    }
}

function Classify-AdminMember {
    param(
        [Parameter(Mandatory)]
        [string]$ComputerName,
        [Parameter(Mandatory)]
        [object]$Admin,
        [Parameter(Mandatory)]
        [object[]]$LocalUsers
    )

    $name = $Admin.Name

    # Default classification
    $accountType = 'Unknown'
    $isLocal = $false
    $isDomain = $false

    # Try modern properties
    if ($Admin.PSObject.Properties.Match('PrincipalSource').Count -gt 0 -and
        $Admin.PSObject.Properties.Match('ObjectClass').Count -gt 0) {

        switch ($Admin.PrincipalSource.ToString()) {
            'Local' {
                $isLocal = $true
                if ($Admin.ObjectClass -eq 'User') { $accountType = 'LocalUser' }
                elseif ($Admin.ObjectClass -eq 'Group') { $accountType = 'LocalGroup' }
                else { $accountType = 'LocalOther' }
            }
            'ActiveDirectory' {
                $isDomain = $true
                if ($Admin.ObjectClass -eq 'User') { $accountType = 'DomainUser' }
                elseif ($Admin.ObjectClass -eq 'Group') { $accountType = 'DomainGroup' }
                else { $accountType = 'DomainOther' }
            }
            default {
                $accountType = 'Unknown'
            }
        }
    }
    else {
        # Fallback rough classification
        if ($name -match '^[^\\]+\\[^\\]+$') {
            $isDomain = $true
            $accountType = 'DomainUserOrGroup'
        }
        elseif ($name -match "^\w+$") {
            $isLocal = $true
            $accountType = 'LocalUserOrGroup'
        }
    }

    # Try to find local user details if this is a local user
    $localUserDetails = $null
    if ($accountType -eq 'LocalUser' -or $accountType -eq 'LocalUserOrGroup') {
        $lu = $LocalUsers | Where-Object { $_.Name -eq $name }
        if ($lu) {
            $localUserDetails = $lu
            $accountType = 'LocalUser'
        }
    }

    [PSCustomObject]@{
        ComputerName         = $ComputerName
        AccountName          = $name
        AccountType          = $accountType
        SID                  = $Admin.SID
        IsLocal              = $isLocal
        IsDomain             = $isDomain
        Local_Enabled        = if ($localUserDetails) { $localUserDetails.Enabled } else { $null }
        Local_PasswordNeverExpires = if ($localUserDetails) { $localUserDetails.PasswordNeverExpires } else { $null }
        Local_LastLogon      = if ($localUserDetails) { $localUserDetails.LastLogon } else { $null }
    }
}

function Add-RiskScore {
    param(
        [Parameter(Mandatory)]
        [object]$AdminInfo
    )

    $riskScore = 0
    $riskNotes = @()

    # Base: being a local admin at all
    $riskScore += 1

    $name = $AdminInfo.AccountName

    # High-risk local user flags
    if ($AdminInfo.AccountType -eq 'LocalUser') {
        if ($AdminInfo.Local_Enabled -eq $true) {
            # Enabled local admin
            $riskScore += 1
            $riskNotes += "Local admin account is enabled."

            # Password never expires
            if ($AdminInfo.Local_PasswordNeverExpires -eq $true) {
                $riskScore += 1
                $riskNotes += "Password never expires."
            }

            # Last logon analysis
            if ($AdminInfo.Local_LastLogon) {
                $age = (Get-Date) - $AdminInfo.Local_LastLogon
                if ($age.TotalDays -gt 180) {
                    $riskScore += 1
                    $riskNotes += "No logon in over 180 days (stale account)."
                }
            }
            else {
                $riskScore += 1
                $riskNotes += "No recorded last logon; potentially unused account."
            }
        }
        else {
            $riskNotes += "Local admin account is disabled."
        }

        # Built-in Administrator
        if ($name -eq 'Administrator') {
            if ($AdminInfo.Local_Enabled -eq $true) {
                $riskScore += 2
                $riskNotes += "Built-in Administrator account is enabled."
            }
            else {
                $riskNotes += "Built-in Administrator account is disabled."
            }
        }
    }

    # Unknown SID
    if (-not $AdminInfo.SID) {
        $riskScore += 1
        $riskNotes += "SID not available or unresolved."
    }

    $AdminInfo | Add-Member -NotePropertyName RiskScore -NotePropertyValue $riskScore
    $AdminInfo | Add-Member -NotePropertyName RiskNotes -NotePropertyValue ($riskNotes -join " ")

    return $AdminInfo
}

# ---------------- Main Audit Logic ----------------

$allResults = @()
$reportLines = @()

foreach ($comp in $ComputerName) {
    $compTrim = $comp.Trim()
    if ([string]::IsNullOrWhiteSpace($compTrim)) { continue }

    $reportLines += "Local Admin Audit for $compTrim"
    $reportLines += ("=" * 80)
    $reportLines += ""

    try {
        $adminsRaw = Get-LocalAdminsRaw -ComputerName $compTrim
        if (-not $adminsRaw -or $adminsRaw.Count -eq 0) {
            $reportLines += "  No members found in local Administrators group or unable to query."
            $reportLines += ""
            continue
        }

        $localUsers = Get-LocalUsersRaw -ComputerName $compTrim

        $adminsClassified = @()
        foreach ($adm in $adminsRaw) {
            $info = Classify-AdminMember -ComputerName $compTrim -Admin $adm -LocalUsers $localUsers
            $info = Add-RiskScore -AdminInfo $info
            $adminsClassified += $info
            $allResults += $info
        }

        # Per-computer summary
        $totalAdmins      = $adminsClassified.Count
        $localAdmins      = ($adminsClassified | Where-Object { $_.AccountType -eq 'LocalUser' }).Count
        $domainUsers      = ($adminsClassified | Where-Object { $_.AccountType -eq 'DomainUser' }).Count
        $domainGroups     = ($adminsClassified | Where-Object { $_.AccountType -eq 'DomainGroup' }).Count
        $unknownAccounts  = ($adminsClassified | Where-Object { $_.AccountType -eq 'Unknown' }).Count

        $reportLines += "[Summary]"
        $reportLines += "  Total admin members:       $totalAdmins"
        $reportLines += "  Local admin users:         $localAdmins"
        $reportLines += "  Domain users in admins:    $domainUsers"
        $reportLines += "  Domain groups in admins:   $domainGroups"
        $reportLines += "  Unknown / unresolved:      $unknownAccounts"
        $reportLines += ""

        # Highlight high-risk entries
        $highRisk = $adminsClassified | Where-Object { $_.RiskScore -ge 3 }
        if ($highRisk) {
            $reportLines += "[High-Risk Admin Accounts]"
            foreach ($h in $highRisk | Sort-Object RiskScore -Descending) {
                $reportLines += ("  - {0} ({1})  [RiskScore={2}]" -f $h.AccountName, $h.AccountType, $h.RiskScore)
                if ($h.RiskNotes) {
                    $reportLines += ("      {0}" -f $h.RiskNotes)
                }
            }
            $reportLines += ""
        }
        else {
            $reportLines += "[High-Risk Admin Accounts]"
            $reportLines += "  None with RiskScore >= 3."
            $reportLines += ""
        }

        # Detailed table of admin members
        $reportLines += "[All Local Admin Members]"
        $reportLines += ("{0,-25} {1,-15} {2,-8} {3,-8} {4,-20}" -f "AccountName", "Type", "Enabled", "PwdNoExp", "LastLogon")
        $reportLines += ("{0,-25} {1,-15} {2,-8} {3,-8} {4,-20}" -f ("-"*25), ("-"*15), ("-"*8), ("-"*8), ("-"*20))

        foreach ($a in $adminsClassified | Sort-Object AccountName) {
            $enabled  = if ($a.Local_Enabled -ne $null) { $a.Local_Enabled } else { "" }
            $pwdNoExp = if ($a.Local_PasswordNeverExpires -ne $null) { $a.Local_PasswordNeverExpires } else { "" }
            $lastLogon = if ($a.Local_LastLogon) { $a.Local_LastLogon.ToString("yyyy-MM-dd") } else { "" }

            $reportLines += ("{0,-25} {1,-15} {2,-8} {3,-8} {4,-20}" -f `
                $a.AccountName, $a.AccountType, $enabled, $pwdNoExp, $lastLogon)
        }

        $reportLines += ""
        $reportLines += ""
    }
    catch {
        $reportLines += ("  ERROR auditing {0}: {1}" -f $compTrim, $_.Exception.Message)
        $reportLines += ""
    }

}

# ---------------- Global Summary ----------------

if ($allResults.Count -gt 0) {
    $reportLines += "Global Summary"
    $reportLines += ("=" * 80)
    $reportLines += ""

    $byComputer = $allResults | Group-Object ComputerName

    foreach ($g in $byComputer) {
        $reportLines += "Host: $($g.Name)"
        $reportLines += ("-" * 40)
        $total = $g.Count
        $local = ($g.Group | Where-Object { $_.AccountType -eq 'LocalUser' }).Count
        $domainUsers = ($g.Group | Where-Object { $_.AccountType -eq 'DomainUser' }).Count
        $domainGroups = ($g.Group | Where-Object { $_.AccountType -eq 'DomainGroup' }).Count
        $highRiskCount = ($g.Group | Where-Object { $_.RiskScore -ge 3 }).Count

        $reportLines += "  Total admin members:   $total"
        $reportLines += "  Local admin users:     $local"
        $reportLines += "  Domain users:          $domainUsers"
        $reportLines += "  Domain groups:         $domainGroups"
        $reportLines += "  High-risk admins:      $highRiskCount"
        $reportLines += ""
    }
}

# ---------------- Output ----------------

$reportText = $reportLines -join [Environment]::NewLine
$reportText | Out-Host

if ($ReportPath) {
    try {
        $reportText | Set-Content -Path $ReportPath -Encoding UTF8
        Write-Host ""
        Write-Host "Report written to $ReportPath" -ForegroundColor Green
    }
    catch {
        Write-Warning ("Failed to write report to {0}: {1}" -f $ReportPath, $_)
    }

}
