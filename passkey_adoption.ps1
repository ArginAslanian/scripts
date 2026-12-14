# Required Modules: Microsoft.Graph.Reports, Microsoft.Graph.Users
# Required Permissions: Reports.Read.All, User.Read.All

foreach ($module in @('Microsoft.Graph.Reports', 'Microsoft.Graph.Users')) {
    if (-not (Get-Module -Name $module -ListAvailable)) {
        Install-Module $module -Scope CurrentUser -Force
    }
}

Connect-MgGraph -Scopes "Reports.Read.All", "User.Read.All" -NoWelcome

# Set export path to the directory where the script is executed
$exportDir = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
$exportPath = Join-Path -Path $exportDir -ChildPath "Passkey_Adoption_Enabled_Members.csv"

Write-Host "Fetching enabled internal members from Entra ID..." -ForegroundColor Cyan

# 1. Retrieve ONLY enabled internal Member accounts and store their Object IDs in a fast lookup set
$enabledUsers = Get-MgUser -Filter "accountEnabled eq true and userType eq 'Member'" -All -Property Id, UserPrincipalName
$enabledMemberIds = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($u in $enabledUsers) {
    [void]$enabledMemberIds.Add($u.Id)
}

Write-Host "Fetching authentication method registration details..." -ForegroundColor Cyan

# 2. Retrieve authentication method details and filter against the enabled Member IDs
$allRegDetails = Get-MgReportAuthenticationMethodUserRegistrationDetail -All

$internalMembers = @($allRegDetails | Where-Object { 
    $_.UserType -eq 'member' -and $enabledMemberIds.Contains($_.Id) 
})

# 3. Match ANY type of passkey (passKeyDeviceBound, passKeyDeviceBoundAuthenticator, passKeySynced, fido2)
$passkeyRegex = 'passkey|fido2'

$passkeyMembers = @($internalMembers | Where-Object { 
    [bool]($_.MethodsRegistered -match $passkeyRegex) 
})

# 4. Calculate summary metrics for Enabled Members only
$totalMembers    = $internalMembers.Count
$withPasskey     = $passkeyMembers.Count
$withoutPasskey  = $totalMembers - $withPasskey
$adoptionPercent = if ($totalMembers -gt 0) { [math]::Round(($withPasskey / $totalMembers) * 100, 1) } else { 0 }

# Breakdown by passkey subtype
$authAppPasskeys = @($internalMembers | Where-Object { [bool]($_.MethodsRegistered -match 'passKeyDeviceBoundAuthenticator') }).Count
$deviceBoundKeys = @($internalMembers | Where-Object { [bool]($_.MethodsRegistered -match '^passKeyDeviceBound$|fido2') }).Count
$syncedPasskeys  = @($internalMembers | Where-Object { [bool]($_.MethodsRegistered -match 'passKeySynced') }).Count

# 5. Build CSV output starting with the calculation rows at the top
$csvData = [System.Collections.Generic.List[PSCustomObject]]::new()

$csvData.Add([PSCustomObject]@{
    UserPrincipalName    = "CALCULATION: Total ENABLED Internal Members"
    DisplayName          = "$totalMembers"
    UserType             = "Summary"
    AccountEnabled       = "True"
    HasPasskey           = ""
    PasskeyTypes         = ""
    AllRegisteredMethods = ""
})

$csvData.Add([PSCustomObject]@{
    UserPrincipalName    = "CALCULATION: Enabled Members WITH a Passkey (Any Type)"
    DisplayName          = "$withPasskey ($adoptionPercent%)"
    UserType             = "Summary"
    AccountEnabled       = "True"
    HasPasskey           = ""
    PasskeyTypes         = ""
    AllRegisteredMethods = ""
})

$csvData.Add([PSCustomObject]@{
    UserPrincipalName    = "CALCULATION: Enabled Members WITHOUT a Passkey"
    DisplayName          = "$withoutPasskey"
    UserType             = "Summary"
    AccountEnabled       = "True"
    HasPasskey           = ""
    PasskeyTypes         = ""
    AllRegisteredMethods = ""
})

$csvData.Add([PSCustomObject]@{
    UserPrincipalName    = "BREAKDOWN: By Passkey Type"
    DisplayName          = "Authenticator App: $authAppPasskeys | Hardware/Device-Bound: $deviceBoundKeys | Synced: $syncedPasskeys"
    UserType             = "Summary"
    AccountEnabled       = "True"
    HasPasskey           = ""
    PasskeyTypes         = ""
    AllRegisteredMethods = ""
})

$csvData.Add([PSCustomObject]@{
    UserPrincipalName    = "--- PASSKEY-ENABLED ACTIVE MEMBERS BELOW ---"
    DisplayName          = ""
    UserType             = ""
    AccountEnabled       = ""
    HasPasskey           = ""
    PasskeyTypes         = ""
    AllRegisteredMethods = ""
})

# 6. Populate the user rows
foreach ($user in $passkeyMembers) {
    $userPasskeys = @($user.MethodsRegistered | Where-Object { $_ -match $passkeyRegex })
    
    $csvData.Add([PSCustomObject]@{
        UserPrincipalName    = $user.UserPrincipalName
        DisplayName          = $user.UserDisplayName
        UserType             = $user.UserType
        AccountEnabled       = $true
        HasPasskey           = $true
        PasskeyTypes         = $userPasskeys -join ', '
        AllRegisteredMethods = $user.MethodsRegistered -join ', '
    })
}

# Export everything to a single CSV
$csvData | Export-Csv -Path $exportPath -NoTypeInformation -Encoding UTF8

Write-Host "Report exported to: $exportPath" -ForegroundColor Green
Write-Host "Enabled Internal Members with a Passkey: $withPasskey out of $totalMembers ($adoptionPercent%)" -ForegroundColor Cyan
