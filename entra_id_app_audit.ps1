<#
.SYNOPSIS
    Silently audits Entra ID App Registrations (OIDC/OAuth) and active SAML/OIDC Enterprise
    Applications for expiring credentials, exporting an audit-ready CSV file.

.PARAMETER OutputPath
    Destination path for the exported CSV file. Defaults to the current working directory.

.PARAMETER CriticalDays
    Threshold in days to flag credentials as CRITICAL (default: 30).

.PARAMETER WarningDays
    Threshold in days to flag credentials as WARNING (default: 90).

.PARAMETER ExpiringOnly
    Export only EXPIRED, CRITICAL, and WARNING credentials instead of the full inventory.
#>

[CmdletBinding()]
param (
    [Parameter()]
    [string]$OutputPath = ".\EntraID_Credential_Audit_$(Get-Date -Format 'yyyyMMdd_HHmm').csv",

    [Parameter()]
    [int]$CriticalDays = 30,

    [Parameter()]
    [int]$WarningDays = 90,

    [Parameter()]
    [switch]$ExpiringOnly
)

# Prerequisite: Install-Module Microsoft.Graph.Applications -Scope CurrentUser
$RequiredScopes = @("Application.Read.All", "Directory.Read.All")

if (-not (Get-MgContext)) {
    Connect-MgGraph -Scopes $RequiredScopes -NoWelcome | Out-Null
}

# Resolve full path relative to current PowerShell location and ensure target folder exists
$ResolvedOutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
$OutputDirectory = Split-Path -Path $ResolvedOutputPath -Parent
if ($OutputDirectory -and -not (Test-Path -Path $OutputDirectory)) {
    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
}

$Now = (Get-Date).ToUniversalTime()
$AuditResults = [System.Collections.Generic.List[PSCustomObject]]::new()

# Helper: Resolve Owner UPNs/DisplayNames from expanded Owners collection
function Get-ResolvedOwners {
    param ([object]$OwnersCollection)
    if (-not $OwnersCollection -or $OwnersCollection.Count -eq 0) {
        return "UNASSIGNED"
    }
    $Resolved = foreach ($Owner in $OwnersCollection) {
        $Props = $Owner.AdditionalProperties
        if ($Props["userPrincipalName"]) {
            $Props["userPrincipalName"]
        } elseif ($Props["displayName"]) {
            "$($Props['displayName']) (ServicePrincipal/Group)"
        } else {
            $Owner.Id
        }
    }
    return ($Resolved -join "; ")
}

# Helper: Assign Audit Severity Status
function Get-AuditStatus {
    param ([int]$DaysRemaining)
    if ($DaysRemaining -lt 0) { return "EXPIRED" }
    elseif ($DaysRemaining -le $CriticalDays) { return "CRITICAL" }
    elseif ($DaysRemaining -le $WarningDays) { return "WARNING" }
    else { return "HEALTHY" }
}

# Helper: Extract all candidate uppercase SHA-1 thumbprints from KeyCredential entries
function Get-EntryThumbprints {
    param ([object[]]$Entries)
    $Thumbprints = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

    foreach ($Entry in $Entries) {
        # 1. From X.509 public key bytes if populated
        if ($Entry.Key) {
            try {
                $KeyBytes = if ($Entry.Key -is [byte[]]) { $Entry.Key } else { [System.Convert]::FromBase64String([string]$Entry.Key) }
                $X509 = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($KeyBytes)
                if ($X509.Thumbprint) { [void]$Thumbprints.Add($X509.Thumbprint.ToUpper()) }
            } catch { }
        }

        # 2. From CustomKeyIdentifier (20-byte raw SHA-1, 40-char hex, or Base64 of 20-byte SHA-1)
        if ($Entry.CustomKeyIdentifier) {
            $Candidates = [System.Collections.Generic.List[string]]::new()

            if ($Entry.CustomKeyIdentifier -is [byte[]]) {
                $IdBytes = $Entry.CustomKeyIdentifier
                if ($IdBytes.Length -eq 20) {
                    $HexFromRaw = ([System.BitConverter]::ToString($IdBytes) -replace '-', '').ToUpper()
                    [void]$Thumbprints.Add($HexFromRaw)
                }
                try {
                    $Utf8Text = [System.Text.Encoding]::UTF8.GetString($IdBytes).Trim()
                    if ($Utf8Text) { $Candidates.Add($Utf8Text) }
                } catch { }
            } else {
                $RawStr = ([string]$Entry.CustomKeyIdentifier).Trim()
                if ($RawStr) { $Candidates.Add($RawStr) }
            }

            foreach ($Candidate in $Candidates) {
                if ($Candidate -match '^[0-9A-Fa-f]{40}$') {
                    [void]$Thumbprints.Add($Candidate.ToUpper())
                } else {
                    try {
                        $Decoded = [System.Convert]::FromBase64String($Candidate)
                        if ($Decoded.Length -eq 20) {
                            $HexFromB64 = ([System.BitConverter]::ToString($Decoded) -replace '-', '').ToUpper()
                            [void]$Thumbprints.Add($HexFromB64)
                        }
                    } catch { }
                }
            }
        }
    }

    return @($Thumbprints)
}

# ==============================================================================
# 1. ENTERPRISE APPLICATIONS (SAML / OIDC Apps Only — Excludes Managed Identities)
# ==============================================================================
$SpProps = "Id,AppId,DisplayName,ServicePrincipalType,PreferredSingleSignOnMode,PreferredTokenSigningKeyThumbprint,PreferredTokenEncryptionKeyThumbprint,PasswordCredentials,KeyCredentials,NotificationEmailAddresses"
$ServicePrincipals = Get-MgServicePrincipal -All -Property $SpProps -ExpandProperty "Owners"

$SamlAppIds                 = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$DeactivatedSamlThumbprints = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

foreach ($SP in $ServicePrincipals) {
    # Exclude Managed Identities and any non-Application service principals
    if ($SP.ServicePrincipalType -ne "Application") {
        continue
    }

    $ActiveSigningThumbprint = if ($SP.PreferredTokenSigningKeyThumbprint) { $SP.PreferredTokenSigningKeyThumbprint.Trim().ToUpper() } else { "" }
    $ActiveEncryptThumbprint = if ($SP.PreferredTokenEncryptionKeyThumbprint) { $SP.PreferredTokenEncryptionKeyThumbprint.Trim().ToUpper() } else { "" }
    $SsoModeRaw              = if ($SP.PreferredSingleSignOnMode) { $SP.PreferredSingleSignOnMode.ToLower() } else { "" }

    # Treat as SAML if PreferredSingleSignOnMode is 'saml' OR a SAML signing thumbprint is stamped
    $IsSamlApp = ($SsoModeRaw -eq "saml") -or ($ActiveSigningThumbprint -ne "")
    $IsOidcApp = ($SsoModeRaw -eq "oidc")

    if (-not ($IsSamlApp -or $IsOidcApp)) {
        continue
    }

    if ($IsSamlApp -and $SP.AppId) {
        [void]$SamlAppIds.Add($SP.AppId)
    }

    if (($SP.KeyCredentials.Count -eq 0) -and ($SP.PasswordCredentials.Count -eq 0)) {
        continue
    }

    $Owners       = Get-ResolvedOwners -OwnersCollection $SP.Owners
    $NotifyEmails = if ($SP.NotificationEmailAddresses) { ($SP.NotificationEmailAddresses -join "; ") } else { "NONE CONFIGURED" }
    $SsoMode      = if ($IsSamlApp) { "SAML" } else { "OIDC" }

    # Group paired SAML Sign/Verify certificate entries by their exact validity window
    $UniqueCerts = $SP.KeyCredentials | Group-Object -Property {
        "$( ([datetime]$_.StartDateTime).ToUniversalTime().ToString('o') )_$( ([datetime]$_.EndDateTime).ToUniversalTime().ToString('o') )"
    }

    $ParsedSpCerts = foreach ($CertGroup in $UniqueCerts) {
        $RepCert          = $CertGroup.Group[0]
        $GroupThumbprints = Get-EntryThumbprints -Entries $CertGroup.Group
        $IsEncryptCert    = ($CertGroup.Group.Usage -contains "Encrypt") -and -not ($CertGroup.Group.Usage -contains "Sign") -and -not ($CertGroup.Group.Usage -contains "Verify")

        $IsActiveCert = if ($IsEncryptCert) {
            ($ActiveEncryptThumbprint -ne "" -and ($GroupThumbprints -contains $ActiveEncryptThumbprint))
        } else {
            ($ActiveSigningThumbprint -ne "" -and ($GroupThumbprints -contains $ActiveSigningThumbprint))
        }

        # Record all deactivated SAML thumbprints so they are also blocked on linked App Registrations
        if (-not $IsActiveCert -and $ActiveSigningThumbprint -ne "") {
            foreach ($Tp in $GroupThumbprints) {
                [void]$DeactivatedSamlThumbprints.Add($Tp)
            }
        }

        [PSCustomObject]@{
            StartDateTime = ([datetime]$RepCert.StartDateTime).ToUniversalTime()
            EndDateTime   = ([datetime]$RepCert.EndDateTime).ToUniversalTime()
            KeyUsage      = ($CertGroup.Group.Usage | Select-Object -Unique) -join "/"
            IsActiveCert  = $IsActiveCert
            IsEncryptCert = $IsEncryptCert
        }
    }

    $AllSpCerts     = @($ParsedSpCerts)
    $SigningCerts   = @($AllSpCerts | Where-Object { -not $_.IsEncryptCert })
    $EncryptCerts   = @($AllSpCerts | Where-Object { $_.IsEncryptCert })
    $SpCertsToAudit = [System.Collections.Generic.List[PSCustomObject]]::new()

    # SAML Signing Certificates: Strictly export ONLY the single active certificate
    if ($SigningCerts.Count -gt 0) {
        $ActiveCerts = @($SigningCerts | Where-Object { $_.IsActiveCert })
        if ($ActiveCerts.Count -gt 0) {
            $SpCertsToAudit.Add(($ActiveCerts | Sort-Object -Property EndDateTime, StartDateTime -Descending | Select-Object -First 1))
        } else {
            $ValidSigning = @($SigningCerts | Where-Object { $_.EndDateTime -ge $Now })
            if ($ValidSigning.Count -gt 0) {
                $SpCertsToAudit.Add(($ValidSigning | Sort-Object -Property StartDateTime, EndDateTime -Descending | Select-Object -First 1))
            } else {
                $SpCertsToAudit.Add(($SigningCerts | Sort-Object -Property EndDateTime, StartDateTime -Descending | Select-Object -First 1))
            }
        }
    }

    # SAML Encryption Certificates: Strictly export ONLY the single active encryption certificate
    if ($EncryptCerts.Count -gt 0) {
        $ActiveEnc = @($EncryptCerts | Where-Object { $_.IsActiveCert })
        if ($ActiveEnc.Count -gt 0) {
            $SpCertsToAudit.Add(($ActiveEnc | Sort-Object -Property EndDateTime, StartDateTime -Descending | Select-Object -First 1))
        } else {
            $ValidEnc = @($EncryptCerts | Where-Object { $_.EndDateTime -ge $Now })
            if ($ValidEnc.Count -gt 0) {
                $SpCertsToAudit.Add(($ValidEnc | Sort-Object -Property StartDateTime, EndDateTime -Descending | Select-Object -First 1))
            }
        }
    }

    foreach ($Cert in $SpCertsToAudit) {
        $DaysLeft = [math]::Floor(($Cert.EndDateTime - $Now).TotalDays)
        $Lifetime = [math]::Round(($Cert.EndDateTime - $Cert.StartDateTime).TotalDays)
        $Status   = Get-AuditStatus -DaysRemaining $DaysLeft

        if ($ExpiringOnly -and $Status -eq "HEALTHY") { continue }

        $AuditResults.Add([PSCustomObject]@{
            AuditStatus            = $Status
            DaysRemaining          = $DaysLeft
            ExpirationDateUTC      = $Cert.EndDateTime.ToString("yyyy-MM-dd HH:mm:ss")
            CreatedDateUTC         = $Cert.StartDateTime.ToString("yyyy-MM-dd HH:mm:ss")
            LifetimeDays           = $Lifetime
            ApplicationName        = $SP.DisplayName
            AppId_ClientId         = $SP.AppId
            ObjectType             = "Enterprise App ($($SP.ServicePrincipalType))"
            SSOMode                = $SsoMode
            KeyUsage               = $Cert.KeyUsage
            SignInAudience         = "N/A (Service Principal)"
            Owners                 = $Owners
            SamlNotificationEmails = $NotifyEmails
        })
    }

    # Skip SP PasswordCredentials on SAML apps (Entra mirrors SAML signing certs there as duplicates)
    if (-not $IsSamlApp -and $SP.PasswordCredentials.Count -gt 0) {
        $AllSpSecrets = @($SP.PasswordCredentials | ForEach-Object {
            [PSCustomObject]@{
                StartDateTime = ([datetime]$_.StartDateTime).ToUniversalTime()
                EndDateTime   = ([datetime]$_.EndDateTime).ToUniversalTime()
            }
        })
        $ValidSpSecrets = @($AllSpSecrets | Where-Object { $_.EndDateTime -ge $Now })
        $SecretsToAudit = if ($ValidSpSecrets.Count -gt 0) {
            $ValidSpSecrets
        } elseif ($SpCertsToAudit.Where({ $_.EndDateTime -ge $Now }).Count -eq 0) {
            @($AllSpSecrets | Sort-Object -Property EndDateTime, StartDateTime -Descending | Select-Object -First 1)
        } else {
            @()
        }

        foreach ($Secret in $SecretsToAudit) {
            $DaysLeft = [math]::Floor(($Secret.EndDateTime - $Now).TotalDays)
            $Lifetime = [math]::Round(($Secret.EndDateTime - $Secret.StartDateTime).TotalDays)
            $Status   = Get-AuditStatus -DaysRemaining $DaysLeft

            if ($ExpiringOnly -and $Status -eq "HEALTHY") { continue }

            $AuditResults.Add([PSCustomObject]@{
                AuditStatus            = $Status
                DaysRemaining          = $DaysLeft
                ExpirationDateUTC      = $Secret.EndDateTime.ToString("yyyy-MM-dd HH:mm:ss")
                CreatedDateUTC         = $Secret.StartDateTime.ToString("yyyy-MM-dd HH:mm:ss")
                LifetimeDays           = $Lifetime
                ApplicationName        = $SP.DisplayName
                AppId_ClientId         = $SP.AppId
                ObjectType             = "Enterprise App ($($SP.ServicePrincipalType))"
                SSOMode                = $SsoMode
                KeyUsage               = "Service Principal Auth"
                SignInAudience         = "N/A (Service Principal)"
                Owners                 = $Owners
                SamlNotificationEmails = $NotifyEmails
            })
        }
    }
}

# ==============================================================================
# 2. APP REGISTRATIONS (OIDC / OAuth 2.0 Client Secrets & Client Certificates)
# ==============================================================================
$AppProps = "Id,AppId,DisplayName,SignInAudience,CreatedDateTime,PasswordCredentials,KeyCredentials"
$Applications = Get-MgApplication -All -Property $AppProps -ExpandProperty "Owners"

foreach ($App in $Applications) {
    $AllAppCreds = [System.Collections.Generic.List[PSCustomObject]]::new()

    foreach ($Secret in $App.PasswordCredentials) {
        $AllAppCreds.Add([PSCustomObject]@{
            StartDateTime = ([datetime]$Secret.StartDateTime).ToUniversalTime()
            EndDateTime   = ([datetime]$Secret.EndDateTime).ToUniversalTime()
            KeyUsage      = "Client Authentication"
        })
    }

    # Exclude App Registration certificates if this AppId is a SAML app or matches a deactivated SAML cert
    $IsLinkedSamlApp = ($App.AppId -and $SamlAppIds.Contains($App.AppId))
    if (-not $IsLinkedSamlApp) {
        foreach ($Cert in $App.KeyCredentials) {
            $CertThumbprints = Get-EntryThumbprints -Entries @($Cert)
            $IsDeactivatedSaml = $false
            foreach ($Tp in $CertThumbprints) {
                if ($DeactivatedSamlThumbprints.Contains($Tp)) {
                    $IsDeactivatedSaml = $true
                    break
                }
            }
            if ($IsDeactivatedSaml) { continue }

            $AllAppCreds.Add([PSCustomObject]@{
                StartDateTime = ([datetime]$Cert.StartDateTime).ToUniversalTime()
                EndDateTime   = ([datetime]$Cert.EndDateTime).ToUniversalTime()
                KeyUsage      = $Cert.Usage
            })
        }
    }

    if ($AllAppCreds.Count -eq 0) { continue }

    # If at least one valid (non-expired) secret or cert exists, ignore all expired ones.
    # Only report an expired credential if no valid replacement exists (keep most recent expired).
    $ValidAppCreds = @($AllAppCreds | Where-Object { $_.EndDateTime -ge $Now })
    $CredsToAudit = if ($ValidAppCreds.Count -gt 0) {
        $ValidAppCreds
    } else {
        @($AllAppCreds | Sort-Object -Property EndDateTime, StartDateTime -Descending | Select-Object -First 1)
    }

    $Owners = Get-ResolvedOwners -OwnersCollection $App.Owners

    foreach ($Cred in $CredsToAudit) {
        $DaysLeft = [math]::Floor(($Cred.EndDateTime - $Now).TotalDays)
        $Lifetime = [math]::Round(($Cred.EndDateTime - $Cred.StartDateTime).TotalDays)
        $Status   = Get-AuditStatus -DaysRemaining $DaysLeft

        if ($ExpiringOnly -and $Status -eq "HEALTHY") { continue }

        $AuditResults.Add([PSCustomObject]@{
            AuditStatus            = $Status
            DaysRemaining          = $DaysLeft
            ExpirationDateUTC      = $Cred.EndDateTime.ToString("yyyy-MM-dd HH:mm:ss")
            CreatedDateUTC         = $Cred.StartDateTime.ToString("yyyy-MM-dd HH:mm:ss")
            LifetimeDays           = $Lifetime
            ApplicationName        = $App.DisplayName
            AppId_ClientId         = $App.AppId
            ObjectType             = "App Registration (OIDC/OAuth)"
            SSOMode                = "OIDC / OAuth 2.0"
            KeyUsage               = $Cred.KeyUsage
            SignInAudience         = $App.SignInAudience
            Owners                 = $Owners
            SamlNotificationEmails = "N/A"
        })
    }
}

# Sort by urgency (most overdue / soonest expiring first) and export directly to CSV
$SortedResults = $AuditResults | Sort-Object -Property DaysRemaining, ApplicationName
$SortedResults | Export-Csv -Path $ResolvedOutputPath -NoTypeInformation -Encoding UTF8
