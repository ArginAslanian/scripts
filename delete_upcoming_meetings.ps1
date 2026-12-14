# This script uses the Exchange Online PowerShell module
# Delete offboarded user's calendar events/invites for the next 365 days

param([string]$User)

if (-not $User) { $User = (Read-Host "Enter Email/UPN").Trim() }
if (-not (Get-ConnectionInformation | Where-Object State -eq 'Connected')) {
    Connect-ExchangeOnline -ShowBanner:$false
}

Remove-CalendarEvents -Identity $User -CancelOrganizedMeetings -QueryStartDate (Get-Date) -QueryWindowInDays 365 -Confirm:$false
Write-Host "Canceled all meetings organized by $User for the next 365 days."
