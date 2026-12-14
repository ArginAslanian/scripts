# Assign meetings created by an ex-employee to a new employee
# Define meeting titles

$MeetingTitles = @(
    "Meeting Title 1",
    "Meeting Title 2",
)

# Target new organizer
$NewOwner = "new_owner_email"
$DepartedUser = "departed_user_email"

# Loop through each meeting title and transfer
foreach ($Subject in $MeetingTitles) {
    Write-Host "Transferring: '$Subject'..." -ForegroundColor Cyan
    try {
        Invoke-ChangeMeetingOrganizer -Identity $DepartedUser `
                                      -Subject $Subject `
                                      -NewOrganizer $NewOwner
    }
    catch {
        Write-Warning "Failed to transfer '$Subject'. Error: $_"
    }
}
