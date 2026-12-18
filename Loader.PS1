
EXDIAG-LOADER

# Downloads the repository, unblocks the files and imports ExDiag, ExHealth and OabDiag.
# Target folder: %USERPROFILE%\ExDiag   (other folder or branch: see "With parameters")

# ONE-LINER

ICM $([scriptblock]::Create((wget "https://raw.githubusercontent.com/AdaWorldAPI/Test-ExchangeServerHealth.ps1/master/Install-ExDiag.ps1" -UseBasicParsing).Content))


# 2 Line Version

$A = wget "https://raw.githubusercontent.com/AdaWorldAPI/Test-ExchangeServerHealth.ps1/master/Install-ExDiag.ps1" -UseBasicParsing
ICM $([scriptblock]::Create("$($A.Content)"))


# 3 Line Version

$A = wget "https://raw.githubusercontent.com/AdaWorldAPI/Test-ExchangeServerHealth.ps1/master/Install-ExDiag.ps1" -UseBasicParsing
$B = "$($A.Content)"
$C = [scriptblock]::Create("$B") ; Invoke-Command -ScriptBlock $C


# With parameters (-Path, -Ref, -Force, -NoImport)

$A = wget "https://raw.githubusercontent.com/AdaWorldAPI/Test-ExchangeServerHealth.ps1/master/Install-ExDiag.ps1" -UseBasicParsing
& ([scriptblock]::Create("$($A.Content)")) -Path C:\Scripts\ExDiag -Force


# Afterwards, in the Exchange Management Shell

Invoke-ExDiagnostics -OutputPath C:\Temp\ExDiag -IncludeRuntimeHealth -IncludeOabDeepDive
