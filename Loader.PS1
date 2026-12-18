
EXDIAG-LOADER

# Downloads the repository, unblocks the files and imports ExDiag, ExHealth and OabDiag.
# Target folder: %USERPROFILE%\ExDiag
# Works in Windows PowerShell 5.1 and PowerShell 7 (Invoke-RestMethod, no alias needed).

# ONE-LINER

iex (irm "https://raw.githubusercontent.com/AdaWorldAPI/Test-ExchangeServerHealth.ps1/master/Install-ExDiag.ps1")


# 2 Line Version (older Windows Server: switch to TLS 1.2 first)

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
iex (irm "https://raw.githubusercontent.com/AdaWorldAPI/Test-ExchangeServerHealth.ps1/master/Install-ExDiag.ps1")


# 3 Line Version (look at the script before it runs)

[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$A = irm "https://raw.githubusercontent.com/AdaWorldAPI/Test-ExchangeServerHealth.ps1/master/Install-ExDiag.ps1"
$A ; iex $A


# With parameters: the one-liner leaves the function Install-ExDiag in the session

Install-ExDiag -Path C:\Scripts\ExDiag -Force
Install-ExDiag -Ref <branch, tag or commit> -NoImport
Install-ExDiag -Force -NoOpen                      # update an existing folder, do not open it in Explorer


# Afterwards, in the Exchange Management Shell

Get-ExDiagHelp | Format-Table -AutoSize -Wrap      # basic command list

Invoke-ExDiagnostics -OutputPath C:\Temp\ExDiag -IncludeRuntimeHealth -IncludeOabDeepDive
