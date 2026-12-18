function Install-ExDiag {
    <#
    .SYNOPSIS
        Downloads this repository from GitHub to a local folder, unblocks the files and imports the modules.
    .DESCRIPTION
        1. Downloads the repository as ZIP (branch, tag or commit given by -Ref).
        2. Copies it to -Path.
        3. Removes the Windows download mark from all files (Unblock-File).
        4. Imports ExDiag.psm1, ExHealth.psm1 and OabDiag.psm1 into the session (skip with -NoImport)
           and prints the basic command list (Get-ExDiagHelp).
        5. Opens the target folder in Explorer (skip with -NoOpen).

        The file only defines the function Install-ExDiag and calls it once. Run through Invoke-Expression
        nothing but that function is left in the session, and no session setting is changed.

        This file is plain ASCII without a byte order mark, so that it can be run straight from its raw URL
        (see Loader.PS1). Keep it that way when editing.

        The modules are not signed. With the execution policy AllSigned they do not load.
        The computer needs HTTPS access to github.com; on a server without internet access run this
        on a workstation with -NoImport and copy the folder.
    .EXAMPLE
        .\Install-ExDiag.ps1
    .EXAMPLE
        .\Install-ExDiag.ps1 -Path C:\Scripts\ExDiag -Force
    .EXAMPLE
        # without a local copy of this script
        iex (irm "https://raw.githubusercontent.com/AdaWorldAPI/Test-ExchangeServerHealth.ps1/master/Install-ExDiag.ps1")
    .EXAMPLE
        # the function stays in the session; call it again with parameters
        Install-ExDiag -Path C:\Scripts\ExDiag -Force
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param(
        # target folder for the repository content
        [string]$Path = (Join-Path $env:USERPROFILE 'ExDiag'),
        # branch, tag or commit to download
        [string]$Ref = 'master',
        # overwrite files in an existing target folder; the folder is copied to <Path>.backup-<timestamp> first
        [switch]$Force,
        # download and unblock only
        [switch]$NoImport,
        # do not open the target folder in Explorer
        [switch]$NoOpen
    )


    $ErrorActionPreference = 'Stop'
    $owner = 'AdaWorldAPI'
    $repo  = 'Test-ExchangeServerHealth.ps1'

    if ((Test-Path $Path) -and @(Get-ChildItem -Path $Path -Force).Count -gt 0 -and -not $Force) {
        throw ("Zielordner '{0}' ist nicht leer. Mit -Force werden vorhandene Dateien ueberschrieben." -f $Path)
    }

    $backup = ''
    $hasContent = ((Test-Path $Path) -and @(Get-ChildItem -Path $Path -Force).Count -gt 0)
    if ($hasContent) { $backup = '{0}.backup-{1}' -f $Path.TrimEnd('\'), (Get-Date -Format 'yyyyMMdd-HHmmss') }

    $action = 'Repository {0}/{1} ({2}) herunterladen, ablegen, entsperren' -f $owner, $repo, $Ref
    if ($backup)        { $action += ('; vorhandenen Inhalt vorher sichern nach {0}' -f $backup) }
    if (-not $NoImport) { $action += '; Module laden' }
    if (-not $PSCmdlet.ShouldProcess($Path, $action)) { return }

    if ($backup) {
        Copy-Item -Path $Path -Destination $backup -Recurse -Force
        Write-Host ('Vorheriger Stand gesichert: {0}' -f $backup)
    }

    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $work = Join-Path $env:TEMP ('ExDiag-' + [guid]::NewGuid().ToString('N'))
    $zip  = Join-Path $work 'repo.zip'
    New-Item -ItemType Directory -Path $work -Force | Out-Null
    try {
        $url = 'https://github.com/{0}/{1}/archive/{2}.zip' -f $owner, $repo, $Ref
        Write-Host ('Lade {0}' -f $url)
        Invoke-WebRequest -Uri $url -OutFile $zip -UseBasicParsing
        Expand-Archive -Path $zip -DestinationPath (Join-Path $work 'x') -Force

        # the archive contains exactly one top-level folder
        $root = @(Get-ChildItem -Path (Join-Path $work 'x') -Directory)[0]
        if (-not $root) { throw 'Archiv enthaelt keinen Ordner.' }

        if (-not (Test-Path $Path)) { New-Item -ItemType Directory -Path $Path -Force | Out-Null }
        Copy-Item -Path (Join-Path $root.FullName '*') -Destination $Path -Recurse -Force
    }
    finally {
        Remove-Item -Path $work -Recurse -Force -ErrorAction SilentlyContinue
    }

    Get-ChildItem -Path $Path -Recurse -File | Unblock-File
    Write-Host ('Abgelegt und entsperrt: {0}' -f $Path)

    $modules = @('ExDiag.psm1', 'ExHealth.psm1', 'OabDiag.psm1')
    $loaded  = New-Object System.Collections.Generic.List[string]
    if (-not $NoImport) {
        foreach ($m in $modules) {
            Import-Module (Join-Path $Path (Join-Path 'ExDiag' $m)) -Global -Force -DisableNameChecking
            $loaded.Add($m)
        }
        Write-Host ('Geladen: {0}' -f ($loaded -join ', '))
        if (Get-Command Get-ExDiagHelp -ErrorAction SilentlyContinue) {
            Get-ExDiagHelp | Format-Table -AutoSize -Wrap | Out-Host
            Write-Host 'Diese Liste erneut: Get-ExDiagHelp | Format-Table -AutoSize -Wrap'
        }
        else {
            Write-Host 'Start: Invoke-ExDiagnostics -OutputPath C:\Temp\ExDiag -IncludeRuntimeHealth -IncludeOabDeepDive'
        }
    }

    # open the folder only in an interactive session; a missing Explorer (Server Core, remote session) is no error
    if (-not $NoOpen -and [Environment]::UserInteractive) {
        try { Invoke-Item -Path $Path -ErrorAction Stop } catch { Write-Host ('Ordner nicht geoeffnet: {0}' -f $_.Exception.Message) }
    }

    [pscustomobject]@{
        Path    = $Path
        Backup  = $backup
        Ref     = $Ref
        Modules = ($loaded -join ', ')
        Script  = (Join-Path $Path 'Test-ExchangeServerHealth.ps1')
        Doku    = (Join-Path $Path 'ExDiag\README.md')
    }
}

# run once with the arguments given to the script (none when started through Invoke-Expression)
Install-ExDiag @args
