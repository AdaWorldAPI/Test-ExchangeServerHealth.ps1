#requires -Version 5.1
<#
    ExDiag.psm1 - Exchange on-premises coexistence inventory and consistency check (2016 / 2019 / SE).

    Session    : Initialize-ExDiagSession            (existing EMS, remote PowerShell or snap-in)
    Collectors : Get-ExDiagServer, Get-ExDiagEndpoint, Get-ExDiagCertificate, Get-ExDiagIisBinding, Get-ExDiagClientProtocol,
                 Get-ExDiagAuthConfig, Get-ExDiagOabConfig, Get-ExDiagServerSecurity, Get-ExDiagSpn, Get-ExDiagInventory
    Analysis   : Get-ExDiagFinding                   (pure function on the inventory)
    External   : Invoke-ExDiagHealthChecker          (runs the signed CSS-Exchange HealthChecker.ps1)
                 Runtime health and import of the HealthChecker results live in ExHealth.psm1 (same folder).
    Output     : Export-ExDiagReport                 (one HTML file + one CSV per table)
    Fix        : Set-ExDiagDatabaseOab               (before/after snapshot + confirmation)
    Entry      : Invoke-ExDiagnostics, Get-ExDiagHelp (basic command list)

    Collectors and analysis are read-only. OAB event deep dive lives in OabDiag.psm1 (same folder).
#>

Set-StrictMode -Version 2.0

$script:Session = $null

$script:Config = $null

function Get-ExDiagConfig {
    # Built-in defaults, overridden by the section 'ExDiag' and by 'Texts' of ExDiag.config.psd1 next to the module.
    if ($null -ne $script:Config) { return $script:Config }
    $cfg = @{
        CertWarnDays = 60
        Endpoints = $null
        OAuthProtocols = @('MAPI', 'EWS', 'OAB', 'Autodiscover')
        PerServerHostProtocols = @('PowerShell')
        InfoHostProtocols = @('Autodiscover')
        IisSites = @(
            @{ Site = 'Default Web Site';  Port = 443; Role = 'FrontEnd' }
            @{ Site = 'Exchange Back End'; Port = 444; Role = 'BackEnd' }
        )
        HealthCheckerUri = 'https://github.com/microsoft/CSS-Exchange/releases/latest/download/HealthChecker.ps1'
        HealthCheckerSigner = 'O=Microsoft Corporation'
        Texts = @{}
    }
    $file = Join-Path $PSScriptRoot 'ExDiag.config.psd1'
    if (Test-Path $file) {
        try {
            $data = Import-PowerShellDataFile -Path $file -ErrorAction Stop
            if ($data.ContainsKey('ExDiag') -and $data['ExDiag']) {
                foreach ($k in @($data['ExDiag'].Keys)) { $cfg[$k] = $data['ExDiag'][$k] }
            }
            if ($data.ContainsKey('Texts') -and $data['Texts']) { $cfg.Texts = $data['Texts'] }
        }
        catch { Write-Warning ('ExDiag.config.psd1 nicht lesbar, Standardwerte gelten: ' + $_.Exception.Message) }
    }
    $script:Config = $cfg
    return $cfg
}

function Set-ExDiagTextOverride {
    # Replaces Troubleshooting / Fix / Logs of one finding row with the texts configured for its Id.
    param($Row, $Texts)
    if ($null -eq $Texts -or -not $Texts.ContainsKey($Row.Id)) { return }
    $t = $Texts[$Row.Id]
    foreach ($k in 'Troubleshooting', 'Fix', 'Logs') {
        if ($t.ContainsKey($k)) { $Row.$k = [string]$t[$k] }
    }
}

#region ---------- helpers ----------

function Write-ExDiagLog {
    param([string]$Message, [string]$Level = 'INFO')
    Write-Host ('[{0}] [{1}] {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level, $Message)
}

function Read-ExDiagProp {
    # Safe property read (works for live and deserialized objects under StrictMode).
    param($InputObject, [string]$Name)
    if ($null -eq $InputObject) { return $null }
    $p = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

function Join-ExDiagValue {
    # Multi-valued property -> sorted, comma separated string.
    param($Value)
    $list = New-Object System.Collections.Generic.List[string]
    foreach ($v in @($Value)) {
        if ($null -eq $v) { continue }
        $t = [string]$v
        if ($t) { $list.Add($t) }
    }
    $list.Sort()
    return ($list -join ',')
}

function Get-ExDiagHost {
    param($Url)
    $u = [string]$Url
    if (-not $u) { return '' }
    if ($u -notmatch '://') { return $u.ToLower() }
    try { return ([uri]$u).Host.ToLower() } catch { return '' }
}

function Test-ExDiagHostCovered {
    # Exact match or single-label wildcard match against certificate domains.
    param([string]$HostName, [string[]]$Domain)
    $h = $HostName.ToLower()
    foreach ($d in $Domain) {
        $x = ([string]$d).ToLower()
        if ($x -eq $h) { return $true }
        if (-not $x.StartsWith('*.')) { continue }
        $suffix = $x.Substring(1)
        if (-not $h.EndsWith($suffix)) { continue }
        if ($h.Substring(0, $h.Length - $suffix.Length) -notmatch '\.') { return $true }
    }
    return $false
}

function Get-ExDiagGroup {
    # Groups rows by the combined value of $Property; returns signature -> list of servers.
    param($Rows, [string[]]$Property)
    $g = @{}
    foreach ($r in $Rows) {
        $parts = New-Object System.Collections.Generic.List[string]
        foreach ($p in $Property) { $parts.Add(('{0}={1}' -f $p, (Read-ExDiagProp $r $p))) }
        $k = $parts -join '; '
        if (-not $g.ContainsKey($k)) { $g[$k] = New-Object System.Collections.Generic.List[string] }
        $g[$k].Add([string](Read-ExDiagProp $r 'Server'))
    }
    return $g
}

function Format-ExDiagGroup {
    param([hashtable]$Group)
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($k in $Group.Keys) { $parts.Add(('[{0}] {1}' -f ($Group[$k] -join ','), $k)) }
    return ($parts -join ' || ')
}

function New-ExDiagFinding {
    param([string]$Id, [string]$Bereich, [string]$Pruefung, [string]$Status, [string]$Befund,
          [string]$Troubleshooting = '', [string]$Fix = '-', [string]$Logs = '-')
    return [pscustomobject]@{
        Id = $Id; Bereich = $Bereich; Pruefung = $Pruefung; Status = $Status; Befund = $Befund
        Troubleshooting = $Troubleshooting; Fix = $Fix; Logs = $Logs
    }
}

function Save-ExDiagSnapshot {
    param([string]$BackupPath, [string]$Action, [ValidateSet('before', 'after')][string]$Stage, $Data)
    # Under -WhatIf nothing is written; the caller stops at its own ShouldProcess.
    if ($WhatIfPreference) { Write-ExDiagLog ('WhatIf: Snapshot ({0}) nicht geschrieben' -f $Stage); return $null }
    # A failed snapshot must stop the calling fix: every step is terminating.
    if (-not (Test-Path $BackupPath)) { New-Item -ItemType Directory -Path $BackupPath -Force -ErrorAction Stop | Out-Null }
    $file = Join-Path $BackupPath ('{0}_{1}.json' -f $Action, $Stage)
    $json = [ordered]@{
        Action = $Action; Stage = $Stage; Time = (Get-Date).ToString('s')
        Operator = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name; Data = $Data
    } | ConvertTo-Json -Depth 6
    Set-Content -Path $file -Value $json -Encoding UTF8 -ErrorAction Stop
    if (-not (Test-Path $file) -or (Get-Item $file -ErrorAction Stop).Length -eq 0) { throw ('Snapshot konnte nicht geschrieben werden: {0}' -f $file) }
    Write-ExDiagLog ('Snapshot ({0}) geschrieben: {1}' -f $Stage, $file)
    return $file
}

#endregion

#region ---------- session ----------

function Initialize-ExDiagSession {
    <#
    .SYNOPSIS
        Makes the Exchange cmdlets available: existing EMS, remote PowerShell session or local snap-in.
    .DESCRIPTION
        Auto    : use existing cmdlets, else remote PowerShell (Kerberos), else snap-in.
        Remote  : New-PSSession to http://<Server>/PowerShell/ (RBAC applies, objects are deserialized).
        SnapIn  : Add-PSSnapin on an Exchange server (bypasses RBAC; use only where remote PowerShell is broken).
    #>
    [CmdletBinding()]
    param(
        [ValidateSet('Auto', 'Existing', 'Remote', 'SnapIn')][string]$Method = 'Auto',
        [string]$Server
    )
    $have = [bool](Get-Command Get-ExchangeServer -ErrorAction SilentlyContinue)
    if ($have -and $Method -in 'Auto', 'Existing') { return 'Existing' }
    if ($Method -eq 'Existing') { throw 'Keine Exchange-Cmdlets in dieser Sitzung.' }

    if ($Method -in 'Auto', 'Remote') {
        $target = $Server
        if (-not $target) { $target = [System.Net.Dns]::GetHostEntry($env:COMPUTERNAME).HostName }
        try {
            $sess = New-PSSession -ConfigurationName Microsoft.Exchange -ConnectionUri ('http://{0}/PowerShell/' -f $target) -Authentication Kerberos -ErrorAction Stop
            Import-Module (Import-PSSession $sess -DisableNameChecking -AllowClobber) -Global -DisableNameChecking
            $script:Session = $sess
            Write-ExDiagLog ('Remote PowerShell verbunden: {0}' -f $target)
            return 'Remote'
        }
        catch {
            if ($Method -eq 'Remote') { throw }
            Write-ExDiagLog ('Remote PowerShell nicht möglich ({0}) - weiter mit Snap-in' -f $_.Exception.Message) 'WARN'
        }
    }
    Add-PSSnapin Microsoft.Exchange.Management.PowerShell.SnapIn -ErrorAction Stop
    Write-ExDiagLog 'Snap-in geladen (ohne RBAC).' 'WARN'
    return 'SnapIn'
}

#endregion

#region ---------- collectors ----------

function Get-ExDiagServer {
    <# .SYNOPSIS  Exchange servers (without Edge) with generation derived from the build number. #>
    [CmdletBinding()] param()
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($x in @(Get-ExchangeServer)) {
        $role = [string](Read-ExDiagProp $x 'ServerRole')
        if ($role -match 'Edge') { continue }
        $ver = [string](Read-ExDiagProp $x 'AdminDisplayVersion')
        $major = 0; $minor = 0; $build = 0
        if ($ver -match '(\d+)\.(\d+) \(Build (\d+)') { $major = [int]$Matches[1]; $minor = [int]$Matches[2]; $build = [int]$Matches[3] }
        $gen = 'unbekannt'
        if ($major -eq 15 -and $minor -eq 0) { $gen = '2013' }
        if ($major -eq 15 -and $minor -eq 1) { $gen = '2016' }
        if ($major -eq 15 -and $minor -eq 2) { $gen = '2019' }
        if ($major -eq 15 -and $minor -eq 2 -and $build -ge 2562) { $gen = 'SE' }
        $rows.Add([pscustomobject]@{
            Server = [string](Read-ExDiagProp $x 'Name'); Fqdn = [string](Read-ExDiagProp $x 'Fqdn'); Generation = $gen
            Version = $ver; Rank = ($major * 100000 + $minor * 10000 + $build); Role = $role
            Site = [string](Read-ExDiagProp $x 'Site'); Edition = [string](Read-ExDiagProp $x 'Edition')
        })
    }
    return $rows.ToArray()
}

function Get-ExDiagEndpoint {
    <#
    .SYNOPSIS
        URLs and authentication methods of all client endpoints, one row per server and protocol.
    .DESCRIPTION
        Default reads AD properties only (fast). -IncludeIisMetabase queries every server's IIS and adds
        Extended Protection and the Basic/Windows/Forms/OAuth/ADFS switches.
    #>
    [CmdletBinding()]
    param([switch]$IncludeIisMetabase)
    $defs = @(
        @{ P = 'MAPI';         C = 'Get-MapiVirtualDirectory' }
        @{ P = 'EWS';          C = 'Get-WebServicesVirtualDirectory' }
        @{ P = 'OAB';          C = 'Get-OabVirtualDirectory' }
        @{ P = 'OWA';          C = 'Get-OwaVirtualDirectory' }
        @{ P = 'ECP';          C = 'Get-EcpVirtualDirectory' }
        @{ P = 'ActiveSync';   C = 'Get-ActiveSyncVirtualDirectory' }
        @{ P = 'Autodiscover'; C = 'Get-AutodiscoverVirtualDirectory' }
        @{ P = 'PowerShell';   C = 'Get-PowerShellVirtualDirectory' }
    )
    # ExDiag.config.psd1 (ExDiag.Endpoints) replaces the list above
    $configured = (Get-ExDiagConfig).Endpoints
    if ($configured) { $defs = @($configured) }
    $rows   = New-Object System.Collections.Generic.List[object]
    $errors = New-Object System.Collections.Generic.List[string]
    $splat  = @{ ErrorAction = 'Stop' }
    if (-not $IncludeIisMetabase) { $splat.ADPropertiesOnly = $true }

    foreach ($d in $defs) {
        $items = @()
        try { $items = @(& $d.C @splat) } catch { $errors.Add(('{0}: {1}' -f $d.C, $_.Exception.Message)) }
        foreach ($i in $items) {
            $rows.Add([pscustomobject]@{
                Server = [string](Read-ExDiagProp $i 'Server'); Protocol = $d.P; Name = [string](Read-ExDiagProp $i 'Name')
                InternalHost = Get-ExDiagHost (Read-ExDiagProp $i 'InternalUrl'); ExternalHost = Get-ExDiagHost (Read-ExDiagProp $i 'ExternalUrl')
                InternalUrl = [string](Read-ExDiagProp $i 'InternalUrl'); ExternalUrl = [string](Read-ExDiagProp $i 'ExternalUrl')
                IISAuth = Join-ExDiagValue (Read-ExDiagProp $i 'IISAuthenticationMethods')
                InternalAuth = Join-ExDiagValue (Read-ExDiagProp $i 'InternalAuthenticationMethods')
                ExternalAuth = Join-ExDiagValue (Read-ExDiagProp $i 'ExternalAuthenticationMethods')
                ExtendedProtection = [string](Read-ExDiagProp $i 'ExtendedProtectionTokenChecking')
                Basic = Read-ExDiagProp $i 'BasicAuthentication'; Windows = Read-ExDiagProp $i 'WindowsAuthentication'
                Forms = Read-ExDiagProp $i 'FormsAuthentication'; OAuth = Read-ExDiagProp $i 'OAuthAuthentication'
                Adfs = Read-ExDiagProp $i 'AdfsAuthentication'; Extra = ''
            })
        }
    }

    $oa = @()
    try { $oa = @(Get-OutlookAnywhere @splat) } catch { $errors.Add('Get-OutlookAnywhere: ' + $_.Exception.Message) }
    foreach ($i in $oa) {
        $rows.Add([pscustomobject]@{
            Server = [string](Read-ExDiagProp $i 'Server'); Protocol = 'OutlookAnywhere'; Name = [string](Read-ExDiagProp $i 'Name')
            InternalHost = Get-ExDiagHost (Read-ExDiagProp $i 'InternalHostname'); ExternalHost = Get-ExDiagHost (Read-ExDiagProp $i 'ExternalHostname')
            InternalUrl = [string](Read-ExDiagProp $i 'InternalHostname'); ExternalUrl = [string](Read-ExDiagProp $i 'ExternalHostname')
            IISAuth = Join-ExDiagValue (Read-ExDiagProp $i 'IISAuthenticationMethods')
            InternalAuth = [string](Read-ExDiagProp $i 'InternalClientAuthenticationMethod')
            ExternalAuth = [string](Read-ExDiagProp $i 'ExternalClientAuthenticationMethod')
            ExtendedProtection = [string](Read-ExDiagProp $i 'ExtendedProtectionTokenChecking')
            Basic = $null; Windows = $null; Forms = $null; OAuth = $null; Adfs = $null
            # in parentheses: Windows PowerShell 5.1 does not accept the comma operator in a hashtable
            # literal that is itself a method argument
            Extra = ('SSLOffloading={0}; InternalRequireSsl={1}; ExternalRequireSsl={2}' -f (Read-ExDiagProp $i 'SSLOffloading'), (Read-ExDiagProp $i 'InternalClientsRequireSsl'), (Read-ExDiagProp $i 'ExternalClientsRequireSsl'))
        })
    }

    $cas = @()
    try { $cas = @(Get-ClientAccessService -ErrorAction Stop) } catch { $errors.Add('Get-ClientAccessService: ' + $_.Exception.Message) }
    foreach ($i in $cas) {
        $uri = Read-ExDiagProp $i 'AutoDiscoverServiceInternalUri'
        $rows.Add([pscustomobject]@{
            Server = [string](Read-ExDiagProp $i 'Name'); Protocol = 'SCP'; Name = 'Autodiscover SCP'
            InternalHost = Get-ExDiagHost $uri; ExternalHost = ''; InternalUrl = [string]$uri; ExternalUrl = ''
            IISAuth = ''; InternalAuth = ''; ExternalAuth = ''; ExtendedProtection = ''
            Basic = $null; Windows = $null; Forms = $null; OAuth = $null; Adfs = $null
            Extra = 'SiteScope=' + (Join-ExDiagValue (Read-ExDiagProp $i 'AutoDiscoverSiteScope'))
        })
    }
    return [pscustomobject]@{ Rows = $rows.ToArray(); Errors = $errors; MetabaseIncluded = [bool]$IncludeIisMetabase }
}

function Get-ExDiagCertificate {
    <# .SYNOPSIS  Exchange certificates of every server (small, known server list -> one call per server). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$Server)
    $rows   = New-Object System.Collections.Generic.List[object]
    $errors = New-Object System.Collections.Generic.List[string]
    $now    = Get-Date
    foreach ($s in $Server) {
        $certs = @()
        try { $certs = @(Get-ExchangeCertificate -Server $s -ErrorAction Stop) } catch { $errors.Add(('{0}: {1}' -f $s, $_.Exception.Message)) }
        foreach ($c in $certs) {
            $services = [string](Read-ExDiagProp $c 'Services')
            $notAfter = Read-ExDiagProp $c 'NotAfter'
            $days = $null
            if ($notAfter) { $days = [int][math]::Floor(([datetime]$notAfter - $now).TotalDays) }
            $subject    = [string](Read-ExDiagProp $c 'Subject')
            $selfSigned = [bool](Read-ExDiagProp $c 'IsSelfSigned')
            $rootType   = [string](Read-ExDiagProp $c 'RootCAType')
            $expired    = $false
            if ($notAfter) { $expired = ([datetime]$notAfter -lt $now) }

            # Kind: the certificates every Exchange server carries, recognised by subject
            $kind = 'Dienstzertifikat'
            if ($selfSigned) { $kind = 'selbstsigniert' }
            if ($selfSigned -and ($subject -match '^CN=Microsoft Exchange$' -or $subject -match ('^CN=' + [regex]::Escape($s) + '$'))) { $kind = 'Exchange-Standard' }
            if ($subject -match 'Microsoft Exchange Server Auth Certificate') { $kind = 'OAuth' }
            if ($subject -match '^CN=Federation') { $kind = 'Federation' }
            if ($subject -match 'WMSvc') { $kind = 'WMSvc' }

            # Source: only what the data shows. RootCAType says how the root is trusted on the server;
            # GroupPolicy and Registry do not tell whether the CA is internal or public.
            $source = 'unbekannt ({0})' -f $rootType
            if ($rootType -eq 'ThirdParty')  { $source = 'öffentliche CA' }
            if ($rootType -eq 'Enterprise')  { $source = 'Enterprise-CA' }
            if ($rootType -eq 'GroupPolicy') { $source = 'CA-Vertrauen per GPO' }
            if ($rootType -eq 'Registry')    { $source = 'CA-Vertrauen per Registry' }
            if ($selfSigned) { $source = 'selbstsigniert' }
            if ($kind -eq 'Exchange-Standard') { $source = 'Exchange-Standard selbstsigniert' }

            $rows.Add([pscustomobject]@{
                Server = $s; Thumbprint = [string](Read-ExDiagProp $c 'Thumbprint'); Subject = $subject
                Kind = $kind; Source = $source; Issuer = [string](Read-ExDiagProp $c 'Issuer'); RootCAType = $rootType
                Services = $services; HasIis = ($services -match 'IIS'); HasSmtp = ($services -match 'SMTP')
                HasImap = ($services -match 'IMAP'); HasPop = ($services -match 'POP')
                NotAfter = $notAfter; DaysLeft = $days; Expired = $expired; Status = [string](Read-ExDiagProp $c 'Status')
                SelfSigned = $selfSigned; Domains = Join-ExDiagValue (Read-ExDiagProp $c 'CertificateDomains')
            })
        }
    }
    return [pscustomobject]@{ Rows = $rows.ToArray(); Errors = $errors }
}

function Get-ExDiagIisBinding {
    <#
    .SYNOPSIS
        IIS sites and bindings of every Exchange server with the certificate each https binding uses (one remoting call).
    .DESCRIPTION
        Get-ExchangeCertificate shows which certificates are enabled for IIS, not which one a binding uses.
        This reads the bindings through the WebAdministration module on each server and looks the certificate up
        in the store the binding names. -CertificateRows (from Get-ExDiagCertificate) adds kind, source and the
        IIS service assignment of the bound certificate. Read-only.
        Returns .Rows, .Reached (servers whose IIS was read) and .Errors.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Servers, $CertificateRows = @())
    $errors = New-Object System.Collections.Generic.List[string]
    $nameBy = @{}
    $fqdns  = New-Object System.Collections.Generic.List[string]
    foreach ($s in $Servers) {
        if (-not $s.Fqdn) { continue }
        $nameBy[([string]$s.Fqdn).ToLower()] = [string]$s.Server
        $fqdns.Add([string]$s.Fqdn)
    }
    $raw = @()
    $remoteErr = @()
    if ($fqdns.Count -gt 0) {
        try {
            $raw = @(Invoke-Command -ComputerName $fqdns.ToArray() -ErrorAction SilentlyContinue -ErrorVariable remoteErr -ScriptBlock {
                $failure = ''
                $out = New-Object System.Collections.Generic.List[object]
                try {
                    Import-Module WebAdministration -ErrorAction Stop
                    foreach ($site in @(Get-Website)) {
                        foreach ($b in @($site.bindings.Collection)) {
                            $proto = [string]$b.protocol
                            if ($proto -ne 'http' -and $proto -ne 'https') { continue }
                            # bindingInformation = IP:Port:Hostheader; an IPv6 address contains colons itself
                            $info  = [string]$b.bindingInformation
                            $parts = $info.Split(':')
                            $n = $parts.Count
                            $ip = ''; $port = 0; $hostHeader = ''
                            if ($n -ge 3) {
                                $hostHeader = $parts[$n - 1]
                                $port = [int]$parts[$n - 2]
                                $ip = ($parts[0..($n - 3)] -join ':')
                            }
                            $flags = 0
                            try { $flags = [int]$b.sslFlags } catch { $flags = 0 }
                            $thumb = ''; $store = ''
                            if ($proto -eq 'https') {
                                $thumb = ([string]$b.certificateHash).ToUpper()
                                $store = [string]$b.certificateStoreName
                            }
                            $cert = $null
                            if ($thumb) {
                                $lookup = $store
                                if (-not $lookup) { $lookup = 'My' }
                                $cert = Get-Item -Path ('Cert:\LocalMachine\{0}\{1}' -f $lookup, $thumb) -ErrorAction SilentlyContinue
                            }
                            $names = New-Object System.Collections.Generic.List[string]
                            $subject = ''; $issuer = ''; $notAfter = $null; $hasKey = $false
                            if ($cert) {
                                $subject = [string]$cert.Subject; $issuer = [string]$cert.Issuer
                                $notAfter = $cert.NotAfter; $hasKey = [bool]$cert.HasPrivateKey
                                foreach ($d in @($cert.DnsNameList)) { if ($d -and $d.Unicode) { $names.Add([string]$d.Unicode) } }
                                if ($names.Count -eq 0 -and $subject -match 'CN=([^,]+)') { $names.Add($Matches[1].Trim()) }
                            }
                            $out.Add([pscustomobject]@{
                                RowType = 'Binding'; Site = [string]$site.Name; SiteState = [string]$site.State; Protocol = $proto
                                Binding = $info; Ip = $ip; Port = $port; HostHeader = $hostHeader; SslFlags = $flags
                                Thumbprint = $thumb; Store = $store; CertFound = [bool]$cert; Subject = $subject; Issuer = $issuer
                                NotAfter = $notAfter; HasPrivateKey = $hasKey; Domains = ($names -join ',')
                            })
                        }
                    }
                } catch { $failure = $_.Exception.Message }
                $out.Add([pscustomobject]@{ RowType = 'Status'; Failure = $failure })
                $out
            })
        } catch { $errors.Add('Invoke-Command: ' + $_.Exception.Message) }
    }
    foreach ($x in @($remoteErr)) { if ($x) { $errors.Add([string]$x) } }

    $certKey = @{}; $certServer = @{}
    foreach ($c in @($CertificateRows)) {
        $certKey[($c.Server.ToLower() + '|' + $c.Thumbprint)] = $c
        $certServer[$c.Server.ToLower()] = $true
    }
    $now     = Get-Date
    $rows    = New-Object System.Collections.Generic.List[object]
    $reached = New-Object System.Collections.Generic.List[string]
    foreach ($r in $raw) {
        $computer = ([string]$r.PSComputerName).ToLower()
        $server = $computer
        if ($nameBy.ContainsKey($computer)) { $server = $nameBy[$computer] }
        if ($r.RowType -eq 'Status') {
            if ($r.Failure) { $errors.Add(('{0}: {1}' -f $server, $r.Failure)) } else { $reached.Add($server) }
            continue
        }
        $days = $null; $expired = $false
        if ($r.NotAfter) {
            $days = [int][math]::Floor(([datetime]$r.NotAfter - $now).TotalDays)
            $expired = ([datetime]$r.NotAfter -lt $now)
        }
        $selfSigned = ($r.CertFound -and $r.Subject -eq $r.Issuer)
        # kind, source and IIS assignment come from Get-ExchangeCertificate when that certificate is listed there
        $kind = ''; $source = ''; $iisEnabled = $null
        if ($r.CertFound) {
            $source = 'unbekannt (nicht in Get-ExchangeCertificate)'
            if ($selfSigned) { $source = 'selbstsigniert' }
        }
        $k = $server.ToLower() + '|' + $r.Thumbprint
        if ($r.Thumbprint -and $certKey.ContainsKey($k)) {
            $kind = $certKey[$k].Kind; $source = $certKey[$k].Source; $iisEnabled = [bool]$certKey[$k].HasIis
        }
        elseif ($r.CertFound -and -not $certServer.ContainsKey($server.ToLower())) { $source = 'unbekannt (Zertifikate des Servers nicht gelesen)' }
        $rows.Add([pscustomobject]@{
            Server = $server; Site = [string]$r.Site; SiteState = [string]$r.SiteState; Protocol = [string]$r.Protocol
            Binding = [string]$r.Binding; Ip = [string]$r.Ip; Port = [int]$r.Port; HostHeader = ([string]$r.HostHeader).ToLower()
            Sni = (([int]$r.SslFlags -band 1) -eq 1); Ccs = (([int]$r.SslFlags -band 2) -eq 2)
            Thumbprint = [string]$r.Thumbprint; Store = [string]$r.Store; CertFound = [bool]$r.CertFound
            Kind = $kind; Source = $source; IisEnabled = $iisEnabled; Subject = [string]$r.Subject; Issuer = [string]$r.Issuer
            NotAfter = $r.NotAfter; DaysLeft = $days; Expired = $expired; HasPrivateKey = [bool]$r.HasPrivateKey
            SelfSigned = $selfSigned; Domains = [string]$r.Domains
        })
    }
    $got = @{}
    foreach ($n in $reached) { $got[$n.ToLower()] = $true }
    $missing = New-Object System.Collections.Generic.List[string]
    foreach ($s in $Servers) { if (-not $got.ContainsKey(([string]$s.Server).ToLower())) { $missing.Add([string]$s.Server) } }
    if ($missing.Count -gt 0) { $errors.Add('IIS-Bindings nicht gelesen für: ' + ($missing -join ', ')) }
    return [pscustomobject]@{ Rows = $rows.ToArray(); Reached = $reached.ToArray(); Errors = $errors }
}

function Get-ExDiagClientProtocol {
    <#
    .SYNOPSIS
        IMAP and POP settings of every server: certificate name (X509CertificateName) and connection settings.
    .DESCRIPTION
        The IMAP and POP services do not bind a certificate by thumbprint. They take the name in
        X509CertificateName and use a certificate of the server that carries this name and has the service assigned.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$Server)
    $rows   = New-Object System.Collections.Generic.List[object]
    $errors = New-Object System.Collections.Generic.List[string]
    $defs = @(
        @{ P = 'IMAP'; C = 'Get-ImapSettings' }
        @{ P = 'POP';  C = 'Get-PopSettings' }
    )
    foreach ($s in $Server) {
        foreach ($d in $defs) {
            $x = $null
            try { $x = & $d.C -Server $s -ErrorAction Stop } catch { $errors.Add(('{0} {1}: {2}' -f $d.C, $s, $_.Exception.Message)); continue }
            if ($null -eq $x) { continue }
            $hosts = @{}
            foreach ($setting in @(Read-ExDiagProp $x 'InternalConnectionSettings') + @(Read-ExDiagProp $x 'ExternalConnectionSettings')) {
                if ($null -eq $setting) { continue }
                $h = ([string]$setting).Split(':')[0].ToLower()
                if ($h) { $hosts[$h] = $true }
            }
            $rows.Add([pscustomobject]@{
                Server = $s; Protocol = $d.P
                X509CertificateName = [string](Read-ExDiagProp $x 'X509CertificateName')
                InternalConnectionSettings = Join-ExDiagValue (Read-ExDiagProp $x 'InternalConnectionSettings')
                ExternalConnectionSettings = Join-ExDiagValue (Read-ExDiagProp $x 'ExternalConnectionSettings')
                ConnectionHosts = (@($hosts.Keys) -join ',')
                LoginType = [string](Read-ExDiagProp $x 'LoginType')
                CertState = ''; CertThumbprint = ''; CertSource = ''; CertDaysLeft = $null; CertSubject = ''; CertDomains = ''; CertCandidates = ''; CertValidCount = 0; CertPublicCount = 0; CertUnclearCount = 0
            })
        }
    }
    return [pscustomobject]@{ Rows = $rows.ToArray(); Errors = $errors }
}

function Resolve-ExDiagProtocolCertificate {
    <#
    .SYNOPSIS
        Finds for each IMAP/POP row the certificates its X509CertificateName can point to. Pure function.
    .DESCRIPTION
        CertState:
          'Zertifikat mit Dienst'                         exactly one certificate carries the name and has the service
          'abgelaufen, neues gleichnamiges aktiviert'     an expired and exactly one valid certificate carry name and service
          'mehrere gültige gleichnamige Zertifikate'      several valid certificates carry name and service
          'kein gültiges Zertifikat, alle abgelaufen'     every certificate with name and service is expired
          'Name passt, Dienst nicht zugewiesen'           the name is found only on certificates without the service
          'kein Zertifikat für den Namen'
        CertCandidates lists every matching certificate. CertThumbprint, CertSource, CertDaysLeft and CertDomains
        are filled when exactly one valid certificate is eligible. CertValidCount counts the valid eligible
        certificates, CertPublicCount those of a public CA, CertUnclearCount those whose source does not tell.
    #>
    param($ProtocolRows, $CertificateRows)
    $byServer = @{}
    foreach ($c in $CertificateRows) {
        $k = $c.Server.ToLower()
        if (-not $byServer.ContainsKey($k)) { $byServer[$k] = New-Object System.Collections.Generic.List[object] }
        $byServer[$k].Add($c)
    }
    foreach ($r in $ProtocolRows) {
        $r.CertState = 'kein Zertifikat für den Namen'
        if (-not $r.X509CertificateName) { $r.CertState = 'X509CertificateName leer'; continue }
        if (-not $byServer.ContainsKey($r.Server.ToLower())) { $r.CertState = 'Zertifikate des Servers nicht gelesen'; continue }
        $withService = New-Object System.Collections.Generic.List[object]
        $nameOnly    = New-Object System.Collections.Generic.List[object]
        foreach ($c in $byServer[$r.Server.ToLower()]) {
            if (-not (Test-ExDiagHostCovered -HostName $r.X509CertificateName -Domain $c.Domains.Split(','))) { continue }
            $hasService = ($r.Protocol -eq 'IMAP' -and $c.HasImap) -or ($r.Protocol -eq 'POP' -and $c.HasPop)
            if ($hasService) { $withService.Add($c); continue }
            $nameOnly.Add($c)
        }
        $eligible = $withService
        if ($withService.Count -eq 0 -and $nameOnly.Count -gt 0) { $eligible = $nameOnly; $r.CertState = 'Name passt, Dienst nicht zugewiesen' }
        if ($eligible.Count -eq 0) { continue }

        $valid = New-Object System.Collections.Generic.List[object]
        $cands = New-Object System.Collections.Generic.List[string]
        foreach ($c in $eligible) {
            $exp = ''
            if ($c.Expired) { $exp = ', abgelaufen' } else { $valid.Add($c) }
            $cands.Add(('{0} (bis {1:dd.MM.yyyy}, {2}{3})' -f $c.Thumbprint, $c.NotAfter, $c.Source, $exp))
        }
        $r.CertCandidates = $cands -join ' | '
        $r.CertValidCount = $valid.Count
        foreach ($c in $valid) {
            if ($c.Source -eq 'öffentliche CA') { $r.CertPublicCount++ }
            if ($c.Source -match '^CA-Vertrauen|^unbekannt') { $r.CertUnclearCount++ }
        }
        if ($withService.Count -ge 1) {
            $expired = $withService.Count - $valid.Count
            if ($withService.Count -eq 1) { $r.CertState = 'Zertifikat mit Dienst' }
            if ($withService.Count -eq 1 -and $expired -eq 1) { $r.CertState = 'Zertifikat mit Dienst, abgelaufen' }
            if ($withService.Count -gt 1 -and $valid.Count -eq 1) { $r.CertState = 'abgelaufen, neues gleichnamiges aktiviert' }
            if ($withService.Count -gt 1 -and $valid.Count -gt 1) { $r.CertState = 'mehrere gültige gleichnamige Zertifikate' }
            if ($withService.Count -gt 1 -and $valid.Count -eq 0) { $r.CertState = 'kein gültiges Zertifikat, alle abgelaufen' }
        }
        # one valid certificate left: that is the one to check further (source, expiry, connection names)
        $hit = $null
        if ($valid.Count -eq 1) { $hit = $valid[0] }
        if ($eligible.Count -eq 1) { $hit = $eligible[0] }
        if ($null -eq $hit) { continue }
        $r.CertThumbprint = $hit.Thumbprint; $r.CertSource = $hit.Source; $r.CertDaysLeft = $hit.DaysLeft
        $r.CertSubject = $hit.Subject; $r.CertDomains = $hit.Domains
        if ($hit.Expired -and $r.CertState -notmatch 'abgelaufen') { $r.CertState = $r.CertState + ', abgelaufen' }
    }
    return $ProtocolRows
}

function Get-ExDiagAuthConfig {
    <# .SYNOPSIS  OAuth (auth certificate, auth servers, partner applications), federation trust and related org settings. #>
    [CmdletBinding()] param()
    $errors = New-Object System.Collections.Generic.List[string]
    $r = [ordered]@{
        AuthCert = @(); Federation = @(); AuthServers = @(); PartnerApps = @(); IntraOrgConnectors = @(); OrgConfig = @()
        Errors = $errors; CurrentAuthThumbprint = ''; OAuth2ClientProfileEnabled = $null
    }
    try {
        $a = Get-AuthConfig -ErrorAction Stop
        $r.CurrentAuthThumbprint = [string](Read-ExDiagProp $a 'CurrentCertificateThumbprint')
        $r.AuthCert = @([pscustomobject]@{
            Current = $r.CurrentAuthThumbprint; Next = [string](Read-ExDiagProp $a 'NextCertificateThumbprint')
            Previous = [string](Read-ExDiagProp $a 'PreviousCertificateThumbprint')
            NextEffectiveDate = Read-ExDiagProp $a 'NextCertificateEffectiveDate'
            ServiceName = [string](Read-ExDiagProp $a 'ServiceName'); Realm = [string](Read-ExDiagProp $a 'Realm')
        })
    } catch { $errors.Add('Get-AuthConfig: ' + $_.Exception.Message) }

    try {
        $fed = New-Object System.Collections.Generic.List[object]
        $ids = @{}
        try {
            foreach ($f in @(Get-FederatedOrganizationIdentifier -ErrorAction Stop)) {
                $ids['x'] = 'Enabled={0}; AccountNamespace={1}; Domains={2}' -f (Read-ExDiagProp $f 'Enabled'), (Read-ExDiagProp $f 'AccountNamespace'), (Join-ExDiagValue (Read-ExDiagProp $f 'Domains'))
            }
        } catch { $errors.Add('Get-FederatedOrganizationIdentifier: ' + $_.Exception.Message) }
        foreach ($t in @(Get-FederationTrust -ErrorAction Stop)) {
            foreach ($slot in 'OrgCertificate', 'OrgNextCertificate', 'OrgPrevCertificate', 'TokenIssuerCertificate') {
                $c = Read-ExDiagProp $t $slot
                if ($null -eq $c) { continue }
                $na = Read-ExDiagProp $c 'NotAfter'
                $days = $null
                if ($na) { $days = [int][math]::Floor(([datetime]$na - (Get-Date)).TotalDays) }
                $fed.Add([pscustomobject]@{
                    Trust = [string](Read-ExDiagProp $t 'Name'); Slot = $slot; Thumbprint = [string](Read-ExDiagProp $c 'Thumbprint')
                    Subject = [string](Read-ExDiagProp $c 'Subject'); NotAfter = $na; DaysLeft = $days
                    TokenIssuerUri = [string](Read-ExDiagProp $t 'TokenIssuerUri'); Identifier = [string]$ids['x']
                })
            }
        }
        $r.Federation = $fed.ToArray()
    } catch { $errors.Add('Get-FederationTrust: ' + $_.Exception.Message) }

    try { $r.AuthServers = @(Get-AuthServer -ErrorAction Stop | Select-Object Name, Type, Enabled, IsDefaultAuthorizationEndpoint, Realm, AuthMetadataUrl) } catch { $errors.Add('Get-AuthServer: ' + $_.Exception.Message) }
    try { $r.PartnerApps = @(Get-PartnerApplication -ErrorAction Stop | Select-Object Name, Enabled, ApplicationIdentifier, Realm, AcceptSecurityIdentifierInformation) } catch { $errors.Add('Get-PartnerApplication: ' + $_.Exception.Message) }
    try { $r.IntraOrgConnectors = @(Get-IntraOrganizationConnector -ErrorAction Stop | Select-Object Name, Enabled, TargetAddressDomains, DiscoveryEndpoint) } catch { $errors.Add('Get-IntraOrganizationConnector: ' + $_.Exception.Message) }
    try {
        $o = Get-OrganizationConfig -ErrorAction Stop
        $r.OAuth2ClientProfileEnabled = Read-ExDiagProp $o 'OAuth2ClientProfileEnabled'
        $r.OrgConfig = @([pscustomobject]@{
            OAuth2ClientProfileEnabled = $r.OAuth2ClientProfileEnabled; MapiHttpEnabled = Read-ExDiagProp $o 'MapiHttpEnabled'
            EwsEnabled = Read-ExDiagProp $o 'EwsEnabled'; DefaultAuthenticationPolicy = [string](Read-ExDiagProp $o 'DefaultAuthenticationPolicy')
        })
    } catch { $errors.Add('Get-OrganizationConfig: ' + $_.Exception.Message) }
    return [pscustomobject]$r
}

function Get-ExDiagOabConfig {
    <# .SYNOPSIS  OABs (distribution, generating mailbox), OAB assignment per database and policy, arbitration mailboxes. #>
    [CmdletBinding()]
    param($Servers = @())
    $genByServer = @{}
    foreach ($s in $Servers) { $genByServer[$s.Server.ToLower()] = $s }

    $oabs = New-Object System.Collections.Generic.List[object]
    $defaultName = ''
    foreach ($o in @(Get-OfflineAddressBook)) {
        $vd = New-Object System.Collections.Generic.List[string]
        $vdServers = New-Object System.Collections.Generic.List[string]
        foreach ($v in @(Read-ExDiagProp $o 'VirtualDirectories')) {
            if ($null -eq $v) { continue }
            $t = [string]$v
            $vd.Add($t)
            $vdServers.Add($t.Split('\')[0].ToLower())
        }
        if (Read-ExDiagProp $o 'IsDefault') { $defaultName = [string]$o.Name }
        $oabs.Add([pscustomobject]@{
            Name = [string](Read-ExDiagProp $o 'Name'); IsDefault = Read-ExDiagProp $o 'IsDefault'
            GlobalWebDistributionEnabled = Read-ExDiagProp $o 'GlobalWebDistributionEnabled'
            VirtualDirectories = ($vd -join ' | '); VDirServers = ($vdServers -join ',')
            GeneratingMailbox = [string](Read-ExDiagProp $o 'GeneratingMailbox')
            ShadowMailboxDistributionEnabled = Read-ExDiagProp $o 'ShadowMailboxDistributionEnabled'
            AddressLists = Join-ExDiagValue (Read-ExDiagProp $o 'AddressLists'); Versions = Join-ExDiagValue (Read-ExDiagProp $o 'Versions')
            LastTouchedTime = Read-ExDiagProp $o 'LastTouchedTime'
        })
    }

    $dbs = New-Object System.Collections.Generic.List[object]
    foreach ($d in @(Get-MailboxDatabase)) {
        $explicit = [string](Read-ExDiagProp $d 'OfflineAddressBook')
        $effective = $explicit; $source = 'Datenbank'
        if (-not $explicit) { $effective = $defaultName; $source = 'Standard-OAB' }
        $srv = [string](Read-ExDiagProp $d 'Server')
        $gen = ''
        if ($genByServer.ContainsKey($srv.ToLower())) { $gen = $genByServer[$srv.ToLower()].Generation }
        $dbs.Add([pscustomobject]@{
            Database = [string](Read-ExDiagProp $d 'Name'); Server = $srv; Generation = $gen
            OfflineAddressBook = $explicit; EffectiveOab = $effective; Source = $source; Recovery = Read-ExDiagProp $d 'Recovery'
        })
    }

    $abp = @()
    try { $abp = @(Get-AddressBookPolicy -ErrorAction Stop | Select-Object Name, OfflineAddressBook, GlobalAddressList, RoomList) } catch { }

    $arb = New-Object System.Collections.Generic.List[object]
    foreach ($m in @(Get-Mailbox -Arbitration)) {
        $srv = [string](Read-ExDiagProp $m 'ServerName')
        $gen = ''; $rank = 0
        if ($genByServer.ContainsKey($srv.ToLower())) { $gen = $genByServer[$srv.ToLower()].Generation; $rank = $genByServer[$srv.ToLower()].Rank }
        $caps = Join-ExDiagValue (Read-ExDiagProp $m 'PersistedCapabilities')
        $arb.Add([pscustomobject]@{
            Name = [string](Read-ExDiagProp $m 'Name'); Database = [string](Read-ExDiagProp $m 'Database'); Server = $srv
            Generation = $gen; Rank = $rank; OabGen = ($caps -like '*OABGen*'); Capabilities = $caps
        })
    }
    return [pscustomobject]@{ Oabs = $oabs.ToArray(); Databases = $dbs.ToArray(); Policies = $abp; Arbitration = $arb.ToArray(); DefaultOab = $defaultName }
}

function Get-ExDiagServerSecurity {
    <# .SYNOPSIS  NTLM/LSA settings, OS and boot time of all Exchange servers (one remoting call). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$ComputerName)
    $errors = New-Object System.Collections.Generic.List[string]
    $raw = @()
    try {
        $raw = @(Invoke-Command -ComputerName $ComputerName -ErrorAction SilentlyContinue -ScriptBlock {
            $lsa = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
            $msv = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' -ErrorAction SilentlyContinue
            $os  = Get-CimInstance Win32_OperatingSystem
            [pscustomobject]@{
                LmCompatibilityLevel = $lsa.LmCompatibilityLevel
                RestrictReceivingNTLMTraffic = $msv.RestrictReceivingNTLMTraffic; RestrictSendingNTLMTraffic = $msv.RestrictSendingNTLMTraffic
                NtlmMinServerSec = $msv.NtlmMinServerSec; NtlmMinClientSec = $msv.NtlmMinClientSec
                OS = $os.Caption; LastBoot = $os.LastBootUpTime
            }
        })
    } catch { $errors.Add('Invoke-Command: ' + $_.Exception.Message) }
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($r in $raw) {
        $rows.Add([pscustomobject]@{
            Server = [string]$r.PSComputerName; LmCompatibilityLevel = $r.LmCompatibilityLevel
            RestrictReceivingNTLMTraffic = $r.RestrictReceivingNTLMTraffic; RestrictSendingNTLMTraffic = $r.RestrictSendingNTLMTraffic
            NtlmMinServerSec = $r.NtlmMinServerSec; NtlmMinClientSec = $r.NtlmMinClientSec; OS = $r.OS; LastBoot = $r.LastBoot
        })
    }
    if ($rows.Count -lt $ComputerName.Count) { $errors.Add('nicht alle Server per Remoting erreichbar') }
    return [pscustomobject]@{ Rows = $rows.ToArray(); Errors = $errors }
}

function Get-ExDiagSpn {
    <# .SYNOPSIS  HTTP SPN owner per namespace host and ASA credential status per server. #>
    [CmdletBinding()]
    param([string[]]$HostName = @())
    $errors = New-Object System.Collections.Generic.List[string]
    $spn = New-Object System.Collections.Generic.List[object]
    try {
        Import-Module ActiveDirectory -ErrorAction Stop
        foreach ($h in $HostName) {
            if (-not $h) { continue }
            $owners = @(Get-ADObject -LDAPFilter ('(servicePrincipalName=HTTP/{0})' -f $h) -Properties sAMAccountName)
            $names = New-Object System.Collections.Generic.List[string]
            foreach ($o in $owners) { $names.Add(('{0} ({1})' -f $o.sAMAccountName, $o.ObjectClass)) }
            $spn.Add([pscustomobject]@{ Host = $h; Spn = ('HTTP/' + $h); OwnerCount = $owners.Count; Owner = ($names -join ', ') })
        }
    } catch { $errors.Add('SPN-Abfrage: ' + $_.Exception.Message) }

    $asa = New-Object System.Collections.Generic.List[object]
    try {
        foreach ($c in @(Get-ClientAccessService -IncludeAlternateServiceAccountCredentialStatus -ErrorAction Stop)) {
            $cfg = [string](Read-ExDiagProp $c 'AlternateServiceAccountConfiguration')
            $asa.Add([pscustomobject]@{ Server = [string](Read-ExDiagProp $c 'Name'); HasCredential = ($cfg -match '\\'); Configuration = $cfg })
        }
    } catch { $errors.Add('ASA-Status: ' + $_.Exception.Message) }
    return [pscustomobject]@{ Spn = $spn.ToArray(); Asa = $asa.ToArray(); Errors = $errors }
}

function Get-ExDiagInventory {
    <# .SYNOPSIS  Runs all collectors and returns one inventory hashtable. Read-only. #>
    [CmdletBinding()]
    param([switch]$IncludeIisMetabase, [switch]$SkipServerSecurity)
    $inv = @{ Errors = New-Object System.Collections.Generic.List[string] }

    Write-ExDiagLog 'Server'
    $inv.Servers = @(Get-ExDiagServer)
    $names = New-Object System.Collections.Generic.List[string]
    $fqdns = New-Object System.Collections.Generic.List[string]
    foreach ($s in $inv.Servers) { $names.Add($s.Server); $fqdns.Add($s.Fqdn) }

    Write-ExDiagLog 'Endpunkte und Authentifizierungsmethoden'
    $ep = Get-ExDiagEndpoint -IncludeIisMetabase:$IncludeIisMetabase
    $inv.Endpoints = $ep.Rows; $inv.MetabaseIncluded = $ep.MetabaseIncluded

    Write-ExDiagLog 'Zertifikate'
    $ce = Get-ExDiagCertificate -Server $names.ToArray()
    $inv.Certificates = $ce.Rows

    $inv.IisBindings = @(); $inv.IisBindingServers = @(); $inv.IisBindingsIncluded = $false
    $ibErrors = @()
    if ($IncludeIisMetabase) {
        Write-ExDiagLog 'IIS-Sites und Bindings'
        $ib = Get-ExDiagIisBinding -Servers $inv.Servers -CertificateRows $ce.Rows
        $inv.IisBindings = $ib.Rows; $inv.IisBindingServers = $ib.Reached; $inv.IisBindingsIncluded = $true
        $ibErrors = $ib.Errors
    }

    Write-ExDiagLog 'IMAP/POP-Einstellungen'
    $cp = Get-ExDiagClientProtocol -Server $names.ToArray()
    $inv.ClientProtocols = @(Resolve-ExDiagProtocolCertificate -ProtocolRows $cp.Rows -CertificateRows $ce.Rows)

    Write-ExDiagLog 'OAuth, Federation, Organisation'
    $inv.Auth = Get-ExDiagAuthConfig

    Write-ExDiagLog 'OAB, Datenbanken, Arbitration-Mailboxes'
    $inv.Oab = Get-ExDiagOabConfig -Servers $inv.Servers

    $hosts = @{}
    foreach ($r in $inv.Endpoints) {
        foreach ($h in $r.InternalHost, $r.ExternalHost) { if ($h) { $hosts[$h] = $true } }
    }
    Write-ExDiagLog 'SPN und ASA'
    $sp = Get-ExDiagSpn -HostName @($hosts.Keys)
    $inv.Spn = $sp.Spn; $inv.Asa = $sp.Asa

    $inv.Security = @()
    $secErrors = @()
    if (-not $SkipServerSecurity) {
        Write-ExDiagLog 'NTLM/LSA-Einstellungen der Server'
        $se = Get-ExDiagServerSecurity -ComputerName $fqdns.ToArray()
        $inv.Security = $se.Rows; $secErrors = $se.Errors
    }
    foreach ($e in $ep.Errors)       { $inv.Errors.Add('Endpunkte: ' + $e) }
    foreach ($e in $ce.Errors)       { $inv.Errors.Add('Zertifikate: ' + $e) }
    foreach ($e in $ibErrors)        { $inv.Errors.Add('IIS-Bindings: ' + $e) }
    foreach ($e in $cp.Errors)       { $inv.Errors.Add('IMAP/POP: ' + $e) }
    foreach ($e in $inv.Auth.Errors) { $inv.Errors.Add('Auth: ' + $e) }
    foreach ($e in $sp.Errors)       { $inv.Errors.Add('SPN/ASA: ' + $e) }
    foreach ($e in $secErrors)       { $inv.Errors.Add('Server-Sicherheit: ' + $e) }
    return $inv
}

#endregion

#region ---------- analysis ----------

function Get-ExDiagFinding {
    <#
    .SYNOPSIS
        Consistency checks across servers on the inventory. Pure function, no access to the environment.
        Status: Bestätigt | Verdacht | Info | Ungeprüft | Ausgeschlossen
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Inventory, [int]$CertWarnDays = (Get-ExDiagConfig).CertWarnDays)
    $inv = $Inventory
    $f = New-Object System.Collections.Generic.List[object]

    # --- F00 generations ---
    $gens = Get-ExDiagGroup -Rows $inv.Servers -Property 'Generation'
    $f.Add((New-ExDiagFinding 'F00' 'Server' 'Vorhandene Exchange-Generationen' 'Info' (Format-ExDiagGroup $gens) 'Get-ExchangeServer | ft Name,AdminDisplayVersion,ServerRole,Site'))

    # --- endpoints by protocol ---
    $byProto = @{}
    foreach ($r in $inv.Endpoints) {
        if (-not $byProto.ContainsKey($r.Protocol)) { $byProto[$r.Protocol] = New-Object System.Collections.Generic.List[object] }
        $byProto[$r.Protocol].Add($r)
    }
    $hostDiff = New-Object System.Collections.Generic.List[string]
    $hostNote = New-Object System.Collections.Generic.List[string]
    $authDiff = New-Object System.Collections.Generic.List[string]
    $epDiff   = New-Object System.Collections.Generic.List[string]
    $swDiff   = New-Object System.Collections.Generic.List[string]
    $epSeen   = $false
    foreach ($proto in $byProto.Keys) {
        $rows = $byProto[$proto]
        $g = Get-ExDiagGroup -Rows $rows -Property 'InternalHost', 'ExternalHost'
        if ($g.Count -gt 1) {
            # PerServerHostProtocols carry the server name by design (PowerShell VDir) and are not compared.
            # InfoHostProtocols: clients do not use these URLs (Autodiscover works through SCP and DNS), so a
            # difference is shown without rating.
            if (@((Get-ExDiagConfig).PerServerHostProtocols) -contains $proto) { }
            elseif (@((Get-ExDiagConfig).InfoHostProtocols) -contains $proto) { $hostNote.Add(('{0}: {1}' -f $proto, (Format-ExDiagGroup $g))) }
            else { $hostDiff.Add(('{0}: {1}' -f $proto, (Format-ExDiagGroup $g))) }
        }
        if ($proto -eq 'SCP') { continue }
        $g = Get-ExDiagGroup -Rows $rows -Property 'IISAuth', 'InternalAuth', 'ExternalAuth', 'Extra'
        if ($g.Count -gt 1) { $authDiff.Add(('{0}: {1}' -f $proto, (Format-ExDiagGroup $g))) }
        if (-not $inv.MetabaseIncluded) { continue }
        $epSeen = $true
        $g = Get-ExDiagGroup -Rows $rows -Property 'ExtendedProtection'
        if ($g.Count -gt 1) { $epDiff.Add(('{0}: {1}' -f $proto, (Format-ExDiagGroup $g))) }
        $g = Get-ExDiagGroup -Rows $rows -Property 'Basic', 'Windows', 'Forms', 'OAuth', 'Adfs'
        if ($g.Count -gt 1) { $swDiff.Add(('{0}: {1}' -f $proto, (Format-ExDiagGroup $g))) }
    }
    $ts = 'Get-<Protokoll>VirtualDirectory -ADPropertiesOnly | ft Server,InternalUrl,ExternalUrl,*AuthenticationMethods'
    $st = 'Ausgeschlossen'; if ($hostNote.Count -gt 0) { $st = 'Info' }; if ($hostDiff.Count -gt 0) { $st = 'Bestätigt' }
    $hostText = New-Object System.Collections.Generic.List[string]
    foreach ($x in $hostDiff) { $hostText.Add($x) }
    foreach ($x in $hostNote) { $hostText.Add('ohne Wirkung für Clients: ' + $x) }
    $f.Add((New-ExDiagFinding 'F01' 'Endpunkte' 'Hostnamen je Protokoll auf allen Servern gleich' $st ($hostText -join ' ## ') $ts 'manuell: Set-<Protokoll>VirtualDirectory -InternalUrl/-ExternalUrl; Set-ClientAccessService -AutoDiscoverServiceInternalUri' 'IIS-Log, HttpProxy-Logs'))
    $st = 'Ausgeschlossen'; if ($authDiff.Count -gt 0) { $st = 'Bestätigt' }
    $f.Add((New-ExDiagFinding 'F02' 'Authentifizierung' 'Authentifizierungsmethoden je Protokoll auf allen Servern gleich' $st ($authDiff -join ' ## ') ($ts + '; Client-Seite: Get-OutlookGPOAudit.ps1 (github.com/jahube/GPO_Report_Outlook); Channel Binding hinter Load Balancer: Find-CBTExposure.ps1 (github.com/jahube/RC4-KerberosAudit)') 'manuell: Set-<Protokoll>VirtualDirectory -IISAuthenticationMethods/-InternalAuthenticationMethods; Set-OutlookAnywhere' 'IIS-Log (401-Substatus), Security 4625'))
    $st = 'Ungeprüft'; $b = 'nur mit -IncludeIisMetabase'
    if ($epSeen) { $st = 'Ausgeschlossen'; $b = '' }
    if ($epDiff.Count -gt 0) { $st = 'Bestätigt'; $b = $epDiff -join ' ## ' }
    $f.Add((New-ExDiagFinding 'F03' 'Authentifizierung' 'Extended Protection je Protokoll auf allen Servern gleich' $st $b 'ExchangeExtendedProtectionManagement.ps1 -ShowExtendedProtection; Channel Binding auf HTTP.sys-Ebene: Find-CBTExposure.ps1 (github.com/jahube/RC4-KerberosAudit)' 'manuell: ExchangeExtendedProtectionManagement.ps1 (einheitlich für alle Server)' 'IIS-Log, HealthChecker'))
    $st = 'Ungeprüft'; $b = 'nur mit -IncludeIisMetabase'
    if ($epSeen) { $st = 'Ausgeschlossen'; $b = '' }
    if ($swDiff.Count -gt 0) { $st = 'Bestätigt'; $b = $swDiff -join ' ## ' }
    $f.Add((New-ExDiagFinding 'F04' 'Authentifizierung' 'Basic/Windows/Forms/OAuth/ADFS-Schalter auf allen Servern gleich' $st $b 'Get-OwaVirtualDirectory | fl Server,*Authentication*' 'manuell: Set-<Protokoll>VirtualDirectory'))

    # --- OAuth on endpoints when modern auth is enabled ---
    $st = 'Ausgeschlossen'; $b = 'OAuth2ClientProfileEnabled=' + $inv.Auth.OAuth2ClientProfileEnabled
    $noOauth = New-Object System.Collections.Generic.List[string]
    if ($inv.Auth.OAuth2ClientProfileEnabled) {
        foreach ($r in $inv.Endpoints) {
            if (@((Get-ExDiagConfig).OAuthProtocols) -notcontains $r.Protocol) { continue }
            if (($r.InternalAuth + ',' + $r.IISAuth) -notmatch 'OAuth') { $noOauth.Add(('{0}/{1}' -f $r.Server, $r.Protocol)) }
        }
    }
    if ($noOauth.Count -gt 0) { $st = 'Verdacht'; $b = 'Modern Auth aktiv, OAuth fehlt an: ' + ($noOauth -join ', ') }
    $f.Add((New-ExDiagFinding 'F05' 'Authentifizierung' 'OAuth an MAPI/EWS/OAB/Autodiscover, wenn Modern Auth aktiv ist' $st $b 'Get-OrganizationConfig | fl OAuth2ClientProfileEnabled; Get-MapiVirtualDirectory | fl Server,*Auth*' 'manuell: OAuth an den VDirs ergänzen'))

    # --- certificates ---
    $certByServer = @{}; $certKey = @{}
    # Servers without any certificate row were not read (every Exchange server has certificates).
    # They must not count as "nothing found" and not as "certificate missing on this server".
    $certCovered = @{}
    foreach ($c in $inv.Certificates) { $certCovered[$c.Server.ToLower()] = $true }
    $certUncovered = New-Object System.Collections.Generic.List[string]
    foreach ($s in $inv.Servers) { if (-not $certCovered.ContainsKey($s.Server.ToLower())) { $certUncovered.Add($s.Server) } }
    foreach ($c in $inv.Certificates) {
        if (-not $certByServer.ContainsKey($c.Server)) { $certByServer[$c.Server] = New-Object System.Collections.Generic.List[object] }
        $certByServer[$c.Server].Add($c)
        $certKey[($c.Server.ToLower() + '|' + $c.Thumbprint)] = $c
    }
    $hostsByServer = @{}
    foreach ($r in $inv.Endpoints) {
        if ($r.Protocol -eq 'SCP') { continue }
        $k = $r.Server
        if (-not $hostsByServer.ContainsKey($k)) { $hostsByServer[$k] = @{} }
        # http URLs (PowerShell VDir) need no certificate; a bare host name (Outlook Anywhere) counts
        foreach ($u in $r.InternalUrl, $r.ExternalUrl) {
            $text = [string]$u
            if (-not $text) { continue }
            if ($text -match '://' -and $text -notmatch '^https://') { continue }
            $h = Get-ExDiagHost $text
            if ($h) { $hostsByServer[$k][$h] = $true }
        }
    }
    $expiry = New-Object System.Collections.Generic.List[string]
    $expired = $false
    $uncovered = New-Object System.Collections.Generic.List[string]
    $iisRows = New-Object System.Collections.Generic.List[object]
    foreach ($srv in $certByServer.Keys) {
        $domains = New-Object System.Collections.Generic.List[string]
        foreach ($c in $certByServer[$srv]) {
            if (-not ($c.HasIis -or $c.HasSmtp)) { continue }
            if ($null -ne $c.DaysLeft -and $c.DaysLeft -lt $CertWarnDays) {
                $left = 'noch {0} Tage' -f $c.DaysLeft
                if ($c.DaysLeft -lt 0) { $left = 'abgelaufen am {0:dd.MM.yyyy}' -f $c.NotAfter }
                $expiry.Add(('{0}: {1} ({2}) {3}' -f $srv, $c.Thumbprint, $c.Services, $left))
                if ($c.DaysLeft -lt 0) { $expired = $true }
            }
            if (-not $c.HasIis) { continue }
            if ($c.SelfSigned -and $c.Subject -match ('CN=' + [regex]::Escape($srv) + '$')) { continue }
            $iisRows.Add($c)
            foreach ($d in $c.Domains.Split(',')) { if ($d) { $domains.Add($d) } }
        }
        if (-not $hostsByServer.ContainsKey($srv)) { continue }
        foreach ($h in $hostsByServer[$srv].Keys) {
            if (-not (Test-ExDiagHostCovered -HostName $h -Domain $domains.ToArray())) { $uncovered.Add(('{0}: {1}' -f $srv, $h)) }
        }
    }
    $tsCert = 'Get-ExchangeCertificate -Server <Server> | fl Thumbprint,Services,NotAfter,Status,CertificateDomains'
    $st = 'Ausgeschlossen'; if ($expiry.Count -gt 0) { $st = 'Verdacht' }; if ($expired) { $st = 'Bestätigt' }
    $f.Add((New-ExDiagFinding 'F06' 'Zertifikate' ('IIS-/SMTP-Zertifikate länger als {0} Tage gültig' -f $CertWarnDays) $st ($expiry -join ' ## ') $tsCert 'manuell: Zertifikat erneuern, Enable-ExchangeCertificate' 'Application: MSExchange Certificate 12017/12018'))
    $st = 'Ausgeschlossen'; if ($uncovered.Count -gt 0) { $st = 'Bestätigt' }
    $f.Add((New-ExDiagFinding 'F07' 'Zertifikate' 'Alle Endpunkt-Hostnamen vom IIS-Zertifikat des Servers abgedeckt' $st ($uncovered -join ' ## ') $tsCert 'manuell: Zertifikat mit passenden Namen bzw. URLs korrigieren'))
    $g = Get-ExDiagGroup -Rows $iisRows -Property 'Thumbprint'
    $st = 'Ausgeschlossen'; $b = ''
    if ($g.Count -gt 1) { $st = 'Verdacht'; $b = Format-ExDiagGroup $g }
    $f.Add((New-ExDiagFinding 'F08' 'Zertifikate' 'Gleiches IIS-Zertifikat auf allen Servern' $st $b $tsCert 'manuell: Zertifikat exportieren/importieren, Enable-ExchangeCertificate -Services IIS'))

    # auth certificate
    $st = 'Ungeprüft'; $b = 'Get-AuthConfig nicht lesbar'
    $thumb = $inv.Auth.CurrentAuthThumbprint
    if ($thumb) {
        $missing = New-Object System.Collections.Generic.List[string]
        $minDays = $null
        foreach ($s in $inv.Servers) {
            $k = $s.Server.ToLower() + '|' + $thumb
            if (-not $certCovered.ContainsKey($s.Server.ToLower())) { continue }
            if (-not $certKey.ContainsKey($k)) { $missing.Add($s.Server); continue }
            $minDays = $certKey[$k].DaysLeft
        }
        $st = 'Ausgeschlossen'; $b = 'Thumbprint {0}, Restlaufzeit {1} Tage' -f $thumb, $minDays
        if ($null -ne $minDays -and $minDays -lt $CertWarnDays) { $st = 'Verdacht' }
        if ($null -ne $minDays -and $minDays -lt 0) { $st = 'Bestätigt' }
        if ($missing.Count -gt 0) { $st = 'Bestätigt'; $b = $b + '; fehlt auf: ' + ($missing -join ', ') }
    }
    $f.Add((New-ExDiagFinding 'F09' 'Zertifikate' 'OAuth-Zertifikat (Auth Certificate) gültig und auf allen Servern vorhanden' $st $b 'Get-AuthConfig | fl *Thumbprint*; Get-ExchangeCertificate -Thumbprint <T> -Server <Server>' 'manuell: MonitorExchangeAuthCertificate.ps1 (CSS-Exchange) bzw. Set-AuthConfig -NewCertificateThumbprint' 'Application: MSExchange OAuth 1008, 2004; HealthChecker'))

    # federation certificate
    $st = 'Info'; $b = 'kein Federation Trust'
    $fedRows = @($inv.Auth.Federation)
    if ($fedRows.Count -gt 0) {
        $st = 'Ausgeschlossen'
        $parts = New-Object System.Collections.Generic.List[string]
        foreach ($c in $fedRows) {
            $missing = New-Object System.Collections.Generic.List[string]
            if ($c.Slot -ne 'TokenIssuerCertificate') {
                foreach ($s in $inv.Servers) {
                    if (-not $certCovered.ContainsKey($s.Server.ToLower())) { continue }
                    if (-not $certKey.ContainsKey(($s.Server.ToLower() + '|' + $c.Thumbprint))) { $missing.Add($s.Server) }
                }
            }
            $line = '{0}: {1}, noch {2} Tage' -f $c.Slot, $c.Thumbprint, $c.DaysLeft
            if ($missing.Count -gt 0) { $line = $line + ', fehlt auf: ' + ($missing -join ',') }
            $parts.Add($line)
            if ($c.Slot -ne 'OrgCertificate') { continue }
            if ($null -ne $c.DaysLeft -and $c.DaysLeft -lt $CertWarnDays) { $st = 'Verdacht' }
            if ($null -ne $c.DaysLeft -and $c.DaysLeft -lt 0) { $st = 'Bestätigt' }
            if ($missing.Count -gt 0) { $st = 'Bestätigt' }
        }
        $b = $parts -join ' ## '
    }
    $f.Add((New-ExDiagFinding 'F10' 'Zertifikate' 'Federation-Zertifikat gültig und auf allen Servern vorhanden' $st $b 'Get-FederationTrust | fl Org*Certificate,TokenIssuerUri; Test-FederationTrust; Get-FederatedOrganizationIdentifier' 'manuell: Set-FederationTrust -Thumbprint <neu>, danach -PublishFederationCertificate' 'Application: MSExchange Certificate Deployment 2006/2007'))

    # --- OAB ---
    $serverSet = @{}
    foreach ($s in $inv.Servers) { $serverSet[$s.Server.ToLower()] = $true }
    $gwd = New-Object System.Collections.Generic.List[string]
    $defaults = 0
    foreach ($o in $inv.Oab.Oabs) {
        if ($o.IsDefault) { $defaults++ }
        if ($o.GlobalWebDistributionEnabled) { continue }
        $listed = @{}
        foreach ($x in $o.VDirServers.Split(',')) { if ($x) { $listed[$x] = $true } }
        $notListed = New-Object System.Collections.Generic.List[string]
        foreach ($k in $serverSet.Keys) { if (-not $listed.ContainsKey($k)) { $notListed.Add($k) } }
        $gwd.Add(('{0}: feste VDir-Liste, nicht enthalten: [{1}]' -f $o.Name, ($notListed -join ',')))
    }
    $st = 'Ausgeschlossen'; if ($gwd.Count -gt 0) { $st = 'Bestätigt' }
    $f.Add((New-ExDiagFinding 'F11' 'OAB' 'GlobalWebDistributionEnabled an allen OABs' $st ($gwd -join ' ## ') 'Get-OfflineAddressBook | fl Name,IsDefault,GlobalWebDistributionEnabled,VirtualDirectories' 'Set-OabDiagWebDistribution -Identity <OAB> (OabDiag)' 'Outlook: E-Mail-AutoKonfiguration testen; HttpProxy\Oab'))
    $st = 'Ausgeschlossen'; if ($defaults -ne 1) { $st = 'Bestätigt' }
    $f.Add((New-ExDiagFinding 'F12' 'OAB' 'Genau ein Standard-OAB' $st ('Standard-OABs: {0} ({1})' -f $defaults, $inv.Oab.DefaultOab) 'Get-OfflineAddressBook | ft Name,IsDefault' 'manuell: Set-OfflineAddressBook <OAB> -IsDefault $true'))

    $dbRows = New-Object System.Collections.Generic.List[object]
    foreach ($d in $inv.Oab.Databases) { if (-not $d.Recovery) { $dbRows.Add($d) } }
    $g = @{}
    foreach ($d in $dbRows) {
        $k = 'OAB={0} ({1})' -f $d.EffectiveOab, $d.Source
        if (-not $g.ContainsKey($k)) { $g[$k] = New-Object System.Collections.Generic.List[string] }
        $g[$k].Add(('{0}@{1}/{2}' -f $d.Database, $d.Server, $d.Generation))
    }
    $oabNames = @{}
    foreach ($d in $dbRows) { $oabNames[([string]$d.EffectiveOab).TrimStart('\').ToLower()] = $true }
    $st = 'Ausgeschlossen'; $b13 = Format-ExDiagGroup $g
    if ($g.Count -gt 1) { $st = 'Verdacht' }
    # same OAB everywhere, only partly assigned explicitly: no difference for clients
    if ($g.Count -gt 1 -and $oabNames.Count -eq 1) { $st = 'Info'; $b13 = 'überall dasselbe OAB, teils ausdrücklich an der Datenbank zugewiesen: ' + $b13 }
    $f.Add((New-ExDiagFinding 'F13' 'OAB' 'OAB-Zuweisung auf Datenbankebene einheitlich' $st $b13 'Get-MailboxDatabase | ft Name,Server,OfflineAddressBook; Get-AddressBookPolicy | ft Name,OfflineAddressBook' 'Set-ExDiagDatabaseOab -Database <DB> -OfflineAddressBook <OAB>'))

    # --- arbitration mailboxes ---
    $maxRank = 0
    foreach ($s in $inv.Servers) { if ($s.Rank -gt $maxRank) { $maxRank = $s.Rank } }
    $old = New-Object System.Collections.Generic.List[string]
    $oabGen = New-Object System.Collections.Generic.List[string]
    foreach ($m in $inv.Oab.Arbitration) {
        if ($m.OabGen) { $oabGen.Add(('{0}@{1}/{2}' -f $m.Name, $m.Server, $m.Generation)) }
        if ($m.Rank -gt 0 -and $m.Rank -lt $maxRank) { $old.Add(('{0}@{1}/{2}' -f $m.Name, $m.Server, $m.Generation)) }
    }
    $st = 'Ausgeschlossen'; if ($old.Count -gt 0) { $st = 'Verdacht' }
    $f.Add((New-ExDiagFinding 'F14' 'Arbitration' 'Arbitration-Mailboxes auf der neuesten Server-Version' $st ($old -join ', ') 'Get-Mailbox -Arbitration | ft Name,ServerName,Database,PersistedCapabilities' 'manuell: New-MoveRequest -TargetDatabase <SE-DB> (vor Abbau der Altserver)' 'Get-MoveRequestStatistics'))
    $st = 'Ausgeschlossen'; if ($oabGen.Count -ne 1) { $st = 'Bestätigt' }
    $f.Add((New-ExDiagFinding 'F15' 'Arbitration' 'Genau eine Mailbox mit OABGen' $st ($oabGen -join ', ') 'Get-Mailbox -Arbitration | ? {$_.PersistedCapabilities -like "*OABGen*"}' 'manuell: Set-Mailbox -Arbitration <Mailbox> -OABGen $true/$false' 'Application 17001/17002/17004 -> Invoke-OabDiagnostics'))

    # --- NTLM / LSA ---
    $st = 'Ungeprüft'; $b = 'Server nicht abgefragt'
    if (@($inv.Security).Count -gt 0) {
        $g = Get-ExDiagGroup -Rows $inv.Security -Property 'LmCompatibilityLevel', 'RestrictReceivingNTLMTraffic', 'RestrictSendingNTLMTraffic', 'NtlmMinServerSec', 'NtlmMinClientSec'
        $st = 'Ausgeschlossen'; $b = Format-ExDiagGroup $g
        if ($g.Count -gt 1) { $st = 'Verdacht' }
    }
    $f.Add((New-ExDiagFinding 'F16' 'Authentifizierung' 'NTLM-/LSA-Einstellungen auf allen Servern gleich' $st $b 'Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa, ...\Lsa\MSV1_0 (je Server); gpresult /h; Invoke-RC4Audit.ps1 -Mode Readiness (github.com/jahube/RC4-KerberosAudit)' 'manuell per GPO' 'Microsoft-Windows-NTLM/Operational 4001-4004, 8001-8004'))

    # --- SPN / ASA ---
    $withSpn = New-Object System.Collections.Generic.List[string]
    $dup = New-Object System.Collections.Generic.List[string]
    foreach ($s in $inv.Spn) {
        if ($s.OwnerCount -ge 1) { $withSpn.Add(('{0} -> {1}' -f $s.Spn, $s.Owner)) }
        if ($s.OwnerCount -gt 1) { $dup.Add($s.Spn) }
    }
    $noAsa = New-Object System.Collections.Generic.List[string]
    foreach ($a in $inv.Asa) { if (-not $a.HasCredential) { $noAsa.Add($a.Server) } }
    $st = 'Info'; $b = 'kein HTTP-SPN für die Namespaces: Clients verwenden NTLM'
    if ($withSpn.Count -gt 0) { $st = 'Ausgeschlossen'; $b = ($withSpn -join '; ') }
    if ($withSpn.Count -gt 0 -and $noAsa.Count -gt 0) { $st = 'Bestätigt'; $b = $b + ' ## ASA fehlt auf: ' + ($noAsa -join ', ') }
    if ($dup.Count -gt 0) { $st = 'Bestätigt'; $b = $b + ' ## doppelte SPNs: ' + ($dup -join ', ') }
    $f.Add((New-ExDiagFinding 'F17' 'Kerberos' 'SPN und ASA-Anmeldedaten passen zusammen' $st $b 'setspn -Q HTTP/<Host>; Get-ClientAccessService -IncludeAlternateServiceAccountCredentialStatus | fl Name,Alternate*' 'manuell: RollAlternateServiceAccountPassword.ps1 -ToSpecificServer <Server> -CopyFrom <Server>' 'System: Kerberos 4 (KRB_AP_ERR_MODIFIED); klist'))

    $order = @{ 'Bestätigt' = 0; 'Verdacht' = 1; 'Ungeprüft' = 2; 'Info' = 3; 'Ausgeschlossen' = 4 }
    $sorted = New-Object System.Collections.Generic.List[object]
    # --- F18 MAPI/HTTP against Outlook Anywhere, per server ---
    $mapiBy = @{}; $oaBy = @{}
    foreach ($r in $inv.Endpoints) {
        if ($r.Protocol -eq 'MAPI') { $mapiBy[$r.Server.ToLower()] = $r }
        if ($r.Protocol -eq 'OutlookAnywhere') { $oaBy[$r.Server.ToLower()] = $r }
    }
    $div = New-Object System.Collections.Generic.List[string]
    # IIS methods of MAPI and OA differ in the delivery state (OA carries Basic). Shown, not rated; what is
    # rated is the method OA hands to the client and the host names.
    $iisNote = New-Object System.Collections.Generic.List[string]
    $missing = New-Object System.Collections.Generic.List[string]
    foreach ($s in $inv.Servers) {
        $k = $s.Server.ToLower()
        if (-not $mapiBy.ContainsKey($k) -or -not $oaBy.ContainsKey($k)) { $missing.Add($s.Server); continue }
        $m = $mapiBy[$k]; $o = $oaBy[$k]
        $parts = New-Object System.Collections.Generic.List[string]
        if ($m.InternalHost -ne $o.InternalHost) { $parts.Add(('Host intern MAPI={0} OA={1}' -f $m.InternalHost, $o.InternalHost)) }
        if ($m.ExternalHost -ne $o.ExternalHost) { $parts.Add(('Host extern MAPI={0} OA={1}' -f $m.ExternalHost, $o.ExternalHost)) }
        # compare the Windows methods only; OAuth exists on MAPI alone
        $sets = @{}
        foreach ($pair in @(@('MAPI', $m.IISAuth), @('OA', $o.IISAuth))) {
            $have = New-Object System.Collections.Generic.List[string]
            foreach ($a in ([string]$pair[1]).ToLower().Split(',')) { if ($a -eq 'basic' -or $a -eq 'ntlm' -or $a -eq 'negotiate') { $have.Add($a) } }
            $have.Sort()
            $sets[$pair[0]] = ($have -join ',')
        }
        if ($sets['MAPI'] -ne $sets['OA']) { $iisNote.Add(('{0}: IIS-Auth MAPI={1} OA={2}' -f $s.Server, $sets['MAPI'], $sets['OA'])) }
        foreach ($side in @(@('intern', $o.InternalAuth), @('extern', $o.ExternalAuth))) {
            $clientAuth = ([string]$side[1]).ToLower()
            if ($clientAuth -and (',' + $sets['MAPI'] + ',') -notmatch (',' + [regex]::Escape($clientAuth) + ',')) {
                $parts.Add(('OA-Client-Auth {0}={1}, an MAPI nicht aktiv' -f $side[0], $side[1]))
            }
        }
        if ($parts.Count -gt 0) { $div.Add(('{0}: {1}' -f $s.Server, ($parts -join '; '))) }
    }
    # A difference is a hint, not a proven fault: never more than Verdacht. Missing entries stay visible next to it.
    $st = 'Ausgeschlossen'
    $all = New-Object System.Collections.Generic.List[string]
    foreach ($x in $div) { $all.Add($x) }
    if ($iisNote.Count -gt 0) { $st = 'Info'; $all.Add('IIS-Methoden verschieden, ohne Bewertung: ' + ($iisNote -join '; ')) }
    if ($missing.Count -gt 0) { $st = 'Ungeprüft'; $all.Add('nicht verglichen (MAPI- oder OA-Eintrag fehlt): ' + ($missing -join ', ')) }
    if ($div.Count -gt 0) { $st = 'Verdacht' }
    $b = $all -join ' ## '
    $f.Add((New-ExDiagFinding 'F18' 'Endpunkte' 'MAPI/HTTP und Outlook Anywhere je Server gleich (Hostnamen, Authentifizierung)' $st $b 'Get-MapiVirtualDirectory | fl Server,*Url,IISAuthenticationMethods; Get-OutlookAnywhere | fl Server,*Hostname,*AuthenticationMethod*; Get-OrganizationConfig | fl MapiHttpEnabled' 'manuell: Set-MapiVirtualDirectory bzw. Set-OutlookAnywhere angleichen' 'Outlook-Verbindungsstatus (Protokoll, Authn); IIS-Log /mapi/ und /rpc/'))

    # --- F19 every other Exchange certificate (those with IIS/SMTP are in F06) ---
    # Certificates that are referenced as active: current/next OAuth certificate and the organization
    # certificate (current/next) of the federation trust. A previous certificate left behind after a
    # rotation carries the same subject, so the subject alone does not show use.
    $activeRef = @{}
    foreach ($a in @($inv.Auth.AuthCert)) {
        foreach ($t in $a.Current, $a.Next) { if ($t) { $activeRef[[string]$t] = 'OAuth' } }
    }
    foreach ($fc in @($inv.Auth.Federation)) {
        if (($fc.Slot -eq 'OrgCertificate' -or $fc.Slot -eq 'OrgNextCertificate') -and $fc.Thumbprint) { $activeRef[[string]$fc.Thumbprint] = 'Federation' }
    }
    $lines = New-Object System.Collections.Generic.List[string]
    $hard = $false
    foreach ($c in $inv.Certificates) {
        if ($c.HasIis -or $c.HasSmtp) { continue }
        $soon = ($null -ne $c.DaysLeft -and $c.DaysLeft -lt $CertWarnDays)
        if (-not $c.Expired -and -not $soon) { continue }
        $state = 'noch {0} Tage' -f $c.DaysLeft
        if ($c.Expired) { $state = 'abgelaufen am {0:dd.MM.yyyy}' -f $c.NotAfter }
        # in use: referenced as active or a service assigned
        $inUse = ($activeRef.ContainsKey($c.Thumbprint) -or ($c.Services -and $c.Services -ne 'None'))
        $use = 'nicht in Gebrauch'
        if ($inUse) { $use = 'in Gebrauch' }
        $lines.Add(('{0}: {1} {2} ({3}), {4}, {5}' -f $c.Server, $c.Kind, $c.Thumbprint, $c.Services, $state, $use))
        if ($c.Expired -and $inUse) { $hard = $true }
    }
    $st = 'Ausgeschlossen'; if ($lines.Count -gt 0) { $st = 'Verdacht' }; if ($hard) { $st = 'Bestätigt' }
    $f.Add((New-ExDiagFinding 'F19' 'Zertifikate' ('Übrige Exchange-Zertifikate gültig (OAuth, Federation, Exchange-Standard, WMSvc, IMAP/POP/UM, ohne Dienst), Schwelle {0} Tage' -f $CertWarnDays) $st ($lines -join ' ## ') 'Get-ExchangeCertificate -Server <Server> | ft Thumbprint,Subject,Services,NotAfter,IsSelfSigned,RootCAType' 'manuell: erneuern (New-ExchangeCertificate / MonitorExchangeAuthCertificate.ps1 / Set-FederationTrust) oder abgelaufene Zertifikate ohne Dienst entfernen' 'Application: MSExchange Certificate 12017/12018; HealthChecker'))

    # --- F20 IMAP/POP: X509CertificateName against the certificates of the server ---
    $st = 'Ungeprüft'; $b = 'keine IMAP/POP-Einstellungen gelesen'
    $proto = @()
    if ($inv.ContainsKey('ClientProtocols')) { $proto = @($inv.ClientProtocols) }
    if ($proto.Count -gt 0) {
        $bad    = New-Object System.Collections.Generic.List[string]
        $soft   = New-Object System.Collections.Generic.List[string]
        $unsure = New-Object System.Collections.Generic.List[string]
        $info   = New-Object System.Collections.Generic.List[string]
        $fqdnBy = @{}
        foreach ($s in $inv.Servers) { $fqdnBy[$s.Server.ToLower()] = ([string]$s.Fqdn).ToLower() }
        # client namespace of each server: host name -> protocols whose https URL uses it
        $nsBy = @{}
        foreach ($ep in $inv.Endpoints) {
            if ($ep.Protocol -eq 'SCP') { continue }
            foreach ($u in $ep.InternalUrl, $ep.ExternalUrl) {
                $text = [string]$u
                if (-not $text) { continue }
                if ($text -match '://' -and $text -notmatch '^https://') { continue }
                $h = Get-ExDiagHost $text
                if (-not $h) { continue }
                $key = $ep.Server.ToLower() + '|' + $h
                if (-not $nsBy.ContainsKey($key)) { $nsBy[$key] = New-Object System.Collections.Generic.List[string] }
                if (-not $nsBy[$key].Contains($ep.Protocol)) { $nsBy[$key].Add($ep.Protocol) }
            }
        }
        foreach ($r in $proto) {
            $name  = $r.X509CertificateName.ToLower()
            $label = '{0}/{1}: Name={2}, {3}' -f $r.Server, $r.Protocol, $r.X509CertificateName, $r.CertState
            if ($r.CertCandidates) { $label = $label + ', Kandidaten: ' + $r.CertCandidates }

            # no evidence: certificates of the server not read
            if ($r.CertState -match 'nicht gelesen') { $unsure.Add($label); continue }

            # The name is the client namespace of this server (the endpoints use it): it needs a valid
            # certificate of a public CA. Without one this is the critical case.
            $nsKey = $r.Server.ToLower() + '|' + $name
            if ($nsBy.ContainsKey($nsKey) -and $r.CertPublicCount -eq 0 -and $r.CertUnclearCount -eq 0) {
                $bad.Add(('kritisch: kein gültiges öffentliches Zertifikat auf der Hauptdomain der Endpunkte {0} ({1}) - {2}' -f $r.X509CertificateName, ($nsBy[$nsKey] -join ', '), $label))
                continue
            }
            if ($r.CertState -match 'kein Zertifikat|kein gültiges|, abgelaufen$|leer') { $bad.Add($label); continue }
            # leftover of a renewal: shown, the valid certificate is checked below
            if ($r.CertState -match 'neues gleichnamiges aktiviert') { $info.Add($label + ' - abgelaufenes Zertifikat entfernen') }
            if ($r.CertState -match 'mehrere gültige') { $info.Add($label); continue }

            # delivery state: server name with the Exchange default certificate. It only explains the
            # self-signed certificate; every other check still applies.
            $isDefault = ($name -eq $r.Server.ToLower() -or $name -eq $fqdnBy[$r.Server.ToLower()]) -and $r.CertSource -eq 'Exchange-Standard selbstsigniert'
            $reasons = New-Object System.Collections.Generic.List[string]
            if ($r.CertState -match 'Dienst nicht zugewiesen') { $reasons.Add('Dienst nicht zugewiesen') }
            if ($nsBy.ContainsKey($nsKey) -and $r.CertPublicCount -eq 0) { $reasons.Add('Hauptdomain der Endpunkte, Quelle des Zertifikats nicht eindeutig öffentlich') }
            if ($r.CertSource -match 'selbstsigniert' -and -not $isDefault) { $reasons.Add('selbstsigniert') }
            if ($null -ne $r.CertDaysLeft -and $r.CertDaysLeft -lt $CertWarnDays) { $reasons.Add(('läuft ab in {0} Tagen' -f $r.CertDaysLeft)) }
            # every name clients connect to must be covered by the certificate the service uses
            $uncovered = New-Object System.Collections.Generic.List[string]
            foreach ($h in $r.ConnectionHosts.Split(',')) {
                # only with exactly one resolved certificate there is something to compare against
                if (-not $h -or -not $r.CertThumbprint) { continue }
                if (-not (Test-ExDiagHostCovered -HostName $h -Domain $r.CertDomains.Split(','))) { $uncovered.Add($h) }
            }
            if ($uncovered.Count -gt 0) { $reasons.Add(('Verbindungsname nicht im Zertifikat: {0}' -f ($uncovered -join ', '))) }

            if ($reasons.Count -gt 0) { $soft.Add($label + ' [' + ($reasons -join ', ') + ']'); continue }
            if ($isDefault) { $info.Add($label + ' (Auslieferungszustand)') }
        }
        # all groups stay visible; the most severe one sets the status
        $all = New-Object System.Collections.Generic.List[string]
        foreach ($x in $bad)    { $all.Add($x) }
        foreach ($x in $soft)   { $all.Add($x) }
        foreach ($x in $unsure) { $all.Add('nicht geprüft: ' + $x) }
        foreach ($x in $info)   { $all.Add('Info: ' + $x) }
        $st = 'Ausgeschlossen'
        if ($info.Count -gt 0)   { $st = 'Info' }
        if ($unsure.Count -gt 0) { $st = 'Ungeprüft' }
        if ($soft.Count -gt 0)   { $st = 'Verdacht' }
        if ($bad.Count -gt 0)    { $st = 'Bestätigt' }
        $b = $all -join ' ## '
    }
    $f.Add((New-ExDiagFinding 'F20' 'Zertifikate' 'IMAP/POP: X509CertificateName zeigt auf ein gültiges Zertifikat mit zugewiesenem Dienst; Quelle des Zertifikats' $st $b 'Get-ImapSettings -Server <Server> | fl X509CertificateName,*ConnectionSettings,LoginType; Get-PopSettings -Server <Server> | fl X509CertificateName,*ConnectionSettings; Get-ExchangeCertificate -Server <Server> | ft Thumbprint,Services,CertificateDomains,RootCAType' 'manuell: Set-ImapSettings/Set-PopSettings -X509CertificateName <Name>; Enable-ExchangeCertificate -Services IMAP,POP; Dienst neu starten' 'Application: MSExchangeIMAP4 / MSExchangePOP3 (Zertifikat nicht gefunden); Protokolllog unter Logging\Imap4, Logging\Pop3'))

    # --- F21-F23 IIS bindings as IIS has them (Get-ExchangeCertificate only shows the service assignment) ---
    $ibIncluded = ($inv.ContainsKey('IisBindingsIncluded') -and $inv.IisBindingsIncluded)
    $tsIis  = 'auf dem Server: Import-Module WebAdministration; Get-WebBinding | ft protocol,bindingInformation,sslFlags,certificateHash,certificateStoreName; netsh http show sslcert'
    $fixIis = 'manuell: Front End: Enable-ExchangeCertificate -Thumbprint <T> -Services IIS; Back End :444: Zertifikat im IIS-Manager neu binden (Standard: "Microsoft Exchange"); danach iisreset'
    $logIis = 'System: HttpEvent 15021/15300/15301, Schannel 36870/36874; HttpProxy-Logs; HealthChecker'
    $p21 = 'Front End :443 und Back End :444: https-Binding vorhanden, Zertifikat im Speicher, gültig, mit privatem Schlüssel'
    $p22 = 'Front-End-Binding: gebundenes Zertifikat deckt die Endpunkt-Hostnamen; Quelle; Abgleich mit der IIS-Zuweisung'
    $p23 = 'Zusätzliche Sites, Hostheader-/SNI-Bindings; Binding-Aufbau und Front-End-Zertifikat auf allen Servern gleich'
    if (-not $ibIncluded) {
        $f.Add((New-ExDiagFinding 'F21' 'IIS-Bindings' $p21 'Ungeprüft' 'nur mit -IncludeIisMetabase' $tsIis $fixIis $logIis))
        $f.Add((New-ExDiagFinding 'F22' 'IIS-Bindings' $p22 'Ungeprüft' 'nur mit -IncludeIisMetabase' $tsIis $fixIis $logIis))
        $f.Add((New-ExDiagFinding 'F23' 'IIS-Bindings' $p23 'Ungeprüft' 'nur mit -IncludeIisMetabase' $tsIis 'manuell: Bindings angleichen' $logIis))
    }
    else {
        $ibReached = @{}
        foreach ($n in @($inv.IisBindingServers)) { $ibReached[([string]$n).ToLower()] = $true }
        $ibMissing = New-Object System.Collections.Generic.List[string]
        foreach ($s in $inv.Servers) { if (-not $ibReached.ContainsKey($s.Server.ToLower())) { $ibMissing.Add($s.Server) } }
        $ibBy = @{}
        foreach ($r in @($inv.IisBindings)) {
            $k = $r.Server.ToLower()
            if (-not $ibBy.ContainsKey($k)) { $ibBy[$k] = New-Object System.Collections.Generic.List[object] }
            $ibBy[$k].Add($r)
        }
        $sites = @((Get-ExDiagConfig).IisSites)
        $corePort = @{}; $feSites = @{}
        foreach ($d in $sites) {
            $corePort[[string]$d.Site] = [int]$d.Port
            if ([string]$d.Role -eq 'FrontEnd') { $feSites[[string]$d.Site] = $true }
        }

        # https endpoints per server as host|port. http URLs need no certificate; a bare host name
        # (Outlook Anywhere) means port 443.
        $httpsByServer = @{}
        foreach ($r in $inv.Endpoints) {
            if ($r.Protocol -eq 'SCP') { continue }
            foreach ($u in $r.InternalUrl, $r.ExternalUrl) {
                $text = [string]$u
                if (-not $text) { continue }
                $hostName = Get-ExDiagHost $text
                $port = 443
                if ($text -match '://') {
                    $uri = $null
                    try { $uri = [uri]$text } catch { $uri = $null }
                    if ($null -eq $uri -or $uri.Scheme -ne 'https') { continue }
                    $port = [int]$uri.Port
                }
                if (-not $hostName) { continue }
                if (-not $httpsByServer.ContainsKey($r.Server)) { $httpsByServer[$r.Server] = @{} }
                $httpsByServer[$r.Server][('{0}|{1}' -f $hostName, $port)] = $true
            }
        }

        $b21 = New-Object System.Collections.Generic.List[string]; $s21 = New-Object System.Collections.Generic.List[string]; $u21 = New-Object System.Collections.Generic.List[string]
        $b22 = New-Object System.Collections.Generic.List[string]; $s22 = New-Object System.Collections.Generic.List[string]; $u22 = New-Object System.Collections.Generic.List[string]
        $i22 = New-Object System.Collections.Generic.List[string]
        $s23 = New-Object System.Collections.Generic.List[string]; $i23 = New-Object System.Collections.Generic.List[string]
        $feThumbRows = New-Object System.Collections.Generic.List[object]
        $layoutRows  = New-Object System.Collections.Generic.List[object]

        foreach ($s in $inv.Servers) {
            $key = $s.Server.ToLower()
            if (-not $ibReached.ContainsKey($key)) { continue }
            $rows = @()
            if ($ibBy.ContainsKey($key)) { $rows = $ibBy[$key].ToArray() }

            # F21: the bindings every Exchange server needs
            foreach ($d in $sites) {
                $label = '{0}/{1}:{2}' -f $s.Server, $d.Site, $d.Port
                $hit = New-Object System.Collections.Generic.List[object]
                foreach ($r in $rows) { if ($r.Protocol -eq 'https' -and $r.Site -eq [string]$d.Site -and $r.Port -eq [int]$d.Port) { $hit.Add($r) } }
                if ($hit.Count -eq 0) { $b21.Add($label + ': kein https-Binding'); continue }
                foreach ($r in $hit) {
                    $bl = '{0} [{1}]' -f $label, $r.Binding
                    if ($r.Ccs) { $u21.Add($bl + ': Central Certificate Store, Zertifikat nicht gelesen'); continue }
                    if (-not $r.Thumbprint) { $b21.Add($bl + ': kein Zertifikat gebunden'); continue }
                    if (-not $r.CertFound) { $b21.Add(('{0}: Zertifikat {1} nicht im Speicher {2}' -f $bl, $r.Thumbprint, $r.Store)); continue }
                    if ($r.Expired) { $b21.Add(('{0}: Zertifikat {1} abgelaufen am {2:dd.MM.yyyy}' -f $bl, $r.Thumbprint, $r.NotAfter)); continue }
                    if (-not $r.HasPrivateKey) { $b21.Add(('{0}: Zertifikat {1} ohne privaten Schlüssel' -f $bl, $r.Thumbprint)); continue }
                    if ($null -ne $r.DaysLeft -and $r.DaysLeft -lt $CertWarnDays) { $s21.Add(('{0}: Zertifikat {1} noch {2} Tage' -f $bl, $r.Thumbprint, $r.DaysLeft)) }
                }
            }

            # F22: front end bindings against the endpoint host names of this server
            $fe = New-Object System.Collections.Generic.List[object]
            foreach ($r in $rows) { if ($r.Protocol -eq 'https' -and $feSites.ContainsKey($r.Site)) { $fe.Add($r) } }
            foreach ($r in $fe) {
                if (-not $r.HostHeader -and -not $r.Ccs -and $corePort[$r.Site] -eq $r.Port) {
                    $feThumbRows.Add([pscustomobject]@{ Server = $s.Server; Thumbprint = $r.Thumbprint })
                }
                if (-not $r.CertFound) { continue }    # reported by F21
                $i22.Add(('{0} [{1}]: {2} ({3}, {4}), noch {5} Tage' -f $s.Server, $r.Binding, $r.Thumbprint, $r.Kind, $r.Source, $r.DaysLeft))
                $domains = @($r.Domains.Split(',') | Where-Object { $_ })
                if ($r.HostHeader -and -not (Test-ExDiagHostCovered -HostName $r.HostHeader -Domain $domains)) {
                    $b22.Add(('{0} [{1}]: Hostheader {2} nicht im Zertifikat {3}' -f $s.Server, $r.Binding, $r.HostHeader, $r.Thumbprint))
                }
                if ($null -ne $r.IisEnabled -and -not $r.IisEnabled) {
                    $s22.Add(('{0} [{1}]: gebundenes Zertifikat {2} ist laut Get-ExchangeCertificate nicht für IIS aktiviert' -f $s.Server, $r.Binding, $r.Thumbprint))
                }
            }
            if ($fe.Count -gt 0 -and $httpsByServer.ContainsKey($s.Server)) {
                foreach ($hp in $httpsByServer[$s.Server].Keys) {
                    $h = $hp.Split('|')[0]; $port = [int]$hp.Split('|')[1]
                    $hl = '{0}: {1}:{2}' -f $s.Server, $h, $port
                    # Only bindings on the port of the URL count. IIS picks the binding with this host header,
                    # otherwise the binding without host header.
                    $cand = New-Object System.Collections.Generic.List[object]
                    foreach ($r in $fe) { if ($r.Port -eq $port -and $r.HostHeader -eq $h) { $cand.Add($r) } }
                    if ($cand.Count -eq 0) { foreach ($r in $fe) { if ($r.Port -eq $port -and -not $r.HostHeader) { $cand.Add($r) } } }
                    if ($cand.Count -eq 0) { $b22.Add($hl + ' - kein https-Binding für diesen Hostnamen und Port'); continue }
                    $covered = $false; $ccs = $false
                    foreach ($r in $cand) {
                        if ($r.Ccs) { $ccs = $true; continue }
                        if (-not $r.CertFound) { continue }
                        $domains = @($r.Domains.Split(',') | Where-Object { $_ })
                        if (Test-ExDiagHostCovered -HostName $h -Domain $domains) { $covered = $true }
                    }
                    if ($covered) { continue }
                    if ($ccs) { $u22.Add($hl + ' - Binding nutzt den Central Certificate Store, Abdeckung nicht geprüft'); continue }
                    $b22.Add($hl + ' vom gebundenen Zertifikat nicht abgedeckt')
                }
            }

            # F23: everything beyond the core bindings, and the layout for the comparison across servers
            $layout = New-Object System.Collections.Generic.List[string]
            foreach ($r in $rows) {
                if ($r.Protocol -ne 'https') { continue }
                $ipKind = '*'
                if ($r.Ip -and $r.Ip -ne '*') { $ipKind = 'IP' }
                $layout.Add(('{0}|{1}:{2}:{3}|SNI={4}|CCS={5}' -f $r.Site, $ipKind, $r.Port, $r.HostHeader, $r.Sni, $r.Ccs))
                $isCore = ($corePort.ContainsKey($r.Site) -and $corePort[$r.Site] -eq $r.Port)
                $extras = New-Object System.Collections.Generic.List[string]
                if (-not $corePort.ContainsKey($r.Site)) { $extras.Add('zusätzliche Site') }
                elseif (-not $isCore) { $extras.Add('zusätzlicher Port') }
                if ($r.HostHeader) { $extras.Add('Hostheader') }
                if ($r.Sni) { $extras.Add('SNI') }
                if ($r.Ccs) { $extras.Add('Central Certificate Store') }
                if ($ipKind -eq 'IP') { $extras.Add('feste IP') }
                if ($extras.Count -eq 0) { continue }
                $line = '{0}/{1} [{2}]: {3}; Zertifikat {4} ({5})' -f $s.Server, $r.Site, $r.Binding, ($extras -join ', '), $r.Thumbprint, $r.Source
                $i23.Add($line)
                if ($isCore -or $r.Ccs) { continue }    # core bindings are rated by F21
                if (-not $r.Thumbprint) { $s23.Add($line + ' - kein Zertifikat gebunden') }
                elseif (-not $r.CertFound) { $s23.Add($line + ' - Zertifikat nicht im Speicher') }
                elseif ($r.Expired) { $s23.Add($line + ' - Zertifikat abgelaufen') }
            }
            $layout.Sort()
            $layoutRows.Add([pscustomobject]@{ Server = $s.Server; Bindings = ($layout -join ' + ') })
        }

        $g = Get-ExDiagGroup -Rows $layoutRows -Property 'Bindings'
        if ($g.Count -gt 1) { $s23.Add('Binding-Aufbau unterschiedlich: ' + (Format-ExDiagGroup $g)) }
        $g = Get-ExDiagGroup -Rows $feThumbRows -Property 'Thumbprint'
        if ($g.Count -gt 1) { $s23.Add('Front-End-Zertifikat (Binding ohne Hostheader) unterschiedlich: ' + (Format-ExDiagGroup $g)) }

        $st = 'Ausgeschlossen'
        if ($u21.Count -gt 0) { $st = 'Ungeprüft' }; if ($s21.Count -gt 0) { $st = 'Verdacht' }; if ($b21.Count -gt 0) { $st = 'Bestätigt' }
        $f.Add((New-ExDiagFinding 'F21' 'IIS-Bindings' $p21 $st ((@($b21) + @($s21) + @($u21)) -join ' ## ') $tsIis $fixIis $logIis))

        $st = 'Ausgeschlossen'
        if ($u22.Count -gt 0) { $st = 'Ungeprüft' }; if ($s22.Count -gt 0) { $st = 'Verdacht' }; if ($b22.Count -gt 0) { $st = 'Bestätigt' }
        $f.Add((New-ExDiagFinding 'F22' 'IIS-Bindings' $p22 $st ((@($b22) + @($s22) + @($u22) + @($i22)) -join ' ## ') ($tsIis + '; ' + $tsCert) 'manuell: Zertifikat mit passenden Namen binden (Enable-ExchangeCertificate -Services IIS) bzw. URLs korrigieren' $logIis))

        $st = 'Ausgeschlossen'
        if ($i23.Count -gt 0) { $st = 'Info' }; if ($s23.Count -gt 0) { $st = 'Verdacht' }
        $f.Add((New-ExDiagFinding 'F23' 'IIS-Bindings' $p23 $st ((@($s23) + @($i23)) -join ' ## ') $tsIis 'manuell: Bindings auf allen Servern angleichen; zusätzliche Sites dokumentieren' $logIis))

        # Servers whose IIS was not read: named in the finding, and a clean result becomes Ungeprüft.
        if ($ibMissing.Count -gt 0) {
            $note = 'IIS-Bindings nicht gelesen für: ' + ($ibMissing -join ', ')
            foreach ($x in $f) {
                if ($x.Id -ne 'F21' -and $x.Id -ne 'F22' -and $x.Id -ne 'F23') { continue }
                $parts = New-Object System.Collections.Generic.List[string]
                if ($x.Befund) { $parts.Add($x.Befund) }
                $parts.Add($note)
                $x.Befund = $parts -join ' ## '
                if ($x.Status -eq 'Ausgeschlossen' -or $x.Status -eq 'Info') { $x.Status = 'Ungeprüft' }
            }
        }
    }

    # Certificate findings with servers whose certificates were not read: say so in the finding itself,
    # and a clean result becomes Ungeprüft.
    if ($certUncovered.Count -gt 0) {
        $certFindings = @{ F06 = 1; F07 = 1; F08 = 1; F09 = 1; F10 = 1; F19 = 1; F20 = 1 }
        $note = 'Zertifikate nicht gelesen für: ' + ($certUncovered -join ', ')
        foreach ($x in $f) {
            if (-not $certFindings.ContainsKey($x.Id)) { continue }
            $parts = New-Object System.Collections.Generic.List[string]
            if ($x.Befund) { $parts.Add($x.Befund) }
            $parts.Add($note)
            $x.Befund = $parts -join ' ## '
            if ($x.Status -eq 'Ausgeschlossen' -or $x.Status -eq 'Info') { $x.Status = 'Ungeprüft' }
        }
    }

    $texts = (Get-ExDiagConfig).Texts
    foreach ($x in $f) { Set-ExDiagTextOverride -Row $x -Texts $texts }
    foreach ($level in 0..4) {
        foreach ($x in $f) { if ($order[$x.Status] -eq $level) { $sorted.Add($x) } }
    }
    return $sorted.ToArray()
}

#endregion

#region ---------- HealthChecker ----------

function Invoke-ExDiagHealthChecker {
    <#
    .SYNOPSIS
        Runs the CSS-Exchange HealthChecker.ps1 against the given servers and builds its HTML report.
    .DESCRIPTION
        The script file must carry a valid Microsoft Authenticode signature, otherwise nothing is executed.
        -Download fetches the latest release from GitHub (asks for confirmation).
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory)][string]$ScriptPath,
        [Parameter(Mandatory)][string[]]$Server,
        [Parameter(Mandatory)][string]$OutputPath,
        [switch]$Download
    )
    if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }
    if (-not (Test-Path $ScriptPath) -and $Download) {
        $hcUri = (Get-ExDiagConfig).HealthCheckerUri
        if ($PSCmdlet.ShouldProcess($hcUri, ('HealthChecker.ps1 herunterladen nach {0}' -f $ScriptPath))) {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri $hcUri -OutFile $ScriptPath -UseBasicParsing
        }
    }
    if (-not (Test-Path $ScriptPath)) { throw ('HealthChecker.ps1 nicht gefunden: {0}' -f $ScriptPath) }
    $sig = Get-AuthenticodeSignature -FilePath $ScriptPath
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch [regex]::Escape((Get-ExDiagConfig).HealthCheckerSigner)) {
        throw ('Signatur von HealthChecker.ps1 nicht gültig ({0}) - Ausführung abgebrochen.' -f $sig.Status)
    }
    if (-not $PSCmdlet.ShouldProcess(($Server -join ', '), 'HealthChecker.ps1 entsperren und ausführen (nur lesend)')) { return }
    # signature is valid: remove the download mark so the execution policy does not prompt
    Unblock-File -Path $ScriptPath -ErrorAction SilentlyContinue
    Write-ExDiagLog ('HealthChecker gegen: {0}' -f ($Server -join ', '))
    & $ScriptPath -Server $Server -OutputFilePath $OutputPath -SkipVersionCheck
    & $ScriptPath -BuildHtmlServersReport -XMLDirectoryPath $OutputPath -HtmlReportFile 'HealthChecker-Report.html' -OutputFilePath $OutputPath -SkipVersionCheck
    return @(Get-ChildItem -Path $OutputPath -File | Sort-Object LastWriteTime -Descending | Select-Object Name, Length, LastWriteTime)
}

#endregion

#region ---------- output ----------

function Export-ExDiagReport {
    <# .SYNOPSIS  Writes one HTML report and one CSV per table. #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Inventory,
        [Parameter(Mandatory)]$Finding,
        $OabMatrix = @(),
        # additional tables: @{ T = 'title'; N = 'file name part'; R = rows }
        [hashtable[]]$ExtraSection = @(),
        [Parameter(Mandatory)][string]$OutputPath
    )
    if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $sections = @(
        @{ T = 'Befunde (Konsistenz)';            N = 'Findings';      R = @($Finding) }
        @{ T = 'OAB-Eingrenzung (Event 17004)';   N = 'OabMatrix';     R = @($OabMatrix) }
        @{ T = 'Server';                          N = 'Servers';       R = @($Inventory.Servers) }
        @{ T = 'Endpunkte und Authentifizierung'; N = 'Endpoints';     R = @($Inventory.Endpoints) }
        @{ T = 'Zertifikate';                     N = 'Certificates';  R = @($Inventory.Certificates) }
        @{ T = 'IIS-Sites und Bindings';          N = 'IisBindings';   R = @($Inventory['IisBindings']) }
        @{ T = 'IMAP/POP und Zertifikat';         N = 'ClientProtocols'; R = @($Inventory['ClientProtocols']) }
        @{ T = 'OAuth-Zertifikat';                N = 'AuthCert';      R = @($Inventory.Auth.AuthCert) }
        @{ T = 'Federation';                      N = 'Federation';    R = @($Inventory.Auth.Federation) }
        @{ T = 'Auth-Server';                     N = 'AuthServers';   R = @($Inventory.Auth.AuthServers) }
        @{ T = 'Partneranwendungen';              N = 'PartnerApps';   R = @($Inventory.Auth.PartnerApps) }
        @{ T = 'Intra-Organization Connectors';   N = 'IntraOrg';      R = @($Inventory.Auth.IntraOrgConnectors) }
        @{ T = 'Organisation';                    N = 'OrgConfig';     R = @($Inventory.Auth.OrgConfig) }
        @{ T = 'Offline-Adressbücher';            N = 'Oabs';          R = @($Inventory.Oab.Oabs) }
        @{ T = 'OAB je Datenbank';                N = 'DatabaseOab';   R = @($Inventory.Oab.Databases) }
        @{ T = 'Address Book Policies';           N = 'Policies';      R = @($Inventory.Oab.Policies) }
        @{ T = 'Arbitration-Mailboxes';           N = 'Arbitration';   R = @($Inventory.Oab.Arbitration) }
        @{ T = 'SPN';                             N = 'Spn';           R = @($Inventory.Spn) }
        @{ T = 'ASA';                             N = 'Asa';           R = @($Inventory.Asa) }
        @{ T = 'NTLM/LSA je Server';              N = 'Security';      R = @($Inventory.Security) }
    )
    foreach ($x in $ExtraSection) { $sections += @{ T = $x.T; N = $x.N; R = @($x.R) } }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<!DOCTYPE html><html><head><meta charset="utf-8"><title>ExDiag</title><style>')
    [void]$sb.Append('body{font-family:Segoe UI,Arial,sans-serif;font-size:13px;margin:24px}h1{font-size:20px}h2{font-size:15px;margin-top:28px;border-bottom:2px solid #e3000f}')
    [void]$sb.Append('table{border-collapse:collapse;width:100%}th{background:#e3000f;color:#fff;text-align:left}th,td{border:1px solid #ccc;padding:3px 6px;vertical-align:top;word-break:break-word}')
    [void]$sb.Append('</style></head><body>')
    [void]$sb.Append(('<h1>Exchange-Koexistenz: Inventar und Befunde ({0:dd.MM.yyyy HH:mm})</h1>' -f (Get-Date)))
    foreach ($s in $sections) {
        [void]$sb.Append(('<h2>{0}</h2>' -f $s.T))
        if ($s.R.Count -eq 0) { [void]$sb.Append('<p>keine Daten</p>'); continue }
        [void]$sb.Append((($s.R | ConvertTo-Html -Fragment) -join "`r`n"))
        $s.R | Export-Csv -Path (Join-Path $OutputPath ('ExDiag-{0}-{1}.csv' -f $s.N, $stamp)) -Delimiter ';' -Encoding UTF8 -NoTypeInformation
    }
    if ($Inventory.Errors.Count -gt 0) {
        [void]$sb.Append('<h2>Nicht ausgeführte Abfragen</h2><ul>')
        foreach ($e in $Inventory.Errors) { [void]$sb.Append(('<li>{0}</li>' -f [System.Net.WebUtility]::HtmlEncode($e))) }
        [void]$sb.Append('</ul>')
    }
    [void]$sb.Append('</body></html>')
    $file = Join-Path $OutputPath ('ExDiag-Report-{0}.html' -f $stamp)
    Set-Content -Path $file -Value $sb.ToString() -Encoding UTF8
    Write-ExDiagLog ('Bericht: {0}' -f $file)
    return $file
}

#endregion

#region ---------- fix ----------

function Set-ExDiagDatabaseOab {
    <#
    .SYNOPSIS
        Assigns an OAB at database level. Assignment before/after is saved; prompts for confirmation.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][string]$Database,
        [Parameter(Mandatory)][string]$OfflineAddressBook,
        [string]$OutputPath = (Join-Path $env:TEMP 'ExDiag')
    )
    $bp  = Join-Path $OutputPath ('Backup\{0}_SetDatabaseOab' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
    $get = { $d = Get-MailboxDatabase -Identity $Database; @{ Database = [string]$d.Name; Server = [string]$d.Server; OfflineAddressBook = [string]$d.OfflineAddressBook } }
    $before = & $get
    Save-ExDiagSnapshot -BackupPath $bp -Action 'SetDatabaseOab' -Stage before -Data $before | Out-Null
    if (-not $PSCmdlet.ShouldProcess($Database, ("OfflineAddressBook von '{0}' auf '{1}' setzen" -f $before.OfflineAddressBook, $OfflineAddressBook))) { return }
    Set-MailboxDatabase -Identity $Database -OfflineAddressBook $OfflineAddressBook -Confirm:$false
    Save-ExDiagSnapshot -BackupPath $bp -Action 'SetDatabaseOab' -Stage after -Data (& $get) | Out-Null
}

#endregion

#region ---------- entry ----------

function Get-ExDiagHelp {
    <#
    .SYNOPSIS
        Short list of the basic commands of ExDiag, ExHealth and OabDiag. Returns rows (Bereich, Befehl, Zweck).
    .EXAMPLE
        Get-ExDiagHelp | Format-Table -AutoSize -Wrap
    #>
    [CmdletBinding()] param()
    $list = @(
        @('Gesamtlauf', 'Invoke-ExDiagnostics -OutputPath C:\Temp\ExDiag', 'Inventar, Befunde F00-F23, HTML-Bericht und CSV'),
        @('Gesamtlauf', '  ... -IncludeIisMetabase', 'zusätzlich Extended Protection, Auth-Schalter, IIS-Bindings (F03, F04, F21-F23)'),
        @('Gesamtlauf', '  ... -IncludeRuntimeHealth [-SkipMapiTest]', 'zusätzlich Laufzeitprüfungen H01-H08 (Dienste, Queues, Datenbankkopien, DAG)'),
        @('Gesamtlauf', '  ... -IncludeOabDeepDive [-Hours 48]', 'zusätzlich OAB-Eingrenzung Event 17004 (R01-R18); liest nur lokal, auf dem generierenden Server ausführen'),
        @('Gesamtlauf', '  ... -OabLocalDataPath <Ordner>', 'Dateien einlesen, die auf DCs lokal mit Export-OabDiagLocalData erzeugt wurden'),
        @('Gesamtlauf', '  ... -SelectOabDomainController', 'Ausnahme Fernabfrage: DCs in Liste auswählen, Plan bestätigen'),
        @('Gesamtlauf', '  ... -HealthCheckerXmlPath <Ordner>', 'vorhandene HealthChecker-*.xml einlesen'),
        @('Gesamtlauf', '  ... -HealthCheckerPath <HealthChecker.ps1>', 'HealthChecker ausführen und Ergebnis einlesen'),
        @('Einzeln', '$inv = Get-ExDiagInventory; Get-ExDiagFinding -Inventory $inv', 'Inventar und Befunde ohne Bericht'),
        @('Einzeln', '$rt = Get-ExHealthRuntime -Server <Server>; Get-ExHealthFinding -Runtime $rt', 'Laufzeitprüfungen für einzelne Server'),
        @('OAB', 'Invoke-OabDiagnostics -OutputPath C:\Temp\OabDiag [-LocalDataPath <Ordner>]', 'Matrix zu Event 17004 mit Troubleshooting und Fix je Zeile; auf dem generierenden Server ausführen'),
        @('OAB', 'Export-OabDiagLocalData -OutputPath C:\Temp\OabDiag [-AccountDn <DN>]', 'auf einem DC lokal ausführen: Eventlogs (XML-Filter), RestrictRemoteSam, ACL in eine Datei'),
        @('OAB', 'Test-OabDiagAuthz -Sid <SID>', 'Authz-Aufruf nachstellen; als SYSTEM ausführen (psexec -s)'),
        @('Fix', 'Enable-OabDiagInheritance, Add-OabDiagTokenGroupsAce, Add-OabDiagWaagMember', 'AD-Korrekturen; Sicherung vorher/nachher, Rückfrage, -WhatIf'),
        @('Fix', 'Set-OabDiagWebDistribution, Invoke-OabDiagRegeneration, Set-ExDiagDatabaseOab', 'OAB-Verteilung, Neugenerierung, OAB je Datenbank; -WhatIf'),
        @('Fix', 'Restore-OabDiagAcl -BackupFile <Datei>', 'ACL aus der Sicherung zurückschreiben'),
        @('Hilfe', 'Get-Command -Module ExDiag, ExHealth, OabDiag', 'alle Befehle'),
        @('Hilfe', 'Get-Help <Befehl> -Full', 'Parameter und Beispiele'),
        @('Hilfe', 'ExDiag\README.md, ExDiag\ExDiag.config.psd1', 'Doku; Schwellen, Listen und Texte')
    )
    foreach ($x in $list) { [pscustomobject]@{ Bereich = $x[0]; Befehl = $x[1]; Zweck = $x[2] } }
}

function Invoke-ExDiagnostics {
    <#
    .SYNOPSIS
        Full read-only run: session -> inventory -> findings -> optional OAB deep dive and HealthChecker -> report.
    .EXAMPLE
        Invoke-ExDiagnostics -OutputPath C:\Temp\ExDiag -IncludeIisMetabase -IncludeOabDeepDive |
            Format-Table Id,Status,Pruefung,Befund -Wrap
    .EXAMPLE
        Invoke-ExDiagnostics -OutputPath C:\Temp\ExDiag -HealthCheckerPath C:\Scripts\HealthChecker.ps1
    #>
    [CmdletBinding()]
    param(
        [string]$OutputPath = (Join-Path $env:TEMP 'ExDiag'),
        [ValidateSet('Auto', 'Existing', 'Remote', 'SnapIn')][string]$SessionMethod = 'Auto',
        [string]$Server,
        [switch]$IncludeIisMetabase,
        [switch]$SkipServerSecurity,
        [switch]$IncludeOabDeepDive,
        [int]$Hours = 0,
        # OAB deep dive, local first: folder with files written by Export-OabDiagLocalData on DCs / the generating server
        [string]$OabLocalDataPath,
        # domain controllers the OAB deep dive may query over the network; default none
        [string[]]$OabDomainController = @(),
        # choose those domain controllers from a list (grid view or console menu); the plan must be confirmed
        [switch]$SelectOabDomainController,
        # let the OAB deep dive read the generating Exchange server over the network when the run is not on it
        [switch]$AllowOabRemote,
        [switch]$IncludeRuntimeHealth,
        [switch]$SkipMapiTest,
        [string]$HealthCheckerPath,
        # folder with existing HealthChecker-*.xml files to import without running HealthChecker
        [string]$HealthCheckerXmlPath,
        [int]$CertWarnDays = (Get-ExDiagConfig).CertWarnDays
    )
    if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }
    $mode = Initialize-ExDiagSession -Method $SessionMethod -Server $Server
    Write-ExDiagLog ('Exchange-Sitzung: {0}' -f $mode)

    $inv      = Get-ExDiagInventory -IncludeIisMetabase:$IncludeIisMetabase -SkipServerSecurity:$SkipServerSecurity
    $findings = Get-ExDiagFinding -Inventory $inv -CertWarnDays $CertWarnDays

    $oabMatrix = @()
    if ($IncludeOabDeepDive) {
        $oabModule = Join-Path $PSScriptRoot 'OabDiag.psm1'
        try {
            Unblock-File -Path $oabModule -ErrorAction SilentlyContinue
            Import-Module $oabModule -ErrorAction Stop -DisableNameChecking
            $oabParams = @{ OutputPath = (Join-Path $OutputPath 'OabDiag') }
            if ($Hours -gt 0) { $oabParams.Hours = $Hours }    # 0 = value from ExDiag.config.psd1
            if (@($OabDomainController).Count -gt 0) { $oabParams.DomainController = $OabDomainController }
            if ($OabLocalDataPath)          { $oabParams.LocalDataPath = $OabLocalDataPath }
            if ($SelectOabDomainController) { $oabParams.SelectDomainController = $true }
            if ($AllowOabRemote)            { $oabParams.AllowRemote = $true }
            $oabMatrix = @(Invoke-OabDiagnostics @oabParams)
        } catch { $inv.Errors.Add('OAB-Eingrenzung: ' + $_.Exception.Message) }
    }

    $serverNames = New-Object System.Collections.Generic.List[string]
    foreach ($s in $inv.Servers) { $serverNames.Add($s.Server) }
    $extra = New-Object System.Collections.Generic.List[hashtable]
    $all   = New-Object System.Collections.Generic.List[object]
    foreach ($x in $findings) { $all.Add($x) }

    $healthModule = Join-Path $PSScriptRoot 'ExHealth.psm1'
    if ($IncludeRuntimeHealth -or $HealthCheckerPath -or $HealthCheckerXmlPath) {
        Unblock-File -Path $healthModule -ErrorAction SilentlyContinue
        try { Import-Module $healthModule -ErrorAction Stop -DisableNameChecking }
        catch { $inv.Errors.Add('ExHealth.psm1: ' + $_.Exception.Message) }
    }

    if ($IncludeRuntimeHealth -and (Get-Command Get-ExHealthRuntime -ErrorAction SilentlyContinue)) {
        $rt = Get-ExHealthRuntime -Server $serverNames.ToArray() -SkipMapi:$SkipMapiTest
        foreach ($x in @(Get-ExHealthFinding -Runtime $rt)) { $all.Add($x) }
        foreach ($e in $rt.Errors) { $inv.Errors.Add('Laufzeit: ' + $e) }
        $extra.Add(@{ T = 'Laufzeit: Dienste';              N = 'RtServices';    R = $rt.Services })
        $extra.Add(@{ T = 'Laufzeit: Komponenten';          N = 'RtComponents';  R = $rt.Components })
        $extra.Add(@{ T = 'Laufzeit: Health Sets (nicht fehlerfrei)'; N = 'RtHealthSets'; R = $rt.HealthSets })
        $extra.Add(@{ T = 'Laufzeit: Warteschlangen';       N = 'RtQueues';      R = $rt.Queues })
        $extra.Add(@{ T = 'Laufzeit: Datenbankkopien';      N = 'RtCopies';      R = $rt.Copies })
        $extra.Add(@{ T = 'Laufzeit: Replikation';          N = 'RtReplication'; R = $rt.Replication })
        $extra.Add(@{ T = 'Laufzeit: MAPI';                 N = 'RtMapi';        R = $rt.Mapi })
        $extra.Add(@{ T = 'Laufzeit: DAG-Netzwerke';        N = 'RtDagNetworks'; R = $rt.DagNetworks })
    }

    $hcFolder = $HealthCheckerXmlPath
    if ($HealthCheckerPath) {
        $hcFolder = Join-Path $OutputPath 'HealthChecker'
        try { Invoke-ExDiagHealthChecker -ScriptPath $HealthCheckerPath -Server $serverNames.ToArray() -OutputPath $hcFolder -Confirm:$false | Out-Null }
        catch { $inv.Errors.Add('HealthChecker: ' + $_.Exception.Message) }
    }
    if ($hcFolder -and (Get-Command Import-ExHealthChecker -ErrorAction SilentlyContinue)) {
        $hc = Import-ExHealthChecker -Path $hcFolder
        foreach ($x in $hc.Findings) { $all.Add($x) }
        foreach ($e in $hc.Errors) { $inv.Errors.Add('HealthChecker-Import: ' + $e) }
        if ($hc.Files -eq 0) { $inv.Errors.Add(('HealthChecker-Import: keine HealthChecker-*.xml in {0}' -f $hcFolder)) }
        $extra.Add(@{ T = 'HealthChecker: rot/gelb markierte Zeilen'; N = 'HealthChecker'; R = $hc.Rows })
    }

    # one table over all sources, most severe first
    $order = @{ 'Bestätigt' = 0; 'Verdacht' = 1; 'Ungeprüft' = 2; 'Info' = 3; 'Ausgeschlossen' = 4 }
    $findings = New-Object System.Collections.Generic.List[object]
    foreach ($level in 0..4) { foreach ($x in $all) { if ($order[$x.Status] -eq $level) { $findings.Add($x) } } }
    $findings = $findings.ToArray()

    Export-ExDiagReport -Inventory $inv -Finding $findings -OabMatrix $oabMatrix -ExtraSection $extra.ToArray() -OutputPath $OutputPath | Out-Null
    foreach ($e in $inv.Errors) { Write-ExDiagLog $e 'WARN' }
    return $findings
}

#endregion

Export-ModuleMember -Function Initialize-ExDiagSession, Get-ExDiagServer, Get-ExDiagEndpoint, Get-ExDiagCertificate, Get-ExDiagIisBinding, Get-ExDiagClientProtocol, Get-ExDiagAuthConfig,
    Get-ExDiagOabConfig, Get-ExDiagServerSecurity, Get-ExDiagSpn, Get-ExDiagInventory, Get-ExDiagFinding,
    Invoke-ExDiagHealthChecker, Export-ExDiagReport, Set-ExDiagDatabaseOab, Invoke-ExDiagnostics, Get-ExDiagHelp
