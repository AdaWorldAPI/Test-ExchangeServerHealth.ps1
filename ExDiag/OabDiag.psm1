#requires -Version 5.1
<#
    OabDiag.psm1 - OAB generation diagnostics (Event 17004 / AuthzInitializeContextFromSid)
    for Exchange 2016/2019/SE coexistence.

    Read-only : Invoke-OabDiagnostics, Get-OabDiagContext, Get-OabDiagEvents, Get-OabDiagState,
                Get-OabDiagMatrix, Test-OabDiagAuthz
    Changing  : Enable-OabDiagInheritance, Add-OabDiagTokenGroupsAce, Add-OabDiagWaagMember,
                Set-OabDiagWebDistribution, Restore-OabDiagAcl, Invoke-OabDiagRegeneration
                (all with before/after snapshot and confirmation prompt)

    Run in the Exchange Management Shell with the ActiveDirectory module available.
#>

Set-StrictMode -Version 2.0

$script:TokenGroupsGuid = '46a9b11d-60ae-405a-b7e8-ff8a58d456d2'   # tokenGroupsGlobalAndUniversal
$script:UserClassGuid   = 'bf967aba-0de6-11d0-a285-00aa003049e2'   # class user
$script:EmptyGuid       = '00000000-0000-0000-0000-000000000000'
$script:SidWaag         = 'S-1-5-32-560'
$script:SidPreW2k       = 'S-1-5-32-554'
$script:SidAuthUsers    = 'S-1-5-11'
$script:SidEveryone     = 'S-1-1-0'

$script:Config = $null

function Get-OabDiagConfig {
    # Built-in defaults, overridden by the section 'OabDiag' and by 'Texts' of ExDiag.config.psd1 next to the module.
    if ($null -ne $script:Config) { return $script:Config }
    $cfg = @{
        EventHours = 48
        OabFileMaxAgeHours = 24
        DomainControllers = @()
        Events = $null
        Texts = @{}
    }
    $file = Join-Path $PSScriptRoot 'ExDiag.config.psd1'
    if (Test-Path $file) {
        try {
            $data = Import-PowerShellDataFile -Path $file -ErrorAction Stop
            if ($data.ContainsKey('OabDiag') -and $data['OabDiag']) {
                foreach ($k in @($data['OabDiag'].Keys)) { $cfg[$k] = $data['OabDiag'][$k] }
            }
            if ($data.ContainsKey('Texts') -and $data['Texts']) { $cfg.Texts = $data['Texts'] }
        }
        catch { Write-Warning ('ExDiag.config.psd1 nicht lesbar, Standardwerte gelten: ' + $_.Exception.Message) }
    }
    $script:Config = $cfg
    return $cfg
}

function Set-OabDiagTextOverride {
    # Replaces Troubleshooting / Fix / Logs of one finding row with the texts configured for its Id.
    param($Row, $Texts)
    if ($null -eq $Texts -or -not $Texts.ContainsKey($Row.Id)) { return }
    $t = $Texts[$Row.Id]
    foreach ($k in 'Troubleshooting', 'Fix', 'Logs') {
        if ($t.ContainsKey($k)) { $Row.$k = [string]$t[$k] }
    }
}

#region ---------- helpers ----------

function Write-OabDiagLog {
    param([string]$Message, [string]$Level = 'INFO')
    Write-Host ('[{0}] [{1}] {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level, $Message)
}

function Assert-OabDiagPrerequisite {
    $missing = New-Object System.Collections.Generic.List[string]
    foreach ($cmd in 'Get-OfflineAddressBook', 'Get-Mailbox', 'Get-MailboxDatabase', 'Get-ExchangeServer') {
        if (-not (Get-Command $cmd -ErrorAction SilentlyContinue)) { $missing.Add($cmd) }
    }
    if ($missing.Count -gt 0) { throw ('Exchange Management Shell erforderlich. Fehlende Cmdlets: ' + ($missing -join ', ')) }
    Import-Module ActiveDirectory -ErrorAction Stop
}

function Get-OabDiagParentDn {
    param([string]$DistinguishedName)
    return ($DistinguishedName -split '(?<!\\),', 2)[1]
}

function New-OabDiagResult {
    param([string]$Status, [string]$Befund)
    return @{ S = $Status; B = $Befund }
}

function Save-OabDiagSnapshot {
    # Writes a before/after snapshot as JSON and returns the file path.
    param(
        [Parameter(Mandatory)][string]$BackupPath,
        [Parameter(Mandatory)][string]$Action,
        [Parameter(Mandatory)][ValidateSet('before', 'after')][string]$Stage,
        [Parameter(Mandatory)]$Data
    )
    # Under -WhatIf nothing is written; the caller stops at its own ShouldProcess.
    if ($WhatIfPreference) { Write-OabDiagLog ('WhatIf: Snapshot ({0}) nicht geschrieben' -f $Stage); return $null }
    # A failed snapshot must stop the calling fix: every step is terminating.
    if (-not (Test-Path $BackupPath)) { New-Item -ItemType Directory -Path $BackupPath -Force -ErrorAction Stop | Out-Null }
    $file = Join-Path $BackupPath ('{0}_{1}.json' -f $Action, $Stage)
    $envelope = [ordered]@{
        Action   = $Action
        Stage    = $Stage
        Time     = (Get-Date).ToString('s')
        Operator = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        Computer = $env:COMPUTERNAME
        Data     = $Data
    }
    $json = $envelope | ConvertTo-Json -Depth 6
    Set-Content -Path $file -Value $json -Encoding UTF8 -ErrorAction Stop
    if (-not (Test-Path $file) -or (Get-Item $file -ErrorAction Stop).Length -eq 0) { throw ('Snapshot konnte nicht geschrieben werden: {0}' -f $file) }
    Write-OabDiagLog ('Snapshot ({0}) geschrieben: {1}' -f $Stage, $file)
    return $file
}

function New-OabDiagBackupPath {
    param([string]$OutputPath, [string]$Action)
    return (Join-Path $OutputPath ('Backup\{0}_{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), $Action))
}

function Get-OabDiagAclInfo {
    # Reads the security descriptor of one AD object (optionally from a specific DC).
    param([Parameter(Mandatory)][string]$DistinguishedName, [string]$Server)
    $p = @{ Identity = $DistinguishedName; Properties = 'nTSecurityDescriptor', 'adminCount', 'whenChanged' }
    if ($Server) { $p.Server = $Server }
    $o  = Get-ADObject @p
    $sd = $o.nTSecurityDescriptor
    return [pscustomobject]@{
        DistinguishedName  = $DistinguishedName
        Server             = $Server
        Sddl               = $sd.GetSecurityDescriptorSddlForm('Access')
        InheritanceEnabled = (-not $sd.AreAccessRulesProtected)
        AdminCount         = $o.adminCount
        WhenChanged        = $o.whenChanged
        SecurityDescriptor = $sd
    }
}

function Test-OabDiagEffectiveAce {
    # Evaluates whether one of the SIDs in $SidSet gets ReadProperty on tokenGroupsGlobalAndUniversal
    # (explicit attribute ACE or "all properties"), and whether a matching Deny exists.
    # Property-set ACEs are not resolved (documented limitation).
    param([Parameter(Mandatory)]$SecurityDescriptor, [Parameter(Mandatory)][hashtable]$SidSet)
    $allowBy = New-Object System.Collections.Generic.List[string]
    $denyBy  = New-Object System.Collections.Generic.List[string]
    $read    = [System.DirectoryServices.ActiveDirectoryRights]::ReadProperty
    $inhOnly = [System.Security.AccessControl.PropagationFlags]::InheritOnly
    $rules   = $SecurityDescriptor.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    foreach ($r in $rules) {
        if (($r.PropagationFlags -band $inhOnly) -ne 0) { continue }
        $sid = $r.IdentityReference.Value
        if (-not $SidSet.ContainsKey($sid)) { continue }
        if (($r.ActiveDirectoryRights -band $read) -eq 0) { continue }
        $ot = $r.ObjectType.ToString()
        if ($ot -ne $script:EmptyGuid -and $ot -ne $script:TokenGroupsGuid) { continue }
        $entry = '{0} ({1}, inherited={2})' -f $sid, $SidSet[$sid], $r.IsInherited
        if ($r.AccessControlType -eq 'Deny') { $denyBy.Add($entry); continue }
        $allowBy.Add($entry)
    }
    return [pscustomobject]@{ Allow = ($allowBy.Count -gt 0); Deny = ($denyBy.Count -gt 0); AllowBy = $allowBy; DenyBy = $denyBy }
}

function Test-OabDiagDomainHeadAce {
    # Default ACE at the domain head: WAAG - ReadProperty tokenGroupsGlobalAndUniversal, inherited to user objects.
    param([Parameter(Mandatory)]$SecurityDescriptor)
    $read  = [System.DirectoryServices.ActiveDirectoryRights]::ReadProperty
    $rules = $SecurityDescriptor.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])
    foreach ($r in $rules) {
        if ($r.AccessControlType -ne 'Allow') { continue }
        if ($r.IdentityReference.Value -ne $script:SidWaag) { continue }
        if (($r.ActiveDirectoryRights -band $read) -eq 0) { continue }
        if ($r.ObjectType.ToString() -ne $script:TokenGroupsGuid) { continue }
        if ($r.InheritanceType -eq 'None') { continue }
        $iot = $r.InheritedObjectType.ToString()
        if ($iot -ne $script:UserClassGuid -and $iot -ne $script:EmptyGuid) { continue }
        return $true
    }
    return $false
}

#endregion

#region ---------- context ----------

function Get-OabDiagContext {
    <#
    .SYNOPSIS
        Collects OAB configuration, OABGen arbitration mailbox, generating server and AD account.
        DomainControllers holds only the DCs named with -DomainController or in ExDiag.config.psd1.
    #>
    [CmdletBinding()]
    param([string]$Sid, [string[]]$DomainController = @())

    Assert-OabDiagPrerequisite
    $oabs = @(Get-OfflineAddressBook)
    $arb  = @(Get-Mailbox -Arbitration)

    $oabGen = New-Object System.Collections.Generic.List[object]
    foreach ($m in $arb) {
        if (($m.PersistedCapabilities -join ',') -like '*OABGen*') { $oabGen.Add($m) }
    }

    $ctx = [ordered]@{
        Oabs = $oabs; OabGenMailboxes = $oabGen; OabGenCount = $oabGen.Count
        Mailbox = $null; Database = $null; DbMounted = $null; ServerFqdn = $null; ServerName = $null
        UserDn = $null; UserSid = $null; UserSam = $null; ParentDn = $null; DomainDn = $null
        EventSid = $Sid; DomainControllers = @(); ExchangeDcs = @(); ServerDn = $null
        Databases = @(); AddressBookPolicies = @()
    }

    if ($oabGen.Count -ge 1) {
        $m  = $oabGen[0]
        $db = Get-MailboxDatabase -Identity $m.Database -Status
        $ctx.Mailbox    = $m
        $ctx.Database   = $db.Name
        $ctx.DbMounted  = [bool]$db.Mounted
        $ctx.ServerFqdn = [string]$db.MountedOnServer
        $ctx.ServerName = ([string]$db.MountedOnServer).Split('.')[0]
        $u = Get-ADObject -Identity $m.DistinguishedName -Properties objectSid, sAMAccountName, whenCreated
        $ctx.UserDn   = $u.DistinguishedName
        $ctx.UserSid  = $u.objectSid.Value
        $ctx.UserSam  = $u.sAMAccountName
        $ctx.ParentDn = Get-OabDiagParentDn $u.DistinguishedName
    }

    $dom = Get-ADDomain
    $ctx.DomainDn = $dom.DistinguishedName
    # Domain controllers are contacted only when named: parameter -DomainController, otherwise the list
    # OabDiag.DomainControllers of ExDiag.config.psd1. The DCs of the domain are never enumerated and queried.
    $dcList = @($DomainController | Where-Object { $_ })
    if ($dcList.Count -eq 0) { $dcList = @((Get-OabDiagConfig).DomainControllers | Where-Object { $_ }) }
    $ctx.DomainControllers = $dcList

    if ($ctx.ServerName) {
        try { $ctx.ExchangeDcs = @((Get-ExchangeServer -Identity $ctx.ServerName -Status).CurrentDomainControllers) } catch { }
        $comp = Get-ADComputer -Filter ("Name -eq '{0}'" -f $ctx.ServerName)
        if ($comp) { $ctx.ServerDn = $comp.DistinguishedName }
    }

    $ctx.Databases = @(Get-MailboxDatabase | Select-Object Name, Server, OfflineAddressBook)
    try { $ctx.AddressBookPolicies = @(Get-AddressBookPolicy | Select-Object Name, OfflineAddressBook) } catch { }

    return [pscustomobject]$ctx
}

#endregion

#region ---------- events ----------

function Get-OabDiagEventDefinition {
    # Role: Exchange = generating server, DC = domain controllers.
    # ExDiag.config.psd1 (OabDiag.Events) replaces the list below.
    $configured = (Get-OabDiagConfig).Events
    if ($configured) { return @($configured) }
    return @(
        @{ Role = 'Exchange'; Log = 'Application'; Ids = 17001, 17002, 17004;    Provider = 'Mailbox Assistants'; Topic = 'OAB-Generierung' }
        @{ Role = 'Exchange'; Log = 'Application'; Ids = 2070, 2102, 2103, 2114; Provider = 'ADAccess';           Topic = 'Exchange AD-Topologie' }
        @{ Role = 'Exchange'; Log = 'System';      Ids = 5719;                   Provider = 'NETLOGON';           Topic = 'Secure Channel' }
        @{ Role = 'Exchange'; Log = 'System';      Ids = 40960, 40961;           Provider = 'LsaSrv';             Topic = 'LSA/Authentifizierung' }
        @{ Role = 'Exchange'; Log = 'System';      Ids = 4;                      Provider = 'Kerberos';           Topic = 'Kerberos AP_ERR_MODIFIED' }
        @{ Role = 'Exchange'; Log = 'Microsoft-Windows-NTLM/Operational'; Ids = 4001, 4002, 4003, 4004; Provider = 'NTLM'; Topic = 'NTLM blockiert' }
        @{ Role = 'DC';       Log = 'System';      Ids = 16962, 16963, 16965, 16966, 16967, 16968, 16969; Provider = 'SAM'; Topic = 'Remote SAM' }
        @{ Role = 'DC';       Log = 'System';      Ids = 5722, 5805;             Provider = 'NETLOGON';           Topic = 'Secure Channel (DC-Sicht)' }
        @{ Role = 'DC';       Log = 'Microsoft-Windows-NTLM/Operational'; Ids = 4004; Provider = 'NTLM';          Topic = 'NTLM blockiert (DC)' }
    )
}

function Get-OabDiagEvents {
    <#
    .SYNOPSIS
        Collects the relevant events from the generating Exchange server and the DCs (one query per computer and log).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ExchangeServer,
        [string[]]$DomainController = @(),
        [int]$Hours = (Get-OabDiagConfig).EventHours,
        [switch]$IncludeSecurityLog
    )
    $start = (Get-Date).AddHours(-$Hours)
    $defs  = @(Get-OabDiagEventDefinition)    # keep an array even for a single configured definition
    if ($IncludeSecurityLog) {
        $defs += @{ Role = 'Exchange'; Log = 'Security'; Ids = 4625; Provider = 'Security-Auditing'; Topic = 'Fehlgeschlagene Anmeldung' }
    }
    $targets = @{ Exchange = @($ExchangeServer); DC = @($DomainController | Where-Object { $_ }) }
    $events  = New-Object System.Collections.Generic.List[object]
    $errors  = New-Object System.Collections.Generic.List[string]
    $failed  = @{}    # "Role|Log" of queries that could not be executed (not: returned no events)

    # group definitions per role+log -> one Get-WinEvent call per computer and log
    $byLog = @{}
    foreach ($d in $defs) {
        $k = $d.Role + '|' + $d.Log
        if (-not $byLog.ContainsKey($k)) { $byLog[$k] = New-Object System.Collections.Generic.List[object] }
        $byLog[$k].Add($d)
    }

    $noDcNoted = $false
    foreach ($k in $byLog.Keys) {
        $role, $log = $k.Split('|')
        # no computer named for this role: the log counts as not read, never as "no events"
        if (@($targets[$role]).Count -eq 0) {
            $failed[$k] = $true
            if (-not $noDcNoted) { $errors.Add('DC-Eventlogs nicht gelesen: kein Domain Controller angegeben (-DomainController)'); $noDcNoted = $true }
            continue
        }
        $idMap = @{}
        foreach ($d in $byLog[$k]) { foreach ($id in $d.Ids) { $idMap[[int]$id] = $d } }
        foreach ($computer in $targets[$role]) {
            if (-not $computer) { continue }
            $raw = @()
            try {
                $raw = @(Get-WinEvent -ComputerName $computer -FilterHashtable @{ LogName = $log; Id = @($idMap.Keys); StartTime = $start } -MaxEvents 2000 -ErrorAction Stop)
            }
            catch {
                if ($_.Exception.Message -notmatch 'No events were found|Es wurden keine Ereignisse') {
                    $errors.Add(('{0} / {1}: {2}' -f $computer, $log, $_.Exception.Message))
                    $failed[$k] = $true
                }
            }
            foreach ($e in $raw) {
                $d = $idMap[[int]$e.Id]
                if ($e.ProviderName -notmatch $d.Provider) { continue }
                $msg = [string]$e.Message
                # OAB identity from the full text, so that success and failure can be matched per OAB
                $oabGuid = ''; $oabName = ''
                if ($d.Topic -eq 'OAB-Generierung') {
                    if ($msg -match '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}') { $oabGuid = $Matches[0].ToLower() }
                    if ($msg -match '"\\?([^"]+)"') { $oabName = $Matches[1].ToLower() }
                }
                if ($msg.Length -gt 400) { $msg = $msg.Substring(0, 400) }
                $events.Add([pscustomobject]@{
                    Role = $role; Computer = $computer; Log = $log; Id = [int]$e.Id; Provider = $e.ProviderName
                    Topic = $d.Topic; Time = $e.TimeCreated; OabGuid = $oabGuid; OabName = $oabName; Message = $msg
                })
            }
        }
    }
    return [pscustomobject]@{ Start = $start; Events = $events; Errors = $errors; Failed = $failed }
}

function Get-OabDiagEventSummary {
    # Count / first / last per role and event id (hashtable lookup "Role|Id").
    param([Parameter(Mandatory)]$EventData)
    $sum = @{}
    foreach ($e in $EventData.Events) {
        $k = '{0}|{1}' -f $e.Role, $e.Id
        if (-not $sum.ContainsKey($k)) {
            $sum[$k] = [pscustomobject]@{ Role = $e.Role; Id = $e.Id; Topic = $e.Topic; Count = 0; First = $e.Time; Last = $e.Time; Computers = @{} }
        }
        $s = $sum[$k]
        $s.Count++
        if ($e.Time -lt $s.First) { $s.First = $e.Time }
        if ($e.Time -gt $s.Last)  { $s.Last  = $e.Time }
        $s.Computers[$e.Computer] = $true
    }
    return $sum
}

#endregion

#region ---------- authz repro ----------

function Test-OabDiagAuthz {
    <#
    .SYNOPSIS
        Calls AuthzInitializeContextFromSid for the given SID - the same API call that fails in Event 17004.
    .DESCRIPTION
        Only representative when executed on the generating server as LOCAL SYSTEM (psexec -s),
        because Exchange runs the call with the computer account.
        Returns the Win32 error code (0 = success, 5 = access denied).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Sid)

    if (-not ('OabDiagAuthz' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Security.Principal;
public static class OabDiagAuthz {
    [StructLayout(LayoutKind.Sequential)]
    public struct LUID { public uint LowPart; public int HighPart; }
    [DllImport("authz.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern bool AuthzInitializeResourceManager(uint flags, IntPtr accessCheck, IntPtr computeGroups, IntPtr freeGroups, string name, out IntPtr rm);
    [DllImport("authz.dll", SetLastError = true)]
    static extern bool AuthzInitializeContextFromSid(uint flags, byte[] sid, IntPtr rm, IntPtr expiration, LUID id, IntPtr dynamicGroupArgs, out IntPtr ctx);
    [DllImport("authz.dll")] static extern bool AuthzFreeContext(IntPtr ctx);
    [DllImport("authz.dll")] static extern bool AuthzFreeResourceManager(IntPtr rm);
    public static int Test(string sidString) {
        SecurityIdentifier sid = new SecurityIdentifier(sidString);
        byte[] b = new byte[sid.BinaryLength];
        sid.GetBinaryForm(b, 0);
        IntPtr rm;
        if (!AuthzInitializeResourceManager(1, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, "OabDiag", out rm)) return Marshal.GetLastWin32Error();
        try {
            IntPtr ctx;
            if (!AuthzInitializeContextFromSid(0, b, rm, IntPtr.Zero, new LUID(), IntPtr.Zero, out ctx)) return Marshal.GetLastWin32Error();
            AuthzFreeContext(ctx);
            return 0;
        } finally { AuthzFreeResourceManager(rm); }
    }
}
'@
    }
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $code     = [OabDiagAuthz]::Test($Sid)
    return [pscustomobject]@{
        Sid       = $Sid
        Win32Code = $code
        Message   = (New-Object System.ComponentModel.Win32Exception($code)).Message
        Identity  = $identity.Name
        IsSystem  = $identity.IsSystem
        Computer  = $env:COMPUTERNAME
    }
}

#endregion

#region ---------- state ----------

function Get-OabDiagState {
    <#
    .SYNOPSIS
        Runs all read-only checks and returns a flat state hashtable. $null = not checked.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Context,
        [Parameter(Mandatory)]$EventData,
        [switch]$SkipDcRegistry,
        [switch]$SkipAuthz
    )
    $s = @{
        Errors = New-Object System.Collections.Generic.List[string]
        OabGenCount = $Context.OabGenCount; DbMounted = $Context.DbMounted; Server = $Context.ServerName
        UserDn = $Context.UserDn; UserSid = $Context.UserSid; EventSid = $Context.EventSid; SidMatches = $null
        Last17004 = $null; Last17002 = $null; Count17004 = 0
        ActiveFailureCount = 0; ActiveFailures = ''; AppLogFailed = $false; ConnLogFailed = $false; NtlmLogFailed = $false
        UserInheritance = $null; UserAdminCount = $null; UserAllowAce = $null; UserAllowBy = ''; UserDenyAce = $null; UserDenyBy = ''
        ParentInheritance = $null; DomainAce = $null
        ServerInWaag = $null; ServerInPreW2k = $null; WaagHasAuthUsers = $null; PreW2kHasAuthUsers = $null
        GroupChangedAfterBoot = $null; LastBoot = $null; LastGroupChange = $null
        SamRestricted = $null; SamDetail = ''; Sam16965 = 0; SamAudit = 0
        AclConsistent = $null; AclDetail = ''
        ConnectivityEvents = 0; ConnectivityDetail = ''; NtlmBlockEvents = 0; KerberosEvents = 0
        AuthzCode = $null; AuthzRepresentative = $null; AuthzIdentity = ''
        GwdAll = $null; GwdDetail = ''; FilesFresh = $null; FilesDetail = ''; MixedDbOab = $null; MixedDbDetail = ''
    }
    foreach ($err in $EventData.Errors) { $s.Errors.Add('Events: ' + $err) }

    # --- events ---
    $sum = Get-OabDiagEventSummary -EventData $EventData
    if ($sum.ContainsKey('Exchange|17004')) { $s.Last17004 = $sum['Exchange|17004'].Last; $s.Count17004 = $sum['Exchange|17004'].Count }
    if ($sum.ContainsKey('Exchange|17002')) { $s.Last17002 = $sum['Exchange|17002'].Last }
    foreach ($k in 'DC|16965', 'DC|16969')            { if ($sum.ContainsKey($k)) { $s.Sam16965 += $sum[$k].Count } }
    foreach ($k in 'DC|16966', 'DC|16967', 'DC|16968') { if ($sum.ContainsKey($k)) { $s.SamAudit += $sum[$k].Count } }
    $conn = New-Object System.Collections.Generic.List[string]
    foreach ($k in 'Exchange|5719', 'Exchange|40960', 'Exchange|40961', 'Exchange|2070', 'Exchange|2102', 'Exchange|2103', 'Exchange|2114', 'DC|5722', 'DC|5805') {
        if ($sum.ContainsKey($k)) { $s.ConnectivityEvents += $sum[$k].Count; $conn.Add(('{0}x{1}' -f $k.Split('|')[1], $sum[$k].Count)) }
    }
    $s.ConnectivityDetail = $conn -join ', '
    foreach ($k in 'Exchange|4001', 'Exchange|4002', 'Exchange|4003', 'Exchange|4004', 'DC|4004') {
        if ($sum.ContainsKey($k)) { $s.NtlmBlockEvents += $sum[$k].Count }
    }
    if ($sum.ContainsKey('Exchange|4')) { $s.KerberosEvents = $sum['Exchange|4'].Count }

    # which event queries could not be executed
    $failedQueries = @{}
    $fq = $EventData.PSObject.Properties['Failed']
    if ($fq -and $fq.Value) { $failedQueries = $fq.Value }
    foreach ($k in $failedQueries.Keys) {
        if ($k -eq 'Exchange|Application') { $s.AppLogFailed = $true }
        if ($k -eq 'Exchange|Application' -or $k -eq 'Exchange|System' -or $k -eq 'DC|System') { $s.ConnLogFailed = $true }
        if ($k -like '*NTLM*') { $s.NtlmLogFailed = $true }
    }

    # failures per OAB: a failure counts as resolved only by a later success of the same OAB (GUID or name)
    $failByOab = @{}; $okByGuid = @{}; $okByName = @{}
    foreach ($e in $EventData.Events) {
        if ($e.Role -ne 'Exchange') { continue }
        if ($e.Id -eq 17002) {
            if ($e.OabGuid -and (-not $okByGuid.ContainsKey($e.OabGuid) -or $e.Time -gt $okByGuid[$e.OabGuid])) { $okByGuid[$e.OabGuid] = $e.Time }
            if ($e.OabName -and (-not $okByName.ContainsKey($e.OabName) -or $e.Time -gt $okByName[$e.OabName])) { $okByName[$e.OabName] = $e.Time }
            continue
        }
        if ($e.Id -ne 17004) { continue }
        $key = $e.OabGuid + '|' + $e.OabName
        if (-not $failByOab.ContainsKey($key) -or $e.Time -gt $failByOab[$key].Time) { $failByOab[$key] = $e }
    }
    $active = New-Object System.Collections.Generic.List[string]
    foreach ($key in $failByOab.Keys) {
        $e = $failByOab[$key]
        $resolved = $false
        if ($e.OabGuid -and $okByGuid.ContainsKey($e.OabGuid) -and $okByGuid[$e.OabGuid] -gt $e.Time) { $resolved = $true }
        if ($e.OabName -and $okByName.ContainsKey($e.OabName) -and $okByName[$e.OabName] -gt $e.Time) { $resolved = $true }
        if (-not $resolved) { $active.Add(('{0} (zuletzt {1:dd.MM. HH:mm})' -f $e.OabName, $e.Time)) }
    }
    $s.ActiveFailureCount = $active.Count
    $s.ActiveFailures = $active -join '; '

    # SID from the newest 17004 if not given
    if (-not $s.EventSid) {
        $newest = $null
        foreach ($e in $EventData.Events) {
            if ($e.Id -ne 17004) { continue }
            if ($null -eq $newest -or $e.Time -gt $newest.Time) { $newest = $e }
        }
        if ($newest -and $newest.Message -match 'S-1-5-21-[\d-]+') { $s.EventSid = $Matches[0] }
    }
    if ($s.EventSid -and $s.UserSid) { $s.SidMatches = ($s.EventSid -eq $s.UserSid) }

    # --- server SID set (own SID, transitive groups, well-known) ---
    $sidSet = @{ $script:SidAuthUsers = 'Authenticated Users'; $script:SidEveryone = 'Everyone' }
    try {
        $srv = Get-ADObject -Identity $Context.ServerDn -Properties tokenGroups, objectSid
        $sidSet[$srv.objectSid.Value] = 'Computerkonto ' + $Context.ServerName
        foreach ($g in $srv.tokenGroups) { $sidSet[$g.Value] = 'Gruppe (transitiv)' }
        $s.ServerInWaag   = $sidSet.ContainsKey($script:SidWaag)
        $s.ServerInPreW2k = $sidSet.ContainsKey($script:SidPreW2k)
        $waag = Get-ADGroup -Identity $script:SidWaag -Properties member, whenChanged
        $pre  = Get-ADGroup -Identity $script:SidPreW2k -Properties member, whenChanged
        $s.WaagHasAuthUsers   = (@(@($waag.member) -like 'CN=S-1-5-11,*').Count -gt 0)
        $s.PreW2kHasAuthUsers = (@(@($pre.member)  -like 'CN=S-1-5-11,*').Count -gt 0)
        if ($s.ServerInWaag)       { $sidSet[$script:SidWaag]   = 'WAAG' }
        if ($s.ServerInPreW2k)     { $sidSet[$script:SidPreW2k] = 'Pre-W2k' }
        if ($s.WaagHasAuthUsers)   { $s.ServerInWaag = $true;   $sidSet[$script:SidWaag]   = 'WAAG via Authenticated Users' }
        if ($s.PreW2kHasAuthUsers) { $s.ServerInPreW2k = $true; $sidSet[$script:SidPreW2k] = 'Pre-W2k via Authenticated Users' }

        # token freshness: group changes after last boot of the generating server
        $exs = @(Get-ADGroup -Filter "Name -eq 'Exchange Servers'" -Properties whenChanged)
        $changes = @($waag.whenChanged, $pre.whenChanged)
        if ($exs.Count -gt 0) { $changes += $exs[0].whenChanged }
        $s.LastGroupChange = @($changes | Sort-Object -Descending)[0]
        try {
            $os = Get-CimInstance -ClassName Win32_OperatingSystem -ComputerName $Context.ServerName -ErrorAction Stop
            $s.LastBoot = $os.LastBootUpTime
            $s.GroupChangedAfterBoot = ($s.LastGroupChange -gt $s.LastBoot)
        } catch { $s.Errors.Add('Bootzeit: ' + $_.Exception.Message) }
    } catch { $s.Errors.Add('Server-SIDs/Gruppen: ' + $_.Exception.Message) }

    # --- ACLs: account, parent container, domain head ---
    try {
        $u = Get-OabDiagAclInfo -DistinguishedName $Context.UserDn
        $s.UserInheritance = $u.InheritanceEnabled
        $s.UserAdminCount  = $u.AdminCount
        $ace = Test-OabDiagEffectiveAce -SecurityDescriptor $u.SecurityDescriptor -SidSet $sidSet
        $s.UserAllowAce = $ace.Allow; $s.UserAllowBy = $ace.AllowBy -join '; '
        $s.UserDenyAce  = $ace.Deny;  $s.UserDenyBy  = $ace.DenyBy -join '; '
        $p = Get-OabDiagAclInfo -DistinguishedName $Context.ParentDn
        $s.ParentInheritance = $p.InheritanceEnabled
        $d = Get-OabDiagAclInfo -DistinguishedName $Context.DomainDn
        $s.DomainAce = Test-OabDiagDomainHeadAce -SecurityDescriptor $d.SecurityDescriptor
    } catch { $s.Errors.Add('ACL-Prüfung: ' + $_.Exception.Message) }

    # --- ACL consistent on all DCs? (small, known list -> plain loop) ---
    try {
        $sddl = @{}
        foreach ($dc in $Context.DomainControllers) {
            try {
                $v = (Get-OabDiagAclInfo -DistinguishedName $Context.UserDn -Server $dc).Sddl
                if (-not $sddl.ContainsKey($v)) { $sddl[$v] = New-Object System.Collections.Generic.List[string] }
                $sddl[$v].Add($dc)
            }
            catch { $s.Errors.Add(('ACL von {0}: {1}' -f $dc, $_.Exception.Message)) }
        }
        if ($sddl.Count -ge 1) {
            # a comparison needs at least two DCs that answered
            $answered = 0
            foreach ($k in $sddl.Keys) { $answered += $sddl[$k].Count }
            if ($answered -ge 2) { $s.AclConsistent = ($sddl.Count -eq 1) }
            $parts = New-Object System.Collections.Generic.List[string]
            foreach ($k in $sddl.Keys) { $parts.Add(($sddl[$k] -join '+')) }
            $s.AclDetail = 'Varianten: ' + ($parts -join ' | ') + '; Exchange nutzt: ' + ($Context.ExchangeDcs -join ', ')
        }
    } catch { $s.Errors.Add('ACL-Konsistenz: ' + $_.Exception.Message) }

    # --- RestrictRemoteSAM on DCs (one remoting call for all DCs) ---
    if (-not $SkipDcRegistry -and @($Context.DomainControllers).Count -gt 0) {
        try {
            $reg = @(Invoke-Command -ComputerName $Context.DomainControllers -ErrorAction SilentlyContinue -ScriptBlock {
                $v = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -ErrorAction SilentlyContinue
                [pscustomobject]@{ Sddl = [string]$v.RestrictRemoteSam; AuditOnly = $v.RestrictRemoteSamAuditOnlyMode }
            })
            $detail = New-Object System.Collections.Generic.List[string]
            $restricted = $false
            foreach ($r in $reg) {
                if (-not $r.Sddl) { $detail.Add($r.PSComputerName + ': nicht gesetzt'); continue }
                $allowed = $false
                $raw = New-Object System.Security.AccessControl.RawSecurityDescriptor($r.Sddl)
                foreach ($a in $raw.DiscretionaryAcl) {
                    if ($a.AceType -eq 'AccessAllowed' -and $sidSet.ContainsKey($a.SecurityIdentifier.Value)) { $allowed = $true }
                }
                $detail.Add(('{0}: {1} (Exchange erlaubt={2}, AuditOnly={3})' -f $r.PSComputerName, $r.Sddl, $allowed, $r.AuditOnly))
                if (-not $allowed -and $r.AuditOnly -ne 1) { $restricted = $true }
            }
            if ($reg.Count -gt 0) { $s.SamRestricted = $restricted; $s.SamDetail = $detail -join ' | ' }
            if ($reg.Count -lt @($Context.DomainControllers).Count) { $s.Errors.Add('RestrictRemoteSAM: nicht alle angegebenen DCs per Remoting erreichbar') }
        } catch { $s.Errors.Add('RestrictRemoteSAM: ' + $_.Exception.Message) }
    }

    # --- authz repro (local) ---
    if (-not $SkipAuthz -and $s.UserSid) {
        try {
            $a = Test-OabDiagAuthz -Sid $s.UserSid
            $s.AuthzCode = $a.Win32Code
            $s.AuthzIdentity = '{0} auf {1}' -f $a.Identity, $a.Computer
            $s.AuthzRepresentative = ($a.IsSystem -and $a.Computer -eq $Context.ServerName)
        } catch { $s.Errors.Add('Authz-Repro: ' + $_.Exception.Message) }
    }

    # --- distribution / assignment / files ---
    $bad = New-Object System.Collections.Generic.List[string]
    foreach ($o in $Context.Oabs) {
        if (-not $o.GlobalWebDistributionEnabled) { $bad.Add(('{0} (VDirs: {1})' -f $o.Name, @($o.VirtualDirectories).Count)) }
    }
    $s.GwdAll = ($bad.Count -eq 0); $s.GwdDetail = $bad -join '; '

    $withOab = 0
    $without = New-Object System.Collections.Generic.List[string]
    foreach ($db in $Context.Databases) {
        if ($db.OfflineAddressBook) { $withOab++; continue }
        $without.Add($db.Name)
    }
    $s.MixedDbOab = ($withOab -gt 0 -and $without.Count -gt 0)
    $s.MixedDbDetail = 'ohne OAB-Zuweisung: ' + ($without -join ', ')

    try {
        $sb = {
            $p = Join-Path $env:ExchangeInstallPath 'ClientAccess\OAB'
            Get-ChildItem -Path $p -Recurse -File -Filter '*.lzx' -ErrorAction SilentlyContinue |
                Sort-Object LastWriteTime -Descending | Select-Object -First 1 FullName, LastWriteTime
        }
        $newest = $null
        if ($env:COMPUTERNAME -eq $Context.ServerName) { $newest = & $sb }
        if ($env:COMPUTERNAME -ne $Context.ServerName) { $newest = Invoke-Command -ComputerName $Context.ServerName -ScriptBlock $sb -ErrorAction Stop }
        $s.FilesFresh = $false; $s.FilesDetail = 'keine *.lzx gefunden'
        if ($newest) {
            $s.FilesFresh  = ($newest.LastWriteTime -gt (Get-Date).AddHours(-[int](Get-OabDiagConfig).OabFileMaxAgeHours))
            $s.FilesDetail = 'neueste Datei: {0:dd.MM.yyyy HH:mm}' -f $newest.LastWriteTime
        }
    } catch { $s.FilesFresh = $null; $s.Errors.Add('OAB-Dateien: ' + $_.Exception.Message) }

    return $s
}

#endregion

#region ---------- matrix ----------

function Get-OabDiagRule {
    # Each rule: Test returns New-OabDiagResult <Status> <Befund>.
    # Status: Bestätigt | Verdacht | Ausgeschlossen | Ungeprüft
    return @(
        @{ Id = 'R01'; Bereich = 'Symptom'; Hypothese = 'Fehlerbild 17004 ist aktuell aktiv'; DependsOn = ''
           Logs = 'Exchange: Application 17001/17002/17004'
           TS   = 'Get-OabDiagEvents; letztes 17004 gegen letztes 17002 vergleichen'
           Fix  = '-'
           Test = { param($s)
               if ($s.AppLogFailed -and $null -eq $s.Last17004) { return New-OabDiagResult 'Ungeprüft' 'Application-Log des generierenden Servers nicht lesbar' }
               if ($null -eq $s.Last17004) { return New-OabDiagResult 'Ausgeschlossen' 'kein 17004 im Zeitraum' }
               if ($s.ActiveFailureCount -eq 0) { return New-OabDiagResult 'Ausgeschlossen' 'behoben: je betroffenem OAB ein späteres 17002' }
               return New-OabDiagResult 'Bestätigt' ('{0}x 17004; ohne späteres 17002 desselben OAB: {1}' -f $s.Count17004, $s.ActiveFailures) } }

        @{ Id = 'R02'; Bereich = 'Zuordnung'; Hypothese = 'SID im Event gehört nicht zum OABGen-Arbitration-Konto'; DependsOn = 'R01'
           Logs = 'Exchange: Application 17004 (SID im Text)'
           TS   = 'Get-ADObject -Filter "objectSid -eq ''<SID>''" -Properties sAMAccountName,ObjectClass'
           Fix  = 'manuell: Prüfungen für das tatsächliche Objekt wiederholen'
           Test = { param($s)
               if ($null -eq $s.SidMatches) { return New-OabDiagResult 'Ungeprüft' 'keine SID aus Event ermittelt' }
               if (-not $s.SidMatches) { return New-OabDiagResult 'Bestätigt' ('Event-SID {0} <> Konto-SID {1}' -f $s.EventSid, $s.UserSid) }
               return New-OabDiagResult 'Ausgeschlossen' 'SID identisch mit OABGen-Konto' } }

        @{ Id = 'R03'; Bereich = 'Zuständigkeit'; Hypothese = 'OABGen-Mailbox nicht eindeutig oder Datenbank nicht eingebunden'; DependsOn = ''
           Logs = 'Exchange: Application (MSExchangeIS, Mailbox Assistants)'
           TS   = 'Get-Mailbox -Arbitration | ft Name,Database,PersistedCapabilities; Get-MailboxDatabase -Status | ft Name,Mounted,MountedOnServer'
           Fix  = 'manuell: genau eine OABGen-Mailbox, Datenbank einbinden'
           Test = { param($s)
               if ($s.OabGenCount -ne 1) { return New-OabDiagResult 'Bestätigt' ('{0} Arbitration-Mailboxes mit OABGen' -f $s.OabGenCount) }
               if ($s.DbMounted -eq $false) { return New-OabDiagResult 'Bestätigt' 'Datenbank der OABGen-Mailbox nicht eingebunden' }
               return New-OabDiagResult 'Ausgeschlossen' ('eine OABGen-Mailbox, generierender Server {0}' -f $s.Server) } }

        @{ Id = 'R04'; Bereich = 'AD-ACL'; Hypothese = 'Vererbung am Arbitration-Konto deaktiviert'; DependsOn = 'R01'
           Logs = 'DC: Security 5136 (falls DS-Änderungsaudit aktiv)'
           TS   = '(Get-ADObject ''<UserDn>'' -Properties nTSecurityDescriptor).nTSecurityDescriptor.AreAccessRulesProtected'
           Fix  = 'Enable-OabDiagInheritance -DistinguishedName <UserDn>'
           Test = { param($s)
               if ($null -eq $s.UserInheritance) { return New-OabDiagResult 'Ungeprüft' '' }
               if (-not $s.UserInheritance) { return New-OabDiagResult 'Bestätigt' ('Vererbung aus, adminCount={0}' -f $s.UserAdminCount) }
               return New-OabDiagResult 'Ausgeschlossen' ('Vererbung aktiv, adminCount={0}' -f $s.UserAdminCount) } }

        @{ Id = 'R05'; Bereich = 'AD-ACL'; Hypothese = 'Effektives Leserecht auf tokenGroupsGlobalAndUniversal fehlt am Konto'; DependsOn = 'R04, R06, R07, R09'
           Logs = 'DC: Security 4662 (falls Objektzugriffsaudit aktiv)'
           TS   = 'dsacls "<UserDn>" | findstr /i "tokenGroups Authorization Pre-Windows"'
           Fix  = 'folgt aus R04/R06/R07/R09'
           Test = { param($s)
               if ($null -eq $s.UserAllowAce) { return New-OabDiagResult 'Ungeprüft' '' }
               if (-not $s.UserAllowAce) { return New-OabDiagResult 'Bestätigt' 'kein passender Allow-Eintrag für die SIDs des Servers' }
               return New-OabDiagResult 'Ausgeschlossen' ('erlaubt über: ' + $s.UserAllowBy) } }

        @{ Id = 'R06'; Bereich = 'AD-ACL'; Hypothese = 'Vererbung am übergeordneten Container unterbrochen'; DependsOn = 'R05'
           Logs = '-'
           TS   = '(Get-ADObject ''<ParentDn>'' -Properties nTSecurityDescriptor).nTSecurityDescriptor.AreAccessRulesProtected'
           Fix  = 'Enable-OabDiagInheritance -DistinguishedName <ParentDn> (nach Abstimmung mit AD-Team)'
           Test = { param($s)
               if ($null -eq $s.ParentInheritance) { return New-OabDiagResult 'Ungeprüft' '' }
               if ($s.ParentInheritance) { return New-OabDiagResult 'Ausgeschlossen' 'Container erbt' }
               if ($s.UserAllowAce -eq $false) { return New-OabDiagResult 'Bestätigt' 'Container erbt nicht und Leserecht fehlt am Konto' }
               return New-OabDiagResult 'Verdacht' 'Container erbt nicht, Leserecht am Konto aber vorhanden' } }

        @{ Id = 'R07'; Bereich = 'AD-ACL'; Hypothese = 'WAAG-Eintrag am Domänenkopf fehlt (Härtung)'; DependsOn = 'R05'
           Logs = '-'
           TS   = 'dsacls "<DomainDn>" | findstr /i "tokenGroups"'
           Fix  = 'Add-OabDiagTokenGroupsAce (nach Abstimmung mit AD-Team)'
           Test = { param($s)
               if ($null -eq $s.DomainAce) { return New-OabDiagResult 'Ungeprüft' '' }
               if ($s.DomainAce) { return New-OabDiagResult 'Ausgeschlossen' 'Standard-Eintrag vorhanden' }
               if ($s.UserAllowAce -eq $false) { return New-OabDiagResult 'Bestätigt' 'Eintrag fehlt und Leserecht fehlt am Konto' }
               return New-OabDiagResult 'Verdacht' 'Eintrag fehlt, Zugriff kommt über anderen Weg' } }

        @{ Id = 'R08'; Bereich = 'AD-ACL'; Hypothese = 'Deny-Eintrag überlagert das Leserecht'; DependsOn = 'R01'
           Logs = '-'
           TS   = '(Get-Acl ''AD:\<UserDn>'').Access | ? AccessControlType -eq Deny'
           Fix  = 'manuell: Deny-Eintrag mit AD-Team klären'
           Test = { param($s)
               if ($null -eq $s.UserDenyAce) { return New-OabDiagResult 'Ungeprüft' '' }
               if ($s.UserDenyAce) { return New-OabDiagResult 'Bestätigt' $s.UserDenyBy }
               return New-OabDiagResult 'Ausgeschlossen' 'kein passender Deny-Eintrag' } }

        @{ Id = 'R09'; Bereich = 'Gruppen'; Hypothese = 'Server weder über WAAG noch über Pre-Windows 2000 berechtigt'; DependsOn = 'R05'
           Logs = 'DC: Security 4728/4732/4756 (Gruppenänderungen)'
           TS   = 'Get-ADGroupMember ''Windows Authorization Access Group''; Get-ADGroupMember ''Pre-Windows 2000 Compatible Access'''
           Fix  = 'Add-OabDiagWaagMember, danach Neustart des generierenden Servers'
           Test = { param($s)
               if ($null -eq $s.ServerInWaag) { return New-OabDiagResult 'Ungeprüft' '' }
               $b = 'WAAG={0} (AuthUsers={1}), Pre-W2k={2} (AuthUsers={3})' -f $s.ServerInWaag, $s.WaagHasAuthUsers, $s.ServerInPreW2k, $s.PreW2kHasAuthUsers
               if (-not $s.ServerInWaag -and -not $s.ServerInPreW2k) { return New-OabDiagResult 'Bestätigt' $b }
               return New-OabDiagResult 'Ausgeschlossen' $b } }

        @{ Id = 'R10'; Bereich = 'Token'; Hypothese = 'Token des Computerkontos älter als die letzte Gruppenänderung'; DependsOn = 'R09'
           Logs = 'Exchange: System 6005/6006 (Bootzeiten)'
           TS   = 'klist -li 0x3e7 auf dem generierenden Server; Bootzeit gegen whenChanged der Gruppen'
           Fix  = 'manuell: Neustart des generierenden Servers im Wartungsfenster (oder klist -li 0x3e7 purge + Dienstneustart)'
           Test = { param($s)
               if ($null -eq $s.GroupChangedAfterBoot) { return New-OabDiagResult 'Ungeprüft' '' }
               $b = 'Boot {0:dd.MM. HH:mm}, letzte Gruppenänderung {1:dd.MM. HH:mm}' -f $s.LastBoot, $s.LastGroupChange
               if ($s.GroupChangedAfterBoot) { return New-OabDiagResult 'Verdacht' ($b + ' (Ticket-Purge nicht erkennbar)') }
               return New-OabDiagResult 'Ausgeschlossen' $b } }

        @{ Id = 'R11'; Bereich = 'DC-Härtung'; Hypothese = 'Remote-SAM-Aufrufe des Exchange-Servers werden auf den DCs abgelehnt'; DependsOn = 'R01'
           Logs = 'DC: System 16965/16969 (abgelehnt), 16966-16968 (Audit-Modus)'
           TS   = 'Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa -Name RestrictRemoteSam (je DC)'
           Fix  = 'manuell per GPO: Exchange Servers in "Network access: Restrict clients allowed to make remote calls to SAM" aufnehmen'
           Test = { param($s)
               if ($s.SamRestricted -and $s.Sam16965 -gt 0) { return New-OabDiagResult 'Bestätigt' ('{0} Ablehnungs-Events; {1}' -f $s.Sam16965, $s.SamDetail) }
               if ($s.SamRestricted) { return New-OabDiagResult 'Verdacht' ('Richtlinie schließt Exchange aus, keine Events im Zeitraum; ' + $s.SamDetail) }
               if ($s.Sam16965 -gt 0) { return New-OabDiagResult 'Verdacht' ('{0} Ablehnungs-Events auf DCs, Richtlinie nicht ausgewertet' -f $s.Sam16965) }
               if ($null -eq $s.SamRestricted) { return New-OabDiagResult 'Ungeprüft' 'Registry der DCs nicht gelesen (kein DC angegeben, -SkipDcRegistry oder nicht erreichbar)' }
               return New-OabDiagResult 'Ausgeschlossen' $s.SamDetail } }

        @{ Id = 'R12'; Bereich = 'Replikation'; Hypothese = 'ACL des Kontos ist nicht auf allen DCs identisch'; DependsOn = 'R04'
           Logs = 'DC: Directory Service 1311/2042/2087'
           TS   = 'repadmin /showobjmeta * "<UserDn>"; repadmin /replsummary'
           Fix  = 'manuell: repadmin /syncall /AdeP, Replikationsfehler beheben'
           Test = { param($s)
               if ($null -eq $s.AclConsistent) { return New-OabDiagResult 'Ungeprüft' 'Vergleich braucht mindestens zwei mit -DomainController angegebene DCs' }
               if (-not $s.AclConsistent) { return New-OabDiagResult 'Bestätigt' $s.AclDetail }
               return New-OabDiagResult 'Ausgeschlossen' $s.AclDetail } }

        @{ Id = 'R13'; Bereich = 'Konnektivität'; Hypothese = 'Secure Channel oder DC-Erreichbarkeit des Exchange-Servers gestört'; DependsOn = ''
           Logs = 'Exchange: System 5719, 40960/40961; Application 2070/2102/2103/2114. DC: System 5722/5805'
           TS   = 'Test-ComputerSecureChannel -Verbose; nltest /sc_verify:<Domäne>; Get-ExchangeServer <Server> -Status | fl Current*'
           Fix  = 'manuell: Test-ComputerSecureChannel -Repair, DNS/Standort prüfen'
           Test = { param($s)
               if ($s.ConnectivityEvents -gt 0) { return New-OabDiagResult 'Verdacht' $s.ConnectivityDetail }
               if ($s.ConnLogFailed) { return New-OabDiagResult 'Ungeprüft' 'mindestens ein Eventlog nicht lesbar' }
               return New-OabDiagResult 'Ausgeschlossen' 'keine passenden Events' } }

        @{ Id = 'R14'; Bereich = 'Authentifizierung'; Hypothese = 'NTLM wird blockiert (betrifft auch Anmeldeaufforderungen bei versionsübergreifendem Zugriff)'; DependsOn = ''
           Logs = 'Exchange/DC: Microsoft-Windows-NTLM/Operational 4001-4004'
           TS   = 'Get-ItemProperty HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0 | fl Restrict*; LmCompatibilityLevel 2016 gegen SE vergleichen; Find-CBTExposure.ps1 (github.com/jahube/RC4-KerberosAudit); am Client Get-OutlookGPOAudit.ps1 (github.com/jahube/GPO_Report_Outlook)'
           Fix  = 'manuell per GPO: NTLM-Ausnahmen bzw. einheitliche Richtlinie'
           Test = { param($s)
               if ($s.NtlmBlockEvents -gt 0) { return New-OabDiagResult 'Verdacht' ('{0} Block-Events' -f $s.NtlmBlockEvents) }
               if ($s.NtlmLogFailed) { return New-OabDiagResult 'Ungeprüft' 'NTLM-Operational-Log nicht lesbar' }
               return New-OabDiagResult 'Ausgeschlossen' 'keine Block-Events (Log muss aktiv sein)' } }

        @{ Id = 'R15'; Bereich = 'Repro'; Hypothese = 'AuthzInitializeContextFromSid schlägt außerhalb von Exchange fehl'; DependsOn = 'R01'
           Logs = 'DC: System 16965; Security 4662'
           TS   = 'psexec -s powershell; Import-Module OabDiag; Test-OabDiagAuthz -Sid <SID> (auf dem generierenden Server)'
           Fix  = 'folgt aus R04-R12; bei Code 0 als SYSTEM: Restart-Service MSExchangeMailboxAssistants'
           Test = { param($s)
               if ($null -eq $s.AuthzCode) { return New-OabDiagResult 'Ungeprüft' '' }
               $ctx = '{0}, repräsentativ={1}' -f $s.AuthzIdentity, $s.AuthzRepresentative
               if ($s.AuthzCode -ne 0) { return New-OabDiagResult 'Bestätigt' ('Win32-Code {0}; {1}' -f $s.AuthzCode, $ctx) }
               if ($s.AuthzRepresentative) { return New-OabDiagResult 'Ausgeschlossen' ('Aufruf als SYSTEM erfolgreich; ' + $ctx) }
               return New-OabDiagResult 'Verdacht' ('erfolgreich, aber nicht als SYSTEM auf dem generierenden Server; ' + $ctx) } }

        @{ Id = 'R16'; Bereich = 'Verteilung'; Hypothese = 'OAB wird nicht über alle OAB-VDirs verteilt (GlobalWebDistributionEnabled aus)'; DependsOn = ''
           Logs = 'Exchange: IIS-Log und HttpProxy\Oab; Outlook "E-Mail-AutoKonfiguration testen"'
           TS   = 'Get-OfflineAddressBook | fl Name,GlobalWebDistributionEnabled,VirtualDirectories'
           Fix  = 'Set-OabDiagWebDistribution -Identity <OAB>'
           Test = { param($s)
               if ($null -eq $s.GwdAll) { return New-OabDiagResult 'Ungeprüft' '' }
               if (-not $s.GwdAll) { return New-OabDiagResult 'Bestätigt' $s.GwdDetail }
               return New-OabDiagResult 'Ausgeschlossen' 'alle OABs global verteilt' } }

        @{ Id = 'R17'; Bereich = 'Folge'; Hypothese = 'OAB-Dateien auf dem generierenden Server veraltet'; DependsOn = 'R01, R03'
           Logs = 'Exchange: Logging\OABGeneratorLog'
           TS   = 'Get-ChildItem "$env:ExchangeInstallPath\ClientAccess\OAB" -Recurse -File | sort LastWriteTime -Desc | select -First 5'
           Fix  = 'Invoke-OabDiagRegeneration (nach Behebung der Ursache)'
           Test = { param($s)
               if ($null -eq $s.FilesFresh) { return New-OabDiagResult 'Ungeprüft' '' }
               if (-not $s.FilesFresh) { return New-OabDiagResult 'Bestätigt' $s.FilesDetail }
               return New-OabDiagResult 'Ausgeschlossen' $s.FilesDetail } }

        @{ Id = 'R18'; Bereich = 'Zuweisung'; Hypothese = 'Datenbanken uneinheitlich einem OAB zugewiesen'; DependsOn = ''
           Logs = '-'
           TS   = 'Get-MailboxDatabase | ft Name,Server,OfflineAddressBook; Get-AddressBookPolicy | ft Name,OfflineAddressBook'
           Fix  = 'manuell: Set-MailboxDatabase <DB> -OfflineAddressBook <OAB>'
           Test = { param($s)
               if ($null -eq $s.MixedDbOab) { return New-OabDiagResult 'Ungeprüft' '' }
               if ($s.MixedDbOab) { return New-OabDiagResult 'Verdacht' $s.MixedDbDetail }
               return New-OabDiagResult 'Ausgeschlossen' 'einheitlich' } }
    )
}

function Get-OabDiagMatrix {
    <#
    .SYNOPSIS
        Evaluates all rules against the state and returns the isolation matrix (confirmed first).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$State)
    $order = @{ 'Bestätigt' = 0; 'Verdacht' = 1; 'Ungeprüft' = 2; 'Ausgeschlossen' = 3 }
    $rows  = New-Object System.Collections.Generic.List[object]
    foreach ($rule in (Get-OabDiagRule)) {
        $res = @{ S = 'Ungeprüft'; B = '' }
        try { $res = & $rule.Test $State } catch { $res = @{ S = 'Ungeprüft'; B = 'Regelfehler: ' + $_.Exception.Message } }
        $rows.Add([pscustomobject]@{
            Sort = $order[$res.S]; Id = $rule.Id; Bereich = $rule.Bereich; Hypothese = $rule.Hypothese
            Status = $res.S; Befund = $res.B; AbhaengigVon = $rule.DependsOn
            Troubleshooting = $rule.TS; Fix = $rule.Fix; Logs = $rule.Logs
        })
    }
    $texts = (Get-OabDiagConfig).Texts
    foreach ($row in $rows) { Set-OabDiagTextOverride -Row $row -Texts $texts }
    return @($rows | Sort-Object Sort, Id | Select-Object Id, Bereich, Hypothese, Status, Befund, AbhaengigVon, Troubleshooting, Fix, Logs)
}

function Invoke-OabDiagnostics {
    <#
    .SYNOPSIS
        Read-only end-to-end run: context -> events -> checks -> matrix. Writes CSV/JSON to OutputPath.
    .EXAMPLE
        Invoke-OabDiagnostics -Hours 72 -OutputPath C:\Temp\OabDiag | Format-Table Id,Status,Hypothese,Befund -Wrap
    #>
    [CmdletBinding()]
    param(
        [int]$Hours = (Get-OabDiagConfig).EventHours,
        [string]$OutputPath = (Join-Path $env:TEMP 'OabDiag'),
        [string]$Sid,
        # Domain controllers that may be contacted (event logs, RestrictRemoteSAM registry, ACL comparison).
        # Default: none, or the list OabDiag.DomainControllers of ExDiag.config.psd1.
        [string[]]$DomainController = @(),
        [switch]$IncludeSecurityLog,
        [switch]$SkipDcRegistry,
        [switch]$SkipAuthz
    )
    if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'

    Write-OabDiagLog 'Kontext ermitteln'
    $ctx = Get-OabDiagContext -Sid $Sid -DomainController $DomainController
    if (-not $ctx.ServerName) { throw 'Keine OABGen-Arbitration-Mailbox gefunden.' }
    Write-OabDiagLog ('Generierender Server: {0}, Konto: {1}' -f $ctx.ServerName, $ctx.UserSam)
    if (@($ctx.DomainControllers).Count -eq 0) {
        Write-OabDiagLog ('Kein Domain Controller angegeben: DC-Eventlogs, RestrictRemoteSAM und ACL-Vergleich bleiben ungeprüft. Exchange nutzt derzeit: {0}' -f ($ctx.ExchangeDcs -join ', ')) 'WARN'
    }
    else { Write-OabDiagLog ('Abgefragte Domain Controller: {0}' -f ($ctx.DomainControllers -join ', ')) }

    Write-OabDiagLog ('Events der letzten {0} Stunden einsammeln' -f $Hours)
    $ev = Get-OabDiagEvents -ExchangeServer $ctx.ServerName -DomainController $ctx.DomainControllers -Hours $Hours -IncludeSecurityLog:$IncludeSecurityLog

    Write-OabDiagLog 'Prüfungen ausführen'
    $state = Get-OabDiagState -Context $ctx -EventData $ev -SkipDcRegistry:$SkipDcRegistry -SkipAuthz:$SkipAuthz

    $matrix = Get-OabDiagMatrix -State $state
    $matrix | Export-Csv -Path (Join-Path $OutputPath "OabDiag-Matrix-$stamp.csv") -Delimiter ';' -Encoding UTF8 -NoTypeInformation
    $ev.Events | Sort-Object Time | Export-Csv -Path (Join-Path $OutputPath "OabDiag-Events-$stamp.csv") -Delimiter ';' -Encoding UTF8 -NoTypeInformation
    $state | ConvertTo-Json -Depth 4 | Set-Content -Path (Join-Path $OutputPath "OabDiag-State-$stamp.json") -Encoding UTF8

    foreach ($e in $state.Errors) { Write-OabDiagLog $e 'WARN' }
    Write-OabDiagLog ('Ausgabe in {0}' -f $OutputPath)
    return $matrix
}

#endregion

#region ---------- fixes (before/after snapshot + confirmation) ----------

function Enable-OabDiagInheritance {
    <#
    .SYNOPSIS
        Re-enables ACL inheritance on one AD object. Snapshot of the SDDL before and after; prompts for confirmation.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][string]$DistinguishedName,
        [string]$OutputPath = (Join-Path $env:TEMP 'OabDiag')
    )
    Import-Module ActiveDirectory -ErrorAction Stop
    $bp     = New-OabDiagBackupPath -OutputPath $OutputPath -Action 'EnableInheritance'
    $before = Get-OabDiagAclInfo -DistinguishedName $DistinguishedName
    Save-OabDiagSnapshot -BackupPath $bp -Action 'EnableInheritance' -Stage before -Data ($before | Select-Object DistinguishedName, Sddl, InheritanceEnabled, AdminCount) | Out-Null
    if ($before.InheritanceEnabled) { Write-OabDiagLog 'Vererbung ist bereits aktiv - keine Änderung.'; return }
    if (-not $PSCmdlet.ShouldProcess($DistinguishedName, 'ACL-Vererbung aktivieren (explizite Einträge bleiben erhalten)')) { return }
    $path = 'AD:\' + $DistinguishedName
    $acl  = Get-Acl -Path $path
    $acl.SetAccessRuleProtection($false, $true)
    Set-Acl -Path $path -AclObject $acl
    $after = Get-OabDiagAclInfo -DistinguishedName $DistinguishedName
    Save-OabDiagSnapshot -BackupPath $bp -Action 'EnableInheritance' -Stage after -Data ($after | Select-Object DistinguishedName, Sddl, InheritanceEnabled, AdminCount) | Out-Null
    Write-OabDiagLog ('Vererbung aktiv: {0}. Rückweg: Restore-OabDiagAcl -BackupFile "{1}"' -f $after.InheritanceEnabled, (Join-Path $bp 'EnableInheritance_before.json'))
}

function Add-OabDiagTokenGroupsAce {
    <#
    .SYNOPSIS
        Restores the default ACE at the domain head: WAAG - ReadProperty tokenGroupsGlobalAndUniversal for user objects.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param([string]$OutputPath = (Join-Path $env:TEMP 'OabDiag'))
    Import-Module ActiveDirectory -ErrorAction Stop
    $dn     = (Get-ADDomain).DistinguishedName
    $bp     = New-OabDiagBackupPath -OutputPath $OutputPath -Action 'AddTokenGroupsAce'
    $before = Get-OabDiagAclInfo -DistinguishedName $dn
    Save-OabDiagSnapshot -BackupPath $bp -Action 'AddTokenGroupsAce' -Stage before -Data ($before | Select-Object DistinguishedName, Sddl) | Out-Null
    if (Test-OabDiagDomainHeadAce -SecurityDescriptor $before.SecurityDescriptor) { Write-OabDiagLog 'Eintrag ist bereits vorhanden - keine Änderung.'; return }
    if (-not $PSCmdlet.ShouldProcess($dn, 'WAAG: ReadProperty auf tokenGroupsGlobalAndUniversal (vererbt auf Benutzerobjekte) am Domänenkopf eintragen')) { return }
    $rule = New-Object System.DirectoryServices.ActiveDirectoryAccessRule(
        (New-Object System.Security.Principal.SecurityIdentifier($script:SidWaag)),
        [System.DirectoryServices.ActiveDirectoryRights]::ReadProperty,
        [System.Security.AccessControl.AccessControlType]::Allow,
        [guid]$script:TokenGroupsGuid,
        [System.DirectoryServices.ActiveDirectorySecurityInheritance]::Descendents,
        [guid]$script:UserClassGuid)
    $path = 'AD:\' + $dn
    $acl  = Get-Acl -Path $path
    $acl.AddAccessRule($rule)
    Set-Acl -Path $path -AclObject $acl
    $after = Get-OabDiagAclInfo -DistinguishedName $dn
    Save-OabDiagSnapshot -BackupPath $bp -Action 'AddTokenGroupsAce' -Stage after -Data ($after | Select-Object DistinguishedName, Sddl) | Out-Null
    Write-OabDiagLog ('Eintrag vorhanden: {0}' -f (Test-OabDiagDomainHeadAce -SecurityDescriptor $after.SecurityDescriptor))
}

function Restore-OabDiagAcl {
    <#
    .SYNOPSIS
        Writes the DACL from a "before" snapshot back to the object (rollback for the two ACL fixes).
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][string]$BackupFile,
        [string]$OutputPath = (Join-Path $env:TEMP 'OabDiag')
    )
    Import-Module ActiveDirectory -ErrorAction Stop
    $snap = Get-Content -Path $BackupFile -Raw | ConvertFrom-Json
    $dn   = $snap.Data.DistinguishedName
    if (-not $dn -or -not $snap.Data.Sddl) { throw 'Snapshot enthält keine ACL.' }
    # the state that is about to be replaced is saved as well, so that a restore can itself be undone
    $bp     = New-OabDiagBackupPath -OutputPath $OutputPath -Action 'RestoreAcl'
    $before = Get-OabDiagAclInfo -DistinguishedName $dn
    Save-OabDiagSnapshot -BackupPath $bp -Action 'RestoreAcl' -Stage before -Data ($before | Select-Object DistinguishedName, Sddl, InheritanceEnabled, AdminCount) | Out-Null
    if (-not $PSCmdlet.ShouldProcess($dn, ('DACL aus Snapshot vom {0} zurückschreiben' -f $snap.Time))) { return }
    $path = 'AD:\' + $dn
    $acl  = Get-Acl -Path $path
    $acl.SetSecurityDescriptorSddlForm($snap.Data.Sddl, [System.Security.AccessControl.AccessControlSections]::Access)
    Set-Acl -Path $path -AclObject $acl
    $after = Get-OabDiagAclInfo -DistinguishedName $dn
    Save-OabDiagSnapshot -BackupPath $bp -Action 'RestoreAcl' -Stage after -Data ($after | Select-Object DistinguishedName, Sddl, InheritanceEnabled, AdminCount) | Out-Null
    Write-OabDiagLog ('DACL zurückgeschrieben: {0}. Stand davor: {1}' -f $dn, (Join-Path $bp 'RestoreAcl_before.json'))
}

function Add-OabDiagWaagMember {
    <#
    .SYNOPSIS
        Adds the "Exchange Servers" group to the Windows Authorization Access Group. Member list before/after is saved.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [string]$Member = 'Exchange Servers',
        [string]$OutputPath = (Join-Path $env:TEMP 'OabDiag')
    )
    Import-Module ActiveDirectory -ErrorAction Stop
    $bp  = New-OabDiagBackupPath -OutputPath $OutputPath -Action 'AddWaagMember'
    $grp = @(Get-ADGroup -Filter ("Name -eq '{0}'" -f $Member))
    if ($grp.Count -ne 1) { throw ("Gruppe '{0}' nicht eindeutig gefunden." -f $Member) }
    $before = @((Get-ADGroup -Identity $script:SidWaag -Properties member).member)
    Save-OabDiagSnapshot -BackupPath $bp -Action 'AddWaagMember' -Stage before -Data @{ Group = $script:SidWaag; Members = $before } | Out-Null
    if ($before -contains $grp[0].DistinguishedName) { Write-OabDiagLog 'Bereits Mitglied - keine Änderung.'; return }
    if (-not $PSCmdlet.ShouldProcess('Windows Authorization Access Group', ("Mitglied '{0}' aufnehmen" -f $Member))) { return }
    Add-ADGroupMember -Identity $script:SidWaag -Members $grp[0] -Confirm:$false
    $after = @((Get-ADGroup -Identity $script:SidWaag -Properties member).member)
    Save-OabDiagSnapshot -BackupPath $bp -Action 'AddWaagMember' -Stage after -Data @{ Group = $script:SidWaag; Members = $after } | Out-Null
    Write-OabDiagLog 'Aufgenommen. Wirksam erst mit neuem Token: generierenden Server neu starten.'
}

function Set-OabDiagWebDistribution {
    <#
    .SYNOPSIS
        Clears the fixed VDir list and enables global web distribution for one OAB. Config before/after is saved.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory)][string]$Identity,
        [string]$OutputPath = (Join-Path $env:TEMP 'OabDiag')
    )
    $bp  = New-OabDiagBackupPath -OutputPath $OutputPath -Action 'SetWebDistribution'
    $get = {
        $o = Get-OfflineAddressBook -Identity $Identity
        @{ Name = $o.Name; GlobalWebDistributionEnabled = $o.GlobalWebDistributionEnabled
           VirtualDirectories = @($o.VirtualDirectories | Out-String -Stream); GeneratingMailbox = [string]$o.GeneratingMailbox }
    }
    $before = & $get
    Save-OabDiagSnapshot -BackupPath $bp -Action 'SetWebDistribution' -Stage before -Data $before | Out-Null
    if ($before.GlobalWebDistributionEnabled) { Write-OabDiagLog 'Globale Verteilung ist bereits aktiv - keine Änderung.'; return }
    if (-not $PSCmdlet.ShouldProcess($Identity, 'VirtualDirectories leeren und GlobalWebDistributionEnabled einschalten')) { return }
    Set-OfflineAddressBook -Identity $Identity -VirtualDirectories $null -GlobalWebDistributionEnabled $true -Confirm:$false
    Save-OabDiagSnapshot -BackupPath $bp -Action 'SetWebDistribution' -Stage after -Data (& $get) | Out-Null
}

function Invoke-OabDiagRegeneration {
    <#
    .SYNOPSIS
        Triggers OAB generation and waits for Event 17002 (success) or 17004 (failure) on the generating server.
    #>
    [CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
    param(
        [Parameter(Mandatory)][string]$Identity,
        [Parameter(Mandatory)][string]$ExchangeServer,
        [int]$TimeoutMinutes = 15
    )
    if (-not $PSCmdlet.ShouldProcess($Identity, 'OAB-Generierung anstoßen')) { return }
    $start = Get-Date
    Update-OfflineAddressBook -Identity $Identity
    $deadline = $start.AddMinutes($TimeoutMinutes)
    $text = @{ 17002 = 'Erfolg'; 17004 = 'Fehler' }
    while ((Get-Date) -lt $deadline) {
        Start-Sleep -Seconds 30
        $hits = @()
        try { $hits = @(Get-WinEvent -ComputerName $ExchangeServer -FilterHashtable @{ LogName = 'Application'; Id = 17002, 17004; StartTime = $start } -ErrorAction Stop) } catch { }
        if ($hits.Count -gt 0) {
            $hit = $hits[0]
            return [pscustomobject]@{ Result = $text[[int]$hit.Id]; EventId = $hit.Id; Time = $hit.TimeCreated; Waited = ((Get-Date) - $start) }
        }
    }
    return [pscustomobject]@{ Result = 'Timeout'; EventId = $null; Time = $null; Waited = ((Get-Date) - $start) }
}

#endregion

Export-ModuleMember -Function Invoke-OabDiagnostics, Get-OabDiagContext, Get-OabDiagEvents, Get-OabDiagState, Get-OabDiagMatrix,
    Test-OabDiagAuthz, Enable-OabDiagInheritance, Add-OabDiagTokenGroupsAce, Restore-OabDiagAcl, Add-OabDiagWaagMember,
    Set-OabDiagWebDistribution, Invoke-OabDiagRegeneration
