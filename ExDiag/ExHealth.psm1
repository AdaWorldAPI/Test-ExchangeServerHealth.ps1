#requires -Version 5.1
<#
    ExHealth.psm1 - runtime health of Exchange 2016 / 2019 / SE servers and import of HealthChecker results.

    Collectors : Get-ExHealthService, Get-ExHealthComponent, Get-ExHealthSet, Get-ExHealthQueue,
                 Get-ExHealthDatabaseCopy, Get-ExHealthReplication, Get-ExHealthDagNetwork, Get-ExHealthMapi, Get-ExHealthRuntime
    Analysis   : Get-ExHealthFinding            (pure function on the runtime data)
    Import     : Import-ExHealthChecker         (reads HealthChecker-*.xml, returns flagged rows as findings)

    Everything here is read-only. Finding objects have the same shape as in ExDiag.psm1.
    Requires the Exchange cmdlets in the session (see Initialize-ExDiagSession in ExDiag.psm1).
#>

Set-StrictMode -Version 2.0

$script:Config = $null

function Get-ExHealthConfig {
    # Built-in defaults, overridden by the section 'ExHealth' and by 'Texts' of ExDiag.config.psd1 next to the module.
    if ($null -ne $script:Config) { return $script:Config }
    $cfg = @{
        QueueWarn = 80; QueueHigh = 100; CopyQueueWarn = 8; ReplayQueueWarn = 100
        DefaultInactiveComponents = @('ForwardSyncDaemon', 'ProvisioningRps')
        OkCopyStatus = @('Mounted', 'Healthy')
        OkIndexState = @('Healthy', 'NotApplicable', 'Disabled', 'AutoSuspended', '')
        HcMaxDetailLength = 600
        DagNetworkIgnorePattern = 'iscsi|backup|storage'
        Texts = @{}
    }
    $file = Join-Path $PSScriptRoot 'ExDiag.config.psd1'
    if (Test-Path $file) {
        try {
            $data = Import-PowerShellDataFile -Path $file -ErrorAction Stop
            if ($data.ContainsKey('ExHealth') -and $data['ExHealth']) {
                foreach ($k in @($data['ExHealth'].Keys)) { $cfg[$k] = $data['ExHealth'][$k] }
            }
            if ($data.ContainsKey('Texts') -and $data['Texts']) { $cfg.Texts = $data['Texts'] }
        }
        catch { Write-Warning ('ExDiag.config.psd1 nicht lesbar, Standardwerte gelten: ' + $_.Exception.Message) }
    }
    $script:Config = $cfg
    return $cfg
}

function Set-ExHealthTextOverride {
    # Replaces Troubleshooting / Fix / Logs of one finding row with the texts configured for its Id.
    param($Row, $Texts)
    if ($null -eq $Texts -or -not $Texts.ContainsKey($Row.Id)) { return }
    $t = $Texts[$Row.Id]
    foreach ($k in 'Troubleshooting', 'Fix', 'Logs') {
        if ($t.ContainsKey($k)) { $Row.$k = [string]$t[$k] }
    }
}

#region ---------- helpers ----------

function Read-ExHealthProp {
    param($InputObject, [string]$Name)
    if ($null -eq $InputObject) { return $null }
    $p = $InputObject.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

function Join-ExHealthValue {
    param($Value)
    $list = New-Object System.Collections.Generic.List[string]
    foreach ($v in @($Value)) {
        if ($null -eq $v) { continue }
        $t = [string]$v
        if ($t) { $list.Add($t) }
    }
    return ($list -join ',')
}

function New-ExHealthFinding {
    param([string]$Id, [string]$Bereich, [string]$Pruefung, [string]$Status, [string]$Befund,
          [string]$Troubleshooting = '', [string]$Fix = '-', [string]$Logs = '-')
    return [pscustomobject]@{
        Id = $Id; Bereich = $Bereich; Pruefung = $Pruefung; Status = $Status; Befund = $Befund
        Troubleshooting = $Troubleshooting; Fix = $Fix; Logs = $Logs
    }
}

function Invoke-ExHealthPerServer {
    # Runs one cmdlet call per server (small, known list) and collects rows and errors.
    param([string[]]$Server, [scriptblock]$Query, [string]$Label)
    $rows   = New-Object System.Collections.Generic.List[object]
    $errors = New-Object System.Collections.Generic.List[string]
    foreach ($s in $Server) {
        try { foreach ($r in @(& $Query $s)) { if ($null -ne $r) { $rows.Add($r) } } }
        catch { $errors.Add(('{0} {1}: {2}' -f $Label, $s, $_.Exception.Message)) }
    }
    return [pscustomobject]@{ Rows = $rows.ToArray(); Errors = $errors }
}

#endregion

#region ---------- collectors ----------

function Get-ExHealthService {
    <# .SYNOPSIS  Test-ServiceHealth per server: required services per role. #>
    [CmdletBinding()] param([Parameter(Mandatory)][string[]]$Server)
    return Invoke-ExHealthPerServer -Server $Server -Label 'Test-ServiceHealth' -Query {
        param($s)
        foreach ($x in @(Test-ServiceHealth -Server $s -ErrorAction Stop)) {
            [pscustomobject]@{
                Server = $s; Role = [string](Read-ExHealthProp $x 'Role')
                RequiredServicesRunning = [bool](Read-ExHealthProp $x 'RequiredServicesRunning')
                ServicesNotRunning = Join-ExHealthValue (Read-ExHealthProp $x 'ServicesNotRunning')
            }
        }
    }
}

function Get-ExHealthComponent {
    <# .SYNOPSIS  Server component states (maintenance mode, deactivated components). #>
    [CmdletBinding()] param([Parameter(Mandatory)][string[]]$Server)
    return Invoke-ExHealthPerServer -Server $Server -Label 'Get-ServerComponentState' -Query {
        param($s)
        foreach ($x in @(Get-ServerComponentState -Identity $s -ErrorAction Stop)) {
            [pscustomobject]@{ Server = $s; Component = [string](Read-ExHealthProp $x 'Component'); State = [string](Read-ExHealthProp $x 'State') }
        }
    }
}

function Get-ExHealthSet {
    <# .SYNOPSIS  Managed Availability health sets that are not healthy. #>
    [CmdletBinding()] param([Parameter(Mandatory)][string[]]$Server)
    return Invoke-ExHealthPerServer -Server $Server -Label 'Get-HealthReport' -Query {
        param($s)
        foreach ($x in @(Get-HealthReport -Identity $s -ErrorAction Stop)) {
            $alert = [string](Read-ExHealthProp $x 'AlertValue')
            if ($alert -eq 'Healthy' -or $alert -eq 'Disabled') { continue }
            [pscustomobject]@{
                Server = $s; HealthSet = [string](Read-ExHealthProp $x 'HealthSet'); AlertValue = $alert
                State = [string](Read-ExHealthProp $x 'State'); LastTransitionTime = Read-ExHealthProp $x 'LastTransitionTime'
            }
        }
    }
}

function Get-ExHealthQueue {
    <# .SYNOPSIS  Transport queues per server (shadow redundancy queues left out). #>
    [CmdletBinding()] param([Parameter(Mandatory)][string[]]$Server)
    return Invoke-ExHealthPerServer -Server $Server -Label 'Get-Queue' -Query {
        param($s)
        foreach ($x in @(Get-Queue -Server $s -ErrorAction Stop)) {
            $type = [string](Read-ExHealthProp $x 'DeliveryType')
            if ($type -match 'ShadowRedundancy') { continue }
            [pscustomobject]@{
                Server = $s; Queue = [string](Read-ExHealthProp $x 'Identity'); DeliveryType = $type
                Status = [string](Read-ExHealthProp $x 'Status'); MessageCount = [int](Read-ExHealthProp $x 'MessageCount')
                NextHopDomain = [string](Read-ExHealthProp $x 'NextHopDomain'); LastError = [string](Read-ExHealthProp $x 'LastError')
            }
        }
    }
}

function Get-ExHealthDatabaseCopy {
    <# .SYNOPSIS  Database copy status per server: mount state, copy/replay queue, content index. #>
    [CmdletBinding()] param([Parameter(Mandatory)][string[]]$Server)
    return Invoke-ExHealthPerServer -Server $Server -Label 'Get-MailboxDatabaseCopyStatus' -Query {
        param($s)
        foreach ($x in @(Get-MailboxDatabaseCopyStatus -Server $s -ErrorAction Stop)) {
            [pscustomobject]@{
                Server = $s; Copy = [string](Read-ExHealthProp $x 'Name'); Status = [string](Read-ExHealthProp $x 'Status')
                CopyQueueLength = [int](Read-ExHealthProp $x 'CopyQueueLength'); ReplayQueueLength = [int](Read-ExHealthProp $x 'ReplayQueueLength')
                ContentIndexState = [string](Read-ExHealthProp $x 'ContentIndexState')
                ActivationPreference = Read-ExHealthProp $x 'ActivationPreference'
                ReplayLagConfigured = ([string](Read-ExHealthProp $x 'ReplayLagStatus') -match 'Enabled:True')
            }
        }
    }
}

function Get-ExHealthReplication {
    <# .SYNOPSIS  Test-ReplicationHealth for DAG members. #>
    [CmdletBinding()] param([Parameter(Mandatory)][string[]]$Server)
    $members = New-Object System.Collections.Generic.List[string]
    $wanted  = @{}
    foreach ($s in $Server) { $wanted[$s.ToLower()] = $true }
    foreach ($m in @(Get-MailboxServer)) {
        $name = [string](Read-ExHealthProp $m 'Name')
        if (-not $wanted.ContainsKey($name.ToLower())) { continue }
        if ([string](Read-ExHealthProp $m 'DatabaseAvailabilityGroup')) { $members.Add($name) }
    }
    if ($members.Count -eq 0) { return [pscustomobject]@{ Rows = @(); Errors = (New-Object System.Collections.Generic.List[string]) } }
    return Invoke-ExHealthPerServer -Server $members.ToArray() -Label 'Test-ReplicationHealth' -Query {
        param($s)
        foreach ($x in @(Test-ReplicationHealth -Identity $s -ErrorAction Stop)) {
            [pscustomobject]@{
                Server = $s; Check = [string](Read-ExHealthProp $x 'Check'); Result = [string](Read-ExHealthProp $x 'Result')
                Error = [string](Read-ExHealthProp $x 'Error')
            }
        }
    }
}

function ConvertTo-ExHealthNetworkItem {
    # Subnet or interface of a DAG network -> text and state. Works for live objects, deserialized objects
    # and the string form ({10.0.0.0/24,Up} / {SERVER,Up,10.0.0.5}).
    param($Item, [string[]]$Property)
    $vals = New-Object System.Collections.Generic.List[string]
    foreach ($p in $Property) {
        $v = Read-ExHealthProp $Item $p
        if ($null -ne $v -and [string]$v) { $vals.Add([string]$v) }
    }
    $state = [string](Read-ExHealthProp $Item 'State')
    $text  = $vals -join ','
    if ($vals.Count -eq 0) {
        $text = ([string]$Item).Trim('{', '}', ' ')
        if ($text -match '(?i)(^|,)\s*(Up|Down|Misconfigured|Unknown|Unreachable|Failed|Unavailable)\s*(,|$)') { $state = $Matches[2] }
    }
    return [pscustomobject]@{ Text = $text; State = $state }
}

function Get-ExHealthDagNetwork {
    <#
    .SYNOPSIS
        DAG networks of every DAG that has one of the given servers as member: roles (MAPI / replication / ignored),
        subnets and interfaces with their state.
    #>
    [CmdletBinding()] param([Parameter(Mandatory)][string[]]$Server)
    $rows   = New-Object System.Collections.Generic.List[object]
    $errors = New-Object System.Collections.Generic.List[string]
    $wanted = @{}
    foreach ($s in $Server) { $wanted[$s.ToLower()] = $true }
    $dags = @()
    try { $dags = @(Get-DatabaseAvailabilityGroup -ErrorAction Stop) }
    catch { $errors.Add('Get-DatabaseAvailabilityGroup: ' + $_.Exception.Message) }
    foreach ($dag in $dags) {
        $dagName = [string](Read-ExHealthProp $dag 'Name')
        $members = New-Object System.Collections.Generic.List[string]
        $match = $false
        foreach ($m in @(Read-ExHealthProp $dag 'Servers')) {
            if ($null -eq $m) { continue }
            $n = [string](Read-ExHealthProp $m 'Name')
            if (-not $n) { $n = [string]$m }
            $n = ($n -split '/')[-1]
            $members.Add($n)
            if ($wanted.ContainsKey($n.ToLower())) { $match = $true }
        }
        if (-not $match) { continue }
        $manual = [bool](Read-ExHealthProp $dag 'ManualDagNetworkConfiguration')
        $nets = @()
        try { $nets = @(Get-DatabaseAvailabilityGroupNetwork -Identity $dagName -ErrorAction Stop) }
        catch { $errors.Add(('Get-DatabaseAvailabilityGroupNetwork {0}: {1}' -f $dagName, $_.Exception.Message)); continue }
        if ($nets.Count -eq 0) { $errors.Add(('Get-DatabaseAvailabilityGroupNetwork {0}: keine Netzwerke geliefert' -f $dagName)); continue }
        foreach ($net in $nets) {
            $subText = New-Object System.Collections.Generic.List[string]; $subBad = New-Object System.Collections.Generic.List[string]
            $ifText  = New-Object System.Collections.Generic.List[string]; $ifBad  = New-Object System.Collections.Generic.List[string]
            $unread = 0; $ifCount = 0
            foreach ($x in @(Read-ExHealthProp $net 'Subnets')) {
                if ($null -eq $x) { continue }
                $i = ConvertTo-ExHealthNetworkItem -Item $x -Property 'SubnetId', 'State'
                $subText.Add($i.Text)
                if (-not $i.State) { $unread++ } elseif ($i.State -ne 'Up') { $subBad.Add($i.Text) }
            }
            foreach ($x in @(Read-ExHealthProp $net 'Interfaces')) {
                if ($null -eq $x) { continue }
                $i = ConvertTo-ExHealthNetworkItem -Item $x -Property 'NodeName', 'State', 'IPAddress'
                $ifText.Add($i.Text); $ifCount++
                if (-not $i.State) { $unread++ } elseif ($i.State -ne 'Up') { $ifBad.Add($i.Text) }
            }
            $rows.Add([pscustomobject]@{
                Dag = $dagName; Network = [string](Read-ExHealthProp $net 'Name'); Members = $members.Count
                ManualDagNetworkConfiguration = $manual
                MapiAccessEnabled = [bool](Read-ExHealthProp $net 'MapiAccessEnabled')
                ReplicationEnabled = [bool](Read-ExHealthProp $net 'ReplicationEnabled')
                IgnoreNetwork = [bool](Read-ExHealthProp $net 'IgnoreNetwork')
                Subnets = ($subText -join ' | '); SubnetsNotUp = ($subBad -join ' | ')
                Interfaces = ($ifText -join ' | '); InterfacesNotUp = ($ifBad -join ' | ')
                InterfaceCount = $ifCount; StateUnread = $unread
                Description = [string](Read-ExHealthProp $net 'Description')
            })
        }
    }
    return [pscustomobject]@{ Rows = $rows.ToArray(); Errors = $errors }
}

function Get-ExHealthMapi {
    <# .SYNOPSIS  Test-MAPIConnectivity per server (logs on to the system mailbox of each mounted database). #>
    [CmdletBinding()] param([Parameter(Mandatory)][string[]]$Server)
    return Invoke-ExHealthPerServer -Server $Server -Label 'Test-MAPIConnectivity' -Query {
        param($s)
        foreach ($x in @(Test-MAPIConnectivity -Server $s -ErrorAction Stop)) {
            [pscustomobject]@{
                Server = $s; Database = [string](Read-ExHealthProp $x 'Database'); Result = [string](Read-ExHealthProp $x 'Result')
                Error = [string](Read-ExHealthProp $x 'Error')
            }
        }
    }
}

function Get-ExHealthRuntime {
    <# .SYNOPSIS  Runs all runtime collectors for the given servers. Read-only. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$Server, [switch]$SkipMapi)
    # Failed: per collector the number of servers whose query could not be executed (not: returned nothing)
    $rt = @{ Errors = New-Object System.Collections.Generic.List[string]; Mapi = @(); Failed = @{} }
    $steps = @(
        @{ K = 'Services';    F = { param($s) Get-ExHealthService -Server $s } }
        @{ K = 'Components';  F = { param($s) Get-ExHealthComponent -Server $s } }
        @{ K = 'HealthSets';  F = { param($s) Get-ExHealthSet -Server $s } }
        @{ K = 'Queues';      F = { param($s) Get-ExHealthQueue -Server $s } }
        @{ K = 'Copies';      F = { param($s) Get-ExHealthDatabaseCopy -Server $s } }
        @{ K = 'Replication'; F = { param($s) Get-ExHealthReplication -Server $s } }
        @{ K = 'DagNetworks'; F = { param($s) Get-ExHealthDagNetwork -Server $s } }
    )
    if (-not $SkipMapi) { $steps += @{ K = 'Mapi'; F = { param($s) Get-ExHealthMapi -Server $s } } }
    foreach ($st in $steps) {
        Write-Host ('[{0}] [INFO] Laufzeit: {1}' -f (Get-Date -Format 'HH:mm:ss'), $st.K)
        $rt[$st.K] = @()
        try {
            $res = & $st.F $Server
            $rt[$st.K] = $res.Rows
            $rt.Failed[$st.K] = $res.Errors.Count
            foreach ($e in $res.Errors) { $rt.Errors.Add($e) }
        } catch { $rt.Failed[$st.K] = 1; $rt.Errors.Add(('{0}: {1}' -f $st.K, $_.Exception.Message)) }
    }
    $rt.MapiTested = (-not $SkipMapi)
    return $rt
}

#endregion

#region ---------- analysis ----------

function Get-ExHealthFinding {
    <#
    .SYNOPSIS
        Evaluates the runtime data. Pure function. Status: Bestätigt | Verdacht | Ungeprüft | Ausgeschlossen
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Runtime,
        [int]$QueueWarn = (Get-ExHealthConfig).QueueWarn,
        [int]$QueueHigh = (Get-ExHealthConfig).QueueHigh,
        [int]$CopyQueueWarn = (Get-ExHealthConfig).CopyQueueWarn,
        [int]$ReplayQueueWarn = (Get-ExHealthConfig).ReplayQueueWarn
    )
    $rt = $Runtime
    $f  = New-Object System.Collections.Generic.List[object]

    # H01 services
    $bad = New-Object System.Collections.Generic.List[string]
    foreach ($r in $rt.Services) { if (-not $r.RequiredServicesRunning) { $bad.Add(('{0}/{1}: {2}' -f $r.Server, $r.Role, $r.ServicesNotRunning)) } }
    $st = 'Ausgeschlossen'; if (@($rt.Services).Count -eq 0) { $st = 'Ungeprüft' }; if ($bad.Count -gt 0) { $st = 'Bestätigt' }
    $f.Add((New-ExHealthFinding 'H01' 'Dienste' 'Erforderliche Dienste laufen' $st ($bad -join ' ## ') 'Test-ServiceHealth -Server <Server>' 'manuell: Dienst starten, Ursache im Eventlog' 'System: Service Control Manager 7031/7034; Application: MSExchange*'))

    # H02 components (the components listed in DefaultInactiveComponents are inactive by default on-premises)
    $cfg = Get-ExHealthConfig
    $ignore = @{}
    foreach ($c in @($cfg.DefaultInactiveComponents)) { $ignore[[string]$c] = $true }
    $bad = New-Object System.Collections.Generic.List[string]
    $offline = $false
    foreach ($r in $rt.Components) {
        if ($r.State -eq 'Active') { continue }
        if ($ignore.ContainsKey($r.Component)) { continue }
        $bad.Add(('{0}/{1}={2}' -f $r.Server, $r.Component, $r.State))
        if ($r.Component -eq 'ServerWideOffline') { $offline = $true }
    }
    $st = 'Ausgeschlossen'; if (@($rt.Components).Count -eq 0) { $st = 'Ungeprüft' }
    if ($bad.Count -gt 0) { $st = 'Verdacht' }; if ($offline) { $st = 'Bestätigt' }
    $f.Add((New-ExHealthFinding 'H02' 'Komponenten' 'Alle Serverkomponenten aktiv (kein Wartungsmodus)' $st ($bad -join ', ') 'Get-ServerComponentState <Server> | ft Component,State; (Get-ServerComponentState <Server> -Component <C>).LocalStates' 'manuell: Set-ServerComponentState <Server> -Component <C> -State Active -Requester <Requester>' 'Application: MSExchange Common 2137 ff.'))

    # H03 health sets
    $bad = New-Object System.Collections.Generic.List[string]
    foreach ($r in $rt.HealthSets) { $bad.Add(('{0}/{1}={2}' -f $r.Server, $r.HealthSet, $r.AlertValue)) }
    $st = 'Ausgeschlossen'; if ($bad.Count -gt 0) { $st = 'Verdacht' }
    $f.Add((New-ExHealthFinding 'H03' 'Managed Availability' 'Alle Health Sets fehlerfrei' $st ($bad -join ', ') 'Get-HealthReport <Server> | ? AlertValue -ne Healthy; Get-ServerHealth <Server> -HealthSet <Set>' 'manuell: betroffenen Monitor/Probe auswerten' 'Microsoft-Exchange-ActiveMonitoring/ProbeResult, Microsoft-Exchange-ManagedAvailability/Monitoring'))

    # H04 queues
    $warn = New-Object System.Collections.Generic.List[string]
    $high = $false
    foreach ($r in $rt.Queues) {
        $problem = ($r.MessageCount -ge $QueueWarn) -or ($r.Status -eq 'Retry') -or ($r.Status -eq 'Suspended')
        if (-not $problem) { continue }
        $warn.Add(('{0}: {1} Nachrichten, {2}, {3}' -f $r.Queue, $r.MessageCount, $r.Status, $r.LastError))
        if ($r.MessageCount -ge $QueueHigh) { $high = $true }
    }
    $st = 'Ausgeschlossen'; if ($warn.Count -gt 0) { $st = 'Verdacht' }; if ($high) { $st = 'Bestätigt' }
    $f.Add((New-ExHealthFinding 'H04' 'Transport' ('Warteschlangen unter {0} Nachrichten und ohne Retry' -f $QueueWarn) $st ($warn -join ' ## ') 'Get-Queue -Server <Server> | ft Identity,Status,MessageCount,LastError' 'manuell: Retry-Queue, Ursache laut LastError' 'Message Tracking (GUI: github.com/jahube/Exchange-MessageTracking-GUI), Protokolle unter TransportRoles\Logs'))

    # H05 database copies
    $bad  = New-Object System.Collections.Generic.List[string]
    $fail = $false
    $okStatus = @{}; foreach ($v in @($cfg.OkCopyStatus)) { $okStatus[[string]$v] = $true }
    $okIndex  = @{}; foreach ($v in @($cfg.OkIndexState)) { $okIndex[[string]$v] = $true }
    foreach ($r in $rt.Copies) {
        $reasons = New-Object System.Collections.Generic.List[string]
        if (-not $okStatus.ContainsKey($r.Status)) { $reasons.Add('Status=' + $r.Status); $fail = $true }
        if ($r.CopyQueueLength -ge $CopyQueueWarn) { $reasons.Add('CopyQueue=' + $r.CopyQueueLength) }
        if (-not $r.ReplayLagConfigured -and $r.ReplayQueueLength -ge $ReplayQueueWarn) { $reasons.Add('ReplayQueue=' + $r.ReplayQueueLength) }
        if (-not $okIndex.ContainsKey($r.ContentIndexState)) { $reasons.Add('Index=' + $r.ContentIndexState) }
        if ($reasons.Count -gt 0) { $bad.Add(('{0}: {1}' -f $r.Copy, ($reasons -join ', '))) }
    }
    $st = 'Ausgeschlossen'; if (@($rt.Copies).Count -eq 0) { $st = 'Ungeprüft' }
    if ($bad.Count -gt 0) { $st = 'Verdacht' }; if ($fail) { $st = 'Bestätigt' }
    $f.Add((New-ExHealthFinding 'H05' 'Datenbanken' 'Datenbankkopien eingebunden bzw. fehlerfrei, Warteschlangen klein' $st ($bad -join ' ## ') 'Get-MailboxDatabaseCopyStatus -Server <Server> | ft Name,Status,CopyQueueLength,ReplayQueueLength,ContentIndexState' 'manuell: Resume-/Update-MailboxDatabaseCopy, Mount-Database' 'Application: MSExchangeRepl, MSExchangeIS; Microsoft-Exchange-HighAvailability/Operational'))

    # H06 replication health
    $bad = New-Object System.Collections.Generic.List[string]
    foreach ($r in $rt.Replication) { if ($r.Result -ne 'Passed') { $bad.Add(('{0}/{1}={2} {3}' -f $r.Server, $r.Check, $r.Result, $r.Error)) } }
    $st = 'Ausgeschlossen'; if (@($rt.Replication).Count -eq 0) { $st = 'Ungeprüft' }; if ($bad.Count -gt 0) { $st = 'Bestätigt' }
    $b = $bad -join ' ## '; if (@($rt.Replication).Count -eq 0) { $b = 'keine DAG-Mitglieder geprüft' }
    $f.Add((New-ExHealthFinding 'H06' 'DAG' 'Test-ReplicationHealth ohne Fehler' $st $b 'Test-ReplicationHealth -Identity <Server> | ft Check,Result,Error' 'manuell je nach Check (Cluster, Netzwerk, Kopierstatus)' 'Microsoft-Exchange-HighAvailability/Operational; FailoverClustering/Operational'))

    # H07 MAPI connectivity (result text is localised: Success / Erfolgreich)
    $bad = New-Object System.Collections.Generic.List[string]
    foreach ($r in $rt.Mapi) { if ($r.Result -notmatch 'Success|Erfolg') { $bad.Add(('{0}/{1}={2} {3}' -f $r.Server, $r.Database, $r.Result, $r.Error)) } }
    $st = 'Ausgeschlossen'; $b = $bad -join ' ## '
    if (-not $rt.MapiTested) { $st = 'Ungeprüft'; $b = 'übersprungen' }
    if ($bad.Count -gt 0) { $st = 'Bestätigt' }
    $f.Add((New-ExHealthFinding 'H07' 'Datenbanken' 'MAPI-Anmeldung an allen eingebundenen Datenbanken' $st $b 'Test-MAPIConnectivity -Server <Server>' 'manuell: Datenbank/Store prüfen' 'Application: MSExchangeIS'))

    # H08 DAG networks: state of subnets and interfaces, roles of the networks
    $dagRows = @()
    if ($rt.ContainsKey('DagNetworks')) { $dagRows = @($rt.DagNetworks) }
    $bad = New-Object System.Collections.Generic.List[string]
    $soft = New-Object System.Collections.Generic.List[string]
    $unsure = New-Object System.Collections.Generic.List[string]
    $info = New-Object System.Collections.Generic.List[string]
    $byDag = @{}
    foreach ($r in $dagRows) {
        if (-not $byDag.ContainsKey($r.Dag)) { $byDag[$r.Dag] = New-Object System.Collections.Generic.List[object] }
        $byDag[$r.Dag].Add($r)
    }
    $ignorePattern = [string]$cfg.DagNetworkIgnorePattern
    foreach ($dagName in $byDag.Keys) {
        $mapi = 0; $repl = 0; $active = 0; $manual = $false; $members = 0
        $roles = New-Object System.Collections.Generic.List[string]
        foreach ($r in $byDag[$dagName]) {
            $manual = $r.ManualDagNetworkConfiguration; $members = $r.Members
            $label = '{0}/{1}' -f $dagName, $r.Network
            if ($r.InterfacesNotUp) { $bad.Add(('{0}: Schnittstelle nicht Up: {1}' -f $label, $r.InterfacesNotUp)) }
            if ($r.SubnetsNotUp)    { $bad.Add(('{0}: Subnetz nicht Up: {1}' -f $label, $r.SubnetsNotUp)) }
            if ($r.StateUnread -gt 0) { $unsure.Add(('{0}: Zustand von {1} Subnetzen/Schnittstellen nicht lesbar' -f $label, $r.StateUnread)) }
            $role = New-Object System.Collections.Generic.List[string]
            if ($r.IgnoreNetwork) { $role.Add('ignoriert') }
            else {
                $active++
                if ($r.MapiAccessEnabled)  { $mapi++; $role.Add('MAPI') }
                if ($r.ReplicationEnabled) { $repl++; $role.Add('Replikation') }
                if (-not $r.MapiAccessEnabled -and -not $r.ReplicationEnabled) { $role.Add('ohne Rolle') }
                if ($ignorePattern -and ($r.Network + ' ' + $r.Description) -match $ignorePattern) {
                    $soft.Add(('{0}: Name deutet auf iSCSI/Backup, IgnoreNetwork ist nicht gesetzt' -f $label))
                }
                if ($r.MapiAccessEnabled -and $r.StateUnread -eq 0 -and $r.InterfaceCount -lt $r.Members) {
                    $soft.Add(('{0}: {1} Schnittstellen bei {2} DAG-Mitgliedern' -f $label, $r.InterfaceCount, $r.Members))
                }
            }
            $roles.Add(('{0} ({1})' -f $r.Network, ($role -join '+')))
        }
        if ($mapi -eq 0) { $soft.Add(('{0}: kein Netz mit MapiAccessEnabled' -f $dagName)) }
        if ($mapi -gt 1) { $soft.Add(('{0}: {1} Netze mit MapiAccessEnabled (Subnetze falsch zugeordnet oder Gateway/DNS-Registrierung auf der Replikationskarte)' -f $dagName, $mapi)) }
        if ($repl -eq 0) { $soft.Add(('{0}: kein Netz mit ReplicationEnabled' -f $dagName)) }
        $text = '{0}: {1}; {2} Mitglieder' -f $dagName, ($roles -join ', '), $members
        if ($active -eq 1 -and $mapi -eq 1 -and $repl -eq 1) { $text = $text + '; ein kombiniertes Netz für MAPI und Replikation' }
        if ($manual) { $text = $text + '; ManualDagNetworkConfiguration=True (Zuordnung von Hand gepflegt)' }
        $info.Add($text)
    }
    $st = 'Ausgeschlossen'
    if ($byDag.Count -eq 0) { $st = 'Info'; $info.Add('keine DAG-Netzwerke gelesen (keine DAG mit den geprüften Servern)') }
    if ($unsure.Count -gt 0) { $st = 'Ungeprüft' }; if ($soft.Count -gt 0) { $st = 'Verdacht' }; if ($bad.Count -gt 0) { $st = 'Bestätigt' }
    $f.Add((New-ExHealthFinding 'H08' 'DAG' 'DAG-Netzwerke: Subnetze und Schnittstellen Up, Rollen MAPI/Replikation plausibel' $st ((@($bad) + @($soft) + @($unsure) + @($info)) -join ' ## ') 'Get-DatabaseAvailabilityGroupNetwork | fl Identity,Subnets,Interfaces,MapiAccessEnabled,ReplicationEnabled,IgnoreNetwork; Get-DatabaseAvailabilityGroup | fl Name,ManualDagNetworkConfiguration; Get-ClusterNetwork | ft Name,Role,State,Address' 'manuell: Subnetz/Netzkarte korrigieren (Gateway und DNS-Registrierung nur im MAPI-Netz); Set-DatabaseAvailabilityGroupNetwork -ReplicationEnabled/-IgnoreNetwork (setzt ManualDagNetworkConfiguration voraus)' 'Microsoft-Windows-FailoverClustering/Operational 1127/1129/1130; Microsoft-Exchange-HighAvailability/Network; Application: MSExchangeRepl'))

    # A check whose collector failed for at least one server is not ruled out: without an observed
    # problem it stays unchecked.
    $failed = @{}
    if ($rt.ContainsKey('Failed') -and $rt.Failed) { $failed = $rt.Failed }
    $source = @{ H01 = 'Services'; H02 = 'Components'; H03 = 'HealthSets'; H04 = 'Queues'; H05 = 'Copies'; H06 = 'Replication'; H07 = 'Mapi'; H08 = 'DagNetworks' }
    foreach ($x in $f) {
        # H08 without DAG rows is Info; with a failed query that is no statement either
        if ($x.Status -ne 'Ausgeschlossen' -and -not ($x.Id -eq 'H08' -and $x.Status -eq 'Info')) { continue }
        $n = $failed[$source[$x.Id]]
        if ($null -eq $n -or $n -le 0) { continue }
        $x.Status = 'Ungeprüft'
        $x.Befund = 'Abfrage für {0} Server gescheitert, übrige ohne Befund' -f $n
        if ($x.Id -eq 'H08') { $x.Befund = '{0} DAG-Abfragen gescheitert, übrige ohne Befund' -f $n }
    }

    $order  = @{ 'Bestätigt' = 0; 'Verdacht' = 1; 'Ungeprüft' = 2; 'Info' = 3; 'Ausgeschlossen' = 4 }
    $sorted = New-Object System.Collections.Generic.List[object]
    foreach ($x in $f) { Set-ExHealthTextOverride -Row $x -Texts $cfg.Texts }
    foreach ($level in 0..4) { foreach ($x in $f) { if ($order[$x.Status] -eq $level) { $sorted.Add($x) } } }
    return $sorted.ToArray()
}

#endregion

#region ---------- HealthChecker import ----------

function Import-ExHealthChecker {
    <#
    .SYNOPSIS
        Reads the HealthChecker-*.xml files of a folder and returns the rows HealthChecker marked red or yellow.
    .DESCRIPTION
        HealthChecker exports its analysed result per server with Export-Clixml. The object carries
        HtmlServerValues['ServerDetails']: rows with Name, DetailValue, TableValue and Class (Red/Yellow/Green or empty).
        The same rows feed HealthChecker's own HTML report. The newest file per server is used.
        Returns .Rows (Server, Name, Severity, Detail) and .Findings (shape of the ExDiag finding table).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [int]$MaxDetailLength = (Get-ExHealthConfig).HcMaxDetailLength)
    $rows     = New-Object System.Collections.Generic.List[object]
    $findings = New-Object System.Collections.Generic.List[object]
    $errors   = New-Object System.Collections.Generic.List[string]
    $seen     = @{}
    $files = @(Get-ChildItem -Path $Path -Filter 'HealthChecker-*.xml' -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
    foreach ($file in $files) {
        $data = $null
        try { $data = Import-Clixml -Path $file.FullName -ErrorAction Stop } catch { $errors.Add(('{0}: {1}' -f $file.Name, $_.Exception.Message)); continue }
        $hc = Read-ExHealthProp $data 'HealthCheckerExchangeServer'
        $values = Read-ExHealthProp $data 'HtmlServerValues'
        if ($null -eq $hc -or $null -eq $values) { continue }
        $server = [string](Read-ExHealthProp $hc 'ServerName')
        if (-not $server) { $server = $file.BaseName }
        if ($seen.ContainsKey($server.ToLower())) { continue }
        $seen[$server.ToLower()] = $true
        $details = @()
        try { $details = @($values['ServerDetails']) } catch { $errors.Add(('{0}: ServerDetails nicht lesbar' -f $file.Name)) }
        foreach ($d in $details) {
            $class = [string](Read-ExHealthProp $d 'Class')
            if ($class -ne 'Red' -and $class -ne 'Yellow') { continue }
            $text = [string](Read-ExHealthProp $d 'DetailValue')
            if (-not $text -and $null -ne (Read-ExHealthProp $d 'TableValue')) { $text = '(Tabelle, siehe HealthChecker-Bericht)' }
            $text = [System.Net.WebUtility]::HtmlDecode(($text -replace '<br>', ' ' -replace '<[^>]+>', '')).Trim()
            if ($text.Length -gt $MaxDetailLength) { $text = $text.Substring(0, $MaxDetailLength) + ' ...' }
            $name = [string](Read-ExHealthProp $d 'Name')
            $rows.Add([pscustomobject]@{ Server = $server; Name = $name; Severity = $class; Detail = $text; File = $file.Name })
            $status = @{ 'Red' = 'Bestätigt'; 'Yellow' = 'Verdacht' }[$class]
            $findings.Add((New-ExHealthFinding 'HC' 'HealthChecker' ('{0}: {1}' -f $server, $name) $status $text 'HealthChecker.ps1 -Server <Server>; Details im HealthChecker-Bericht' 'laut HealthChecker-Hinweis' $file.Name))
        }
    }
    $sorted = New-Object System.Collections.Generic.List[object]
    foreach ($level in 'Bestätigt', 'Verdacht') { foreach ($x in $findings) { if ($x.Status -eq $level) { $sorted.Add($x) } } }
    return [pscustomobject]@{ Rows = $rows.ToArray(); Findings = $sorted.ToArray(); Servers = @($seen.Keys); Files = $files.Count; Errors = $errors }
}

#endregion

Export-ModuleMember -Function Get-ExHealthService, Get-ExHealthComponent, Get-ExHealthSet, Get-ExHealthQueue, Get-ExHealthDatabaseCopy,
    Get-ExHealthReplication, Get-ExHealthDagNetwork, Get-ExHealthMapi, Get-ExHealthRuntime, Get-ExHealthFinding, Import-ExHealthChecker
