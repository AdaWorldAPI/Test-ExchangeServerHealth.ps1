# ExDiag.config.psd1 - Daten für ExDiag.psm1, ExHealth.psm1 und OabDiag.psm1.
# Die Module lesen diese Datei beim ersten Zugriff. Fehlt die Datei oder ein Schlüssel, gilt der im Modul
# hinterlegte Standardwert. Nach einer Änderung das Modul neu laden (Import-Module ... -Force).
@{
    ExDiag = @{
        # Tage bis zum Zertifikatsablauf, ab denen F06/F09/F10 warnen
        CertWarnDays = 60

        # Endpunkte: Protokollname und Cmdlet. Outlook Anywhere und der Autodiscover-SCP kommen fest dazu.
        Endpoints = @(
            @{ P = 'MAPI';         C = 'Get-MapiVirtualDirectory' }
            @{ P = 'EWS';          C = 'Get-WebServicesVirtualDirectory' }
            @{ P = 'OAB';          C = 'Get-OabVirtualDirectory' }
            @{ P = 'OWA';          C = 'Get-OwaVirtualDirectory' }
            @{ P = 'ECP';          C = 'Get-EcpVirtualDirectory' }
            @{ P = 'ActiveSync';   C = 'Get-ActiveSyncVirtualDirectory' }
            @{ P = 'Autodiscover'; C = 'Get-AutodiscoverVirtualDirectory' }
            @{ P = 'PowerShell';   C = 'Get-PowerShellVirtualDirectory' }
        )

        # Protokolle, an denen F05 OAuth erwartet, wenn Modern Auth aktiv ist
        OAuthProtocols = @('MAPI', 'EWS', 'OAB', 'Autodiscover')

        # F01: Protokolle, deren URL den Servernamen trägt und nicht verglichen wird
        PerServerHostProtocols = @('PowerShell')
        # F01: Protokolle, deren URLs Clients nicht verwenden; Unterschiede erscheinen als Info
        InfoHostProtocols = @('Autodiscover')

        # IIS-Sites und Ports, die F21 auf jedem Server erwartet. Role = FrontEnd: gegen diese Bindings prüft F22
        # die Endpunkt-Hostnamen. Alle übrigen Sites und Ports führt F23 als zusätzliche Bindings.
        IisSites = @(
            @{ Site = 'Default Web Site';  Port = 443; Role = 'FrontEnd' }
            @{ Site = 'Exchange Back End'; Port = 444; Role = 'BackEnd' }
        )

        # HealthChecker: Bezugsquelle und Muster, das im Betreff des Signaturzertifikats stehen muss
        HealthCheckerUri    = 'https://github.com/microsoft/CSS-Exchange/releases/latest/download/HealthChecker.ps1'
        HealthCheckerSigner = 'O=Microsoft Corporation'
    }

    ExHealth = @{
        # Schwellen für H04 und H05
        QueueWarn       = 80
        QueueHigh       = 100
        CopyQueueWarn   = 8
        ReplayQueueWarn = 100

        # Komponenten, die on-premises ohne Bedeutung inaktiv sind (H02)
        DefaultInactiveComponents = @('ForwardSyncDaemon', 'ProvisioningRps')

        # Zustände von Datenbankkopien und Suchindex, die als in Ordnung gelten (H05)
        OkCopyStatus = @('Mounted', 'Healthy')
        OkIndexState = @('Healthy', 'NotApplicable', 'Disabled', 'AutoSuspended', '')

        # DAG-Netzwerke, deren Name oder Beschreibung auf dieses Muster passt, sollten IgnoreNetwork tragen (H08)
        DagNetworkIgnorePattern = 'iscsi|backup|storage'

        # maximale Länge eines übernommenen HealthChecker-Textes
        HcMaxDetailLength = 600
    }

    OabDiag = @{
        # Zeitraum der Eventauswertung in Stunden
        EventHours = 48

        # Alter der neuesten OAB-Datei in Stunden, ab dem R17 „veraltet" meldet
        OabFileMaxAgeHours = 24

        # Dateien aus Export-OabDiagLocalData, die älter sind, gelten als unvollständig gelesen ("Ungeprüft" statt
        # "Ausgeschlossen"). Ebenso Dateien, deren Zeitraum (-Hours beim Export) kürzer ist als der des Laufs.
        LocalDataMaxAgeHours = 12

        # Ausnahme Fernabfrage: Domain Controller, die die OAB-Eingrenzung über das Netz abfragen darf (Eventlogs
        # System und NTLM/Operational per RPC, Registry RestrictRemoteSam per WinRM, ACL per LDAP). Leer = kein DC
        # wird abgefragt. Vorgesehen ist der lokale Weg: auf dem DC Export-OabDiagLocalData ausführen und die Datei
        # mit -LocalDataPath einlesen. Die DCs der Domäne werden nie selbst ermittelt und abgefragt.
        DomainControllers = @()

        # Events: Role = Exchange (generierender Server) oder DC, Provider = Muster im Providernamen
        Events = @(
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

    # Texte je Befund-Id (R01-R18, F00-F23, H01-H08) ersetzen: Troubleshooting, Fix, Logs.
    # Nicht genannte Ids und Felder behalten den Text aus dem Modul.
    # Beispiel:  R11 = @{ Fix = 'Change über das AD-Team: GPO <Name> anpassen' }
    Texts = @{
    }
}
