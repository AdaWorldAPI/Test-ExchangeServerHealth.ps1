# ExDiag / OabDiag – Diagnose für die Koexistenz Exchange 2016 / SE

Drei PowerShell-Module (PS 5.1) im selben Ordner:

| Datei | Inhalt |
|---|---|
| `ExDiag.psm1` | Sitzung (EMS, Remote PowerShell, Snap-in), Inventar aller Server, Konsistenzbefunde, Aufruf des HealthChecker, HTML-Bericht |
| `ExHealth.psm1` | Laufzeitzustand (Dienste, Komponenten, Health Sets, Warteschlangen, Datenbankkopien, Replikation, MAPI) und Import der HealthChecker-Ergebnisse |
| `OabDiag.psm1` | Eingrenzung von OAB-Event 17004 über Events und AD-Prüfungen, Fix-Funktionen |

**Stand:** Die Module sind gegen keine Exchange-/AD-Umgebung gelaufen und nicht durch einen PowerShell-Parser geprüft. Erst im Testtenant laden.

## Vor dem ersten Laden

Aus GitHub heruntergeladene Dateien (ZIP, Browser) tragen die Download-Markierung von Windows. Die Module sind nicht signiert; mit der Ausführungsrichtlinie `RemoteSigned` lädt PowerShell sie erst nach dem Entsperren:

```powershell
Get-ChildItem -Path <Ordner des Repos> -Recurse -Include *.ps1,*.psm1 | Unblock-File
```

Das Skript [`Install-ExDiag.ps1`](../Install-ExDiag.ps1) im Hauptordner erledigt Herunterladen, Entsperren und Laden in einem Schritt. Ein `git clone` setzt keine Markierung. `ExDiag.psm1` entsperrt `OabDiag.psm1` und `ExHealth.psm1` vor dem Nachladen selbst, und `HealthChecker.ps1` nach bestandener Signaturprüfung. Unter `AllSigned` laden die Module nicht.

## Konfiguration (`ExDiag.config.psd1`)

Die Datei [`ExDiag.config.psd1`](ExDiag.config.psd1) liegt neben den Modulen und enthält die Daten, die sich je Umgebung ändern können. Die Module lesen sie beim ersten Zugriff; fehlt die Datei oder ein Schlüssel, gilt der Standardwert aus dem Modul. Nach einer Änderung das Modul mit `Import-Module … -Force` neu laden.

| Abschnitt | Inhalt |
|---|---|
| `ExDiag` | `CertWarnDays`, Liste der Endpunkte (Protokoll und Cmdlet), Protokolle mit OAuth-Erwartung, HealthChecker-Adresse und Signaturmuster |
| `ExHealth` | Schwellen für Warteschlangen und Kopien, standardmäßig inaktive Komponenten, zulässige Kopie- und Indexzustände, Textlänge beim HealthChecker-Import |
| `OabDiag` | Auswertungszeitraum, zulässiges Alter der OAB-Dateien, Event-Definitionen (Rolle, Log, IDs, Provider, Thema) |
| `Texts` | ersetzt je Befund-Id die Texte `Troubleshooting`, `Fix`, `Logs`; ausgeliefert leer |

Parameter beim Aufruf haben Vorrang vor der Datei. Die Bedingungen der Regeln (wann ein Befund „Bestätigt" ist) und die Standardtexte stehen weiter im Modul.

## ExDiag – Inventar und Konsistenz

```powershell
Import-Module .\ExDiag.psm1
$f = Invoke-ExDiagnostics -OutputPath C:\Temp\ExDiag -IncludeIisMetabase -IncludeOabDeepDive
$f | Format-Table Id,Status,Pruefung,Befund -Wrap
```

Ausgabe: `ExDiag-Report-*.html` (alle Tabellen in einer Datei), je Tabelle eine CSV, Unterordner `OabDiag` und `HealthChecker`.

| Schalter | Wirkung |
|---|---|
| `-SessionMethod Auto/Existing/Remote/SnapIn`, `-Server` | Auto nimmt vorhandene Cmdlets, sonst Remote PowerShell (Kerberos), sonst das Snap-in. Das Snap-in umgeht RBAC und ist nur der Ausweg, wenn Remote PowerShell nicht geht. |
| `-IncludeIisMetabase` | fragt IIS jedes Servers ab (langsamer); liefert Extended Protection, die Basic/Windows/Forms/OAuth/ADFS-Schalter und per WinRM die IIS-Sites mit Bindings und gebundenem Zertifikat (F21–F23) |
| `-SkipServerSecurity` | lässt die Registry-Abfrage (NTLM/LSA) per WinRM weg |
| `-IncludeOabDeepDive`, `-Hours` | hängt `Invoke-OabDiagnostics` an. Liest nur lokal; sinnvoll auf dem generierenden Exchange-Server |
| `-OabLocalDataPath` | Ordner mit Dateien, die auf DCs lokal mit `Export-OabDiagLocalData` erzeugt wurden |
| `-OabDomainController`, `-SelectOabDomainController`, `-AllowOabRemote` | Fernabfrage als Ausnahme, siehe [OabDiag](#fernabfrage-als-ausnahme) |
| `-IncludeRuntimeHealth`, `-SkipMapiTest` | hängt die Laufzeitprüfungen aus `ExHealth.psm1` an (H01–H08) |
| `-HealthCheckerXmlPath` | liest vorhandene `HealthChecker-*.xml` aus einem Ordner ein, ohne HealthChecker zu starten |
| `-HealthCheckerPath` | führt `HealthChecker.ps1` gegen alle Server aus, baut dessen HTML-Bericht und übernimmt die rot/gelb markierten Zeilen in die Befundtabelle |
| `-CertWarnDays` | Schwelle für Zertifikatsablauf, Standard 60 |

### Was eingesammelt wird

| Funktion | Inhalt |
|---|---|
| `Get-ExDiagServer` | Server, Version, Generation (2013/2016/2019/SE aus dem Build), Standort |
| `Get-ExDiagEndpoint` | MAPI, EWS, OAB, OWA, ECP, ActiveSync, Autodiscover, PowerShell, Outlook Anywhere, SCP: URLs, Hostnamen, IIS-/interne/externe Authentifizierungsmethoden |
| `Get-ExDiagCertificate` | Zertifikate je Server: Dienste, Ablauf, Status, Namen, Art (OAuth, Federation, Exchange-Standard, WMSvc, Dienstzertifikat) und Quelle (siehe F20) |
| `Get-ExDiagIisBinding` | IIS-Sites und http/https-Bindings je Server (nur mit `-IncludeIisMetabase`): IP, Port, Hostheader, SNI, Central Certificate Store, gebundenes Zertifikat mit Ablauf, Namen, Art und Quelle |
| `Get-ExDiagClientProtocol` | IMAP- und POP-Einstellungen je Server: `X509CertificateName`, Verbindungsnamen, dazu das Zertifikat, auf das der Name zeigt |
| `Get-ExDiagAuthConfig` | OAuth-Zertifikat (aktuell/nächstes/vorheriges), Federation Trust mit Zertifikaten, Federated Organization Identifier, Auth-Server, Partneranwendungen, Intra-Organization Connectors, Organisationsschalter |
| `Get-ExDiagOabConfig` | OABs mit `GlobalWebDistributionEnabled`, VDir-Liste, GeneratingMailbox; OAB je Datenbank (explizit oder Standard); Address Book Policies; Arbitration-Mailboxes mit Server-Generation |
| `Get-ExDiagServerSecurity` | LmCompatibilityLevel, NTLM-Einschränkungen, Bootzeit |
| `Get-ExDiagSpn` | HTTP-SPN je Namespace-Host, ASA-Status je Server |

### Befunde (`Get-ExDiagFinding`)

| Id | Prüfung | Fix |
|---|---|---|
| F00 | vorhandene Generationen | – |
| F01 | Hostnamen je Protokoll auf allen Servern gleich (inkl. SCP). PowerShell wird nicht verglichen (URL trägt den Servernamen); Unterschiede an den Autodiscover-VDirs sind „Info", weil Clients diese URLs nicht verwenden | manuell |
| F02 | Authentifizierungsmethoden je Protokoll gleich (inkl. Outlook Anywhere, SSL-Offloading) | manuell |
| F03 | Extended Protection gleich (nur mit `-IncludeIisMetabase`) | manuell |
| F04 | Basic/Windows/Forms/OAuth/ADFS-Schalter gleich (nur mit `-IncludeIisMetabase`) | manuell |
| F05 | OAuth an MAPI/EWS/OAB/Autodiscover, wenn Modern Auth aktiv | manuell |
| F06 | IIS-/SMTP-Zertifikate laufen nicht innerhalb der Schwelle ab | manuell |
| F07 | Endpunkt-Hostnamen vom IIS-Zertifikat des Servers abgedeckt; nur https-URLs und Outlook-Anywhere-Namen | manuell |
| F08 | gleiches IIS-Zertifikat auf allen Servern | manuell |
| F09 | OAuth-Zertifikat gültig und auf allen Servern vorhanden | manuell |
| F10 | Federation-Zertifikat gültig und auf allen Servern vorhanden | manuell |
| F11 | `GlobalWebDistributionEnabled` an allen OABs; bei fester Liste die fehlenden Server | `Set-OabDiagWebDistribution` |
| F12 | genau ein Standard-OAB | manuell |
| F13 | OAB-Zuweisung auf Datenbankebene einheitlich; dasselbe OAB, teils ausdrücklich zugewiesen, ist „Info" | `Set-ExDiagDatabaseOab` |
| F14 | Arbitration-Mailboxes auf der neuesten Version | manuell |
| F15 | genau eine OABGen-Mailbox | manuell |
| F16 | NTLM-/LSA-Einstellungen auf allen Servern gleich | GPO |
| F17 | SPN und ASA passen zusammen; ohne SPN nur Hinweis „NTLM" | manuell |
| F18 | MAPI/HTTP und Outlook Anywhere je Server gleich: Hostnamen intern/extern, OA-Client-Authentifizierung intern und extern an MAPI aktiv; höchstens „Verdacht". Verschiedene IIS-Methoden (Auslieferungszustand: OA mit Basic) stehen als „Info" im Befund | manuell |
| F19 | übrige Exchange-Zertifikate gültig: OAuth, Federation, Exchange-Standard, WMSvc, IMAP/POP/UM und Zertifikate ohne Dienst (F06 deckt IIS/SMTP ab) | manuell |
| F20 | IMAP/POP: `X509CertificateName` zeigt auf ein gültiges Zertifikat mit zugewiesenem Dienst; Quelle des Zertifikats; Abgleich mit den Verbindungsnamen | manuell |
| F21 | Front End :443 und Back End :444: https-Binding vorhanden, Zertifikat im Speicher, gültig, mit privatem Schlüssel (nur mit `-IncludeIisMetabase`) | manuell |
| F22 | Front-End-Binding: das gebundene Zertifikat deckt die Endpunkt-Hostnamen des Servers; Quelle des Zertifikats; Abweichung zwischen Binding und IIS-Zuweisung laut `Get-ExchangeCertificate` (nur mit `-IncludeIisMetabase`) | manuell |
| F23 | zusätzliche Sites, Ports, Hostheader-, SNI- und IP-Bindings; Binding-Aufbau und Front-End-Zertifikat auf allen Servern gleich (nur mit `-IncludeIisMetabase`) | manuell |

Status wie in der OAB-Matrix, zusätzlich **Info**. `Get-ExDiagFinding` arbeitet nur auf dem Inventar und greift nicht auf die Umgebung zu.

### IMAP/POP und Zertifikatsname (F20)

**Kritischer Fall:** Ist `X509CertificateName` zugleich ein Hostname der https-Endpunkte des Servers (Hauptdomain, etwa der Name von MAPI, EWS und OWA) und trägt dort kein gültiges Zertifikat einer öffentlichen CA Name und Dienst, meldet F20 „Bestätigt" mit dem Text „kritisch: kein gültiges öffentliches Zertifikat auf der Hauptdomain der Endpunkte" und nennt die Protokolle. Lässt die Quelle nicht erkennen, ob die CA öffentlich ist (Vertrauen per GPO oder Registry), bleibt es bei „Verdacht".

IMAP und POP binden kein Zertifikat per Thumbprint. Der Dienst nimmt den Namen aus `X509CertificateName` und verwendet ein Zertifikat des Servers, das diesen Namen trägt und dem der Dienst zugewiesen ist. ExDiag stellt je Server und Protokoll gegenüber:

| Spalte | Inhalt |
|---|---|
| `X509CertificateName` | der Name, nach dem der Dienst sucht |
| `ConnectionHosts` | Namen aus `InternalConnectionSettings` und `ExternalConnectionSettings`, auf die Clients verbinden; jeder muss im Zertifikat stehen |
| `CertState` | „Zertifikat mit Dienst" (genau eines passt), „abgelaufen, neues gleichnamiges aktiviert" (ein abgelaufenes und genau ein gültiges tragen Name und Dienst; Info, das gültige wird weiter geprüft), „mehrere gültige gleichnamige Zertifikate" (Info), „kein gültiges Zertifikat, alle abgelaufen", „Name passt, Dienst nicht zugewiesen", „kein Zertifikat für den Namen" |
| `CertCandidates` | alle passenden Zertifikate mit Thumbprint, Ablauf und Quelle |
| `CertSource` | Quelle des Zertifikats, nur bei genau einem passenden Zertifikat |

Passen mehrere Zertifikate mit zugewiesenem Dienst, nennt der Befund alle Kandidaten. Ein abgelaufenes neben genau einem gültigen gilt als Rest einer Erneuerung („abgelaufen, neues gleichnamiges aktiviert", Info mit dem Hinweis, das abgelaufene zu entfernen); das gültige wird wie ein einzelnes weiter geprüft. Welches Zertifikat der Dienst tatsächlich ausliefert, zeigt das Protokolllog oder eine TLS-Prüfung gegen den Port (993/995).

Die Quelle gibt wieder, was `Get-ExchangeCertificate` liefert, ohne mehr hineinzulesen:

| Quelle | Grundlage |
|---|---|
| Exchange-Standard selbstsigniert | `IsSelfSigned` und Betreff wie das Standardzertifikat des Servers |
| selbstsigniert | `IsSelfSigned`, anderer Betreff |
| öffentliche CA | `RootCAType = ThirdParty` |
| Enterprise-CA | `RootCAType = Enterprise` |
| CA-Vertrauen per GPO / per Registry | `RootCAType = GroupPolicy` / `Registry`: sagt, wie die Stammzertifizierungsstelle verteilt ist, nicht ob sie intern oder öffentlich ist |
| unbekannt | jeder andere Wert, mit Rohwert |

Der Auslieferungszustand (Servername mit Exchange-Standardzertifikat) erscheint als Info, wenn sonst nichts auffällt; Ablauf und Verbindungsnamen werden auch dann geprüft.

**Abdeckung:** Liefert ein Server keine Zertifikate (Abfrage gescheitert), nennen die Zertifikatsbefunde F06–F10, F19 und F20 diesen Server im Befund, und ein sonst unauffälliges Ergebnis wird „Ungeprüft".

### IIS-Bindings (F21–F23)

`Get-ExchangeCertificate` zeigt, welchen Zertifikaten der Dienst IIS zugewiesen ist. Welches Zertifikat ein Binding verwendet, steht nur im IIS des Servers. `Get-ExDiagIisBinding` liest deshalb per WinRM auf jedem Server die Sites mit ihren Bindings (Modul WebAdministration) und sucht das gebundene Zertifikat im Zertifikatsspeicher des Servers. Art und Quelle des Zertifikats kommen aus `Get-ExDiagCertificate` (Tabelle unter F20).

| Befund | Bewertung |
|---|---|
| F21 | „Bestätigt": https-Binding fehlt, kein Zertifikat gebunden, Zertifikat nicht im Speicher, abgelaufen oder ohne privaten Schlüssel. „Verdacht": Ablauf innerhalb von `-CertWarnDays`. „Ungeprüft": Binding nutzt den Central Certificate Store. |
| F22 | Geprüft werden die https-URLs der Endpunkte (http-URLs brauchen kein Zertifikat). Je Hostname zählen nur Bindings auf dem Port der URL: das Binding mit diesem Hostheader, sonst das Binding ohne Hostheader. „Bestätigt": Hostname oder Hostheader steht nicht im gebundenen Zertifikat, oder es gibt kein Binding für den Hostnamen. „Verdacht": das gebundene Zertifikat ist laut `Get-ExchangeCertificate` nicht für IIS aktiviert. Die Bindings mit Zertifikat, Art, Quelle und Restlaufzeit stehen immer im Befund. |
| F23 | „Info": zusätzliche Site, zusätzlicher Port, Hostheader, SNI, Central Certificate Store, feste IP. „Verdacht": Zertifikat eines zusätzlichen Bindings fehlt oder ist abgelaufen, Binding-Aufbau oder Front-End-Zertifikat unterscheiden sich zwischen den Servern. |

Die erwarteten Sites und Ports stehen in `ExDiag.config.psd1` unter `IisSites`. Eine eigene Site für OWA/ECP erscheint in F23 und wird in F22 geprüft, wenn sie dort mit `Role = 'FrontEnd'` eingetragen ist.

**Abdeckung:** Ein Server, dessen IIS nicht gelesen wurde (WinRM nicht erreichbar, WebAdministration fehlt), steht in F21–F23 im Befund, und ein sonst unauffälliges Ergebnis wird „Ungeprüft".

Der Zertifikats-Hash eines Bindings liegt in HTTP.sys, die IIS-Konfiguration enthält nur IP, Port und Hostheader. WebAdministration liefert den Hash aus HTTP.sys; ein Binding ohne HTTP.sys-Eintrag erscheint deshalb in F21 als „kein Zertifikat gebunden". Einen getrennten Abgleich gegen `netsh http show sslcert` gibt es nicht.

### HealthChecker

`Invoke-ExDiagHealthChecker` startet das Skript nur mit gültiger Microsoft-Signatur. `-Download` holt die aktuelle Fassung von GitHub und fragt vorher nach.

`Import-ExHealthChecker -Path <Ordner>` liest je Server die neueste `HealthChecker-*.xml`. HealthChecker legt dort sein ausgewertetes Ergebnis ab; die Zeilen unter `HtmlServerValues['ServerDetails']` (Name, DetailValue, Class) sind dieselben, aus denen sein HTML-Bericht entsteht. Übernommen werden die Zeilen mit Class `Red` (Status „Bestätigt") und `Yellow` („Verdacht"), Id `HC`. Tabellenwerte werden nicht aufgelöst, dort steht ein Verweis auf den HealthChecker-Bericht. Die Struktur ist aus dem Quelltext von CSS-Exchange gelesen und nicht gegen eine echte XML geprüft; ändert Microsoft das Format, bleibt die Liste leer.

### Laufzeitzustand (`ExHealth.psm1`)

| Id | Prüfung | Quelle |
|---|---|---|
| H01 | erforderliche Dienste laufen | `Test-ServiceHealth` |
| H02 | alle Komponenten aktiv, kein Wartungsmodus (ForwardSyncDaemon und ProvisioningRps ausgenommen) | `Get-ServerComponentState` |
| H03 | alle Health Sets fehlerfrei | `Get-HealthReport` |
| H04 | Warteschlangen unter der Schwelle und ohne Retry/Suspended | `Get-Queue` |
| H05 | Datenbankkopien Mounted/Healthy, Copy- und Replay-Queue klein, Index in Ordnung | `Get-MailboxDatabaseCopyStatus` |
| H06 | Replikationsprüfung der DAG-Mitglieder ohne Fehler | `Test-ReplicationHealth` |
| H07 | MAPI-Anmeldung an allen eingebundenen Datenbanken | `Test-MAPIConnectivity` |
| H08 | DAG-Netzwerke: Subnetze und Schnittstellen Up, Rollen MAPI/Replikation plausibel | `Get-DatabaseAvailabilityGroupNetwork` |

H08 je DAG: „Bestätigt" bei einer Schnittstelle oder einem Subnetz, das nicht `Up` ist. „Verdacht" bei keinem oder mehreren Netzen mit `MapiAccessEnabled`, keinem Netz mit `ReplicationEnabled`, weniger Schnittstellen im MAPI-Netz als DAG-Mitglieder oder einem Netz, dessen Name auf iSCSI/Backup deutet (`DagNetworkIgnorePattern`) und nicht ignoriert wird. Ein einzelnes kombiniertes Netz für MAPI und Replikation und `ManualDagNetworkConfiguration` stehen als Text im Befund und werden nicht bewertet. H06 prüft den Zustand der Replikation, H08 die Konfiguration der Netze.

Schwellen sind Parameter von `Get-ExHealthFinding` (`-QueueWarn 80`, `-QueueHigh 100`, `-CopyQueueWarn 8`, `-ReplayQueueWarn 100`). Verzögerte Kopien zählen bei der Replay-Queue nicht. `Get-ExHealthFinding` arbeitet nur auf den eingesammelten Daten.

### Grenzen von ExDiag

- Über Remote PowerShell kommen Objekte deserialisiert an; alle Eigenschaften werden deshalb über den Namen gelesen, fehlende bleiben leer.
- Ohne `-IncludeIisMetabase` stammen die Werte aus dem AD und können vom IIS abweichen.
- Zertifikatsabdeckung prüft exakte Namen und einstufige Platzhalter.
- Transport (Connectors, TLS-Zertifikatsnamen) und Hybrid-Assistent sind nicht enthalten.

---

# OabDiag – Eingrenzung von OAB-Fehlern (Event 17004)

PowerShell-Modul für PS 5.1. Es sammelt Events und Zustände ein, wertet sie über Regeln aus und liefert eine Matrix mit Status, Befund, Troubleshooting-Schritt und Fix je Hypothese. Die Diagnose ändert nichts. Änderungen laufen nur über eigene Fix-Funktionen mit Sicherung vorher/nachher und Rückfrage.


## Voraussetzungen

- Exchange Management Shell **auf dem generierenden Exchange-Server**, RSAT-Modul `ActiveDirectory`
- Leserechte auf Exchange-Konfiguration, AD-ACLs und die lokalen Eventlogs
- für DC-Daten: jemand mit Anmeldung an einem DC, der dort `Export-OabDiagLocalData` ausführt

### Lokal zuerst

Die OAB-Eingrenzung liest Eventlogs lokal und über einen XML-Filter (`Get-WinEvent -FilterXml`): Der Eventlog-Dienst wertet Event-IDs und Zeitfenster selbst aus und liefert nur die Treffer. Ein lokaler Lesezugriff erzeugt keine Netzwerkanmeldung und keinen RPC-Zugriff auf einen anderen Rechner.

| Rechner | Weg | Zugriff |
|---|---|---|
| generierender Exchange-Server | `Invoke-OabDiagnostics` dort ausführen | lokal: Eventlogs, Bootzeit, OAB-Dateien |
| Domain Controller | dort `Export-OabDiagLocalData -AccountDn <DN des Arbitration-Kontos>` ausführen, Datei kopieren, `-LocalDataPath <Ordner>` | lokal auf dem DC: Eventlogs System und NTLM/Operational, Registrywert `RestrictRemoteSam`, ACL des Kontos, wie dieser DC sie hält |
| generierender Server, wenn der Lauf woanders stattfindet | dort `Export-OabDiagLocalData`, Datei mit `-LocalDataPath` | lokal dort: Eventlogs. Bootzeit und OAB-Dateien bleiben „Ungeprüft" |

`Export-OabDiagLocalData` schreibt `OabDiag-Local-<Rechner>-<Zeit>.json`. Die Datei enthält Rechnername, Ersteller, die gefilterten Events (Text bis 400 Zeichen), den Registrywert und die ACL als SDDL. Auf dem DC genügt die Datei `OabDiag.psm1`; Exchange-Cmdlets braucht der Export nicht, für die ACL das AD-Modul. Den DN des Kontos nennt der Lauf auf dem Exchange-Server in seinem Hinweis.

Eine Datei zählt nur als vollständig gelesen, wenn ihr Zeitraum (`-Hours` beim Export) mindestens so weit zurückreicht wie der des Laufs und sie nicht älter ist als `LocalDataMaxAgeHours` (Standard 12 Stunden, `ExDiag.config.psd1`). Sonst bleiben gefundene Events in der Tabelle, die betroffenen Zeilen werden aber „Ungeprüft" statt „Ausgeschlossen". Dateien anderer Exchange-Server als des generierenden werden übersprungen. Ein DC, der benannt ist und zusätzlich eine Datei geliefert hat, zählt einmal.

Was aus keiner Quelle gelesen wurde, gilt als nicht gelesen: Die Zeilen zu Remote SAM (R11), ACL-Replikation (R12, braucht zwei DCs) und die DC-Seite der Eventauswertung bleiben dann „Ungeprüft".

### Fernabfrage als Ausnahme

Von einem anderen Rechner wird nur gelesen, wenn das ausdrücklich verlangt ist. Die DCs der Domäne werden nie von sich aus abgefragt.

| Schalter | Wirkung |
|---|---|
| `-AllowRemote` | generierender Exchange-Server, wenn der Lauf woanders stattfindet: Eventlogs per RPC, Bootzeit und OAB-Dateien per WinRM |
| `-DomainController <DC1>,<DC2>` | genau diese DCs: Eventlogs per RPC, ACL per LDAP, Registry per WinRM (`-SkipDcRegistry` lässt die Registry weg) |
| `-SelectDomainController` | Auswahl der DCs aus einer Liste; der Plan wird angezeigt und muss mit J bestätigt werden |
| `-SelectMode GridView/Menu/Number` | Art der Auswahl; `Auto` nimmt `Out-GridView -PassThru`, sonst das Tastenmenü (Pfeiltasten, Leertaste, Enter), sonst die Eingabe von Nummern |

Die Auswahlliste stammt aus einer einzigen Verzeichnisabfrage; die aufgelisteten DCs werden dabei nicht kontaktiert. DCs, die der generierende Exchange-Server gerade verwendet, und DCs seines AD-Standorts stehen oben und sind markiert; Standort und RODC sind eigene Spalten. Ohne Auswahl wird kein DC abgefragt.

Jeder Lauf zeigt vor dem Einsammeln die Tabelle „Zugriffe dieses Laufs" (Rechner, Rolle, Zugriff lokal/Import/remote, was gelesen wird) und schreibt sie nach `OabDiag-Access-*.csv`. `OabDiag-EventSources-*.csv` hält je Rechner und Log fest, woher die Events kamen.

- Datei ist UTF-8 mit BOM gespeichert; so bleiben Umlaute in PS 5.1 erhalten

## Ablauf

```powershell
Import-Module .\OabDiag.psm1
$m = Invoke-OabDiagnostics -Hours 72 -OutputPath C:\Temp\OabDiag
$m | Format-Table Id,Status,Hypothese,Befund -Wrap
$m | Where-Object Status -ne 'Ausgeschlossen' | Format-List Id,Hypothese,Befund,AbhaengigVon,Troubleshooting,Fix,Logs
```

Ausgabe im Zielordner: `OabDiag-Matrix-*.csv` (Semikolon, für Excel), `OabDiag-Events-*.csv`, `OabDiag-State-*.json`, `OabDiag-Access-*.csv`, `OabDiag-EventSources-*.csv`.

Schalter: `-Sid` (SID aus dem Event vorgeben), `-LocalDataPath`, `-IncludeSecurityLog` (4625 vom Exchange-Server), `-SkipAuthz`; für die Fernabfrage siehe oben.

## Funktionen

| Funktion | Zweck | Ändert etwas |
|---|---|---|
| `Invoke-OabDiagnostics` | Gesamtlauf: Kontext → Events → Prüfungen → Matrix | nein |
| `Get-OabDiagContext` | OABs, OABGen-Mailbox, generierender Server, Konto, die ausdrücklich genannten DCs | nein |
| `Get-OabDiagEvents` | Events lokal per XML-Filter, aus importierten Dateien und, nur auf Anforderung, per Fernabfrage | nein |
| `Export-OabDiagLocalData` | lokal auf einem DC oder dem generierenden Server: Eventlogs, Registry, ACL in eine JSON-Datei | nein, schreibt eine Datei |
| `Import-OabDiagLocalData` | liest diese Dateien aus einem Ordner, je Rechner die neueste | nein |
| `Select-OabDiagDomainController` | Auswahl der DCs für die Fernabfrage (Grid View, Tastenmenü, Nummern) | nein |
| `Get-OabDiagState` | alle Prüfungen, Ergebnis als flache Hashtable (`$null` = nicht geprüft) | nein |
| `Get-OabDiagMatrix` | Regelauswertung auf dem Zustand; ohne Umgebung testbar | nein |
| `Test-OabDiagAuthz` | ruft `AuthzInitializeContextFromSid` direkt auf (derselbe Aufruf wie im Event) | nein |
| `Enable-OabDiagInheritance` | Vererbung an einem AD-Objekt einschalten | ja |
| `Add-OabDiagTokenGroupsAce` | Standard-Eintrag der WAAG am Domänenkopf wiederherstellen | ja |
| `Add-OabDiagWaagMember` | „Exchange Servers" in die WAAG aufnehmen | ja |
| `Set-OabDiagWebDistribution` | VDir-Liste leeren, globale Verteilung einschalten | ja |
| `Restore-OabDiagAcl` | DACL aus einem „before"-Snapshot zurückschreiben | ja |
| `Invoke-OabDiagRegeneration` | Generierung anstoßen und auf 17002/17004 warten | stößt Generierung an |

## Matrix

Spalten: `Id`, `Bereich`, `Hypothese`, `Status`, `Befund`, `AbhaengigVon`, `Troubleshooting`, `Fix`, `Logs`.

Status: **Bestätigt** (Befund liegt vor), **Verdacht** (Indiz, nicht eindeutig), **Ungeprüft** (Prüfung nicht möglich, Grund steht in den WARN-Zeilen), **Ausgeschlossen**.

| Id | Hypothese | Kombination, die zu „Bestätigt"/„Verdacht" führt | Fix |
|---|---|---|---|
| R01 | 17004 aktuell aktiv | 17004 vorhanden und kein späteres 17002 | – |
| R02 | SID gehört nicht zum OABGen-Konto | SID aus Event ≠ SID der Arbitration-Mailbox | manuell |
| R03 | Zuständigkeit unklar | OABGen-Mailboxes ≠ 1 oder Datenbank nicht eingebunden | manuell |
| R04 | Vererbung am Konto aus | `AreAccessRulesProtected = True` | `Enable-OabDiagInheritance` |
| R05 | Leserecht fehlt effektiv | kein Allow-Eintrag für eine SID des Servers; Ursache in R04/R06/R07/R09 | folgt |
| R06 | Vererbung am Container unterbrochen | Container erbt nicht; bestätigt, wenn R05 bestätigt | `Enable-OabDiagInheritance` |
| R07 | WAAG-Eintrag am Domänenkopf fehlt | Eintrag fehlt; bestätigt, wenn R05 bestätigt | `Add-OabDiagTokenGroupsAce` |
| R08 | Deny-Eintrag | Deny mit ReadProperty für eine SID des Servers | manuell |
| R09 | Server nicht berechtigt | weder WAAG noch Pre-Windows 2000 (jeweils direkt, verschachtelt oder über Authenticated Users) | `Add-OabDiagWaagMember` + Neustart |
| R10 | Token veraltet | Gruppenänderung nach letztem Boot des generierenden Servers | Neustart |
| R11 | Remote SAM abgelehnt | `RestrictRemoteSam` auf DC ohne Exchange **und** Events 16965/16969; nur eines davon = Verdacht | GPO |
| R12 | ACL nicht repliziert | SDDL des Kontos unterscheidet sich zwischen DCs | Replikation |
| R13 | Secure Channel / DC-Erreichbarkeit | 5719, 40960/40961, 2070/2102/2103/2114, 5722/5805 | manuell |
| R14 | NTLM blockiert | NTLM-Operational 4001–4004 | GPO |
| R15 | Authz-Aufruf scheitert außerhalb von Exchange | Win32-Code ≠ 0; Code 0 zählt nur als SYSTEM auf dem generierenden Server | folgt |
| R16 | Verteilung | `GlobalWebDistributionEnabled = False` an einem OAB | `Set-OabDiagWebDistribution` |
| R17 | OAB-Dateien veraltet | neueste `*.lzx` älter als 24 h | `Invoke-OabDiagRegeneration` |
| R18 | Zuweisung uneinheitlich | Datenbanken mit und ohne OAB-Zuweisung gemischt | manuell |

Abhängigkeiten zweiter Ebene: R05 ist die Wirkung, R04/R06/R07/R09 sind die möglichen Ursachen. R10 gilt nur, wenn R09 ausgeschlossen ist. R17 folgt aus R01. R12 kann R04 nach einem Fix scheinbar offen halten, solange der von Exchange genutzte DC den alten Stand hat.

## Authz-Repro richtig ausführen

Exchange führt den Aufruf mit dem Computerkonto aus. Aussagekräftig ist der Test daher nur als SYSTEM auf dem generierenden Server:

```powershell
psexec -s -i powershell.exe
Import-Module <Pfad>\OabDiag.psm1
Test-OabDiagAuthz -Sid '<SID aus dem Event>'
```

Code 5 = Zugriff verweigert, also dieselbe Ablehnung wie im Event, ohne Beteiligung von Exchange. Code 0 als SYSTEM bei weiter auftretendem 17004: Dienst `MSExchangeMailboxAssistants` neu starten und neu generieren.

Die Arbitration-Konten sind deaktiviert. Ein Test über `WindowsIdentity(UPN)` (S4U-Anmeldung) scheitert an solchen Konten aus einem anderen Grund und taugt hier nicht als Nachweis.

## Fixes: Sicherung und Rückfrage

Jede Fix-Funktion, auch `Restore-OabDiagAcl`, schreibt vor der Änderung `…_before.json` und danach `…_after.json` nach `<OutputPath>\Backup\<Zeitstempel>_<Aktion>\` (Inhalt: SDDL, Mitgliederliste bzw. OAB-Konfiguration, Ausführender, Zeit). Dazwischen steht die PowerShell-Rückfrage (`ConfirmImpact = High`). `-WhatIf` zeigt die Änderung ohne Ausführung und schreibt dabei auch keinen Snapshot. Ist der Sollzustand schon erreicht, endet die Funktion ohne Änderung.

```powershell
Enable-OabDiagInheritance -DistinguishedName '<UserDn>' -WhatIf
Enable-OabDiagInheritance -DistinguishedName '<UserDn>'
Restore-OabDiagAcl -BackupFile '<…>\EnableInheritance_before.json'      # Rückweg
Invoke-OabDiagRegeneration -Identity '<OAB>' -ExchangeServer '<Server>'
```

Rückweg je Fix: ACL-Fixes über `Restore-OabDiagAcl`; WAAG-Mitglied und OAB-Verteilung anhand der `before`-Datei von Hand.

Änderungen am Domänenkopf, am Container und an der WAAG vorher mit dem AD-Team abstimmen. Die GPO-Themen (Remote SAM, NTLM) setzt das Modul bewusst nicht um.

## Benötigte Logs

| Ort | Log | IDs | Voraussetzung |
|---|---|---|---|
| Exchange | Application | 17001, 17002, 17004 | – |
| Exchange | Application (MSExchange ADAccess) | 2070, 2102, 2103, 2114 | – |
| Exchange | System | 5719, 40960, 40961, Kerberos 4 | – |
| Exchange, DC | Microsoft-Windows-NTLM/Operational | 4001–4004 | nur bei aktiver NTLM-Einschränkung; Audit: „Restrict NTLM: Audit …" |
| DC | System (Directory-Services-SAM) | 16965, 16969; Audit 16966–16968 | Audit-Modus: `RestrictRemoteSamAuditOnlyMode = 1` |
| DC | System (NETLOGON) | 5722, 5805 | – |
| DC | Security | 4662, 5136, 4728/4732/4756 | Überwachung „Verzeichnisdienstzugriff/-änderungen" und SACL am Objekt |
| Exchange | Security | 4625 | Schalter `-IncludeSecurityLog` |
| Exchange | Dateilog `Logging\OABGeneratorLog` | – | Detailverlauf der Generierung |
| Exchange | IIS-Log, `Logging\HttpProxy\Oab` | – | Download-Pfad der Clients |

## Angrenzende Themen zum Testen

- **Verteilung:** Outlook „E-Mail-AutoKonfiguration testen" liefert eine OAB-URL; Download mit Postfach auf 2016 und auf SE.
- **Zuweisung:** Address Book Policy → Datenbank → Standard-OAB; neue SE-Datenbanken mit derselben Zuweisung wie die alten.
- **Weitere Arbitration-Mailboxes:** alle vor dem Abbau der 2016-Server auf SE; dieselben AD-Bedingungen gelten für deren Konten.
- **Anmeldeaufforderungen bei versionsübergreifendem Zugriff:** VDir-URLs und Authentifizierungsmethoden 2016 gegen SE, NTLM-Richtlinien (R14), Extended Protection einheitlich. Zwei Prüfungen außerhalb von ExDiag:
  - Channel-Binding-Erzwingung auf HTTP.sys-Ebene und TLS-Terminierung am Load Balancer: [`Find-CBTExposure.ps1`](https://github.com/jahube/RC4-KerberosAudit/blob/main/Find-CBTExposure.ps1)
  - Outlook-Einstellungen am Client (Autodiscover-Ausschlüsse, fest eingetragener RPC-Proxy, Modern Auth, MAPI/HTTP): [`Get-OutlookGPOAudit.ps1`](https://github.com/jahube/GPO_Report_Outlook), z. B. `.\Get-OutlookGPOAudit.ps1 -IncludeWPAD -GPOAnalysis` am Testclient
- **Sicherheits-Defaults neuerer Windows-Versionen** (SMB, RC4, LDAP-Signierung, NTLM), falls die SE-Server auf einem neueren Windows laufen als die 2016er: [`Invoke-RC4Audit.ps1 -Mode Readiness`](https://github.com/jahube/RC4-KerberosAudit)
- **Nachrichtenfluss** bei auffälligen Warteschlangen (H04): [Exchange-MessageTracking-GUI](https://github.com/jahube/Exchange-MessageTracking-GUI)
- **Kerberos:** bei späterer SPN-/ASA-Einführung die ASA-Anmeldedaten auf allen Servern.
- **Mehrere Domänen:** WAAG und Pre-Windows 2000 sind je Domäne zu prüfen; das Modul wertet die Domäne der Sitzung aus.
- **Replikation:** nach jedem AD-Fix den von Exchange genutzten DC prüfen (`Get-ExchangeServer -Status`).

## Grenzen

- ACL-Auswertung berücksichtigt Einträge auf das Attribut und auf „alle Eigenschaften", keine Property Sets. R05 kann dadurch fälschlich „Bestätigt" zeigen; R15 als SYSTEM ist dann der Schiedsrichter.
- R10 erkennt einen Ticket-Purge ohne Neustart nicht.
- Event-IDs werden über den Providernamen gefiltert; bei abweichenden Providernamen bleibt die Zählung bei 0, die Regel dann auf „Ausgeschlossen".
