# Exchange-Diagnose für 2016 / 2019 / SE

Fork von `Test-ExchangeServerHealth.ps1` (Paul Cunningham, upstream nicht mehr gepflegt). Das Skript ist für Exchange 2016, 2019 und SE erweitert; dazu kommen drei PowerShell-5.1-Module für die Koexistenz 2016 → SE.

**Stand:** Skriptänderungen und Module sind noch gegen keine Exchange-Umgebung gelaufen. Zuerst in einer Testumgebung ausführen.

## Inhalt

| Datei | Zweck | Doku |
|---|---|---|
| [Loader.PS1](Loader.PS1) | Einzeiler zum Starten von `Install-ExDiag.ps1` direkt von GitHub (1-, 2- und 3-Zeilen-Fassung, `iex (irm …)`) | [Schnellstart](#schnellstart) |
| [Install-ExDiag.ps1](Install-ExDiag.ps1) | lädt das Repo herunter, entsperrt die Dateien und lädt die Module | [Schnellstart](#schnellstart) |
| [Test-ExchangeServerHealth.ps1](Test-ExchangeServerHealth.ps1) | Zustandsbericht je Server und DAG (Konsole, HTML, Mail), V1.18 | [Abschnitt unten](#test-exchangeserverhealthps1) |
| [ExDiag/ExDiag.psm1](ExDiag/ExDiag.psm1) | Sitzung, Inventar (Endpunkte, Authentifizierungsmethoden, Zertifikate mit Art und Quelle, IIS-Bindings, IMAP/POP-Zertifikatsname, OAuth, Federation, OAB je Datenbank), Befunde F00–F20, HealthChecker-Aufruf, HTML-Bericht | [ExDiag](ExDiag/README.md#exdiag--inventar-und-konsistenz) |
| [ExDiag/ExHealth.psm1](ExDiag/ExHealth.psm1) | Laufzeitprüfungen H01–H08 (mit DAG-Netzwerken), Import der HealthChecker-Ergebnisse | [Laufzeitzustand](ExDiag/README.md#laufzeitzustand-exhealthpsm1), [HealthChecker](ExDiag/README.md#healthchecker) |
| [ExDiag/OabDiag.psm1](ExDiag/OabDiag.psm1) | Eingrenzung von OAB-Event 17004 (R01–R18), Fixes mit Sicherung und Rückfrage | [OabDiag](ExDiag/README.md#oabdiag--eingrenzung-von-oab-fehlern-event-17004) |
| [ExDiag/ExDiag.config.psd1](ExDiag/ExDiag.config.psd1) | Daten der Module: Schwellen, Event-Definitionen, Endpunktliste, Ausnahmen, Textersetzungen | [Konfiguration](ExDiag/README.md#konfiguration-exdiagconfigpsd1) |
| [ExDiag/README.md](ExDiag/README.md) | vollständige Doku der Module | – |
| [LICENSE](LICENSE) | MIT-Lizenz des Originals | – |

## Schnellstart

In einer PowerShell (5.1 oder 7) mit Zugriff auf github.com:

```powershell
iex (irm "https://raw.githubusercontent.com/AdaWorldAPI/Test-ExchangeServerHealth.ps1/master/Install-ExDiag.ps1")
```

Das lädt das Repo als ZIP, legt es unter `%USERPROFILE%\ExDiag` ab, entfernt die Download-Markierung mit `Unblock-File`, lädt die drei Module, gibt die Liste der Grundbefehle aus und öffnet den Ordner im Explorer. Auf älteren Windows-Servern vorher TLS 1.2 einschalten; die Fassungen dazu stehen in [Loader.PS1](Loader.PS1).

Der Einzeiler lässt die Funktion `Install-ExDiag` in der Sitzung zurück. Mit Parametern:

```powershell
Install-ExDiag -Path C:\Scripts\ExDiag -Force
```

| Parameter | Wirkung |
|---|---|
| `-Path` | Zielordner |
| `-Ref` | Branch, Tag oder Commit, Standard `master` |
| `-Force` | überschreibt Dateien in einem nicht leeren Zielordner; der Ordner wird vorher nach `<Path>.backup-<Zeitstempel>` kopiert |
| `-WhatIf` | zeigt, was geladen, gesichert und überschrieben würde, ohne etwas zu tun |
| `-NoOpen` | öffnet den Zielordner nicht im Explorer |
| `-NoImport` | nur herunterladen und entsperren, zum Beispiel für Server ohne Internetzugang: auf einer Arbeitsstation ausführen und den Ordner kopieren |

Danach in der Exchange Management Shell:

```powershell
Get-ExDiagHelp | Format-Table -AutoSize -Wrap     # Liste der Grundbefehle
Invoke-ExDiagnostics -OutputPath C:\Temp\ExDiag -IncludeRuntimeHealth -IncludeOabDeepDive
```

Ohne das Startskript: Repo klonen oder als ZIP laden, dann entsperren und laden ([Vor dem ersten Laden](ExDiag/README.md#vor-dem-ersten-laden)):

```powershell
Get-ChildItem -Path <Ordner des Repos> -Recurse -File | Unblock-File
Import-Module <Ordner des Repos>\ExDiag\ExDiag.psm1
```

Die Module sind nicht signiert. Unter der Ausführungsrichtlinie `AllSigned` laden sie nicht.

## Module

| Thema | Einstieg | Doku |
|---|---|---|
| Gesamtlauf mit HTML-Bericht | `Invoke-ExDiagnostics` | [Schalter](ExDiag/README.md#exdiag--inventar-und-konsistenz) |
| Was eingesammelt wird | `Get-ExDiagInventory` | [Tabelle](ExDiag/README.md#was-eingesammelt-wird) |
| Konsistenzbefunde F00–F23 | `Get-ExDiagFinding` | [Befunde](ExDiag/README.md#befunde-get-exdiagfinding) |
| HealthChecker ausführen und einlesen | `Invoke-ExDiagHealthChecker`, `Import-ExHealthChecker` | [HealthChecker](ExDiag/README.md#healthchecker) |
| IIS-Bindings und gebundene Zertifikate F21–F23 | `Get-ExDiagIisBinding` | [IIS-Bindings](ExDiag/README.md#iis-bindings-f21f23) |
| Laufzeitprüfungen H01–H08 | `Get-ExHealthRuntime`, `Get-ExHealthFinding` | [Laufzeitzustand](ExDiag/README.md#laufzeitzustand-exhealthpsm1) |
| OAB-Event 17004 eingrenzen | `Invoke-OabDiagnostics` | [Ablauf](ExDiag/README.md#ablauf), [Matrix](ExDiag/README.md#matrix) |
| Authz-Aufruf nachstellen | `Test-OabDiagAuthz` | [Authz-Repro](ExDiag/README.md#authz-repro-richtig-ausführen) |
| Fixes mit Sicherung vorher/nachher | `Enable-OabDiagInheritance`, `Add-OabDiagWaagMember`, `Set-OabDiagWebDistribution`, `Set-ExDiagDatabaseOab` u. a. | [Fixes](ExDiag/README.md#fixes-sicherung-und-rückfrage) |
| Benötigte Eventlogs | – | [Logs](ExDiag/README.md#benötigte-logs) |
| Grenzen | – | [ExDiag](ExDiag/README.md#grenzen-von-exdiag), [OabDiag](ExDiag/README.md#grenzen) |

## Test-ExchangeServerHealth.ps1

Prüft alle Exchange-Server und DAGs der Organisation und gibt das Ergebnis in der Konsole aus, wahlweise als Logdatei, HTML-Bericht und HTML-Mail.

```powershell
.\Test-ExchangeServerHealth.ps1
.\Test-ExchangeServerHealth.ps1 -Server <Server>
.\Test-ExchangeServerHealth.ps1 -ReportMode -SendEmail
```

| Parameter | Wirkung |
|---|---|
| `-Server` | prüft einen einzelnen Server |
| `-ServerList` | Textdatei mit Servernamen |
| `-ReportMode` | schreibt den HTML-Bericht als Datei |
| `-ReportFile` | Dateiname des HTML-Berichts; die Angabe schreibt die Datei auch ohne `-ReportMode` |
| `-SendEmail` | verschickt den Bericht mit den SMTP-Einstellungen im Skript; schreibt allein keine Datei |
| `-AlertsOnly` | verschickt nur bei mindestens einer Warnung oder einem Fehler |
| `-Log` | schreibt eine Logdatei |

Im Skript anzupassen:

- SMTP-Einstellungen (`$smtpsettings`).
- `ignorelist.txt` im Skriptordner für Server, DAGs und Datenbanken, die übersprungen werden.
- Auf nicht englischen Servern die Rollennamen und das Wort für „Success", so wie `Test-ServiceHealth` und `Test-MAPIConnectivity` sie ausgeben:

```powershell
$casrole = "Clientzugriffs-Serverrolle"
$htrole  = "Hub-Transport-Serverrolle"
$mbrole  = "Postfachserverrolle"
$umrole  = "Unified Messaging-Serverrolle"
$success = "Erfolgreich"
```

### Änderungen in V1.18

- Erkennt Exchange 2019 und Exchange SE (ab Build 15.2.2562).
- Nutzt die Exchange-Cmdlets der laufenden Sitzung; sonst lädt es das Snap-in von Exchange 2010 oder das ab Exchange 2013.
- Fünf zusätzliche Spalten für Server ab Exchange 2016. Jeder Wert beginnt mit Pass, Warn oder Fail; Warn und Fail stehen in der Zusammenfassung und zählen als Alarm.

| Spalte | Prüfung |
|---|---|
| Component State | `Get-ServerComponentState`: nicht aktive Komponenten (Wartungsmodus); ForwardSyncDaemon und ProvisioningRps ausgenommen |
| Health Sets | `Get-HealthReport`: Health Sets, die nicht fehlerfrei sind |
| Extended Protection | `ExtendedProtectionTokenChecking` der Front-End-VDirs, gezählt nach Require / Allow / None; Mischung oder durchgehend None ist eine Warnung. Die Back-End-Site wird nicht geprüft. |
| IIS-assigned Certificates | Zertifikate, die Exchange dem Dienst IIS zugewiesen hat (`Services` enthält IIS): Tage bis zum frühesten Ablauf; Warnung ab 60 Tagen (`$certwarndays`). Die Bindung der IIS-Site selbst wird nicht gelesen. |
| Auth Certificate | OAuth-Zertifikat aus `Get-AuthConfig` auf dem Server vorhanden, Tage bis zum Ablauf |

### Änderungen in V1.19

Aus einem Code-Review; betrifft vor allem den unbeaufsichtigten Lauf mit `-AlertsOnly`.

- Eine Prüfung, die scheitert oder nichts zurückliefert, meldet Warn bzw. Unknown und nie Pass. Das gilt für die fünf neuen Spalten, für die Datenbankabfrage und für die Replikationsprüfung.
- Nicht bestandene Prüfungen aus `Test-ReplicationHealth` stehen in der DAG-Zusammenfassung und zählen für `-AlertsOnly`.
- Scheitert die Datenbankabfrage, steht das in der Zusammenfassung; die Spalten MB DBs Mounted, MAPI Test und Mail Flow Test zeigen Unknown. `Get-PublicFolderDatabase` läuft nur noch für Exchange 2007/2010.
- Zertifikatsablauf wird am Zeitstempel entschieden; ein vor einer Stunde abgelaufenes Zertifikat ist Fail.
- Der Mailflow-Test nimmt bei `-Server` und `-ServerList` denselben Weg wie im Gesamtlauf.
- Remote-Sitzungen der Hilfsfunktionen werden auch im Fehlerfall geschlossen.
- Die HTML-Datei entsteht nur noch mit `-ReportMode` oder ausdrücklich angegebenem `-ReportFile`.
- Werte im HTML-Bericht sind HTML-kodiert.

### Änderungen in V1.20

Aus einem zweiten Code-Review; schließt die verbliebenen Stellen, an denen eine gescheiterte Abfrage wie „alles in Ordnung" aussah.

- Scheitert die Abfrage der DAGs, der DAG-Datenbanken oder der Datenbankkopien, steht das in der DAG-Zusammenfassung und zählt als Alarm.
- `Test-ServiceHealth` ohne Ergebnis und eine leere Warteschlangenabfrage zählen als Alarm.
- `Test-MapiConnectivity` wird je Datenbank abgefangen; eine fehlgeschlagene Datenbank setzt die Spalte auf Fail.
- Replikationsprüfungen ohne Ergebnis zeigen Unknown und zählen als Alarm. Prüfungen, die in einer Umgebung regulär ohne Ergebnis bleiben, lassen sich in `$replicationchecksallowednull` am Skriptanfang ausnehmen.
- Alle Tabellenzellen des HTML-Berichts sind HTML-kodiert.
- Mit `-Server` und `-ServerList` fragt das Skript in einer Shell ab Exchange 2013 nicht mehr alle Server der Organisation ab.

## Verwandte Werkzeuge

Eigene Repos, auf die die Befunde und die Doku verweisen. Sie werden nicht mit heruntergeladen.

| Repo | Inhalt | Bezug |
|---|---|---|
| [RC4-KerberosAudit](https://github.com/jahube/RC4-KerberosAudit) | `Find-CBTExposure.ps1`: Channel-Binding-Erzwingung, IIS-Sites mit Windows-Authentifizierung, TLS-Terminierung am Load Balancer. `Invoke-RC4Audit.ps1`: Kerberos-RC4/AES, SMB- und LDAP-Signierung, NTLM | Befunde F02, F03, F16 und R14; Anmeldeaufforderungen in der Koexistenz |
| [GPO_Report_Outlook](https://github.com/jahube/GPO_Report_Outlook) | `Get-OutlookGPOAudit.ps1`: Outlook-GPO- und Registry-Einstellungen am Client (Autodiscover, RPC-Proxy, Modern Auth, MAPI/HTTP, Proxy/WPAD) | Client-Seite zu F02 und R14 |
| [Exchange-MessageTracking-GUI](https://github.com/jahube/Exchange-MessageTracking-GUI) | Oberfläche für `Get-MessageTrackingLog` über alle Transportserver mit CSV-Export | Nachrichtenfluss zu H04 |
| [Hybrid-ExchangeTools](https://github.com/jahube/Hybrid-ExchangeTools) | RemoteMailbox-Cmdlets per AD-Emulation, Graph-Lizenzfehler und Proxyadress-Konflikte, Rollback-Journal | Hybridbetrieb; kein Befund verweist darauf |
| [Oauth](https://github.com/jahube/Oauth) | `Loader.PS1`: Vorlage für die Einzeiler in [Loader.PS1](Loader.PS1) | Schnellstart |

## Herkunft und Lizenz

Originalskript von Paul Cunningham mit Beiträgen von Chris Brown, Ingmar Brückner, John A. Eppright, Jonas Borelius, Thomas Helmdach, Bruce McKay, Tony Holdgate, Ryan und @andrewcr7; Quelle: https://github.com/cunninghamp/Test-ExchangeServerHealth.ps1. MIT-Lizenz, siehe [LICENSE](LICENSE).
