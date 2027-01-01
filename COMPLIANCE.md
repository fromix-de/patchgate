# Zuordnung zum BSI IT-Grundschutz

| | |
|---|---|
| **Produkt** | patchGate, Version 1.0.0, als Appliance auf gateOS: Konfigurationsoberfläche für den Proxy-Server Squid; gateOS basiert auf OpenBSD |
| **Hersteller** | FROMIX, [www.fromix.de](https://www.fromix.de) |
| **Grundlage** | IT-Grundschutz-Kompendium, Edition 2023 |
| **Stand** | Version 1.0.0 |
| **Art des Dokuments** | Selbstauskunft des Herstellers, kein Zertifikat und kein Testat |

Dieses Dokument zeigt je Anforderung, was patchGate zusammen mit Squid und gateOS technisch
beiträgt und was bei Ihnen bleibt. Beiträge von gateOS sind als solche genannt; ohne gateOS
entfallen sie. Es soll den Grundschutz-Check verkürzen, ersetzt ihn aber nicht: Anforderungen
erfüllt immer die Institution, nie ein Produkt allein. Das BSI hat diese Zuordnung nicht
geprüft. Die Angaben sind ohne Gewähr und auf die eigenen Anforderungen zu prüfen. Weitere
Bausteine, etwa SYS.1.1, SYS.1.3 und ORP.4, enthält die Systemdokumentation, die das Gerät
selbst als PDF erstellt. Das BSI entwickelt den IT-Grundschutz derzeit zu „Grundschutz++“
weiter; bis zur Ablösung bleibt der bisherige IT-Grundschutz in einer Übergangszeit
anwendbar.

**Bewertung**

| Zeichen | Bedeutung |
|---|---|
| ● | Der technische Teil ist abgedeckt. |
| ◐ | patchGate unterstützt die Anforderung teilweise; der Rest steht daneben. |
| ○ | Kein Beitrag: organisatorische Aufgabe oder Sache anderer Systeme. |

Die Stufen lauten B (Basis), S (Standard) und H (erhöhter Schutzbedarf).

## NET.3.2 Firewall

patchGate ist ein Sicherheitsproxy für ausgehende Verbindungen über HTTP, HTTPS und FTP, also
**ein Bestandteil einer Firewall-Struktur, kein Ersatz für den Paketfilter**. Es wirkt nur,
wenn der Paketfilter jeden direkten Weg der Systeme ins Internet sperrt.

| Anforderung | Stufe | | Beitrag von patchGate | Bleibt bei Ihnen |
|---|---|---|---|---|
| A1 Erstellung einer Sicherheitsrichtlinie | B | ○ | [Textbaustein](#textbausteine-für-das-sicherheitskonzept) als Ausgangspunkt | Richtlinie erstellen, abstimmen und regelmäßig prüfen |
| A2 Festlegen der Firewall-Regeln | B | ◐ | Allowlist-Ansatz für den Verkehr über den Proxy: Was nicht freigegeben ist, wird blockiert. Freigaben gelten je Host oder Gruppe, auf Wunsch befristet. Nur Administratoren können sie ändern. | Regeln für allen übrigen Verkehr; Zuständige benennen; **Entscheidungsgründe dokumentieren**, denn eine Begründung je Regel erfasst patchGate nur als Notiz an Einträgen von Freigabelisten |
| A3 Einrichten geeigneter Filterregeln am Paketfilter | B | ◐ | gateOS: Der Paketfilter (pf) schützt das Gerät selbst, ein- und ausgehend; Proxy und Verwaltung sind nur für festgelegte Quellen erreichbar. | Paketfilter an den Netzübergängen, der jeden direkten Weg der Systeme ins Internet sperrt |
| A4 Sichere Konfiguration der Firewall | B | ◐ | Squid prüft jede Änderung vor der Übernahme, eine abgelehnte wird vollständig zurückgenommen. Änderungen stehen im Audit-Log, Passwörter sind mit bcrypt gespeichert, der Dienst läuft mit minimalen Rechten. Die interne Adresse des anfragenden Systems und der Name des Proxys werden nicht an die Ziele weitergegeben. gateOS: Netzänderungen werden zurückgenommen, wenn die Bestätigung innerhalb der Frist ausbleibt. | Integritätsschutz der Dateien; Änderungen an der Konsole dokumentieren, etwa an `squid.conf` |
| A6 Schutz der Administrationsschnittstellen | B | ◐ | Verwaltung nur über HTTPS ab TLS 1.2; die Oberfläche lässt sich an eine Adresse binden. gateOS: SSH und Weboberfläche sind im Paketfilter auf festgelegte Quellen beschränkt; Systemeinstellungen erfordern die erneute Eingabe des Kennworts. Sitzungen enden nach 15 Minuten ohne Tätigkeit und spätestens nach 8 Stunden (einstellbar); Einmalcodes als zweiter Faktor sind je Konto einschaltbar. | Quellen auf die Arbeitsplätze der Administration begrenzen. Den zweiten Faktor für alle Konten vorgeben, er wird nicht erzwungen; SSH auf Schlüssel beschränken |
| A7 Notfallzugriff auf die Firewall | B | ◐ | gateOS: An der Konsole unabhängig von der Weboberfläche administrierbar (`gatectl`). | Konsolenzugang regeln und erproben |
| A9 Protokollierung | B | ◐ | Jede erlaubte und blockierte Anfrage mit Zeit, Adresse des Systems, Ziel, Port, Ergebnis und Dauer; im `access.log` zusätzlich Quellport und IP-Adresse des Ziels. Konfigurationsänderungen, Anmeldungen und fehlgeschlagene Anmeldungen an der Weboberfläche stehen im Audit-Log, Dienstfehler im Systemlog. | Bei blockierten Anfragen fehlt die IP-Adresse des Ziels, weil Squid keine Verbindung herstellt; protokolliert ist das angefragte Ziel. Aufbewahrung des `access.log`; Protokolle des Paketfilters |
| A14 Betriebsdokumentationen | B | ◐ | Die Systemdokumentation als PDF enthält Regelwerk, Änderungen, Dienste und Konfigurationsdateien des Geräts. | Dokumentation der Betriebsaufgaben und Entscheidungsgründe |
| A16 Aufbau einer „P-A-P“-Struktur | S | ◐ | Kann den Proxy auf Anwendungsschicht für HTTP, HTTPS und FTP stellen; die Verwaltung läuft in einer eingeschränkten Laufzeitumgebung (pledge, unveil). | Die Paketfilter davor und dahinter auf eigenen Komponenten; Proxys für andere Dienste |
| A18 Administration über ein gesondertes Managementnetz | S | ◐ | Die Oberfläche lässt sich an die Adresse im Managementnetz binden. gateOS: Verwaltung und Proxy können auf getrennten Schnittstellen und Routing-Domains liegen. | Managementnetz |
| A20 Absicherung von grundlegenden Internetprotokollen | S | ◐ | HTTP und HTTPS über den Proxy | SMTP und DNS |
| A21 Temporäre Entschlüsselung des Datenverkehrs | S | ◐ | Optional je Host, Gruppe, Ziel oder Freigabeliste, mit Ausnahmen; eigene Zertifizierungsstelle einbindbar. Serverzertifikate werden gegen die hinterlegten Stammzertifikate geprüft. | Rechtsgrundlage und Information der Betroffenen. Eine Prüfung auf Schadsoftware ist nicht enthalten, Vorgaben zu veralteten Verschlüsselungsverfahren setzt patchGate nicht. |
| A22 Sichere Zeitsynchronisation | S | ◐ | gateOS: Zeitabgleich durch `ntpd` mit einstellbaren Zeitservern | Vertrauenswürdige Zeitserver bereitstellen |
| A23 Systemüberwachung und -Auswertung | S | ◐ | Sechs Indikatoren für auffälliges Verhalten, Hinweise auf Squid-Fehler und ablaufende Zertifikate, tägliche E-Mail, sofortige Meldung von Störungen | Überwachung von außen für den Ausfall des Systems |
| A25 Erweiterter Integritätsschutz für die Konfigurationsdateien | H | ◐ | patchGate schreibt seine Squid-Konfiguration beim Start aus der Datenbank neu. gateOS: Die Systemdokumentation enthält Prüfsummen der Konfigurationsdateien. | Regelmäßiger Vergleich; Integritätsprüfung der Datenbank und Systemdateien |
| A29 Einsatz von Hochverfügbarkeitslösungen | H | ◐ | gateOS: Zwei Knoten mit gemeinsamen Adressen und abgeglichener Konfiguration; fällt der Master aus, übernimmt das Backup. Bestehende Verbindungen brechen dabei ab. Erprobt mit virtuellen Maschinen, nicht auf eigener Hardware. | Getrennte Aufstellung und Stromversorgung, redundante Netzanbindung, regelmäßige Erprobung der Übernahme |
| A31 Einsatz von zertifizierten Produkten | H | ○ | patchGate ist nicht nach Common Criteria evaluiert. | Bedarf in der Risikoanalyse klären |

Zu A8, A10, A15, A17, A19, A24, A26, A27, A28, A30 und A32 leistet patchGate keinen Beitrag. A5,
A11, A12 und A13 sind entfallen.

## OPS.1.1.3 Patch- und Änderungsmanagement

patchGate verteilt keine Patches. Es schafft den kontrollierten Zugang zu den Quellen der
Hersteller für Systeme, die sonst keinen Internetzugang haben. Für das Gerät selbst zeigt
gateOS verfügbare Aktualisierungen an, prüft ihre Signatur und installiert sie erst nach
Bestätigung durch einen Administrator.

| Anforderung | Stufe | | Beitrag von patchGate | Bleibt bei Ihnen |
|---|---|---|---|---|
| A1 Konzept für das Patch- und Änderungsmanagement | B | ○ | Textbaustein. Änderungen an den Freigaben sind im Audit-Log dokumentiert. | Konzept, Genehmigung, Tests, Rückfalllösungen |
| A2 Festlegung der Zuständigkeiten | B | ◐ | Getrennte Rollen für System, Regeln, Freigabe, Revision und Betrachter | Zuständige festlegen |
| A3 Konfiguration von Autoupdate-Mechanismen | B | ◐ | Update-Mechanismen erreichen nur freigegebene Quellen; neue Update-Ziele fallen als blockierte Anfragen auf. | Umgang mit Autoupdates festlegen und auf den Systemen einstellen |
| A15 Regelmäßige Aktualisierung von IT-Systemen und Software | B | ◐ | Ermöglicht Updates in abgeschotteten Netzen. Die Statistik zeigt, wann Systeme ihre Quellen abrufen; inaktive Systeme werden gemeldet. | Bewerten, priorisieren und einspielen. Ein Abruf belegt nicht, dass ein Patch installiert wurde. |
| A10 Sicherstellung der Integrität und Authentizität von Softwarepaketen | S | ◐ | Beschränkt den Bezug auf freigegebene Quellen; die mitgelieferten Listen beruhen auf Angaben der Hersteller und Projekte. | Prüfsummen und Signaturen prüfen die Systeme selbst. patchGate prüft die Pakete nicht. |
| A11 Kontinuierliche Dokumentation der Informationsverarbeitung | S | ◐ | Audit-Log und Systemdokumentation für die Freigaben | Dokumentation der übrigen Änderungen |

Zu A5 bis A9 und A12 bis A14 leistet patchGate keinen Beitrag. A4 und A16 sind entfallen.

## OPS.1.1.5 Protokollierung

| Anforderung | Stufe | | Beitrag von patchGate | Bleibt bei Ihnen |
|---|---|---|---|---|
| A3 Konfiguration der Protokollierung auf System- und Netzebene | B | ◐ | Protokolliert ab Werk alle Anfragen und alle Änderungen; Meldungen des Betriebssystems erfasst `syslogd`. | Stichproben |
| A4 Zeitsynchronisation der IT-Systeme | B | ◐ | gateOS: `ntpd`; Zeitserver und Zustand stehen in der Systemdokumentation | Einheitliche Zeitquelle für alle Systeme |
| A5 Einhaltung rechtlicher Rahmenbedingungen | B | ◐ | Einstellbare Fristen mit automatischer Löschung in der Datenbank. Die Oberfläche bietet keine Funktion, um einzelne Einträge zu ändern oder zu löschen. | Rechtsgrundlage, Fristen, Personalvertretung, Aufbewahrung des `access.log` von Squid (Voreinstellung: sieben Tagesarchive). Vorlage: [DATENSCHUTZ.md](DATENSCHUTZ.md) |
| A6 Aufbau einer zentralen Protokollierungsinfrastruktur | S | ◐ | Betriebs- und Audit-Log werden über syslogd weitergeleitet, die Proxy-Zugriffe wahlweise, siehe [Handbuch](docs/HANDBUCH.md#weiterleitung-an-einen-syslog-server). Bei TLS wird das Zertifikat des Servers geprüft. | Weiterleitung einrichten. Das Protokoll des Paketfilters (`pflog`) und `cache.log` bleiben lokal. |
| A10 Zugriffsschutz für Protokollierungsdaten | S | ◐ | Rollen, keine Änderungsfunktion in der Oberfläche | Personen mit root-Rechten auf dem System können Daten verändern. |

Die übrigen Anforderungen betreffen die zentrale Protokollierung. Den kontrollierten Weg
dorthin übernimmt der Baustein [syslogGate](https://github.com/fromix-de/sysloggate).

## CON.3 Datensicherungskonzept

Die Zuordnung betrifft die Sicherung von patchGate selbst, nicht die Ihrer übrigen Systeme.

| Anforderung | Stufe | | Beitrag von patchGate | Bleibt bei Ihnen |
|---|---|---|---|---|
| A2 Festlegung der Verfahrensweisen | B | ◐ | Nächtliche Sicherung, Uhrzeit und Anzahl einstellbar (Standard: 02:00 Uhr, sieben Stände). | **Kopie auf ein separates Medium.** Die Sicherung liegt zunächst auf demselben System und genügt allein nicht. |
| A4 Erstellung von Datensicherungsplänen | B | ○ | Textbaustein; Wiederherstellung im [Handbuch](docs/HANDBUCH.md#sicherung-und-wiederherstellung) beschrieben | Plan übernehmen und ergänzen |
| A5 Regelmäßige Datensicherung | B | ◐ | Automatisch; nach Ausfallzeit beim nächsten Start nachgeholt, ein Fehler wird gemeldet. | Die nächtliche Sicherung enthält weder `squid.conf` noch private TLS-Schlüssel. Unter gateOS regelmäßig die Gesamtsicherung erstellen, die beides umfasst; sonst gesondert sichern. |
| A12 Sichere Aufbewahrung der Speichermedien | B | ○ | – | räumlich getrennte Aufbewahrung |
| A14 Schutz von Datensicherungen | B | ◐ | Ablage nur für den Dienst und root zugänglich. gateOS: Die Gesamtsicherung ist mit einem Kennwort verschlüsselt. | Schutz der Kopien vor Zugriff und Überschreiben |
| A15 Regelmäßiges Testen | B | ○ | Anleitung zur Wiederherstellung | Test durchführen |
| A13 Einsatz kryptografischer Verfahren | H | ◐ | gateOS: Die Gesamtsicherung ist mit AES-256-GCM verschlüsselt. Die nächtliche Sicherung ist nicht verschlüsselt. | Kennwort sicher verwahren; nächtliche Sicherungen bei der Auslagerung verschlüsseln |

A1 und A6 sind organisatorische Aufgaben, A7 und A9 betreffen die Beschaffung eines
Sicherungssystems und Online-Speicher. A3, A8, A10 und A11 sind entfallen.

## Textbausteine für das Sicherheitskonzept

Angaben in eckigen Klammern sind zu ersetzen. Streichen Sie, was bei Ihnen nicht zutrifft.

### Ausgehende Verbindungen (zu NET.3.2)

> Systeme in [Netzsegment] haben keinen direkten Zugang zum Internet; [Paketfilter] unterbindet
> jede direkte Verbindung. Verbindungen über HTTP, HTTPS und FTP sind ausschließlich über den
> Sicherheitsproxy patchGate möglich. Er arbeitet nach dem Allowlist-Ansatz: Ziele, die für ein
> System oder seine Gruppe nicht freigegeben sind, werden blockiert und protokolliert.
>
> Freigaben erteilt [Rolle] auf Antrag von [Rolle]. Der Grund wird in [Ticketsystem]
> dokumentiert, vorübergehend benötigte Freigaben werden befristet. patchGate erfasst jede
> Änderung mit Person und Zeitpunkt im Audit-Log. [Rolle] prüft [vierteljährlich] anhand der
> Systemdokumentation, ob die Freigaben noch erforderlich sind. Die Verwaltung ist nur aus
> [Managementnetz] erreichbar.

### Entschlüsselung (zu NET.3.2.A21)

> TLS-Verbindungen werden [nicht entschlüsselt / nur für folgende Gruppen und Ziele
> entschlüsselt: …]. [Begründung, Rechtsgrundlage, Beteiligung von Datenschutz und
> Personalvertretung.] Ausgenommen sind [Ziele]. Die verwendete Zertifizierungsstelle wurde von
> [eigene PKI] ausschließlich für diesen Zweck ausgestellt.

### Bezug von Updates (zu OPS.1.1.3)

> Server in [Netzsegment] beziehen Updates über patchGate ausschließlich aus freigegebenen
> Quellen der Hersteller. Die Authentizität der Pakete prüfen die Systeme anhand der Signaturen
> der Hersteller. [Rolle] kontrolliert nach jedem Patchlauf mit [Werkzeug], ob die Patches
> installiert sind.

### Datensicherung (zu CON.3)

> patchGate sichert täglich um [02:00] Uhr Datenbank und Einstellungen und hält [sieben]
> Stände vor. [Werkzeug oder Verfahren] überträgt die Sicherungen [täglich] verschlüsselt auf
> [separates Medium, Standort]. `squid.conf` und die privaten Schlüssel der Zertifikate sind
> darin nicht enthalten. Sie sichert die verschlüsselte Gesamtsicherung von gateOS, die [Rolle]
> [monatlich und nach jeder Änderung am System] erstellt und unter [Ort] aufbewahrt. Die Wiederherstellung folgt der
> Dokumentation von patchGate und wird [halbjährlich] getestet, zuletzt am [Datum].

## Quellen

- [NET.3.2 Firewall, Edition 2023](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Grundschutz/IT-GS-Kompendium_Einzel_PDFs_2023/09_NET_Netze_und_Kommunikation/NET_3_2_Firewall_Edition_2023.pdf?__blob=publicationFile)
- [OPS.1.1.3 Patch- und Änderungsmanagement, Edition 2023](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Grundschutz/IT-GS-Kompendium_Einzel_PDFs_2023/04_OPS_Betrieb/OPS_1_1_3_Patch_und_Aenderungsmanagement_Edition_2023.pdf?__blob=publicationFile)
- [OPS.1.1.5 Protokollierung, Edition 2023](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Grundschutz/IT-GS-Kompendium_Einzel_PDFs_2023/04_OPS_Betrieb/OPS_1_1_5_Protokollierung_Edition_2023.pdf?__blob=publicationFile)
- [CON.3 Datensicherungskonzept, Edition 2023](https://www.bsi.bund.de/SharedDocs/Downloads/DE/BSI/Grundschutz/IT-GS-Kompendium_Einzel_PDFs_2023/03_CON_Konzepte_und_Vorgehensweisen/CON_3_Datensicherungskonzept_Edition_2023.pdf?__blob=publicationFile)
- [BSI zum Übergang auf Grundschutz++](https://www.bsi.bund.de/DE/Themen/Unternehmen-und-Organisationen/Standards-und-Zertifizierung/Grundschutz-in-der-Informationssicherheit/isms_node.html)
