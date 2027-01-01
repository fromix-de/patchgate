# Datenschutz: Mustervorlagen für den Einsatz von patchGate

patchGate protokolliert, welches System wann welches Ziel aufruft. Bei Servern ist der
Personenbezug gering, bei Arbeitsplätzen dagegen lässt sich daraus das Verhalten einzelner
Beschäftigter ablesen. Dieses Dokument enthält die technischen Angaben und zwei Vorlagen:

1. [Eintrag in das Verzeichnis von Verarbeitungstätigkeiten](#vorlage-1-eintrag-in-das-verzeichnis-von-verarbeitungstätigkeiten) (Art. 30 DSGVO)
2. [Vorprüfung und Datenschutz-Folgenabschätzung](#vorlage-2-vorprüfung-und-datenschutz-folgenabschätzung) (Art. 35 DSGVO)

> [!IMPORTANT]
> Die Vorlagen sind eine Arbeitshilfe und keine Rechtsberatung. Verantwortlich ist die Stelle,
> die patchGate betreibt. Stimmen Sie den Einsatz mit Ihrer oder Ihrem
> Datenschutzbeauftragten und, soweit Beschäftigtendaten betroffen sind, mit der
> Personalvertretung ab. Angaben in eckigen Klammern sind zu ersetzen.

## Technische Angaben

patchGate ist eine Konfigurationsoberfläche für den Proxy-Server Squid auf OpenBSD.
Den Datenverkehr steuert und protokolliert Squid, patchGate erzeugt dessen Konfiguration und
wertet das Zugriffslog aus.

patchGate läuft vollständig auf Ihrem System und überträgt keine Daten an FROMIX. Verbindungen
entstehen zu den freigegebenen Zielen, zu dem von Ihnen eingestellten DNS-Server und, bei
eingeschalteter Benachrichtigung, zum lokalen Maildienst. Dazu kommt ein Syslog-Server, wenn Sie
die Weiterleitung einrichten. Er erhält immer Systemprotokolle, Betriebslog und Audit-Log
(Benutzername, IP-Adresse des Arbeitsplatzes, Aktion). Die Proxy-Zugriffe mit Client-Adressen und
Zielen erhält er nur, wenn Sie *Proxy-Zugriffe mitsenden* einschalten. Aufbewahrung und Zugriff
auf dem Syslog-Server regeln Sie dort.

Die interne IP-Adresse des anfragenden Systems und den Namen des Proxys gibt Squid
nicht an die aufgerufenen Ziele weiter. patchGate trägt diese
[Einstellung](docs/HANDBUCH.md#zugriffslog-und-interne-adressen) selbst ein.

### Speicherorte und Fristen

| Daten | Inhalt | Löschung in der Voreinstellung |
|---|---|---|
| Live-Log | Zeit, IP-Adresse des Systems, Methode, Ziel, Ergebnis und Dauer. Bei HTTP, FTP und entschlüsselten Verbindungen die vollständige Adresse mit Pfad, sonst nur Hostname und Port. | nach 30 Tagen, einstellbar |
| Statistik | stündliche Anzahl je IP-Adresse **und Ziel**, ohne Pfad | nach 365 Tagen, einstellbar |
| Hosts | IP-Adresse, DNS-Name, vergebener Name, Gruppen | keine automatische Löschung, manuell möglich |
| Audit-Log | Benutzername, IP-Adresse des Arbeitsplatzes, Aktion, Zeitpunkt; auch An- und Abmeldungen | nach 730 Tagen, einstellbar ab 90 Tagen oder unbegrenzt; der jüngste Eintrag zu den Freigaben bleibt |
| `access.log` von Squid | wie Live-Log, zusätzlich Quellport, IP-Adresse und Port des Ziels | tägliche Rotation, sieben Archive (`/etc/newsyslog.conf`) |
| Nächtliche Sicherungen | Datenbank und Einstellungen | der achte Stand ersetzt den ältesten, einstellbar |
| Sicherungen bei Aktualisierung | Datenbank, Einstellungen, Programm | **keine automatische Löschung**, `/var/backups/patchgate` |

Der hervorgehobene Speicherort ist im Löschkonzept gesondert zu regeln: Die Sicherungen sind
regelmäßig zu entfernen. Sicherungen enthalten Einträge auch dann noch, wenn sie in der Datenbank
bereits gelöscht sind. Prüfen Sie außerdem, ob Sie die Statistik so lange benötigen: Sie zeigt
ein Jahr lang, welches System welches Ziel aufgerufen hat.

Inhalte von Downloads oder Webseiten speichert patchGate nicht. Squid hält abgerufene Inhalte
zeitweise im Arbeitsspeicher vor.

### Schutzmaßnahmen des Produkts

| Maßnahme | Wirkung | Grenze |
|---|---|---|
| TLS wird standardmäßig durchgeleitet | Inhalte und genaue Adressen bleiben verborgen, sichtbar ist nur der Hostname. | Bei eingeschalteter TLS-Prüfung liegen Inhalte entschlüsselt in Squid vor, und vollständige Adressen stehen im Log. |
| Entschlüsselung nur gezielt | je Host, Gruppe, Ziel oder Freigabeliste, mit Ausnahmen | Die Auswahl treffen Administratoren; ein Vier-Augen-Prinzip gibt es nicht. |
| Rollen | Sechs Rollen mit abgestuften Rechten, persönliche Konten | **Auch Betrachter sehen das Live-Log.** Anmeldung mit Benutzername und Kennwort, auf Wunsch über das eigene Verzeichnis (LDAPS); der zweite Faktor ist je Konto einschaltbar, ab Werk aus |
| Audit-Log | Änderungen sind nachvollziehbar. | Das Lesen des Live-Logs wird nicht protokolliert. |
| Minimale Rechte des Dienstes | begrenzt die Folgen eines Angriffs | Datenträger und Sicherungen sind nicht verschlüsselt. |

Eine Schwärzung oder Kürzung von IP-Adressen gibt es nicht.

---

## Vorlage 1: Eintrag in das Verzeichnis von Verarbeitungstätigkeiten

| Angabe nach Art. 30 Abs. 1 DSGVO | Eintrag |
|---|---|
| **Bezeichnung** | Kontrolle und Protokollierung ausgehender Verbindungen (patchGate) |
| **Verantwortlicher** (a) | [Institution, Anschrift, Kontakt, Vertretung] |
| **Datenschutzbeauftragte Person** (a) | [Name, Kontakt] |
| **Zwecke** (b) | Gewährleistung der Informationssicherheit: Beschränkung ausgehender Verbindungen auf erforderliche Ziele, Erkennen von Fehlern und Angriffen, Nachweis der Freigaben. Keine Verwendung zur Leistungs- oder Verhaltenskontrolle. |
| **Rechtsgrundlage** (ergänzend) | [Von der verantwortlichen Stelle zu bestimmen. Öffentliche Stellen prüfen insbesondere Art. 6 Abs. 1 Buchst. c und e DSGVO in Verbindung mit Landesrecht und den Vorgaben zur Informationssicherheit.] |
| **Betroffene Personen** (c) | Administratoren; [Beschäftigte, soweit Arbeitsplätze den Proxy nutzen] |
| **Datenkategorien** (c) | IP-Adressen und Namen der Systeme, aufgerufene Ziele, Zeitpunkte; für Nutzende von patchGate zusätzlich Benutzername und ausgeführte Aktionen |
| **Empfänger** (d) | IT-Betrieb; [Betreiber des zentralen Protokollsystems]; im Einzelfall [Informationssicherheitsbeauftragte, Strafverfolgung]; [Auftragsverarbeiter] |
| **Übermittlung in Drittländer** (e) | [Prüfen: Freigegebene Ziele können in Drittländern liegen und erhalten mindestens die öffentliche IP-Adresse der Institution. Protokolldaten übermittelt patchGate dorthin nicht.] |
| **Löschfristen** (f) | Live-Log [30 Tage], Statistik [365 Tage], Audit-Log [730 Tage], `access.log` [Regelung], Sicherungen [Regelung], zentrales System [Frist] |
| **Technische und organisatorische Maßnahmen** (g) | Durchleitung von TLS ohne Entschlüsselung [Ausnahmen], Rollen, Audit-Log, HTTPS, Zugriff nur aus dem Verwaltungsnetz, [Verschlüsselung der Datenträger und Sicherungen], [weitere] |
| **Stand** | [Datum, Bearbeitung, nächste Überprüfung] |

---

## Vorlage 2: Vorprüfung und Datenschutz-Folgenabschätzung

### Schritt 1: Ist eine Folgenabschätzung nötig?

Sie ist nötig, wenn die Verarbeitung voraussichtlich ein hohes Risiko für die Betroffenen
bedeutet (Art. 35 Abs. 1 DSGVO). Dokumentieren Sie das Ergebnis auch dann, wenn Sie sie
verneinen.

| Prüffrage | Antwort | Hinweis |
|---|---|---|
| Nutzen nur Server und Anlagen den Proxy oder auch Arbeitsplätze? | [Server / auch Arbeitsplätze] | Arbeitsplätze erhöhen das Risiko deutlich. |
| Werden TLS-Verbindungen von Arbeitsplätzen entschlüsselt? | [ja/nein] | Betrifft Inhalte der Kommunikation; rechtlich gesondert prüfen. |
| Steht die Verarbeitung auf der Liste der zuständigen Aufsichtsbehörde (Art. 35 Abs. 4)? | [ja/nein] | Maßgeblich ist die Liste Ihrer Aufsichtsbehörde für öffentliche Stellen. Die Liste der Datenschutzkonferenz (Version 1.1) gilt für den nicht-öffentlichen Bereich. |
| Werden Daten über das Verhalten von Beschäftigten umfangreich verarbeitet und könnten zur Bewertung ihrer Arbeit dienen? | [ja/nein] | Nr. 8 der genannten Liste nennt als Beispiel die zentrale Aufzeichnung von Aktivitäten am Arbeitsplatz, um unerwünschtes Verhalten zu erkennen. |
| **Ergebnis** | [erforderlich / nicht erforderlich, weil …] | Rat der oder des Datenschutzbeauftragten: [Datum, Votum] |

### Schritt 2: Beschreibung der Verarbeitung (Art. 35 Abs. 7 Buchst. a)

> Systeme von [Institution] in [Netzsegment] erreichen das Internet über HTTP, HTTPS und FTP
> nur über patchGate. Es prüft jede Anfrage gegen die Freigaben und protokolliert Zeit,
> IP-Adresse des Systems, Ziel und Ergebnis. TLS-Verbindungen werden [nicht / für … ]
> entschlüsselt. Zugriff auf die Oberfläche haben [Anzahl und Rolle der Personen]. Zweck ist die
> Informationssicherheit.

### Schritt 3: Notwendigkeit und Verhältnismäßigkeit (Buchst. b)

| Frage | Vorschlag |
|---|---|
| Warum ist die Verarbeitung nötig? | Ohne Protokoll lassen sich fehlende Freigaben und unerlaubte Verbindungen nicht erkennen. [Ergänzen] |
| Geht es mit weniger Daten? | Fristen für Live-Log und Statistik verkürzen; Arbeitsplätze ausnehmen; TLS nicht entschlüsseln. [Entscheidung] |
| Sind die Fristen angemessen? | [Begründung je Frist, besonders für die Statistik] |
| Wie werden Betroffene informiert? | [Datenschutzhinweise, Dienstvereinbarung] |

### Schritt 4: Risiken und Maßnahmen (Buchst. c und d)

Die Bewertung hängt von Ihrer Umgebung ab und ist deshalb offen gelassen.

| Risiko | Maßnahmen im Produkt | Maßnahmen bei Ihnen | Restrisiko |
|---|---|---|---|
| Kontrolle von Verhalten oder Leistung Beschäftigter | einstellbare Fristen | Dienstvereinbarung, Zweckbindung, kleiner Kreis von Berechtigten, kurze Fristen | [gering/mittel/hoch] |
| Einsicht in vertrauliche Inhalte durch Entschlüsselung | standardmäßig aus, Ausnahmen je Ziel | nur für Server einschalten, Banken, Gesundheit und Personalvertretung ausnehmen | [ ] |
| Missbrauch der Zertifizierungsstelle zur Entschlüsselung | Schlüssel für die Weboberfläche nicht lesbar | Zwischenzertifikat nur für diesen Zweck, Sperrung vorbereiten | [ ] |
| Unbefugte Einsicht in Protokolle | Rollen, HTTPS, strikte Rechte | Zugriff nur aus dem Verwaltungsnetz, persönliche Konten, Verschlüsselung der Datenträger | [ ] |
| Zu lange Speicherung | automatische Löschung in der Datenbank | Regelung für `access.log`, Sicherungen und zentrales System | [ ] |

### Schritt 5: Ergebnis

| | |
|---|---|
| Verbleibendes Risiko | [vertretbar / hoch; bei hohem Restrisiko Aufsichtsbehörde nach Art. 36 DSGVO konsultieren] |
| Stellungnahme Datenschutz | [Datum, Name] |
| Beteiligung Personalvertretung | [Datum, Ergebnis] |
| Freigabe durch die verantwortliche Stelle | [Datum, Name] |
| Nächste Überprüfung | [Datum oder Anlass] |

## Quellen

- [Art. 30 DSGVO](https://dsgvo-gesetz.de/art-30-dsgvo/) und [Art. 35 DSGVO](https://dsgvo-gesetz.de/art-35-dsgvo/)
- [Datenschutzkonferenz: Anwendungshinweise](https://www.datenschutzkonferenz-online.de/anwendungshinweise.html) mit der Liste nach Art. 35 Abs. 4 DSGVO
- [Standard-Datenschutzmodell](https://www.datenschutz-mv.de/datenschutz/datenschutzmodell/) mit dem Baustein 43 „Protokollieren“
