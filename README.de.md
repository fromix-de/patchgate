<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.png">
    <img src="docs/logo.png" alt="patchGate" width="420">
  </picture>
</h1>

<p align="center"><a href="README.md">English</a> | <strong>Deutsch</strong></p>

**Kontrollierter Update-Zugang für Systeme ohne Internetzugang.**

patchGate ist eine Konfigurationsoberfläche für den Proxy-Server Squid unter OpenBSD. Sie
betreibt Squid als Allowlist-Proxy: Squid lässt standardmäßig keine Verbindung zu
(Default-Deny), patchGate verwaltet die Freigaben je Host oder Gruppe, erzeugt daraus die
Squid-Konfiguration und wertet das access.log von Squid aus.

Einsatzzweck sind Server, Steuerungen und Appliances in abgeschotteten Netzen. Sie haben
keinen Internetzugang, benötigen aber für Updates, Virensignaturen und Lizenzprüfungen
Verbindungen zu einzelnen Zielen. Anfragen an nicht freigegebene Ziele blockiert Squid;
patchGate zeigt sie im Live-Log an. Dort wird ein blockiertes Ziel mit einem einzigen Klick
freigegeben, dauerhaft oder befristet. Konfigurationsdateien müssen dafür nicht bearbeitet
werden.

Die Statistik zeigt zudem, zu welchen Uhrzeiten die Systeme ihre Patches beziehen. Daraus
ist ersichtlich, in welchen Zeitfenstern noch Kapazität für die Patchläufe weiterer Server
frei ist.

patchGate wird von [FROMIX](https://www.fromix.de) entwickelt.

<p align="center">
  <img src="docs/screenshots/tour.gif" alt="Rundgang durch die Weboberfläche: Übersicht, Live-Log, Hosts, Gruppe, Freigabelisten und Statistik" width="880">
</p>

## Funktionen im Überblick

### Freigaben

- Freigaben je Host oder Gruppe als Domain, Subdomain-Wildcard, URL oder URL-Präfix,
  dauerhaft oder befristet.
- Mitgelieferte Freigabelisten für die Update-Quellen gängiger Betriebssysteme (Debian,
  Ubuntu, Red Hat und Derivate, SUSE, FreeBSD, OpenBSD, Windows Update, WSUS und weitere)
  sowie für Netzwerk- und Firewall-Appliances (Fortinet, Palo Alto Networks, Sophos,
  LANCOM und weitere).
- Port- und Protokolltabelle: Ziele sind nur auf freigegebenen Ports mit dem erwarteten
  Protokoll erreichbar.
- Squid prüft jede Änderung vor der Übernahme (`squid -k parse`). Eine abgelehnte
  Konfiguration wird vollständig zurückgesetzt.

### Anomalieerkennung

Sechs Indikatoren vergleichen jeden Host mit seinem eigenen bisherigen Verhalten: Anstieg
der Blockierungen, viele verschiedene Ziele, Ziele als IP-Adresse, Aktivität zu einer
ungewöhnlichen Uhrzeit, nicht freigegebene Ports und Hosts ohne Anfragen. Die Übersicht
zeigt Auffälligkeiten mit Erläuterung und den betroffenen Hosts. Administratoren können
eine Auffälligkeit bestätigen, für einen Zeitraum stummschalten oder den Host bei einem
Fehlalarm vom Indikator ausnehmen. Optional fasst eine tägliche E-Mail die offenen
Auffälligkeiten zusammen.

### Optionale TLS-Prüfung

Standardmäßig leitet patchGate TLS-Verbindungen unverändert durch und entscheidet anhand
des Hostnamens. Wo dies nicht ausreicht, wird TLS gezielt aufgebrochen (SSL-Bump): je
Host, Gruppe, Ziel oder Freigabeliste. In diesem Fall greifen auch Regeln für einzelne
URLs. Ziele mit Certificate Pinning können ausgenommen werden. Das Zertifikat stammt aus der
eigenen PKI, wird manuell abgelegt oder von patchGate als lokale CA erzeugt.

> [!IMPORTANT]
> Für die TLS-Prüfung genügt ein Zwischenzertifikat (Intermediate-CA) aus der eigenen PKI.
> Diese Variante wird empfohlen; eine eigene Stamm-CA ist nicht erforderlich.

### Statistik und Update-Zeitfenster

Die Statistik zeigt erlaubte und blockierte Anfragen über bis zu 365 Tage und lässt sich
bis auf Stundenebene vergrößern. Ranglisten zeigen für den gewählten Zeitraum die aktiven
Hosts und Ziele. Daraus ist ersichtlich, zu welchen Uhrzeiten die Patchläufe stattfinden
und in welchen Zeitfenstern noch Kapazität frei ist. Neue Server können ihre Patchläufe in
diese Zeitfenster legen.

### Betrieb

- Weboberfläche über HTTPS; Adresse und Port sind im laufenden Betrieb änderbar.
- Rollen Administrator und Betrachter, Audit-Log aller Änderungen.
- Freigabebericht als PDF für Audits: verwendete Freigabelisten und die erreichbaren Ziele
  jedes Hosts.
- Sicherung als Download und jede Nacht automatisch; Uhrzeit und Zahl der aufbewahrten
  Sicherungen sind in der Weboberfläche einstellbar.
- Sandbox mit pledge und unveil, doas nur für festgelegte Befehle.
- Oberfläche in Deutsch und Englisch, helles und dunkles Farbschema.

## Screenshots

Die Abbildungen zeigen eine Demo-Installation mit fiktiven Hosts und Anfragen.

| | |
|---|---|
| [![Übersicht](docs/screenshots/overview.png)](docs/screenshots/overview.png) | [![Live-Log](docs/screenshots/log.png)](docs/screenshots/log.png) |
| **Übersicht:** Lage der letzten 24 Stunden, Anomalieerkennung und offene Aufgaben | **Live-Log:** erlaubte und blockierte Anfragen, Freigabe mit einem Klick |
| [![Hosts](docs/screenshots/clients.png)](docs/screenshots/clients.png) | [![Gruppe](docs/screenshots/group.png)](docs/screenshots/group.png) |
| **Hosts:** Gruppen, freigegebene Ziele, Ausnahmen und Blockierungen je Host | **Gruppe:** Mitglieder, Freigabelisten, TLS-Prüfung und Zugriffsprüfung |
| [![Freigabelisten](docs/screenshots/presets.png)](docs/screenshots/presets.png) | [![Statistik](docs/screenshots/stats.png)](docs/screenshots/stats.png) |
| **Freigabelisten:** mitgelieferte Update-Quellen, Import und Export | **Statistik:** 30 Tage, bis auf Stundenebene vergrößerbar; die Spitze am 08.12. entspricht einem Patchday |

## Systemanforderungen

| | Minimum | Empfehlung |
|---|---|---|
| Betriebssystem | OpenBSD 8.0, amd64 | OpenBSD 8.0, amd64 |
| Prozessor | 1 vCPU | 2 vCPU |
| Arbeitsspeicher | 512 MB | 1 GB; 2 GB beim Bauen aus dem Quelltext |
| Festplatte | 8 GB | 16 GB, davon ausreichend Platz in `/var` (siehe unten) |
| Netz | Internetzugang für die Installation und die freigegebenen Ziele | wie Minimum |

Die Mindestausstattung entspricht dem getesteten System (1 vCPU, 512 MB, ohne Swap) und
genügt für den Betrieb des fertigen Release-Pakets. Die 8 GB Festplatte entsprechen der
Empfehlung des OpenBSD-FAQ für eine Installation.

Die Empfehlung verdoppelt Prozessor und Arbeitsspeicher, damit Reserven für
Lastspitzen bestehen:

- **Arbeitsspeicher:** Squid hält zwischengespeicherte Objekte standardmäßig bis zu 256 MB
  im Speicher (`cache_mem`). Bei eingeschalteter TLS-Prüfung erzeugen zusätzliche
  Hilfsprozesse die Zertifikate. Für das Bauen aus dem Quelltext benötigt allein der
  Compiler für das Paket `modernc.org/sqlite/lib` rund 650 MB (siehe [Build](#build)).
- **Prozessor:** Beim Aufbrechen baut Squid je Verbindung zwei TLS-Sitzungen auf, zum
  Client und zum Ziel. Mit einem zweiten Kern bleiben Weboberfläche und Log-Auswertung auch
  unter Last bedienbar.
- **Festplatte:** Die Datenbank wächst mit der Zahl der Anfragen. Gemessen wurden rund
  0,3 KB je Anfrage einschließlich der Statistik, das access.log von Squid umfasst rund
  110 Byte je Anfrage. Das Live-Log wird standardmäßig 30 Tage aufbewahrt
  (`logs.retention_days`), die stündlichen Statistiken 365 Tage. Hinzu kommen die
  Sicherungen unter `/var/backups/patchgate`, die bei jeder Aktualisierung entstehen, und
  die nächtlichen Sicherungen unter `/var/db/patchgate-backups` (standardmäßig sieben). Beide
  enthalten die Datenbank.

| Anfragen pro Tag | Datenbank bei 30 Tagen Aufbewahrung | access.log pro Tag |
|---|---|---|
| 10.000 | ca. 90 MB | ca. 1,1 MB |
| 100.000 | ca. 0,9 GB | ca. 11 MB |
| 1.000.000 | ca. 9 GB | ca. 110 MB |

Datenbank und Logs liegen in `/var`; die Partition ist entsprechend zu bemessen. Die Werte
stammen aus einer Demo-Installation und dienen als Richtgröße.

## Schnellstart

Voraussetzung ist OpenBSD 8.0 auf amd64 mit Internetzugang während der Installation:

```sh
ftp -o install.sh https://github.com/fromix-de/patchgate/releases/latest/download/install.sh
less install.sh
doas ksh install.sh
```

Das Skript installiert Squid aus den Paketen, lädt das aktuelle Release, prüft dessen
SHA256-Prüfsumme und fragt Adresse und Port der Weboberfläche, die Proxy-Adresse, den
Umgang mit einer vorhandenen `squid.conf` und das Administratorkonto ab. Anschließend ist
die Weboberfläche unter `https://<adresse>:8443` erreichbar. Einzelheiten enthält der
Abschnitt [Installation auf OpenBSD](#installation-auf-openbsd).

Eine Aktualisierung auf das aktuelle Release erfolgt mit denselben Befehlen, siehe
[Aktualisierung](#aktualisierung).

## Architektur

```
Squid access.log ──► logtail ──► ingest ──► SQLite ◄── web (UI, SSE /events)
                                   │  │                    │
                                   │  └► PTR-Worker (UDP)  ▼
                                   └► Module-Hooks       policy.Applier
                                                           │  (Transaktion)
                                                           ▼
                                   squidconf: Render ► atomar schreiben ►
                                   doas squid -k parse ─(Fehler)► Rollback Dateien + DB
                                                       └(OK)► doas squid -k reconfigure
```

| Paket | Aufgabe |
|---|---|
| `cmd/patchgate` | CLI, Verdrahtung, Sandbox, Lebenszyklus |
| `internal/config` | YAML-Konfiguration, Standardwerte, Validierung (unbekannte Schlüssel gelten als Fehler) |
| `internal/validate`, `internal/rule` | Allowlist-Validatoren für IP-Adresse, Domain, Wildcard, URL und Namen |
| `internal/store` | SQLite (modernc, WAL), ausschließlich parametrisierte Anweisungen, Migrationen |
| `internal/squidconf` | Squid-Dateien erzeugen, atomar schreiben, parse/reconfigure, Rollback |
| `internal/policy` | Übernahme einer Änderung nur, wenn Squid die Konfiguration akzeptiert |
| `internal/logtail`, `internal/squidlog`, `internal/ingest` | Log verfolgen (Rotation, Kürzung), auswerten, speichern, Hosts anlegen |
| `internal/dnsptr` | PTR-Abfragen direkt per UDP an den konfigurierten Resolver |
| `internal/presets` | Standard-Freigabelisten (je Liste einmal angelegt), Import und Export als JSON oder YAML |
| `internal/report` | Freigabebericht: Datenmodell der gültigen Freigaben und Ausgabe als PDF |
| `internal/pdf` | PDF-Ausgabe ohne Abhängigkeiten mit den Standardschriften Helvetica, Helvetica-Bold und Courier |
| `internal/check` | Zugriffsprüfung: wertet die gespeicherte Konfiguration für einen Host oder eine Gruppe und ein Ziel so aus wie die erzeugte Squid-Konfiguration |
| `internal/web` | Basic Auth und Rollen, CSRF-Schutz, Security-Header, Templates, SSE |
| `internal/i18n` | Sprachkataloge Deutsch und Englisch, erweiterbar per Verzeichnis oder Modul |
| `internal/module` | Modulschnittstelle und Registry |
| `internal/entitlement` | Freischaltung von Funktionen, derzeit `Unlimited`, künftig Lizenz |
| `internal/sandbox` | `unveil(2)` und `pledge(2)` auf OpenBSD |

## Bedienung

Das Menü steht links und ist in Bereiche gegliedert: Übersicht und Live-Log, *Zugriff*
(Hosts, Gruppen, Freigabelisten), *Richtlinie* (Ports & Protokolle, TLS-Prüfung),
*Auswertung* (Statistik, Alle Regeln, Audit-Log) und *System* (Benutzer, Einstellungen;
nur für Administratoren). Module erhalten einen eigenen Bereich. Am unteren Ende des Menüs
wechselt „Darstellung“ zwischen „wie System“, hell und dunkel; die Auswahl wird im Cookie
`sg_theme` gespeichert.

Die Oberfläche ist auf BITV 2.0 und WCAG 2.1 AA ausgerichtet: Text erreicht ein
Kontrastverhältnis von mindestens 4,5:1, Fokusring und Rahmen der Eingabefelder mindestens
3:1 in beiden Darstellungen. Auf schmalen Bildschirmen scrollen Tabellen seitlich in ihrem
Container, nicht die gesamte Seite. Diagrammfarben erreichen mindestens 3:1 gegenüber dem
Hintergrund. Ein Sprunglink („Zum Inhalt springen“) führt per Tastatur direkt zum Inhalt.
Unterhalb von 760 px Breite ist die Navigation hinter der Schaltfläche „Menü“
eingeklappt; ohne JavaScript bleibt sie geöffnet. Kleine Bedienelemente (Entfernen-Kreuz,
Auswahlfelder in Tabellen) haben eine Klickfläche von mindestens 24 × 24 px.

In der Oberfläche heißen Clients „Hosts“ und Presets „Freigabelisten“. URLs, Datenbank,
Export- und Konfigurationsformat verwenden die Bezeichnungen `clients` und `presets`.

### Übersicht

Die Startseite zeigt ausschließlich Punkte, die Aufmerksamkeit erfordern. Oben steht ein
Lageband: Seine Überschrift fasst den Zustand in einem Satz zusammen („2 Hosts auffällig,
9 Aufgaben offen“, „Keine Auffälligkeiten, 3 Aufgaben offen“ oder „Keine Auffälligkeiten,
keine offenen Aufgaben“), seine Farbe kennzeichnet ihn (Orange: Auffälligkeiten, Blau: nur
Aufgaben, Grün: unauffällig).

- **Anomalieerkennung (24 Stunden):** sechs Indikatoren in einer Leiste, die jeden Host
  mit seinem eigenen bisherigen Verhalten vergleichen. Jedes Feld zeigt eine
  Statusanzeige (Orange: auffällig mit Zahl der Hosts, Grün: unauffällig, leer:
  ausgeschaltet); ein Klick blendet die Erläuterung ein. Auffällige Indikatoren werden
  zusätzlich darunter mit Erläuterung und den betroffenen Hosts aufgeführt.
  - *Anstieg der Blockierungen:* deutlich mehr Blockierungen als im Tagesmittel der Vortage.
  - *Viele verschiedene Ziele:* viele unterschiedliche blockierte Ziele.
  - *Ziele als IP-Adresse:* Anfragen an IP-Adressen statt an Hostnamen.
  - *Ungewöhnliche Uhrzeit:* Aktivität zu einer Stunde, in der der Host sonst nie aktiv ist.
  - *Nicht freigegebene Ports:* CONNECT-Anfragen auf Ports außerhalb der Port-Tabelle.
  - *Inaktive Hosts:* Hosts einer Gruppe ohne Anfragen seit mehreren Tagen.

  Die Schwellwerte sind unter Einstellungen › Auffälligkeiten festgelegt.

  Für jeden gemeldeten Host steht Administratoren das Menü *Reagieren* zur Verfügung:
  - *Bestätigen* mit optionaler Notiz: Der Host gilt als zur Kenntnis genommen. Die
    Bestätigung endet selbsttätig, sobald der Indikator den Host nicht mehr meldet,
    spätestens wenn die Auffälligkeit aus dem 24-Stunden-Fenster fällt; eine erneute
    Auffälligkeit ist wieder offen.
  - *Stummschalten* für eine der Gültigkeitsdauern aus Einstellungen › Allgemein, etwa
    während einer Wartung.
  - *Fehlalarm: Host ausnehmen*, dauerhaft oder befristet, mit optionaler Notiz. Der
    Indikator meldet den Host nicht mehr; die Ausnahmen sind unter Einstellungen ›
    Auffälligkeiten aufgeführt und können dort zurückgenommen werden.
  - *Untersuchen:* Live-Log des Hosts, Host-Seite und, bei Indikatoren für blockierte
    Anfragen, die offenen Blockierungen des Hosts (`/log/open?client=<Adresse>`); dort kann
    jedes Ziel direkt freigegeben oder ignoriert werden.

  Bestätigte und stummgeschaltete Hosts zählen nicht als auffällig und werden nicht mehr
  unter den Auffälligkeiten geführt. Sie stehen eingeklappt unter „Behandelte
  Auffälligkeiten“ mit Benutzer, Zeitpunkt und Notiz und können dort zurückgenommen werden.
  Ein Indikator, der nur solche Hosts meldet, zeigt eine grün umrandete Statusanzeige mit
  „behandelt“. Die Host-Seite listet die Reaktionen zu ihrem Host. Jede Reaktion und jede
  Rücknahme wird im Audit-Log erfasst (`anomaly.ack`, `anomaly.mute`, `anomaly.exclude`,
  `anomaly.reaction.delete`). patchGate prüft alle 15 Minuten, ob bestätigte Hosts noch
  gemeldet werden.
- **Kennzahlen** der letzten 24 Stunden rechts im Lageband, verlinkt auf Statistik,
  Live-Log, Hosts, Regeln und die Liste der ignorierten Ziele.
- **Zu erledigen** (mit Gesamtzahl):
  - neue Hosts ohne Gruppe, mit Gruppenauswahl
  - offene Blockierungen, mit „Freigeben“ und „Ignorieren“
  - Ausnahmen, die innerhalb von 24 Stunden ablaufen, mit „Verlängern“
  - ein Hinweis, wenn das TLS-Zertifikat fehlt oder demnächst abläuft
- **Neueste Blockierungen**, laufend aktualisiert, ohne ignorierte Ziele: oben das Ziel,
  darunter Zeitpunkt und Host, rechts „Freigeben“ und „Ignorieren“.

Freigabelisten werden auf der Seite der Gruppe, des Hosts oder der Freigabeliste
zugewiesen, nicht in der Übersicht.

### Freigeben und Ignorieren

Das Live-Log hat drei Reiter: *Alle*, *Offen* (blockierte Ziele der letzten 24 Stunden,
die weder freigegeben noch ignoriert sind, zusammengefasst je Ziel) und *Ignoriert*. Die
Reiter zeigen die Zahl der offenen bzw. ignorierten Einträge.

Unter *Alle* wird das Log fortlaufend angezeigt: eine Zeile je Anfrage, die neueste oben,
mit einer Trennlinie je Minute. Eine farbige Kante links kennzeichnet das Ergebnis (Orange
blockiert, Blau erlaubt). Die Spalten sind Zeit, Host, Methode, Ziel, TLS und Ergebnis: Im
Ziel ist der Zielname hervorgehoben, die Spalte TLS zeigt die TLS-Behandlung (geprüft oder
durchgeleitet) und Protokollfehler, die Spalte Ergebnis das Ergebnis als Wort mit dem
Squid-Code darunter. Blockierte Zeilen enthalten „Freigeben“ und „Ignorieren“, erlaubte
Zeilen die Dauer. Gefiltert wird nach „Alle Anfragen / Nur blockierte“, nach Host
(Auswahlliste) und über eine Suche; Umschalter und Hostauswahl wirken sofort. „Anhalten“
hält die Anzeige an; neue Anfragen werden gezählt und mit „Weiter“ eingefügt. Suchergebnisse
und ältere Einträge werden nicht laufend aktualisiert.

„Freigeben“ und „Ignorieren“ öffnen dieselbe Seite. Oben steht die Anfrage: das Ziel,
darunter Zeitpunkt, Host mit Gruppen, Methode, Squid-Ergebnis und die Zahl der
Blockierungen der letzten 24 Stunden. Darunter wird die Entscheidung getroffen: zuerst das
*Ziel* (exakte Domain, Wildcard, URL, Präfix), anschließend eine der folgenden Optionen:

- **In Freigabeliste aufnehmen.** Dies ist der Regelfall. Das Auswahlfeld enthält alle
  Listen mit der Zahl der betroffenen Gruppen und Hosts; oben stehen die Listen, die
  bereits für den anfragenden Host gelten, eine davon ist vorausgewählt. „Neue
  Freigabeliste anlegen …“ öffnet einen Dialog für Name und Zuweisung an eine Gruppe des
  Hosts; „Anlegen und freigeben“ legt die Liste an und nimmt das Ziel auf.
- **Regel für die Gruppe** bzw. **Regel nur für den Host:** eine Ausnahme direkt an einer
  Gruppe des Hosts oder am Host selbst, mit eigener Gültigkeitsdauer je Zeile. Ausnahmen
  sind gleichwertig, werden jedoch überall mit dem Kennzeichen „Ausnahme“ markiert und in
  der Übersicht gezählt.
- **Ignorieren** (unter „Blockiert lassen“), mit Geltungsbereich und Notiz. Die
  Schaltfläche lautet dann „Ignorieren“ statt „Freigeben“.

„Ignorieren“ belässt ein Ziel im Zustand blockiert, entfernt es jedoch aus „Offen“ und
aus der laufenden Anzeige der Übersicht. Es gilt für alle Hosts, für eine Gruppe des
Hosts oder nur für den Host. Unter Live-Log › Ignoriert ist jeder Eintrag mit den Treffern
der letzten 7 Tage aufgeführt und kann zurückgenommen werden. Ob ignorierte Ziele in die
Indikatoren eingehen, bestimmt eine Einstellung.

Neue Hosts werden keiner Gruppe automatisch zugeordnet. Sie erscheinen in der Übersicht
unter „ohne Gruppe“, bis sie zugeordnet sind.

### Einstellungen

Unter *Einstellungen* stehen die im Betrieb änderbaren Werte: Fußzeile, Sprache, Zeitzone,
Seitengrößen, Passwortlänge, automatisches Anlegen von Hosts, DNS-Server für die
Namensauflösung, Gültigkeitsdauern, Aufbewahrung, Adresse und Zertifikat der
Weboberfläche, die Schwellwerte der Indikatoren und die tägliche Benachrichtigung. Den
Produktnamen (Seitentitel und Platzhalter `{product}` der E-Mails) legt `product.name` in
`config.yaml` fest; die Änderung wirkt nach einem Neustart.

- Die Reiter lauten *Allgemein*, *Weboberfläche*, *Auffälligkeiten*,
  *Benachrichtigungen*, *TLS-Prüfung*, *Sicherung* und *Datei*. Jede Zeile nennt links die
  Einstellung mit kurzer Erläuterung und rechts den Wert; die Zeilen sind in Abschnitte
  gegliedert. *Allgemein* enthält die Abschnitte Darstellung, Hosts (mit dem DNS-Server
  `dns.resolver`, der die IP-Adressen anfragender Hosts per PTR-Abfrage in Namen auflöst;
  eine Adresse ohne Port erhält Port 53, die Änderung gilt sofort für neue Abfragen),
  Benutzer, Freigaben (Gültigkeitsdauern) und Aufbewahrung. *Weboberfläche* enthält
  Adresse und Port sowie das Zertifikat, siehe
  [Weboberfläche und Zertifikat](#weboberfläche-und-zertifikat). *Auffälligkeiten* zeigt
  je Indikator eine Zeile mit den Spalten Aktiv, Mindestanzahl, Tage und Faktor, darunter
  die vom Indikator ausgenommenen Hosts. Gespeichert wird je Reiter über die Leiste am Ende
  der Seite.
- Gespeichert wird in `settings_file` (Standard `/etc/patchgate/settings/settings.yaml`,
  Besitzer `_patchgate`). Beim ersten Start legt patchGate die Datei mit den Werten aus
  `config.yaml` an. Danach gelten die Werte aus der Datei; dieselben Schlüssel in
  `config.yaml` (im Beispiel mit `[settings]` gekennzeichnet) sind dann ohne Wirkung.
- Das Verzeichnis gehört `_patchgate`, weil die Datei atomar über eine temporäre Datei
  ersetzt wird. `config.yaml` bleibt im Besitz von root und wird nie geschrieben.
- Manuelle Änderungen an der Datei werden von der Oberfläche nicht überschrieben. Nach
  einer manuellen Änderung ist patchGate neu zu starten.
- Schalter und Zertifikatsmodus der TLS-Prüfung sowie die Proxy-Adresse stehen ebenfalls
  in der Einstellungsdatei. Alle drei werden unter Einstellungen › TLS-Prüfung festgelegt;
  die Seite *TLS-Prüfung* im Menü (Richtlinie) enthält nur Status und Ausnahmen.
- Systemwerte (Pfade, HTTPS-Zertifikat, Sandbox, doas, `tls_inspection.dir`) zeigt der
  Reiter *Datei* nur an. Sie können ausschließlich in `config.yaml` geändert werden.

### Tägliche Benachrichtigung

Unter Einstellungen › Benachrichtigungen kann eine tägliche Zusammenfassung per E-Mail
eingeschaltet werden.

- **Versand:** patchGate übergibt die E-Mail ohne Anmeldung und ohne TLS an den lokalen
  Mailserver (`mail.smtp` in `config.yaml`, Standard `127.0.0.1:25`). Der smtpd von
  OpenBSD leitet sie weiter (siehe Installation). patchGate verwaltet keine Zugangsdaten.
- **Empfänger:** eine oder mehrere Adressen, durch Kommas getrennt, ohne Anzeigenamen.
  Ohne Absenderangabe gilt `patchgate@<Hostname>`.
- **Uhrzeit:** in der Zeitzone aus Einstellungen › Allgemein. Die Zusammenfassung umfasst
  den Zeitraum seit der letzten Zusammenfassung bis zu dieser Uhrzeit. War das System zu
  dieser Uhrzeit ausgeschaltet, wird der Versand beim nächsten Start nachgeholt. Geprüft
  wird im Abstand von `mail.check_interval` (Standard 5 Minuten); nach einem
  Versandfehler erfolgt beim nächsten Lauf ein erneuter Versuch.
- **Ereignisse** (einzeln wählbar):
  - neue Hosts (im Zeitraum angelegt)
  - die sechs Anomalie-Indikatoren der Übersicht; sie werden nur gemeldet, wenn der
    Indikator unter Auffälligkeiten eingeschaltet ist, und beziehen sich auf die
    24 Stunden vor der Uhrzeit. Jeder Host erscheint je Indikator einmal pro
    Zusammenfassung; bestätigte, stummgeschaltete und ausgenommene Hosts werden nicht
    gemeldet.
  - Systemereignisse:
    - Ablauf des TLS-Zertifikats
    - Squid hat die Konfiguration abgelehnt oder nicht geladen
    - Neustart von Squid fehlgeschlagen
    - TLS-Prüfung eingeschaltet, aber nicht wirksam
    - Zertifikats-Helfer antwortet nicht

  patchGate speichert Systemereignisse bei ihrem Auftreten (Tabelle `system_events`).
  Wiederholungen innerhalb einer Stunde werden in einem Eintrag gezählt; die E-Mail nennt
  erstes und letztes Auftreten sowie die Anzahl. Die TLS-Ereignisse ermittelt die
  stündliche Prüfung des Zertifikatsstatus (`tls_inspection.status_interval`). Gelöscht
  werden sie mit der Aufbewahrungsfrist des Live-Logs.
- **Ohne Ereignisse** wird keine E-Mail versandt.
- **Text:** Betreff und Text sind vorbelegt und bearbeitbar. Platzhalter:

  | Platzhalter | Inhalt |
  |---|---|
  | `{hostname}` | Hostname dieses Systems |
  | `{product}` | Produktname |
  | `{date}` | Datum der Zusammenfassung |
  | `{period}` | Zeitraum |
  | `{count}`, `{count_hosts}`, `{count_anomalies}`, `{count_system}` | Anzahl gesamt bzw. je Ereignisart |
  | `{new_hosts}`, `{anomalies}`, `{system_events}` | Liste je Ereignisart, ohne Einträge „keine“ |
  | `{events}` | alle Listen mit Zwischenüberschriften; leere Listen entfallen |

  Unbekannte Platzhalter werden beim Speichern abgelehnt. Solange der Standardtext
  unverändert ist, folgt er der Standardsprache der Oberfläche; ein geänderter Text bleibt
  unverändert. Listen und Datumsangaben folgen stets der Standardsprache.
  „Standardtext wiederherstellen“ setzt Betreff und Text zurück.
- **Vorschau und Testmail** verwenden die Angaben des Formulars, ohne sie zu speichern.
  Die Testmail enthält Beispieldaten und das Betreff-Präfix „[Test]“.
- **Protokollierung:** Versand, Testmail und der erste Fehler einer Fehlerserie werden im
  Audit-Log erfasst (Benutzer `system` bzw. der angemeldete Benutzer). Ein Versandfehler
  erscheint als Aufgabe in der Übersicht, bis eine Zusammenfassung zugestellt wurde.
- Beim Einschalten gilt die letzte Uhrzeit als erledigt; die erste E-Mail folgt zur
  nächsten Uhrzeit.

### Sicherung und Wiederherstellung

Eine Sicherung ist ein `tar.gz`-Archiv mit folgendem Inhalt:

- `patchgate.db`, eine konsistente Kopie per `VACUUM INTO`
- `config.yaml`
- `settings.yaml`
- `MANIFEST.txt` mit Zeitpunkt und Pfaden

Einstellungen › Sicherung stellt eine solche Sicherung jederzeit zum Download bereit.

**Nächtliche Sicherung:** patchGate legt außerdem jede Nacht eine Sicherung im Verzeichnis
`database.backup_dir` an (Standard `/var/db/patchgate-backups`, nur für `_patchgate`
lesbar). Auf derselben Seite sind einstellbar:

- ob die nächtliche Sicherung aktiv ist (Standard: aktiv),
- die Uhrzeit in der Zeitzone der Oberfläche (Standard 02:00),
- die Zahl der aufbewahrten Sicherungen, 1 bis 90 (Standard 7). Nach jeder Sicherung
  löscht patchGate die ältesten über dieser Zahl.

War das System zur eingestellten Uhrzeit aus, holt patchGate die Sicherung beim nächsten
Start nach. Die Seite listet die vorhandenen Sicherungen mit Download. Schlägt eine
Sicherung fehl, zeigt die Seite den Fehler; zusätzlich erscheint er im Audit-Log und als
Ereignis „Nächtliche Sicherung fehlgeschlagen“ in der täglichen Benachrichtigung. Der
nächste Versuch folgt in der nächsten Nacht.

Die nächtlichen Sicherungen liegen auf demselben System. Gegen den Ausfall der Platte
schützen sie nur, wenn sie regelmäßig auf ein anderes System kopiert werden, etwa per
`scp` oder `rsync` aus einem Cron-Job.

Die privaten Schlüssel der TLS-Zertifikate sind nicht enthalten, weil `_patchgate` sie
nicht lesen kann. In den Modi „Manuell abgelegtes Zertifikat“ und „Zwischenzertifikat aus
eigener PKI“ ist der Schlüssel gesondert zu sichern. Eine von patchGate erzeugte CA wird
nicht gesichert: Nach dem Verlust des Systems ist eine neue CA zu erzeugen und deren
Zertifikat erneut an die Clients zu verteilen.

Wiederherstellung auf dem System:

```sh
rcctl stop patchgate
tar -xzf patchgate-backup-*.tar.gz -C /tmp/restore
install -o _patchgate -g _patchgate -m 0640 /tmp/restore/patchgate.db /var/db/patchgate/patchgate.db
rm -f /var/db/patchgate/patchgate.db-wal /var/db/patchgate/patchgate.db-shm
install -o root -g _patchgate -m 0640 /tmp/restore/config.yaml /etc/patchgate/config.yaml
install -o _patchgate -g _patchgate -m 0640 /tmp/restore/settings.yaml /etc/patchgate/settings/settings.yaml
rcctl start patchgate
```

Eine nächtliche Sicherung wird ebenso zurückgespielt; entpackt wird dann die Datei aus
`/var/db/patchgate-backups`.

Beim Start schreibt patchGate die Squid-Konfiguration aus der Datenbank neu.

### Hosts und Gruppen

Hosts und Gruppen sind eigene Menüpunkte mit gleich aufgebauten Tabellen:

- **Hosts** ist eine Tabelle aller Hosts: Name mit IP-Adresse und PTR-Name, Gruppen (oder
  „ohne Gruppe“), Zahl der freigegebenen Ziele mit der Zahl der Ausnahmen, TLS-Prüfung mit
  Herkunft (am Host oder über eine Gruppe), Zeitpunkt der letzten Anfrage und die
  Blockierungen der letzten 24 Stunden. Filter: Suche nach Name, IP-Adresse oder PTR-Name,
  Gruppe (auch „ohne Gruppe“), TLS-Prüfung und „nur mit Ausnahmen“. Die Seitengröße
  bestimmt `ui.page_size`. Administratoren können mehrere Hosts markieren und gemeinsam
  einer Gruppe hinzufügen oder aus einer Gruppe entfernen. Hosts, die länger als bei der
  Auffälligkeit „Inaktive Hosts“ eingestellt keine Anfrage gestellt haben, sind markiert.
- **Gruppen** ist eine Tabelle analog zur Host-Tabelle: Gruppe mit Beschreibung,
  Mitglieder (Zahl und die ersten Namen), Freigabelisten, Ausnahmen und TLS-Prüfung.
  Filter: Suche nach Gruppe, Beschreibung oder Mitglied, Freigabeliste (auch „ohne
  Freigabeliste“), TLS-Prüfung und „nur mit Ausnahmen“; die Seitengröße bestimmt ebenfalls
  `ui.page_size`. In der Spalte Freigabelisten öffnet „+ Liste“ eine Auswahl der noch nicht
  zugewiesenen Listen; „Zuweisen“ weist die Liste der Gruppe zu, das „ד an einer Liste
  hebt die Zuweisung auf. Administratoren können mehrere Gruppen markieren und ihnen
  gemeinsam eine Liste zuweisen oder diese entfernen. Gibt es Hosts ohne Gruppe und ist
  kein Filter gesetzt, steht am Ende eine farbig markierte Zeile „ohne Gruppe“ mit der
  Schaltfläche „Zuordnen“, die zur gefilterten Host-Tabelle führt.

Ein Klick öffnet die Detailseite des Hosts bzw. der Gruppe.

**Host-Seite.** Links steht ein Profilbereich mit allen Angaben zum Host: Name
(umbenennen), IP-Adresse, PTR-Name (oder „kein DNS-Name“), Zeitpunkt der letzten Anfrage,
„Namen neu auflösen“, Verweis auf das Log, die letzten 24 Stunden (Anfragen, davon
blockiert als kleiner Balken, verschiedene Ziele), Gruppen, direkt zugewiesene
Freigabelisten, TLS-Prüfung und Löschen. Gruppen und Listen erscheinen als farbig
umrandete Kennzeichen; Listen violett, Gruppen grau, eigene Regeln blau. Rechts folgen:

- ein Satz, wie viele Ziele der Host erreichen darf, mit einem Balken zur Herkunft
  (eigene Regeln, Ausnahmen der Gruppen, Freigabelisten) und dem TLS-Zustand,
- die **Zugriffsprüfung**: Nach Eingabe einer URL (`http://`, `https://`, `ftp://`) oder
  von `host[:port]` zeigt patchGate, ob der Host bzw. die Gruppe das Ziel erreichen darf,
  welche Regel es erlaubt oder weshalb es blockiert wird und ob die Verbindung
  aufgebrochen wird. Ein blockiertes Ziel kann direkt freigegeben werden, für den Host oder
  eine seiner Gruppen. Ausgewertet wird die gespeicherte Konfiguration, keine tatsächliche
  Anfrage über Squid. Ein Hostname ohne Schema und Port bezeichnet HTTPS auf Port 443.
- **Ausnahmen**: die Regeln am Host und an seinen Gruppen mit Herkunft und Gültigkeit.
  Eigene Regeln können hier widerrufen werden; „Ziel freigeben“ blendet das Formular ein.
- **Aus Freigabelisten**: eine Zeile je Liste mit der Gruppe, über die sie gilt, und der
  Zahl ihrer Ziele. Ausgeklappt zeigt sie die Ziele mit Art und Notiz.

„Namen neu auflösen“ (nur Administratoren) fragt den eingestellten DNS-Server
(`dns.resolver`, Einstellungen › Allgemein › Hosts) sofort erneut nach dem PTR-Namen der
IP-Adresse und speichert die Antwort wie die Hintergrundauflösung mit derselben
Gültigkeit. Die Meldung gibt an, ob ein Name gefunden wurde, ob keiner existiert oder ob
die Abfrage fehlgeschlagen ist (Einzelheiten dann im Systemlog). Ohne Alias zeigt die
Seite danach den neuen Namen als Überschrift.

**Gruppen-Seite.** Gleicher Aufbau: links Name und Beschreibung (ändern), Verweis auf die
Regeln der Gruppe, Mitglieder (mit eigener TLS-Einstellung, sofern gesetzt), zugewiesene
Freigabelisten, TLS-Prüfung als Umschalter „prüfen / durchleiten“ und Löschen. Rechts der
Satz, wie viele Ziele die Hosts der Gruppe erreichen dürfen, mit Herkunftsbalken, darunter
Zugriffsprüfung, Ausnahmen der Gruppe und ihre Freigabelisten, eingeklappt.

### Freigabelisten

**Übersicht** (`/presets`). Eine Tabelle mit Name und Beschreibung, Zahl der Einträge,
„Verwendet von“ (Gruppen mit der Zahl ihrer Hosts, einzelne Hosts), TLS-Modus als Wort und
Änderungsdatum. Darüber stehen der Umschalter „Alle / Zugewiesen / Nicht zugewiesen“ mit
Anzahlen und eine Suche in Name, Beschreibung sowie in Zielen und Hinweisen der Einträge
(`?show=assigned|unassigned&q=…`). „Exportieren“, „Importieren“ und „Neue Freigabeliste“
öffnen sich als Menüs oben rechts.

**Listen-Seite** (`/presets/<id>`). Aufbau wie Host- und Gruppen-Seite: links Name und
Beschreibung (ändern), „Verwendet von“ mit Entfernen je Gruppe oder Host und einer
Auswahl „Gruppe oder Host zuweisen“, TLS-Modus als Umschalter und Löschen. Rechts der Satz,
wie viele Ziele die Liste freigibt und für wie viele Hosts sie gilt (direkt oder über eine
Gruppe, jeder Host einmal gezählt), mit dem TLS-Verhalten. Darunter die Einträge mit Ziel,
Hinweis und Art; „Eintrag hinzufügen“ blendet das Formular ein. Zuweisen und Entfernen sind
dieselben Aktionen wie auf Gruppen- und Host-Seite und werden im Audit-Log als
`assignment.set` erfasst.

### Statistik

*Auswertung › Statistik* (`/stats`) zeigt Statistiken für einen wählbaren Zeitraum: die
Schnellauswahl aus `stats.ranges`, einen freien Bereich in ganzen Tagen oder einen im
Verlauf vergrößerten Ausschnitt. Angezeigt werden:

- Kennzahlen als Band über dem Verlauf: Anfragen, blockiert mit Anteil, aktive Hosts,
  verschiedene Ziele, aktive und demnächst ablaufende Regeln
- der Verlauf als Diagramm: erlaubte Anfragen oberhalb, blockierte gespiegelt unterhalb
  der Zeitachse, jeweils mit eigener Skala, damit die meist wenigen Blockierungen sichtbar
  bleiben. Bis 72 Stunden je Stunde, darüber je Tag. Beim Überfahren einer Säule erscheinen
  Zeitraum und Werte.
- die Zusammensetzung als vier gleich lange, geteilte Balken mit Prozentangabe und Wert:
  erlaubt/blockiert, TLS geprüft/durchgeleitet, HTTP-Methoden und Squid-Ergebniscodes
  (jeweils die vier häufigsten, der Rest als „Sonstige“)
- Ranglisten als Tabellen mit Balken: Hosts und Ziele nach Anfragen (Balken geteilt in
  erlaubt und blockiert, Spalten Anfragen, Blockiert, Anteil) und nach Blockierungen; jeder
  Eintrag verweist auf das gefilterte Live-Log

**Vergrößern im Verlauf:**

- Das Mausrad über dem Diagramm vergrößert um die Mausposition, Ziehen verschiebt den
  Zeitraum, ein Doppelklick zeigt den Tag stundenweise. Das kleinste Fenster umfasst
  12 Stunden, das größte die Aufbewahrungsdauer.
- Tastatur: Diagramm fokussieren, Pfeiltasten verschieben, `+` und `-` vergrößern bzw.
  verkleinern. Die Schaltflächen `+` und `−` neben dem Diagramm wirken ebenso.
- Unter dem Diagramm zeigt eine Übersicht den gesamten Datenbestand als Tageswerte; der
  angezeigte Ausschnitt ist markiert, ein Klick springt an die Stelle.
- Nach kurzer Ruhe folgen Kennzahlen, Zusammensetzung und Ranglisten dem Ausschnitt. Die
  Adresse enthält den Ausschnitt stundengenau (`?from=2026-12-03T08:00&to=…`) und kann als
  Lesezeichen gespeichert werden.
- Die Zeitreihe lädt die Seite einmalig über `GET /stats/series` (stündliche Werte der
  gesamten Aufbewahrung, mit den UTC-Abständen der eingestellten Zeitzone). Ohne
  JavaScript zeigt die Seite den Verlauf ohne Vergrößerung.

Die Diagrammfarben sind auf Farbsehschwächen geprüft und haben eine helle und eine dunkle
Variante.

Grundlage sind stündliche Aggregate (`stats_traffic`, `stats_results`), die bei der
Log-Auswertung in derselben Transaktion wie die Log-Einträge geschrieben werden. Sie werden
unabhängig vom Live-Log nach `stats.retention_days` gelöscht (Standard 365 Tage). Die
Seite wird nicht laufend aktualisiert.

Bei TLS-Verbindungen schreibt Squid zusätzlich eine Zeile `NONE_NONE/200 CONNECT` mit
Bump-Modus, wenn ein TLS-Schritt endet. Sie erscheint im Live-Log, wird jedoch nicht
gezählt: Das Ergebnis der Verbindung steht in eigenen Zeilen (`TCP_TUNNEL` beim
Durchleiten, die entschlüsselten Anfragen beim Aufbrechen).

### Freigabebericht (PDF)

*Auswertung › Alle Regeln* bietet die Schaltfläche „PDF-Bericht exportieren“
(`GET /rules/report.pdf`). Der Bericht steht Administratoren und Betrachtern zur Verfügung
und dokumentiert die zum Erstellungszeitpunkt gültigen Freigaben:

- **Deckblatt:** Hostname des Systems, Softwareversion, Zeitpunkt und Benutzer des Exports,
  letzte Änderung der Freigaben laut Audit-Log, Zustand der TLS-Prüfung und Umfang.
- **Verwendete Freigabelisten:** jede Liste, die mindestens einer Gruppe oder einem Host
  zugewiesen ist, mit Beschreibung, Verwendung, TLS-Modus und allen Zielen mit Hinweis.
- **Erreichbare Ziele je Host:** für jeden Host die Ziele, gegliedert nach Quelle (Regel am
  Host, Regel einer Gruppe, Freigabeliste direkt oder über eine Gruppe), jeweils mit Art,
  eigenem Port, Gültigkeit und TLS-Kennzeichnung. Ein Ziel aus mehreren Quellen erscheint
  einmal unter der Kombination seiner Quellen. Hosts ohne Freigaben sind als solche
  aufgeführt.
- **Rahmenbedingungen:** Port-Tabelle und Ausnahmen der TLS-Prüfung.

Abgelaufene Regeln, ignorierte Ziele und Protokolldaten sind nicht enthalten. Die Sprache
folgt der Sprache des Benutzers, Zeitangaben der eingestellten Zeitzone. Jeder Export wird
im Audit-Log als `report.export` mit der SHA-256-Prüfsumme der Datei erfasst; ein
archivierter Bericht lässt sich damit seinem Eintrag zuordnen und auf Unverändertheit
prüfen (`sha256 approval-report-*.pdf`). Der Bericht enthält kein Logo und kein
Herstellerkennzeichen; die Farben entsprechen dem hellen Farbschema der Weboberfläche.

### Mitgelieferte Freigabelisten

patchGate enthält Freigabelisten für die Updates gängiger Betriebssysteme und für
Netzwerk- und Firewall-Appliances. Die Hostnamen stammen aus der Dokumentation der
Hersteller und Projekte:

| Freigabeliste | Ziele |
|---|---|
| Debian Updates & Security | `.debian.org`, `.debian.net` |
| Ubuntu Updates & Security | `.archive.ubuntu.com`, `security.ubuntu.com`, `ports.ubuntu.com` |
| Ubuntu Pro (ESM & Livepatch) | `contracts.canonical.com`, `esm.ubuntu.com`, `livepatch.canonical.com`, `livepatch-files.canonical.com`, `api.snapcraft.io`, `.snapcraftcontent.com` |
| Red Hat Enterprise Linux | `cdn.redhat.com`, `subscription.rhsm.redhat.com`, `subscription.rhn.redhat.com` |
| Rocky Linux | `mirrors.rockylinux.org`, `dl.rockylinux.org`, `download.rockylinux.org` |
| AlmaLinux | `mirrors.almalinux.org`, `repo.almalinux.org` |
| CentOS Stream | `mirrors.centos.org`, `mirror.stream.centos.org` |
| Fedora | `mirrors.fedoraproject.org`, `dl.fedoraproject.org` |
| Oracle Linux | `yum.oracle.com` |
| SUSE Linux Enterprise | `scc.suse.com`, `updates.suse.com`, `installer-updates.suse.com` |
| openSUSE Leap & Tumbleweed | `cdn.opensuse.org`, `download.opensuse.org` |
| Alpine Linux | `dl-cdn.alpinelinux.org` |
| Arch Linux | `geo.mirror.pkgbuild.com` |
| FreeBSD Update & Packages | `.freebsd.org` |
| NetBSD | `cdn.netbsd.org`, `ftp.netbsd.org` |
| OpenBSD Base, Syspatch & Packages | `.openbsd.org` |
| Oracle Solaris 11 | `pkg.oracle.com` (TLS „nie prüfen“: das Support-Repository verlangt ein Client-Zertifikat) |
| Windows Update & Delivery Optimization | Windows-Clients und Windows Server ohne WSUS |
| Windows Server Update Services (WSUS) | Upstream-Synchronisation des ersten WSUS-Servers |

Netzwerk- und Firewall-Appliances (alle mit TLS „nie prüfen“):

| Freigabeliste | Inhalt | Quelle |
|---|---|---|
| Cisco Smart Licensing | `smartreceiver.cisco.com`, `tools.cisco.com` | Cisco, FMC/FTD Smart License Registration |
| HPE Aruba Networking Central & Activate | `.central.arubanetworks.com` (alle Regionen), Activate, Firmware-Registry, AOS-CX-Firmware, Gateway-IDS/IPS-Regeln, Webroot BrightCloud | Classic Central, „Opening Firewall Ports for Device Communication“ |
| Juniper Mist Cloud | `.mist.com`, `.mistsys.net` (alle Regionen), `redirect.juniper.net`, `cdn.juniper.net`, `signatures.juniper.net`, SSR-Hosts | „Firewall Ports and IP Addresses“ (Mist Management) |
| LANCOM Management Cloud & Firmware | `pairing.`, `control.`, `devicetunnel.cloud.lancom.de`, `update.` und `downloads.lancom-systems.de` | LANCOM Knowledge Base, LMC-URLs und -Ports |
| Fortinet FortiGuard & FortiGate Cloud | FortiGuard-Updates und HTTPS-Rating, FortiCare-Registrierung, FortiGate Cloud, GeoIP (Anycast und Non-Anycast) | FortiOS 7.6 Ports, „Anycast and unicast services“ |
| Palo Alto Networks Content Updates & Cloud Services | Update-Server, PAN-DB, DNS Security, Inline ML, Cloud Services, WildFire (alle Regionen) | PAN-OS 11.1, „Content Delivery Network Infrastructure“ |
| Sophos Firewall Updates & Sophos Central | `.sophosupd.com`, `.sophos.com`, `4.sophosxl.net`, Central-Reporting und -Backup (Region eu-central-1) | SFOS 21.0, „Default services“ |

Hinweise:

- **Mirrorlisten:** Rocky Linux, AlmaLinux, CentOS Stream, Fedora und openSUSE wählen über
  eine Mirrorlist bzw. einen Redirector häufig Spiegelserver Dritter, die in keiner Liste
  enthalten sind. Diese Anfragen werden blockiert. Abhilfe: In der
  Repository-Konfiguration die `baseurl` auf den Server des Herstellers setzen
  (`dl.rockylinux.org`, `repo.almalinux.org`, `mirror.stream.centos.org`,
  `dl.fedoraproject.org`, `cdn.opensuse.org`). Die Notiz am Eintrag nennt den Host.
- **Arch Linux** verwendet `geo.mirror.pkgbuild.com` nur, wenn der Server in
  `/etc/pacman.d/mirrorlist` eingetragen ist.
- **FreeBSD** ermittelt die Spiegelserver (`update1.FreeBSD.org` usw.) per DNS; der Client
  benötigt dafür eine Namensauflösung.
- **Windows Update** lädt mit HTTP-Range-Anfragen; Squid sollte diese weiterreichen.
- **Appliances** erreichen die Hersteller nur über den Proxy, wenn das Gerät einen
  expliziten HTTP-Proxy unterstützt und dieser für den jeweiligen Dienst eingetragen ist.
  Die Listen enthalten nur HTTPS- und HTTP-Ziele. Dienste über UDP oder andere TCP-Ports
  (z. B. Mist `oc-term` TCP 2200, FortiGuard-Rating über UDP, Aruba-Cloud-Guest TCP 2083)
  laufen nicht über den Proxy und erfordern eine Firewall-Regel.
- **TLS „nie prüfen“:** Die Geräte prüfen die Zertifikate der Hersteller und kennen die CA
  des Proxys nicht; Cisco und Juniper Mist raten ausdrücklich von einer TLS-Entschlüsselung
  auf dem Übertragungsweg ab.
- **Regionen:** Aruba und Mist sind per Wildcard für alle Regionen freigegeben. Bei Sophos
  sind Central Firewall Reporting und Backup nur für die Region eu-central-1 eingetragen;
  andere Regionen folgen demselben Muster und können in der Liste ergänzt werden.
- **Nicht enthalten:** Cisco Meraki verbindet sich vorrangig per UDP 7351 und unterstützt
  keinen HTTP-Proxy. Für Securepoint UTM, die Lizenzierung von Palo Alto Networks und die
  Security-Dienste von LANCOM LCOS FX liegt keine öffentliche Host-Liste vor.
- Jede Liste wird einmal angelegt: beim ersten Start oder beim ersten Start einer Version,
  die sie neu enthält. Gelöschte Listen werden nicht erneut angelegt, geänderte bleiben
  unverändert, und eine eigene Liste mit gleichem Namen wird nicht überschrieben.

## Ports, Protokolle und TLS-Prüfung

### Port-Tabelle

Die Seite „Ports & Protokolle“ legt fest, welche Ziel-Ports erlaubt sind und welches
Protokoll dort erwartet wird. Alle übrigen Anfragen blockiert patchGate und protokolliert
sie im Live-Log.

| Protokoll | Bedeutung |
|---|---|
| `http` | Unverschlüsseltes HTTP über den Proxy; Squid sieht die vollständige URL |
| `https` | CONNECT-Tunnel mit TLS; wird durchgeleitet oder, sofern eingeschaltet, aufgebrochen |
| `ftp` | `ftp://`-URLs, die Clients beim Proxy anfragen; Squid ruft die Datei per FTP ab |
| `tunnel` | CONNECT-Tunnel, der nie aufgebrochen wird (z. B. FTPS auf Port 990, SSH); prüfbar sind nur Ziel und Port |

Die Startwerte stammen beim ersten Start aus `ports.seed` in `config.yaml` (80 http,
443 https, 21 ftp). Danach wird die Tabelle ausschließlich in der Oberfläche gepflegt.

Einzelne Regeln für Domains und Wildcards können zusätzlich einen eigenen Port mit
Protokoll festlegen, z. B. `ftps.example.org` Port 990 `tunnel`. Eine solche Regel gilt
nur für diesen Port und unabhängig von der Port-Tabelle.

### TLS-Prüfung (SSL-Bump)

Standard ist das Durchleiten: Squid sieht dann nur `host:443`. Für Gruppen kann das
Aufbrechen eingeschaltet werden. Jeder Host hat drei Einstellungen: „wie Gruppe“
(Standard: aufbrechen, wenn eine seiner Gruppen aufbricht), „immer prüfen“ und „nie
prüfen“ (nicht aufbrechen, auch wenn eine Gruppe aufbricht). Squid sieht dann vollständige
`https://`-URLs, und innerhalb der Verbindung muss HTTP verwendet werden. Andernfalls
blockiert Squid die Anfrage und protokolliert sie mit `ERR_PROTOCOL_UNKNOWN`; das Live-Log
zeigt dann „kein HTTP“.

Das Aufbrechen kann auch je Ziel statt für den gesamten Host eingeschaltet werden:

- **Regel:** Beim Freigeben einer Domain oder Wildcard „Dieses Ziel immer prüfen“
  auswählen. Dies gilt nur für den Host bzw. die Gruppe der Regel und nur ohne eigenen Port
  oder mit Protokoll `https`. Die Regeltabellen kennzeichnen solche Ziele mit „TLS immer“.
- **Freigabeliste:** TLS-Prüfung „wie Host“, „immer prüfen“ oder „nie prüfen“. „Immer
  prüfen“ bricht die Domains und Wildcards der Liste für alle Hosts und Gruppen auf, denen
  die Liste zugewiesen ist.

Einzelne URLs können nicht getrennt behandelt werden: Squid entscheidet beim
TLS-Handshake anhand des Hostnamens (SNI), bevor eine URL sichtbar ist. Soll nur ein Pfad
geprüft werden, ist eine HTTPS-URL- oder Präfix-Regel freizugeben; dieser Host wird dann für
den Host bzw. die Gruppe aufgebrochen.

Squid entscheidet je Verbindung in folgender Reihenfolge:

1. Regeln mit eigenem Port und Protokoll `tunnel`: immer durchleiten.
2. Ziele mit HTTPS-URL- oder Präfix-Regeln: immer aufbrechen. Nur so kann die URL geprüft
   werden. Der CONNECT zu diesen Hosts ist nur aus diesem Grund erlaubt und wird nur am
   ssl-bump-Port (`tls_inspection.port_name`) angenommen. Ist die TLS-Prüfung nicht
   wirksam, erzeugt patchGate diesen Port nicht, und die Hosts sind gesperrt statt offen.
3. Tunnel-Ports, die globalen Ausnahmen „Nie aufbrechen“ und Freigabelisten mit „nie
   prüfen“: durchleiten.
4. Ziele mit „immer prüfen“ (Regel oder Freigabeliste): aufbrechen, außer für Hosts mit
   „nie prüfen“. „Nie“ hat damit Vorrang vor „immer“; die Zugriffsprüfung auf der
   Host-Seite nennt den Grund.
5. Hosts mit „immer prüfen“ und Mitglieder aufbrechender Gruppen mit „wie Gruppe“: auf
   `https`-Ports aufbrechen. Hosts mit „nie prüfen“ fehlen in dieser Liste; Schritt 2 gilt
   für sie dennoch.
6. Alle übrigen Verbindungen: durchleiten.

**Wirksamkeit:** Die TLS-Prüfung ist nur wirksam, wenn alle drei Bedingungen erfüllt sind:

1. Der Schalter unter Einstellungen › TLS-Prüfung ist eingeschaltet.
2. Das Zertifikat des gewählten Modus ist verwendbar (alle Prüfungen bestanden, innerhalb
   des Gültigkeitszeitraums).
3. Die Proxy-Adresse enthält eine IP-Adresse (z. B. `192.0.2.10:3128`). Bei Angabe nur
   eines Ports lauscht Squid auf OpenBSD getrennt auf `[::]` und `0.0.0.0` und verlangt am
   kopierten IPv4-Port ein Client-Zertifikat (Fehler in Squid 7; Clients melden
   `certificate required`, access.log `ERR_SECURE_ACCEPT_FAIL`).

Fehlt eine Bedingung, schreibt patchGate einen einfachen `http_port` und keine
`ssl_bump`-Regeln; alle TLS-Verbindungen werden durchgeleitet. Einstellungen ›
TLS-Prüfung zeigt dazu den Zustand und die Schritte (Zertifikat, Verteilung,
Proxy-Adresse, Einschalten); offene Schritte sind gekennzeichnet. Darunter folgen die
Zertifikate der Modi. Die Seite *TLS-Prüfung* im Menü zeigt allen Benutzern den Zustand,
Administratoren zusätzlich einen Verweis zur Einrichtung, sowie die Ausnahmen. Ohne
verwendbares Zertifikat sind Schalter und Ausnahmen gesperrt; Hosts, Gruppen und
Freigabelisten verweisen mit einem Hinweis auf die Seite. Der Schalter kann nur mit einem
verwendbaren Zertifikat des gewählten Modus und einer Proxy-Adresse mit IP-Adresse
eingeschaltet werden. Ist er bereits eingeschaltet, kann der Modus dennoch gewechselt
werden; die TLS-Prüfung ruht dann, bis das Zertifikat des neuen Modus verwendbar ist. Das
Zertifikat prüft patchGate stündlich (`tls_inspection.status_interval`); bei Ablauf endet
die TLS-Prüfung automatisch.

**Proxy-Port:** patchGate erzeugt `http_port` selbst in seiner Include-Datei, bei
wirksamer TLS-Prüfung mit `ssl-bump`, `tls-cert`/`tls-key` des gewählten Modus sowie
`sslcrtd_program`, `sslcrtd_children` und `tls_outgoing_options cafile=…`. Die
`squid.conf` darf daher keine eigenen Zeilen `http_port`, `https_port`, `sslcrtd_*` oder
`tls_outgoing_options` enthalten; `install.sh` kommentiert sie aus, und Einstellungen ›
TLS-Prüfung weist auf verbliebene Port-Zeilen hin. Ändern sich Adresse, Schalter oder
Modus, startet patchGate Squid per `rcctl` neu statt `squid -k reconfigure`; bei wirksamer
TLS-Prüfung legt der Neustart die Zertifikatsdatenbank (`cert_db`) neu an. Bestehende
Verbindungen werden dabei kurz unterbrochen.

Wie lange Squid beim Beenden auf offene Verbindungen wartet, legt `shutdown_lifetime`
fest. patchGate schreibt dafür `squid.shutdown_lifetime` aus `config.yaml` (Standard
3 Sekunden; der Standard von Squid beträgt 30 Sekunden). Der Wert gilt für jedes Beenden
von Squid, auch für `rcctl restart squid` und das Herunterfahren des Systems. Ein
Moduswechsel dauert damit wenige Sekunden. Die `squid.conf` darf `shutdown_lifetime` nicht
selbst setzen, da sonst ihr Wert gilt.

**Einrichtung:**

1. Prüfen, ob das Squid-Paket SSL-Bump unterstützt:
   `squid -v | tr ' ' '\n' | grep -E 'openssl|ssl-crtd'`.
2. Unter Einstellungen › TLS-Prüfung den Modus wählen und dessen Zertifikat bereitstellen
   (siehe unten). Die anderen Modi können vorab eingerichtet werden; ihre Abschnitte sind
   eingeklappt.
3. Das CA-Zertifikat an die Clients verteilen (Download im selben Reiter und auf der Seite
   *TLS-Prüfung*).
4. Im selben Reiter die Proxy-Adresse mit IP-Adresse eintragen und die TLS-Prüfung
   einschalten.
5. Das Aufbrechen je Gruppe oder Host einschalten und auf der Seite *TLS-Prüfung*
   Ausnahmen pflegen, z. B. für Banking oder Anwendungen mit Certificate Pinning.

**CA der TLS-Prüfung (Einstellungen › TLS-Prüfung):** Zum Aufbrechen benötigt Squid eine
Zertifizierungsstelle (CA) mit privatem Schlüssel. Mit ihr stellt Squid für jede
aufgebrochene Verbindung zur Laufzeit ein Serverzertifikat für das aufgerufene Ziel aus
(`security_file_certgen`, Zwischenspeicher `cert_db`); die Clients vertrauen diesen
Zertifikaten, weil sie der CA vertrauen. Ein gewöhnliches Serverzertifikat reicht dafür
nicht aus. Diese CA ist unabhängig vom Serverzertifikat der Weboberfläche (siehe
[Weboberfläche und Zertifikat](#weboberfläche-und-zertifikat)). Jeder Modus hat eine eigene
CA:

> [!IMPORTANT]
> **Ein Zwischenzertifikat (Intermediate-CA) reicht aus und wird empfohlen.** Die Stamm-CA
> der eigenen PKI und ihr Schlüssel verbleiben in der PKI. Die Zwischen-CA wird
> ausschließlich für den Proxy ausgestellt, mit `pathlen:0` und nach Möglichkeit mit Name
> Constraints begrenzt und kann bei Bedarf gesperrt werden, ohne die übrige PKI zu
> berühren. Eine eigene Stamm-CA von patchGate ist für Umgebungen ohne eigene PKI gedacht.

| Modus | Dateien | Herkunft |
|---|---|---|
| Manuell abgelegte CA | `tls_inspection.cert_file`, `key_file` | Manuell im Dateisystem abgelegt |
| Zwischen-CA aus eigener PKI | `<dir>/csr/ca.pem`, `ca.key` | Schlüssel und CSR auf dem System, von der eigenen PKI als Zwischen-CA signiert |
| Eigene Stamm-CA von patchGate | `<dir>/local_ca/ca.pem`, `ca.key` | Root-CA, in der Weboberfläche erzeugt |

`<dir>` ist `tls_inspection.dir` (Standard `/etc/squid/ssl`). Die Verzeichnisse legt der
Helfer als `root:_squid` mit Modus 0750 an, Schlüssel gehören `_squid` mit Modus 0400.

Für jeden Modus prüft die Seite,

- ob das Zertifikat eine CA ist (`CA:TRUE`, `keyCertSign`),
- ob `pathLen` 0 ist,
- ob der Schlüssel passt und ohne Passphrase vorliegt,
- ob das Zertifikat gültig ist,
- ob der Schlüssel nur für `_squid` lesbar ist.

Die Prüfung übernimmt ein Helfer, den `_patchgate` per doas als root startet
(`patchgate -config … tls status|csr|install|discard|ca|restart`). Der Webprozess hat
keinen Zugriff auf Schlüssel.

- **Manuell abgelegtes Zertifikat:** Zertifikat und Schlüssel manuell unter `cert_file`
  (und `key_file`, falls getrennt) ablegen, Besitzer `_squid`, Modus 0400, und „Erneut
  prüfen“ wählen. Empfohlen wird eine Zwischen-CA ausschließlich für den Proxy
  (`pathlen:0`, nach Möglichkeit mit Name Constraints).
- **Zwischenzertifikat aus eigener PKI:**
  1. Schlüssel (ECDSA P-256 oder RSA 3072) und CSR auf dem System erzeugen. Sie liegen als
     `pending.key`/`pending.csr` in `<dir>/csr`.
  2. Die CSR herunterladen und von der eigenen CA signieren lassen.
  3. Das signierte Zertifikat hochladen. Der Helfer prüft,
     - dass es zum ausstehenden Schlüssel passt,
     - dass es eine CA ist,
     - dass es gültig ist,
     - dass der Upload keinen Schlüssel enthält.

     Anschließend sichert er das bisherige Paar als `.bak`, installiert das neue und führt
     `squid -k parse` aus. Lehnt Squid die Konfiguration ab, stellt er das bisherige Paar
     wieder her.
- **Eigene CA von patchGate:** Common Name, Organisation, Schlüsseltyp (ECDSA P-256 oder
  RSA 3072) und Laufzeit (1, 3, 5 oder 10 Jahre, Standard 1 Jahr) angeben. Der Helfer
  erzeugt eine selbstsignierte Root-CA (`CA:TRUE`, `pathlen:0`, `keyCertSign`, `cRLSign`)
  und installiert sie wie oben mit Sicherung und `squid -k parse`. Eine neue CA ersetzt die
  bisherige; Clients vertrauen ihr erst nach erneuter Verteilung.

Ist der ersetzte Modus gerade wirksam, startet patchGate Squid neu und leert dabei
`cert_db` (die mit der bisherigen CA erzeugten Zertifikate).

**Verteilung:** Die Seite *TLS-Prüfung* stellt allen angemeldeten Benutzern das
öffentliche CA-Zertifikat zum Download bereit: `/tls/ca.crt` (DER, nur das erste
Zertifikat der Datei) und `/tls/ca.pem` (PEM, mit allen Kettenzertifikaten). Mit
`?mode=manual|csr|local_ca` wird das Zertifikat eines bestimmten Modus abgerufen. Der
private Schlüssel wird nie ausgeliefert.

Die Übersicht weist darauf hin, wenn der Schalter eingeschaltet ist und das Zertifikat
fehlt, in weniger als `anomalies.certificate.warn_days` Tagen abläuft oder die
Proxy-Adresse keine IP-Adresse enthält.

**Einschränkungen beim Aufbrechen:** Anwendungen mit Certificate Pinning,
Client-Zertifikate (mTLS) und Clients mit eigenem Trust-Store ohne die Root-CA des Proxys,
z. B. Java, Python `certifi` oder Docker. Für solche Ziele sind Ausnahmen vorgesehen.

## Build

Voraussetzung ist Go 1.27 oder neuer (siehe `go.mod`). Ein C-Compiler wird nicht benötigt
(`CGO_ENABLED=0`); die Binary ist statisch gelinkt und hat außer dem Basissystem keine
Abhängigkeiten.

### Bauen auf OpenBSD

Alternativ zum fertigen Release-Paket kann patchGate direkt auf dem Zielsystem aus dem
Quelltext gebaut und installiert werden:

```sh
doas pkg_add go git
git clone https://github.com/fromix-de/patchgate.git
cd patchgate
tag=$(git describe --tags --abbrev=0)
git checkout "$tag"
go version
go test ./...
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${tag#v}" \
  -o deploy/patchgate ./cmd/patchgate
doas ksh deploy/install.sh
```

`git describe` wählt das neueste Release; ohne `git checkout` wird der aktuelle Stand von
`main` gebaut. `go version` muss mindestens 1.27 ausgeben; das Go-Paket von OpenBSD 8.0
erfüllt diese Voraussetzung. Es setzt `GOTOOLCHAIN=local` und lädt daher keine neuere
Go-Version nach. Der Build benötigt Internetzugang zum Go-Modulproxy, um die
Abhängigkeiten zu laden.

Der Build benötigt viel Arbeitsspeicher: Allein das Paket `modernc.org/sqlite/lib` belegt
beim Kompilieren rund 650 MB, und Go übersetzt mehrere Pakete gleichzeitig. Bricht der
Compiler mit `signal: killed` ab, reichen Arbeitsspeicher und Swap nicht aus
(`sysctl hw.physmem`, `swapctl -l`), oder das Limit `datasize` der Login-Klasse ist zu
niedrig (`ulimit -d`). `GOFLAGS=-p=1` vor `go test` und `go build` übersetzt die Pakete
nacheinander. Mit 512 MB Arbeitsspeicher und ohne Swap gelingt der Build auch dann nicht;
in diesem Fall ist für die Dauer des Builds eine Swap-Datei anzulegen (freien Platz in
`/var` vorher mit `df -h /var` prüfen):

```sh
doas dd if=/dev/zero of=/var/swap.build bs=1m count=2048
doas chmod 600 /var/swap.build
doas swapctl -a /var/swap.build
GOFLAGS=-p=1 go test ./...
doas swapctl -d /var/swap.build
doas rm /var/swap.build
```

Ist dies nicht möglich, ist das fertige Release-Paket vorzuziehen.

`deploy/install.sh` findet die gebaute Binary im selben Verzeichnis und installiert sie wie
ein Release-Paket (siehe [Installation auf OpenBSD](#installation-auf-openbsd)).

### Release-Paket unter Windows

```powershell
.\build.ps1 -Version 1.0.0
```

Das Skript führt `go vet` und `go test ./...` aus und legt in `build\release` ab:

- `patchgate-openbsd-amd64\` mit der Binary für `openbsd/amd64` und den Deploy-Dateien,
- `patchgate-openbsd-amd64.tar.gz` und `patchgate-openbsd-amd64.tar.gz.sha256`, die
  `install.sh` aus dem GitHub-Release herunterlädt,
- `install.sh` als eigenes Release-Asset für den Download-Link.

### Auf anderen Systemen

Go erzeugt die OpenBSD-Binary auf jedem System:

```sh
CGO_ENABLED=0 GOOS=openbsd GOARCH=amd64 \
  go build -trimpath -ldflags "-s -w -X main.version=1.0.0" -o patchgate ./cmd/patchgate
```

Die Deploy-Dateien liegen im Verzeichnis `deploy/`.

## Installation auf OpenBSD

Unterstützt wird OpenBSD 8.0 auf amd64. Auf anderen Versionen bricht das Skript mit einem
Hinweis ab; `doas env FORCE=yes ksh install.sh` installiert dennoch.

Das Skript läuft als root, da es Pakete installiert, einen Benutzer anlegt und nach `/etc`
schreibt. Es ruft selbst kein `doas` auf; es wird mit `doas` oder als root gestartet.

### Online

Empfohlen: herunterladen, prüfen, anschließend ausführen.

```sh
ftp -o install.sh https://github.com/fromix-de/patchgate/releases/latest/download/install.sh
less install.sh
doas ksh install.sh
```

Kurzform ohne vorherige Prüfung des Skripts:

```sh
ftp -o - https://github.com/fromix-de/patchgate/releases/latest/download/install.sh | doas ksh
```

`ftp(1)` gehört zum Basissystem; curl oder wget werden nicht benötigt. Das Skript besteht
aus einer Funktion, die erst am Ende aufgerufen wird; ein abgebrochener Download führt
daher keinen unvollständigen Ablauf aus. Eine bestimmte Version installiert
`doas env PATCHGATE_VERSION=1.0.0 ksh install.sh`. `doas` setzt die Umgebung zurück, daher
werden Variablen stets über `env` übergeben.

### Aus dem Release-Paket

```sh
tar -xzf patchgate-openbsd-amd64.tar.gz
cd patchgate-openbsd-amd64 && doas ksh install.sh
```

### Aktualisierung

Eine vorhandene Installation wird mit denselben Befehlen auf das aktuelle Release
aktualisiert:

```sh
ftp -o install.sh https://github.com/fromix-de/patchgate/releases/latest/download/install.sh
doas ksh install.sh
```

Das Skript erkennt die vorhandene Installation, stoppt den Dienst, sichert den bisherigen
Stand nach `/var/backups/patchgate` und startet patchGate mit der neuen Version.
`config.yaml`, `settings.yaml`, die Datenbank und das Administratorkonto bleiben erhalten;
Fragen wie bei einer Neuinstallation stellt es nicht. Die installierte Version steht unten
in der Seitenleiste der Weboberfläche.

### Ablauf des Skripts

- Es prüft System, Architektur (amd64) und OpenBSD-Version.
- Ohne Release-Paket im selben Verzeichnis lädt es `patchgate-openbsd-amd64.tar.gz` aus dem
  GitHub-Release, prüft die SHA256-Prüfsumme und führt das enthaltene `install.sh` aus.
- Es installiert das Paket `squid`, falls es fehlt.
- Ist patchGate bereits installiert, stoppt es den Dienst und sichert zuvor
  `/etc/patchgate`, `/var/db/patchgate`, `squid.conf`, die Include-Datei, `doas.conf`, das
  rc.d-Skript und die Binary nach `/var/backups/patchgate/patchgate-<Zeitstempel>.tgz` (nur
  für root lesbar). Abschließend nennt es den Befehl, der diesen Stand wiederherstellt.
- Es legt den Benutzer `_patchgate` als Mitglied der Gruppe `_squid` an, damit dieser das
  access.log lesen kann.
- Es installiert die Binary, die Verzeichnisse und das rc.d-Skript und legt
  `/etc/patchgate/settings` für die Einstellungsdatei und `/var/db/patchgate-backups` für
  die nächtlichen Sicherungen an (Besitzer `_patchgate`).
- Es legt die Vorlage `/etc/patchgate/config.example.yaml` ab. Bei einer Aktualisierung
  zeigt es die Änderungen gegenüber der Vorlage der installierten Version als Diff.
  `config.yaml` und `settings.yaml` bleiben unverändert; neue Schlüssel haben
  Standardwerte und können bei Bedarf aus der Vorlage übernommen werden.
- Bei einer Neuinstallation fragt es ab:
  - die IP-Adresse der Weboberfläche (Standard: Adresse der Schnittstelle `egress`;
    `0.0.0.0` für alle Schnittstellen, `127.0.0.1` nur lokal); sie muss auf einer
    Schnittstelle konfiguriert sein,
  - den Port der Weboberfläche (Standard 8443); er darf nicht belegt sein,
  - die Proxy-Adresse für die Clients (Standard: Adresse der Schnittstelle `egress`,
    Port 3128),
  - ob `/etc/squid/squid.conf` durch die Vorlage ersetzt werden soll (Sicherung
    `squid.conf.bak`) oder erhalten bleibt,
  - das Administratorkonto mit Passwort (zweimal einzugeben, standardmäßig mindestens
    zwölf Zeichen, `auth.min_password_length`; bei einem Fehler wird erneut gefragt,
    höchstens dreimal).
- Es trägt in `/etc/doas.conf` exakt folgende Regeln ein und prüft die Datei mit `doas -C`:
  ```
  permit nopass _patchgate as root cmd /usr/local/sbin/squid args -k parse
  permit nopass _patchgate as root cmd /usr/local/sbin/squid args -k reconfigure
  permit nopass _patchgate as root cmd /usr/local/bin/patchgate args -config /etc/patchgate/config.yaml tls status
  permit nopass _patchgate as root cmd /usr/local/bin/patchgate args -config /etc/patchgate/config.yaml tls csr
  permit nopass _patchgate as root cmd /usr/local/bin/patchgate args -config /etc/patchgate/config.yaml tls install
  permit nopass _patchgate as root cmd /usr/local/bin/patchgate args -config /etc/patchgate/config.yaml tls discard
  permit nopass _patchgate as root cmd /usr/local/bin/patchgate args -config /etc/patchgate/config.yaml tls ca
  permit nopass _patchgate as root cmd /usr/local/bin/patchgate args -config /etc/patchgate/config.yaml tls restart
  ```
- Bleibt die vorhandene `squid.conf` erhalten, kommentiert es `http_port`, `https_port`,
  `sslcrtd_*` und `tls_outgoing_options` aus (Sicherung `squid.conf.bak`), weil patchGate
  diese Direktiven selbst erzeugt. Die Zeile `include /etc/squid/conf.d/*.conf` und das
  logformat sind dann gemäß `squid.conf.example` zu ergänzen.
- Es aktiviert Squid und patchGate mit `rcctl` und startet patchGate. Beim ersten Start
  erzeugt patchGate das Zertifikat der Weboberfläche, schreibt den Proxy-Port und startet
  Squid einmal neu.
- Abschließend nennt es die Adresse der Weboberfläche und den SHA256-Fingerabdruck des
  Zertifikats zum Abgleich mit der Anzeige im Browser und weist auf die Firewall, einen
  fehlenden `ntpd` und einen fehlenden `smtpd` hin.

Ohne Terminal, etwa bei Aufruf aus einem Konfigurationsmanagement, gelten die
Standardwerte oder die Variablen `WEB_ADDRESS`, `WEB_PORT` (Standard 8443), `PROXY_LISTEN`,
`SQUID_CONF_ACTION` (`replace` oder `keep`) und `ADMIN_USER`, übergeben mit
`doas env NAME=wert ksh install.sh`. Ein ungültiger Wert beendet dann die Installation. Das
Administratorkonto ist in diesem Fall über die Kommandozeile anzulegen (siehe unten); ein
Passwort wird bewusst nicht aus einer Variablen gelesen.

### Firewall

patchGate entscheidet, welche Ziele über den Proxy erreichbar sind. Dieser Schutz greift
nur, wenn die Clients das Internet nicht zusätzlich direkt erreichen. Am Übergang zum
Internet dürfen die Clients daher ausschließlich den Proxy-Port des patchGate-Systems
erreichen; der übrige ausgehende Verkehr der Clients ist zu blockieren. Wo diese Regel
umgesetzt wird, hängt vom Netzaufbau ab: auf dem Gateway oder der Firewall vor den Clients
oder in `pf.conf` des patchGate-Systems, sofern dieses selbst das Gateway ist.

Die Weboberfläche sollte ausschließlich aus dem Verwaltungsnetz erreichbar sein.

### Weboberfläche und Zertifikat

patchGate stellt die Weboberfläche selbst über HTTPS bereit. Sie weist sich mit einem
gewöhnlichen Serverzertifikat für die Namen und Adressen des Systems aus; dieses ist keine
CA und steht in keinem Zusammenhang mit der CA der TLS-Prüfung. Fehlen `http.cert_file` und
`http.key_file` (Standard `/var/db/patchgate/webui.crt` und `/var/db/patchgate/webui.key`),
erzeugt patchGate beim ersten Start ein selbstsigniertes Zertifikat (ECDSA P-256, fünf
Jahre gültig) für den Hostnamen, `localhost` und die Adressen des Systems.
Einstellungen › Weboberfläche zeigt das Zertifikat (Inhaber, Aussteller, Namen,
Gültigkeit, SHA-256) und bietet zwei Wege, es zu ersetzen. In beiden Fällen gilt das neue
Zertifikat sofort und ohne Neustart.

- **Manuell:** das Zertifikat als PEM unter `webui.crt` ablegen (Serverzertifikat zuerst,
  danach die Zwischenzertifikate), den Schlüssel als PEM ohne Passphrase unter
  `webui.key`; beide gehören `_patchgate`, der Schlüssel hat den Modus 0600. Anschließend
  „Dateien neu laden“ wählen. Passen Zertifikat und Schlüssel nicht zusammen, bleibt das
  bisherige Zertifikat in Betrieb, und die Seite nennt den Fehler.
- **Aus eigener PKI:** Name (CN), Organisation, die Namen und IP-Adressen (Subject
  Alternative Names, vorbelegt mit dem Namen aus der Adresszeile des Browsers und der
  Listen-Adresse) und den Schlüsseltyp angeben. patchGate erzeugt Schlüssel und CSR auf dem
  System (`webui.key.pending`, `webui.key.csr` neben dem Schlüssel); der Schlüssel verlässt
  das System nicht. Die CSR herunterladen, von der CA als Serverzertifikat ausstellen lassen
  und das Ergebnis (optional mit Kette) hochladen. Vor dem Einspielen prüft patchGate, dass
  das Zertifikat zum ausstehenden Schlüssel passt, keine CA ist, aktuell gültig ist und,
  sofern angegeben, die Verwendung serverAuth erlaubt. Das bisherige Paar bleibt als
  `.bak` erhalten.

Die Adresse wird unter Einstellungen › Weboberfläche festgelegt:

- nur ein Port, z. B. `8443`: alle Schnittstellen,
- `127.0.0.1:8443`: nur lokal, Zugriff über einen SSH-Tunnel
  (`ssh -L 8443:127.0.0.1:8443 proxy`, anschließend `https://localhost:8443`),
- eine bestimmte Adresse, z. B. `192.0.2.10:8443`.

Die Änderung gilt sofort und ohne Neustart: patchGate öffnet zuerst die neue Adresse,
speichert anschließend und schließt die bisherige; der Browser wechselt zur neuen Adresse.
Kann die Adresse nicht geöffnet werden, bleibt die Konfiguration unverändert. Ports unter
1024 stehen dem Dienstbenutzer nicht zur Verfügung.

Soll relayd das Zertifikat übernehmen, lauscht patchGate mit `http.tls: false` auf einer
Loopback-Adresse (siehe `relayd.conf.example`). Unverschlüsseltes HTTP auf anderen
Adressen lehnt patchGate ab, da der Browser die Zugangsdaten mit jeder Anfrage überträgt.

### Benachrichtigung und weitere Benutzer

Für die tägliche Benachrichtigung muss der smtpd von OpenBSD laufen. Die
Standardkonfiguration `/etc/mail/smtpd.conf` nimmt E-Mails von `lo0` an und stellt sie
direkt per MX zu. Soll der Versand über einen eigenen Mailserver erfolgen, ist die Aktion
`outbound` anzupassen, z. B.:

```
action "outbound" relay host smtp+tls://mail.example.org
```

```sh
smtpd -n && rcctl enable smtpd && rcctl restart smtpd
```

Weitere Benutzer werden in der Oberfläche angelegt, die Rollen lauten `admin` und
`viewer`. Über die Kommandozeile:

```sh
patchgate -config /etc/patchgate/config.yaml -create-user alice -role viewer
patchgate -config /etc/patchgate/config.yaml -hash-password
patchgate -config /etc/patchgate/config.yaml -check-config
```

### Weiterleitung an einen Syslog-Server

patchGate selbst sendet keine Meldungen an entfernte Syslog-Server. Die Weiterleitung
übernimmt der syslogd von OpenBSD; sie wird manuell eingerichtet.

| Log | Weg zum syslogd |
|---|---|
| Betriebslog von patchGate | bereits über das rc.d-Skript (`daemon_logger="daemon.info"`, Programmname `patchgate`) |
| Zugriffslog von Squid | zusätzliche Zeile `access_log` in `squid.conf` (siehe unten) |
| Audit-Log | nur in der Datenbank, Anzeige unter *Audit-Log*; keine Weiterleitung |

**1. Zugriffslog von Squid an syslog.** In `/etc/squid/squid.conf` unter der vorhandenen
Zeile `access_log` eine zweite ergänzen. Die Datei bleibt bestehen, da patchGate sie
auswertet:

```
access_log daemon:/var/squid/logs/access.log logformat=patchgate
access_log syslog:local4.info logformat=patchgate
```

Anschließend `squid -k parse && squid -k reconfigure` ausführen. Statt `patchgate` kann
jedes andere `logformat` verwendet werden, etwa das Squid-Standardformat `squid`, sofern
der Empfänger dafür einen Parser bereitstellt. Die Facility (`local4`) ist frei wählbar;
sie sollte auf dem System nicht anderweitig belegt sein.

**2. Weiterleitung im syslogd.** In `/etc/syslog.conf` ergänzen (Beispiel mit TLS auf
Port 6514):

```
# patchGate: Betriebslog
!patchgate
*.*							@tls://loghost.example.org:6514
!*

# Squid: Zugriffslog
local4.info						@tls://loghost.example.org:6514
```

Weitere Ziele: `@udp://loghost:514` (oder kurz `@loghost`) und `@tcp://loghost:514`. TLS
oder TCP sind vorzuziehen: Das Zugriffslog erzeugt je Anfrage eine Zeile, und über UDP
gehen bei Last oder Ausfall des Empfängers Meldungen ohne Hinweis verloren.

Für TLS prüft syslogd das Serverzertifikat gegen `/etc/ssl/cert.pem`. Eine eigene CA und
ein Client-Zertifikat werden als Startparameter gesetzt:

```sh
rcctl set syslogd flags -C /etc/ssl/loghost-ca.pem -c /etc/ssl/syslog-client.crt -k /etc/ssl/private/syslog-client.key
```

Anschließend `rcctl restart syslogd` ausführen. Die Prüfung erfolgt mit
`logger -p local4.info -t test "syslog test"` und der Anzeige auf dem Empfänger; Fehler
beim Versand meldet syslogd in `/var/log/messages`.

Hinweise:

- Das Betriebslog kommt vollständig mit der Priorität `daemon.info` an, unabhängig vom
  Schweregrad der Meldung. Der Schweregrad steht im Text (`level=WARN`, `level=ERROR`);
  danach filtert der Empfänger.
- Die Zeilen des Zugriffslogs enthalten Client-Adressen und aufgerufene Ziele und damit
  personenbezogene Daten. Aufbewahrung und Zugriff auf dem Empfänger sind entsprechend zu
  regeln.
- Wird `squid.conf` später durch die Vorlage ersetzt (`install.sh`, Aktion `replace`), ist
  die zusätzliche Zeile `access_log` dort nur als Kommentar enthalten und erneut zu
  aktivieren.

## Sicherheit

- **Eingaben:** Jeder Wert, der in eine Squid-Datei gelangt, wird beim Speichern und beim
  Erzeugen der Datei erneut gegen strikte Allowlists geprüft. Zeilenumbrüche,
  Anführungszeichen, Leerzeichen und Pfadangaben sind damit ausgeschlossen. Geschrieben
  wird nur in die Include-Datei und in Dateien nach dem Muster `preset_N*.txt`,
  `client_N_*.txt`, `group_N_*.txt` und `tls_*.txt`.
- **TLS:** Der Webprozess hat keinen Zugriff auf CA-Schlüssel und schreibt nur den
  Proxy-Port und `ssl_bump`-Entscheidungen. Schlüssel, CSR, CA und Installation übernimmt
  ein Helfer als root mit festen Argumenten (doas-Regeln oben). Er liest Eingaben nur von
  stdin, begrenzt ihre Größe und schreibt nur `cert_file`, `key_file`, die Dateien unter
  `tls_inspection.dir`, deren `.bak` und `pending.*`. Pfade, Größen und die Adresse des
  Proxy-Ports werden vor dem Schreiben gegen strikte Muster geprüft. Verbindungen, die nur
  aufgrund von HTTPS-URL-Regeln erlaubt sind, nimmt Squid nur am benannten ssl-bump-Port
  an. Fehlt dieser Port, sind sie gesperrt statt offen.
- **Freigabe aus dem Live-Log:** Der Server prüft, dass der freigegebene Wert zur
  blockierten Anfrage gehört. Über diesen Endpunkt können daher keine beliebigen Hosts
  freigegeben werden.
- **Web:**
  - HTTPS mit TLS 1.2 oder neuer; unverschlüsseltes HTTP nur auf einer Loopback-Adresse.
  - Basic Auth mit bcrypt. Unbekannte Benutzer werden gegen einen Dummy-Hash geprüft, die
    Zahl paralleler Prüfungen ist begrenzt, Fehlversuche werden verzögert beantwortet.
  - CSRF-Token (HMAC, an den Benutzer gebunden) und zusätzlich
    `http.CrossOriginProtection`.
  - Strikte Content Security Policy ohne Inline-Code, `X-Frame-Options: DENY`, `nosniff`
    und `no-store`.
  - Weiterleitungen nur auf lokale Pfade, begrenzte Größe von Anfragen.
- **Prozess:**
  - Der Dienst verweigert den Start als root.
  - Nach dem Start werden per `unveil` ausschließlich folgende Pfade freigegeben:
    Datenbankverzeichnis (rwc), Verzeichnis der nächtlichen Sicherungen (rwc), access.log
    (r), `conf.d` und `whitelists` (rwc), das Verzeichnis der Einstellungsdatei (rwc),
    `config.yaml` (r, für die Sicherung),
    `/usr/bin/doas` und die patchgate-Binary (x) sowie `/dev/null` (rw).
  - `pledge` erlaubt danach nur noch `stdio rpath wpath cpath fattr flock inet proc exec`.
- **Externe Programme:** `exec.Command` wird stets mit expliziter Argumentliste
  aufgerufen, nie über eine Shell.
- **Restrisiko (systembedingt):** `_patchgate` darf eine Squid-Include-Datei schreiben, die
  der als root laufende Squid-Hauptprozess liest. Wer den Webprozess kompromittiert, kann
  folglich Squid-Direktiven einschleusen. Gegenmaßnahmen:
  - die Validierung beim Speichern und beim Erzeugen,
  - pledge und unveil,
  - HTTPS für die Weboberfläche, die zusätzlich auf eine Adresse beschränkt werden kann,
  - doas beschränkt auf feste Befehle mit festen Argumenten.

## Erweiterbarkeit (Module)

Module werden einkompiliert. Go-Plugins sind auf OpenBSD ohne CGO nicht verfügbar.

1. Ein Paket `modules/<name>` implementiert `module.Module` (`Name`, `Init`) und
   registriert sich in `init()` mit `module.Register("<name>", factory)`.
2. In `cmd/patchgate/modules.go` wird es per Blank-Import eingebunden.
3. Aktiviert wird es in `config.yaml` unter `modules.<name>.enabled: true`. Die
   Einstellungen werden strikt mit `env.DecodeSettings(&cfg)` gelesen.

Optionale Schnittstellen: `DirectiveProvider` (Squid-Direktiven, z. B. `icap_service`
für die Virenprüfung über c-icap/ClamAV), `LogObserver`, `Runner` (Hintergrundaufgabe),
`RouteProvider` (eigene Seiten unter `/modules/<name>/`, mit Authentifizierung,
CSRF-Schutz und Rollen), `TranslationProvider` und `SandboxPathProvider`.

Jedes Modul ist an die Funktion `module.<name>` gebunden. Die Prüfung erfolgt über
`entitlement.Checker`. Derzeit sind alle Funktionen freigeschaltet (`Unlimited`); eine
Lizenzprüfung kann dort künftig ergänzt werden, ohne die Aufrufer zu ändern.

## Prüfpunkte auf OpenBSD

Die automatisierten Tests laufen plattformunabhängig. Die vom Zielsystem abhängigen Punkte
wurden am 10.12.2026 auf OpenBSD 8.0 (amd64) mit dem Paket `squid-7.8p0v0` geprüft.

**Bestätigt:**

- Programme, die per `doas` gestartet werden, unterliegen nicht den `unveil`-Regeln des
  Dienstes: `squid -k parse` und der Zertifikats-Helfer lesen Dateien, die der Dienst nicht
  freigegeben hat.
- Squid akzeptiert `include` mit Glob und `access_log daemon:… logformat=`. Das Log-Modul
  `syslog:` ist enthalten.
- `daemon_logger` leitet die Ausgabe unter dem Programmnamen `patchgate` an syslog; die
  Auswahl `!patchgate` in `syslog.conf` trifft ihn.
- Eine Rotation per Umbenennen (`squid -k rotate`) wird erkannt, das neue access.log wird
  weiter eingelesen. Das access.log ist für die Gruppe `_squid` lesbar.
- TLS-Prüfung:
  - Squid ist mit `--with-openssl` und `--enable-ssl-crtd` gebaut; der Helfer liegt unter
    `/usr/local/libexec/squid/security_file_certgen`.
  - `squid -k parse` akzeptiert die erzeugten ACLs mit `ssl_bump`, `at_step` und
    `myportname`.
  - `proto HTTPS` greift auf Anfragen in aufgebrochenen Verbindungen.
  - Nicht-HTTP in aufgebrochenen Verbindungen wird mit `ERR_PROTOCOL_UNKNOWN` protokolliert
    (Methode `-`, URL `error:invalid-request`, Status 400).
  - `%ssl::bump_mode` lautet `bump` bzw. `splice` für den CONNECT und `bump` für erlaubte
    Folgeanfragen. Abgelehnte Folgeanfragen und Protokollfehler stehen mit `-` im Log.
  - Mit fester Adresse im `http_port` verlangt Squid kein Client-Zertifikat. Die
    beobachteten `ERR_SECURE_ACCEPT_FAIL` stammen von Clients, die der CA des Proxys nicht
    vertrauen (TLS-Alert `unknown ca`).
- Zertifikats-Helfer: doas startet ihn nur mit exakt den eingetragenen Argumenten, eine
  abweichende Schreibweise des Pfads wird abgelehnt. `security_file_certgen -c -s <cert_db>
  -M 16MB` legt eine leere Datenbank an, `rcctl stop/start squid` läuft mit leerer
  `cert_db` fehlerfrei durch.
- Squid übernimmt den `http_port` aus der Include-Datei und meldet nach dem Neustart genau
  einmal „Accepting SSL bumped“ in `cache.log`.
- Die tägliche Benachrichtigung wird unter pledge und unveil an `127.0.0.1:25` übergeben,
  von smtpd angenommen und weitergeleitet.
- Installation: `pkg_add -I squid--` wählt das Paket ohne Flavor; `ftp -o -` und der
  Download des Releases folgen den Weiterleitungen von GitHub, `sha256 -C` nimmt die
  Prüfsummendatei an; die Port-Prüfung über `netstat -an -p tcp` erkennt belegte Ports.
- Die Sicherung unter `/var/backups/patchgate` lässt sich mit dem angezeigten Befehl
  vollständig zurückspielen (Inhalt, Besitzer und Rechte). Dateien, die nach der Sicherung
  hinzugekommen sind, entfernt der Befehl nicht.

**Noch offen:**

1. Dass Clients der CA vertrauen, sobald das Zertifikat verteilt ist (Windows-
   Zertifikatsspeicher, macOS-Schlüsselbund, Firefox).
2. Dass der Wechsel der Adresse der Weboberfläche unter pledge („inet“) ohne Neustart
   gelingt und ein Wechsel zwischen `8443` und `127.0.0.1:8443` auf demselben Port
   funktioniert.

## Lizenz

patchGate steht unter der MIT-Lizenz, siehe [LICENSE](LICENSE).
