# patchGate: Handbuch für Betrieb und Technik

[English](MANUAL.md) | **Deutsch** · [Zurück zur Übersicht](../README.md)

patchGate gibt Systemen ohne Internetzugang gezielt einzelne Ziele frei, vor allem Updatequellen. Es verwaltet die
Freigaben je Host oder Gruppe, erzeugt daraus die Konfiguration des Proxy-Servers **Squid** auf OpenBSD und wertet dessen
Protokoll aus. Der Datenverkehr läuft ausschließlich über Squid; ohne Freigabe lässt Squid keine Verbindung zu
(Default-Deny).

**Neu hier?** Der [Schnelleinstieg](#schnelleinstieg) führt in sieben Schritten zum ersten Update. Alle weiteren Kapitel
sind zum Nachschlagen gedacht.

| Kapitel | Inhalt |
|---|---|
| **[Schnelleinstieg](#schnelleinstieg)** | Vom Installationsmedium zum ersten freigegebenen Update |
| **[Bedienung](#bedienung)** | Jede Seite der Weboberfläche |
| · Tägliche Arbeit | [Übersicht](#übersicht), [Auffälligkeiten](#auffälligkeiten), [Freigeben und Ignorieren](#freigeben-und-ignorieren), [Hosts und Gruppen](#hosts-und-gruppen), [Freigabelisten](#freigabelisten) |
| · Auswertung | [Statistik](#statistik), [Audit-Log](#audit-log), [Systemdokumentation](#systemdokumentation-pdf) |
| · Einrichtung | [Einstellungen](#einstellungen), [Änderungen aktivieren](#änderungen-prüfen-und-aktivieren), [Benachrichtigung](#tägliche-benachrichtigung), [Sicherung](#sicherung-und-wiederherstellung), [Hochverfügbarkeit](#hochverfügbarkeit) |
| **[Ports, Protokolle und TLS-Prüfung](#ports-protokolle-und-tls-prüfung)** | Erlaubte Ports, optionales Aufbrechen von TLS |
| **[Fehlerseiten](#fehlerseiten-des-proxys)**, **[Übergeordneter Proxy](#übergeordneter-proxy)** | Meldungen an die Clients, Weiterleitung |
| **[Systemanforderungen](#systemanforderungen)**, **[Installation](#installation-auf-openbsd)** | Größe, Installation ohne gateOS, Aktualisierung, Firewall, Zertifikat, SNMP, Syslog |
| **[Fehlersuche](#fehlersuche)** | Häufige Beobachtungen und ihre Ursachen |
| **[Architektur](#architektur)**, **[Sicherheit](#sicherheit)** | Aufbau, Rechte, Restrisiken |
| **[Erweiterbarkeit](#erweiterbarkeit-module)**, **[Build](#build)**, **[Prüfstand](#prüfstand)** | Module, Bau aus dem Quelltext, was geprüft ist |

Die Bilder zeigen erfundene Beispieldaten.

## Schnelleinstieg

Dieser Abschnitt führt vom Installationsmedium zum ersten freigegebenen Update. Er beschränkt sich
auf das Nötige und verweist jeweils auf die Einzelheiten.

### Das Prinzip

```mermaid
flowchart LR
    C["Host<br>fragt ein Ziel an"] --> Q{"freigegeben?"}
    Q -->|ja| Z["Squid verbindet<br>mit dem Ziel"]
    Q -->|nein| L["blockiert, erscheint<br>im Live-Log"]
    L --> A["Administrator<br>gibt frei oder ignoriert"]
```

Vier Begriffe genügen für den Anfang:

| Begriff | Bedeutung |
|---|---|
| **Host** | Ein System, das über den Proxy zugreift. patchGate legt es bei der ersten Anfrage selbst an. |
| **Gruppe** | Hosts mit gleichem Bedarf, zum Beispiel „Linux-Server“. |
| **Freigabeliste** | Zusammengehörige Ziele, zum Beispiel „Debian Updates & Security“. 26 Listen werden mitgeliefert. |
| **Ausnahme** | Eine einzelne Regel an einem Host oder einer Gruppe, auf Wunsch befristet. |

Ein Host erreicht genau die Ziele der Freigabelisten seiner Gruppen, der ihm direkt zugewiesenen Listen und der
Ausnahmen. Alles andere bleibt blockiert.

### 1. Appliance installieren

Rechner oder virtuelle Maschine vom Installationsmedium starten und dem Installer folgen. Er richtet gateOS und
patchGate gemeinsam ein und fragt Rollen der Netzwerkkarten, Adressen, Administrator und zugelassene Netze ab. **Der
gewählte Datenträger wird vollständig gelöscht.** Einzelheiten stehen im
[Handbuch von gateOS](https://github.com/fromix-de/gateos/blob/main/docs/HANDBUCH.md#installation), der Weg ohne gateOS
unter [Installation auf OpenBSD](#installation-auf-openbsd).

### 2. Anmelden

Die Konsole zeigt nach dem Start die Adresse der Weboberfläche und den Fingerabdruck ihres Zertifikats. Diesen vor der
ersten Anmeldung mit der Anzeige im Browser vergleichen und dann mit dem Administratorkonto aus der Installation
anmelden. Die Startseite zeigt die Checkliste der Inbetriebnahme:

![Checkliste der Inbetriebnahme mit Proxy-Adresse und Befehlen für Windows, apt und dnf](images/de/setup.webp)

### 3. Hosts auf den Proxy umstellen

Die Checkliste nennt die Proxy-Adresse und fertige Einträge für Windows, Debian, Ubuntu, RHEL und Fedora. Einen Host
umstellen und dort nach Updates suchen. Die erste Anfrage wird blockiert, und der Schritt gilt als erledigt: Der Weg
zum Proxy funktioniert.

### 4. Direkten Weg sperren

Auf der Firewall vor den Hosts den übrigen ausgehenden Verkehr sperren, sodass sie nur noch den Proxy-Port erreichen.
Ohne diese Regel lässt sich patchGate umgehen. Danach in der Checkliste bestätigen; patchGate kann die Regel nicht
selbst prüfen.

### 5. Gruppe bilden und Freigabeliste zuweisen

Unter **Gruppen** eine Gruppe anlegen, die Hosts hinzufügen und die passende Freigabeliste zuweisen. Die Änderung gilt
sofort. Der Satz oben auf der Seite nennt, wie viele Ziele die Gruppe jetzt erreicht:

![Seite einer Gruppe mit Mitgliedern, Freigabelisten, Zugriffsprüfung und Ausnahmen](images/de/group.webp)

Auf dem Host erneut nach Updates suchen. Die Anfragen erscheinen im **Live-Log** als „erlaubt“.

### 6. Fehlende Ziele freigeben

Was noch blockiert wird, steht in der **Übersicht** unter „Offene Blockierungen“. „Freigeben“ öffnet die Anfrage. Im
Regelfall nehmen Sie das Ziel in die Freigabeliste auf, damit es für alle Hosts mit dieser Liste gilt:

![Anfrage mit Auswahl des Ziels und der Entscheidung: Freigabeliste, Regel oder Ignorieren](images/de/approve.webp)

Ziele, die blockiert bleiben sollen, etwa Telemetrie, mit „Ignorieren“ aus der Liste nehmen.

### 7. Betrieb absichern

- **E-Mail:** unter Einstellungen › E-Mail die [tägliche Zusammenfassung](#tägliche-benachrichtigung) einschalten.
- **Zertifikat:** das selbstsignierte [Zertifikat der Weboberfläche](#weboberfläche-und-zertifikat) durch eines aus
  der eigenen PKI ersetzen.
- **Sicherung:** unter gateOS die [externe Sicherung](https://github.com/fromix-de/gateos/blob/main/docs/HANDBUCH.md#jede-nacht-auf-ein-anderes-system-sichern) einschalten, sonst die nächtlichen [Sicherungen](#sicherung-und-wiederherstellung) regelmäßig auf ein anderes System
  kopieren.
- **Konten:** für jede Person ein eigenes Konto anlegen, zum Nachsehen genügt die Rolle „Betrachter“.
- **Dokumentation:** unter Einstellungen › Dokumentation das erste [PDF](#systemdokumentation-pdf) erstellen und
  ablegen.

### Im Alltag

| Wie oft | Aufgabe | Wo |
|---|---|---|
| Bei Bedarf | Offene Blockierungen freigeben oder ignorieren, neue Hosts einer Gruppe zuordnen | [Übersicht](#übersicht) |
| Bei Bedarf | Auffälligkeiten untersuchen und darauf reagieren | [Auffälligkeiten](#auffälligkeiten) |
| Wöchentlich | Aktualisierungen prüfen und installieren | [Aktualisierung](#aktualisierung) |
| Regelmäßig | Ausnahmen und nicht mehr benötigte Regeln durchsehen | Alle Regeln |
| Nach größeren Änderungen | Systemdokumentation neu erstellen | [Systemdokumentation](#systemdokumentation-pdf) |

**Wie geht es weiter?** [Bedienung](#bedienung) beschreibt jede Seite, [TLS-Prüfung](#tls-prüfung-ssl-bump) das
optionale Aufbrechen, [Hochverfügbarkeit](#hochverfügbarkeit) den Betrieb mit zwei Knoten und
[Fehlersuche](#fehlersuche) die häufigsten Störungen.

## Bedienung

Das Menü steht links und ist in Bereiche gegliedert: Übersicht und Live-Log, *Zugriff*
(Hosts, Gruppen, Freigabelisten),
*Auswertung* (Statistik, Alle Regeln, Audit-Log) und *System* (Einstellungen, bei Bedarf
Inbetriebnahme; nur für Administratoren). Zahlen im Menü nennen offene Aufgaben. Module erhalten einen eigenen Bereich. Am unteren Ende des Menüs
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

Freigaben, Hosts und Gruppen gelten sofort nach dem Speichern. Werte unter *Einstellungen*
sammelt patchGate dagegen in einem [Entwurf](#änderungen-prüfen-und-aktivieren).

**Suche (Strg+K).** Das Suchfeld oben auf jeder Seite findet Seiten und Einstellungen und sucht
einen Begriff auf Wunsch im Live-Log oder in den Regeln. Begriffe müssen nicht exakt der Bezeichnung entsprechen: „zert“ führt zur TLS-Prüfung und
zur Weboberfläche.

![Suche mit Treffern zum Begriff „zert“](images/de/search.webp)

**Rollen.** Ein Konto hat eine oder mehrere feste Rollen; die Rechte addieren sich.

| Rolle | Darf |
|---|---|
| Administrator | alles |
| Systemverwaltung | Netzwerk, Konten, Aktualisierungen, den Zeitplan der Sicherung und die übrigen Einstellungen ändern, aber keine Regeln und Freigaben, und keine Sicherungen erstellen oder herunterladen. Kann nur die Rollen Systemverwaltung, Revision und Betrachter vergeben |
| Regelverwaltung | Gruppen, Regeln, Freigabelisten, Ports und TLS-Prüfung ändern, dazu alles, was „Freigabe“ darf |
| Freigabe | Hosts und offene Anfragen freigeben oder ignorieren |
| Revision | alles lesen, auch Einstellungen, Audit-Log und Systemdokumentation, nichts ändern |
| Betrachter | Übersicht, Live-Log, Hosts, Gruppen und Statistik lesen |

Jeder aktiviert und verwirft im gemeinsamen Entwurf nur Änderungen, zu denen seine Rollen berechtigen. Damit niemand allein alles kann,
vergibt man Systemverwaltung, Regelverwaltung und Revision an verschiedene Personen und verwahrt das Administratorkonto für Notfälle.

### Inbetriebnahme

Solange ein erforderlicher Schritt offen ist, zeigt die Startseite Administratoren statt der
Übersicht eine Checkliste. Die Schritte werden aus dem Systemzustand ermittelt:

| Schritt | Erledigt, wenn |
|---|---|
| Zugriffsliste des Proxys prüfen | gateOS meldet zugelassene Clients (entfällt ohne gateOS) |
| Clients auf den Proxy umstellen | die erste Anfrage eingegangen ist; die Seite prüft das alle 10 Sekunden |
| Direkten Internetzugang der Clients sperren | ein Administrator die Umsetzung bestätigt hat (`setup.confirm`, Rücknahme `setup.revoke`) |
| Gruppen bilden und Freigabelisten zuweisen | mindestens eine Gruppe eine Freigabeliste hat |
| Tägliche Benachrichtigung (empfohlen) | die Benachrichtigung eingeschaltet ist |
| Zertifikat der Weboberfläche (empfohlen) | das Zertifikat gültig und nicht selbstsigniert ist |

Der Schritt zu den Clients nennt die Proxy-Adresse (Host aus `proxy.listen`, sonst die
Dienstadresse von gateOS) mit Befehlen für Windows (WinHTTP), apt und dnf. „Zur Übersicht“
zeigt die Übersicht ohne Rückfrage für einen Aufruf (`/?view=overview`); die Checkliste
bleibt unter `/setup`, über die Kachel „System und Einstellungen“ und über die Suche (Strg+K,
etwa „Checkliste“) erreichbar. Solange ein Schritt offen ist, steht sie außerdem mit der
Zahl der offenen Schritte im Seitenmenü unter „System“ (gelb bei erforderlichen, grau bei
nur empfohlenen Schritten; höchstens 5 Minuten verzögert). Betrachter
sehen immer die Übersicht. Solange keine Anfrage eingegangen ist, erklären die Karten der
Übersicht, was dort erscheinen wird.

### Übersicht

![Übersicht mit Kopfzeile, Anfragen des Tages, offenen Blockierungen, Auffälligkeiten und Kacheln](images/de/overview.webp)

Die Startseite zeigt ausschließlich Punkte, die Aufmerksamkeit erfordern:

- **Kopf:** der Zustand in einem Satz („2 Hosts auffällig, 9 Aufgaben offen“), Farbpunkt
  (Rot: Auffälligkeiten, Gelb: Aufgaben, Grün: unauffällig), Stand und Suche (Strg+K).
- **Anfragen heute:** Zahl, Anteil der blockierten und Vergleich mit dem Durchschnitt der
  sieben Vortage zur gleichen Uhrzeit; Säulen je Stunde (erlaubt oberhalb, blockiert
  unterhalb der Grundlinie), gestrichelt der Durchschnitt der Vortage. Ein Klick öffnet
  den Durchlass der letzten 24 Stunden (Hosts, patchGate, Ziele).
- **Offene Blockierungen** der letzten 24 Stunden mit „Freigeben“, „Ignorieren“ und
  „Erledigt“, daneben gleich hoch die Karte **Auffälligkeiten** (siehe unten).
- **Kacheln** „Aktive Hosts“ (mit Hosts ohne Gruppe und Gruppenauswahl), „Ablaufende
  Ausnahmen“ (innerhalb von 24 Stunden, mit „Verlängern“) und „System und Einstellungen“
  (TLS-Zertifikat, Benachrichtigung, Entwurf, Warnungen der Einstellungen); ein Klick
  öffnet die Liste darunter.

Freigabelisten werden auf der Seite der Gruppe, des Hosts oder der Freigabeliste
zugewiesen, nicht in der Übersicht.

### Auffälligkeiten

![Zwei aufgeklappte Indikatoren mit dem betroffenen Host und der Schaltfläche „Reagieren“](images/de/anomalies.webp)

Sechs Indikatoren vergleichen jeden Host mit seinem eigenen Verhalten der Vortage, jeweils über
24 Stunden. Die Karte der Übersicht führt jeden auslösenden Indikator aufklappbar mit Erläuterung
und den betroffenen Hosts auf; die Fußzeile nennt die Indikatoren ohne Befund und die
abgeschalteten.

| Indikator | Gemeldet, wenn |
|---|---|
| Anstieg der Blockierungen | ein Host deutlich öfter blockiert wird als im Tagesmittel der Vortage |
| Viele verschiedene Ziele | ein Host viele unterschiedliche blockierte Ziele anfragt |
| Ziele als IP-Adresse | Anfragen an IP-Adressen statt an Hostnamen gehen |
| Ungewöhnliche Uhrzeit | ein Host zu einer Stunde aktiv ist, in der er sonst nie aktiv ist |
| Nicht freigegebene Ports | CONNECT-Anfragen an Ports außerhalb der Port-Tabelle gehen |
| Inaktive Hosts | ein Host einer Gruppe seit mehreren Tagen keine Anfrage gestellt hat |

Die Schwellwerte sind unter Einstellungen › Auffälligkeiten festgelegt.

Für jeden gemeldeten Host steht Administratoren das Menü *Reagieren* zur Verfügung:

- *Bestätigen* mit optionaler Notiz: Der Host gilt als zur Kenntnis genommen. Die
  Bestätigung endet selbsttätig, sobald der Indikator den Host nicht mehr meldet,
  spätestens wenn die Auffälligkeit aus dem 24-Stunden-Fenster fällt; eine erneute
  Auffälligkeit ist wieder offen.
- *Stummschalten* für eine der Gültigkeitsdauern aus Einstellungen › Freigaben, etwa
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

### Freigeben und Ignorieren

![Live-Log mit erlaubten und blockierten Anfragen](images/de/log.webp)

Das Live-Log hat drei Reiter: *Alle*, *Offen* (blockierte Ziele der letzten 24 Stunden,
die weder freigegeben noch ignoriert sind, zusammengefasst je Ziel) und *Ignoriert*. Die
Reiter zeigen die Zahl der offenen bzw. ignorierten Einträge.

Unter *Alle* wird das Log fortlaufend angezeigt: eine Zeile je Anfrage, die neueste oben,
mit einer Trennlinie je Minute. Eine farbige Kante links kennzeichnet das Ergebnis (Orange
blockiert, Blau erlaubt). Die Spalten sind Zeit, Host, Methode, Ziel, TLS und Ergebnis: Im
Ziel ist der Zielname hervorgehoben, die Spalte TLS zeigt die TLS-Behandlung (geprüft oder
durchgeleitet) und Protokollfehler, die Spalte Ergebnis das Ergebnis als Wort mit dem
Squid-Code darunter. Blockierte Zeilen enthalten „Freigeben“ und „Ignorieren“, erlaubte
Zeilen die Dauer. Ist über ein blockiertes Ziel inzwischen entschieden, steht dort
stattdessen „freigegeben“ oder „ignoriert“ (führt zum Reiter *Ignoriert*); maßgeblich sind
die beim Laden der Seite geltenden Regeln für diesen Host. Zeilen mit „kein HTTP“ behalten
die Schaltflächen, weil dort erst eine Regel ohne TLS-Prüfung hilft. Gefiltert wird nach „Alle Anfragen / Nur blockierte“, nach Host
(Auswahlliste) und über eine Suche; Umschalter und Hostauswahl wirken sofort. „Anhalten“
hält die Anzeige an; neue Anfragen werden gezählt und mit „Weiter“ eingefügt. Suchergebnisse
und ältere Einträge werden nicht laufend aktualisiert.

Der Reiter *Offen* fasst die blockierten Ziele zusammen und zeigt, welche Hosts und Gruppen sie
angefragt haben:

![Reiter „Offen“ mit blockierten Zielen, Hosts, Gruppen und Aktionen](images/de/log-open.webp)

„Freigeben“ und „Ignorieren“ öffnen dieselbe Seite. Oben steht die Anfrage: das Ziel,
darunter Zeitpunkt, Host mit Gruppen, Methode, Squid-Ergebnis und die Zahl der
Blockierungen der letzten 24 Stunden. Darunter wird die Entscheidung getroffen: zuerst das
*Ziel* (exakte Domain, Wildcard, URL, Präfix), anschließend eine der folgenden Optionen:

![Freigabeseite mit Anfrage und Entscheidung](images/de/approve.webp)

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

„Erledigt“ (unter *Offen* und in der Übersicht) nimmt ein Ziel nur bis zur nächsten
Blockierung aus „Offen“: Es bleibt blockiert, und sobald ein Host es erneut anfragt,
erscheint es wieder. Das gilt für alle Hosts. Im Live-Log unter *Alle* bleiben die
Einträge sichtbar.

Neue Hosts werden keiner Gruppe automatisch zugeordnet. Sie erscheinen in der Übersicht
unter „ohne Gruppe“, bis sie zugeordnet sind.

### Einstellungen

![Übersicht der Einstellungen mit dem Zustand jedes Bereichs](images/de/settings.webp)

Die Übersicht zeigt je Bereich den aktuellen Zustand; ein Klick öffnet die Seite. Ein farbiger
Rand kennzeichnet Bereiche, die in Ordnung sind oder Aufmerksamkeit brauchen.

Jeder Wert wird schon beim Speichern geprüft. Ein ungültiger Wert kommt nicht in den Entwurf;
die Seite bleibt mit der Eingabe stehen und nennt Feld und zulässigen Bereich. Netz-, Zeit- und
Zugriffseinstellungen prüft dabei `gatectl`, ohne etwas zu ändern. Kann Squid eine neue
Proxy-Adresse nicht öffnen (keine eigene Adresse oder Port belegt), stellt patchGate die
bisherige Adresse wieder her und meldet es; dasselbe gilt für die Adresse der Weboberfläche.

Unter *Einstellungen* stehen die im Betrieb änderbaren Werte: Fußzeile, Sprache, Zeitzone,
Seitengrößen, Kennwortlänge, automatisches Anlegen von Hosts, DNS-Server für die
Namensauflösung, Gültigkeitsdauern, Aufbewahrung, Adresse und Zertifikat der
Weboberfläche, die Schwellwerte der Indikatoren und die tägliche Benachrichtigung. Den
Produktnamen (Seitentitel und Platzhalter `{product}` der E-Mails) legt `product.name` in
`config.yaml` fest; die Änderung wirkt nach einem Neustart.

Erläuterungen zu Feldern und Abschnitten öffnet das Informationssymbol neben der Bezeichnung:
beim Zeigen mit der Maus oder dauerhaft per Klick.

Das Menü ist nach Aufgaben gegliedert, je Seite ein Thema:

| Gruppe | Seiten |
|---|---|
| Netzwerk | Schnittstellen und Rollen¹, Routing¹, Übergeordneter Proxy |
| Sicherheit | Ports & Protokolle, TLS-Prüfung, Zugriffslisten¹, Weboberfläche |
| Benutzer | Webbenutzer (mit Mindestlänge der Kennwörter), Verzeichnisdienst, Systemkonten (SSH)¹ |
| Benachrichtigungen | E-Mail, Auffälligkeiten, Syslog¹ |
| Freigaben und Anzeige | Freigaben, Darstellung, Fehlerseiten des Proxys |
| Betrieb | Status und Dienste¹, Aktualisierungen¹, Sicherung, NTP und Zeitzone¹, Überwachung (SNMP)¹, Aufbewahrung, Hochverfügbarkeit¹, Externe Sicherung¹, Wartung¹, Dokumentation, Expertenansicht |

¹ nur unter gateOS

Selten benötigte Werte stehen am Ende einer Seite unter *Erweitert*. Die zugeklappte Zeile
nennt, wie viele davon vom Standard abweichen. Der Bereich öffnet sich von selbst, wenn er einen
geänderten oder fehlerhaften Wert oder einen Treffer der Suche enthält. Schalter,
Zugriffslisten, Zertifikatszustand und Warnungen stehen nie darin.

- *Freigaben* enthält die Gültigkeitsdauern und das automatische Anlegen von Hosts, unter
  *Erweitert* den *DNS-Server für Hostnamen* (`dns.resolver`), der die IP-Adressen anfragender Hosts per
  PTR-Abfrage in Namen auflöst (eine Adresse ohne Port erhält Port 53, die Änderung gilt sofort
  für neue Abfragen). *Weboberfläche* enthält Adresse und Port sowie das Zertifikat, siehe
  [Weboberfläche und Zertifikat](#weboberfläche-und-zertifikat). *Auffälligkeiten* zeigt je
  Indikator einen Schalter und die ausgenommenen Hosts, unter *Erweitert* die Schwellwerte.
  Gespeichert wird je Seite über die Leiste am Ende.
- Gespeichert wird in `settings_file` (Standard `/etc/patchgate/settings/settings.yaml`,
  Besitzer `_patchgate`). Beim ersten Start legt patchGate die Datei mit den Werten aus
  `config.yaml` an. Danach gelten die Werte aus der Datei; dieselben Schlüssel in
  `config.yaml` (im Beispiel mit `[settings]` gekennzeichnet) sind dann ohne Wirkung.
- Das Verzeichnis gehört `_patchgate`, weil die Datei atomar über eine temporäre Datei
  ersetzt wird. `config.yaml` bleibt im Besitz von root und wird nie geschrieben.
- Manuelle Änderungen an der Datei werden von der Oberfläche nicht überschrieben. Nach
  einer manuellen Änderung ist patchGate neu zu starten.
- Schalter und Zertifikatsmodus der TLS-Prüfung sowie die Proxy-Adresse stehen ebenfalls
  in der Einstellungsdatei. Alle drei werden unter Einstellungen › TLS-Prüfung festgelegt.
  Port-Tabelle und Ausnahmen der TLS-Prüfung stehen in der Datenbank.
- Systemwerte (Pfade, HTTPS-Zertifikat, Sandbox, doas, `tls_inspection.dir`) zeigt die
  Seite *Expertenansicht* nur an. Sie können ausschließlich in `config.yaml` geändert werden.

### Änderungen prüfen und aktivieren

„Speichern“ legt eine Einstellung zunächst in den Entwurf. Wirksam wird sie erst mit „Prüfen und
aktivieren“ auf der Seite *Änderungen*. So lassen sich zusammengehörige Werte sammeln und
gemeinsam in Kraft setzen:

![Seite „Änderungen“ mit einem Entwurf, altem und neuem Wert](images/de/changes.webp)

- **Vergleich:** Je Eintrag stehen der bisherige und der neue Wert, wer ihn gespeichert hat und
  wann. Einzelne Einträge oder der ganze Entwurf lassen sich verwerfen.
- **Reihenfolge:** zuerst Produkteinstellungen, dann Systemeinstellungen, danach alle
  Netzänderungen gemeinsam, zuletzt der Verwaltungszugang. Bei einem Fehler endet die
  Aktivierung, die übrigen Änderungen bleiben im Entwurf.
- **Kennwort:** Enthält der Entwurf Systemeinstellungen von gateOS, werden das eigene Kennwort und, mit zweitem
  Faktor, ein Code einmal abgefragt.
- **Auf Probe (gateOS):** Änderungen, die den Zugang zur Verwaltung abschneiden könnten, gelten
  zunächst 120 Sekunden. Ohne Bestätigung aus einer neuen Verbindung stellt gateOS den vorigen
  Stand wieder her. Die Seite zeigt die verbleibende Zeit.
- **Zurücknehmen (gateOS):** Die jeweils letzte Netzänderung lässt sich auf dieser Seite einmalig
  zurücknehmen, solange die Netzdateien seitdem unverändert sind.
- **„Ausgangsstand geändert“:** Die Einstellungsdatei wurde nach dem Speichern des Entwurfs
  geändert, etwa an der Konsole. Den Entwurf verwerfen und die Änderungen neu erfassen.

Benutzer, Freigaben, Hosts und Gruppen sind vom Entwurf ausgenommen und gelten sofort.

### Netz, Zugang und Dienste (gateOS)

Diese Seiten ändern das Betriebssystem über `gatectl`. Dieselben Werte lassen sich an der Konsole
setzen; die Technik dahinter beschreibt das
[Handbuch von gateOS](https://github.com/fromix-de/gateos/blob/main/docs/HANDBUCH.md).

**Schnittstellen und Rollen.** Ordnet Verwaltung (MGMT), Clients (INT) und Internet (EXT) den
Netzwerkkarten zu, mit Adresse und DNS-Servern je Rolle. Bei einem Paar steht die gemeinsame Adresse
unter der eigenen.

![Schnittstellen mit Adressen und Routing-Domains, darunter die Zuordnung der Rollen](images/de/network.webp)

**Zugriffslisten (ACL).** Legt fest, welche Netze SSH und Weboberfläche erreichen und welche Clients
den Proxy. Der untere Teil zeigt, wohin die Dienste des Systems selbst Verbindungen aufbauen dürfen.

![Zugriffslisten für Verwaltung und Proxy sowie der ausgehende Verkehr der Dienste](images/de/access.webp)

**Status und Dienste.** Zeigt Laufzeit, Last, Dienste, Speicher und Schnittstellen. Dienste lassen
sich einzeln neu starten, das System neu starten oder herunterfahren.

![Systemzustand, Dienste, Auslastung und Netzwerkschnittstellen](images/de/status.webp)

### Benutzer

Unter *Benutzer › Webbenutzer* werden Konten für die Weboberfläche angelegt, mit einer oder
mehreren [Rollen](#bedienung). Änderungen gelten sofort. Unter gateOS kann zugleich ein persönliches
Systemkonto für SSH entstehen; Schlüssel und Kennwörter dafür stehen unter *Systemkonten (SSH)*.

![Webbenutzer mit Rolle und dem Formular für ein neues Konto](images/de/users.webp)

**Anmeldung.** Die Anmeldeseite öffnet eine Sitzung. Sie endet mit *Abmelden*, nach 15 Minuten ohne Tätigkeit und
spätestens nach 8 Stunden (einstellbar unter *Einstellungen › Weboberfläche*), außerdem bei einem Neustart des Dienstes und einer Änderung von
Kennwort oder Rolle. Eine offene Seite, die sich selbst aktualisiert, hält die Sitzung nicht offen. Nach fünf
Fehlversuchen für ein Konto von derselben Adresse wächst die Wartezeit bis auf 5 Minuten; dauerhaft gesperrt wird nie. Bei IPv6 zählt
das Netz /64 als eine Adresse. An- und Abmeldungen sowie Fehlversuche stehen im Audit-Log. Skripte mit Basic Auth werden nicht unterstützt.

**Kennwort bestätigen.** Wer ein Konto anlegt, löscht oder dessen Kennwort oder Rollen ändert, gibt dazu das eigene Kennwort an. Ein auf
der Kommandozeile angelegtes Konto steht ebenfalls im Audit-Log.

**Zweiter Faktor.** Ab Werk aus. Jeder Benutzer schaltet ihn unter *Konto* für sich ein: QR-Code mit einer
Authenticator-App (TOTP) lesen, einen Code eingeben, die zehn Notfallcodes sicher ablegen. Danach verlangt die Anmeldung
zusätzlich einen Code, ebenso jede Änderung, die das Kennwort erneut abfragt. Am selben Ort lässt er sich wieder
ausschalten. Die Codes setzen eine richtige Uhrzeit voraus. Sie schützen nicht vor einer gefälschten Anmeldeseite, die
Kennwort und Code sofort weiterverwendet. Bei Verlust von Gerät und Notfallcodes setzt ein anderer Administrator den
Faktor unter *Benutzer* zurück, oder root an der Konsole, im Cluster am aktiven Knoten:

```sh
doas -u _patchgate patchgate -config /etc/patchgate/config.yaml -reset-second-factor NAME
```

**Verzeichnisdienst.** Unter *Einstellungen › Verzeichnisdienst* melden sich Benutzer mit ihrem Konto aus Active
Directory oder einem anderen LDAP-Verzeichnis an, ausschließlich über LDAPS mit geprüfter Zertifizierungsstelle. Je eine
Gruppe bestimmt jede Rolle; wer in mehreren Gruppen ist, erhält alle ihre Rollen, ohne Gruppe gibt es keinen Zugang. Ein Dienstkonto ist nicht nötig.
Ist der Verzeichnisdienst eingerichtet, bietet die Anmeldeseite die Wahl zwischen *Lokales Konto* und
*Verzeichnisdienst*; ohne ihn entfällt sie. Lokale Benutzer bleiben gültig, auch wenn das Verzeichnis ausfällt.
Trägt ein Verzeichnisbenutzer den Namen eines lokalen Benutzers, wird er abgewiesen. Eine Sperre oder ein Gruppenwechsel im
Verzeichnis wirkt bei der nächsten Anmeldung, spätestens nach der längsten Dauer der Sitzung. Benutzer aus dem Verzeichnis erhalten kein
Systemkonto. Nach dem Aktivieren die Anmeldung mit *Prüfen* testen; der Paketfilter von gateOS braucht dafür einige Sekunden.
Im Cluster ist die erste Anmeldung eines Verzeichnisbenutzers nur am aktiven Knoten möglich.

### Tägliche Benachrichtigung

![E-Mail-Einstellungen mit Empfängern, Uhrzeit und wählbaren Ereignissen](images/de/notifications.webp)

Unter Einstellungen › E-Mail kann eine tägliche Zusammenfassung per E-Mail
eingeschaltet werden.

- **Versand:** patchGate übergibt die E-Mail ohne Anmeldung und ohne TLS an den lokalen
  Mailserver (`mail.smtp` in `config.yaml`, Standard `127.0.0.1:25`). Der smtpd von
  OpenBSD leitet sie weiter (siehe Installation). patchGate verwaltet keine Zugangsdaten.
- **Empfänger:** eine oder mehrere Adressen, durch Kommas getrennt, ohne Anzeigenamen.
  Ohne Absenderangabe gilt `patchgate@<Hostname>`.
- **Uhrzeit:** in der Zeitzone aus Einstellungen › Darstellung. Die Zusammenfassung umfasst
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
    - Syslog-Server nicht verbunden (gateOS, nur TCP und TLS; bei bestehenden
      Installationen einmalig auswählen)

  patchGate speichert Systemereignisse bei ihrem Auftreten (Tabelle `system_events`).
  Wiederholungen innerhalb einer Stunde werden in einem Eintrag gezählt; die E-Mail nennt
  erstes und letztes Auftreten sowie die Anzahl. Die TLS-Ereignisse ermittelt die
  stündliche Prüfung des Zertifikatsstatus (`tls_inspection.status_interval`). Gelöscht
  werden sie mit der Aufbewahrungsfrist des Live-Logs.
- **Störungen sofort melden:** Mit diesem Schalter gehen Störungen aus der Gruppe System zusätzlich sofort per E-Mail
  hinaus, ebenso ihr Ende. Eine Störung gilt nach etwa drei Minuten als eingetreten und nach fünf Minuten ohne sie als
  behoben. Störungen, die beim Einschalten schon bestehen, zeigt nur die Übersicht. Auf gateOS gehören dazu auch volle Dateisysteme, angehaltene Dienste und ausgefallene Netzwerkkarten
  (Handbuch von gateOS, Abschnitt „Alarme“). Fällt das ganze System aus, meldet das nur eine Überwachung von außen.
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
- **Vorschau und Testmail** (unter *Erweitert*) verwenden die Angaben des Formulars, ohne sie zu speichern.
  Die Testmail enthält Beispieldaten und das Betreff-Präfix „[Test]“.
- **Protokollierung:** Versand, Testmail und der erste Fehler einer Fehlerserie werden im
  Audit-Log erfasst (Benutzer `system` bzw. der angemeldete Benutzer). Ein Versandfehler
  erscheint als Aufgabe in der Übersicht, bis eine Zusammenfassung zugestellt wurde.
- Beim Einschalten gilt die letzte Uhrzeit als erledigt; die erste E-Mail folgt zur
  nächsten Uhrzeit.

### Sicherung und Wiederherstellung

![Sicherung mit Uhrzeit, vorhandenen Sicherungen und Inhalt](images/de/backup.webp)

Diese Sicherung umfasst patchGate. Das ganze System einschließlich Netz und Schlüsseln sichert
unter gateOS die verschlüsselte
[Gesamtsicherung](https://github.com/fromix-de/gateos/blob/main/docs/HANDBUCH.md#sicherung-und-wiederherstellung).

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

![Tabelle der Hosts mit Gruppen, freigegebenen Zielen, TLS-Prüfung und Blockierungen](images/de/hosts.webp)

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

![Tabelle der Gruppen mit Mitgliedern, Freigabelisten und Ausnahmen](images/de/groups.webp)

Ein Klick öffnet die Detailseite des Hosts bzw. der Gruppe.

![Host-Seite mit Profil, Herkunft der Freigaben und Ergebnis der Zugriffsprüfung](images/de/host.webp)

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
  Regeln für Namen gelten nur für Anfragen mit diesem Namen: Ein Ziel, das als IP-Adresse
  angesprochen wird, löst Squid nicht rückwärts auf.
- **Ausnahmen**: die Regeln am Host und an seinen Gruppen mit Herkunft und Gültigkeit.
  Eigene Regeln können hier widerrufen werden; „Ziel freigeben“ blendet das Formular ein.
- **Aus Freigabelisten**: eine Zeile je Liste mit der Gruppe, über die sie gilt, und der
  Zahl ihrer Ziele. Ausgeklappt zeigt sie die Ziele mit Art und Notiz.

„Namen neu auflösen“ (nur Administratoren) fragt den eingestellten DNS-Server
(`dns.resolver`, Einstellungen › Freigaben › Erweitert) sofort erneut nach dem PTR-Namen der
IP-Adresse und speichert die Antwort wie die Hintergrundauflösung mit derselben
Gültigkeit. Die Meldung gibt an, ob ein Name gefunden wurde, ob keiner existiert oder ob
die Abfrage fehlgeschlagen ist (Einzelheiten dann im Systemlog). Ohne Alias zeigt die
Seite danach den neuen Namen als Überschrift.

**Gruppen-Seite.** Gleicher Aufbau: links Name und Beschreibung (ändern), Verweis auf die
Regeln der Gruppe, Mitglieder (mit eigener TLS-Einstellung, sofern gesetzt), zugewiesene
Freigabelisten, TLS-Prüfung als Umschalter „prüfen / durchleiten“ und Löschen. Rechts der
Satz, wie viele Ziele die Hosts der Gruppe erreichen dürfen, mit Herkunftsbalken, darunter
Zugriffsprüfung, Ausnahmen der Gruppe und ihre Freigabelisten, eingeklappt.

![Gruppen-Seite mit Mitgliedern und Freigabelisten](images/de/group.webp)

**Entzug und laufende Verbindungen.** Eine entzogene Freigabe gilt sofort für jede neue
Anfrage. Ein bereits laufender Download und ein bestehender HTTPS-Tunnel ohne TLS-Prüfung laufen
bis zu ihrem Ende weiter; mit TLS-Prüfung wird jede weitere Anfrage in der Verbindung geprüft.
Müssen laufende Verbindungen sofort enden, Squid neu starten: unter gateOS auf der Seite
Einstellungen › Status und Dienste, sonst mit `rcctl restart squid`. Das trennt nach wenigen
Sekunden alle Hosts, nicht nur den betroffenen.

### Netze freigeben

Unter *Hosts › Netze* gibt ein Administrator ein ganzes Netz (IPv4 /16 bis /31, IPv6 /48 bis /127) frei, auf Wunsch befristet. Das Netz
wird Mitglied einer oder mehrerer Gruppen; die Freigabelisten und Regeln der Gruppe gelten dann für jede
Adresse darin. Eigene Regeln am Netz gibt es nicht.

- **Freigaben addieren sich:** Gehört eine Adresse zu mehreren Netzen und Gruppen, gilt alles, was eine davon erlaubt.
- **Ausnahmen:** Einzelne Adressen lassen sich aus einem Netz ausnehmen. Ein anderes Netz, das die Adresse enthält, gilt
  weiter für sie.
- **Nachvollziehbarkeit:** Die Seite des Netzes zeigt, wer es freigegeben hat und welche Adressen in den letzten 24
  Stunden aktiv waren. Freigabe, Änderung und Ende stehen im Audit-Log.
- **Paketfilter:** Die Freigabe öffnet ihn nicht. Lässt gateOS das Netz nicht vollständig zu, weist die Seite darauf hin.

### Freigabelisten

![Tabelle der Freigabelisten mit Verwendung und TLS-Modus](images/de/presets.webp)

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

![Seite einer Freigabeliste mit Einträgen, Verwendung und TLS-Modus](images/de/preset.webp)

### Statistik

![Statistik mit Kennzahlen, Verlauf und Zusammensetzung](images/de/stats.webp)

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

Eine blockierte HTTPS-Anfrage erzeugt bei TLS-Prüfung zwei Zeilen: `TCP_DENIED/200 CONNECT`
und `NONE_NONE/403` für die ausgelieferte Fehlerseite. Beide stehen im Live-Log, gezählt wird
nur die erste.

Die Ergebniscodes von Squid sind kurz erklärt: im Live-Log und auf der Freigabeseite beim
Zeigen oder Klicken auf den gepunktet unterstrichenen Code, in der Statistik hinter dem
Informationssymbol. Codes ohne Unterstreichung haben keine Erklärung; siehe
<https://wiki.squid-cache.org/SquidFaq/SquidLogs>.

### Systemdokumentation (PDF)

patchGate dokumentiert sich selbst: Statt ein Betriebshandbuch von Hand nachzuführen, erzeugen Sie
es aus dem tatsächlichen Zustand.

![Seite „Dokumentation“ mit Angaben des Betreibers und bereits erstellten Dokumenten](images/de/documentation.webp)

*Einstellungen › Dokumentation* (Gruppe Betrieb) erstellt ein einzelnes PDF, das das gesamte System zum Zeitpunkt
der Erstellung beschreibt. Die Funktion steht allen Rollen außer Freigabe und Betrachter zur Verfügung. Das
Dokument enthält sicherheitsrelevante Angaben zur Konfiguration. Es ist entsprechend zu
schützen.

| Deckblatt | Zuordnung zum IT-Grundschutz |
|---|---|
| ![Deckblatt des PDF mit System, Dokumentkennung und Angaben des Betreibers](images/de/pdf-cover.webp) | ![Seite des PDF mit Anforderungen, Beitrag des Systems und Aufgaben des Betreibers](images/de/pdf-grundschutz.webp) |

- **Deckblatt:** System, Softwareversion, Zeitpunkt, Benutzer, Dokumentkennung, Angaben des
  Betreibers und Vollständigkeit. Angaben, die nicht erhoben werden konnten, sind dort einzeln
  genannt.
- **Kapitel:** Systemübersicht, Netz, Zugriffsschutz, Benutzer und Berechtigungen, Dienste und
  Kryptografie, Produktfunktion, Protokollierung, Datensicherung, Patch- und
  Änderungsmanagement mit Auszug aus dem Audit-Log, Härtung.
- **Produktfunktion:** Proxy, übergeordneter Proxy, TLS-Prüfung und die geltenden Freigaben:
  verwendete Freigabelisten, erreichbare Ziele je Host mit Quelle, Port-Tabelle und Ausnahmen.
  Abgelaufene Regeln, ignorierte Ziele und Protokolldaten sind nicht enthalten.
- **Zuordnung zum IT-Grundschutz:** Beitrag des Systems und verbleibende Aufgaben des Betreibers
  je Anforderung (IT-Grundschutz-Kompendium, Edition 2023). Die Angaben sind ohne Gewähr und auf
  die individuellen Anforderungen der Institution zu prüfen.
- **Anhang:** Konfigurationsdateien im Wortlaut mit Eigentümer, Rechten und SHA-256-Prüfsumme.
  Kennwörter und andere Geheimnisse sind durch `********` ersetzt; für diese Dateien entfällt
  die Prüfsumme.

Organisatorische Angaben (Betreiber, verantwortliche Stelle, Standort, Einstufungsvermerk,
Schutzbedarf) werden auf derselben Seite *Dokumentation* gepflegt. Der
Einstufungsvermerk erscheint in der Fußzeile jeder Seite.

Ohne gateOS entfallen die Angaben zum Betriebssystem; das Deckblatt weist darauf hin.

patchGate speichert die Dokumente nicht. Jede Erstellung wird im Audit-Log als
`documentation.create` mit Dokumentkennung und SHA-256-Prüfsumme erfasst und auf der Seite
aufgeführt; ein abgelegtes Dokument lässt sich damit auf Unverändertheit prüfen
(`sha256 system-documentation-*.pdf`).

### Hochverfügbarkeit

![Seite „Hochverfügbarkeit“ mit Rolle, Partner, gemeinsamen Adressen und Befehlen](images/de/pair.webp)

Zwei Knoten können ein Paar bilden (gateOS, eingerichtet mit `gatectl`, siehe
[Cluster aus zwei Knoten](https://github.com/fromix-de/gateos/blob/main/docs/HANDBUCH.md#cluster-aus-zwei-knoten)). Beide halten dieselben Regeln, Benutzer und
Einstellungen; der Master bedient die gemeinsamen Adressen, das Backup
übernimmt sie bei einem Ausfall.

- **Backup:** Regeln, Hosts, Gruppen, Benutzer und gemeinsame Einstellungen
  lassen sich dort nicht ändern, der Server weist solche Formulare ab. Ein Hinweis auf
  jeder Seite führt zum Master. Änderbar bleiben Einstellungen, die nur diesen Knoten
  betreffen, etwa Weboberfläche, eigene Netzadressen, Sicherung, Aktualisierung und Neustart.
- **Hinweise:** Nicht erreichbarer Partner, möglicherweise veralteter Stand, Konflikt, zwei
  Master und nicht übertragene Einstellungen stehen auf jeder Seite, als Aufgabe auf
  der Übersicht und im Audit-Log. Nach der Übernahme kann es bis zu einer Minute dauern, bis
  die Oberfläche die neue Rolle zeigt.
- **E-Mail:** Ereignis „Hochverfügbarkeit“ unter Einstellungen › E-Mail. Übernahme und
  schwere Störungen werden sofort gemeldet, je Zustand einmal und mit Entwarnung. Die tägliche
  Zusammenfassung des Backups enthält nur dessen Systemereignisse.
- **Seite „Hochverfügbarkeit“** (Einstellungen › Betrieb): Rolle, Partner, bevorzugter Master, gemeinsame Adressen,
  letzter Kontakt und Abgleich sowie die Befehle. Geändert wird das Paar nur mit `gatectl`.

### Audit-Log

![Audit-Log mit Zeit, Benutzer, Adresse, Aktion und Details](images/de/audit.webp)

Das Audit-Log enthält alle Änderungen über die Weboberfläche und die Vorgänge des Systems. Es
lässt sich nach Zeitraum und Benutzer filtern; die Auswahl kann als PDF exportiert werden
(höchstens 10.000 Einträge). Der Export selbst wird als `audit.export` mit Filter und
SHA-256-Prüfsumme der Datei erfasst.

Einträge bleiben standardmäßig 730 Tage erhalten (*Einstellungen › Aufbewahrung*, mindestens 90,
0 = unbegrenzt). Die Bereinigung läuft täglich und wird als `audit.prune` vermerkt, eine
Änderung der Frist als `audit.retention`. Der jüngste Eintrag zu einer Änderung der Freigaben
bleibt immer erhalten, weil der PDF-Bericht dessen Datum nennt.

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

![Port-Tabelle mit erlaubten Ports und der Bedeutung der Protokolle](images/de/ports.webp)

Die Seite Einstellungen › Ports & Protokolle legt fest, welche Ziel-Ports erlaubt sind und welches
Protokoll dort erwartet wird. Alle übrigen Anfragen blockiert patchGate und protokolliert
sie im Live-Log. „Bearbeiten“ ändert Protokoll und Hinweis eines Ports in seiner Zeile,
„Port hinzufügen“ ergänzt einen neuen. Änderungen gehen in
den Entwurf und wirken nach „Prüfen und aktivieren“.

| Protokoll | Bedeutung |
|---|---|
| `http` | Unverschlüsseltes HTTP über den Proxy; Squid sieht die vollständige URL |
| `https` | CONNECT-Tunnel mit TLS; wird durchgeleitet oder, sofern eingeschaltet, aufgebrochen |
| `ftp` | `ftp://`-URLs, die Clients beim Proxy anfragen; Squid ruft die Datei per FTP ab |
| `tunnel` | CONNECT-Tunnel, der ungeprüft durchgeleitet wird (z. B. FTPS auf Port 990, SSH); jedes Protokoll ist möglich, prüfbar sind nur Ziel und Port |

Die Startwerte stammen beim ersten Start aus `ports.seed` in `config.yaml` (80 http,
443 https, 21 ftp). Danach wird die Tabelle ausschließlich in der Oberfläche gepflegt.

Einzelne Regeln für Domains und Wildcards können zusätzlich einen eigenen Port mit
Protokoll festlegen, z. B. `ftps.example.org` Port 990 `tunnel`. Eine solche Regel gilt
nur für diesen Port und unabhängig von der Port-Tabelle.

**Paketfilter:** Unter gateOS darf Squid ausgehend nur die Ports verwenden, die sich aus
Port-Tabelle, Einzelregeln und übergeordnetem Proxy ergeben. patchGate gleicht den Paketfilter
bei jeder Änderung ab. Führt der einzige Weg über den übergeordneten Proxy, ist nur dessen Port
offen, und nur zu dessen Adresse, wenn er als IP-Adresse eingetragen ist. Bei einem DNS-Namen
oder zusätzlichen direkten Zielen bleiben alle Adressen zugelassen. Dasselbe gilt für Zeitserver
und Protokollziel: Eine IP-Adresse grenzt den Paketfilter ein, ein DNS-Name nicht. Die
zugelassenen Ziele zeigt „Zugriffslisten (ACL)“ in den Einstellungen. Solange FTP zugelassen
ist, sind für die Datenverbindungen auch die Ports ab 1024 offen. Schlägt der Abgleich fehl,
erscheint ein Hinweis auf der Seite „Ports & Protokolle“.

**Tunnel und SSH:** Squid leitet `tunnel`-Verbindungen durch, bevor es Daten des Clients
liest. Damit passieren auch Protokolle ohne TLS, etwa SSH. Squid prüft nur Quelle, Ziel und
Port. Ein Tunnel-Port in der Port-Tabelle gilt für alle Hosts und alle freigegebenen Domains
und Wildcards; die Seite „Ports & Protokolle“ weist darauf hin. SSH daher als Einzelregel
freigeben: Host bzw. Gruppe, exaktes Ziel (Hostname oder IP-Adresse), Port 22, Protokoll
`tunnel`. Für Wildcards mit `tunnel` erscheint beim Anlegen ein Hinweis.

Wird im Live-Log ein CONNECT auf einen Port außerhalb der Port-Tabelle freigegeben, ist eine
Regel für Gruppe bzw. Host mit diesem Port vorausgewählt, Protokoll `tunnel` (wählbar:
`https`). Freigabelisten gelten nur für die Ports der Port-Tabelle.

Über SSH kann ein Client weitere Verbindungen weiterleiten (`ssh -D`, `-L`, `-R`); auf dem
Zielserver sollte dies für das verwendete Konto gesperrt sein (`AllowTcpForwarding no`).

### TLS-Prüfung (SSL-Bump)

![Seite „TLS-Prüfung“ mit Einrichtungsschritten, Proxy-Adresse, CA und Ausnahmen](images/de/tls.webp)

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

URL- und Präfix-Regeln gelten nicht für Adressen mit den Pfadteilen `.` und `..`, auch nicht in
kodierter Form (`%2e`) oder in der Abfrage: Der Zielserver könnte sie in einen anderen Pfad
auflösen. Anfragen mit ungültigen Hostnamen weist Squid ab.

Squid entscheidet je Verbindung in folgender Reihenfolge:

1. Regeln mit eigenem Port und Protokoll `tunnel` sowie Tunnel-Ports: immer durchleiten,
   ohne Daten des Clients zu lesen.
2. Ziele mit HTTPS-URL- oder Präfix-Regeln: immer aufbrechen. Nur so kann die URL geprüft
   werden. Der CONNECT zu diesen Hosts ist nur aus diesem Grund erlaubt und wird nur am
   ssl-bump-Port (`tls_inspection.port_name`) angenommen. Ist die TLS-Prüfung nicht
   wirksam, erzeugt patchGate diesen Port nicht, und die Hosts sind gesperrt statt offen.
3. Die globalen Ausnahmen „Nie aufbrechen“ und Freigabelisten mit „nie prüfen“:
   durchleiten.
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
3. Die Proxy-Adresse enthält eine IP-Adresse (z. B. `192.0.2.10:3128`, mit IPv6
   `192.0.2.10:3128 [2001:db8::10]:3128`). Bei Angabe nur
   eines Ports lauscht Squid auf OpenBSD getrennt auf `[::]` und `0.0.0.0` und verlangt am
   kopierten IPv4-Port ein Client-Zertifikat (Fehler in Squid 7; Clients melden
   `certificate required`, access.log `ERR_SECURE_ACCEPT_FAIL`).

Fehlt eine Bedingung, schreibt patchGate einen einfachen `http_port` und keine
`ssl_bump`-Regeln; alle TLS-Verbindungen werden durchgeleitet. Einstellungen ›
TLS-Prüfung zeigt dazu den Zustand und die Schritte (Zertifikat, Verteilung,
Proxy-Adresse, Einschalten); offene Schritte sind gekennzeichnet. Ist die Prüfung wirksam
und steht kein Hinweis an, etwa auf einen nahen Ablauf der CA, sind die Schritte
eingeklappt. Darunter folgen Proxy-Adresse und Schalter sowie die Zertifikate der Modi;
„Einrichten“ oder „Verwalten“ öffnet die Zeile eines Modus, gewechselt wird darin mit
„Diese CA verwenden“. Am Ende stehen unter „Nie aufbrechen“ die Ausnahmen. Ohne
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
3. Das CA-Zertifikat an die Clients verteilen (Download im selben Reiter).
4. Im selben Reiter die Proxy-Adresse mit IP-Adresse eintragen und die TLS-Prüfung
   einschalten.
5. Das Aufbrechen je Gruppe oder Host einschalten und im selben Reiter
   unter „Nie aufbrechen“ Ausnahmen pflegen, z. B. für Banking oder Anwendungen mit Certificate Pinning.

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

**Verteilung:** Alle angemeldeten Benutzer können das öffentliche CA-Zertifikat
herunterladen, Betrachter bei wirksamer TLS-Prüfung über den Verweis auf der Seite eines Hosts: `/tls/ca.crt` (DER, nur das erste
Zertifikat der Datei) und `/tls/ca.pem` (PEM, mit allen Kettenzertifikaten). Mit
`?mode=manual|csr|local_ca` wird das Zertifikat eines bestimmten Modus abgerufen. Der
private Schlüssel wird nie ausgeliefert.

Die Übersicht weist darauf hin, wenn der Schalter eingeschaltet ist und das Zertifikat
fehlt, in weniger als `anomalies.certificate.warn_days` Tagen abläuft oder die
Proxy-Adresse keine IP-Adresse enthält.

**Einschränkungen beim Aufbrechen:** Anwendungen mit Certificate Pinning,
Client-Zertifikate (mTLS) und Clients mit eigenem Trust-Store ohne die Root-CA des Proxys,
z. B. Java, Python `certifi` oder Docker. Für solche Ziele sind Ausnahmen vorgesehen.

## Fehlerseiten des Proxys

![Einstellungen der Fehlerseiten mit Organisation und Kontakt](images/de/error-page.webp)

Führt Squid eine Anfrage nicht aus, antwortet es dem Client mit einer Fehlerseite. patchGate
ersetzt dafür alle Vorlagen von Squid durch eigene. Sie nennen Ursache, Ziel, Methode, Client,
Proxy (bei zwei Knoten den antwortenden), Zeit und Fehlercode (`ERR_…`), auch lesbar in der
Ausgabe von `curl`. Unter Einstellungen › Fehlerseiten des Proxys lassen sich ergänzen:

| Feld | Bedeutung |
|---|---|
| Organisation, Kontakt | Betreiber und Ansprechstelle, je eine Zeile bis 200 Zeichen; leere Zeilen entfallen |
| Hinweis | Freier Text bis 1000 Zeichen, z. B. wie eine Freigabe beantragt wird |
| Sprache | Deutsch oder Englisch, unabhängig vom Client |

Die Angaben sieht jeder, der den Proxy erreicht. Die Dateien `ERR_*` liegen neben den
Wertelisten in `/etc/squid/whitelists` und werden bei jeder Änderung neu geschrieben. Squid sucht
dort auch `error-details.txt` und vermerkt in `cache.log` beim Laden, dass sie fehlt; es verwendet
dann seine mitgelieferte Datei.

**Grenze bei HTTPS:** Ohne TLS-Prüfung lehnt Squid bereits den Verbindungsaufbau (`CONNECT`)
ab. Es sendet die Seite mit, die meisten Programme zeigen aber nur den Status 403 an
(`curl -v` zeigt zusätzlich die Kopfzeile `X-Squid-Error` mit dem Fehlercode).

## Übergeordneter Proxy

![Einstellungen des übergeordneten Proxys](images/de/parent.webp)

Unter Einstellungen › Übergeordneter Proxy leitet patchGate alle Anfragen an einen weiteren
Proxy weiter, etwa an den zentralen Internetzugang der Behörde. Squid erhält dazu
`cache_peer <Adresse> parent <Port> …` und `never_direct allow all`. Ohne Adresse verbindet
sich patchGate direkt mit den Zielen. Die Änderung läuft wie alle Einstellungen über Entwurf
und Aktivierung.

| Feld | Bedeutung |
|---|---|
| Adresse, Port | Hostname oder IP-Adresse des übergeordneten Proxys; ohne Port 3128 |
| Benutzername, Kennwort | Nur bei Anmeldung mit Benutzer und Kennwort (Basic); Kerberos wird nicht unterstützt. Ein leeres Kennwortfeld behält das gespeicherte, ohne Benutzername entfällt die Anmeldung |
| Ohne Weiterleitung | Domänen (mit Subdomänen), IP-Adressen und -Netze, die Squid direkt erreicht, z. B. ein interner WSUS-Server |

Ist der übergeordnete Proxy nicht erreichbar, schlagen die Anfragen fehl; patchGate weicht
nicht auf direkte Verbindungen aus. Meldet Squid in den letzten 15 Minuten Anfragen, die es
nicht weiterleiten konnte (`ERR_CANNOT_FORWARD`, `ERR_CONNECT_FAIL`), und ist seither keine
Anfrage erfolgreich gewesen, zeigt die Kachel „Übergeordneter Proxy“ in der Systemübersicht
„Weiterleitung gestört“.

Squid verlangt das Kennwort im Klartext in seiner Konfiguration. patchGate schreibt die
Squid-Dateien daher mit den Rechten 0640 (lesbar für root, patchGate und die Gruppe `_squid`).
Das Kennwort steht außerdem in der Einstellungsdatei, bis zur Aktivierung im Entwurf und in der
verschlüsselten Gesamtsicherung. Die Oberfläche zeigt es nicht an, die Dateiansicht schwärzt es.

Bei der Installation fragt `install.sh` den übergeordneten Proxy ab (`PARENT_PROXY`, Form
`[Benutzer:Kennwort@]Adresse[:Port]`) und schreibt ihn als Anfangswert nach `squid.parent`
in `config.yaml`. Der gateOS-Installer bietet dafür ein eigenes Feld an, vorbelegt mit dem
HTTP-Proxy des Systems; beide Werte bleiben danach getrennt änderbar.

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
- **Gleichzeitige Verbindungen:** Jede durchgeleitete Verbindung belegt in Squid zwei offene
  Dateien. Die Voreinstellung des OpenBSD-Pakets (4096) endet bei rund 2.000 Verbindungen,
  `install.sh` setzt 16384. Im Labor (2 vCPU, 2 GB) hielt Squid damit rund 4.500 Verbindungen
  und belegte etwa 245 MB. Neue Verbindungen oberhalb der Grenze warten; im `cache.log` steht
  dann `running out of filedescriptors`.
- **Festplatte:** Die Datenbank wächst mit der Zahl der Anfragen. Gemessen wurden rund
  0,3 KB je Anfrage einschließlich der Statistik, das access.log von Squid umfasst rund
  110 Byte je Anfrage. Das Live-Log wird standardmäßig 30 Tage aufbewahrt
  (`logs.retention_days`), die stündlichen Statistiken 365 Tage, das Audit-Log 730 Tage. Hinzu kommen die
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

## Installation auf OpenBSD

Die fertige Appliance braucht diesen Abschnitt nicht, siehe [Schnelleinstieg](#1-appliance-installieren).
Diese Anleitung gilt für ein eigenes physisches oder virtuelles System. Bau aus dem Quelltext: [Build](#build). Die Onlineinstallation benötigt Internetzugang.

Unterstützt wird OpenBSD 8.0 auf amd64. Auf anderen Versionen bricht das Skript mit einem
Hinweis ab; `doas env FORCE=yes ksh install.sh` installiert dennoch.

**Ohne gateOS.** Auf einem bestehenden OpenBSD-System verwaltet patchGate nur sich selbst.
Die Systemseiten (Netzwerk, Dienste, Wartung, Zugriffslisten, Systemkonten) gehören zum Modul
`system`, das nur das gateOS-Profil einschaltet (`PATCHGATE_SYSTEM=yes`, setzt
`/usr/local/sbin/gatectl` voraus). Ohne das Modul entfallen diese Menüeinträge und Kacheln, die
Benutzerverwaltung bietet keine Systemkonten an, und die Inbetriebnahme fragt die
Proxy-Zugriffsliste nicht ab. Es entsteht keine doas-Regel für Systemänderungen. Netz, Zeit,
Protokollierung, SSH-Zugang und Paketfilter bleiben Sache der Systemverwaltung. Squid lässt
ohnehin nur freigegebene Ziele zu; welche Netze den Proxy-Port überhaupt erreichen, legt dort
`pf.conf` fest. Schränkt `pf.conf` dort auch ausgehenden Verkehr ein, sind geänderte Ports
von Hand nachzuziehen.

Das Skript läuft als root, da es Pakete installiert, einen Benutzer anlegt und nach `/etc`
schreibt. Es ruft selbst kein `doas` auf; es wird mit `doas` oder als root gestartet.

### Online

Empfohlen: herunterladen, prüfen, anschließend ausführen.

```sh
base=https://github.com/fromix-de/patchgate/releases/latest/download
ftp -o install.sh $base/install.sh
ftp -o SHA256.sig $base/SHA256.sig
signify -C -p /etc/signify/fromix-patchgate-1.pub -x SHA256.sig install.sh
less install.sh
doas ksh install.sh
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

![Aktualisierungen mit verfügbaren Systemkorrekturen und Paketen](images/de/updates.webp)

Unter gateOS: **Einstellungen › Aktualisierungen**. Release hochladen (Archiv und `SHA256.sig`)
oder bei eingeschaltetem Online-Abruf „Nach Aktualisierungen suchen“ und „Herunterladen und
prüfen“. Die Seite zeigt nach der
Signaturprüfung die Release Notes und installiert nach Eingabe des Kennworts. Startet patchGate
mit der neuen Version nicht, wird die vorige automatisch wiederhergestellt; nach einem
erfolgreichen Update ist sie unter „Vorige Version wiederherstellen“ abrufbar. Ältere
Versionen werden abgewiesen. Auf derselben Seite werden Systemkorrekturen und Pakete von
OpenBSD installiert, ebenso Releases von gateOS. Dabei zuerst patchGate aktualisieren, dann
gateOS.

Unter „Bezugsquellen“ stehen der OpenBSD-Spiegel, ein HTTP-Proxy für Aktualisierungen und der
Abstand der automatischen Suche (stündlich, täglich, wöchentlich, monatlich oder nur auf
Anforderung). Funde erscheinen auf der Übersicht und in der täglichen Benachrichtigung;
heruntergeladen und installiert wird nur auf Anforderung. „Verbindung prüfen“ testet beide
Quellen. Bricht der eingetragene Proxy TLS auf, schlägt der Abruf der Produktreleases fehl, weil
gateOS nur öffentlichen Zertifizierungsstellen vertraut; dann das Release hochladen.

Ohne gateOS gilt der [Onlineablauf](#online).

Das Skript erkennt die vorhandene Installation, stoppt den Dienst, sichert den bisherigen
Stand nach `/var/backups/patchgate` und startet patchGate mit der neuen Version.
`config.yaml`, `settings.yaml`, die Datenbank und das Administratorkonto bleiben erhalten;
Fragen wie bei einer Neuinstallation stellt es nicht. Die installierte Version steht unten
in der Seitenleiste der Weboberfläche.

patchGate schreibt auch die Einstellungen zum Datenschutz und das Zugriffslog selbst, siehe
[Zugriffslog und interne Adressen](#zugriffslog-und-interne-adressen). Das Skript kommentiert
vorhandene Zeilen dafür in der `squid.conf` aus; Handarbeit ist nicht nötig.

### Ablauf des Skripts

- Es prüft System, Architektur (amd64) und OpenBSD-Version.
- Ohne Release-Paket im selben Verzeichnis lädt es `patchgate-openbsd-amd64.tar.gz` aus dem
  GitHub-Release, prüft dessen signify-Signatur (`SHA256.sig`) mit
  `/etc/signify/fromix-patchgate-1.pub` und führt das enthaltene `install.sh` aus. Ohne den
  Schlüssel oder bei ungültiger Signatur bricht es ab. Den Schlüssel einmalig installieren und
  seinen Fingerabdruck über einen zweiten Kanal mit FROMIX abgleichen. Ein manuell übertragenes
  Archiv vor dem Entpacken ebenso prüfen:
  `signify -C -p /etc/signify/fromix-patchgate-1.pub -x SHA256.sig patchgate-openbsd-amd64.tar.gz`.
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
  - das Administratorkonto mit Kennwort (zweimal einzugeben, standardmäßig mindestens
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
- Es kommentiert in einer vorhandenen `squid.conf` die Direktiven aus, die patchGate selbst
  erzeugt (Sicherung `squid.conf.bak`): `http_port`, `https_port`, `sslcrtd_*`,
  `tls_outgoing_options`, `forwarded_for`, `via`, `logfile_rotate`, `logformat patchgate` und `access_log` für die
  von patchGate gelesene Datei. Andere `access_log`-Zeilen bleiben bestehen. Enthält die Datei die
  Zeile `include /etc/squid/conf.d/*.conf` noch nicht, ist sie gemäß `squid.conf.example` zu
  ergänzen.
- Es ergänzt `/etc/newsyslog.conf` um die tägliche Rotation von `access.log` und `cache.log`
  (sieben Archive).
- Es erhöht die Zahl der offenen Dateien für Squid auf 16384 (`/etc/login.conf.d/squid`) und für
  das System auf 32768 (`kern.maxfiles` in `/etc/sysctl.conf`), siehe
  [Systemanforderungen](#systemanforderungen). Selbst angepasste Werte bleiben bestehen. Läuft
  Squid bereits, startet das Skript ihn dafür einmal neu.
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
Kennwort wird bewusst nicht aus einer Variablen gelesen. Alternativ nennt
`ADMIN_PASSWORD_FILE` eine Datei, deren erste Zeile das Kennwort enthält; dann legt
`install.sh` das Konto `ADMIN_USER` an. `ADMIN_PASSWORD_HASH_FILE` nennt statt dessen eine
Datei mit dem bcrypt-Hash des Kennworts (Aufwandsfaktor mindestens `auth.bcrypt_cost`); das
Kennwort selbst liegt dann nirgends im Klartext vor. Auf der Kommandozeile entspricht dem
`-create-user NAME -password-hash`, mit dem Hash auf der Standardeingabe.

`CHROOT=yes` installiert in ein System, das nicht läuft, etwa aus einem
Installationsimage heraus: ohne Rückfragen, ohne Abgleich von Adressen und Ports mit dem laufenden System. Die
Dienste werden aktiviert und starten beim nächsten Systemstart.

### Zugriffslog und interne Adressen

patchGate schreibt bei jeder Installation folgende Zeilen in seine Include-Datei
`/etc/squid/conf.d/patchgate.conf`:

```
forwarded_for delete
via off
logformat patchgate %ts.%03tu %6tr %>a %Ss/%03>Hs %rm %ru %mt %ssl::bump_mode %err_code %>p %<a %<p
access_log daemon:/var/squid/logs/access.log logformat=patchgate
logfile_rotate 0
```

- **`forwarded_for delete` und `via off`:** Ohne diese Zeilen teilt Squid den Zielen die interne
  IP-Adresse des anfragenden Hosts (`X-Forwarded-For`) und den Namen des Proxys (`Via`) mit, und
  zwar bei unverschlüsseltem HTTP und in aufgebrochenen TLS-Verbindungen.
- **`logformat`:** Die letzten drei Felder sind der Quellport sowie IP-Adresse und Port des Ziels.
  Mit dem Quellport lässt sich ein Eintrag der Verbindung im Firewall-Log zuordnen, die
  IP-Adresse belegt den tatsächlich erreichten Server. patchGate zeigt diese Felder nicht an, sie
  stehen nur in der Datei.
- **`access_log`:** Der Pfad entspricht `squid.access_log` in `config.yaml`.
- **`logfile_rotate 0`:** Squid legt keine eigenen Archive an. Die Rotation übernimmt
  `newsyslog(8)`: täglich um Mitternacht für `access.log` und `cache.log`, komprimiert, sieben
  Archive. `install.sh` trägt die Regeln in `/etc/newsyslog.conf` ein und lässt vorhandene Regeln
  für diese Dateien unverändert; eine andere Aufbewahrung wird dort festgelegt. Ist patchGate
  während der Rotation gestoppt, werden die bis dahin nicht eingelesenen Zeilen nicht mehr
  übernommen; sie stehen im Archiv.

Ein `-` in den letzten beiden Feldern bedeutet, dass Squid keine Verbindung zum Ziel hergestellt
hat, etwa bei blockierten Anfragen. Auch bei erlaubten HTTPS-Verbindungen protokolliert Squid
zunächst den TLS-Schritt ohne Ziel-IP und danach die eigentliche Verbindung mit Ziel-IP; beide
Zeilen tragen denselben Quellport.

Die Direktiven gehören nicht zusätzlich in die `squid.conf`: Eine zweite `access_log`-Zeile für
dieselbe Datei schreibt jeden Eintrag doppelt, und eine spätere Angabe von `forwarded_for` oder
`via` setzt die Werte von patchGate außer Kraft.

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
Gültigkeit, SHA-256) und bietet drei Wege, es zu ersetzen. Das neue Zertifikat gilt jeweils
sofort und ohne Neustart. Deckt das Zertifikat den aktuellen Hostnamen nicht ab, weist die
Seite darauf hin.

- **Neu ausstellen** (nur selbstsigniert), etwa nach einem neuen Hostnamen oder vor dem
  Ablauf: erzeugt Schlüssel und Zertifikat neu, mit dem aktuellen Hostnamen und den aktuellen
  Adressen. Browser zeigen danach wieder eine Warnung; den neuen Fingerabdruck vor dem
  Akzeptieren an der Konsole vergleichen. Ein geänderter Hostname erneuert das Zertifikat
  bewusst nicht von selbst. Das bisherige Paar bleibt als `.bak` erhalten.
- **Manuell:** das Zertifikat als PEM unter `webui.crt` ablegen (Serverzertifikat zuerst,
  danach die Zwischenzertifikate), den Schlüssel als PEM ohne Passphrase unter
  `webui.key`; beide gehören `_patchgate`, der Schlüssel hat den Modus 0400. Anschließend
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

Weitere Benutzer werden in der Oberfläche angelegt, die Rollen lauten `admin`, `system`,
`rules`, `approval`, `audit` und `viewer`, mehrere mit Komma getrennt. Über die Kommandozeile:

```sh
su -s /usr/local/bin/patchgate _patchgate -config /etc/patchgate/config.yaml -create-user alice -role viewer
patchgate -config /etc/patchgate/config.yaml -hash-password
patchgate -config /etc/patchgate/config.yaml -check-config
```

### Überwachung mit SNMP

![SNMP-Einstellungen mit abfragenden Systemen, Benutzer und Verfahren](images/de/snmp.webp)

Unter gateOS schaltet *Einstellungen › Überwachung (SNMP)* den Dienst `snmpd` von OpenBSD
ein; ab Werk ist er aus. Überwachungssysteme lesen damit Last, Speicher, Datenträger,
Netzwerkkarten, Firewall-Zähler und die Clusterrolle, ändern können sie nichts.

1. *Abfragende Systeme* eintragen. Nur sie lässt die Firewall zu.
2. *SNMPv3-Benutzer* und zwei Kennwörter mit 12 bis 64 Zeichen vergeben. Dieselben Angaben
   im Überwachungssystem eintragen: Anmeldung mit SHA-256, Verschlüsselung mit AES-128.
3. *SNMP aktivieren* einschalten und den Entwurf aktivieren.
4. Bei Bedarf die MIB-Dateien herunterladen und im Überwachungssystem einspielen.

Angaben im Überwachungssystem, zum Beispiel in Checkmk:

| Feld im Überwachungssystem | Wert |
|---|---|
| Security Level | authPriv (mit Authentication und Privacy) |
| Security Name | *SNMPv3-Benutzer* |
| Authentication Protocol | wie *Verfahren für die Anmeldung*, ab Werk SHA-256 |
| Authentication Password | *Kennwort für die Anmeldung* |
| Privacy Protocol | AES-128, auch CFB-AES-128 oder AES genannt |
| Privacy Password | *Kennwort für die Verschlüsselung* |

Meldet das Überwachungssystem einen Fehler beim Entschlüsseln, stimmt das Privacy Protocol
oder das Kennwort für die Verschlüsselung nicht. DES, AES-192 und AES-256 funktionieren
nicht.

Für Systeme ohne SNMPv3 lässt sich unter *Erweitert* SNMPv2c zulassen. Community und Werte
werden dabei unverschlüsselt übertragen. Werte von patchGate selbst, etwa die Zahl blockierter
Anfragen, stehen über SNMP nicht zur Verfügung; Traps werden nicht gesendet.

### Weiterleitung an einen Syslog-Server

patchGate selbst sendet keine Meldungen an entfernte Syslog-Server. Die Weiterleitung
übernimmt der syslogd von OpenBSD. Unter gateOS wird sie unter *Einstellungen ›
Syslog* eingerichtet, sonst manuell (siehe unten).

| Protokoll | Weg zum syslogd | an den Syslog-Server |
|---|---|---|
| Betriebslog von patchGate | rc.d-Skript (`daemon_logger="daemon.info"`, Programmname `patchgate`) | immer |
| Audit-Log | als Zeile `msg=audit` im Betriebslog, mit Aktion, Benutzer, Adresse und Details | immer |
| Zugriffslog von Squid | Schalter *Proxy-Zugriffe mitsenden* (`local4.info`) | nur bei eingeschaltetem Schalter |
| Betriebslog von Squid (`cache.log`) | keiner | nein, bleibt lokal |
| Protokoll des Paketfilters (`pflog`) | keiner, Binärformat | nein, bleibt lokal |

Maßgeblich für die Auswertung in patchGate bleibt das Audit-Log in der Datenbank. Die Kopie
auf dem Syslog-Server belegt die Einträge unabhängig vom System. Einträge über 1.024 Byte
teilt `logger(1)` auf mehrere Meldungen auf.

**1. Zugriffslog von Squid an syslog.** Unter gateOS schaltet *Proxy-Zugriffe mitsenden* die
Übertragung ein. Ohne gateOS setzt `squid.access_log_syslog: true` in `settings.yaml` (bei einer
Neuinstallation in `config.yaml`) und ein Neustart von patchGate dieselbe Einstellung. patchGate
schreibt dann zusätzlich:

```
access_log syslog:local4.info logformat=patchgate
```

Die Datei `access.log` schreibt Squid weiterhin, da patchGate sie auswertet. Steht eine solche
Zeile schon in `squid.conf`, ist sie dort zu entfernen, sonst kommt jede Anfrage doppelt an.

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

Für TLS prüft syslogd das Serverzertifikat gegen `/etc/ssl/cert.pem`. Unter gateOS wird
eine eigene CA unter *Einstellungen › Syslog* hinterlegt (Protokoll TLS). Ohne
gateOS und für ein Client-Zertifikat gelten Startparameter:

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

## Fehlersuche

Der schnellste Weg führt meist über das Live-Log (kommt die Anfrage an?) und die Zugriffsprüfung auf der Seite des Hosts
(welche Regel entscheidet?).

| Beobachtung | Ursache und Abhilfe |
|---|---|
| Der Host erscheint nicht im Live-Log | Die Anfrage erreicht den Proxy nicht. Proxy-Eintrag auf dem Host prüfen, dann unter Zugriffslisten (ACL), ob sein Netz zugelassen ist. |
| Der Client meldet 403 | Das Ziel ist nicht freigegeben. Der Eintrag steht im Live-Log und lässt sich dort freigeben. |
| Updates scheitern trotz Freigabeliste | Oft verweist der Hersteller auf Spiegelserver Dritter. Abhilfe steht unter [Mitgelieferte Freigabelisten](#mitgelieferte-freigabelisten). |
| „kein HTTP“ im Live-Log | In einer aufgebrochenen Verbindung lief ein anderes Protokoll. Für dieses Ziel die TLS-Prüfung ausnehmen. |
| Zertifikatsfehler auf dem Client bei TLS-Prüfung | Der Client vertraut der CA nicht, oder die Anwendung prüft ein festes Zertifikat. CA verteilen oder das Ziel unter „Nie aufbrechen“ eintragen. |
| Eine entzogene Freigabe wirkt noch | Laufende Downloads und Tunnel enden nicht von selbst, siehe [Hosts und Gruppen](#hosts-und-gruppen). |
| „Weiterleitung gestört“ | Der [übergeordnete Proxy](#übergeordneter-proxy) ist nicht erreichbar oder lehnt ab. |
| Keine tägliche E-Mail | Ohne Ereignisse wird keine versandt. Sonst eine Testmail senden (unter *Erweitert*) und den Mailserver prüfen. |
| Freigaben lassen sich nicht ändern | Das System ist das Backup eines Paares. Der Hinweis auf der Seite führt zum Master. |
| Verbindungen warten bei hoher Last | Im `cache.log` nach `running out of filedescriptors` suchen, siehe [Systemanforderungen](#systemanforderungen). |
| Browser meldet ein geändertes Zertifikat | Nach dem Neuausstellen erwartet. Den Fingerabdruck an der Konsole vergleichen. |

Meldungen des Dienstes stehen in `/var/log/daemon` unter dem Namen `patchgate`, Meldungen von Squid in
`/var/squid/logs/cache.log`. Ob die Konfiguration gültig ist, prüfen:

```sh
patchgate -config /etc/patchgate/config.yaml -check-config
squid -k parse
```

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
| `cmd/patchgate` | CLI, Verdrahtung, Lebenszyklus, Rechte des Dienstes |
| `internal/config`, `internal/settings` | Werte von patchGate in `config.yaml` und in den Einstellungen |
| `internal/rule` | Arten von Zielen und ihre Validierung |
| `internal/store` | Tabellen, Abfragen und Migrationen von patchGate |
| `internal/squidconf` | Squid-Dateien erzeugen und prüfen |
| `internal/policy` | Übernahme einer Änderung nur, wenn Squid die Konfiguration akzeptiert |
| `internal/squidlog`, `internal/ingest` | Squid-Log auswerten, speichern, Hosts anlegen |
| `internal/tlscert` | Zertifikate der TLS-Prüfung |
| `internal/anomaly`, `internal/notify` | Indikatoren der Auffälligkeiten und Ereignisse der Benachrichtigungen |
| `internal/presets` | Standard-Freigabelisten (je Liste einmal angelegt), Import und Export als JSON oder YAML |
| `internal/report` | Produktkapitel der Systemdokumentation: geltende Freigaben und Zuordnung zum IT-Grundschutz |
| `internal/check` | Zugriffsprüfung: wertet die gespeicherte Konfiguration für einen Host oder eine Gruppe und ein Ziel so aus wie die erzeugte Squid-Konfiguration |
| `internal/web` | Seiten, Farben und Logo von patchGate |
| `internal/locales` | Texte von patchGate, Deutsch und Englisch |

Die gemeinsame Bibliothek `github.com/fromix-de/libgate` wird als eigenes Go-Modul entwickelt.

| Paket in `libgate` | Aufgabe |
|---|---|
| `webui` | Anmeldung, Sitzungen und Rollen, CSRF-Schutz, Security-Header, Layout, gemeinsame Seiten, Diagramme, SSE |
| `config`, `settings`, `validate` | Gemeinsame Konfiguration und Einstellungen; unbekannte Schlüssel gelten als Fehler |
| `directory`, `totp`, `qr` | Anmeldung über LDAPS, Einmalcodes, QR-Code |
| `store` | SQLite (modernc, WAL), ausschließlich parametrisierte Anweisungen, Migrationen, Benutzer, Audit-Log |
| `atomicfile` | Dateien vollständig oder gar nicht ersetzen, gemeinsam für Produkte und `gatectl` |
| `activate` | Konfiguration schreiben, prüfen, laden; Rollback von Dateien und Datenbank |
| `logtail`, `dnsptr` | Log verfolgen (Rotation, Kürzung); PTR-Abfragen direkt per UDP an den konfigurierten Resolver |
| `backup`, `notify`, `anomaly` | Sicherung, tägliche Benachrichtigung, Reaktionen auf Auffälligkeiten |
| `cert`, `doas`, `rootfile` | Zertifikate und der Aufruf des Zertifikats-Helfers mit root-Rechten |
| `pdf`, `report` | PDF-Ausgabe ohne Abhängigkeiten mit den Standardschriften Helvetica, Helvetica-Bold und Courier; Aufbau der Berichte |
| `i18n` | Sprachkataloge Deutsch und Englisch, erweiterbar per Verzeichnis oder Modul |
| `module` | Modulschnittstelle und Registry |
| `sandbox` | `unveil(2)` und `pledge(2)` auf OpenBSD |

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
- **Umgehung:** Namen werden nicht durch Rückwärtsauflösung geprüft, deren Antwort der Besitzer
  der Adresse frei wählt. URL-Regeln nehmen keine Punkt-Segmente an, und Squid prüft Hostnamen
  (`check_hostnames`). Anfragen mit unbekannter Methode oder überlanger URL stehen im Live-Log
  gekürzt oder als `OTHER`.
- **Web:**
  - HTTPS mit TLS 1.2 oder neuer; unverschlüsseltes HTTP nur auf einer Loopback-Adresse.
  - Anmeldeseite mit Sitzung im Cookie `__Host-session` (`Secure`, `HttpOnly`, `SameSite=Strict`); der Server speichert nur
    den Hash der Kennung. Kennwörter mit bcrypt. Unbekannte Benutzer werden gegen einen Dummy-Hash geprüft, die Zahl
    paralleler Prüfungen ist begrenzt, Fehlversuche werden verzögert, je Konto mit wachsender Wartezeit.
  - Einmalcodes nach RFC 6238 je Konto, jeder nur einmal gültig; Notfallcodes nur als Hash. Das Geheimnis der Einmalcodes liegt
    lesbar in der Datenbank. Die Knoten eines Clusters gleichen gebrauchte Codes nicht ab: Ein Code ist am anderen Knoten kurz ein zweites Mal gültig.
  - CSRF-Token je Sitzung und zusätzlich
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

Das gateOS-Profil aktiviert bei der Erstinstallation das Modul `system` (Systemseiten der
Einstellungen, siehe Betriebshandbuch von gateOS). Die eigenständige Installation lässt es
deaktiviert.

Module werden einkompiliert. Go-Plugins sind auf OpenBSD ohne CGO nicht verfügbar.

1. Ein Paket `modules/<name>` implementiert `module.Module` (`Name`, `Init`) und
   registriert sich in `init()` mit `module.Register("<name>", factory)`.
2. In `cmd/patchgate/modules.go` wird es per Blank-Import eingebunden.
3. Aktiviert wird es in `config.yaml` unter `modules.<name>.enabled: true`. Die
   Einstellungen werden strikt mit `env.DecodeSettings(&cfg)` gelesen.

Optionale Schnittstellen: `Runner` (Hintergrundaufgabe), `RouteProvider` (eigene Seiten unter `/modules/<name>/`, mit Authentifizierung,
CSRF-Schutz und Rollen), `TranslationProvider` und `SandboxPathProvider`.

## Build

Die gemeinsamen Pakete stammen aus [libgate](https://github.com/fromix-de/libgate). Ein Release
legt deren Version in `go.mod` fest. Für die gemeinsame Entwicklung beide Repositories
nebeneinander ablegen und mit einem Go-Workspace (`go.work`) verbinden.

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
git checkout "$tag" &&
go version &&
cp "$(go list -m -f '{{.Dir}}' github.com/fromix-de/libgate)/release/install-lib.sh" deploy/ &&
go vet ./... && go test ./... &&
CGO_ENABLED=0 GOOS=openbsd GOARCH=amd64 govulncheck ./... &&
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${tag#v}" \
  -o deploy/patchgate ./cmd/patchgate &&
doas ksh deploy/install.sh
```

`git describe` ermittelt ein erreichbares annotiertes Tag. Die gewünschte Version vor dem Checkout abgleichen. Ohne `git checkout` wird der aktuelle Stand von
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

Das Skript führt `go vet` und `go test ./...` für patchGate und `libgate` aus und legt in `build\release` ab:

- `patchgate-openbsd-amd64\` mit der Binary für `openbsd/amd64` und den Deploy-Dateien,
- `patchgate-openbsd-amd64.tar.gz` und `patchgate-openbsd-amd64.tar.gz.sha256`, die
  `install.sh` aus dem GitHub-Release herunterlädt,
- `install.sh` als eigenes Release-Asset für den Download-Link,
- `VERSION`, gelesen von der automatischen Suche nach Aktualisierungen,
- `patchgate-openbsd-amd64.cdx.json`, die Stückliste im Format CycloneDX,
- `SHA256`, die Prüfsummenliste für Archiv, `install.sh`, `VERSION` und Stückliste.

Das Archiv enthält `release-notes\<Version>.md` als `RELEASE-NOTES.md`; ohne diese Datei bricht
der Bau ab.

Auf dem getrennten OpenBSD-Signierrechner im Release-Verzeichnis
`ksh sign-release.ksh /pfad/fromix-patchgate-1.sec` ausführen; das Skript liegt in `libgate` unter
`release`, der öffentliche Schlüssel neben dem geheimen. Es vergleicht `SHA256`
mit den Dateien, erzeugt `SHA256.sig` und prüft sie. Der geheime Schlüssel verlässt den
Signierrechner nicht. `SHA256.sig` mit veröffentlichen. Der zugehörige öffentliche Schlüssel
liegt zur Nachvollziehbarkeit in `keys/fromix-patchgate-1.pub`. Er wird nicht in das
Release-Archiv aufgenommen, weil ein Archiv nicht den Schlüssel seiner eigenen Prüfung liefern darf.

### Screenshots dieses Handbuchs

Die Bilder stammen aus einer Instanz mit erfundenen Beispieldaten (`internal/web/demo_test.go`), damit sie keine Angaben
aus echten Netzen enthalten. Nach Änderungen an der Oberfläche nimmt dieser Befehl alle oder einzelne Bilder neu auf;
nötig sind Go, Node.js und Chrome:

```sh
node docs/images/capture.mjs
node docs/images/capture.mjs overview log
```

### Auf anderen Systemen

Beispiel für die Cross-Kompilierung nach den Pflichtprüfungen

```sh
CGO_ENABLED=0 GOOS=openbsd GOARCH=amd64 govulncheck ./... &&
CGO_ENABLED=0 GOOS=openbsd GOARCH=amd64 \
  go build -trimpath -ldflags "-s -w -X main.version=1.0.0" -o patchgate ./cmd/patchgate
```

Die Deploy-Dateien liegen im Verzeichnis `deploy/`.

## Prüfstand

Als Appliance geprüft im Labor mit VirtualBox:

- Installation vom Medium mit BIOS und UEFI, Inbetriebnahme und die Funktionen auf dem frischen System
- Paar aus zwei Knoten: Kopplung, Abgleich, Übernahme bei Ausfall und Rückkehr
- 500 simulierte Hosts und rund 4.500 gleichzeitige Verbindungen
- SNMPv3 mit Checkmk
- TLS-Prüfung mit eigener CA, Ausnahmen und Regeln für HTTPS-Pfade
- Übergeordneter Proxy mit Anmeldung und Zielen ohne Weiterleitung

Nicht geprüft sind der Betrieb auf eigener Hardware und der Abruf eines Releases aus dem Internet.

**Eigenständiges Produkt ohne gateOS.** Die folgenden Punkte sind Einzelnachweise für diese Installationsart; sie werden nicht für jeden Stand wiederholt.

Die automatisierten Tests laufen plattformunabhängig. Die vom Zielsystem abhängigen Punkte
wurden auf OpenBSD 8.0 (amd64) mit dem Paket `squid-7.8p0v0` geprüft.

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
  - Eine Regel mit Protokoll `tunnel` wird in Schritt 1 durchgeleitet (`ssl_bump splice`
    vor `peek`). SSH passiert damit und steht als `TCP_TUNNEL/200` im Log.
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
- Zugriffslog und interne Adressen: patchGate schreibt die Zeilen selbst, die
  Aktualisierung kommentiert vorhandene in der `squid.conf` aus. Squid akzeptiert
  das `logformat` mit Quellport, Ziel-IP und Zielport, patchGate liest es weiterhin ein.
  Unverschlüsselte Anfragen enthalten weder `X-Forwarded-For` noch `Via` des Proxys.

**Noch offen:**

1. Dass Clients der CA vertrauen, sobald das Zertifikat verteilt ist (Windows-
   Zertifikatsspeicher, macOS-Schlüsselbund, Firefox).
2. Dass der Wechsel der Adresse der Weboberfläche unter pledge („inet“) ohne Neustart
   gelingt und ein Wechsel zwischen `8443` und `127.0.0.1:8443` auf demselben Port
   funktioniert.
