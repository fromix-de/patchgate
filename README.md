<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/logo-dark.png">
    <img src="docs/logo.png" alt="patchGate" width="420">
  </picture>
</h1>

<p align="center"><strong>Deutsch</strong> | <a href="README.en.md">English</a></p>

**patchGate versorgt abgeschottete Systeme mit Updates, ohne ihnen das Internet zu öffnen.** Server, Clients und
Netzwerkgeräte erreichen über einen Proxy nur die Quellen, die Sie freigegeben haben. Alles andere ist blockiert, wird
protokolliert und lässt sich mit wenigen Klicks entscheiden.

patchGate wurde bei [FROMIX](https://www.fromix.de) für Behörden, kritische Infrastrukturen und andere Betreiber
getrennter Netze entwickelt. Es läuft als fertige Appliance auf [gateOS](https://github.com/fromix-de/gateos), das auf
OpenBSD basiert, vollständig im eigenen Netz und unter der MIT-Lizenz.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/de/overview-dark.webp">
  <img src="docs/images/de/overview.webp" alt="Übersicht von patchGate: Anfragen des Tages, offene Blockierungen zur Entscheidung und Auffälligkeiten">
</picture>

**[Schnelleinstieg](docs/HANDBUCH.md#schnelleinstieg)** · **[Handbuch](docs/HANDBUCH.md)** ·
**[Unterlagen für Beschaffung und Prüfung](#unterlagen-für-beschaffung-und-prüfung)**

## Das Problem

Systeme in getrennten Netzen sollen nicht ins Internet, brauchen aber Sicherheitsupdates. In der Praxis führt das oft zu
breiten Firewall-Freigaben, zu Adresslisten, die niemand mehr pflegt, oder zu Systemen ohne Updates. patchGate setzt
dazwischen eine Stelle, an der jede Verbindung einem freigegebenen Ziel entsprechen muss und an der nachvollziehbar
ist, wer was wann freigegeben hat.

```mermaid
flowchart LR
    C["Server, Clients,<br>Netzwerkgeräte"] --> P["patchGate<br>nur freigegebene Ziele"]
    P --> U["Updatequellen<br>der Hersteller"]
    C --> F["Firewall sperrt<br>den direkten Weg"]
```

## Auf einen Blick

### Zugriff steuern

| | |
|---|---|
| **Alles zu, bis es freigegeben ist** | Ohne Freigabe lässt der Proxy keine Verbindung zu. Die letzte gültige Konfiguration gilt auch dann, wenn patchGate selbst gestoppt ist. |
| **26 fertige Freigabelisten** | Windows Update und WSUS, Debian, Ubuntu, Red Hat, SUSE, BSD und weitere, dazu Netzwerk- und Firewall-Geräte von Cisco, Fortinet, Palo Alto Networks, Sophos, LANCOM, HPE Aruba und Juniper. |
| **Gruppen statt Einzelregeln** | Systeme in Gruppen ordnen, Freigabelisten zuweisen, fertig. Ausnahmen bleiben als solche gekennzeichnet. |
| **Freigeben aus dem Live-Log** | Eine blockierte Anfrage öffnen, Ziel und Geltungsbereich wählen, freigeben oder dauerhaft ignorieren. |
| **Ganze Netze** | Ein Netz in einem Schritt einer Gruppe zuordnen, mit Ausnahmen für einzelne Adressen. |
| **Befristete Ausnahmen** | Eine Freigabe endet auf Wunsch von selbst. Vor dem Ablauf erinnert die Übersicht daran. |
| **Zugriffsprüfung** | Beantwortet für jeden Host, ob er ein Ziel erreicht und welche Regel das entscheidet. |
| **TLS optional aufbrechen** | Standard ist Durchleiten. Für einzelne Gruppen, Hosts, Listen oder Ziele kann patchGate Verbindungen prüfen und bis auf die URL genau freigeben, mit Zwischen-CA aus Ihrer PKI und Ausnahmen. |

### Erkennen und nachweisen

| | |
|---|---|
| **Anomalieerkennung** | Sechs Indikatoren vergleichen jeden Host mit seinem eigenen Verhalten: mehr Blockierungen als sonst, viele fremde Ziele, Ziele als IP-Adresse, ungewöhnliche Uhrzeit, nicht erlaubte Ports, verstummte Systeme. |
| **System, das sich selbst dokumentiert** | Auf Knopfdruck entsteht ein PDF mit Netz, Regelwerk, Benutzern, Diensten, Härtung und Konfigurationsdateien, zugeordnet zum IT-Grundschutz-Kompendium (Edition 2023). |
| **Audit-Log** | Jede Änderung über die Oberfläche mit Person, Zeitpunkt und Adresse, 730 Tage aufbewahrt, filterbar und als PDF exportierbar. |
| **Protokoll jeder Anfrage** | Erlaubt und blockiert, mit Host, Ziel und Ergebnis im Live-Log. Audit-Log und Zugriffe gehen auf Wunsch an Ihren Syslog-Server, auch über TLS. |
| **Statistik** | Verlauf, Hosts und Ziele über bis zu ein Jahr, stufenlos vergrößerbar. |
| **Tägliche E-Mail** | Neue Hosts, Auffälligkeiten und Störungen in einer Nachricht, Störungen auf Wunsch sofort. Ohne Ereignisse kommt keine. |

### Zuverlässig betreiben

Mit gateOS als Unterbau kommt dazu:

| | |
|---|---|
| **Hochverfügbarkeit** | Zwei Knoten mit gemeinsamen Adressen und abgeglichener Konfiguration. Fällt einer aus, übernimmt der andere. |
| **Ändern mit Rückweg** | Änderungen sammeln sich in einem Entwurf und werden geprüft, bevor sie gelten. Riskante Änderungen an Netz und Zugang nimmt das System nach 120 Sekunden zurück, wenn niemand sie bestätigt. |
| **Signierte Aktualisierungen** | patchGate, gateOS, OpenBSD-Korrekturen und Pakete auf einer Seite, nur mit gültiger Signatur, auch ohne Internetzugang. |
| **Sicherung** | Jede Nacht automatisch, auf Wunsch verschlüsselt auf ein anderes System, dazu eine Gesamtsicherung für Ersatzhardware. |
| **Anbindung ans Netz** | IPv6 zusätzlich zu IPv4 auf jeder Schnittstelle, Bündel mit LACP und VLANs. |
| **Getrennte Netze** | Verwaltung, Clients und Internet liegen auf eigenen Schnittstellen und in getrennten Routing-Domains. |
| **Überwachung** | SNMPv3 nur lesend, geprüft mit Checkmk. |

### Für Ihre Umgebung gemacht

| | |
|---|---|
| **Kein Cloud-Zwang, keine Telemetrie** | Kein Konto beim Hersteller, keine nachgeladenen Inhalte, keine Nutzungsdaten an FROMIX oder Dritte. |
| **Interne Adressen bleiben intern** | Die Ziele erfahren weder die Adresse Ihrer Systeme noch den Namen des Proxys. |
| **Offener Quellcode** | MIT-Lizenz, mit Software-Stückliste (SBOM) je Version. Auch OpenBSD und der Proxy-Server Squid darunter sind quelloffen. |
| **Getrennte Aufgaben** | Sechs Rollen von der Freigabe bis zur Revision, auf Wunsch zweiter Faktor je Konto und Anmeldung über Active Directory oder LDAP. |
| **Minimale Rechte** | Der Dienst läuft ohne root-Rechte und sieht nur die Dateien, die er braucht (`pledge`, `unveil`). |
| **Barrierearm und zweisprachig** | Ausgerichtet auf WCAG 2.1 AA und BITV 2.0, mit der Tastatur bedienbar, hell und dunkel, Deutsch und Englisch. |

## Einblicke

| Blockierte Anfrage entscheiden | Auffälligkeiten untersuchen |
|---|---|
| [![Freigabeseite mit Ziel, Anfrage und Auswahl der Freigabeliste](docs/images/de/approve.webp)](docs/images/de/approve.webp) | [![Übersicht mit aufgeklappten Auffälligkeiten eines Hosts](docs/images/de/anomalies.webp)](docs/images/de/anomalies.webp) |
| **Statistik auswerten** | **Zugriff eines Hosts prüfen** |
| [![Statistik mit Verlauf und Zusammensetzung der Anfragen](docs/images/de/stats.webp)](docs/images/de/stats.webp) | [![Host-Seite mit dem Ergebnis der Zugriffsprüfung](docs/images/de/host.webp)](docs/images/de/host.webp) |

<details>
<summary>Eine Seite aus der Systemdokumentation: Zuordnung zum IT-Grundschutz</summary>

<img src="docs/images/de/pdf-grundschutz.webp" alt="Seite des PDF mit Anforderung, Beitrag des Systems und Aufgaben des Betreibers" width="640">

</details>

Alle Bilder zeigen erfundene Beispieldaten. Mehr davon im [Handbuch](docs/HANDBUCH.md#bedienung).

## Erste Schritte

1. Rechner oder virtuelle Maschine mit amd64-Prozessor, 2 GB Arbeitsspeicher und mindestens 11 GB Datenträger
   bereitstellen, empfohlen mit drei Netzwerkkarten.
2. Vom Installationsmedium starten. Es richtet gateOS und patchGate gemeinsam ein, ohne Internetzugang.
3. In der Weboberfläche anmelden. Eine Checkliste führt durch die Inbetriebnahme.

Schritt für Schritt mit Bildern: **[Schnelleinstieg](docs/HANDBUCH.md#schnelleinstieg)**. patchGate lässt sich auch auf
einem vorhandenen OpenBSD-System [installieren](docs/HANDBUCH.md#installation-auf-openbsd); die Funktionen von gateOS
entfallen dann.

## Einordnung und Grenzen

- **patchGate ersetzt keine Firewall.** Sie muss direkte Verbindungen der Systeme ins Internet sperren, sonst lässt sich
  der Proxy umgehen.
- **Es verteilt keine Updates.** Freigabe und Installation von Patches bleiben Aufgabe Ihrer Patchverwaltung.
- **Es prüft Inhalte nicht auf Schadsoftware**, auch nicht in aufgebrochenen TLS-Verbindungen.
- **Der zweite Faktor ist ab Werk aus.** Jedes Konto schaltet ihn selbst ein. Einmalcodes schützen nicht vor einer
  gefälschten Anmeldeseite; beschränken Sie den Zugang auf das Verwaltungsnetz.
- **Der Cluster ist mit virtuellen Maschinen erprobt**, noch nicht auf eigener Hardware.

Die kontrollierte Annahme von Protokolldaten übernimmt der Baustein
[syslogGate](https://github.com/fromix-de/sysloggate).

## Unterlagen für Beschaffung und Prüfung

| Dokument | Für wen | Inhalt |
|---|---|---|
| [Handbuch](docs/HANDBUCH.md) | Administration | Schnelleinstieg, Bedienung, Installation, Technik und Sicherheit |
| [COMPLIANCE.md](COMPLIANCE.md) | Informationssicherheitsbeauftragte | Anforderungen aus NET.3.2, OPS.1.1.3, OPS.1.1.5 und CON.3 einzeln zugeordnet, mit Textbausteinen für das Sicherheitskonzept |
| [DATENSCHUTZ.md](DATENSCHUTZ.md) | Datenschutzbeauftragte | Vorlagen für das Verzeichnis von Verarbeitungstätigkeiten und die Datenschutz-Folgenabschätzung |
| [ACCESSIBILITY.md](ACCESSIBILITY.md) | Beschaffung, Beauftragte für Barrierefreiheit | Herstellererklärung nach WCAG 2.1 AA und BITV 2.0 mit Testergebnissen und bekannten Einschränkungen |
| [Handbuch von gateOS](https://github.com/fromix-de/gateos/blob/main/docs/HANDBUCH.md) | Administration | Betriebssystem, Netz, Cluster, Sicherung und Aktualisierung |

> [!NOTE]
> Die Unterlagen sind Selbstauskünfte des Herstellers, keine Zertifikate. patchGate ist weder
> vom BSI zertifiziert noch von einer externen Stelle auf Barrierefreiheit geprüft. Ein Produkt
> allein erfüllt keinen Grundschutz-Baustein; welche Aufgaben bei Ihnen bleiben, steht in der
> Zuordnung bei jeder Anforderung.

## Unterstützung und Kontakt

Einführung, Betrieb und Fragen zum Sicherheitskonzept: [www.fromix.de](https://www.fromix.de).
Fehler und Wünsche nehmen wir als
[Issue](https://github.com/fromix-de/patchgate/issues) entgegen. Sicherheitslücken melden Sie
bitte nicht öffentlich, sondern über den Kontakt auf [www.fromix.de](https://www.fromix.de).

## Lizenz

[MIT](LICENSE). patchGate basiert auf OpenBSD und ist nicht mit dem OpenBSD-Projekt verbunden.
