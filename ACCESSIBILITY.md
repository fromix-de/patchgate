# Erklärung des Herstellers zur Barrierefreiheit

| | |
|---|---|
| **Produkt** | Weboberfläche von patchGate, Version 1.0.0 |
| **Hersteller** | FROMIX, [www.fromix.de](https://www.fromix.de) |
| **Maßstab** | WCAG 2.1, Konformitätsstufen A und AA, im Hinblick auf die BITV 2.0 |
| **Stand** | Version 1.0.0 |
| **Art der Prüfung** | Selbstbewertung des Herstellers, keine Prüfung durch Dritte |

## Ergebnis

**Die automatisierte Prüfung der Weboberfläche ergab keine Verstöße gegen WCAG 2.1 A und AA. Die
PDF-Dateien sind noch nicht barrierefrei.** Automatisierte Werkzeuge erfassen nur einen Teil der
Kriterien. Eine vollständige BITV-Prüfung mit Hilfsmitteln wie einem Screenreader hat bisher
nicht stattgefunden.

## Bekannte Einschränkungen

| Bereich | Einschränkung | Alternative |
|---|---|---|
| PDF-Export von Audit-Log und Systemdokumentation | Die Dateien enthalten keine Strukturinformationen (Tags). Screenreader erkennen Überschriften und Tabellen nicht als solche. | Das Audit-Log ist in der Weboberfläche mit denselben Filtern zugänglich. Die Freigaben aus der Systemdokumentation stehen auf den Seiten *Hosts*, *Gruppen*, *Freigabelisten*, *Alle Regeln*, *Ports & Protokolle* und *TLS-Prüfung*. |
| Zweiter Faktor | Der QR-Code ist nur sichtbar lesbar. | Der Schlüssel steht daneben als Text und lässt sich in die App eingeben. |
| Live-Log | Neue Zeilen erscheinen fortlaufend. | Die Aktualisierung lässt sich mit *Anhalten* stoppen. |

## Durchgeführte Prüfungen

| Prüfung | Umfang | Ergebnis |
|---|---|---|
| axe-core 4.14.1 (Prüfkern von axe DevTools), Regeln für WCAG 2.0 und 2.1 A/AA sowie Empfehlungen | 42 Ansichten auf einer mit gateOS installierten Appliance, jeweils mit aus- und eingeschalteter TLS-Prüfung, mit zu- und aufgeklappten Bereichen, hell und dunkel, Breite 1280 und 320 Pixel (672 Durchläufe), Chrome 159 | 0 Verstöße |
| Dialog zur Bestätigung mit Kennwort, mit axe-core | 2 Ansichten, Breite 1280 und 320 Pixel | 0 Verstöße, der Fokus steht im Kennwortfeld |
| Umbruch bei 320 Pixel Breite (1.4.10) | 42 Ansichten | kein waagerechtes Scrollen der Seite; breite Tabellen scrollen in ihrem eigenen Bereich |
| Vergrößerte Textabstände (1.4.12) | 42 Ansichten, Breite 1280 und 320 Pixel | kein abgeschnittener Text, kein waagerechtes Scrollen der Seite |
| Farbkontraste (1.4.3, 1.4.11) | Farben beider Farbschemata, durch einen automatisierten Test berechnet | Mindestwerte eingehalten |
| Tastatur: sichtbarer Fokus (2.4.7) | 42 Ansichten mit der Tabulatortaste durchlaufen, je Ansicht höchstens 150 Positionen, zusammen 1265 | Fokus überall sichtbar |
| Tastatur: Sprunglink zum Inhalt (2.4.1) | 42 Ansichten | überall erstes Fokusziel |

axe-core konnte zwei Regeln stellenweise nicht selbst entscheiden: Kontraste überlagerter,
sehr kurzer oder in Diagrammen stehender Texte sowie den Namen der Schaltflächen „+“, „−“ und
„×“. Die Farben deckt die Kontrastberechnung ab, die Schaltflächen haben eine ausgeschriebene
Bezeichnung.

Bei der Prüfung dieser Version wurden folgende Mängel gefunden und behoben: ein zu geringer
Kontrast beim Tastenkürzel der Suche, eine Schaltfläche zum Aufklappen ohne Bezeichnung auf der
Seite der Systemkonten, Fehlerseiten ohne Titel, Sprachangabe und Navigation sowie einzelne
Seiten, die bei 320 Pixel Breite oder vergrößerten Textabständen zu breit waren.

**Nicht geprüft:** Bedienung mit Screenreader und Verständlichkeit der Texte durch
Testpersonen. Die Prüfung fand in deutscher Sprache statt.

## Eigenschaften der Oberfläche

- Sprunglink, Landmarken, Überschriftenstruktur und ausgezeichnete Sprache
- Statusmeldungen und Fehler als solche ausgezeichnet
- Ergebnisse stehen immer auch als Text, nicht nur als Farbe
- helles und dunkles Farbschema, reduzierte Bewegung nach Systemeinstellung
- Diagramme mit der Tastatur bedienbar, Ranglisten als Tabellen
- keine Zeitbegrenzung bei der Eingabe

## Hinweis für öffentliche Stellen

Dieses Dokument unterstützt die Beschaffung und Ihre eigene Bewertung. Die Erklärung zur
Barrierefreiheit nach § 12b BGG und § 7 BITV 2.0 oder nach Landesrecht gibt die öffentliche
Stelle selbst ab; sie wird durch diese Herstellererklärung nicht ersetzt.

## Barrieren melden

Bitte melden Sie Barrieren als [Issue](https://github.com/fromix-de/patchgate/issues) oder über
den Kontakt auf [www.fromix.de](https://www.fromix.de).
