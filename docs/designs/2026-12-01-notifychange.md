# Benachrichtigung nur bei Zustandswechsel

## Ziel und Nutzerszenario
- Wiederholte Läufe sollen unveränderte Zertifikatszustände nicht erneut melden.
- Optional werden neue Warnungen, neue kritische Zustände und Rückkehr zu OK gemeldet.
- Beispiel: Ein Zertifikat wird einmal bei WARN, später bei CRIT und nach Entwarnung gemeldet.
- Ohne neue Option bleiben Versand, Vorschau, Nutzdaten und Rückgabecodes unverändert.

## Bestandsprüfung
- Im vorliegenden Arbeitsstand bestehen bereits `notify_state.py`, CLI- und Config-Anbindung
  sowie Erweiterungen der Versand- und Vorschaupfade. Diese Spec legt deren Zielvertrag fest;
  vorhandene Änderungen sind kein Nachweis, dass sämtliche Abnahmekriterien erfüllt sind.
- `cli._cmd_notify` und `pipeline._send` nutzen im Wechselmodus eine gemeinsame Planung und
  Versandentscheidung. Der herkömmliche Versandpfad bleibt gesondert erhalten.
- `scan` leert und befüllt zuerst die SQLite-Erfassung, baut daraus den `Report` und schreibt
  anschließend Berichtsdateien. Ein Fehler vor den Berichten macht die Erfassung nicht rückgängig.
- `send_webhook` liefert einen empfangenen HTTP-Status als Ganzzahl; ein normaler Rückgabewert
  allein bestätigt keinen erfolgreichen Versand.
- Umfang dieses Dokuments ist ausschließlich die Korrektur der bestehenden Spec, keine
  Implementierung und kein Wechsel auf ein anderes Thema aus `ROADMAP.md`.

## Abgrenzung und Vertrag
- `notify --only-on-change`; bei `scan` ebenfalls `--only-on-change` als einschaltende Ergänzung.
- Config: `webhook.only_on_change: false`, intern `Config.webhook_only_on_change`.
- Bei `scan` gilt Configwert ODER CLI-Schalter; kein zusätzlicher Abschaltschalter.
- `notify` erhält keinen neuen Config-Ladepfad; seine bisherigen Parameter bleiben maßgeblich.
- `--send` bleibt zwingend; bei `scan` zusätzlich bisherige Freigabe und URL in der Config.
- Vergleich pro Fingerabdruck, nicht nur nach schlechtestem Gesamtzustand oder Anzahl.
- Ablaufstatus ausschließlich aus dem bereits berechneten `days_remaining`: CRIT bei
  `<= crit_days`, WARN bei `<= warn_days`, sonst OK; keine neue Bewertung weiterer Befunde.
  Beide Versandpfade verwenden dieselbe Stufenfunktion und die Schwellen des `Report`.
  Feste Zeitachsen-Buckets und andere Befunde ersetzen diese Stufen nicht.
- `dates.days_remaining` rundet die UTC-Differenz in Sekunden durch `// 86400` ab:
  eine Sekunde vor Ablauf und exakt bei Ablauf ergeben `0`, eine Sekunde danach `-1`.
  „Abgelaufen“ bedeutet hier ausschließlich `days_remaining < 0`, nicht Zeitstempel `<= now`.
  Alle drei Fälle sind CRIT; daraus entsteht kein zusätzlicher Wechsel zwischen CRIT-Stufen.
- Im neuen Modus gilt `0 <= crit_days <= warn_days <= notify_within_days`;
  widersprüchliche Werte liefern vor POST und Zustandsschreiben einen Fehler.
- Erstlauf: unbekanntes WARN/CRIT als `changes`-Eintrag mit `previous: null` melden,
  unbekanntes OK nur als Ausgangswert speichern. Nach erfolgreichem Versand werden immer
  alle beobachteten Stufen gespeichert; ein reiner OK-Erstlauf speichert ohne POST.
  Ein Erstlauf mit gemischten Stufen sendet nur die initialen WARN/CRIT-Wechsel und speichert
  nach bestätigtem Erfolg auch die beobachteten OK-Stufen. Vorschau allein speichert nie.
- Jeder Wechsel zwischen bekannten Zuständen wird gemeldet, auch CRIT nach WARN.
- Gleichbleibende Stufe bleibt stumm, selbst bei anderem Datum, Text, Owner oder Resttagen.
- Pro Lauf höchstens ein POST mit allen Wechseln, stabil nach Fingerabdruck sortiert.
- Nur im neuen Modus enthalten generische Nutzdaten zusätzlich `changes` mit `fingerprint`,
  `previous` (beim Erstfund `null`) und `current`; Textformate nennen dieselben Wechsel.
  Ohne Wechsel ist `changes: []` vorhanden; ohne neuen Modus fehlt das zusätzliche Feld.
- Die bisherige Zertifikatsliste bleibt zeitfenstergefiltert; OK-Wechsel stehen explizit in
  `changes` und im Meldungstext, auch außerhalb des Fensters.
- Vorschau bleibt vor Versand sichtbar; im neuen Modus zeigt sie die vorgesehenen Wechsel.
- Ein gültiger, freigegebener Sendelauf ohne Wechsel: kein POST, Erfolgscode 0 und
  `webhook_sent: no (unchanged)`. Fehlende Versandfreigabe oder Ziel-URL bleibt auch dann
  ein Fehler; Unterdrückung darf die Versandvoraussetzungen nicht umgehen.
- Fehlende Zertifikate sind keine Entwarnung: nur weiterhin beobachtete Fingerabdrücke
  können OK melden. Erneuerungen mit anderem Fingerabdruck gelten als neue Zertifikate.
- Bei `report.gaps` im neuen Modus: Fehler ohne POST und ohne Zustandsänderung;
  unvollständige Erfassung darf keine scheinbare Entwarnung erzeugen.
- Keine Historie, Wiederholversuche, Erinnerungsintervalle, Endpunkt-Zuordnung oder DB-Migration.

## Zustandsdatei und Fehlerverhalten
- Pfad neben der aufgelösten DB: `certclock.db.notify-state.json` für `certclock.db`.
- JSON mit Schemaversion, Vergleichskontext und Fingerabdruck-zu-Stufe-Abbildung.
- Kontext umfasst `crit_days`, `warn_days`, `notify_within_days` sowie einen SHA-256-Hash
  aus UTF-8-kodierter Ziel-URL, Nullzeichen und Ausgabeformat in dieser Reihenfolge;
  keine URL, Namen, Owner, Zertifikatsinhalte oder Zugangsdaten speichern.
- Geänderter gültiger Kontext gilt als Erstlauf; fehlende Datei ebenfalls. Erst die gesamte
  vorhandene Datei validieren, dann den Kontext vergleichen; ein Kontextwechsel darf eine
  beschädigte Datei nicht als vermeintlichen Erstlauf überschreiben.
- Ungültiges JSON, unbekannte Version oder unlesbare Datei: Fehler, kein POST, kein Überschreiben.
- Zustand erst nach erfolgreichem POST mit explizit geprüftem Status `200 <= status < 300`
  ersetzen; bei anderem Status oder Fehler bleibt
  der bisherige Stand erhalten, damit der nächste Lauf denselben Wechsel erneut versucht.
  Diese Prüfung ist Teil des gemeinsamen Versandpfads, auch bei normaler Rückgabe aus
  `send_webhook`. Ein zurückgegebenes 3xx, 4xx oder 5xx führt zu Fehlercode 1.
- Erfolgreicher `--send`-Lauf ohne Wechsel speichert nötigenfalls die Ausgangsbasis;
  unveränderte Datei nicht neu schreiben. Nicht mehr beobachtete Einträge dabei entfernen.
- Vorschau und `scan` ohne `--send` lesen höchstens den Zustand und verändern ihn nie.
- Ersatz atomar über eine exklusiv erzeugte, versteckte Datei direkt im Verzeichnis der
  Zustandsdatei: vollständig schreiben, flush/fsync, schließen, dann `os.replace`.
  Quelle und Ziel liegen dadurch auf demselben Dateisystem, auch bei externem DB-Verzeichnis.
  Kein Kopier-Fallback und kein Ersatz über eine Datei in einem temporären Testverzeichnis auf anderem Mount.
- Die benachbarte Ersatzdatei ist notwendiger Bestandteil der produktiven Persistenz und die
  eng begrenzte Laufzeitausnahme zur Arbeitsbaumregel aus `AGENTS.md`, kein allgemeiner
  Arbeits- oder Testpfad. Die Verzeichnisrechte müssen Erstellen und Ersetzen erlauben.
  In dieser Überarbeitung entstehen keine solchen Laufzeitdateien. Sämtliche temporären
  Arbeits- und Testdateien liegen in einem temporären Testverzeichnis; Test-DB und Ersatzdatei liegen dort
  gemeinsam. Keine Änderung an `AGENTS.md` oder an DB-Inhalten für die Zustandspersistenz.
- Im normalen Abschluss und bei behandelbaren Fehlern die Ersatzdatei entfernen; bei hartem
  Prozessabbruch kann sie zurückbleiben, darf aber nie als gültiger Zustand geladen werden.
- Schreibfehler liefern Fehlercode 1; nach bereits erfolgtem POST ist Wiederholung möglich.
- Nur ein schreibender Lauf je DB; parallele Aufrufe sind nicht Bestandteil des Vertrags.

## Reihenfolge bei `scan`
1. Config laden und relative DB-Pfade gegen das Config-Verzeichnis auflösen. Sammlung und
   Berichtsaufbau einschließlich bisheriger SQLite-Neubefüllung bleiben bestehen.
2. Bei aktivem Wechselmodus aus diesem `Report`, aufgelöstem DB-Pfad, Ziel-URL und Format
   genau einen Benachrichtigungsplan bilden: Schwellen und Erfassungslücken prüfen,
   Zustand laden und validieren, Kontext vergleichen, aktuelle Stufen und Wechsel berechnen.
   Das gilt auch ohne `--send` und bei deaktiviertem Webhook.
3. Planungsfehler brechen mit Code 1 vor jedem Aufruf von `write_reports`, vor POST und vor
   Zustandsschreiben ab. Bereits vorhandene Berichtsdateien bleiben unverändert; im neuen
   Ausgabeverzeichnis entstehen keine Berichte. Die zuvor befüllte DB wird nicht zurückgesetzt.
4. `write_reports(..., webhook_changes=plan.changes)` erhält die fertige Wechselmenge;
   `preview_document` erstellt daraus die tatsächliche `webhook-preview.json` einschließlich
   aller bisherigen Formatvarianten. Andere Berichtsinhalte bleiben unverändert. Ohne
   Wechselmodus wird `None` statt einer leeren Wechselmenge übergeben.
5. Ohne `--send` endet der Lauf ohne POST und ohne Zustandsänderung; stdout nennt weiter die
   fehlende Versandanforderung und nicht `unchanged`. Die Vorschau enthält trotzdem die
   geplanten Wechsel. Ein späterer Sendelauf plant erneut aus dem unveränderten Zustand.
6. Mit `--send` zunächst bestehende Versandfreigabe und Ziel-URL prüfen. Danach höchstens ein
   POST im gewählten Format mit genau den bereits in der Vorschau gezeigten Wechseln; kein
   erneutes Laden oder Vergleichen in `_send`. Nur explizites 2xx erlaubt das Speichern.
   Ohne Wechsel entfällt der POST, die beobachtete Baseline wird bei Bedarf gespeichert und
   stdout nennt `webhook_sent: no (unchanged)`.
- Fehler beim Schreiben eines Berichts verhindern POST und Zustandsschreiben; bereits
  geschriebene Berichte werden nicht zurückgerollt. Versandfehler lassen die vorher erstellte
  Vorschau bestehen; deren `sent: false` beschreibt die Vorschau, keine Versandbestätigung.

## Reihenfolge bei `notify`
1. `_load_report` liest die bestehende DB mit den CLI-Schwellen. Im Wechselmodus vor jeglicher
   Vorschauausgabe denselben Plan wie bei `scan` erzeugen; Planungsfehler liefern Code 1,
   keine JSON-Vorschau, keinen POST und keine Zustandsänderung.
2. Die Vorschau für alle bestehenden Formate als JSON auf stdout ausgeben. `notify` schreibt
   dabei keine `webhook-preview.json`; diese Datei gehört zur Berichtsausgabe bei `scan`.
3. `--preview` endet mit `webhook_sent: no`, ohne POST, Anlegen oder Ändern der Zustandsdatei.
   Ohne `--url` wird für diese Vorschau die leere URL in den Kontext eingesetzt; erst die
   gleiche URL und das gleiche Format wie beim Sendelauf erlauben denselben Vergleich.
4. `--send` verlangt auch bei leerer Wechselmenge `--url`. Danach denselben fertigen Plan für
   Nutzdaten, 2xx-Prüfung und Persistenz verwenden. Ohne Wechsel gilt die Baseline-Regel und
   stdout meldet `webhook_sent: no (unchanged)`; nach bestätigtem POST den HTTP-Status ausgeben.

## Schwellenquellen
- `notify` verwendet ausschließlich seine bestehenden CLI-Werte `--crit-days`,
  `--warn-days` und `--within`; `--within` filtert weiterhin die Zertifikatsliste und ist
  zugleich Teil des Kontexts, während die Stufe nur aus CRIT/WARN-Schwelle entsteht.
- Konkret setzt `_load_report` `Config.crit_days=args.crit_days` (Standard 7),
  `Config.warn_days=args.warn_days` (Standard 30) und
  `Config.notify_within_days=args.within` (Standard 30); `build_report` übernimmt sie in den
  `Report`. Ziel und Format kommen aus `--url` und `--format` (Standard `generic`).
  `notify` lädt keine Config-Datei und übernimmt keine `webhook`-Configwerte.
- `scan` verwendet die entsprechenden Werte aus der geladenen Config. Der Configwert
  `webhook.only_on_change` und der CLI-Schalter werden mit ODER verknüpft.
- Konkret sind dies die obersten Config-Schlüssel `crit_days`, `warn_days` und
  `notify_within_days` (Standard 7/30/30), dazu `webhook.url` und `webhook.format`.
  `scan` erhält keine neuen CLI-Schwellen. `webhook.only_on_change` muss ein echter Boolean
  sein, keine Zeichenkette. Die zusätzliche Schwellenrelation gilt nur im Wechselmodus.

## Betroffene Dateien und Funktionen
- `src/certclock/notify_state.py`: Pfad, Kontext, Vergleich, Laden und atomarer Ersatz;
  gemeinsame Versandentscheidung für beide Aufrufpfade statt doppelter Logik.
- `src/certclock/config.py`: `Config`, `load_config`; neuen Wert streng als Boolean prüfen.
- `src/certclock/cli.py`: `_parser`, `_cmd_notify`, `_cmd_scan`, `_print_scan`;
  Unterdrückung nicht fälschlich mit fehlendem `--send` begründen.
- `src/certclock/pipeline.py`: `_send`, `scan`, `ScanResult`; aufgelösten DB-Pfad weiterreichen,
  Unterdrückungsgrund zurückgeben und gemeinsame Versandentscheidung nutzen.
- `src/certclock/outputs/__init__.py` und `src/certclock/outputs/webhook.py`:
  `write_reports`, `payload_for`, `preview_document`, Textdarstellung;
  optionale Wechsel ergänzen, bisherige Aufrufe ohne Wechselparameter unverändert lassen.
- Tests: neu `tests/test_notify_state.py`; Ergänzungen in `tests/test_pipeline.py`,
  `tests/test_demo_and_cli.py` und `tests/test_outputs.py`.
- Später README (Webhook und Schreibrechte), `examples/certclock.yml`, CHANGELOG unter
  `Unreleased` und kurze Entscheidungen in `docs/designs/DECISIONS.md` ergänzen.

## Umsetzungsschritte
1. Zuerst rote Tests für zwei aufeinanderfolgende Läufe und die unten genannten Grenzen.
2. Kleine Vergleichs-/Persistenzfunktionen samt Fehlervertrag implementieren.
3. Gemeinsamen Versandpfad anbinden; danach CLI, Config und Wechselvorschau ergänzen.
4. README knapp: Nutzen gegen wiederholte Meldungen, Erstlauf und Zustandsdatei erklären.
   Beispiel: `certclock notify --db certclock.db --send --only-on-change --url https://hooks.example.test/certclock`.
5. CHANGELOG und Entscheidungen zu Identität, Erstlauf, Fehlern und Rückkehr zu OK nachziehen.
6. Gezielte pytest-Fälle, vollständiges pytest, Lint und bestehende Qualitätsprüfungen ausführen.

## Konkrete Testfälle
- Feste UTC-Zeit aus `now`, synthetische Fingerabdrücke, keine Wartezeiten oder echten Dienste.
- HTTP durch Stub ersetzen, Aufrufzahl und Nutzdaten prüfen; unerwartete Netzaufrufe abbrechen.
- Alle Testpfade inklusive pytest-Basis und Cache in einem temporären Testverzeichnis halten.
- Jeweils zwei Läufe gegen dieselbe DB/Datei, aber Zustand erneut von Platte laden:
  Erstlauf WARN/CRIT sendet einmal, identischer Folgelauf sendet nicht; erster OK-Lauf nie.
- Erstlaufmatrix für beide Befehle: ausschließlich OK, ausschließlich WARN, ausschließlich
  CRIT, gemischte OK/WARN/CRIT und leere vollständige Erfassung, jeweils als Vorschau und
   freigegebener Sendelauf. Vorschau legt keine Zustandsdatei an; OK/leer speichert ohne POST;
  WARN/CRIT sendet `previous: null` und speichert erst nach 2xx alle beobachteten Stufen.
- Parametrisiert OK→WARN, OK→CRIT, WARN→CRIT, CRIT→WARN, WARN→OK, CRIT→OK:
  jeweils genau eine Wechselmeldung mit korrekter alter/neuer Stufe.
- Gleicher Gesamtstatus, aber anderer Fingerabdruck wird kritisch: Meldung nicht unterdrücken.
- Grenzen bei `crit_days`, `crit_days + 1`, `warn_days`, `warn_days + 1`, auch mit eigenen
  Schwellen und gleichen CRIT/WARN-Schwellen. Reale Zeitdifferenzen prüfen: eine Sekunde vor
  Ablauf, exakt bei Ablauf, eine Sekunde danach ergeben 0/0/-1 und durchgehend CRIT.
- Nur Zeitstempel/Owner/Resttage geändert: kein POST; OK außerhalb des Fensters wird gemeldet.
- Vorschau zwischen zwei Sendeläufen verändert weder Inhalt noch Änderungszeit der Zustandsdatei.
- Fehlgeschlagener POST, anschließend Erfolg: Wechsel bleibt ausstehend, dann gespeichert.
- Normal zurückgegebene Statuswerte 199, 300, 400 und 500 sowie ausgelöste Versandfehler:
  Code 1, Zustand bytegleich oder weiterhin fehlend; nächster Lauf versucht dieselben Wechsel.
  200, 204 und 299 erlauben Speicherung. Beide Befehle und gemeinsamen Versandpfad prüfen.
- Defekte/unlesbare Datei, ungültige Config/Schwellen, Erfassungslücke und Schreibfehler:
  Fehlercode prüfen; vor POST erkannte Fehler verhindern Versand, vorhandener Zustand bleibt.
- Kontextwechsel startet neu; verschwundener Fingerabdruck erzeugt kein OK;
  neuer Fingerabdruck wird eigenständig bewertet; leere vollständige Erfassung ohne Entwarnung.
- CLI-Schalter und Config einzeln prüfen, relative DB-Pfade relativ zur Config auflösen.
- Abweichende CLI-Schwellen bei `notify` und Config-Schwellen bei `scan` müssen im Kontext
  und in den Wechseln ankommen. Fensteränderung setzt den Kontext zurück, ändert aber nicht
  die Stufenfunktion; neue Schwellenprüfung darf Verhalten ohne Wechselmodus nicht ändern.
- Die echte `webhook-preview.json` und stdout bei `scan` prüfen: erster Vorschau-Lauf,
  erfolgreicher Sendelauf, identischer Folgelauf und OK-Rückkehr außerhalb des Fensters.
  Vorschauwechsel müssen mit den anschließend gesendeten Wechseln übereinstimmen.
- Bei defektem Zustand, ungültigen Schwellen und Erfassungslücken sowohl mit als auch ohne
  `--send` prüfen: keine neuen Berichte, bestehende Berichte bytegleich, kein POST und keine
  Zustandsänderung. Bei `notify` darf in diesen Fällen keine JSON-Vorschau auf stdout stehen.
- Ersatzdatei im Elternverzeichnis des Zustands und Verwendung von `os.replace` prüfen;
  Schreib-/Ersetzungsfehler erhalten alten Zustand und räumen die Ersatzdatei auf. DB-Pfade
  außerhalb des aktuellen Arbeitsverzeichnisses durch getrennte DB- und Arbeitsverzeichnisse
  in einem temporären Testverzeichnis darstellen; keine echten externen Verzeichnisse oder
  zusätzlichen Mounts voraussetzen.
- Ohne Option senden zwei Läufe weiterhin zweimal und erzeugen keine Zustandsdatei.
- Bestehende Ausgabeformate prüfen: Wechsel sichtbar, bisherige Nutzdaten ohne Option gleich.

## Akzeptanzkriterien und Risiken
- Alle genannten Offline-Tests grün; Vorschau versendet nie, Standard bleibt unverändert.
- Umsetzung bleibt auf Zustandsvergleich, Versandpfade und die genannten Dokumente begrenzt.
- Keine Versions-, Release- oder Workflow-Änderungen; unvermeidbare Action-Referenzen nur als Commit-SHA.
- PowerShell bleibt unverändert und unter Windows PowerShell 5.1 sowie pwsh 7.6/7.7 kompatibel.
- Keine sensiblen Beispieldaten, echten Namen, Secrets oder zusätzlichen Binärdateien.
- Risiken: Doppelmeldung bei Abbruch nach POST vor Speicherung; keine Genau-einmal-Garantie.
- Fingerabdruckwechsel erlaubt keine sichere Erneuerungs-Entwarnung; bewusst keine Heuristik.
- Dateirechte, Fehler beim Ersetzen und gleichzeitige Läufe können Speicherung verhindern;
  Anforderungen an Schreibrechte und einzelnen Schreiber dokumentieren.

## Entscheidungen
1. Die atomare Ersatzdatei liegt neben der Zustandsdatei. Nur so ist `os.replace` auch bei
   Datenbanken außerhalb des Arbeitsverzeichnisses auf demselben Dateisystem möglich.
   Die Laufzeitausnahme ist auf diese Persistenz begrenzt; Arbeits- und Testdateien bleiben
   in einem temporären Testverzeichnis. Es gibt keinen nichtatomaren Kopier-Fallback.
2. `scan` berechnet Wechsel vor dem Schreiben der Berichte. Zustands- und Erfassungslücken
   verhindern daher auch eine irreführende neue Vorschau. `write_reports` und `_send` nutzen
   denselben Plan; Tests prüfen die echte Vorschau-Datei und stdout. Die vorgelagerte
   SQLite-Neubefüllung wird nicht als Teil dieser Fehlergarantie zurückgerollt.
3. Ein unbekanntes WARN/CRIT ist ein Wechsel von `null`; ein unbekanntes OK ist nur Baseline.
   Ein freigegebener OK-Erstlauf speichert ohne POST, ein gemischter Erstlauf erst nach 2xx
   sämtliche beobachteten Stufen. Vorschau speichert nie; die vollständige Erstlaufmatrix
   wird für beide Befehle geprüft.
4. Ausschließlich HTTP 2xx bestätigt einen Versand. Andere Statuswerte lassen den alten
   Zustand unverändert und liefern Code 1, auch wenn `send_webhook` sie normal zurückgibt.
   Rückgabewerte außerhalb 2xx und Versandfehler werden getrennt geprüft.
5. Stufen verwenden `days_remaining` und damit dieselbe Tagesgrenze wie bestehende Berichte;
   beide Pfade teilen eine Stufenfunktion mit den Schwellen aus dem `Report`. Exakt bei Ablauf
   gilt 0, unmittelbar danach -1; beide sind CRIT. `--within` beziehungsweise
   `notify_within_days` filtert Nutzdaten, nicht Stufen. Eigene Schwellen und Zeitgrenzen
   erhalten explizite Tests.
6. `notify` bezieht Schwellen und Fenster aus seinen CLI-Argumenten; `scan` aus der Config.
   Es entsteht kein Config-Ladepfad für `notify`. Die genauen Wertequellen, Standardwerte,
   Kontextänderungen und die ODER-Verknüpfung bei `scan` werden getrennt abgesichert.
   Ziel-URL und Format gehen nur gehasht in den Vergleichskontext ein.
7. Neue Versandtests ersetzen den HTTP-Aufruf durch Stubs, verwenden feste Zeiten und
   ausschließlich lokale Pfade in einem temporären Testverzeichnis; bestehende Netzwerktests werden dafür
   weder benötigt noch erweitert.
