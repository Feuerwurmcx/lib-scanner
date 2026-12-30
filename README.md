# lib-scanner

lib-scanner stuft Schwachstellen-Findings nach dem Laufzeitverhalten einer
Anwendung ein. Es misst, welche Dateien eine laufende Anwendung im Test
tatsächlich startet oder öffnet, und ordnet jedes Finding dem Paket zu, zu dem
die Datei gehört. Daraus entsteht ein Bericht, der zeigt, welcher verwundbare
Code geladen wurde und welcher nie angefasst wurde.

Das Werkzeug stuft ein und schließt von sich aus kein Finding. Wer eines nach
eigener Prüfung schließen will, kann das in der [Oberfläche](#oberfläche)
bewusst tun, mit Kommentar. Die Lücke bleibt dabei im Image.

## So funktioniert es

1. Ein Init-Container kopiert ein Mess-Kit (`strace` und den Starter
   `lsrec.py`) in ein gemeinsames Volume.
2. Der Container der Anwendung startet über den Starter. Der Starter ruft die
   Anwendung unter `strace` auf und schreibt jedes Datei-Öffnen und jeden
   Programmstart mit.
3. Die Tests laufen gegen die gemessene Anwendung.
4. `lib-scanner collect` holt per `kubectl exec` den Mitschnitt und ein
   Inventar der installierten Pakete aus den Pods in ein Lauf-Verzeichnis.
5. `lib-scanner report` vergleicht Findings, Inventar und Mitschnitt und
   schreibt den Bericht.

Die RPM-Pakete erfragt das Inventar beim Programm `rpm` im Image. Fehlt `rpm`
dort, wird die Paketdatenbank (Format ndb, SUSE) direkt gelesen; andere
Formate ergeben ein unvollständiges Inventar. Ist das Inventar unvollständig,
bekommen `rpm`-Findings, deren Paket nicht in der Liste steht,
`nicht_zuordenbar`, nicht `nicht_im_image`.

## Voraussetzungen

- Python 3.8 oder neuer im Image der Anwendung (der Starter und das Inventar
  laufen mit dem `python3` des Images) und ein beschreibbares Volume im
  Container der Anwendung.
- Der Cluster erlaubt `ptrace` im eigenen Container des Pods. Ein
  privilegierter Pod ist nicht nötig.
- Die Berechtigung für `kubectl exec` im Namespace, in dem gesammelt wird.
- Das Kit-Image wird auf einer SUSE-Basis mit `zypper` gebaut (Build-Argument
  `BASE`, Vorgabe wie im Dockerfile). Es sollte dieselbe Distribution und
  denselben Service Pack haben wie das Image der Anwendung, damit `strace` eine
  kompatible C-Bibliothek findet. Andere Distributionen unterstützt Stufe 1
  nicht.
- Auf dem Rechner, der `collect` und `report` ausführt: Python 3.8 oder neuer
  und `kubectl`. Das Werkzeug braucht dort keine weiteren Pakete.

## Die fünf Urteile

- `geladen`: Mindestens eine Code-Datei des Pakets wurde gestartet oder
  geöffnet (ein Programm, eine `.so`, ein Python-Modul).
- `nur_gelesen`: Es wurden nur Nicht-Code-Dateien des Pakets geöffnet,
  zum Beispiel Konfiguration, Zertifikate oder Sprachdateien.
- `nicht_zuordenbar`: Das Finding lässt sich keiner Datei sicher zuordnen,
  etwa bei unbekannter Paketart, einem Paket ohne Dateiliste oder einem
  Rust-Crate, das in keinem Binary gefunden wurde. Das ist nie eine
  Entwarnung.
- `nie_angefasst`: Das Paket hat Dateien im Inventar, und keine davon wurde in
  einem gemessenen Pod gestartet oder geöffnet.
- `nicht_im_image`: Das Paket steht in dieser Version nicht im Inventar. Das
  gilt nur für Paketarten mit vollständigem Inventar (`rpm`, `pypi`).

Der Bericht ist nach Urteil sortiert, in der Reihenfolge oben, dann nach
Schweregrad und EPSS.

## Stand

Die Container-Tests und der Ende-zu-Ende-Ablauf (`pytest tests/e2e -m e2e`)
sind in einem eingeschränkten Container (Benutzer 1000, ohne Capabilities,
`no-new-privileges`, schreibgeschütztes Dateisystem) mit echtem `strace` 5.14
gelaufen und bestanden, auf linux/arm64 (aarch64). Der Parser ist damit gegen
echte `strace`-Ausgabe geprüft. Der Ende-zu-Ende-Ablauf misst eine Anwendung
mit dem Starter, nimmt das Inventar desselben Images auf und erzeugt daraus
mit `lib-scanner report` den Bericht.

Ein Lauf in einem echten Kubernetes-Cluster mit echten DefectDojo-Findings hat
stattgefunden. Nicht bestätigt sind bisher ein Lauf aus der CI und ein Lauf auf
x86_64.

Die Urteile gelten nur für das gemessene Image. Die Images für Entwicklung und
Produktion (dev und prod) können verschieden sein.

## Installation

Auf dem Rechner, der `collect` und `report` ausführt, aus dem
Wurzelverzeichnis dieses Repositorys:

```
pip install .
```

Danach steht der Befehl `lib-scanner` bereit. Für die Oberfläche braucht es
mehr, siehe [Oberfläche](#oberfläche).

## Schnellstart

Alle Namen in Großbuchstaben sind Platzhalter.

**1. Kit-Image bauen** (aus dem Wurzelverzeichnis dieses Repositorys; `BASE`
eine SUSE-Basis passend zum Image der Anwendung wählen) und in Ihre Registry laden:

```
docker build -f kit/Dockerfile --build-arg BASE=BASE-IMAGE -t REGISTRY/lib-scanner-kit:TAG .
docker push REGISTRY/lib-scanner-kit:TAG
```

**2. Patch anwenden.** Das Beispiel-Overlay in `deploy/overlay-example/` macht
aus einem Deployment ein gemessenes. Es ergänzt das Volume `lsrec`, den
Init-Container `lsrec-kit` und den Startbefehl des Containers `app`.
Platzhalter ersetzen. Setzt ein Deployment `command`, verwirft Kubernetes
`ENTRYPOINT` und `CMD` des Images. Deshalb muss alles, was die App bisher
gestartet hat, anstelle von `ORIGINAL-STARTBEFEHL` hinter `--` stehen:

- Das Deployment setzt schon `command` (und evtl. `args`): den alten `command`
  hinter `--` eintragen. `args` bleiben unverändert.
- Das Deployment setzt nur `args`: den `ENTRYPOINT` des Images hinter `--`
  eintragen. `args` bleiben unverändert.
- Das Deployment setzt weder `command` noch `args`: `ENTRYPOINT` und `CMD` des
  Images hinter `--` eintragen, sonst startet die App ohne ihre Argumente.
  Beispiel: `ENTRYPOINT ["./bin/entrypoint.sh"]` und `CMD ["SERVER", "ARG"]`
  ergeben
  `command: ["python3", "/lsrec/lsrec.py", "run", "--", "./bin/entrypoint.sh", "SERVER", "ARG"]`.
  Beides steht in `docker inspect IMAGE` (`Config.Entrypoint`, `Config.Cmd`)
  und im Dockerfile des Images.

Dann:

```
kubectl apply -k deploy/overlay-example -n NAMESPACE
kubectl rollout status deployment/APP -n NAMESPACE
```

**3. Tests laufen lassen** gegen das gemessene Deployment. Wie die Tests
starten, entscheidet Ihr Projekt. Das Werkzeug kennt nur „Messung läuft" und
„jetzt einsammeln".

**4. Einsammeln:**

```
lib-scanner collect --namespace NAMESPACE --selector app=APP --container app --out lauf
```

Weitere Optionen: `--kubectl PFAD` und `--context K`. Gesammelt werden alle
Pods, die zum Selektor passen. `collect` führt außerdem jeden Exec-Probe-Befehl
(Liveness, Readiness, Startup) einmal selbst unter `strace` im Pod aus, weil
der Cluster diese Befehle am Mitschnitt vorbei startet. Exec-Lifecycle-Hooks
(`postStart`, `preStop`) startet der Cluster ebenfalls am Mitschnitt vorbei.
Sie werden wegen ihrer Nebenwirkungen nicht nachgespielt, sondern in
`pod.json` (`lifecycle_hooks`) festgehalten; der Bericht nennt sie als Lücke.

**5. Bericht erzeugen**, mit einem Finding-Export als Datei:

```
lib-scanner report --run lauf --findings export.json --coverage 94 --out bericht
```

oder direkt aus DefectDojo. Der Token steht nur in der Umgebungsvariable
`DEFECTDOJO_TOKEN`, nie auf der Kommandozeile:

```
export DEFECTDOJO_TOKEN=...
lib-scanner report --run lauf --defectdojo-url https://DEFECTDOJO.example --product-id 1 --coverage 94 --out bericht
```

Weitere Optionen von `report`:

- `--tag T` (mehrfach möglich) grenzt die Findings über ihre DefectDojo-Tags
  ein. Der Bericht nennt den Filter und die Zahl der ausgefilterten Findings.
- `--coverage-threshold ZAHL` setzt die Schwelle der Testabdeckung (Vorgabe: 80).
  Liegt `--coverage` darunter, trägt der Bericht einen Warnhinweis. Die Urteile
  werden nicht herabgestuft.
- `--image-digest D` wählt einen Image-Digest, wenn die Pods mehrere haben.

Ein vollständiges Beispiel für Jenkins steht in `Jenkinsfile.example`.

## Betrieb

- Die Messung bremst Programmstarts und das Öffnen von Dateien. Im Versuch
  lag der Faktor bei einer ungünstigen Last bei etwa 2,2; das sind etwa
  0,09 ms pro geöffneter Datei und etwa 9 ms pro Programmstart.
- Timeouts der Probes und Speichergrenzen des gemessenen Deployments bei
  Bedarf erhöhen.
- Wird der Container hart beendet (Speichermangel, Ablauf der Frist beim
  Beenden), fehlt der Rest der Messung, und der Lauf ist ungültig (siehe
  unten). Deshalb mit frisch gestarteten Pods messen.

## Die Berichtsdateien

`report` schreibt in das Verzeichnis von `--out`:

- `bericht.json`: vollständig und maschinenlesbar.
- `bericht.csv`: eine Zeile pro Finding.
- `bericht.md`: Zusammenfassung zum Lesen.

Der Kopf des Berichts nennt Image-Digest, gemessene Pods, Messzeitraum,
Testabdeckung, Kennzahlen zur Gesundheit des Mitschnitts und die bekannten
Lücken dieses Laufs. Dazu kommt eine Kandidatenliste: Pakete und Programme mit
dem Urteil `nie_angefasst` und die Zahl der Findings, die mit ihnen
verschwänden. Abhängigkeiten zwischen Paketen sind dabei nicht geprüft.

## Wann ein Lauf ungültig ist

Ist der Mitschnitt abgebrochen, lückenhaft oder leer, fehlt das Inventar, oder
passen die Pods nicht zusammen (zum Beispiel mehrere Image-Digests), ist der
Lauf ungültig. `lib-scanner report` schreibt dann keinen Bericht, löscht
alte `bericht.json`, `bericht.csv` und `bericht.md` im Verzeichnis von
`--out` (damit kein veralteter Bericht als Ergebnis gilt), nennt die Gründe
auf der Fehlerausgabe und endet mit Exit-Code 2. Ein ungültiger Lauf
darf nie Urteile liefern, denn fehlende Daten dürfen nicht wie „nichts
beobachtet" aussehen.

Ungültig ist ein Lauf auch, wenn ein früherer Start des gemessenen Containers
ohne abschließenden Schnappschuss endete, etwa nach einem harten Abbruch wegen
Speichermangels oder nach Ablauf der Frist beim Beenden. Dann fehlen bis zu
15 Sekunden an Beobachtungen; der Mitschnitt trägt `health.lost_tail: true`.
Die Zahl der Neustarts steht im Kopf des Berichts.

Exit-Codes von `lib-scanner`: 0 in Ordnung, 2 ungültiger Lauf, 1 alles andere
(zum Beispiel falsche Optionen oder ein Fehler beim Lesen der Findings).

## Oberfläche

Eine Oberfläche im Browser startet Läufe und Berichte, prüft, welche
Paketversionen in Ihren Umgebungen laufen, und schließt Findings in DefectDojo.
Sie ist nur für den eigenen Rechner gedacht: Der Server hört nur auf
`127.0.0.1`, es gibt keine Anmeldung und keine Benutzer. Machen Sie ihn nicht
für andere erreichbar, auch nicht über einen Tunnel oder Proxy.

**Stand:** Die Oberfläche ist bisher nur gegen nachgebaute Gegenstellen
getestet, **nicht gegen ein echtes DefectDojo**. Wie DefectDojo Findings liest
und schließt, ist am öffentlichen Quelltext (Version 3.6.300) geprüft. Eine
andere Version kann sich anders verhalten.

### Ausprobieren mit Beispieldaten

Aus einem Checkout dieses Repositorys (macOS oder Linux, Python ab 3.10):

```
python3 -m venv .venv
.venv/bin/pip install '.[ui]'
.venv/bin/python tests/ui/demo.py
```

Die ausgegebene Adresse öffnen. Alles sind Beispieldaten: DefectDojo und
`kubectl` sind nachgebaut, nichts geht an ein echtes System, und Ihr
`DEFECTDOJO_TOKEN` und Ihre `KUBECONFIG` werden nicht benutzt. Die Daten liegen
in einem temporären Verzeichnis, das Strg+C wieder löscht. Die Links nach
DefectDojo führen ins Leere.

`--leer` beginnt ohne Einstellungen, Läufe und Verlauf, `--port N` legt den Port
fest, `--viele` füllt den Verlauf über mehrere Seiten, `--stoerung` zeigt, was
passiert, wenn DefectDojo beim Nachfragen den Token ablehnt.

### Installation und Start

```
pip install '.[ui]'
export DEFECTDOJO_TOKEN=...
lib-scanner ui
```

Die Oberfläche braucht Python ab 3.10; `collect` und `report` laufen weiter ab
3.8 und ohne Zusatzpakete. Sie läuft auf `http://127.0.0.1:8642/` und öffnet den
Browser. Strg+C beendet sie sicher, auch während einer Prüfung: Die liest nur,
und der Vorgang steht beim nächsten Start auf „abgebrochen“.

- **Token:** nur aus `DEFECTDOJO_TOKEN`, nie in Datenbank, Seite oder Log. Er
  braucht in DefectDojo Leserecht **und Schreibrecht** für die Findings des
  Produkts, sonst lässt sich nichts schließen.
- **Eigene Zertifizierungsstelle:** `export SSL_CERT_FILE=/PFAD/ZUR/CA-DATEI`,
  vor dem Start. Die TLS-Prüfung lässt sich nicht abschalten.
- **Cluster:** `kubectl` muss die Kontexte kennen, und Sie brauchen in jedem
  Namespace die Berechtigung für `kubectl get pods` und `kubectl exec`.
- Optionen: `--data VERZEICHNIS`, `--port N`, `--no-browser`, `--kubectl PFAD`.

### Einstellungen, in dieser Reihenfolge

1. **Adresse** des DefectDojo speichern. Nehmen Sie `https://`; über `http://`
   geht der Token unverschlüsselt über das Netz.
2. **Produkt** aus der Liste wählen.
3. **Umgebungen** anlegen: ein Tag, wie es an den Findings steht (etwa `dev`
   oder `prod`), und ein oder mehrere Ziele aus Kontext, Namespace und
   Label-Selektor. Tragen Sie alle Namespaces ein, deren Images in dieses
   Produkt gescannt werden. Einen fehlenden kann das Werkzeug nicht erkennen.
   **Ignorierte Container** (Vorgabe: `istio-proxy`) sind Container, die die
   Prüfung in dieser Umgebung nie liest. Ein Paket, das nur noch dort
   installiert ist, sperrt „Behoben“ deshalb **nicht**. Tragen Sie nur
   Container ein, deren Images nicht in dieses Produkt gescannt werden.
4. **Tags** einordnen: Jedes andere Tag an einem Finding, etwa ein Modulname,
   muss als „Keine Umgebung“ eingetragen sein.

Danach unter **Läufe** einen Lauf starten (wie `collect`: Die Messung muss
vorher ausgerollt sein und die Tests müssen gelaufen sein) und daraus einen
Bericht erstellen (wie `report`, mit DefectDojo als Quelle).

### Was die Prüfung im Cluster tut

Nach jedem Bericht und auf Knopfdruck liest die Oberfläche, welche Pakete in
den laufenden Containern **aller eingetragenen Umgebungen** installiert sind,
**auch in prod**. Vor dem Schließen liest sie nur bei „Behoben“ neu, und nur
die Umgebungen, deren Tag an den angehakten Findings steht und deren letzte
Prüfung fehlt, fehlgeschlagen oder älter als 60 Minuten ist.

Sie liest nur: `kubectl get` und `kubectl exec` mit `ls`, `cat` und `find`.
Nichts wird in den Pod geschrieben, und das Mess-Kit ist dafür nicht nötig.
Container, deren Name unter „Ignorierte Container“ steht (Vorgabe:
`istio-proxy`), liest sie **nie**, auch nicht als Init-Container. Ein Paket, das
nur dort noch installiert ist, fällt nicht auf.

Anders ist nur ein Lauf: Er ruft wie `collect` das Mess-Kit im gemessenen Pod
auf und führt dabei dessen Exec-Probes einmal aus. Das Mess-Kit gehört
weiterhin nicht in die Produktion.

### Schließen

Ein Finding anhaken, Grund wählen, Kommentar prüfen, schließen. Status und
Kommentar gehen an DefectDojo; verknüpfte Jira-Tickets können sich mitändern.

| Grund | Voraussetzung | Beim nächsten Import |
|---|---|---|
| Behoben | Prüfung in jeder Umgebung des Findings erfolgreich | öffnet sich wieder, falls noch gemeldet |
| False Positive | eigener Kommentar | bleibt zu |
| Out of Scope | eigener Kommentar | bleibt zu |

**„Behoben“ ist gesperrt**, wenn für das Finding auch nur eines davon gilt:

- In einer seiner Umgebungen läuft noch die gemeldete oder eine ältere Version.
- Eine seiner Umgebungen ist nicht prüfbar: kein Zugriff, keine laufenden Pods,
  Paketdatenbank fehlt oder ist unlesbar, Version nicht vergleichbar,
  Paketart `cargo` oder unbekannt, kein Paketname oder keine Version am Finding.
- Es trägt ein Tag, das weder Umgebung noch „Keine Umgebung“ ist.
- Es trägt kein Tag einer Umgebung.

Eine Prüfung, die älter als 60 Minuten ist, wird vor dem Schließen wiederholt.
Ergibt die Prüfung dann etwas anderes, als die Seite gezeigt hat, wird das
Finding übersprungen, damit es nicht mit einem überholten Kommentar geschlossen
wird. Alle angehakten Findings bekommen denselben Kommentar: Wird eines davon
übersprungen, kann die Zeile über sein Paket trotzdem bei den anderen stehen.
Laufende Workloads sind alles, was die Prüfung sieht: CronJobs zwischen zwei
Läufen oder auf null skalierte Deployments fehlen. Fertige Init-Container werden
nicht gelesen: Steckt die alte Version noch in einem davon, läuft sie beim
nächsten Start des Pods wieder. „Neuer“ heißt auch nicht, dass die Lücke behoben
ist.

**Beim ersten echten Schließen nur genau ein Finding anhaken** und danach in
DefectDojo nachsehen: Ist es inaktiv, mit dem richtigen Status und mit Ihrem
Kommentar? Erst dann mehrere auf einmal schließen.

### Verlauf

Der Verlauf zeigt jeden Schließvorgang mit Kommentar und dem Prüfergebnis, auf
dem er beruhte. Der Stand wird mit jedem Bericht und mit „Stand aktualisieren“
abgefragt.

- **Wieder geöffnet:** Das Finding war geschlossen und ist in DefectDojo wieder
  aktiv. Bei „Behoben“ sieht der Scan vermutlich noch ein altes Image mit der
  alten Version.
- **Ergebnis unbekannt:** Das Schließen wurde abgeschickt, aber es steht nicht
  fest, ob es ankam, zum Beispiel nach einer Zeitüberschreitung. Das Finding
  lässt sich so lange nicht erneut anhaken; nichts wird automatisch wiederholt.
  Sehen Sie in DefectDojo nach oder aktualisieren Sie den Stand. Ist das Finding
  dann zehn Minuten nach dem Abschicken immer noch aktiv, gilt das Schließen als
  nicht wirksam. Der Kommentar kann trotzdem schon dort stehen.

### Wo die Daten liegen

In `~/.lib-scanner/` (nur für den eigenen Benutzer lesbar), mit `--data`
änderbar: die Datenbank (SQLite) mit Einstellungen, Berichten und Verlauf und
unter `laeufe/` die eingesammelten Messungen. Darin stehen interne Namen wie
Namespaces und Pfade, der Token nicht. Das Verzeichnis gehört in kein
Repository.

## Entwicklung

```
pip install -e '.[dev]'
pytest
pytest tests/e2e -m e2e
```

`pytest` führt die Unit-Tests aus. Die End-to-End-Tests unter `tests/e2e`
brauchen Docker. Die Tests für das Beispiel-Overlay rendern es mit
`kubectl kustomize` und werden übersprungen, wenn `kubectl` fehlt.

Der Code im Pod (`src/libscanner/pod/` und `kit/lsrec.py`) nutzt nur die
Standardbibliothek und läuft mit Python 3.8. Auch die Kommandozeile hat
außerhalb der Entwicklung keine Abhängigkeiten.

## Grenzen

Jeder Bericht weist die ersten vier Punkte immer selbst aus, die beiden
folgenden, wenn sie auf den Lauf zutreffen.

- Workloads desselben Images, die nicht im Lauf enthalten sind (weitere
  Deployments, Jobs, CronJobs), werden nicht gemessen. Der Bericht nennt, welche
  Pods gemessen wurden.
- `kubectl exec`-Sitzungen und Zugriffe über `io_uring` werden nicht erfasst.
- Geladen heißt nicht ausgenutzt. Das Urteil gilt auf Datei- und Paketebene,
  nicht auf Funktionsebene. Pakete wie `glibc` sind immer geladen.
- Ein Rust-Crate kann zusätzlich in einem Programm stecken, das keine Spuren
  davon trägt. `nie_angefasst` gilt bei cargo nur für die gefundenen Programme.
  Konnte das Inventar Dateien oder Verzeichnisse nicht durchsuchen, in denen
  ein Programm stecken kann (im Inventar unter `unscanned`), lautet das Urteil
  bei cargo `nicht_zuordenbar` statt `nie_angefasst`. Eine nicht lesbare Datei,
  die dieser Benutzer auch nicht ausführen darf (etwa `/etc/shadow` oder ein
  Programm mit den Rechten `rwx------` für root), zählt nicht dazu, denn die
  Anwendung kann sie als derselbe Benutzer weder starten noch laden.
- Das Inventar muss mit demselben Benutzer und denselben Gruppen laufen wie die
  Anwendung. Tut es das nicht (oder fehlt die Identität in den Dateien),
  vermerkt der Bericht es, und Rust-Crate-Funde werden nicht als
  `nie_angefasst` beurteilt.
- Unter der Messung laufen Programme, die auf setuid-/setgid-Bits oder
  Datei-Capabilities angewiesen sind, ohne diese Rechte (`strace` läuft als
  normaler Benutzer). Eine Anwendung, die solche Hilfsprogramme braucht,
  verhält sich während der Messung anders.
- Pfade, die das Inventar nicht lesen konnte, stehen im Bericht. Pakete darin
  fehlen im Inventar.
- Exec-Lifecycle-Hooks (`postStart`, `preStop`) laufen außerhalb der Messung
  und werden nicht erfasst. Der Bericht nennt sie.
- Die Aussage `nie_angefasst` ist nur so gut wie die Tests. Die Testabdeckung
  steht im Bericht und warnt unter der Schwelle.
- Der Starter ist Prozess 1 im Container und behandelt drei Signale: SIGTERM
  und SIGINT leitet er an die Anwendung weiter, SIGUSR1 löst einen
  Schnappschuss des Mitschnitts aus (für `collect`). Andere Signale, etwa
  SIGHUP, SIGQUIT oder SIGUSR2, erreichen die Anwendung nicht.
- Hat ein `rpm`- oder `pypi`-Paket eine andere installierte Version als das
  Finding, lautet das Urteil `nicht_im_image`. Die Notiz nennt die installierte
  Version. Bei `cargo` lautet es `nicht_zuordenbar`, weil das Inventar dort nie
  vollständig ist.
- Unterscheiden sich die Versionen nur in der Schreibweise, lautet das Urteil
  `nicht_zuordenbar` mit der Notiz „Version abweichend geschrieben: installiert
  ist …". Als gleich gelten Versionen, die sich nur in Leerzeichen,
  Groß-/Kleinschreibung oder einem führenden `v` unterscheiden; bei `pypi`
  zählt nur der numerische Release-Teil (ohne Epoche `N!`, ohne führende und
  angehängte Nullen): `0.6` und `0.6.0.0` wie `0.6.0`, aber auch `2.0.0-rc1`,
  `2.0.0rc2` oder `1.0.post0` gegen `2.0.0rc1` beziehungsweise `1.0`. Ein
  Unterschied nur in Pre-, Post-, Dev- oder lokalem Suffix gilt also als
  Schreibweise; unterscheiden sich die Release-Zahlen (`2.1` gegen `2.0.0`),
  bleibt es `nicht_im_image`; bei `rpm` ein Finding ohne Release (`8.0`)
  und eine installierte Version mit Release (`8.0-1`). Wer prüft, dass es
  dieselbe Version ist, kann das Finding von Hand einordnen; das Werkzeug gibt
  dafür keine Entwarnung.
- Python-Pakete erkennt das Inventar an `*.dist-info`, `*.egg-info` und an
  Archiven (`*.whl`, `*.egg`, etwa in `ensurepip/_bundled`; im Inventar mit
  der Quelle `archive`). Wird ein solches Archiv geöffnet, gilt das Paket als
  geladen. Kopien, die ein anderes Paket in sich mitbringt (zum Beispiel
  `pip/_vendor`), erkennt es nicht als eigene Pakete.
- Rust-Crates findet das Werkzeug nur dort, wo das Binary Spuren des Builds
  enthält. Ein fehlendes Crate ist deshalb `nicht_zuordenbar`, nie eine
  Entwarnung.
- Abhängigkeiten zwischen RPM-Paketen werden nicht geprüft. Die
  Kandidatenliste ist kein Entfernungsplan.
- Java, Node.js, C++ und Embedded sind nicht vorgesehen. Gemessen wird nicht in
  Produktion.

## Ausblick

Später soll das Werkzeug das Ergebnis nach DefectDojo zurückschreiben, als
befristete Risikoakzeptanz mit dem Beleg als Notiz, bei jedem neuen Image
erneut bestätigt, und es als VEX ausgeben („not affected, vulnerable code not
in execute path"). Voraussetzung ist, dass sich die Berichte aus Stufe 1 in der
Praxis als verlässlich erwiesen haben. Das ist noch nicht gebaut.
