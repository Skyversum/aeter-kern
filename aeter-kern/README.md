# aeter-kern

Der Verschlüsselungskern von **AETER**, offen zum Nachprüfen. Lizenz: MIT
(siehe `LICENSE`).

Dieser Code entstand mit Unterstützung von KI. Soweit daran Rechte
bestehen, gilt die MIT-Lizenz.

AETER ist ein Programm für Windows, in dem du deine Dokumente,
Gesundheitsdaten, Passwörter und Notizen ordnest – für dich allein oder für
die ganze Familie. Alles liegt verschlüsselt auf deinem eigenen PC, ohne
Server und ohne Konto.

Dieser Kern enthält genau die Teile, auf die es dabei ankommt: wie aus
deinem Kennwort ein Schlüssel wird, wie damit ver- und entschlüsselt wird
und wie du wieder hineinkommst, wenn das Kennwort weg ist. Der Rest von
AETER – Oberfläche, Module, Datenbank – ist nicht offen. Nachbauen lässt
sich AETER mit diesem Kern also nicht, nachprüfen schon.

Zusammen mit dem Kern ist die kleine Kiste `aeter-siegel` offen (ebenfalls
MIT): Sie rechnet ChaCha20-Poly1305. `aeter-kern` bindet sie über den Pfad
`../aeter-siegel` ein; beide Ordner müssen also nebeneinander liegen (ein
Arbeitsbereich mit beiden Kisten), sonst lässt sich der Kern nicht bauen.

Der Kern ist **nicht extern auditiert**. Er ist offen, damit man ihn prüfen
kann, nicht weil ihn schon jemand Unabhängiges geprüft hätte.

## Was der Kern tut

### 1. Der Tresorschlüssel

Beim Anlegen eines Kontos entsteht ein **Tresorschlüssel**: 32 Byte (256 Bit)
aus dem Zufall des Betriebssystems. Mit ihm wird alles verschlüsselt. Er wird
vom Kern nie selbst auf die Platte geschrieben, nur verpackt (siehe 3). Was
das Betriebssystem mit dem Arbeitsspeicher macht, steht unter „Was der Kern
NICHT schützt“.

### 2. Vom Kennwort zum Schlüssel (Argon2id)

Aus deinem Kennwort und einem zufälligen **Salz** (16 Byte) wird mit
**Argon2id** ein zweiter Schlüssel abgeleitet, der KEK. Argon2id ist mit
Absicht langsam und braucht viel Arbeitsspeicher: Wer Kennwörter durchprobiert,
zahlt jeden Versuch teuer.

| Fassung | Speicher | Durchgänge | Parallel | Ergebnis |
|---|---|---|---|---|
| 1 (Bestand) | 19 MiB | 2 | 1 | 32 Byte |
| 2 (aktuell) | 64 MiB | 3 | 1 | 32 Byte |

Die Parameter sind fest ausgeschrieben, nicht aus der Vorgabe der
Bibliothek übernommen: Ändert die Bibliothek ihre Vorgabe, darf sich an
deinem Schlüssel nichts ändern. Bei jedem Konto ist gespeichert, unter
welcher Fassung es verpackt ist. Neue Fassungen kommen dazu; alte werden nie
geändert. Wer sich mit dem Kennwort anmeldet, wandert auf die aktuelle
Fassung. Das betrifft nur die Verpackung unter dem Kennwort; die Verpackung
unter dem Wiederherstellungsschlüssel (siehe 5) wandert dabei nicht mit; sie
bleibt in der Fassung, in der sie angelegt wurde.

Wer den Kern selbst aufruft: `KekParams` nur über `kek_params_fassung` (oder
die Konstanten `KEK_PARAMS_V1`/`KEK_PARAMS_V2`) bilden. Eigene Werte prüft
`derive_kek_mit` nicht nach; zu kleine Parameter machen das Raten billig, und
ein mit eigenen Werten verpackter Schlüssel lässt sich mit AETER nicht mehr
öffnen.

`derive_kek_attrappe` rechnet eine Ableitung zum Wegwerfen, damit ein
unbekannter Anmeldename genauso lange braucht wie ein bekannter. Sie rechnet
mit der aktuellen Fassung. Konten, die noch unter Fassung 1 verpackt sind,
antworten schneller (19 statt 64 MiB) und sind an der Antwortzeit von einem
unbekannten Namen zu unterscheiden, bis sie gewandert sind.

### 3. Den Tresorschlüssel verpacken

Der Tresorschlüssel wird mit dem KEK verschlüsselt (ChaCha20-Poly1305, ohne
zusätzliche Daten) und so gespeichert:

```
base64( nonce (12 Byte) || chiffrat (32 Byte) || tag (16 Byte) )
```

Die Verpackung trägt keine AAD. `wrap_key_under`/`unwrap_key_under` sind
die Hilfsfunktion dafür („32-Byte-Schlüssel unter 32-Byte-Schlüssel“) und
binden den verpackten Schlüssel an keinen Ort; für Daten sind sie nicht
gedacht.

Ein falsches Kennwort ergibt einen falschen KEK, und dann schlägt das
Entpacken fehl. Es gibt keinen Generalschlüssel und keine Hintertür: Ohne
Kennwort, Wiederherstellungsschlüssel oder genug Teile (siehe 5 und 6) kommt
niemand an den Tresorschlüssel, auch wir nicht.

### 4. Daten ver- und entschlüsseln

Jeder Wert wird mit **ChaCha20-Poly1305** (RFC 8439) verschlüsselt:

```
nonce (12 Byte, frisch aus dem Zufall) || chiffrat || tag (16 Byte)
```

In der Datenbank steht das als Base64, Dateien bekommen die rohen Bytes.
Jede Verschlüsselung trägt **zusätzliche Daten (AAD)**, die sagen, *wo* der
Wert hingehört, zum Beispiel `bereich|tabelle|zeile|spalte`. Die AAD wird
nicht gespeichert, sondern beim Lesen neu gebildet. Kopiert jemand ein
Chiffrat in eine andere Zeile oder Spalte, passt die AAD nicht mehr, und es
lässt sich dort nicht öffnen. Der Tag wird geprüft, bevor entschlüsselt wird:
Veränderte Daten ergeben keinen Klartext, sondern einen Fehler.

Welche AAD AETER für welche Spalte bildet, steht nicht im Kern (sie würde
den Aufbau der Datenbank beschreiben). Die Regel ist immer dieselbe: feste
Bezeichnung des Bereichs, dann die Kennungen bis hinunter zur Spalte, durch
`|` getrennt. Wer den Kern selbst aufruft: **immer eine nicht leere,
zweckgebundene AAD** übergeben. Eine leere AAD lässt ein Chiffrat überall
öffnen, wo derselbe Schlüssel gilt.

Die Nonce ist Zufall (96 Bit). Damit sich zwei Nonces unter demselben
Schlüssel mit vernachlässigbarer Wahrscheinlichkeit treffen, gilt als Grenze
**etwa 2^32 Verschlüsselungen je Schlüssel** (rund vier Milliarden). Darüber
hinaus muss der Schlüssel gewechselt werden.

### 5. Der Wiederherstellungsschlüssel

Ein zweiter, unabhängiger Weg zum selben Tresorschlüssel, zum Ausdrucken:
256 Bit Zufall, geschrieben in **Crockford-Base32** (ohne I, L, O und U, die
man mit 1, 0 und V verwechselt) mit einer Prüfsumme von 15 Bit. So sieht er
aus:

```
AETER-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX
```

Beim Einlesen sind Groß- und Kleinschreibung, Leerzeichen und Striche egal,
O gilt als 0 und I oder L als 1. Ein Tippfehler fällt an der Prüfsumme auf,
bevor die teure Ableitung läuft. Der Schlüssel durchläuft dieselbe
Argon2id-Ableitung wie ein Kennwort und verpackt denselben Tresorschlüssel
ein zweites Mal. Ältere Zettel mit dem Vorsatz `ACTA-` gelten weiter.

### 6. Schlüsselteilung (k von n)

Für den Vertrauenszugang lässt sich ein Schlüssel nach **Shamir** in n Teile
zerlegen (bis zu 7), von denen beliebige k (1 bis 5) ihn wieder ergeben;
k − 1 Teile verraten nichts. Die Rechnung in GF(2^8) läuft ohne Tabellen in
konstanter Zeit; Kodieren, Einlesen und Prüfen der Teile nicht. Jedes Teil
ist ein Blatt mit 70 Zeichen in Crockford-Schrift und einem QR-Code.
Prüfzeichen je Zeile (Reed-Solomon) zeigen einen Tippfehler samt Stelle; eine
Gesamtprüfsumme (20 Bit) fängt den Rest.

Grenzen, die man kennen muss:

- **Kein prüfbares Teilen.** Ein Teil beweist nicht, dass es echt ist. Wer ein
  Teil gezielt verändert und die Prüfsummen neu rechnet, fällt erst beim
  Entschlüsseln auf: Der zusammengesetzte Schlüssel ist dann falsch.
- **Die Prüfsummen sind keine Echtheitsprüfung.** Sie fangen Tipp- und
  Lesefehler, nicht Absicht; jeder kann sie nachrechnen.
- **k = 1 heißt: jedes Teil ist der Schlüssel.** Wer ein einzelnes Teil hat,
  hat dann den Zugang.
- **Zurückgezogene Sätze** werden nur erkannt, wenn ein altes Teil mit einem
  Teil des aktuellen Satzes gemischt wird (verschiedene Satzkennung). Genug
  Teile nur aus dem alten Satz ergeben weiter den Schlüssel von damals. Die
  Satzkennung hat 20 Bit; zwei Sätze können zufällig dieselbe tragen.

## Was der Kern NICHT schützt

Ehrlich gesagt, damit niemand „alles ist verschlüsselt" liest, wo es nicht
stimmt:

- **Was das Betriebssystem auf die Platte schreibt.** Der Kern schreibt
  Schlüssel nie selbst auf die Platte. Das Betriebssystem kann Arbeitsspeicher
  aber in die Auslagerungsdatei schreiben, beim Ruhezustand ganz ablegen oder
  bei einem Absturz in ein Speicherabbild packen. Dagegen hilft nur eine
  verschlüsselte Systemplatte.
- **Restlos genullten Speicher.** Schlüssel werden beim Verwerfen genullt
  (`zeroize`). Das ist bestes Bemühen: Der Übersetzer kann Kopien auf dem
  Stapel anlegen, die niemand nullt. Und was entschlüsselt wird, kommt als
  gewöhnlicher `Vec<u8>` oder `String` zurück; ob und wann der genullt wird,
  liegt beim Aufrufer.
- **Ein entsperrtes Gerät.** Solange du angemeldet bist, liegt der
  Tresorschlüssel im Arbeitsspeicher. Wer dann Zugriff auf dein Gerät hat
  (Schadprogramm, jemand an der Tastatur), dem hilft keine Verschlüsselung.
  Ist AETER gesperrt, schützt die Verschlüsselung; ist es entsperrt, schützt
  nur noch das Betriebssystem.
- **Ein schwaches Kennwort.** Argon2id macht Raten teuer, aber nicht
  unmöglich. Wer eine Kopie der Datenbank oder einer Sicherung hat, kann ohne
  Grenze probieren. Ein kurzes oder bekanntes Kennwort hält das nicht lange
  aus.
- **Was offen in der Datenbank steht.** Anmelde- und Anzeigename,
  Zeitpunkte (wann etwas angelegt oder geändert wurde), Arten von Einträgen,
  Kennungen, Reihenfolge und Anzahl der Einträge und die Größe von Dateien
  sind lesbar. Verschlüsselt sind die Inhalte, nicht die Tatsache, dass es sie
  gibt.
- **Den verlorenen Zugang.** Sind Kennwort, Wiederherstellungsschlüssel und
  genug Teile weg, ist der Tresor verloren. Das ist der Preis dafür, dass es
  keinen Generalschlüssel gibt.
- **Die Seitenkanäle eines fremden Geräts.** Der Kern rechnet in GF(2^8)
  (Schlüsselteilung) in konstanter Zeit und prüft Tags vor dem
  Entschlüsseln; für den übrigen Code gilt das nicht zugesichert. Gegen jemanden, der
  den Stromverbrauch deines Geräts misst, ist er nicht gebaut.

## Prüfen

```
cargo test --release
```

Die festen Prüfvektoren (`src/pruefvektoren.rs` und die Tests in
`src/ableitung.rs`) halten fest, dass ein bekanntes Kennwort mit bekanntem
Salz immer denselben Schlüssel ergibt, dass ein bekanntes Chiffrat sich
öffnen lässt und dass ein bekannter Wiederherstellungsschlüssel dieselben
Bytes ergibt. Sie sind mit dem Code gerechnet, der schon an echten Tresoren
läuft. Wird einer rot, hat sich das Format geändert, und bestehende Tresore
ließen sich nicht mehr öffnen.

Der Wiederherstellungsschlüssel in den Prüfvektoren ist ein **Testschlüssel**.
Er steht öffentlich im Quelltext und darf niemals verwendet werden.

## Sicherheitslücke melden

Bitte nicht öffentlich als Fehlerbericht einstellen, sondern vertraulich an
Arndt@Groman.de.
