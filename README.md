# AETER – der offene Verschlüsselungskern

AETER ist ein Programm für Windows, das Dokumente, Gesundheit, Passwörter und
Notizen an einem Ort ordnet – verschlüsselt auf dem eigenen PC, ohne Konto.
Das Programm selbst ist nicht offen. Offen ist der Teil, dem man vertrauen
muss: wie aus dem Kennwort ein Schlüssel wird, wie Daten ver- und
entschlüsselt werden, der Wiederherstellungsschlüssel und die
Schlüsselteilung für den Vertrauenszugang.

- [`aeter-kern`](aeter-kern/README.md) – Schlüsselableitung (Argon2id),
  Ver- und Entschlüsseln, Wiederherstellungsschlüssel, Schlüsselteilung
  2 von 3. Hier steht die ausführliche Beschreibung, auch was der Kern
  **nicht** schützt.
- [`aeter-siegel`](aeter-siegel) – die dünne Hülle um ChaCha20-Poly1305.

## Prüfen

```
cargo test --release
```

Die Tests enthalten feste Prüfvektoren: Wer den Kern nachbaut, muss genau
dieselben Bytes erhalten wie AETER.

## Sicherheitslücke melden

Bitte nicht öffentlich als Fehlerbericht einstellen, sondern vertraulich an
Arndt@Groman.de.

## Lizenz

MIT – siehe [LICENSE](LICENSE).

Dieser Code entstand mit Unterstützung von KI. Soweit daran Rechte bestehen,
gilt die MIT-Lizenz.
