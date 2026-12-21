# aeter-siegel

Die kleine Kiste, in der AETER **ChaCha20-Poly1305** (RFC 8439) rechnet.
Lizenz: MIT (siehe `LICENSE`).

Sie tut nur zweierlei: einen Wert versiegeln und ein Siegel wieder öffnen.
Ein Siegel sieht so aus:

```
nonce (12 Byte) || chiffrat || tag (16 Byte)
```

Die zusätzlichen Daten (AAD) gibt der Aufrufer mit; sie werden nicht
gespeichert. Der Tag wird geprüft, bevor etwas entschlüsselt herauskommt.

Warum eine eigene Kiste: Der Code von `chacha20poly1305` ist generisch und
wird dort übersetzt, wo er aufgerufen wird. In einer eigenen Kiste läuft er
immer mit voller Optimierung (`opt-level = 3`, siehe `Cargo.toml` im
Wurzelordner), auch im Testbau. Algorithmus und Format ändert das nicht.

Wie AETER die Kiste nutzt – Schlüsselableitung, Verpacken des
Tresorschlüssels, Wiederherstellung – steht in `aeter-kern/README.md`.
