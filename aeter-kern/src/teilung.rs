//! TEILEN EINES SCHLUESSELS NACH SHAMIR (k von n).
//!
//! Der gemeinsame Baustein fuer den Vertrauenszugang von AETER: Ein
//! 256-Bit-Schluessel wird in n Teile zerlegt, von denen beliebige k ihn
//! wieder ergeben und k − 1 nichts ueber ihn verraten. Jedes Teil traegt
//! eine Umfangskennung (`Umfang::Mappe` oder `Umfang::Konto`); was sie
//! bedeutet, legt der Aufrufer fest (sie fliesst in seine AAD). Es gibt
//! bewusst keinen zweiten Kryptopfad fuer das Teilen.
//!
//! # Was hier liegt und was nicht
//!
//! Hier: die Rechnung (Shamir ueber GF(2^8)), die Satz-Kennung, die Papier-
//! und QR-Form eines Teils und das tolerante Einlesen. Nicht hier: wo der
//! Schluessel liegt, was er verschluesselt, die AAD, die Tabellen. Das gehoert
//! den Aufrufern.
//!
//! # Meldungen
//!
//! Die Fehler (`TeilungFehler`, `EinleseFehler`) und `Stelle` geben ueber
//! `Display` einen deutschen Satz aus. AETER uebersetzt sie selbst (die
//! Saetze hier sind dort die Schluessel der Sprachpakete); wer andere Saetze
//! braucht, wertet die Varianten aus.
//!
//! # Rechnung
//!
//! Jedes der 32 Bytes wird fuer sich geteilt: ein Polynom vom Grad k − 1 ueber
//! GF(2^8) (AES-Feld, Reduktionspolynom x^8 + x^4 + x^3 + x + 1 = 0x11B) mit
//! dem Geheimnisbyte als Absolutglied und k − 1 Koeffizienten aus dem Zufall
//! des Betriebssystems (`OsRng`, dieselbe Quelle wie `generate_vk`). Teil
//! Nummer x (1..=n) traegt die Werte an der Stelle x. Zusammengesetzt wird
//! per Lagrange-Interpolation an der Stelle 0.
//!
//! Die RECHNUNG IN GF(2^8) ist konstantzeitig: die Multiplikation als
//! Bitschleife mit Maskierung (keine log/exp-Tabellen, keine
//! geheimabhaengigen Verzweigungen oder Indizes), die Inverse als a^254 mit
//! fester Quadrier-und-Multiplizier-Folge. Das gilt NICHT fuer den Rest
//! dieses Moduls: Kodieren, Einlesen, Pruefsummen und Fehlermeldungen
//! verzweigen auf den Zeichen eines Teils.
//!
//! # Papierform (Fassung 1)
//!
//! Ein Teil ist ein Strom aus 70 Crockford-Zeichen (Alphabet und
//! Verwechslungsregeln wie beim Wiederherstellungsschluessel):
//!
//! ```text
//! Stelle  0       Teilnummer x (1..=7)                         ┐
//! Stelle  1..5    Satz-Kennung, 4 Zeichen = 20 Bit             │ Zeile 1
//! Stelle  5..23   Daten 1..18                                  │ (25 Zeichen)
//! Stelle 23..25   2 Zeilenpruefzeichen                         ┘
//! Stelle 25..48   Daten 19..41                                 ┐ Zeile 2
//! Stelle 48..50   2 Zeilenpruefzeichen                         ┘ (25 Zeichen)
//! Stelle 50..64   Daten 42..55                                 ┐
//! Stelle 64..68   Gesamtpruefsumme, 4 Zeichen = 20 Bit         │ Zeile 3
//! Stelle 68..70   2 Zeilenpruefzeichen                         ┘ (20 Zeichen)
//! ```
//!
//! Die 55 Datenzeichen tragen 34 Byte (272 Bit, die letzten 3 Bit sind Null):
//! Byte 0 = Fassung (hohes Halbbyte) | Umfang (niedriges Halbbyte),
//! Byte 1 = k (hohes Halbbyte) | n (niedriges Halbbyte), Byte 2..34 = y.
//!
//! Gedruckt (und von `zeilen()` geliefert):
//!
//! ```text
//! 3-7K3Q XXXXX XXXXX XXXXX XXXXX
//! XXXXX XXXXX XXXXX XXXXX XXXXX
//! XXXXX XXXXX XXXXX XXXXX
//! ```
//!
//! Vorn steht `<x>-<SATZ>`, damit ein Mensch Teilnummer und Satz ohne Rechnung
//! ablesen kann; danach 13 Fuenfergruppen, die Pruefzeichen am Ende jeder
//! Zeile, die Gesamtpruefsumme am Ende des Teils.
//!
//! # Zwei Pruefungen, zwei Aufgaben
//!
//! 1. **Zeilenpruefzeichen** (je Zeile zwei Zeichen, Reed-Solomon ueber
//!    GF(32) mit Abstand 3): Jeder Fehler in EINEM Zeichen wird sicher
//!    erkannt UND seine Stelle bestimmt ("Zeile 2, Gruppe 3, Zeichen 4").
//!    Zwei Fehler in einer Zeile (etwa zwei vertauschte Nachbarzeichen)
//!    werden sicher erkannt, die Zeile wird genannt. Das ist der Hinweis,
//!    WELCHE Fuenfergruppe falsch ist, den die Oberflaeche geben kann. Er
//!    wird nur angezeigt, nie stillschweigend korrigiert.
//! 2. **Gesamtpruefsumme** (20 Bit aus SHA-256 ueber alle Angaben des
//!    Teils, wie beim Wiederherstellungsschluessel, aber 20 statt 15 Bit):
//!    faengt, was den Zeilenpruefungen entgeht (mehr als zwei Fehler in einer
//!    Zeile, die zufaellig zueinander passen: Restrisiko 2^-20).
//!
//! Beides wird geprueft, BEVOR gerechnet wird. Keine der beiden Pruefungen
//! verraet etwas ueber das Geheimnis: Sie stehen auf demselben Blatt wie der
//! Teil, den sie beschreiben, und sagen nichts, was das Blatt nicht schon sagt.
//!
//! # QR-Form
//!
//! Der QR-Code traegt den TEXT, nicht eigene Bytes (`qr_inhalt()`:
//! `3-7K3Q-XXXXX-…`, 84 Zeichen). Gruende: Ziffern, Grossbuchstaben und `-`
//! sind der alphanumerische QR-Modus (5,5 Bit je Zeichen; 84 Zeichen passen in
//! Version 4 mit Fehlerstufe M), ein Bytesformat waere kaum kleiner; es gibt
//! nur EINEN Leser (`Teil::einlesen`) und nur EINE Fassungsnummer; dieselben
//! Pruefungen gelten fuer Kamera und Tastatur; und ein QR-Leser ohne AETER
//! zeigt genau das, was auf dem Blatt steht.

use std::fmt;

use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::crockford::{decode_crockford, decode_crockford_char, encode_crockford, CROCKFORD_ALPHABET};

/// Kleinste zulaessige Schwelle k.
pub const K_MIN: u8 = 1;
/// Groesste zulaessige Schwelle k.
pub const K_MAX: u8 = 5;
/// Groesste zulaessige Zahl der Teile n.
pub const N_MAX: u8 = 7;

/// Fassung der Papier-/QR-Form. Steht in jedem Teil; ein Teil einer
/// unbekannten Fassung wird als solcher gemeldet, nicht als "falsch".
const FASSUNG: u8 = 1;

/// Laenge des Geheimnisses in Byte.
const GEHEIM_BYTES: usize = 32;
/// Zeichen im kanonischen Strom eines Teils.
pub const TEIL_ZEICHEN: usize = 70;
/// Kopf: Teilnummer + Satz-Kennung.
const KOPF_ZEICHEN: usize = 5;
/// Nutzbytes in den Datenzeichen: Fassung|Umfang, k|n, 32 Byte y.
const NUTZ_BYTES: usize = 2 + GEHEIM_BYTES;
/// 34 Byte = 272 Bit -> 55 Zeichen a 5 Bit (3 Fuellbits).
const DATEN_ZEICHEN: usize = 55;
/// Beginn der Gesamtpruefsumme im Strom.
const PRUEF_BEGINN: usize = 64;
/// 4 Zeichen = 20 Bit.
const PRUEF_ZEICHEN: usize = 4;
/// Die drei Zeilen: (Beginn im Strom, Laenge). Jede ist ein eigenes
/// Reed-Solomon-Codewort ueber GF(32) (Laenge <= 31) mit den letzten zwei
/// Zeichen als Pruefzeichen.
const ZEILEN: [(usize, usize); 3] = [(0, 25), (25, 25), (50, 20)];
/// Wo die 55 Datenzeichen liegen: (Beginn im Strom, Anzahl).
const DATEN_ABSCHNITTE: [(usize, usize); 3] = [(5, 18), (25, 23), (50, 14)];
/// Domaenentrennung der Gesamtpruefsumme.
const PRUEF_DOMAENE: &[u8] = b"aeter.teilung.pruefsumme.v1";

// ============================================================
// GF(2^8), AES-Feld (0x11B), konstantzeitig.
// ============================================================

/// a · b in GF(2^8). "Russian Peasant" mit Masken statt Verzweigungen: Jede
/// der acht Runden laeuft gleich, egal welche Bits a und b haben.
fn gf_mul(a: u8, b: u8) -> u8 {
    let mut a = a;
    let mut b = b;
    let mut p = 0u8;
    for _ in 0..8 {
        // 0xFF, wenn das niedrigste Bit von b gesetzt ist, sonst 0x00.
        p ^= a & 0u8.wrapping_sub(b & 1);
        // 0xFF, wenn a beim Schieben ueber x^7 hinauslaeuft.
        let ueberlauf = 0u8.wrapping_sub(a >> 7);
        a = (a << 1) ^ (0x1B & ueberlauf);
        b >>= 1;
    }
    p
}

/// a^-1 in GF(2^8) als a^254 (a^255 = 1). Feste Folge aus Quadrieren und
/// Multiplizieren: a^254 = a^2 · a^4 · a^8 · a^16 · a^32 · a^64 · a^128.
/// Fuer a = 0 kommt 0 heraus; das tritt hier nie auf (die Nenner sind
/// Produkte verschiedener, von Null verschiedener Teilnummern).
fn gf_inv(a: u8) -> u8 {
    let mut potenz = gf_mul(a, a);
    let mut ergebnis = potenz;
    for _ in 0..6 {
        potenz = gf_mul(potenz, potenz);
        ergebnis = gf_mul(ergebnis, potenz);
    }
    ergebnis
}

// ============================================================
// GF(32) fuer die Zeilenpruefzeichen (x^5 + x^2 + 1, primitiv; α = x = 2).
// Auch hier ohne Tabellen: die Zeichen sind Teil des Geheimnisses.
// ============================================================

fn gf32_mul(a: u8, b: u8) -> u8 {
    let mut a = a & 0x1F;
    let mut b = b & 0x1F;
    let mut p = 0u8;
    for _ in 0..5 {
        p ^= a & 0u8.wrapping_sub(b & 1);
        let ueberlauf = 0u8.wrapping_sub((a >> 4) & 1);
        a = ((a << 1) & 0x1F) ^ (0x05 & ueberlauf);
        b >>= 1;
    }
    p
}

/// a^-1 in GF(32) als a^30.
fn gf32_inv(a: u8) -> u8 {
    // a^30 = a^2 · a^4 · a^8 · a^16
    let mut potenz = gf32_mul(a, a);
    let mut ergebnis = potenz;
    for _ in 0..3 {
        potenz = gf32_mul(potenz, potenz);
        ergebnis = gf32_mul(ergebnis, potenz);
    }
    ergebnis
}

/// α^i in GF(32). i ist eine oeffentliche Stellennummer.
fn gf32_alpha(i: usize) -> u8 {
    let mut w = 1u8;
    for _ in 0..(i % 31) {
        w = gf32_mul(w, 2);
    }
    w
}

/// Syndrome einer Zeile: S0 = Σ c_i, S1 = Σ c_i · α^i.
fn zeile_syndrome(zeile: &[u8]) -> (u8, u8) {
    let mut s0 = 0u8;
    let mut s1 = 0u8;
    for (i, &c) in zeile.iter().enumerate() {
        s0 ^= c;
        s1 ^= gf32_mul(c, gf32_alpha(i));
    }
    (s0, s1)
}

/// Setzt die beiden letzten Zeichen einer Zeile so, dass beide Syndrome
/// null werden.
fn zeile_pruefzeichen_setzen(zeile: &mut [u8]) {
    let l = zeile.len();
    let (a, b) = (l - 2, l - 1);
    zeile[a] = 0;
    zeile[b] = 0;
    let (gross_a, gross_b) = zeile_syndrome(zeile);
    let alpha_a = gf32_alpha(a);
    let alpha_b = gf32_alpha(b);
    // c_a + c_b = A,  α^a c_a + α^b c_b = B
    //  => c_b = (B + α^a A) / (α^a + α^b),  c_a = A + c_b
    let c_b = gf32_mul(gross_b ^ gf32_mul(alpha_a, gross_a), gf32_inv(alpha_a ^ alpha_b));
    zeile[a] = gross_a ^ c_b;
    zeile[b] = c_b;
}

/// Ergebnis der Zeilenpruefung.
enum ZeilenBefund {
    Stimmt,
    /// Genau ein falsches Zeichen, Stelle innerhalb der Zeile.
    EinZeichen(usize),
    /// Mehr als ein falsches Zeichen; die Stelle ist nicht bestimmbar.
    Mehrere,
}

fn zeile_pruefen(zeile: &[u8]) -> ZeilenBefund {
    let (s0, s1) = zeile_syndrome(zeile);
    if s0 == 0 && s1 == 0 {
        return ZeilenBefund::Stimmt;
    }
    if s0 == 0 || s1 == 0 {
        return ZeilenBefund::Mehrere;
    }
    // Ein Fehler e an Stelle i: S0 = e, S1 = e · α^i  =>  α^i = S1 / S0.
    let ort = gf32_mul(s1, gf32_inv(s0));
    (0..zeile.len())
        .find(|&i| gf32_alpha(i) == ort)
        .map(ZeilenBefund::EinZeichen)
        .unwrap_or(ZeilenBefund::Mehrere)
}

// ============================================================
// Umfang und Satz
// ============================================================

/// Wozu ein Teil gehoert. Steht in jedem Teil und in seiner Pruefsumme;
/// Teile verschiedener Umfaenge lassen sich nie mischen.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Umfang {
    /// Umfangskennung 1 (`"mappe"`). Fliesst in die AAD des Aufrufers.
    Mappe,
    /// Umfangskennung 2 (`"konto"`). Fliesst in die AAD des Aufrufers.
    /// Teile beider Umfaenge werden beim Einlesen auseinandergehalten, statt
    /// als "falsch" gemeldet zu werden.
    Konto,
}

impl Umfang {
    /// Halbbyte in der Papierform. 0 ist bewusst ungueltig (genullter
    /// Speicher soll nie als gueltiger Umfang durchgehen).
    fn code(self) -> u8 {
        match self {
            Umfang::Mappe => 1,
            Umfang::Konto => 2,
        }
    }

    fn aus_code(code: u8) -> Option<Umfang> {
        match code {
            1 => Some(Umfang::Mappe),
            2 => Some(Umfang::Konto),
            _ => None,
        }
    }

    /// Feste Kennung fuer Datenbank und AAD (`"mappe"` / `"konto"`).
    pub fn kennung(self) -> &'static str {
        match self {
            Umfang::Mappe => "mappe",
            Umfang::Konto => "konto",
        }
    }

    /// Umkehrung von `kennung`.
    pub fn aus_kennung(text: &str) -> Option<Umfang> {
        match text {
            "mappe" => Some(Umfang::Mappe),
            "konto" => Some(Umfang::Konto),
            _ => None,
        }
    }
}

/// Satz-Kennung: 20 Bit Zufall, angezeigt als 4 Crockford-Zeichen
/// ("Satz 7K3Q"). Nicht geheim. Alle Teile einer Ausstellung tragen
/// dieselbe; "Neue Teile ausstellen" waehlt eine neue, sodass alte Teile
/// als "zurueckgezogener Satz" erkannt werden statt als "falsch".
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Satz(u32);

impl Satz {
    const MASKE: u32 = 0xF_FFFF;

    /// Neue Kennung aus dem Zufall des Betriebssystems.
    pub fn neu() -> Satz {
        Satz::neu_mit(&mut rand_core::OsRng)
    }

    fn neu_mit<R: RngCore + CryptoRng>(rng: &mut R) -> Satz {
        Satz(rng.next_u32() & Satz::MASKE)
    }

    /// Kennung aus einem gespeicherten Wert (nur die unteren 20 Bit sind
    /// erlaubt).
    pub fn aus_wert(wert: u32) -> Option<Satz> {
        (wert <= Satz::MASKE).then_some(Satz(wert))
    }

    /// Der Zahlenwert (0..2^20), etwa fuer die Datenbank.
    pub fn wert(self) -> u32 {
        self.0
    }

    /// Liest die Anzeigeform ("7K3Q", tolerant wie beim Teil: Gross/Klein,
    /// O -> 0, I/L -> 1, Leerzeichen und Bindestriche egal).
    pub fn lesen(text: &str) -> Option<Satz> {
        let mut wert = 0u32;
        let mut anzahl = 0usize;
        for c in text.chars().filter(|&c| !ist_trenner(c)) {
            let ziffer = decode_crockford_char(c).ok()?;
            wert = (wert << 5) | u32::from(ziffer);
            anzahl += 1;
            if anzahl > 4 {
                return None;
            }
        }
        (anzahl == 4).then_some(Satz(wert))
    }

    fn symbole(self) -> [u8; 4] {
        [
            ((self.0 >> 15) & 0x1F) as u8,
            ((self.0 >> 10) & 0x1F) as u8,
            ((self.0 >> 5) & 0x1F) as u8,
            (self.0 & 0x1F) as u8,
        ]
    }

    fn aus_symbolen(s: &[u8]) -> Satz {
        Satz(s.iter().fold(0u32, |acc, &v| (acc << 5) | u32::from(v & 0x1F)))
    }
}

impl fmt::Display for Satz {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for v in self.symbole() {
            write!(f, "{}", CROCKFORD_ALPHABET[v as usize] as char)?;
        }
        Ok(())
    }
}

// ============================================================
// Fehler
// ============================================================

/// Warum Zerlegen oder Zusammensetzen nicht ging. Jede Lage hat ihre eigene
/// Variante, damit die Oberflaeche verstaendlich sagen kann, was los ist.
/// Keine Variante traegt geheimes Material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TeilungFehler {
    /// k ausserhalb 1..=5 oder n ausserhalb k..=7.
    UngueltigeSchwelle { k: u8, n: u8 },
    /// Es wurde gar kein Teil uebergeben.
    KeineTeile,
    /// Weniger Teile als die Schwelle verlangt.
    ZuWenigeTeile { vorhanden: usize, benoetigt: u8 },
    /// Zwei Teile tragen dieselbe Teilnummer (meist dasselbe Teil zweimal).
    DoppeltesTeil { x: u8 },
    /// Teile aus verschiedenen Saetzen (meist ein zurueckgezogener Satz).
    GemischteSaetze { erster: Satz, anderer: Satz },
    /// Ein Teil fuer die Mappe und eines fuer das Konto.
    GemischterUmfang { erster: Umfang, anderer: Umfang },
    /// Teile desselben Satzes mit verschiedener Schwelle k: eines ist
    /// beschaedigt oder nicht aus dieser Ausstellung.
    AbweichendeSchwelle { erwartet: u8, gefunden: u8 },
    /// Wie oben, fuer die Gesamtzahl n.
    AbweichendeAnzahl { erwartet: u8, gefunden: u8 },
    /// Mehr als k Teile, und eines davon passt nicht zu den anderen.
    Widerspruch { x: u8 },
}

/// Setzt `{name}` ein - genau wie die Uebersetzung in AETER
/// (`sprache::tt_mit`): erst den Satz uebersetzen, dann jeden Platzhalter
/// durch seinen Wert ersetzen.
fn einsetzen(satz: String, werte: &[(&str, &dyn fmt::Display)]) -> String {
    let mut s = satz;
    for (name, wert) in werte {
        s = s.replace(&format!("{{{name}}}"), &wert.to_string());
    }
    s
}

/// Gibt den deutschen Satz unveraendert zurueck (fuer `Display`).
fn deutsch(satz: &str) -> String {
    satz.to_string()
}

impl TeilungFehler {
    /// Die Meldung fuer den Menschen. `uebersetze` bekommt den deutschen Satz
    /// (mit Platzhaltern `{name}`) und gibt ihn in der Zielsprache zurueck;
    /// die Platzhalter werden danach eingesetzt. `Display` nimmt den
    /// deutschen Satz.
    pub fn meldung_mit(&self, uebersetze: &dyn Fn(&str) -> String) -> String {
        let tt = uebersetze;
        match self {
            TeilungFehler::UngueltigeSchwelle { k, n } => einsetzen(tt("{k} von {n} geht nicht: nötig sind 1 bis {K_MAX} Teile zum Öffnen und höchstens {N_MAX} Teile insgesamt."), &[("k", &k), ("n", &n), ("K_MAX", &K_MAX), ("N_MAX", &N_MAX)]),
            TeilungFehler::KeineTeile => tt("Es wurde noch kein Teil eingegeben."),
            TeilungFehler::ZuWenigeTeile { vorhanden, benoetigt } => einsetzen(tt("Es fehlen noch Teile: {vorhanden} eingegeben, {benoetigt} nötig."), &[("vorhanden", &vorhanden), ("benoetigt", &benoetigt)]),
            TeilungFehler::DoppeltesTeil { x } => einsetzen(tt("Teil {x} wurde zweimal eingegeben."), &[("x", &x)]),
            TeilungFehler::GemischteSaetze { erster, anderer } => einsetzen(tt("Die Teile gehören zu verschiedenen Sätzen ({erster} und {anderer}). Teile eines zurückgezogenen Satzes gelten nicht mehr."), &[("erster", &erster), ("anderer", &anderer)]),
            TeilungFehler::GemischterUmfang { .. } => tt("Ein Teil für die Mappe und ein Teil für den ganzen Kontozugang lassen sich nicht mischen."),
            TeilungFehler::AbweichendeSchwelle { .. } | TeilungFehler::AbweichendeAnzahl { .. } => tt("Die Teile tragen verschiedene Angaben, obwohl sie zum selben Satz gehören. Ein Teil ist vermutlich beschädigt."),
            TeilungFehler::Widerspruch { x } => einsetzen(tt("Teil {x} passt nicht zu den anderen Teilen. Bitte dieses Teil prüfen oder weglassen."), &[("x", &x)]),
        }
    }
}

impl fmt::Display for TeilungFehler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.meldung_mit(&deutsch))
    }
}

impl std::error::Error for TeilungFehler {}

/// Eine Stelle auf dem gedruckten Teil, so gezaehlt, wie ein Mensch sie
/// sieht.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stelle {
    /// Zeile 1..=3.
    pub zeile: u8,
    /// Gruppe in der Zeile: 0 = Kopf (`3-7K3Q`, nur in Zeile 1), sonst 1..=5.
    pub gruppe: u8,
    /// Zeichen in der Gruppe 1..=5. Im Kopf: 1 = Teilnummer, 2..=5 = Satz.
    pub zeichen: u8,
}

impl Stelle {
    /// Stelle zu einer Position im kanonischen Strom (0..70).
    fn von_position(p: usize) -> Option<Stelle> {
        let (z, (beginn, _)) = ZEILEN
            .iter()
            .enumerate()
            .find(|(_, (beginn, laenge))| p >= *beginn && p < beginn + laenge)?;
        let i = p - beginn;
        let (gruppe, zeichen) = if z == 0 {
            if i < KOPF_ZEICHEN {
                (0, i + 1)
            } else {
                ((i - KOPF_ZEICHEN) / 5 + 1, (i - KOPF_ZEICHEN) % 5 + 1)
            }
        } else {
            (i / 5 + 1, i % 5 + 1)
        };
        Some(Stelle { zeile: (z + 1) as u8, gruppe: gruppe as u8, zeichen: zeichen as u8 })
    }
}

impl Stelle {
    /// Die Stelle in Worten, wie bei `TeilungFehler::meldung_mit`.
    pub fn meldung_mit(&self, uebersetze: &dyn Fn(&str) -> String) -> String {
        let tt = uebersetze;
        if self.gruppe == 0 {
            if self.zeichen == 1 {
                einsetzen(tt("Zeile {n1}, Teilnummer vorn"), &[("n1", &self.zeile)])
            } else {
                einsetzen(tt("Zeile {n1}, Satzkennung Zeichen {n2}"), &[("n1", &self.zeile), ("n2", &(self.zeichen - 1))])
            }
        } else {
            format!("Zeile {}, Gruppe {}, Zeichen {}", self.zeile, self.gruppe, self.zeichen)
        }
    }
}

impl fmt::Display for Stelle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.meldung_mit(&deutsch))
    }
}

/// Warum ein eingetippter oder gescannter Text kein Teil ist. Alle Faelle
/// sind rein formal (ohne jede Kenntnis eines Kontos nachrechenbar) und
/// duerfen deshalb genau gemeldet werden. Keine Variante traegt Zeichen
/// des Teils; `Zeichen` nennt nur ein Zeichen, das NICHT im Alphabet steht.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EinleseFehler {
    /// Ein Zeichen, das in einem Teil nicht vorkommt (etwa U oder ä).
    Zeichen { zeichen: char, stelle: Option<Stelle> },
    /// Zu viele oder zu wenige Zeichen (Trenner nicht mitgezaehlt).
    Laenge { erwartet: usize, gefunden: usize },
    /// Pruefung fehlgeschlagen: vermutlich ein Tippfehler. `zeilen` nennt
    /// die Zeilen, deren Pruefzeichen nicht stimmen; `stellen` die Zeichen,
    /// die sich (bei genau einem Fehler in der Zeile) bestimmen liessen.
    /// Beide leer heisst: die Zeilen stimmen, die Gesamtpruefsumme nicht.
    Pruefsumme { zeilen: Vec<u8>, stellen: Vec<Stelle> },
    /// Ein Teil einer neueren Fassung von AETER.
    UnbekannteFassung { fassung: u8 },
    /// Ein Umfang, den diese Fassung nicht kennt.
    UnbekannterUmfang { code: u8 },
    /// Pruefsumme stimmt, aber k, n oder die Teilnummer sind unmoeglich.
    UngueltigeAngaben,
}

impl EinleseFehler {
    /// Die Meldung fuer den Menschen, wie bei `TeilungFehler::meldung_mit`.
    pub fn meldung_mit(&self, uebersetze: &dyn Fn(&str) -> String) -> String {
        let tt = uebersetze;
        match self {
            EinleseFehler::Zeichen { zeichen, stelle } => {
                let mut s = einsetzen(tt("Das Zeichen „{zeichen}“ kommt in einem Teil nicht vor"), &[("zeichen", &zeichen)]);
                match stelle {
                    Some(st) => s.push_str(&format!(" ({}).", st.meldung_mit(tt))),
                    None => s.push('.'),
                }
                s
            }
            EinleseFehler::Laenge { erwartet, gefunden } => einsetzen(tt("Ein Teil hat {erwartet} Zeichen, eingegeben sind {gefunden}. Fehlt eine Gruppe oder steht eine doppelt?"), &[("erwartet", &erwartet), ("gefunden", &gefunden)]),
            EinleseFehler::Pruefsumme { zeilen, stellen } => {
                let mut s = tt("Das Teil ist nicht richtig abgetippt.");
                if !stellen.is_empty() {
                    let liste: Vec<String> = stellen.iter().map(|st| st.meldung_mit(tt)).collect();
                    s.push_str(&einsetzen(tt(" Vermutlich falsch: {n1}."), &[("n1", &liste.join("; "))]));
                }
                let ohne_stelle: Vec<String> = zeilen
                    .iter()
                    .filter(|z| !stellen.iter().any(|st| st.zeile == **z))
                    .map(|z| z.to_string())
                    .collect();
                if !ohne_stelle.is_empty() {
                    s.push_str(&einsetzen(tt(" Bitte Zeile {n1} noch einmal vergleichen."), &[("n1", &ohne_stelle.join(" und "))]));
                }
                if zeilen.is_empty() {
                    s.push_str(&tt(" Bitte alle Gruppen noch einmal vergleichen."));
                }
                s
            }
            EinleseFehler::UnbekannteFassung { .. } => tt("Dieses Teil stammt aus einer neueren Fassung von AETER und lässt sich hier noch nicht lesen."),
            EinleseFehler::UnbekannterUmfang { .. } => tt("Dieses Teil gehört zu einem Zugang, den diese Fassung von AETER nicht kennt."),
            EinleseFehler::UngueltigeAngaben => tt("Das Teil ist beschädigt: Teilnummer oder Anzahl ergeben keinen Sinn."),
        }
    }
}

impl fmt::Display for EinleseFehler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.meldung_mit(&deutsch))
    }
}

impl std::error::Error for EinleseFehler {}

// ============================================================
// Das Teil
// ============================================================

/// Ein Teil eines geteilten Schluessels. Entsteht nur durch `zerlegen` oder
/// `Teil::einlesen`; beide pruefen alle Angaben, ein `Teil` ist also immer
/// in sich stimmig. `y` wird beim Verwerfen genullt.
#[derive(Clone)]
pub struct Teil {
    umfang: Umfang,
    satz: Satz,
    k: u8,
    n: u8,
    x: u8,
    y: Zeroizing<[u8; GEHEIM_BYTES]>,
}

impl fmt::Debug for Teil {
    /// Ohne y: ein Teil soll nie in einem Protokoll landen.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Teil")
            .field("umfang", &self.umfang)
            .field("satz", &self.satz)
            .field("k", &self.k)
            .field("n", &self.n)
            .field("x", &self.x)
            .field("y", &"<verborgen>")
            .finish()
    }
}

impl PartialEq for Teil {
    fn eq(&self, other: &Teil) -> bool {
        self.umfang == other.umfang
            && self.satz == other.satz
            && self.k == other.k
            && self.n == other.n
            && self.x == other.x
            && gleich_konstantzeitig(&self.y, &other.y)
    }
}

impl Eq for Teil {}

impl Teil {
    /// Wozu das Teil gehoert. Nach `einlesen` sofort abfragbar, damit die
    /// Oberflaeche "Das ist ein Teil fuer den ganzen Kontozugang" sagen kann.
    pub fn umfang(&self) -> Umfang {
        self.umfang
    }

    /// Satz-Kennung.
    pub fn satz(&self) -> Satz {
        self.satz
    }

    /// Schwelle: so viele Teile oeffnen.
    pub fn k(&self) -> u8 {
        self.k
    }

    /// So viele Teile wurden ausgestellt.
    pub fn n(&self) -> u8 {
        self.n
    }

    /// Teilnummer 1..=n ("Teil 2 von 3").
    pub fn nummer(&self) -> u8 {
        self.x
    }

    /// Die drei gedruckten Zeilen (siehe Moduldoku):
    /// `3-7K3Q XXXXX XXXXX XXXXX XXXXX`, `XXXXX ×5`, `XXXXX ×4`.
    pub fn zeilen(&self) -> [Zeroizing<String>; 3] {
        let s = self.symbole(FASSUNG);
        let mut zeilen: [Zeroizing<String>; 3] = Default::default();
        zeilen[0].push_str(&self.kopf_text());
        for (z, &(beginn, laenge)) in ZEILEN.iter().enumerate() {
            let zeile = &mut zeilen[z];
            zeile.reserve(laenge + 6);
            let start = if z == 0 { KOPF_ZEICHEN } else { beginn };
            for (i, &v) in s[start..beginn + laenge].iter().enumerate() {
                if i % 5 == 0 && !zeile.is_empty() {
                    zeile.push(' ');
                }
                zeile.push(CROCKFORD_ALPHABET[v as usize] as char);
            }
        }
        zeilen
    }

    /// Die Papierform als ein Text, Zeilen durch `\n` getrennt.
    pub fn als_text(&self) -> Zeroizing<String> {
        let zeilen = self.zeilen();
        let mut aus = Zeroizing::new(String::with_capacity(96));
        for (i, z) in zeilen.iter().enumerate() {
            if i > 0 {
                aus.push('\n');
            }
            aus.push_str(z);
        }
        aus
    }

    /// Inhalt fuer den QR-Code: derselbe Text in einer Zeile,
    /// `3-7K3Q-XXXXX-…-XXXXX` (84 Zeichen, nur Ziffern, Grossbuchstaben und
    /// `-` = alphanumerischer QR-Modus). `einlesen` liest ihn wie getippten
    /// Text.
    pub fn qr_inhalt(&self) -> Zeroizing<String> {
        let s = self.symbole(FASSUNG);
        let mut aus = String::with_capacity(84);
        aus.push_str(&self.kopf_text());
        for (i, &v) in s[KOPF_ZEICHEN..].iter().enumerate() {
            if i % 5 == 0 {
                aus.push('-');
            }
            aus.push(CROCKFORD_ALPHABET[v as usize] as char);
        }
        Zeroizing::new(aus)
    }

    /// Liest ein getipptes oder gescanntes Teil. Tolerant wie beim
    /// Wiederherstellungsschluessel: Gross/Klein egal, Leerzeichen,
    /// Zeilenumbrueche, Bindestriche, Punkte und Unterstriche werden
    /// uebergangen, O wird 0, I und L werden 1. U und alle anderen Zeichen
    /// werden gemeldet. Erst wenn Zeilenpruefzeichen und Gesamtpruefsumme
    /// stimmen, wird das Teil gebildet.
    pub fn einlesen(eingabe: &str) -> Result<Teil, EinleseFehler> {
        let mut s = Zeroizing::new([0u8; TEIL_ZEICHEN]);
        let mut anzahl = 0usize;
        for c in eingabe.chars() {
            if ist_trenner(c) {
                continue;
            }
            let wert = decode_crockford_char(c)
                .map_err(|_| EinleseFehler::Zeichen { zeichen: c, stelle: Stelle::von_position(anzahl) })?;
            if anzahl < TEIL_ZEICHEN {
                s[anzahl] = wert;
            }
            anzahl += 1;
        }
        if anzahl != TEIL_ZEICHEN {
            return Err(EinleseFehler::Laenge { erwartet: TEIL_ZEICHEN, gefunden: anzahl });
        }

        // 1. Zeilenpruefzeichen: findet einen Tippfehler und seine Stelle.
        let mut zeilen = Vec::new();
        let mut stellen = Vec::new();
        for (z, &(beginn, laenge)) in ZEILEN.iter().enumerate() {
            match zeile_pruefen(&s[beginn..beginn + laenge]) {
                ZeilenBefund::Stimmt => {}
                ZeilenBefund::EinZeichen(i) => {
                    zeilen.push((z + 1) as u8);
                    stellen.extend(Stelle::von_position(beginn + i));
                }
                ZeilenBefund::Mehrere => zeilen.push((z + 1) as u8),
            }
        }
        if !zeilen.is_empty() {
            return Err(EinleseFehler::Pruefsumme { zeilen, stellen });
        }

        // 2. Datenzeichen zu Bytes.
        let mut daten = Zeroizing::new(String::with_capacity(DATEN_ZEICHEN));
        for &(beginn, laenge) in DATEN_ABSCHNITTE.iter() {
            for &v in &s[beginn..beginn + laenge] {
                daten.push(CROCKFORD_ALPHABET[v as usize] as char);
            }
        }
        let ohne_hinweis = || EinleseFehler::Pruefsumme { zeilen: Vec::new(), stellen: Vec::new() };
        let nutz = decode_crockford(&daten, NUTZ_BYTES).map_err(|_| ohne_hinweis())?;
        // Kanonisch: die drei Fuellbits muessen null sein. Sonst gaebe es
        // zwei Schreibweisen desselben Teils.
        if *Zeroizing::new(encode_crockford(&nutz, DATEN_ZEICHEN)) != *daten {
            return Err(ohne_hinweis());
        }

        let fassung = nutz[0] >> 4;
        if fassung != FASSUNG {
            return Err(EinleseFehler::UnbekannteFassung { fassung });
        }
        let umfang_code = nutz[0] & 0x0F;
        let k = nutz[1] >> 4;
        let n = nutz[1] & 0x0F;
        let x = s[0];
        let satz = Satz::aus_symbolen(&s[1..KOPF_ZEICHEN]);
        let mut y = Zeroizing::new([0u8; GEHEIM_BYTES]);
        y.copy_from_slice(&nutz[2..NUTZ_BYTES]);

        // 3. Gesamtpruefsumme ueber alle Angaben.
        let erwartet = pruefwert(fassung, umfang_code, satz, k, n, x, &y);
        let gelesen = s[PRUEF_BEGINN..PRUEF_BEGINN + PRUEF_ZEICHEN]
            .iter()
            .fold(0u32, |acc, &v| (acc << 5) | u32::from(v));
        if erwartet != gelesen {
            return Err(ohne_hinweis());
        }

        let umfang = Umfang::aus_code(umfang_code)
            .ok_or(EinleseFehler::UnbekannterUmfang { code: umfang_code })?;
        if pruefe_schwelle(k, n).is_err() || x == 0 || x > n {
            return Err(EinleseFehler::UngueltigeAngaben);
        }
        Ok(Teil { umfang, satz, k, n, x, y })
    }

    fn kopf_text(&self) -> String {
        format!("{}-{}", CROCKFORD_ALPHABET[self.x as usize] as char, self.satz)
    }

    /// Der kanonische Zeichenstrom (70 Werte 0..32).
    fn symbole(&self, fassung: u8) -> Zeroizing<[u8; TEIL_ZEICHEN]> {
        kodieren(fassung, self.umfang.code(), self.satz, self.k, self.n, self.x, &self.y)
    }
}

/// Kodiert rohe Angaben in den kanonischen Zeichenstrom. Prueft nichts:
/// gueltige Werte stellt `Teil` sicher; die Tests bauen hiermit absichtlich
/// ungueltige Teile mit stimmigen Pruefzeichen.
fn kodieren(
    fassung: u8,
    umfang_code: u8,
    satz: Satz,
    k: u8,
    n: u8,
    x: u8,
    y: &[u8; GEHEIM_BYTES],
) -> Zeroizing<[u8; TEIL_ZEICHEN]> {
    let mut s = Zeroizing::new([0u8; TEIL_ZEICHEN]);
    s[0] = x & 0x1F;
    s[1..KOPF_ZEICHEN].copy_from_slice(&satz.symbole());

    let mut nutz = Zeroizing::new([0u8; NUTZ_BYTES]);
    nutz[0] = (fassung << 4) | (umfang_code & 0x0F);
    nutz[1] = (k << 4) | (n & 0x0F);
    nutz[2..].copy_from_slice(&y[..]);
    let daten = Zeroizing::new(encode_crockford(&nutz[..], DATEN_ZEICHEN));
    let mut werte = daten
        .chars()
        .map(|c| decode_crockford_char(c).expect("encode_crockford liefert nur Zeichen des Alphabets"));
    for &(beginn, laenge) in DATEN_ABSCHNITTE.iter() {
        for ziel in &mut s[beginn..beginn + laenge] {
            *ziel = werte.next().unwrap_or(0);
        }
    }

    let p = pruefwert(fassung, umfang_code, satz, k, n, x, y);
    for (i, ziel) in s[PRUEF_BEGINN..PRUEF_BEGINN + PRUEF_ZEICHEN].iter_mut().enumerate() {
        *ziel = ((p >> (5 * (PRUEF_ZEICHEN - 1 - i))) & 0x1F) as u8;
    }

    for &(beginn, laenge) in ZEILEN.iter() {
        zeile_pruefzeichen_setzen(&mut s[beginn..beginn + laenge]);
    }
    s
}

/// Trenner, die beim Einlesen uebergangen werden.
fn ist_trenner(c: char) -> bool {
    c.is_whitespace() || matches!(c, '-' | '\u{2010}' | '\u{2013}' | '\u{2014}' | '.' | '\u{00B7}' | '_')
}

/// 20 Bit SHA-256 ueber alle Angaben eines Teils (Fassung, Umfang, Satz, k,
/// n, x, y), mit Domaenentrennung.
fn pruefwert(fassung: u8, umfang_code: u8, satz: Satz, k: u8, n: u8, x: u8, y: &[u8; GEHEIM_BYTES]) -> u32 {
    let mut h = Sha256::new();
    h.update(PRUEF_DOMAENE);
    h.update([
        fassung,
        umfang_code,
        (satz.0 >> 16) as u8,
        (satz.0 >> 8) as u8,
        satz.0 as u8,
        k,
        n,
        x,
    ]);
    h.update(y);
    let d = h.finalize();
    ((u32::from(d[0]) << 12) | (u32::from(d[1]) << 4) | (u32::from(d[2]) >> 4)) & 0xF_FFFF
}

fn gleich_konstantzeitig(a: &[u8; GEHEIM_BYTES], b: &[u8; GEHEIM_BYTES]) -> bool {
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn pruefe_schwelle(k: u8, n: u8) -> Result<(), TeilungFehler> {
    if !(K_MIN..=K_MAX).contains(&k) || n < k || n > N_MAX {
        return Err(TeilungFehler::UngueltigeSchwelle { k, n });
    }
    Ok(())
}

// ============================================================
// Zerlegen und Zusammensetzen
// ============================================================

/// Zerlegt `geheimnis` in `n` Teile, von denen beliebige `k` es wieder
/// ergeben (k 1..=5, n k..=7). Die Koeffizienten kommen aus dem Zufall des
/// Betriebssystems. Die Teile tragen die Nummern 1..=n in dieser
/// Reihenfolge.
///
/// `k = 1` ist zulaessig, heisst aber: jedes Teil allein ist der Schluessel.
/// Die Oberflaeche muss das sagen.
pub fn zerlegen(
    geheimnis: &[u8; 32],
    k: u8,
    n: u8,
    umfang: Umfang,
    satz: Satz,
) -> Result<Vec<Teil>, TeilungFehler> {
    zerlegen_mit(&mut rand_core::OsRng, geheimnis, k, n, umfang, satz)
}

/// Wie `zerlegen`, mit einer frei waehlbaren Zufallsquelle (fuer feste
/// Testvektoren). Die Koeffizienten werden in EINEM Zug gezogen:
/// `koeff[j·(k−1) + (t−1)]` ist der Koeffizient von x^t fuer Byte j.
fn zerlegen_mit<R: RngCore + CryptoRng>(
    rng: &mut R,
    geheimnis: &[u8; 32],
    k: u8,
    n: u8,
    umfang: Umfang,
    satz: Satz,
) -> Result<Vec<Teil>, TeilungFehler> {
    pruefe_schwelle(k, n)?;
    let grad = usize::from(k - 1);
    let mut koeff = Zeroizing::new([0u8; GEHEIM_BYTES * (K_MAX as usize - 1)]);
    rng.fill_bytes(&mut koeff[..GEHEIM_BYTES * grad]);

    let mut teile = Vec::with_capacity(usize::from(n));
    for x in 1..=n {
        let mut y = Zeroizing::new([0u8; GEHEIM_BYTES]);
        for j in 0..GEHEIM_BYTES {
            // Horner: f(x) = a0 + x·(a1 + x·(a2 + …))
            let mut acc = 0u8;
            for t in (1..=grad).rev() {
                acc = gf_mul(acc ^ koeff[j * grad + (t - 1)], x);
            }
            y[j] = acc ^ geheimnis[j];
        }
        teile.push(Teil { umfang, satz, k, n, x, y });
    }
    Ok(teile)
}

/// Setzt das Geheimnis aus Teilen wieder zusammen. Reihenfolge egal.
///
/// Geprueft wird in dieser Reihenfolge (die erste zutreffende Meldung
/// gewinnt): keine Teile, gemischter Umfang, gemischte Saetze, abweichendes
/// k, abweichendes n, doppelte Teilnummer, zu wenige Teile. Bei MEHR als k
/// Teilen wird aus den ersten k gerechnet und jedes weitere damit
/// verglichen (`Widerspruch`).
///
/// Grenze: k Teile, die zum selben Satz gehoeren, aber manipuliert sind,
/// ergeben ein falsches Geheimnis, ohne dass das hier auffallen kann. Das
/// faengt erst das Entschluesseln (AEAD) beim Aufrufer.
pub fn zusammensetzen(teile: &[Teil]) -> Result<Zeroizing<[u8; 32]>, TeilungFehler> {
    let erstes = teile.first().ok_or(TeilungFehler::KeineTeile)?;
    for t in &teile[1..] {
        if t.umfang != erstes.umfang {
            return Err(TeilungFehler::GemischterUmfang { erster: erstes.umfang, anderer: t.umfang });
        }
    }
    for t in &teile[1..] {
        if t.satz != erstes.satz {
            return Err(TeilungFehler::GemischteSaetze { erster: erstes.satz, anderer: t.satz });
        }
    }
    for t in &teile[1..] {
        if t.k != erstes.k {
            return Err(TeilungFehler::AbweichendeSchwelle { erwartet: erstes.k, gefunden: t.k });
        }
        if t.n != erstes.n {
            return Err(TeilungFehler::AbweichendeAnzahl { erwartet: erstes.n, gefunden: t.n });
        }
    }
    for (i, t) in teile.iter().enumerate() {
        if teile[..i].iter().any(|frueher| frueher.x == t.x) {
            return Err(TeilungFehler::DoppeltesTeil { x: t.x });
        }
    }
    let k = usize::from(erstes.k);
    if teile.len() < k {
        return Err(TeilungFehler::ZuWenigeTeile { vorhanden: teile.len(), benoetigt: erstes.k });
    }

    let basis = &teile[..k];
    let geheimnis = interpolieren(basis, 0);
    for weiteres in &teile[k..] {
        let erwartet = interpolieren(basis, weiteres.x);
        if !gleich_konstantzeitig(&erwartet, &weiteres.y) {
            return Err(TeilungFehler::Widerspruch { x: weiteres.x });
        }
    }
    Ok(geheimnis)
}

/// Lagrange-Interpolation an der Stelle `z` (byteweise). Die Teilnummern
/// sind verschieden und nicht null; alle Nenner sind also umkehrbar.
fn interpolieren(punkte: &[Teil], z: u8) -> Zeroizing<[u8; GEHEIM_BYTES]> {
    let mut aus = Zeroizing::new([0u8; GEHEIM_BYTES]);
    for (i, pi) in punkte.iter().enumerate() {
        let mut zaehler = 1u8;
        let mut nenner = 1u8;
        for (j, pj) in punkte.iter().enumerate() {
            if i != j {
                // In GF(2^8) ist Subtraktion XOR.
                zaehler = gf_mul(zaehler, z ^ pj.x);
                nenner = gf_mul(nenner, pi.x ^ pj.x);
            }
        }
        let l = gf_mul(zaehler, gf_inv(nenner));
        for b in 0..GEHEIM_BYTES {
            aus[b] ^= gf_mul(l, pi.y[b]);
        }
    }
    aus
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---------- Testhilfen ----------

    /// Feste "Zufallsquelle": liefert immer dasselbe Byte. Nur hier als
    /// CryptoRng markiert, damit `zerlegen_mit` feste Testvektoren ergibt.
    struct FesterZufall(u8);

    impl RngCore for FesterZufall {
        fn next_u32(&mut self) -> u32 {
            u32::from_be_bytes([self.0; 4])
        }
        fn next_u64(&mut self) -> u64 {
            u64::from_be_bytes([self.0; 8])
        }
        fn fill_bytes(&mut self, ziel: &mut [u8]) {
            ziel.fill(self.0);
        }
        fn try_fill_bytes(&mut self, ziel: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(ziel);
            Ok(())
        }
    }
    impl CryptoRng for FesterZufall {}

    /// Zaehlende "Zufallsquelle": 0, 1, 2, …
    struct ZaehlerZufall(u8);

    impl RngCore for ZaehlerZufall {
        fn next_u32(&mut self) -> u32 {
            let mut b = [0u8; 4];
            self.fill_bytes(&mut b);
            u32::from_be_bytes(b)
        }
        fn next_u64(&mut self) -> u64 {
            let mut b = [0u8; 8];
            self.fill_bytes(&mut b);
            u64::from_be_bytes(b)
        }
        fn fill_bytes(&mut self, ziel: &mut [u8]) {
            for b in ziel {
                *b = self.0;
                self.0 = self.0.wrapping_add(1);
            }
        }
        fn try_fill_bytes(&mut self, ziel: &mut [u8]) -> Result<(), rand_core::Error> {
            self.fill_bytes(ziel);
            Ok(())
        }
    }
    impl CryptoRng for ZaehlerZufall {}

    fn zufallsgeheimnis() -> [u8; 32] {
        let mut g = [0u8; 32];
        rand_core::OsRng.fill_bytes(&mut g);
        g
    }

    /// Lehrbuch-Multiplikation mit Verzweigungen, als unabhaengige Referenz.
    fn referenz_mul(a: u8, b: u8, bits: u32, polynom: u16) -> u8 {
        let mut r: u16 = 0;
        for i in 0..bits {
            if (b >> i) & 1 == 1 {
                r ^= u16::from(a) << i;
            }
        }
        for i in (bits..2 * bits).rev() {
            if (r >> i) & 1 == 1 {
                r ^= polynom << (i - bits);
            }
        }
        r as u8
    }

    fn kombinationen(n: usize, k: usize) -> Vec<Vec<usize>> {
        fn rek(start: usize, n: usize, k: usize, akt: &mut Vec<usize>, aus: &mut Vec<Vec<usize>>) {
            if akt.len() == k {
                aus.push(akt.clone());
                return;
            }
            for i in start..n {
                akt.push(i);
                rek(i + 1, n, k, akt, aus);
                akt.pop();
            }
        }
        let mut aus = Vec::new();
        rek(0, n, k, &mut Vec::new(), &mut aus);
        aus
    }

    fn text_aus(s: &[u8]) -> String {
        s.iter().map(|&v| CROCKFORD_ALPHABET[v as usize] as char).collect()
    }

    fn satz_7k3q() -> Satz {
        Satz::aus_wert(0x3CC77).unwrap()
    }

    fn musterteil() -> Teil {
        let g: [u8; 32] = core::array::from_fn(|i| i as u8);
        zerlegen_mit(&mut ZaehlerZufall(0), &g, 2, 3, Umfang::Mappe, satz_7k3q()).unwrap().remove(1)
    }

    // ---------- GF(2^8) ----------

    #[test]
    fn gf_mul_bekannte_werte_aus_dem_aes_feld() {
        assert_eq!(gf_mul(0x53, 0xCA), 0x01);
        assert_eq!(gf_mul(0xCA, 0x53), 0x01);
        // FIPS-197, Abschnitt 4.2.
        assert_eq!(gf_mul(0x57, 0x83), 0xC1);
        assert_eq!(gf_mul(0x57, 0x13), 0xFE);
        assert_eq!(gf_mul(0x02, 0x80), 0x1B);
        assert_eq!(gf_mul(0x00, 0xFF), 0x00);
        assert_eq!(gf_mul(0x01, 0xAB), 0xAB);
    }

    #[test]
    fn gf_mul_stimmt_mit_referenz_fuer_alle_paare() {
        for a in 0..=255u8 {
            for b in 0..=255u8 {
                assert_eq!(gf_mul(a, b), referenz_mul(a, b, 8, 0x11B), "{a:#04x}·{b:#04x}");
            }
        }
    }

    #[test]
    fn gf_inverse_fuer_alle_elemente() {
        assert_eq!(gf_inv(0x53), 0xCA);
        assert_eq!(gf_inv(0xCA), 0x53);
        assert_eq!(gf_inv(0x01), 0x01);
        assert_eq!(gf_inv(0x00), 0x00);
        for a in 1..=255u8 {
            assert_eq!(gf_mul(a, gf_inv(a)), 1, "{a:#04x}");
        }
    }

    #[test]
    fn gf_gesetze_stichprobe() {
        for a in (0..=255u8).step_by(7) {
            for b in (0..=255u8).step_by(11) {
                for c in (0..=255u8).step_by(13) {
                    assert_eq!(gf_mul(a, b ^ c), gf_mul(a, b) ^ gf_mul(a, c));
                    assert_eq!(gf_mul(gf_mul(a, b), c), gf_mul(a, gf_mul(b, c)));
                }
            }
        }
    }

    // ---------- GF(32) und Zeilenpruefzeichen ----------

    #[test]
    fn gf32_stimmt_mit_referenz_und_alpha_ist_primitiv() {
        for a in 0..32u8 {
            for b in 0..32u8 {
                assert_eq!(gf32_mul(a, b), referenz_mul(a, b, 5, 0x25));
            }
        }
        for a in 1..32u8 {
            assert_eq!(gf32_mul(a, gf32_inv(a)), 1);
        }
        // α = 2 hat Ordnung 31: alle 31 Potenzen verschieden.
        let mut w = 1u8;
        let mut gesehen = std::collections::HashSet::new();
        for _ in 0..31 {
            assert!(gesehen.insert(w));
            w = gf32_mul(w, 2);
        }
        assert_eq!(w, 1);
    }

    #[test]
    fn zeilen_eines_gueltigen_teils_haben_null_syndrome() {
        let t = musterteil();
        let s = t.symbole(FASSUNG);
        for &(beginn, laenge) in ZEILEN.iter() {
            assert!(laenge <= 31);
            assert_eq!(zeile_syndrome(&s[beginn..beginn + laenge]), (0, 0));
        }
        // Aufteilung: 5 Kopf + 55 Daten + 4 Pruefsumme + 3·2 Zeilenpruefzeichen.
        let daten: usize = DATEN_ABSCHNITTE.iter().map(|(_, l)| l).sum();
        assert_eq!(daten, DATEN_ZEICHEN);
        assert_eq!(KOPF_ZEICHEN + DATEN_ZEICHEN + PRUEF_ZEICHEN + 6, TEIL_ZEICHEN);
    }

    // ---------- Zerlegen und Zusammensetzen ----------

    #[test]
    fn rundreise_fuer_alle_k_und_n_mit_jeder_k_teilmenge() {
        let mut faelle = 0;
        for k in K_MIN..=K_MAX {
            for n in k..=N_MAX {
                let g = zufallsgeheimnis();
                let satz = Satz::neu();
                let teile = zerlegen(&g, k, n, Umfang::Mappe, satz).unwrap();
                assert_eq!(teile.len(), usize::from(n));
                for (i, t) in teile.iter().enumerate() {
                    assert_eq!(t.nummer() as usize, i + 1);
                    assert_eq!((t.k(), t.n(), t.satz(), t.umfang()), (k, n, satz, Umfang::Mappe));
                    // Papier- und QR-Form ergeben dasselbe Teil.
                    assert_eq!(&Teil::einlesen(&t.als_text()).unwrap(), t);
                    assert_eq!(&Teil::einlesen(&t.qr_inhalt()).unwrap(), t);
                }
                for auswahl in kombinationen(usize::from(n), usize::from(k)) {
                    let mut teilmenge: Vec<Teil> = auswahl.iter().map(|&i| teile[i].clone()).collect();
                    assert_eq!(*zusammensetzen(&teilmenge).unwrap(), g, "k={k} n={n} {auswahl:?}");
                    teilmenge.reverse();
                    assert_eq!(*zusammensetzen(&teilmenge).unwrap(), g);
                    faelle += 1;
                }
                // Alle n zusammen: die ueberzaehligen werden gegengeprueft.
                assert_eq!(*zusammensetzen(&teile).unwrap(), g);
                if k > 1 {
                    for auswahl in kombinationen(usize::from(n), usize::from(k - 1)) {
                        let teilmenge: Vec<Teil> = auswahl.iter().map(|&i| teile[i].clone()).collect();
                        assert_eq!(
                            zusammensetzen(&teilmenge).unwrap_err(),
                            TeilungFehler::ZuWenigeTeile { vorhanden: usize::from(k - 1), benoetigt: k }
                        );
                    }
                }
            }
        }
        // Σ über k=1..5, n=k..7 von C(n,k) = 28 + 56 + 70 + 56 + 28.
        assert_eq!(faelle, 238);
    }

    #[test]
    fn k_gleich_eins_jedes_teil_ist_der_schluessel() {
        let g = zufallsgeheimnis();
        let teile = zerlegen(&g, 1, 4, Umfang::Mappe, Satz::neu()).unwrap();
        for t in &teile {
            assert_eq!(*t.y, g);
            assert_eq!(*zusammensetzen(std::slice::from_ref(t)).unwrap(), g);
        }
    }

    #[test]
    fn koeffizienten_kommen_aus_dem_zufall() {
        let g = [0x11u8; 32];
        let satz = Satz::neu();
        let a = zerlegen(&g, 2, 3, Umfang::Mappe, satz).unwrap();
        let b = zerlegen(&g, 2, 3, Umfang::Mappe, satz).unwrap();
        assert_ne!(*a[0].y, *b[0].y, "zwei Zerlegungen desselben Geheimnisses muessen verschieden sein");
        assert_ne!(*a[0].y, g, "bei k=2 darf ein Teil nicht das Geheimnis sein");
    }

    #[test]
    fn ungueltige_schwellen_werden_abgelehnt() {
        let g = [0u8; 32];
        for (k, n) in [(0, 3), (6, 7), (3, 2), (2, 8), (5, 4), (0, 0), (1, 0)] {
            assert_eq!(
                zerlegen(&g, k, n, Umfang::Mappe, Satz::neu()).unwrap_err(),
                TeilungFehler::UngueltigeSchwelle { k, n },
                "k={k} n={n}"
            );
        }
        assert!(zerlegen(&g, 5, 7, Umfang::Mappe, Satz::neu()).is_ok());
        assert!(zerlegen(&g, 1, 1, Umfang::Mappe, Satz::neu()).is_ok());
    }

    // ---------- k − 1 Teile verraten nichts ----------

    /// Fuer ein festes Paar aus k − 1 = 1 Teil: Unter allen 65 536 Polynomen
    /// vom Grad <= 1 passt zu JEDEM der 256 moeglichen Geheimnisbytes genau
    /// eines. Das Teil schliesst also kein Geheimnis aus und bevorzugt keines.
    #[test]
    fn ein_teil_bei_k2_erklaert_jedes_geheimnis_genau_einmal() {
        let teile = zerlegen(&zufallsgeheimnis(), 2, 3, Umfang::Mappe, Satz::neu()).unwrap();
        for t in &teile {
            for byte in [0usize, 17, 31] {
                let (x, y) = (t.x, t.y[byte]);
                let mut treffer = [0u32; 256];
                for a0 in 0..=255u8 {
                    for a1 in 0..=255u8 {
                        if a0 ^ gf_mul(a1, x) == y {
                            treffer[usize::from(a0)] += 1;
                        }
                    }
                }
                assert!(treffer.iter().all(|&z| z == 1), "x={x} byte={byte}");
            }
        }
    }

    /// Dasselbe fuer k = 3 mit zwei festen Teilen: alle 2^24 Polynome vom
    /// Grad <= 2 durchprobiert, zu jedem der 256 Geheimnisbytes passt genau
    /// eines.
    #[test]
    fn zwei_teile_bei_k3_erklaeren_jedes_geheimnis_genau_einmal() {
        let teile = zerlegen(&zufallsgeheimnis(), 3, 5, Umfang::Mappe, Satz::neu()).unwrap();
        let (p, q) = (&teile[1], &teile[4]); // x = 2 und x = 5
        let byte = 9;
        let (xp, yp, xq, yq) = (p.x, p.y[byte], q.x, q.y[byte]);
        // Tabellen sind hier erlaubt: das ist die Probe, nicht die Rechnung.
        let mal = |a: u8, b: u8| gf_mul(a, b);
        let a1_bei: Vec<(u8, u8)> = (0..=255u8).map(|a1| (mal(a1, xp), mal(a1, xq))).collect();
        let (xp2, xq2) = (mal(xp, xp), mal(xq, xq));
        let a2_bei: Vec<(u8, u8)> = (0..=255u8).map(|a2| (mal(a2, xp2), mal(a2, xq2))).collect();
        let mut treffer = [0u32; 256];
        for a0 in 0..=255u8 {
            for &(p1, q1) in &a1_bei {
                for &(p2, q2) in &a2_bei {
                    if a0 ^ p1 ^ p2 == yp && a0 ^ q1 ^ q2 == yq {
                        treffer[usize::from(a0)] += 1;
                    }
                }
            }
        }
        assert!(treffer.iter().all(|&z| z == 1));
    }

    /// Fuer k = 4 und 5 ist Durchprobieren zu teuer (2^32 bzw. 2^40). Gezeigt
    /// wird: Jede der 256 Ergaenzungen (0, s) ergibt zusammen mit den k − 1
    /// Teilen ein Polynom, und diese 256 Polynome sind verschieden (sie
    /// sagen an einer weiteren Stelle 256 verschiedene Werte voraus). Dass
    /// es je s nur EINES gibt, folgt aus der Eindeutigkeit der Interpolation
    /// (Vandermonde); die Faelle k = 2 und k = 3 oben zeigen es ausgezaehlt.
    #[test]
    fn k_minus_eins_teile_lassen_bei_k4_und_k5_jedes_geheimnis_zu() {
        for k in [4u8, 5] {
            let teile = zerlegen(&zufallsgeheimnis(), k, 7, Umfang::Mappe, Satz::neu()).unwrap();
            let bekannt = &teile[..usize::from(k - 1)];
            let mut vorhersagen = std::collections::HashSet::new();
            for s in 0..=255u8 {
                let mut punkte: Vec<Teil> = bekannt.to_vec();
                let mut kunst = bekannt[0].clone();
                kunst.x = 0;
                kunst.y = Zeroizing::new([s; 32]);
                punkte.push(kunst);
                // Das Polynom geht durch alle bekannten Teile …
                for t in bekannt {
                    assert_eq!(*interpolieren(&punkte, t.x), *t.y);
                }
                // … und sagt fuer Teil 7 je s etwas anderes voraus.
                assert!(vorhersagen.insert(interpolieren(&punkte, 7)[0]));
            }
            assert_eq!(vorhersagen.len(), 256);
        }
    }

    // ---------- Feste Testvektoren ----------

    /// Von Hand nachrechenbar: Geheimnis 0x53 in jedem Byte, jeder
    /// Koeffizient 0xCA (feste Zufallsquelle).
    /// k = 2: f(x) = 0x53 + 0xCA·x
    ///   f(1) = 0x53 ^ 0xCA = 0x99
    ///   f(2) = 0x53 ^ 0x8F = 0xDC   (0xCA·2 = 0x194 ^ 0x11B = 0x8F)
    ///   f(3) = 0x53 ^ 0x45 = 0x16   (0xCA·3 = 0x8F ^ 0xCA = 0x45)
    /// k = 3: f(x) = 0x53 + 0xCA·x + 0xCA·x²
    ///   f(1) = 0x53, f(2) = f(3) = 0x53 ^ 0xCA·6 = 0xD9 (x + x² = 6 fuer x = 2 und 3)
    #[test]
    fn feste_vektoren_von_hand() {
        let g = [0x53u8; 32];
        let t = zerlegen_mit(&mut FesterZufall(0xCA), &g, 2, 3, Umfang::Mappe, satz_7k3q()).unwrap();
        assert_eq!(*t[0].y, [0x99; 32]);
        assert_eq!(*t[1].y, [0xDC; 32]);
        assert_eq!(*t[2].y, [0x16; 32]);
        assert_eq!(*zusammensetzen(&t[1..]).unwrap(), g);

        let t = zerlegen_mit(&mut FesterZufall(0xCA), &g, 3, 3, Umfang::Mappe, satz_7k3q()).unwrap();
        assert_eq!(*t[0].y, [0x53; 32]);
        assert_eq!(*t[1].y, [0xD9; 32]);
        assert_eq!(*t[2].y, [0xD9; 32]);
        assert_eq!(*zusammensetzen(&t).unwrap(), g);
    }

    /// Die Papierform ist eingefroren: Ein Blatt liegt Jahre in einer
    /// Schublade und muss von jeder spaeteren Fassung gelesen werden. Wer
    /// diesen Text aendern muss, bricht ausgedruckte Teile.
    ///
    /// Von Hand pruefbar ist der Anfang: Kopf `2-7K3Q` (Teil 2, Satz
    /// 0x3CC77), dann Byte 0 = 0x11 (Fassung 1, Mappe), Byte 1 = 0x23 (k 2,
    /// n 3): 00010 00100 10001 1… = `2 4 H`.
    #[test]
    fn papierform_ist_eingefroren() {
        let t = musterteil();
        let zeilen = t.zeilen();
        assert!(zeilen[0].starts_with("2-7K3Q 24H"), "{}", *zeilen[0]);
        assert_eq!(
            [zeilen[0].as_str(), zeilen[1].as_str(), zeilen[2].as_str()],
            [
                "2-7K3Q 24HG0 0R60M 60Y2G 930F0",
                "DHW78 M2W91 2C1K6 RTKRF ST74H",
                "4M2PB HD4GK J488Y VFGV3",
            ]
        );
        assert_eq!(t.qr_inhalt().len(), 84);
        assert!(t.qr_inhalt().chars().all(|c| c.is_ascii_digit() || c.is_ascii_uppercase() || c == '-'));
    }

    // ---------- Einlesen ----------

    #[test]
    fn jeder_einzelne_tippfehler_wird_erkannt_und_verortet() {
        let t = musterteil();
        let s = t.symbole(FASSUNG);
        let mut geprueft = 0;
        for p in 0..TEIL_ZEICHEN {
            let erwartete_stelle = Stelle::von_position(p).unwrap();
            for v in 0..32u8 {
                if v == s[p] {
                    continue;
                }
                let mut falsch = *s;
                falsch[p] = v;
                match Teil::einlesen(&text_aus(&falsch)) {
                    Err(EinleseFehler::Pruefsumme { zeilen, stellen }) => {
                        assert_eq!(zeilen, vec![erwartete_stelle.zeile], "p={p}");
                        assert_eq!(stellen, vec![erwartete_stelle], "p={p} v={v}");
                    }
                    anders => panic!("p={p} v={v}: {anders:?}"),
                }
                geprueft += 1;
            }
        }
        assert_eq!(geprueft, TEIL_ZEICHEN * 31);
    }

    #[test]
    fn vertauschte_nachbarn_und_doppelfehler_werden_erkannt() {
        let t = musterteil();
        let s = t.symbole(FASSUNG);
        for p in 0..TEIL_ZEICHEN - 1 {
            if s[p] == s[p + 1] {
                continue;
            }
            let mut falsch = *s;
            falsch.swap(p, p + 1);
            assert!(
                matches!(Teil::einlesen(&text_aus(&falsch)), Err(EinleseFehler::Pruefsumme { ref zeilen, .. }) if !zeilen.is_empty()),
                "Vertauschung bei {p}"
            );
        }
        // Zwei Fehler in derselben Zeile: sicher erkannt, Zeile genannt.
        for &(beginn, laenge) in ZEILEN.iter() {
            for i in 0..laenge {
                for j in (i + 1)..laenge {
                    let mut falsch = *s;
                    falsch[beginn + i] ^= 0x01;
                    falsch[beginn + j] ^= 0x10;
                    let zeile = Stelle::von_position(beginn).unwrap().zeile;
                    match Teil::einlesen(&text_aus(&falsch)) {
                        Err(EinleseFehler::Pruefsumme { zeilen, .. }) => assert_eq!(zeilen, vec![zeile]),
                        anders => panic!("{i}/{j}: {anders:?}"),
                    }
                }
            }
        }
    }

    #[test]
    fn falsche_gesamtpruefsumme_bei_stimmenden_zeilen() {
        let t = musterteil();
        let mut s = t.symbole(FASSUNG);
        s[PRUEF_BEGINN] ^= 1;
        let (beginn, laenge) = ZEILEN[2];
        zeile_pruefzeichen_setzen(&mut s[beginn..beginn + laenge]);
        assert_eq!(
            Teil::einlesen(&text_aus(&s[..])).unwrap_err(),
            EinleseFehler::Pruefsumme { zeilen: vec![], stellen: vec![] }
        );
    }

    #[test]
    fn fuellbits_muessen_null_sein() {
        let t = musterteil();
        let mut s = t.symbole(FASSUNG);
        // Letztes Datenzeichen (Stelle 63): die unteren 3 Bit sind Fuellung.
        s[63] ^= 0b001;
        let (beginn, laenge) = ZEILEN[2];
        zeile_pruefzeichen_setzen(&mut s[beginn..beginn + laenge]);
        assert_eq!(
            Teil::einlesen(&text_aus(&s[..])).unwrap_err(),
            EinleseFehler::Pruefsumme { zeilen: vec![], stellen: vec![] }
        );
    }

    #[test]
    fn einlesen_ist_tolerant_wie_beim_wiederherstellungsschluessel() {
        let t = musterteil();
        let text = t.als_text().to_string();
        let varianten = [
            text.to_lowercase(),
            text.replace(' ', ""),
            text.replace('\n', " "),
            text.replace(' ', "-"),
            text.replace(' ', "."),
            text.replace(' ', " \u{2013} "),
            text.replace('0', "O").replace('1', "I"),
            text.replace('1', "l").to_lowercase(),
            format!("  {}\r\n", text.replace('\n', "\r\n")),
            t.qr_inhalt().to_string(),
            t.qr_inhalt().replace('-', ""),
        ];
        for v in varianten {
            assert_eq!(Teil::einlesen(&v).unwrap(), t, "{v}");
        }
    }

    #[test]
    fn fremde_zeichen_und_falsche_laenge() {
        let t = musterteil();
        let kompakt = t.qr_inhalt().replace('-', "");
        // U kommt im Alphabet nicht vor und wird nicht umgedeutet.
        let mut mit_u = kompakt.clone();
        mit_u.replace_range(10..11, "U");
        assert_eq!(
            Teil::einlesen(&mit_u).unwrap_err(),
            EinleseFehler::Zeichen { zeichen: 'U', stelle: Stelle::von_position(10) }
        );
        assert!(matches!(Teil::einlesen("2-7K3Q ä"), Err(EinleseFehler::Zeichen { zeichen: 'ä', .. })));
        assert_eq!(
            Teil::einlesen(&kompakt[..69]).unwrap_err(),
            EinleseFehler::Laenge { erwartet: 70, gefunden: 69 }
        );
        assert_eq!(
            Teil::einlesen(&format!("{kompakt}A")).unwrap_err(),
            EinleseFehler::Laenge { erwartet: 70, gefunden: 71 }
        );
        assert_eq!(Teil::einlesen("").unwrap_err(), EinleseFehler::Laenge { erwartet: 70, gefunden: 0 });
    }

    #[test]
    fn konto_teil_wird_als_solches_erkannt() {
        let teile = zerlegen(&zufallsgeheimnis(), 2, 3, Umfang::Konto, Satz::neu()).unwrap();
        let gelesen = Teil::einlesen(&teile[0].als_text()).unwrap();
        assert_eq!(gelesen.umfang(), Umfang::Konto);
        // Derselbe Inhalt als Mappe hat eine andere Pruefsumme: der Umfang
        // ist mitgeprueft, nicht nur mitgeschrieben.
        let mappe = kodieren(FASSUNG, Umfang::Mappe.code(), teile[0].satz, 2, 3, 1, &teile[0].y);
        let konto = teile[0].symbole(FASSUNG);
        assert_ne!(mappe[PRUEF_BEGINN..PRUEF_BEGINN + PRUEF_ZEICHEN], konto[PRUEF_BEGINN..PRUEF_BEGINN + PRUEF_ZEICHEN]);
    }

    #[test]
    fn unbekannte_fassung_umfang_und_unmoegliche_angaben() {
        let t = musterteil();
        let roh = |fassung: u8, umfang: u8, k: u8, n: u8, x: u8| {
            text_aus(&kodieren(fassung, umfang, t.satz, k, n, x, &t.y)[..])
        };
        assert_eq!(Teil::einlesen(&roh(2, 1, 2, 3, 2)).unwrap_err(), EinleseFehler::UnbekannteFassung { fassung: 2 });
        assert_eq!(Teil::einlesen(&roh(1, 3, 2, 3, 2)).unwrap_err(), EinleseFehler::UnbekannterUmfang { code: 3 });
        assert_eq!(Teil::einlesen(&roh(1, 0, 2, 3, 2)).unwrap_err(), EinleseFehler::UnbekannterUmfang { code: 0 });
        for (k, n, x) in [(2, 3, 4), (2, 3, 0), (0, 3, 1), (6, 7, 1), (3, 2, 1), (2, 8, 1)] {
            assert_eq!(
                Teil::einlesen(&roh(1, 1, k, n, x)).unwrap_err(),
                EinleseFehler::UngueltigeAngaben,
                "k={k} n={n} x={x}"
            );
        }
        assert_eq!(Teil::einlesen(&roh(1, 1, 2, 3, 2)).unwrap(), t);
    }

    // ---------- Mischen ----------

    #[test]
    fn mischen_wird_abgelehnt() {
        let g = zufallsgeheimnis();
        let satz = Satz::aus_wert(0x12345).unwrap();
        let anderer_satz = Satz::aus_wert(0x54321).unwrap();
        let a = zerlegen(&g, 2, 3, Umfang::Mappe, satz).unwrap();

        assert_eq!(zusammensetzen(&[]).unwrap_err(), TeilungFehler::KeineTeile);

        let b = zerlegen(&g, 2, 3, Umfang::Mappe, anderer_satz).unwrap();
        assert_eq!(
            zusammensetzen(&[a[0].clone(), b[1].clone()]).unwrap_err(),
            TeilungFehler::GemischteSaetze { erster: satz, anderer: anderer_satz }
        );

        let konto = zerlegen(&g, 2, 3, Umfang::Konto, satz).unwrap();
        assert_eq!(
            zusammensetzen(&[a[0].clone(), konto[1].clone()]).unwrap_err(),
            TeilungFehler::GemischterUmfang { erster: Umfang::Mappe, anderer: Umfang::Konto }
        );
        // Der Umfang gewinnt vor dem Satz: das ist die verstaendlichere Meldung.
        let konto_fremd = zerlegen(&g, 2, 3, Umfang::Konto, anderer_satz).unwrap();
        assert!(matches!(
            zusammensetzen(&[a[0].clone(), konto_fremd[1].clone()]).unwrap_err(),
            TeilungFehler::GemischterUmfang { .. }
        ));

        let k3 = zerlegen(&g, 3, 3, Umfang::Mappe, satz).unwrap();
        assert_eq!(
            zusammensetzen(&[a[0].clone(), k3[1].clone()]).unwrap_err(),
            TeilungFehler::AbweichendeSchwelle { erwartet: 2, gefunden: 3 }
        );
        let n4 = zerlegen(&g, 2, 4, Umfang::Mappe, satz).unwrap();
        assert_eq!(
            zusammensetzen(&[a[0].clone(), n4[1].clone()]).unwrap_err(),
            TeilungFehler::AbweichendeAnzahl { erwartet: 3, gefunden: 4 }
        );

        assert_eq!(
            zusammensetzen(&[a[0].clone(), a[0].clone()]).unwrap_err(),
            TeilungFehler::DoppeltesTeil { x: 1 }
        );
        let fremd = zerlegen(&zufallsgeheimnis(), 2, 3, Umfang::Mappe, satz).unwrap();
        assert_eq!(
            zusammensetzen(&[a[1].clone(), fremd[1].clone()]).unwrap_err(),
            TeilungFehler::DoppeltesTeil { x: 2 }
        );
        assert_eq!(
            zusammensetzen(&[a[0].clone()]).unwrap_err(),
            TeilungFehler::ZuWenigeTeile { vorhanden: 1, benoetigt: 2 }
        );
        // Mehr als k Teile, eines aus einer anderen Zerlegung mit gleichem Satz.
        assert_eq!(
            zusammensetzen(&[a[0].clone(), a[1].clone(), fremd[2].clone()]).unwrap_err(),
            TeilungFehler::Widerspruch { x: 3 }
        );
    }

    // ---------- Satz, Umfang, Anzeige ----------

    #[test]
    fn satz_kennung_hat_20_bit_und_vier_zeichen() {
        let s = satz_7k3q();
        assert_eq!(s.to_string(), "7K3Q");
        assert_eq!(Satz::lesen("7k3q"), Some(s));
        assert_eq!(Satz::lesen(" 7-K 3-Q "), Some(s));
        assert_eq!(Satz::lesen("7K3"), None);
        assert_eq!(Satz::lesen("7K3QQ"), None);
        assert_eq!(Satz::lesen("7K3U"), None);
        assert_eq!(Satz::lesen("OIL0").map(|s| s.wert()), Some(0b00000_00001_00001_00000));
        assert_eq!(Satz::aus_wert(0x10_0000), None);
        assert_eq!(Satz::aus_wert(0xF_FFFF).unwrap().to_string(), "ZZZZ");
        assert_eq!(Satz::aus_wert(0).unwrap().to_string(), "0000");
        for _ in 0..64 {
            let neu = Satz::neu();
            assert!(neu.wert() <= 0xF_FFFF);
            assert_eq!(Satz::lesen(&neu.to_string()), Some(neu));
        }
        assert_eq!(Satz::neu_mit(&mut FesterZufall(0xFF)).wert(), 0xF_FFFF);
    }

    #[test]
    fn umfang_kennung_rundreise() {
        for u in [Umfang::Mappe, Umfang::Konto] {
            assert_eq!(Umfang::aus_kennung(u.kennung()), Some(u));
            assert_eq!(Umfang::aus_code(u.code()), Some(u));
        }
        assert_eq!(Umfang::aus_kennung("Mappe"), None);
        assert_eq!(Umfang::aus_code(0), None);
    }

    #[test]
    fn stellen_werden_wie_auf_dem_blatt_gezaehlt() {
        assert_eq!(Stelle::von_position(0), Some(Stelle { zeile: 1, gruppe: 0, zeichen: 1 }));
        assert_eq!(Stelle::von_position(4), Some(Stelle { zeile: 1, gruppe: 0, zeichen: 5 }));
        assert_eq!(Stelle::von_position(5), Some(Stelle { zeile: 1, gruppe: 1, zeichen: 1 }));
        assert_eq!(Stelle::von_position(24), Some(Stelle { zeile: 1, gruppe: 4, zeichen: 5 }));
        assert_eq!(Stelle::von_position(25), Some(Stelle { zeile: 2, gruppe: 1, zeichen: 1 }));
        assert_eq!(Stelle::von_position(49), Some(Stelle { zeile: 2, gruppe: 5, zeichen: 5 }));
        assert_eq!(Stelle::von_position(50), Some(Stelle { zeile: 3, gruppe: 1, zeichen: 1 }));
        assert_eq!(Stelle::von_position(69), Some(Stelle { zeile: 3, gruppe: 4, zeichen: 5 }));
        assert_eq!(Stelle::von_position(70), None);
        // Die gedruckten Zeilen haben genau diese Gruppen.
        let z = musterteil().zeilen();
        assert_eq!(z[0].split(' ').count(), 5); // Kopf + 4
        assert_eq!(z[1].split(' ').count(), 5);
        assert_eq!(z[2].split(' ').count(), 4);
        assert_eq!(
            Stelle { zeile: 2, gruppe: 3, zeichen: 4 }.to_string(),
            "Zeile 2, Gruppe 3, Zeichen 4"
        );
    }

    #[test]
    fn meldungen_tragen_kein_geheimes_material() {
        let t = musterteil();
        let debug = format!("{t:?}");
        assert!(debug.contains("verborgen"));
        let text = t.als_text();
        for gruppe in text.split(|c: char| c == ' ' || c == '\n').skip(1) {
            assert!(!debug.contains(gruppe), "{gruppe} steht im Debug-Text");
        }
        // Fehlermeldung bei einem Tippfehler nennt die Stelle, nicht die Zeichen.
        let mut s = t.symbole(FASSUNG);
        s[30] ^= 3;
        let meldung = Teil::einlesen(&text_aus(&s[..])).unwrap_err().to_string();
        assert!(meldung.contains("Zeile 2, Gruppe 2, Zeichen 1"), "{meldung}");
        assert!(!meldung.contains(&text_aus(&s[25..30])));
    }
}
