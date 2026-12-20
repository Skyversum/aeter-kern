//! ChaCha20-Poly1305 fuer AETER, als eigene Kiste (24.10.2026).
//!
//! WARUM EINE EIGENE KISTE: Die eigentliche Arbeit von `chacha20poly1305`
//! steckt in generischem Code, und generischer Code wird in der Kiste
//! uebersetzt, die ihn AUFRUFT - bisher also im einbindenden Programm mit dessen
//! Optimierungsstufe (Entwicklungsbau 1, Freigabebau "s"). Gemessen an 200 MB:
//!
//!   opt-level "s"   ~420 MB/s   (Freigabebau bis heute)
//!   opt-level 1      ~22 MB/s   (Entwicklungsbau bis heute)
//!   opt-level 3    ~1050 MB/s
//!
//! Die Funktionen hier sind NICHT generisch und nicht `#[inline]`: Sie werden
//! in dieser Kiste uebersetzt, und die steht in beiden Profilen auf Stufe 3
//! (`Cargo.toml` des einbindenden Programms). Algorithmus, Format und Schluessel
//! bleiben, was sie waren - nur der Ort, an dem der Code uebersetzt wird,
//! ist ein anderer.
//!
//! Format eines Siegels: `nonce (12) || chiffrat || tag (16)` - genau das,
//! was `Aead::encrypt` mit vorangestellter Nonce ergab.

use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};

/// Laenge der Nonce.
pub const NONCE_BYTES: usize = 12;
/// Laenge des Authentisierungs-Tags.
pub const TAG_BYTES: usize = 16;

/// Was schiefgehen kann.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Fehler {
    /// Der Schluessel hat nicht 32 Bytes (Text der Kiste, wie bisher `e.to_string()`).
    Schluessel(String),
    /// Verschluesseln oder Entschluesseln (Tag passt nicht, Daten zu kurz).
    Aead,
}

fn chiffre(schluessel: &[u8]) -> Result<ChaCha20Poly1305, Fehler> {
    ChaCha20Poly1305::new_from_slice(schluessel).map_err(|e| Fehler::Schluessel(e.to_string()))
}

/// Haengt `nonce || chiffrat || tag` an `ausgabe` an - ohne Zwischenpuffer,
/// verschluesselt wird an Ort und Stelle. Geht es schief, ist `ausgabe`
/// wieder so lang wie vorher.
pub fn versiegeln_an(ausgabe: &mut Vec<u8>, schluessel: &[u8], nonce: &[u8; NONCE_BYTES], aad: &[u8], klartext: &[u8]) -> Result<(), Fehler> {
    let c = chiffre(schluessel)?;
    let vorher = ausgabe.len();
    ausgabe.reserve(NONCE_BYTES + klartext.len() + TAG_BYTES);
    ausgabe.extend_from_slice(nonce);
    let start = ausgabe.len();
    ausgabe.extend_from_slice(klartext);
    match c.encrypt_in_place_detached(Nonce::from_slice(nonce), aad, &mut ausgabe[start..]) {
        Ok(tag) => {
            ausgabe.extend_from_slice(&tag);
            Ok(())
        }
        Err(_) => {
            // Der Klartext steht noch darin: ueberschreiben, dann kuerzen.
            ausgabe[start..].iter_mut().for_each(|b| *b = 0);
            ausgabe.truncate(vorher);
            Err(Fehler::Aead)
        }
    }
}

/// Ein Siegel als neuer Puffer: `nonce || chiffrat || tag`.
pub fn versiegeln(schluessel: &[u8], nonce: &[u8; NONCE_BYTES], aad: &[u8], klartext: &[u8]) -> Result<Vec<u8>, Fehler> {
    let mut aus = Vec::new();
    versiegeln_an(&mut aus, schluessel, nonce, aad, klartext)?;
    Ok(aus)
}

/// Oeffnet `chiffrat || tag` mit der Nonce `nonce`. Der Tag wird geprueft,
/// BEVOR entschluesselt wird - bei einem Fehler kommt kein Klartext heraus.
pub fn oeffnen(schluessel: &[u8], nonce: &[u8], aad: &[u8], chiffrat_und_tag: &[u8]) -> Result<Vec<u8>, Fehler> {
    if nonce.len() != NONCE_BYTES || chiffrat_und_tag.len() < TAG_BYTES {
        return Err(Fehler::Aead);
    }
    let c = chiffre(schluessel)?;
    let (chiffrat, tag) = chiffrat_und_tag.split_at(chiffrat_und_tag.len() - TAG_BYTES);
    let mut puffer = chiffrat.to_vec();
    c.decrypt_in_place_detached(Nonce::from_slice(nonce), aad, &mut puffer, Tag::from_slice(tag))
        .map_err(|_| Fehler::Aead)?;
    Ok(puffer)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chacha20poly1305::aead::{Aead, Payload};

    const K: [u8; 32] = [7u8; 32];
    const N: [u8; 12] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];

    /// Dasselbe Format wie vorher `Aead::encrypt` mit vorangestellter Nonce - Bit fuer Bit.
    #[test]
    fn gleich_wie_aead_encrypt() {
        for laenge in [0usize, 1, 63, 64, 65, 4096, 100_003] {
            let klar: Vec<u8> = (0..laenge).map(|i| (i * 31 % 251) as u8).collect();
            let alt = ChaCha20Poly1305::new_from_slice(&K).unwrap().encrypt(Nonce::from_slice(&N), Payload { msg: &klar, aad: b"aad" }).unwrap();
            let mut erwartet = N.to_vec();
            erwartet.extend_from_slice(&alt);
            assert_eq!(versiegeln(&K, &N, b"aad", &klar).unwrap(), erwartet, "Laenge {laenge}");
        }
    }

    #[test]
    fn rundweg_und_haengt_an() {
        let mut aus = vec![9u8, 9, 9, 9];
        versiegeln_an(&mut aus, &K, &N, b"x", b"geheim").unwrap();
        assert_eq!(&aus[..4], &[9, 9, 9, 9]);
        assert_eq!(aus.len(), 4 + NONCE_BYTES + 6 + TAG_BYTES);
        assert_eq!(oeffnen(&K, &aus[4..16], b"x", &aus[16..]).unwrap(), b"geheim");
    }

    #[test]
    fn falscher_kontext_schluessel_oder_ein_bit_scheitern() {
        let s = versiegeln(&K, &N, b"x", b"geheim").unwrap();
        assert_eq!(oeffnen(&K, &s[..12], b"y", &s[12..]), Err(Fehler::Aead));
        assert_eq!(oeffnen(&[8u8; 32], &s[..12], b"x", &s[12..]), Err(Fehler::Aead));
        let mut kaputt = s.clone();
        let letzte = kaputt.len() - 1;
        kaputt[letzte] ^= 1;
        assert_eq!(oeffnen(&K, &kaputt[..12], b"x", &kaputt[12..]), Err(Fehler::Aead));
        assert_eq!(oeffnen(&K, &s[..12], b"x", &s[12..20]), Err(Fehler::Aead));
    }

    #[test]
    fn falsche_schluessellaenge() {
        assert!(matches!(versiegeln(&[1u8; 16], &N, b"", b"a"), Err(Fehler::Schluessel(_))));
    }
}
