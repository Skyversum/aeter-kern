//! FESTE PRUEFVEKTOREN.
//!
//! Jeder Wert hier wurde am 20.12.2026 mit dem Code gerechnet, der bis
//! dahin im Programm selbst lief - VOR dem Herausloesen in diese Kiste
//! (Hilfstest im Programm, Ausgabe abgeschrieben). Die Tests
//! beweisen damit, dass sich beim Umzug nichts geaendert hat, und sie
//! schlagen an, sobald sich kuenftig etwas aendert: Parameter, Bibliothek,
//! Format, Kodierung.
//!
//! WENN EIN TEST HIER ROT WIRD: nicht den Erwartungswert anpassen. Ein
//! geaenderter Wert heisst, dass bestehende Tresore, verpackte Schluessel
//! oder ausgedruckte Wiederherstellungsschluessel nicht mehr passen.

use base64::{engine::general_purpose::STANDARD, Engine as _};
use zeroize::Zeroizing;

use crate::crockford::decode_crockford;
use crate::*;

/// Kennwort und Salz der Ableitungsvektoren.
const KENNWORT: &str = "aeter-kern-pruefvektor";
fn salz() -> [u8; 16] {
    core::array::from_fn(|i| 0x10 + i as u8) // 10 11 12 … 1f
}

/// Schluessel 00 01 … 1f, Nonce a0 … ab, AAD und Klartext (UTF-8, mit Umlauten).
fn schluessel() -> [u8; 32] {
    core::array::from_fn(|i| i as u8)
}
fn nonce() -> [u8; 12] {
    core::array::from_fn(|i| 0xA0 + i as u8)
}
const AAD: &[u8] = b"aeter-kern|pruefvektor|v1";
const KLARTEXT: &str = "Grüße aus dem Tresor";
const CHIFFRAT_HEX: &str = "a0a1a2a3a4a5a6a7a8a9aaab4bd9bbe38e79a78dc17a8034989f90dbc92cb6cc2c1898417d342c8584de16520a25f38073de";
const CHIFFRAT_B64: &str = "oKGio6SlpqeoqaqrS9m74455p43BeoA0mJ+Q28kstswsGJhBfTQshYTeFlIKJfOAc94=";

/// Ein verpackter Schluessel: KEK[i] = 7i + 3, innen [i] = ff - i, Nonce 30 … 3b.
fn kek() -> [u8; 32] {
    core::array::from_fn(|i| (i as u8).wrapping_mul(7).wrapping_add(3))
}
fn innen() -> [u8; 32] {
    core::array::from_fn(|i| 0xFF - i as u8)
}
fn verpack_nonce() -> [u8; 12] {
    core::array::from_fn(|i| 0x30 + i as u8)
}
const VERPACKT_B64: &str = "MDEyMzQ1Njc4OTo7KtTdI8Q3cXc+7feV3ivLeIcA1QOrbD0rJfCpv8vxIB+F2ToEMeJRmy898Mzo9KmT";

/// Ein Wiederherstellungsschluessel: Rohbytes [i] = 37i + 11.
///
/// TESTSCHLUESSEL - NIEMALS VERWENDEN. Er steht oeffentlich in diesem
/// Quelltext; ein damit verpackter Tresor ist fuer jeden offen.
const RK_ROH_HEX: &str = "0b30557a9fc4e90e33587da2c7ec11365b80a5caef14395e83a8cdf2173c6186";
const RK_KANONISCH: &str = "1CR5AYMZRKMGWCTRFPHCFV0H6SDR19EAXWA3JQM3N36Z45SWC630GEV";
const RK_GEDRUCKT: &str = "AETER-1CR5A-YMZRK-MGWCT-RFPHC-FV0H6-SDR19-EAXWA-3JQM3-N36Z4-5SWC6-30GEV";
const RK_FINGERABDRUCK: &str = "B2A1EBC4";

#[test]
fn ableitung_fassung_1_und_2() {
    let v1 = derive_kek_mit(KENNWORT, &salz(), &KEK_PARAMS_V1).unwrap();
    assert_eq!(hex::encode(&*v1), "9f934171df26523f452ac0df0b2cb22e25a12e4a81745c48c9fdb9076bb3b360");
    let v2 = derive_kek_mit(KENNWORT, &salz(), &KEK_PARAMS_V2).unwrap();
    assert_eq!(hex::encode(&*v2), "b49d7f07edca4eb5d8325317a72a80e8e72ec48fa38843565c361d4463adf8aa");
}

#[test]
fn verschluesseln_ergibt_das_feste_chiffrat() {
    let vk: Vk = Zeroizing::new(schluessel());
    let mut aus = Vec::new();
    versiegeln_an_mit(&mut aus, &vk, &nonce(), AAD, KLARTEXT.as_bytes()).unwrap();
    assert_eq!(hex::encode(&aus), CHIFFRAT_HEX);
    assert_eq!(STANDARD.encode(&aus), CHIFFRAT_B64);
}

/// Unabhaengige Gegenrechnung: Das Format ist schlichtes ChaCha20-Poly1305
/// (RFC 8439) mit vorangestellter Nonce - gerechnet mit der Bibliothek
/// direkt, ohne `aeter-siegel`.
#[test]
fn das_chiffrat_ist_gewoehnliches_chacha20_poly1305() {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Nonce};
    let c = ChaCha20Poly1305::new_from_slice(&schluessel()).unwrap();
    let mut erwartet = nonce().to_vec();
    erwartet.extend(c.encrypt(Nonce::from_slice(&nonce()), Payload { msg: KLARTEXT.as_bytes(), aad: AAD }).unwrap());
    assert_eq!(hex::encode(erwartet), CHIFFRAT_HEX);
}

#[test]
fn das_feste_chiffrat_laesst_sich_oeffnen() {
    let vk: Vk = Zeroizing::new(schluessel());
    assert_eq!(decrypt_text(&vk, AAD, CHIFFRAT_B64).unwrap(), KLARTEXT);
    assert_eq!(decrypt_bytes(&vk, AAD, &hex::decode(CHIFFRAT_HEX).unwrap()).unwrap(), KLARTEXT.as_bytes());
}

/// Die Fehlertexte sind Teil des Verhaltens: AETER zeigt sie an, und ein
/// falscher Schluessel darf sich nicht anders melden als veraenderte Daten.
#[test]
fn fehlertexte_sind_unveraendert() {
    let vk: Vk = Zeroizing::new(schluessel());
    let falsch: Vk = Zeroizing::new([0u8; 32]);
    let manipuliert = "Entschlüsselung fehlgeschlagen - Daten wurden möglicherweise manipuliert oder gehören zu einem anderen Kontext.";
    assert_eq!(decrypt_text(&falsch, AAD, CHIFFRAT_B64).unwrap_err(), manipuliert);
    assert_eq!(decrypt_text(&vk, b"anderer|ort", CHIFFRAT_B64).unwrap_err(), manipuliert);
    let mut kaputt = hex::decode(CHIFFRAT_HEX).unwrap();
    kaputt[20] ^= 1;
    assert_eq!(decrypt_bytes(&vk, AAD, &kaputt).unwrap_err(), manipuliert);
    assert_eq!(decrypt_text(&vk, AAD, "!!").unwrap_err(), "Ungültiges Chiffretext-Format");
    assert_eq!(decrypt_bytes(&vk, AAD, &[1, 2, 3]).unwrap_err(), "Ungültiges Chiffretext-Format");

    let k: Kek = Zeroizing::new(kek());
    assert_eq!(
        unwrap_vk(&falsch, VERPACKT_B64).unwrap_err(),
        "Schluessel konnte nicht entpackt werden (falscher uebergeordneter Schluessel oder beschaedigte Daten)."
    );
    assert_eq!(unwrap_vk(&k, "!!").unwrap_err(), "Ungueltiges Schluessel-Format");
}

#[test]
fn verpacken_ergibt_den_festen_wert() {
    assert_eq!(wrap_key_under_mit(&kek(), &verpack_nonce(), &innen()).unwrap(), VERPACKT_B64);
}

#[test]
fn der_feste_verpackte_schluessel_laesst_sich_entpacken() {
    let k: Kek = Zeroizing::new(kek());
    assert_eq!(*unwrap_vk(&k, VERPACKT_B64).unwrap(), innen());
    assert_eq!(*unwrap_key_under(&kek(), VERPACKT_B64).unwrap(), innen());
}

#[test]
fn wiederherstellungsschluessel_ergibt_die_festen_bytes() {
    let rk = parse_recovery_key(RK_GEDRUCKT).unwrap();
    assert_eq!(&*rk.canonical, RK_KANONISCH);
    assert_eq!(&*rk.formatted, RK_GEDRUCKT);
    assert_eq!(rk.fingerprint, RK_FINGERABDRUCK);
    let roh = decode_crockford(&rk.canonical[..52], 32).unwrap();
    assert_eq!(hex::encode(&*roh), RK_ROH_HEX);
    // Die Rohbytes folgen der Regel 37i + 11 - nachrechenbar ohne AETER.
    let regel: Vec<u8> = (0..32u8).map(|i| i.wrapping_mul(37).wrapping_add(11)).collect();
    assert_eq!(hex::encode(regel), RK_ROH_HEX);
}

#[test]
fn wiederherstellungsschluessel_alte_und_schlampige_schreibweisen() {
    let alt = RK_GEDRUCKT.replacen("AETER", "ACTA", 1);
    assert_eq!(&*parse_recovery_key(&alt).unwrap().canonical, RK_KANONISCH);
    let schlampig = RK_GEDRUCKT.to_lowercase().replace('-', " ").replace('0', "o").replace('1', "l");
    assert_eq!(&*parse_recovery_key(&schlampig).unwrap().canonical, RK_KANONISCH);
    assert_eq!(&*parse_recovery_key(RK_KANONISCH).unwrap().formatted, RK_GEDRUCKT);
}

/// Der Wiederherstellungsschluessel geht in seiner kanonischen Form in
/// dieselbe Ableitung wie ein Kennwort.
#[test]
fn wiederherstellungsschluessel_ergibt_den_festen_kek() {
    let rk = parse_recovery_key(RK_GEDRUCKT).unwrap();
    let k = derive_kek_mit(&rk.canonical, &salz(), &KEK_PARAMS_V1).unwrap();
    assert_eq!(hex::encode(&*k), "aa4886e37a8baf65d2c19ed3c5e5b514fed2b5d427d0dbc2c8c3065e05f9f2cb");
}
