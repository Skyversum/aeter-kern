//! # aeter-kern - der offene Verschluesselungskern von AETER
//!
//! Hier steht alles, was man braucht, um nachzupruefen, wie AETER Daten
//! schuetzt - und nichts darueber hinaus:
//!
//! - **Tresorschluessel** (`generate_vk`): 256 Bit aus dem Zufall des
//!   Betriebssystems. Mit ihm wird alles verschluesselt.
//! - **Schluesselableitung aus dem Kennwort** (`ableitung`): Argon2id mit
//!   festgeschriebenen Parametersaetzen (Fassung 1 und 2). Das Ergebnis, der
//!   KEK, verschluesselt nur den Tresorschluessel, nie Daten.
//! - **Verpacken** (`wrap_vk`/`unwrap_vk`): der Tresorschluessel unter dem
//!   KEK. Format `base64(nonce || chiffrat || tag)`.
//! - **Ver- und Entschluesseln** (`encrypt_text`, `encrypt_bytes`, …):
//!   ChaCha20-Poly1305 (RFC 8439, Kiste `aeter-siegel`), 12-Byte-Nonce aus
//!   dem Zufall des Betriebssystems, mit zusaetzlichen Daten (AAD), die einen
//!   Wert an seinen Platz binden.
//! - **Wiederherstellungsschluessel** (`wiederherstellung`): ein zweiter,
//!   unabhaengiger Weg zum selben Tresorschluessel.
//! - **Schluesselteilung** (`teilung`): Shamir, k von n, fuer den
//!   Vertrauenszugang.
//!
//! Was NICHT hier steht, steht in der `README.md`.

use base64::{engine::general_purpose::STANDARD, Engine as _};
// ChaCha20-Poly1305 selbst rechnet `aeter-siegel` (eigene Kiste, voll optimiert -
// siehe dort). Hier bleiben Nonce, Formate und Fehlertexte.
use aeter_siegel::Fehler as SiegelFehler;
use rand_core::RngCore;
use zeroize::Zeroizing;

pub mod ableitung;
mod crockford;
pub mod teilung;
pub mod wiederherstellung;

#[cfg(test)]
mod pruefvektoren;

pub use ableitung::{
    derive_kek_attrappe, derive_kek_mit, derive_kek_mit_speicherpruefung, generate_salt, kek_params_fassung,
    AbleitungsFehler, KekParams, KEK_PARAMS_AKTUELL, KEK_PARAMS_V1, KEK_PARAMS_V2,
};
pub use crockford::CROCKFORD_ALPHABET;
pub use wiederherstellung::{
    generate_recovery_key, parse_recovery_key, RecoveryKey, RecoveryKeyError, RECOVERY_KEY_PREFIX,
    RECOVERY_KEY_PREFIX_ALT,
};

/// Der Tresorschluessel (Vault Key, VK): 32 Byte, wird beim Verwerfen genullt.
pub type Vk = Zeroizing<[u8; 32]>;
/// Der aus dem Kennwort abgeleitete Schluessel (Key Encryption Key, KEK).
pub type Kek = Zeroizing<[u8; 32]>;

/// Ein neuer Tresorschluessel: 256 Bit aus dem Zufall des Betriebssystems
/// (`OsRng`).
pub fn generate_vk() -> Vk {
    let mut bytes = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut bytes);
    Zeroizing::new(bytes)
}

fn random_nonce() -> [u8; 12] {
    let mut n = [0u8; 12];
    rand_core::OsRng.fill_bytes(&mut n);
    n
}

/// Verpackt VK unter dem KEK. Format: base64(nonce || ciphertext_mit_tag).
///
/// Delegiert an die gemeinsame Wrap-Routine `wrap_key_under` - dasselbe
/// „32-Byte-Key unter 32-Byte-Key"-Muster wird an zwei Stellen gebraucht
/// (VK unter KEK und ein Inhaltsschluessel unter dem VK).
pub fn wrap_vk(kek: &Kek, vk: &Vk) -> Result<String, String> {
    wrap_key_under(kek, vk)
}

/// Entpackt einen mit `wrap_vk` verpackten VK. Ein falscher KEK (also ein
/// falsches Kennwort) und beschaedigte Daten ergeben DENSELBEN Fehler.
pub fn unwrap_vk(kek: &Kek, wrapped_b64: &str) -> Result<Vk, String> {
    unwrap_key_under(kek, wrapped_b64)
}

/// Verschluesselt einen Text mit VK. `aad` bindet die Verschluesselung an
/// ihren Kontext (etwa Tabelle + Zeile + Spalte): Ein Chiffrat, das an eine
/// andere Stelle kopiert wird, laesst sich dort nicht mehr oeffnen.
/// Ausgabe: base64(nonce || chiffrat || tag).
pub fn encrypt_text(vk: &Vk, aad: &[u8], plaintext: &str) -> Result<String, String> {
    let bytes = encrypt_bytes(vk, aad, plaintext.as_bytes())?;
    Ok(STANDARD.encode(bytes))
}

/// Gegenstueck zu `encrypt_text`.
pub fn decrypt_text(vk: &Vk, aad: &[u8], blob_b64: &str) -> Result<String, String> {
    let combined = STANDARD.decode(blob_b64).map_err(|_| "Ungültiges Chiffretext-Format".to_string())?;
    let plaintext = decrypt_bytes(vk, aad, &combined)?;
    String::from_utf8(plaintext).map_err(|_| "Entschlüsselter Inhalt ist kein gültiger Text".to_string())
}

/// Rohe Variante fuer Dateien (die Bytes gehen direkt auf die Platte, kein
/// zusaetzliches Base64). Ausgabe: nonce (12) || chiffrat || tag (16).
pub fn encrypt_bytes(vk: &Vk, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    let mut combined = Vec::new();
    encrypt_bytes_an(&mut combined, vk, aad, plaintext)?;
    Ok(combined)
}

/// Wie `encrypt_bytes`, haengt `nonce || chiffrat || tag` aber an einen
/// vorhandenen Puffer an - ohne Zwischenkopie.
pub fn encrypt_bytes_an(ausgabe: &mut Vec<u8>, vk: &Vk, aad: &[u8], plaintext: &[u8]) -> Result<(), String> {
    versiegeln_an_mit(ausgabe, vk, &random_nonce(), aad, plaintext)
}

/// `encrypt_bytes_an` mit gegebener Nonce. Nur fuer die festen
/// Pruefvektoren getrennt - eine Nonce darf unter demselben Schluessel nie
/// zweimal vorkommen, deshalb ist dieser Weg nicht oeffentlich.
fn versiegeln_an_mit(ausgabe: &mut Vec<u8>, vk: &Vk, nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Result<(), String> {
    aeter_siegel::versiegeln_an(ausgabe, &**vk, nonce, aad, plaintext).map_err(|e| match e {
        SiegelFehler::Schluessel(t) => t,
        SiegelFehler::Aead => "Verschlüsselung fehlgeschlagen".to_string(),
    })
}

/// Gegenstueck zu `encrypt_bytes`. Ein falscher Schluessel, eine falsche AAD
/// und veraenderte Daten ergeben DENSELBEN Fehler; es kommt dann kein
/// Klartext heraus (der Tag wird vor dem Entschluesseln geprueft).
pub fn decrypt_bytes(vk: &Vk, aad: &[u8], blob: &[u8]) -> Result<Vec<u8>, String> {
    if blob.len() < 12 {
        return Err("Ungültiges Chiffretext-Format".to_string());
    }
    let (nonce_bytes, ciphertext) = blob.split_at(12);
    aeter_siegel::oeffnen(&**vk, nonce_bytes, aad, ciphertext).map_err(|e| match e {
        SiegelFehler::Schluessel(t) => t,
        SiegelFehler::Aead => "Entschlüsselung fehlgeschlagen - Daten wurden möglicherweise manipuliert oder gehören zu einem anderen Kontext.".to_string(),
    })
}

/// Gemeinsame Wrap-Routine („32-Byte-Key unter 32-Byte-Key", ohne AAD).
/// `wrap_vk`/`unwrap_vk` sind die benannte Fassade dafuer.
/// Format: base64(nonce || chiffrat || tag).
pub fn wrap_key_under(wrapping_key: &[u8; 32], inner: &[u8; 32]) -> Result<String, String> {
    wrap_key_under_mit(wrapping_key, &random_nonce(), inner)
}

/// `wrap_key_under` mit gegebener Nonce - nur fuer die Pruefvektoren.
fn wrap_key_under_mit(wrapping_key: &[u8; 32], nonce: &[u8; 12], inner: &[u8; 32]) -> Result<String, String> {
    let combined = aeter_siegel::versiegeln(wrapping_key, nonce, &[], inner.as_slice()).map_err(|e| match e {
        SiegelFehler::Schluessel(t) => t,
        SiegelFehler::Aead => "Schluessel-Verpackung fehlgeschlagen".to_string(),
    })?;
    Ok(STANDARD.encode(combined))
}

/// Gegenstueck zu `wrap_key_under`.
pub fn unwrap_key_under(wrapping_key: &[u8; 32], wrapped_b64: &str) -> Result<Zeroizing<[u8; 32]>, String> {
    let combined = STANDARD.decode(wrapped_b64).map_err(|_| "Ungueltiges Schluessel-Format".to_string())?;
    if combined.len() < 12 {
        return Err("Ungueltiges Schluessel-Format".to_string());
    }
    let (nonce_bytes, ciphertext) = combined.split_at(12);
    let plaintext = Zeroizing::new(aeter_siegel::oeffnen(wrapping_key, nonce_bytes, &[], ciphertext).map_err(|e| match e {
        SiegelFehler::Schluessel(t) => t,
        SiegelFehler::Aead => "Schluessel konnte nicht entpackt werden (falscher uebergeordneter Schluessel oder beschaedigte Daten).".to_string(),
    })?);
    let arr: [u8; 32] = plaintext.as_slice().try_into().map_err(|_| "Ungueltige Schluessellaenge".to_string())?;
    Ok(Zeroizing::new(arr))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rundweg_text_und_bytes() {
        let vk = generate_vk();
        let blob = encrypt_text(&vk, b"ort|1", "geheim").unwrap();
        assert_eq!(decrypt_text(&vk, b"ort|1", &blob).unwrap(), "geheim");
        let roh = encrypt_bytes(&vk, b"ort|2", b"\x00\x01\x02").unwrap();
        assert_eq!(roh.len(), 12 + 3 + 16);
        assert_eq!(decrypt_bytes(&vk, b"ort|2", &roh).unwrap(), b"\x00\x01\x02");
    }

    #[test]
    fn falscher_schluessel_oder_kontext_oeffnet_nicht() {
        let vk = generate_vk();
        let blob = encrypt_text(&vk, b"a", "geheim").unwrap();
        assert!(decrypt_text(&vk, b"b", &blob).is_err());
        assert!(decrypt_text(&generate_vk(), b"a", &blob).is_err());
    }

    #[test]
    fn zwei_verschluesselungen_desselben_textes_unterscheiden_sich() {
        let vk = generate_vk();
        assert_ne!(encrypt_text(&vk, b"a", "x").unwrap(), encrypt_text(&vk, b"a", "x").unwrap());
    }

    #[test]
    fn anhaengen_laesst_den_vorderen_teil_stehen() {
        let vk = generate_vk();
        let mut aus = vec![1u8, 2, 3];
        encrypt_bytes_an(&mut aus, &vk, b"x", b"abc").unwrap();
        assert_eq!(&aus[..3], &[1, 2, 3]);
        assert_eq!(decrypt_bytes(&vk, b"x", &aus[3..]).unwrap(), b"abc");
    }

    /// `Vk` und `Kek` sind Aliase auf `Zeroizing<[u8; 32]>`. Bis zeroize
    /// 1.9.0 druckte `{:?}` darauf die Schluesselbytes; seit 1.9.2 nur
    /// `Zeroizing { .. }`. Deshalb verlangt `Cargo.toml` mindestens 1.9.2 -
    /// und dieser Test faellt, sobald ein Lock wieder eine aeltere Fassung
    /// zieht.
    #[test]
    fn debug_zeigt_keine_schluesselbytes() {
        let mut bytes = [0u8; 32];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = 0xA0 | (i as u8 & 0x0F);
        }
        let vk: Vk = Zeroizing::new(bytes);
        let kek: Kek = Zeroizing::new([0x5Au8; 32]);
        for (name, text) in [("vk", format!("{vk:?}")), ("kek", format!("{kek:?}")), ("vk alt", format!("{vk:#?}"))] {
            assert!(!text.contains("160") && !text.contains("90") && !text.contains('['), "{name} druckt Bytes: {text}");
        }
        assert_eq!(format!("{vk:?}"), "Zeroizing { .. }");
    }

    #[test]
    fn schluessel_unter_schluessel_rundweg() {
        let aussen = generate_vk();
        let innen = generate_vk();
        let verpackt = wrap_key_under(&aussen, &innen).unwrap();
        assert_eq!(*unwrap_key_under(&aussen, &verpackt).unwrap(), *innen);
        assert!(unwrap_key_under(&generate_vk(), &verpackt).is_err());
    }
}
