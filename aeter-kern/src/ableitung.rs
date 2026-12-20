//! SCHLUESSELABLEITUNG AUS DEM KENNWORT (Argon2id).
//!
//! Aus Kennwort und Salz entsteht der KEK (Key Encryption Key). Er
//! verschluesselt nur den Tresorschluessel (siehe `wrap_vk`), nie Daten.
//! Die Parameter sind je **Fassung** festgeschrieben; bei jedem Nutzer ist
//! gespeichert, unter welcher Fassung sein Tresorschluessel verpackt ist.

use argon2::{Algorithm, Argon2, Params, Version};
use rand_core::RngCore;
use zeroize::Zeroizing;

use crate::Kek;

/// 16 Byte Salz aus dem Zufall des Betriebssystems.
pub fn generate_salt() -> [u8; 16] {
    let mut salt = [0u8; 16];
    rand_core::OsRng.fill_bytes(&mut salt);
    salt
}

/// Parametersatz der KEK-Ableitung, Fassung 1.
///
/// AUSGESCHRIEBEN UND BEWUSST NICHT `Argon2::default()`. Der Unterschied ist
/// nicht kosmetisch: `default()` liest die Werte aus derjenigen Fassung der
/// `argon2`-Crate, die gerade mitgebaut wurde. Ändert die Crate ihre Vorgabe -
/// ein ganz gewöhnlicher Vorgang beim Aktualisieren einer Abhängigkeit -,
/// ergäbe dasselbe Passwort einen anderen KEK. `unwrap_vk` schlüge dann für
/// JEDEN Nutzer JEDER bestehenden Installation fehl, gleichzeitig und ohne
/// Vorwarnung. Es gibt keinen zweiten Weg zum Tresorschlüssel; der Recovery
/// Key hängt an derselben Ableitung.
///
/// Die Werte sind exakt die von `argon2 0.5.3` (m = 19 MiB, t = 2, p = 1) und
/// zugleich die erste OWASP-Empfehlung für Argon2id. Nachgerechnet: die
/// ausgeschriebene Fassung ergibt bitgleich dasselbe wie `Argon2::default()`
/// derselben Crate-Fassung. Der Beweis steht als Test unten
/// (`kek_parameter_entsprechen_noch_der_crate_vorgabe`).
///
/// Eine spätere ANHEBUNG der Parameter stellt eine neue Fassung daneben
/// (siehe `KEK_PARAMS_AKTUELL`). **Diese Konstanten hier gehören zu Fassung 1
/// und werden dabei nicht angefasst.** Wer Fassung 1 ändert, sperrt jeden
/// aus, der noch unter ihr verpackt ist.
const KEK_M_COST_KIB: u32 = 19 * 1024;
const KEK_T_COST: u32 = 2;
const KEK_P_COST: u32 = 1;
const KEK_OUTPUT_LEN: usize = 32;

/// Ein vollständiger Argon2id-Parametersatz der KEK-Ableitung.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KekParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
    pub out_len: usize,
}

/// Fassung 1 - der Bestand. Siehe die Begründung über den Konstanten.
pub const KEK_PARAMS_V1: KekParams = KekParams {
    m_cost_kib: KEK_M_COST_KIB,
    t_cost: KEK_T_COST,
    p_cost: KEK_P_COST,
    out_len: KEK_OUTPUT_LEN,
};

/// Fassung 2 - der aktuelle Stand. m = 64 MiB, t = 3, p = 1.
///
/// **Warum angehoben wurde.** Fassung 1 trägt die erste OWASP-Empfehlung.
/// Die ist eine Untergrenze für einen Hash, der hinter einem Anmeldeversuch
/// mit Ratenbegrenzung steht. Der verpackte Tresorschlüssel steht nicht dort:
/// Er reist in jeder Vollsicherung mit. Wer eine Sicherungsdatei hat, darf
/// ohne Ratenbegrenzung, ohne Protokoll und mit beliebig viel Zeit
/// durchprobieren. Für diesen Fall - und nur für ihn - ist die Untergrenze
/// zu niedrig.
///
/// **Warum diese Werte und nicht mehr.** Gegenüber Fassung 1 kostet ein
/// Rateversuch rund das Zehnfache (3,4-fache Speichermenge × 1,5 Durchgänge,
/// und Argon2id ist speichergebunden). Der ehrliche Rahmen: Das verschiebt
/// die Grenze, ab der ein Passwort hält, um etwa eine Stelle - es ersetzt
/// kein gutes Passwort. Höher zu gehen wäre auf Android spürbar; 64 MiB
/// belegt ein Mittelklassegerät ohne Not, 256 MiB nicht mehr.
///
/// **Gemessen, nicht geschätzt** (siehe Test `fassung_zwei_bleibt_bezahlbar`):
/// Der Test lässt beide Fassungen laufen und schlägt an, wenn eine Ableitung
/// auf dem Prüfrechner über eine Sekunde braucht. Ein Entwicklungsrechner ist
/// kein Telefon - die Schranke ist eine Reißleine gegen einen groben
/// Fehlgriff, keine Abnahme für schwache Geräte.
pub const KEK_PARAMS_V2: KekParams = KekParams {
    m_cost_kib: 64 * 1024,
    t_cost: 3,
    p_cost: 1,
    out_len: KEK_OUTPUT_LEN,
};

/// Die Fassung, unter der NEUES Schlüsselmaterial verpackt wird.
///
/// Der Ablauf beim Anheben, in dieser Reihenfolge:
///
///   1. Eine neue `KEK_PARAMS_V3` danebenstellen - NICHT `V1`/`V2` ändern.
///   2. In `kek_params_fassung` einen Zweig für 3 ergänzen.
///   3. Diese Konstante auf 3 setzen.
///
/// Bestehende Nutzer wandern dann beim nächsten **erfolgreichen** Login,
/// nicht vorher: Nur dann liegt das Kennwort vor, mit dem sich der
/// Tresorschlüssel unter der neuen Fassung neu verpacken lässt.
///
/// **Und sie erfasst den Wiederherstellungsschlüssel nicht** von selbst:
/// Beim Login liegt das Passwort vor, der Wiederherstellungsschlüssel nicht.
/// Dessen Verpackung entsteht erst neu, wenn ein neuer Schlüssel ausgestellt
/// wird.
pub const KEK_PARAMS_AKTUELL: i64 = 2;

/// Der Parametersatz einer Fassung, `None` für eine unbekannte.
///
/// Eine unbekannte Fassung ist ein **Fehler**, kein Rückfall auf die aktuelle.
/// Der Fall tritt auf, wenn eine ältere Fassung des Programms eine neuere
/// Datenbank öffnet. Stillschweigend mit den eigenen Parametern abzuleiten
/// ergäbe einen falschen KEK - und damit die Meldung „Passwort falsch" für
/// jemanden, dessen Passwort stimmt. Ein klarer Fehler ist hier die
/// freundlichere Antwort; den Text dazu wählt der Aufrufer.
pub fn kek_params_fassung(version: i64) -> Option<KekParams> {
    match version {
        1 => Some(KEK_PARAMS_V1),
        2 => Some(KEK_PARAMS_V2),
        _ => None,
    }
}

fn kek_argon2(params: &KekParams) -> Result<Argon2<'static>, String> {
    let p = Params::new(params.m_cost_kib, params.t_cost, params.p_cost, Some(params.out_len))
        .map_err(|e| format!("Ungültige Argon2-Parameter: {e}"))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, p))
}

/// Leitet aus dem Passwort einen KEK ab, mit einem direkt übergebenen
/// Parametersatz (Argon2id, Version 0x13).
///
/// Für BESTEHENDES Schlüsselmaterial ist der Satz der Fassung zu nehmen, die
/// beim Nutzer gespeichert ist - nicht die aktuelle; sonst schlägt das
/// Entpacken nach der ersten Anhebung fehl.
pub fn derive_kek_mit(password: &str, salt: &[u8], params: &KekParams) -> Result<Kek, String> {
    derive_kek_mit_speicherpruefung(password, salt, params).map_err(|e| match e {
        AbleitungsFehler::Speicher => "Schlüsselableitung: zu wenig Arbeitsspeicher.".to_string(),
        AbleitungsFehler::Sonst(s) => s,
    })
}

/// Warum eine Ableitung scheiterte - `Speicher` getrennt, damit ein Aufrufer
/// einen verstaendlichen Satz sagen kann.
#[derive(Debug)]
pub enum AbleitungsFehler {
    /// Der Arbeitsspeicher fuer die Argon2-Bloecke war nicht zu bekommen.
    Speicher,
    Sonst(String),
}

/// Wie `derive_kek_mit`, aber der Speicher der Argon2-Bloecke wird VORHER mit
/// `try_reserve_exact` geholt: `hash_password_into` legt ihn mit `vec!` an,
/// und ein misslungenes `vec!` bricht den Prozess ab, statt einen Fehler zu
/// liefern. Danach werden die Bloecke genullt (sie tragen Ableitungen des
/// Passworts). Ehrlich: Auf Systemen, die Speicher ueberbuchen (Linux,
/// Android), kann die Reservierung gelingen und der Speicher spaeter trotzdem
/// fehlen - die Pruefung faengt die groben Faelle, nicht jeden.
pub fn derive_kek_mit_speicherpruefung(password: &str, salt: &[u8], params: &KekParams) -> Result<Kek, AbleitungsFehler> {
    use zeroize::Zeroize;
    let argon = kek_argon2(params).map_err(AbleitungsFehler::Sonst)?;
    let n = argon.params().block_count();
    let mut bloecke: Vec<argon2::Block> = Vec::new();
    bloecke.try_reserve_exact(n).map_err(|_| AbleitungsFehler::Speicher)?;
    bloecke.resize(n, argon2::Block::default());
    let mut out = Zeroizing::new([0u8; 32]);
    let r = argon.hash_password_into_with_memory(password.as_bytes(), salt, &mut out[..], &mut bloecke[..]);
    bloecke.zeroize();
    r.map_err(|e| AbleitungsFehler::Sonst(format!("Schlüsselableitung fehlgeschlagen: {e}")))?;
    Ok(out)
}

/// EINE ABLEITUNG, DIE NICHTS ABLEITET - gegen Zeitmessung.
///
/// Ein Anmeldeweg, der bei einem unbekannten Benutzernamen umkehrt, BEVOR
/// die teure Ableitung laeuft, verraet durch seine Antwortzeit, welche Namen
/// es gibt. Wer an dieser Stelle umkehrt, ruft vorher diese Attrappe auf:
/// Sie kostet genauso viel wie eine echte Ableitung.
///
/// Die Attrappe rechnet mit einem frischen Salt und den AKTUELLEN Parametern.
/// Der Salt geht in die Kosten nicht ein (Argon2id kostet unabhaengig von
/// seinem Wert), er muss nur vorhanden sein.
///
/// Das Ergebnis wird verworfen. `black_box` haelt den Aufruf davon ab,
/// wegoptimiert zu werden - dass eine 64-MiB-Rechnung ueberlebt, ist ohne
/// diese Zusage nur wahrscheinlich und nicht sicher.
pub fn derive_kek_attrappe(eingabe: &str) {
    let salt = generate_salt();
    // `KEK_PARAMS_AKTUELL` ist immer bekannt (Test `die_aktuelle_fassung_ist_bekannt`).
    if let Some(params) = kek_params_fassung(KEK_PARAMS_AKTUELL) {
        let _ = std::hint::black_box(derive_kek_mit(eingabe, &salt, &params));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{unwrap_vk, wrap_vk};

    fn fassung(v: i64) -> KekParams {
        kek_params_fassung(v).unwrap()
    }

    /// Fester Testvektor der KEK-Ableitung.
    ///
    /// Er schlaegt fehl, sobald sich unter der Ableitung irgendetwas bewegt:
    /// andere Parameter, andere Argon2-Fassung, anderer Algorithmus. Genau
    /// das ist sein Zweck. Tests, die im selben Lauf erzeugen und
    /// entschluesseln, sind gegen eine Parameteraenderung BLIND, weil sich
    /// beide Seiten mitveraendern. Eine solche Aenderung fiele sonst erst
    /// beim Nutzer auf, und dort als vollstaendiger, unumkehrbarer Verlust
    /// seiner verschluesselten Inhalte.
    ///
    /// **Ein Vektor JE FASSUNG.** Fassung 1 gerechnet am 2026-08-21 mit
    /// argon2 0.5.3 (Argon2id, V0x13, m = 19456 KiB, t = 2, p = 1, out = 32),
    /// Fassung 2 am 2026-09-07 (m = 65536 KiB, t = 3, p = 1, out = 32).
    ///
    /// WENN DIESER TEST ROT WIRD: nicht den Erwartungswert anpassen. Erst
    /// klaeren, WAS sich geaendert hat. Ein angepasster Erwartungswert macht
    /// aus einer Warnung eine stille Datenvernichtung.
    #[test]
    fn kek_ableitung_ist_stabil() {
        let salt: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        ];
        let pw = "acta-testvektor-passwort";

        let v1 = derive_kek_mit(pw, &salt, &fassung(1)).unwrap();
        assert_eq!(
            hex::encode(&*v1),
            "0ee11631054a7c0040f71a1bb76b8a17588ea86f5fd0e1c1434708521c987f06",
            "Fassung 1 hat sich geaendert. Das ist der Bestand - siehe Kommentar, NICHT \
             den Erwartungswert anpassen, sondern die Ursache klaeren."
        );

        let v2 = derive_kek_mit(pw, &salt, &fassung(2)).unwrap();
        assert_eq!(
            hex::encode(&*v2),
            "69c47b31931cab04817b9ed0fefe522d6d5da4e3617eb8af7243188d23770481",
            "Fassung 2 hat sich geaendert. Siehe Kommentar."
        );
    }

    /// Haelt fest, dass die ausgeschriebenen Parameter noch denen entsprechen,
    /// die `Argon2::default()` der aktuell gebauten Crate liefert.
    ///
    /// Wird DIESER Test rot, waehrend der obere gruen bleibt, hat die Crate
    /// ihre Vorgabe geaendert. Der Bestand bleibt dann korrekt - eben WEIL
    /// ausgeschrieben wurde. Es ist aber der Zeitpunkt, die eigenen Werte
    /// bewusst zu ueberpruefen.
    ///
    /// **Geprueft wird Fassung 1**, nicht die aktuelle: Nur sie wurde
    /// seinerzeit aus der Crate-Vorgabe abgeschrieben.
    #[test]
    fn kek_parameter_entsprechen_noch_der_crate_vorgabe() {
        let salt = [7u8; 16];
        let mit_konstanten = derive_kek_mit("probe", &salt, &fassung(1)).unwrap();
        let mut mit_vorgabe = [0u8; 32];
        argon2::Argon2::default()
            .hash_password_into(b"probe", &salt, &mut mit_vorgabe)
            .unwrap();
        assert_eq!(
            &*mit_konstanten, &mit_vorgabe,
            "Die Vorgabe der argon2-Crate weicht jetzt von den festgeschriebenen \
             Werten ab. Der Bestand ist sicher; die Werte gehoeren geprueft."
        );
    }

    /// Gegenprobe: ein abweichender Parametersatz muss ein anderes Ergebnis
    /// liefern. Ein Waechter, der nie anschlaegt, ist schlimmer als keiner.
    #[test]
    fn ein_anderer_parametersatz_ergibt_etwas_anderes() {
        let salt = [0u8; 16];
        let regulaer = derive_kek_mit("probe", &salt, &fassung(1)).unwrap();
        let params = Params::new(KEK_M_COST_KIB, KEK_T_COST + 1, KEK_P_COST, Some(KEK_OUTPUT_LEN)).unwrap();
        let mut abweichend = [0u8; 32];
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(b"probe", &salt, &mut abweichend)
            .unwrap();
        assert_ne!(&*regulaer, &abweichend);
    }

    #[test]
    fn unbekannte_fassung_ist_kein_rueckfall() {
        assert_eq!(kek_params_fassung(1), Some(KEK_PARAMS_V1));
        assert_eq!(kek_params_fassung(2), Some(KEK_PARAMS_V2));
        assert_eq!(kek_params_fassung(0), None);
        assert_eq!(kek_params_fassung(3), None);
        assert_eq!(kek_params_fassung(99), None);
        assert_eq!(kek_params_fassung(-1), None);
    }

    /// Ohne diese Zusage rechnete `derive_kek_attrappe` gar nichts.
    #[test]
    fn die_aktuelle_fassung_ist_bekannt() {
        assert!(kek_params_fassung(KEK_PARAMS_AKTUELL).is_some());
    }

    /// Fassung 1 ist und bleibt der Bestand.
    #[test]
    fn fassung_eins_bleibt_der_bestand() {
        let p = fassung(1);
        assert_eq!(p.m_cost_kib, 19 * 1024);
        assert_eq!(p.t_cost, 2);
        assert_eq!(p.p_cost, 1);
        assert_eq!(p.out_len, 32);
    }

    /// Fassung 2 ist die aktuelle - und teurer als Fassung 1.
    #[test]
    fn fassung_zwei_ist_die_aktuelle() {
        assert_eq!(KEK_PARAMS_AKTUELL, 2);
        let p = fassung(KEK_PARAMS_AKTUELL);
        assert_eq!(p, KEK_PARAMS_V2);
        assert_eq!(p.m_cost_kib, 64 * 1024);
        assert_eq!(p.t_cost, 3);
        assert_eq!(p.p_cost, 1);
        assert_eq!(p.out_len, 32);
        assert!(
            p.m_cost_kib > KEK_PARAMS_V1.m_cost_kib && p.t_cost >= KEK_PARAMS_V1.t_cost,
            "die aktuelle Fassung muss teurer sein als die vorige - sonst ist die Wanderung eine Abschwächung"
        );
    }

    /// Reißleine gegen einen vertippten Parametersatz (640 statt 64 MiB).
    /// Eine Sekunde ist bewusst großzügig; unter Last kann der Test trotzdem
    /// rot werden und ist dann allein zu wiederholen.
    ///
    /// Gemessen wird nur in einem optimierten Bau (`cargo test --release`):
    /// Ohne Optimierung rechnet Argon2 ein Vielfaches langsamer, und die
    /// Zahl sagt dann nichts über das Programm. (In AETER selbst steht
    /// `argon2` auch im Entwicklungsbau auf Stufe 3.)
    #[test]
    fn fassung_zwei_bleibt_bezahlbar() {
        let salt = generate_salt();
        for v in [1, 2] {
            let start = std::time::Instant::now();
            derive_kek_mit("ein-hinreichend-langes-passwort", &salt, &fassung(v)).unwrap();
            let dauer = start.elapsed();
            println!("KEK-Ableitung Fassung {v}: {} ms", dauer.as_millis());
            if cfg!(debug_assertions) {
                println!("ohne Optimierung gebaut - keine Zeitschranke (cargo test --release)");
                continue;
            }
            assert!(
                dauer < std::time::Duration::from_secs(1),
                "Fassung {v} braucht {} ms - das ist auf einem Telefon unzumutbar",
                dauer.as_millis()
            );
        }
    }

    #[test]
    fn verschiedene_fassungen_ergeben_verschiedene_kek() {
        let salt = [3u8; 16];
        let a = derive_kek_mit("probe", &salt, &fassung(1)).unwrap();
        let b = derive_kek_mit("probe", &salt, &fassung(2)).unwrap();
        assert_ne!(&*a, &*b);
    }

    /// DER WANDERUNGSWEG: ein unter einer alten Fassung verpackter
    /// Tresorschluessel wird unter der neuen neu verpackt - und es ist
    /// DERSELBE Schluessel.
    #[test]
    fn wanderung_auf_eine_neue_fassung_behaelt_den_tresorschluessel() {
        let vk = crate::generate_vk();
        let alter_kek = derive_kek_mit("geheim", &generate_salt(), &fassung(1)).unwrap();
        let alt_verpackt = wrap_vk(&alter_kek, &vk).unwrap();
        let entpackt = unwrap_vk(&alter_kek, &alt_verpackt).unwrap();
        assert_eq!(*entpackt, *vk);

        let neuer_kek = derive_kek_mit("geheim", &generate_salt(), &fassung(2)).unwrap();
        let neu_verpackt = wrap_vk(&neuer_kek, &entpackt).unwrap();
        assert_eq!(*unwrap_vk(&neuer_kek, &neu_verpackt).unwrap(), *vk);
        assert!(
            unwrap_vk(&alter_kek, &neu_verpackt).is_err(),
            "der alte KEK darf die neue Verpackung nicht mehr oeffnen"
        );
    }

    #[test]
    fn falsches_kennwort_entpackt_nicht() {
        let vk = crate::generate_vk();
        let salt = generate_salt();
        let kek = derive_kek_mit("richtig", &salt, &fassung(1)).unwrap();
        let verpackt = wrap_vk(&kek, &vk).unwrap();
        let falsch = derive_kek_mit("falsch", &salt, &fassung(1)).unwrap();
        assert!(unwrap_vk(&falsch, &verpackt).is_err());
    }
}
