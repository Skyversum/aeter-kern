//! WIEDERHERSTELLUNGSSCHLUESSEL (Recovery Key): portabler,
//! passwortunabhaengiger Notfallzugang.
//!
//! KEIN zweites Schluesselmodell: der Recovery Key ist ausschliesslich ein
//! WEITERER Wrapper desselben VK. Ableitung und Verpackung laufen ueber
//! exakt dieselben Primitive wie beim Passwort (derive_kek/wrap_vk/
//! unwrap_vk/generate_salt) - die sind gegenueber "Passwort vs. Recovery
//! Key" agnostisch. Der Recovery Key ist NIE der VK selbst und wird nie als
//! solcher ausgegeben.
//!
//! Kodierung: Crockford-Base32 (Alphabet ohne I, L, O und U - die vier
//! Zeichen, die auf Papier bzw. beim Abtippen regelmaessig mit 1/0/V
//! verwechselt werden). Zusaetzlich eine kurze Pruefsumme, damit ein
//! Tippfehler aus der Druckversion ERKANNT wird, BEVOR ueberhaupt ein
//! Argon2-Lauf startet - sonst waere jeder Vertipper von einem echten
//! falschen Schluessel ununterscheidbar und kostete eine volle
//! Schluesselableitung.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;
use rand_core::RngCore;

use crate::crockford::{decode_crockford, decode_crockford_char, encode_crockford, CROCKFORD_ALPHABET};

/// Sichtbares Praefix der Anzeige-/Druckform. Rein kosmetisch bzw. als
/// Zuordnungshilfe auf Papier - fuer die Schluesselableitung ist es
/// bedeutungslos und wird beim Einlesen entfernt.
pub const RECOVERY_KEY_PREFIX: &str = "AETER";

/// Das Praefix, unter dem das Programm frueher lief.
///
/// # Warum es bleiben MUSS
///
/// Ein Recovery Key ist der einzige Weg zurueck in ein Konto, dessen Passwort
/// vergessen wurde. Er wird ausgedruckt und in eine Schublade gelegt - und
/// liegt dort Jahre. Wuerde beim Einlesen nur noch das neue Praefix erkannt,
/// waeren mit einem Schlag alle bereits ausgedruckten Schluessel wertlos, und
/// zwar genau in dem Moment, in dem jemand sie braucht.
///
/// Das Praefix ist ohnehin bedeutungslos fuer die Ableitung (siehe oben). Beide
/// zu akzeptieren kostet nichts und rettet jeden Zettel, der schon existiert.
pub const RECOVERY_KEY_PREFIX_ALT: &str = "ACTA";

/// 32 Byte = 256 Bit Zufall -> 52 Zeichen a 5 Bit (260 Bit Rohkapazitaet,
/// die letzten 4 Bit sind Fuellung).
const RECOVERY_DATA_CHARS: usize = 52;
/// 3 Zeichen a 5 Bit = 15 Pruefsummen-Bits.
const RECOVERY_CHECKSUM_CHARS: usize = 3;
/// 52 + 3 = 55 Zeichen, teilbar durch 5 -> exakt 11 Fuenfergruppen in der
/// Anzeigeform (genau deshalb 15 und nicht 16 Pruefsummen-Bits: eine
/// unregelmaessige Restgruppe waere beim Abtippen unnoetig fehleranfaellig).
const RECOVERY_TOTAL_CHARS: usize = RECOVERY_DATA_CHARS + RECOVERY_CHECKSUM_CHARS;
const RECOVERY_GROUP_LEN: usize = 5;

/// Ein erzeugter oder eingelesener Recovery Key.
///
/// `canonical` ist die EINZIGE Form, die jemals in `derive_kek` geht -
/// dadurch fuehren unterschiedliche Schreibweisen derselben Eingabe
/// (Kleinbuchstaben, fehlende/zusaetzliche Trennstriche, Leerzeichen aus
/// einer Zwischenablage) garantiert zum selben KEK.
pub struct RecoveryKey {
    /// 55 Zeichen, GROSS, ohne Praefix und ohne Trenner.
    pub canonical: Zeroizing<String>,
    /// Anzeige-/Druckform: `AETER-XXXXX-XXXXX-…` (11 Fuenfergruppen).
    pub formatted: Zeroizing<String>,
    /// Nicht geheimer, nicht umkehrbarer Fingerabdruck (erste 4 Byte
    /// SHA-256 ueber die kanonische Form, hex). Dient ausschliesslich der
    /// Zuordnung "welche Datei/welcher Ausdruck gehoert zu welcher
    /// Erzeugung" - aus 32 Bit laesst sich ein 256-Bit-Geheimnis nicht
    /// rekonstruieren.
    pub fingerprint: String,
}

/// Warum eine Eingabe nicht als Recovery Key gelesen werden konnte.
///
/// Beide Faelle sind rein FORMAL und ohne jede Kenntnis der Datenbank
/// nachvollziehbar (jeder kann die Pruefsumme selbst nachrechnen) - sie
/// duerfen deshalb praezise gemeldet werden, ohne etwas ueber ein Konto zu
/// verraten. Ob ein formal korrekter Schluessel auch der RICHTIGE ist,
/// entscheidet dagegen allein das Entpacken (unwrap_vk) und wird bewusst
/// generisch beantwortet.
#[derive(Debug, PartialEq, Eq)]
pub enum RecoveryKeyError {
    /// Falsche Laenge oder ein Zeichen, das im Alphabet nicht vorkommt.
    Malformed,
    /// Struktur stimmt, Pruefsumme nicht -> mit hoher Wahrscheinlichkeit
    /// ein Tippfehler.
    Checksum,
}

/// 15 Pruefsummen-Bits aus den ersten 2 Byte SHA-256 ueber die Rohbytes.
fn checksum_chars(raw: &[u8]) -> String {
    let digest = Sha256::digest(raw);
    let value = ((u16::from(digest[0]) << 8) | u16::from(digest[1])) >> 1; // 15 Bit
    let mut s = String::with_capacity(RECOVERY_CHECKSUM_CHARS);
    for shift in [10u16, 5, 0] {
        s.push(CROCKFORD_ALPHABET[((value >> shift) & 0x1f) as usize] as char);
    }
    s
}

fn fingerprint_of(canonical: &str) -> String {
    hex::encode(&Sha256::digest(canonical.as_bytes())[..4]).to_uppercase()
}

/// Anzeigeform `AETER-XXXXX-…`. Direkt in EINEN Puffer passender Groesse
/// geschrieben: keine Zwischenliste der Gruppen, kein `join`, kein
/// Nachwachsen - sonst blieben Kopien des Schluessels in freigegebenem,
/// nicht genulltem Speicher liegen.
fn format_for_display(canonical: &str) -> Zeroizing<String> {
    let gruppen = canonical.len().div_ceil(RECOVERY_GROUP_LEN);
    let mut out = Zeroizing::new(String::with_capacity(RECOVERY_KEY_PREFIX.len() + canonical.len() + gruppen));
    out.push_str(RECOVERY_KEY_PREFIX);
    for (i, c) in canonical.chars().enumerate() {
        if i % RECOVERY_GROUP_LEN == 0 {
            out.push('-');
        }
        out.push(c);
    }
    out
}

fn assemble(raw: &[u8; 32]) -> RecoveryKey {
    // Datenteil und Pruefsumme in einen Puffer, der von Anfang an gross genug
    // ist: ein `push_str` an den 52-Zeichen-Puffer von `encode_crockford`
    // wuerde ihn neu anlegen und den alten (mit dem Schluessel) ungenullt
    // freigeben.
    let daten = Zeroizing::new(encode_crockford(raw, RECOVERY_DATA_CHARS));
    let mut canonical = Zeroizing::new(String::with_capacity(RECOVERY_TOTAL_CHARS));
    canonical.push_str(&daten);
    canonical.push_str(&checksum_chars(raw));
    let fingerprint = fingerprint_of(&canonical);
    let formatted = format_for_display(&canonical);
    RecoveryKey { canonical, formatted, fingerprint }
}

/// Erzeugt einen neuen Recovery Key: 256 Bit aus dem CSPRNG des
/// Betriebssystems (`OsRng`) - dieselbe Quelle und dieselbe Staerke wie beim
/// VK selbst. Kein abgeleitetes, kein passwortbasiertes Geheimnis.
pub fn generate_recovery_key() -> RecoveryKey {
    let mut raw = Zeroizing::new([0u8; 32]);
    rand_core::OsRng.fill_bytes(&mut *raw);
    assemble(&raw)
}

/// Liest eine Nutzereingabe ein: Praefix, Trennstriche, Leerzeichen und
/// Gross-/Kleinschreibung sind egal. Prueft die Pruefsumme - schlaegt sie
/// fehl, wird KEIN Argon2-Lauf gestartet.
pub fn parse_recovery_key(input: &str) -> Result<RecoveryKey, RecoveryKeyError> {
    // Genullt beim Verwerfen und von Anfang an gross genug (jedes behaltene
    // Zeichen ist ASCII, also hoechstens so lang wie die Eingabe): ein
    // `collect` wuerde beim Wachsen Kopien in freigegebenem Speicher lassen.
    let mut bereinigt = Zeroizing::new(String::with_capacity(input.len()));
    for c in input.chars().filter(|c| c.is_ascii_alphanumeric()) {
        bereinigt.push(c.to_ascii_uppercase());
    }
    // Das fuehrende Praefix ist Zierde, kein Schluesselmaterial - aber nur dann
    // abschneiden, wenn die Eingabe ohne es NICHT bereits vollstaendig ist:
    // ein kanonischer Schluessel darf zufaellig mit denselben Zeichen
    // beginnen, und ein blindes Abschneiden wuerde genau diese Schluessel
    // unbrauchbar machen.
    //
    // ZWEI PRAEFIXE, weil das Programm frueher anders hiess: Ein Recovery Key
    // wird ausgedruckt und liegt Jahre in einer Schublade. Nur das neue zu
    // erkennen hiesse, jeden bereits gedruckten Zettel zu entwerten - und zwar
    // in dem Moment, in dem er gebraucht wird.
    let cleaned: &str = if bereinigt.chars().count() == RECOVERY_TOTAL_CHARS {
        bereinigt.as_str()
    } else {
        bereinigt
            .strip_prefix(RECOVERY_KEY_PREFIX)
            .or_else(|| bereinigt.strip_prefix(RECOVERY_KEY_PREFIX_ALT))
            .unwrap_or(bereinigt.as_str())
    };
    if cleaned.chars().count() != RECOVERY_TOTAL_CHARS {
        return Err(RecoveryKeyError::Malformed);
    }
    let (data, checksum) = cleaned.split_at(RECOVERY_DATA_CHARS);
    let raw = decode_crockford(data, 32)?;

    // DIE PRUEFSUMME MUSS DIESELBE ALIAS-NORMALISIERUNG DURCHLAUFEN WIE DER
    // DATENTEIL.
    //
    // Vorher wurde sie als ROHE Zeichenkette verglichen. Der Datenteil lief
    // durch `decode_crockford` und war damit tolerant gegen die klassischen
    // Papierverwechslungen (O -> 0, I/L -> 1) - die Pruefsumme nicht. Stand
    // dort eine 0 oder 1 und wurde sie als O bzw. I abgetippt, schlug der
    // Vergleich fehl und der Schluessel wurde als "Pruefsumme falsch"
    // abgewiesen.
    //
    // Bei drei Pruefzeichen aus einem 32er-Alphabet trifft das rund 18 %
    // aller Schluessel - und zwar ausgerechnet im Notfallzugang, also genau
    // in dem Fall, fuer den die Toleranz ueberhaupt existiert.
    //
    // Normalisiert wird ueber `decode_crockford_char`, also ueber DIESELBE
    // Tabelle wie der Datenteil. Eine zweite, eigene Zuordnung waere genau
    // die Doppelung, aus der dieser Fehler entstanden ist.
    //
    // Die Toleranz wird dadurch NICHT schwaecher: `O`, `I` und `L` kommen im
    // Crockford-Alphabet nicht vor, koennen in einer kanonischen Pruefsumme
    // also gar nicht stehen. Es wird ausschliesslich das akzeptiert, was
    // ohnehin dasselbe Zeichen meint. Ein `U` bleibt ungueltig und liefert
    // jetzt - zutreffender als bisher - `Malformed` statt `Checksum`.
    let checksum_normalized: String = checksum
        .chars()
        .map(|c| decode_crockford_char(c).map(|idx| CROCKFORD_ALPHABET[idx as usize] as char))
        .collect::<Result<String, RecoveryKeyError>>()?;

    if checksum_chars(&raw) != checksum_normalized {
        return Err(RecoveryKeyError::Checksum);
    }
    let arr: Zeroizing<[u8; 32]> =
        Zeroizing::new(raw.as_slice().try_into().map_err(|_| RecoveryKeyError::Malformed)?);
    Ok(assemble(&arr))
}

#[cfg(test)]
mod recovery_key_tests {
    use super::*;
    use crate::{derive_kek_mit, generate_salt, generate_vk, unwrap_vk, wrap_vk, KEK_PARAMS_V2};

    fn derive_kek(pw: &str, salt: &[u8]) -> Result<crate::Kek, String> {
        derive_kek_mit(pw, salt, &KEK_PARAMS_V2)
    }

    #[test]
    fn generated_key_has_expected_shape() {
        let key = generate_recovery_key();
        assert_eq!(key.canonical.chars().count(), RECOVERY_TOTAL_CHARS);
        assert!(key.canonical.chars().all(|c| CROCKFORD_ALPHABET.contains(&(c as u8))));
        // 11 Fuenfergruppen plus Praefix.
        assert_eq!(key.formatted.split('-').count(), 12);
        assert!(key.formatted.starts_with("AETER-"));
        assert_eq!(key.fingerprint.len(), 8);
    }

    #[test]
    fn parse_accepts_own_output_and_is_writing_tolerant() {
        let key = generate_recovery_key();
        let parsed = parse_recovery_key(&key.formatted).unwrap();
        assert_eq!(*parsed.canonical, *key.canonical);
        // Kleinschreibung, Leerzeichen statt Trennstriche, kein Praefix.
        let sloppy = key.formatted.to_lowercase().replace('-', " ").replace("acta ", "");
        assert_eq!(*parse_recovery_key(&sloppy).unwrap().canonical, *key.canonical);
    }

    #[test]
    fn checksum_detects_typos_before_any_key_derivation() {
        // Fester Rohwert statt Zufall: die Pruefsumme hat 15 Bit, ein
        // zufaelliger Schluessel wuerde einen Tippfehler mit rund 1:32768
        // NICHT erkennen - der Test soll aber deterministisch sein.
        let key = assemble(&[7u8; 32]);
        // Ein einzelnes Zeichen im Datenteil verdrehen.
        let mut chars: Vec<char> = key.canonical.chars().collect();
        chars[3] = if chars[3] == '7' { '9' } else { '7' };
        let typo: String = chars.into_iter().collect();
        // `matches!` statt `assert_eq!`: Letzteres verlangte `Debug` und
        // `PartialEq` auf `RecoveryKey` - also auf einem Typ, der
        // Schluesselmaterial traegt. `Debug` machte ihn druckbar, `PartialEq`
        // vergleicht nicht in konstanter Zeit. Geprueft wird hier ohnehin nur
        // die FEHLERVARIANTE; dafuer braucht es beides nicht.
        assert!(
            matches!(parse_recovery_key(&typo), Err(RecoveryKeyError::Checksum)),
            "ein Tippfehler im Datenteil muss an der Pruefsumme scheitern",
        );
    }

    #[test]
    fn wrong_length_or_alphabet_is_malformed() {
        // Zu `matches!` siehe checksum_detects_typo.
        assert!(
            matches!(parse_recovery_key("AETER-ABC"), Err(RecoveryKeyError::Malformed)),
            "zu kurzer Schluessel muss als Malformed abgewiesen werden",
        );
        // 'U' gehoert bewusst nicht zum Alphabet und wird NICHT stillschweigend
        // auf 'V' umgedeutet.
        let key = generate_recovery_key();
        let with_u: String = key.canonical.chars().enumerate().map(|(i, c)| if i == 0 { 'U' } else { c }).collect();
        assert!(
            matches!(parse_recovery_key(&with_u), Err(RecoveryKeyError::Malformed)),
            "'U' gehoert nicht zum Alphabet und darf nicht umgedeutet werden",
        );
    }

    /// O/I/L sind auf Papier die klassischen Verwechslungen - sie werden auf
    /// 0/1 abgebildet, ohne die Pruefsumme zu verletzen.
    #[test]
    fn crockford_aliases_are_accepted() {
        let key = generate_recovery_key();
        let aliased: String = key
            .canonical
            .chars()
            .map(|c| match c { '0' => 'O', '1' => 'I', other => other })
            .collect();
        assert_eq!(*parse_recovery_key(&aliased).unwrap().canonical, *key.canonical);
    }

    /// DERSELBE Fall, aber gezielt in der PRUEFSUMME - und deterministisch.
    ///
    /// Der Test darueber erzeugt einen ZUFALLSSCHLUESSEL. Er deckte den
    /// Fehler zwar auf, aber nur dann, wenn zufaellig eine 0 oder 1 in die
    /// drei Pruefzeichen geriet - also in etwa jedem sechsten Lauf. Ein Test,
    /// der den Fehler nur manchmal findet, ist schlimmer als keiner: Er
    /// erzeugt Misstrauen gegen die Testsuite statt gegen den Code.
    ///
    /// Hier wird deshalb der ERSTE Startwert gesucht, dessen Pruefsumme eine
    /// 0 oder 1 enthaelt. Gleicher Startwert -> gleicher Schluessel -> gleiche
    /// Aussage, bei jedem Lauf.
    #[test]
    fn crockford_aliases_are_accepted_in_the_checksum_too() {
        let key = (0u8..=255)
            .map(|seed| assemble(&[seed; 32]))
            .find(|k| {
                let checksum = &k.canonical[RECOVERY_DATA_CHARS..];
                checksum.contains('0') || checksum.contains('1')
            })
            .expect("kein Startwert mit 0/1 in der Pruefsumme gefunden");

        let aliased: String = key
            .canonical
            .chars()
            .map(|c| match c {
                '0' => 'O',
                '1' => 'I',
                other => other,
            })
            .collect();

        let parsed = parse_recovery_key(&aliased)
            .expect("eine als O/I abgetippte Pruefsumme muss akzeptiert werden");
        assert_eq!(*parsed.canonical, *key.canonical);
    }

    /// Die Toleranz darf nicht zur Nachlaessigkeit werden: Ein Zeichen, das
    /// gar nicht zum Alphabet gehoert, bleibt auch in der Pruefsumme
    /// ungueltig - es wird NICHT stillschweigend umgedeutet.
    #[test]
    fn invalid_alphabet_in_checksum_stays_rejected() {
        let key = assemble(&[7u8; 32]);
        let mut chars: Vec<char> = key.canonical.chars().collect();
        // 'U' gehoert bewusst nicht zum Alphabet (siehe decode_crockford_char).
        chars[RECOVERY_DATA_CHARS] = 'U';
        let broken: String = chars.into_iter().collect();
        assert!(
            matches!(parse_recovery_key(&broken), Err(RecoveryKeyError::Malformed)),
            "ein 'U' in der Pruefsumme muss als Malformed abgewiesen werden",
        );
    }

    /// Und eine ECHTE Verdrehung in der Pruefsumme muss weiterhin auffallen -
    /// sonst haette die Normalisierung die Pruefung entwertet.
    #[test]
    fn real_typo_in_checksum_is_still_detected() {
        let key = assemble(&[7u8; 32]);
        let mut chars: Vec<char> = key.canonical.chars().collect();
        let i = RECOVERY_DATA_CHARS;
        // Ein anderes GUELTIGES Zeichen - kein Alias, sondern ein echter Fehler.
        chars[i] = if chars[i] == 'A' { 'B' } else { 'A' };
        let typo: String = chars.into_iter().collect();
        assert!(
            matches!(parse_recovery_key(&typo), Err(RecoveryKeyError::Checksum)),
            "ein echter Tippfehler in der Pruefsumme muss weiterhin auffallen",
        );
    }

    /// Der eigentliche Zweck: derselbe VK, zweiter unabhaengiger Wrapper.
    #[test]
    fn recovery_key_wraps_and_unwraps_the_same_vk() {
        let vk = generate_vk();
        let key = generate_recovery_key();
        let salt = generate_salt();
        let wrapped = wrap_vk(&derive_kek(&key.canonical, &salt).unwrap(), &vk).unwrap();

        let reparsed = parse_recovery_key(&key.formatted).unwrap();
        let unwrapped = unwrap_vk(&derive_kek(&reparsed.canonical, &salt).unwrap(), &wrapped).unwrap();
        assert_eq!(*unwrapped, *vk, "VK muss bytegleich zurueckkommen");

        // Ein anderer, formal gueltiger Schluessel entpackt nicht.
        let other = generate_recovery_key();
        assert!(unwrap_vk(&derive_kek(&other.canonical, &salt).unwrap(), &wrapped).is_err());
    }

    /// Die Anzeigeform wird seit dem 20.12.2026 ohne Zwischenliste gebaut.
    /// Sie muss Zeichen fuer Zeichen der alten Bildung (Gruppen, `join`)
    /// entsprechen - gedruckte Zettel und Dateien hingen sonst an einer
    /// anderen Schreibweise.
    #[test]
    fn anzeigeform_gleicht_der_alten_bildung() {
        for seed in [0u8, 7, 0xA5, 0xFF] {
            let key = assemble(&[seed; 32]);
            let gruppen: Vec<String> = key
                .canonical
                .as_bytes()
                .chunks(RECOVERY_GROUP_LEN)
                .map(|c| String::from_utf8_lossy(c).into_owned())
                .collect();
            let alt = format!("{RECOVERY_KEY_PREFIX}-{}", gruppen.join("-"));
            assert_eq!(*key.formatted, alt);
            assert_eq!(key.canonical.len(), RECOVERY_TOTAL_CHARS);
            assert_eq!(key.canonical.capacity(), RECOVERY_TOTAL_CHARS, "Puffer darf nicht nachgewachsen sein");
            assert_eq!(key.formatted.capacity(), key.formatted.len(), "Puffer darf nicht nachgewachsen sein");
        }
    }

    #[test]
    fn two_generated_keys_are_never_equal() {
        assert_ne!(*generate_recovery_key().canonical, *generate_recovery_key().canonical);
    }
}
