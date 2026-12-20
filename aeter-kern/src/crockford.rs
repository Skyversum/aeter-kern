//! CROCKFORD-BASE32 - die Schrift des Wiederherstellungsschluessels und der
//! Teile einer Schluesselteilung.
//!
//! Alphabet ohne I, L, O und U: die vier Zeichen, die auf Papier bzw. beim
//! Abtippen regelmaessig mit 1/0/V verwechselt werden. Beim Einlesen gelten
//! die ueblichen Aliase (O -> 0, I/L -> 1).

use zeroize::Zeroizing;

use crate::wiederherstellung::RecoveryKeyError;

/// Crockford-Base32 ohne I, L, O, U.
pub const CROCKFORD_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub(crate) fn encode_crockford(bytes: &[u8], chars: usize) -> String {
    let mut out = String::with_capacity(chars);
    let mut acc: u32 = 0;
    let mut acc_bits: u32 = 0;
    for b in bytes {
        acc = (acc << 8) | u32::from(*b);
        acc_bits += 8;
        while acc_bits >= 5 && out.len() < chars {
            let idx = ((acc >> (acc_bits - 5)) & 0x1f) as usize;
            out.push(CROCKFORD_ALPHABET[idx] as char);
            acc_bits -= 5;
        }
    }
    // Restbits (bei 32 Byte genau 1 Bit) linksbuendig auffuellen.
    if out.len() < chars && acc_bits > 0 {
        let idx = ((acc << (5 - acc_bits)) & 0x1f) as usize;
        out.push(CROCKFORD_ALPHABET[idx] as char);
    }
    out
}

/// Crockford-Dekodierung inkl. der ueblichen Verwechslungs-Aliase
/// (O -> 0, I/L -> 1). `U` bleibt bewusst ungueltig: es kommt im Alphabet
/// nicht vor, und ein stillschweigendes Umdeuten wuerde einen echten
/// Lesefehler in einen falschen Schluessel verwandeln, statt ihn zu melden.
pub(crate) fn decode_crockford_char(c: char) -> Result<u8, RecoveryKeyError> {
    let c = c.to_ascii_uppercase();
    let c = match c {
        'O' => '0',
        'I' | 'L' => '1',
        other => other,
    };
    CROCKFORD_ALPHABET
        .iter()
        .position(|&a| a as char == c)
        .map(|p| p as u8)
        .ok_or(RecoveryKeyError::Malformed)
}

pub(crate) fn decode_crockford(chars: &str, out_len: usize) -> Result<Zeroizing<Vec<u8>>, RecoveryKeyError> {
    let mut out: Zeroizing<Vec<u8>> = Zeroizing::new(Vec::with_capacity(out_len));
    let mut acc: u32 = 0;
    let mut acc_bits: u32 = 0;
    for c in chars.chars() {
        acc = (acc << 5) | u32::from(decode_crockford_char(c)?);
        acc_bits += 5;
        if acc_bits >= 8 && out.len() < out_len {
            let byte = ((acc >> (acc_bits - 8)) & 0xff) as u8;
            out.push(byte);
            acc_bits -= 8;
        }
    }
    if out.len() != out_len {
        return Err(RecoveryKeyError::Malformed);
    }
    Ok(out)
}
