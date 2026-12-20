//! Argon2id key derivation: passphrase → KEK.
//!
//! * Parameters live in the keyfile header, which is the AEAD associated data of every slot, so
//!   tampering with them fails authentication (no parameter-downgrade attack).
//! * `init` tunes the cost to about 0.75 s with a hard floor of m = 64 MiB, t = 3, p = 1.
//! * Parameters read from a keyfile are only checked for sanity (anti-DoS caps), not against the
//!   floor, so a vault created by a future build with other settings still opens.

use std::time::{Duration, Instant};

use argon2::{Algorithm, Argon2, Params, Version};
use secrecy::{ExposeSecret, SecretString};
use unicode_normalization::UnicodeNormalization;
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};

pub const SALT_LEN: usize = 16;
pub const KEK_LEN: usize = 32;

/// Hard floor for new vaults.
pub const FLOOR_M_KIB: u32 = 64 * 1024;
pub const FLOOR_T: u32 = 3;
pub const FLOOR_P: u32 = 1;

/// Wall-clock target the tuner aims for on this machine.
pub const TARGET: Duration = Duration::from_millis(750);

const TUNE_START_M_KIB: u32 = 256 * 1024;
const TUNE_MAX_M_KIB: u32 = 1024 * 1024;
const TUNE_MAX_P: u32 = 4;
const TUNE_ROUNDS: usize = 4;

// Sanity caps for parameters read from an (untrusted) keyfile.
const PARSE_MAX_M_KIB: u32 = 2 * 1024 * 1024;
const PARSE_MAX_T: u32 = 64;
const PARSE_MAX_P: u32 = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory in KiB.
    pub m_kib: u32,
    /// Passes.
    pub t: u32,
    /// Lanes.
    pub p: u32,
}

impl KdfParams {
    pub const FLOOR: KdfParams = KdfParams {
        m_kib: FLOOR_M_KIB,
        t: FLOOR_T,
        p: FLOOR_P,
    };

    /// Within the caps a parser accepts.
    pub fn is_sane(&self) -> bool {
        (1..=PARSE_MAX_P).contains(&self.p)
            && (1..=PARSE_MAX_T).contains(&self.t)
            && self.m_kib >= 8 * self.p
            && self.m_kib <= PARSE_MAX_M_KIB
    }

    /// At or above the floor required for newly created vaults.
    pub fn meets_floor(&self) -> bool {
        self.is_sane() && self.m_kib >= FLOOR_M_KIB && self.t >= FLOOR_T && self.p >= FLOOR_P
    }

    fn argon(self) -> Result<Argon2<'static>> {
        let params = Params::new(self.m_kib, self.t, self.p, Some(KEK_LEN))
            .map_err(|_| CoreError::Crypto)?;
        Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
    }
}

/// NFKC-normalize so the same passphrase typed on Windows, macOS and Linux (and carried across a
/// vault hand-off) derives the same key. Sized exactly up front so the buffer never reallocates
/// and leaves an un-zeroed copy behind.
fn normalized(passphrase: &SecretString) -> Zeroizing<String> {
    let src = passphrase.expose_secret();
    let len: usize = src.nfkc().map(char::len_utf8).sum();
    let mut out = String::with_capacity(len);
    out.extend(src.nfkc());
    Zeroizing::new(out)
}

/// passphrase + salt → 32-byte KEK, wiped on drop.
pub fn derive_kek(
    passphrase: &SecretString,
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<Zeroizing<[u8; KEK_LEN]>> {
    if !params.is_sane() {
        return Err(CoreError::Crypto);
    }
    let pw = normalized(passphrase);
    let mut kek = Zeroizing::new([0u8; KEK_LEN]);
    params
        .argon()?
        .hash_password_into(pw.as_bytes(), salt, &mut kek[..])
        .map_err(|_| CoreError::Crypto)?;
    Ok(kek)
}

/// Pick parameters that take roughly `target` on this machine, never below the floor.
pub fn tune(target: Duration) -> Result<KdfParams> {
    let p = std::thread::available_parallelism()
        .map(|n| u32::try_from(n.get()).unwrap_or(1))
        .unwrap_or(1)
        .clamp(FLOOR_P, TUNE_MAX_P);
    let mut m_kib = TUNE_START_M_KIB;
    let salt = [0u8; SALT_LEN];
    // Throwaway, non-secret probe input.
    let probe = SecretString::from("proxydossier kdf tuning probe".to_string());
    for _ in 0..TUNE_ROUNDS {
        let params = KdfParams {
            m_kib,
            t: FLOOR_T,
            p,
        };
        let started = Instant::now();
        derive_kek(&probe, &salt, params)?;
        let took = started.elapsed();
        if took > target + target / 4 && m_kib > FLOOR_M_KIB {
            m_kib = (m_kib / 2).max(FLOOR_M_KIB);
        } else if took < target / 2 && m_kib < TUNE_MAX_M_KIB {
            m_kib = (m_kib * 2).min(TUNE_MAX_M_KIB);
        } else {
            break;
        }
    }
    Ok(KdfParams {
        m_kib,
        t: FLOOR_T,
        p,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: KdfParams = KdfParams {
        m_kib: 64,
        t: 1,
        p: 1,
    };

    fn pw(s: &str) -> SecretString {
        SecretString::from(s.to_string())
    }

    #[test]
    fn deterministic_and_salt_and_password_sensitive() {
        let s1 = [1u8; SALT_LEN];
        let s2 = [2u8; SALT_LEN];
        let a = derive_kek(&pw("alpha"), &s1, FAST).unwrap();
        assert_eq!(*a, *derive_kek(&pw("alpha"), &s1, FAST).unwrap());
        assert_ne!(*a, *derive_kek(&pw("alpha"), &s2, FAST).unwrap());
        assert_ne!(*a, *derive_kek(&pw("alphb"), &s1, FAST).unwrap());
    }

    #[test]
    fn nfc_and_nfd_passphrases_derive_the_same_key() {
        let s = [7u8; SALT_LEN];
        let nfc = pw("caf\u{e9} \u{fb01}"); // é, ﬁ ligature
        let nfd = pw("cafe\u{301} fi");
        assert_eq!(
            *derive_kek(&nfc, &s, FAST).unwrap(),
            *derive_kek(&nfd, &s, FAST).unwrap()
        );
    }

    #[test]
    fn param_sanity_and_floor() {
        assert!(FAST.is_sane());
        assert!(!FAST.meets_floor());
        assert!(KdfParams::FLOOR.meets_floor());
        let huge = KdfParams {
            m_kib: PARSE_MAX_M_KIB + 1,
            ..KdfParams::FLOOR
        };
        assert!(!huge.is_sane());
        let no_lanes = KdfParams { p: 0, ..FAST };
        assert!(!no_lanes.is_sane());
        assert!(matches!(
            derive_kek(&pw("x"), &[0; SALT_LEN], no_lanes),
            Err(CoreError::Crypto)
        ));
    }

    #[test]
    fn tuner_never_goes_below_the_floor() {
        let p = tune(Duration::from_millis(1)).unwrap();
        assert!(p.meets_floor(), "{p:?}");
    }
}
