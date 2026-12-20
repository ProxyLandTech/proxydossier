//! The `.pdk` keyfile: envelope encryption of the vault key.
//!
//! ```text
//! header (50 bytes, authenticated as AEAD associated data of every slot)
//!   magic "PDK1" | version u8 | flags u8 | vault_uuid[16]
//!   | argon2id m_kib u32 LE | t u32 LE | p u32 LE | salt[16]
//! slot[passphrase]            nonce[24] | XChaCha20-Poly1305(DEK)[32 + 16 tag]
//! slot[recovery] (flags & 1)  nonce[24] | XChaCha20-Poly1305(DEK)[32 + 16 tag]
//! ```
//!
//! * DEK = 32 random bytes = the SQLCipher raw key. KEK = Argon2id(passphrase, salt).
//! * Associated data = header bytes ‖ slot id (0 passphrase, 1 recovery): changing any header
//!   field (including the KDF cost) or swapping slots fails authentication.
//! * A keyfile holds no plaintext secret, but it is still created owner-only.
//! * Every parse or authentication failure is the same generic [`CoreError::Unlock`].

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, Key, KeyInit, Payload},
};
use secrecy::SecretString;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{CoreError, Result};
use crate::vault::kdf::{self, KEK_LEN, KdfParams, SALT_LEN};
use crate::vault::recovery::RecoveryKey;

pub const MAGIC: &[u8; 4] = b"PDK1";
pub const VERSION: u8 = 1;
pub const DEK_LEN: usize = 32;

const FLAG_RECOVERY: u8 = 0b0000_0001;
const NONCE_LEN: usize = 24;
const SEALED_LEN: usize = DEK_LEN + 16;
const SLOT_LEN: usize = NONCE_LEN + SEALED_LEN;
const HEADER_LEN: usize = 4 + 1 + 1 + 16 + 4 + 4 + 4 + SALT_LEN;
const SLOT_PASSPHRASE: u8 = 0;
const SLOT_RECOVERY: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
struct Slot {
    nonce: [u8; NONCE_LEN],
    sealed: [u8; SEALED_LEN],
}

#[derive(Debug, Clone)]
pub struct Keyfile {
    header: [u8; HEADER_LEN],
    uuid: Uuid,
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    passphrase_slot: Slot,
    recovery_slot: Option<Slot>,
}

fn header_bytes(flags: u8, uuid: &Uuid, kdf: KdfParams, salt: &[u8; SALT_LEN]) -> [u8; HEADER_LEN] {
    let mut h = [0u8; HEADER_LEN];
    h[0..4].copy_from_slice(MAGIC);
    h[4] = VERSION;
    h[5] = flags;
    h[6..22].copy_from_slice(uuid.as_bytes());
    h[22..26].copy_from_slice(&kdf.m_kib.to_le_bytes());
    h[26..30].copy_from_slice(&kdf.t.to_le_bytes());
    h[30..34].copy_from_slice(&kdf.p.to_le_bytes());
    h[34..50].copy_from_slice(salt);
    h
}

fn aad(header: &[u8; HEADER_LEN], slot_id: u8) -> [u8; HEADER_LEN + 1] {
    let mut a = [0u8; HEADER_LEN + 1];
    a[..HEADER_LEN].copy_from_slice(header);
    a[HEADER_LEN] = slot_id;
    a
}

/// The recovery key is full-entropy, so its KEK is a domain-separated hash, not a KDF.
fn recovery_kek(key: &RecoveryKey) -> Zeroizing<[u8; KEK_LEN]> {
    let mut h = Sha256::new();
    h.update(b"proxydossier/pdk1/recovery-kek\0");
    h.update(key.bytes());
    let digest = h.finalize();
    let mut kek = Zeroizing::new([0u8; KEK_LEN]);
    kek.copy_from_slice(&digest);
    kek
}

fn cipher(kek: &[u8; KEK_LEN]) -> Result<XChaCha20Poly1305> {
    let key = Key::<XChaCha20Poly1305>::try_from(&kek[..]).map_err(|_| CoreError::Crypto)?;
    Ok(XChaCha20Poly1305::new(&key))
}

fn seal(kek: &[u8; KEK_LEN], aad: &[u8], dek: &[u8; DEK_LEN]) -> Result<Slot> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| CoreError::Crypto)?;
    let n = XNonce::try_from(&nonce[..]).map_err(|_| CoreError::Crypto)?;
    let ct = cipher(kek)?
        .encrypt(&n, Payload { msg: dek, aad })
        .map_err(|_| CoreError::Crypto)?;
    let sealed: [u8; SEALED_LEN] = ct.try_into().map_err(|_| CoreError::Crypto)?;
    Ok(Slot { nonce, sealed })
}

fn open(kek: &[u8; KEK_LEN], aad: &[u8], slot: &Slot) -> Result<Zeroizing<[u8; DEK_LEN]>> {
    let n = XNonce::try_from(&slot.nonce[..]).map_err(|_| CoreError::Unlock)?;
    let pt = Zeroizing::new(
        cipher(kek)?
            .decrypt(
                &n,
                Payload {
                    msg: &slot.sealed,
                    aad,
                },
            )
            .map_err(|_| CoreError::Unlock)?,
    );
    if pt.len() != DEK_LEN {
        return Err(CoreError::Unlock);
    }
    let mut dek = Zeroizing::new([0u8; DEK_LEN]);
    dek.copy_from_slice(&pt);
    Ok(dek)
}

impl Keyfile {
    /// Wrap `dek` under the passphrase (and, if given, the recovery key).
    pub fn create(
        dek: &[u8; DEK_LEN],
        vault_uuid: Uuid,
        passphrase: &SecretString,
        kdf_params: KdfParams,
        recovery: Option<&RecoveryKey>,
    ) -> Result<Self> {
        let mut salt = [0u8; SALT_LEN];
        getrandom::fill(&mut salt).map_err(|_| CoreError::Crypto)?;
        let flags = if recovery.is_some() { FLAG_RECOVERY } else { 0 };
        let header = header_bytes(flags, &vault_uuid, kdf_params, &salt);

        let kek = kdf::derive_kek(passphrase, &salt, kdf_params)?;
        let passphrase_slot = seal(&kek, &aad(&header, SLOT_PASSPHRASE), dek)?;
        let recovery_slot = match recovery {
            Some(r) => Some(seal(&recovery_kek(r), &aad(&header, SLOT_RECOVERY), dek)?),
            None => None,
        };
        Ok(Self {
            header,
            uuid: vault_uuid,
            kdf: kdf_params,
            salt,
            passphrase_slot,
            recovery_slot,
        })
    }

    pub fn vault_uuid(&self) -> Uuid {
        self.uuid
    }

    pub fn has_recovery_slot(&self) -> bool {
        self.recovery_slot.is_some()
    }

    pub fn kdf_params(&self) -> KdfParams {
        self.kdf
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + 2 * SLOT_LEN);
        out.extend_from_slice(&self.header);
        for slot in std::iter::once(&self.passphrase_slot).chain(self.recovery_slot.as_ref()) {
            out.extend_from_slice(&slot.nonce);
            out.extend_from_slice(&slot.sealed);
        }
        out
    }

    /// Strict parser: exact length for the flags, known version, sane KDF cost.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let bad = CoreError::Unlock;
        let header: [u8; HEADER_LEN] = bytes
            .get(..HEADER_LEN)
            .and_then(|h| h.try_into().ok())
            .ok_or(CoreError::Unlock)?;
        if &header[0..4] != MAGIC || header[4] != VERSION || header[5] & !FLAG_RECOVERY != 0 {
            return Err(bad);
        }
        let has_recovery = header[5] & FLAG_RECOVERY != 0;
        let expected = HEADER_LEN + SLOT_LEN * if has_recovery { 2 } else { 1 };
        if bytes.len() != expected {
            return Err(CoreError::Unlock);
        }
        let u32_at = |i: usize| -> Result<u32> {
            header
                .get(i..i + 4)
                .and_then(|b| b.try_into().ok())
                .map(u32::from_le_bytes)
                .ok_or(CoreError::Unlock)
        };
        let kdf_params = KdfParams {
            m_kib: u32_at(22)?,
            t: u32_at(26)?,
            p: u32_at(30)?,
        };
        if !kdf_params.is_sane() {
            return Err(CoreError::Unlock);
        }
        let uuid_bytes: [u8; 16] = header[6..22].try_into().map_err(|_| CoreError::Unlock)?;
        let salt: [u8; SALT_LEN] = header[34..50].try_into().map_err(|_| CoreError::Unlock)?;

        let slot_at = |start: usize| -> Result<Slot> {
            let body = bytes
                .get(start..start + SLOT_LEN)
                .ok_or(CoreError::Unlock)?;
            Ok(Slot {
                nonce: body[..NONCE_LEN]
                    .try_into()
                    .map_err(|_| CoreError::Unlock)?,
                sealed: body[NONCE_LEN..]
                    .try_into()
                    .map_err(|_| CoreError::Unlock)?,
            })
        };
        Ok(Self {
            header,
            uuid: Uuid::from_bytes(uuid_bytes),
            kdf: kdf_params,
            salt,
            passphrase_slot: slot_at(HEADER_LEN)?,
            recovery_slot: if has_recovery {
                Some(slot_at(HEADER_LEN + SLOT_LEN)?)
            } else {
                None
            },
        })
    }

    /// A copy of this keyfile whose passphrase slot wraps `dek` under `new_passphrase`.
    ///
    /// The header (salt and KDF cost) is kept: it is the associated data of the recovery slot,
    /// which cannot be re-sealed without the recovery key. Reusing a salt for a different
    /// passphrase is safe (the salt only stops precomputation); the slot nonce is fresh.
    pub fn rewrap_passphrase(
        &self,
        dek: &[u8; DEK_LEN],
        new_passphrase: &SecretString,
    ) -> Result<Self> {
        let kek = kdf::derive_kek(new_passphrase, &self.salt, self.kdf)?;
        let passphrase_slot = seal(&kek, &aad(&self.header, SLOT_PASSPHRASE), dek)?;
        Ok(Self {
            passphrase_slot,
            ..self.clone()
        })
    }

    /// Unwrap the DEK with the passphrase. Wrong passphrase and tampered file are the same error.
    pub fn open_with_passphrase(
        &self,
        passphrase: &SecretString,
    ) -> Result<Zeroizing<[u8; DEK_LEN]>> {
        let kek =
            kdf::derive_kek(passphrase, &self.salt, self.kdf).map_err(|_| CoreError::Unlock)?;
        open(
            &kek,
            &aad(&self.header, SLOT_PASSPHRASE),
            &self.passphrase_slot,
        )
    }

    /// Unwrap the DEK with the recovery key (fails generically if the vault has no recovery slot).
    pub fn open_with_recovery(&self, key: &RecoveryKey) -> Result<Zeroizing<[u8; DEK_LEN]>> {
        let slot = self.recovery_slot.as_ref().ok_or(CoreError::Unlock)?;
        open(&recovery_kek(key), &aad(&self.header, SLOT_RECOVERY), slot)
    }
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

    fn sample(with_recovery: bool) -> (Keyfile, [u8; DEK_LEN], Option<RecoveryKey>) {
        let mut dek = [0u8; DEK_LEN];
        getrandom::fill(&mut dek).unwrap();
        let rk = with_recovery.then(|| RecoveryKey::generate().unwrap());
        let kf = Keyfile::create(
            &dek,
            Uuid::now_v7(),
            &pw("correct passphrase"),
            FAST,
            rk.as_ref(),
        )
        .unwrap();
        (kf, dek, rk)
    }

    #[test]
    fn rewrap_changes_only_the_passphrase_slot() {
        let (kf, dek, rk) = sample(true);
        let new = kf
            .rewrap_passphrase(&dek, &pw("a brand new passphrase"))
            .unwrap();
        let again = Keyfile::from_bytes(&new.to_bytes()).unwrap();
        assert_eq!(
            *again
                .open_with_passphrase(&pw("a brand new passphrase"))
                .unwrap(),
            dek
        );
        assert!(
            again
                .open_with_passphrase(&pw("correct passphrase"))
                .is_err()
        );
        // the recovery slot is byte-for-byte the old one and still opens
        let (old, newb) = (kf.to_bytes(), new.to_bytes());
        assert_eq!(old[..HEADER_LEN], newb[..HEADER_LEN]);
        assert_eq!(old[HEADER_LEN + SLOT_LEN..], newb[HEADER_LEN + SLOT_LEN..]);
        assert_ne!(
            old[HEADER_LEN..HEADER_LEN + SLOT_LEN],
            newb[HEADER_LEN..HEADER_LEN + SLOT_LEN]
        );
        assert_eq!(*again.open_with_recovery(&rk.unwrap()).unwrap(), dek);
    }

    #[test]
    fn rewrap_works_without_a_recovery_slot() {
        let (kf, dek, _) = sample(false);
        let new = kf
            .rewrap_passphrase(&dek, &pw("another passphrase here"))
            .unwrap();
        assert!(!new.has_recovery_slot());
        assert_eq!(new.to_bytes().len(), HEADER_LEN + SLOT_LEN);
        assert_eq!(
            *new.open_with_passphrase(&pw("another passphrase here"))
                .unwrap(),
            dek
        );
    }

    #[test]
    fn roundtrip_with_passphrase_and_recovery() {
        let (kf, dek, rk) = sample(true);
        let again = Keyfile::from_bytes(&kf.to_bytes()).unwrap();
        assert_eq!(again.vault_uuid(), kf.vault_uuid());
        assert!(again.has_recovery_slot());
        assert_eq!(
            *again
                .open_with_passphrase(&pw("correct passphrase"))
                .unwrap(),
            dek
        );
        assert_eq!(
            *again.open_with_recovery(rk.as_ref().unwrap()).unwrap(),
            dek
        );
    }

    #[test]
    fn wrong_secrets_fail_generically() {
        let (kf, _, _) = sample(true);
        assert!(matches!(
            kf.open_with_passphrase(&pw("wrong")),
            Err(CoreError::Unlock)
        ));
        let other = RecoveryKey::generate().unwrap();
        assert!(matches!(
            kf.open_with_recovery(&other),
            Err(CoreError::Unlock)
        ));
        let (no_rec, _, _) = sample(false);
        assert!(!no_rec.has_recovery_slot());
        assert!(matches!(
            no_rec.open_with_recovery(&other),
            Err(CoreError::Unlock)
        ));
    }

    #[test]
    fn layout_sizes() {
        assert_eq!(sample(false).0.to_bytes().len(), HEADER_LEN + SLOT_LEN);
        assert_eq!(sample(true).0.to_bytes().len(), HEADER_LEN + 2 * SLOT_LEN);
        assert_eq!(HEADER_LEN, 50);
        assert_eq!(SLOT_LEN, 72);
    }

    #[test]
    fn any_single_bit_flip_breaks_what_it_touches() {
        let (kf, _, rk) = sample(true);
        let rk = rk.unwrap();
        let good = kf.to_bytes();
        let rec_start = HEADER_LEN + SLOT_LEN;
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0x01;
            let Ok(parsed) = Keyfile::from_bytes(&bad) else {
                continue; // rejected at parse: fine
            };
            let pass_ok = parsed
                .open_with_passphrase(&pw("correct passphrase"))
                .is_ok();
            let rec_ok = parsed.open_with_recovery(&rk).is_ok();
            if i < HEADER_LEN {
                // the header authenticates every slot
                assert!(!pass_ok && !rec_ok, "header byte {i} not authenticated");
            } else if i < rec_start {
                assert!(!pass_ok, "passphrase-slot byte {i} not authenticated");
            } else {
                assert!(!rec_ok, "recovery-slot byte {i} not authenticated");
            }
        }
    }

    #[test]
    fn kdf_cost_downgrade_is_detected() {
        let (kf, _, _) = sample(false);
        let mut bytes = kf.to_bytes();
        bytes[22..26].copy_from_slice(&32u32.to_le_bytes()); // m_kib 64 -> 32 (still sane)
        let parsed = Keyfile::from_bytes(&bytes).unwrap();
        assert!(matches!(
            parsed.open_with_passphrase(&pw("correct passphrase")),
            Err(CoreError::Unlock)
        ));
    }

    #[test]
    fn slots_cannot_be_swapped() {
        let (kf, _, rk) = sample(true);
        let mut bytes = kf.to_bytes();
        let (a, b) = (HEADER_LEN, HEADER_LEN + SLOT_LEN);
        let first: Vec<u8> = bytes[a..a + SLOT_LEN].to_vec();
        let second: Vec<u8> = bytes[b..b + SLOT_LEN].to_vec();
        bytes[a..a + SLOT_LEN].copy_from_slice(&second);
        bytes[b..b + SLOT_LEN].copy_from_slice(&first);
        let swapped = Keyfile::from_bytes(&bytes).unwrap();
        assert!(
            swapped
                .open_with_passphrase(&pw("correct passphrase"))
                .is_err()
        );
        assert!(swapped.open_with_recovery(rk.as_ref().unwrap()).is_err());
    }

    #[test]
    fn slot_id_is_bound_into_the_aad() {
        // Distinct KEKs already keep the two slots apart; this pins the AAD property itself:
        // the same KEK and header must not open a slot sealed for a different slot id.
        let kek = [7u8; KEK_LEN];
        let dek = [9u8; DEK_LEN];
        let header = [3u8; HEADER_LEN];
        let slot = seal(&kek, &aad(&header, SLOT_PASSPHRASE), &dek).unwrap();
        assert!(open(&kek, &aad(&header, SLOT_PASSPHRASE), &slot).is_ok());
        assert!(open(&kek, &aad(&header, SLOT_RECOVERY), &slot).is_err());
        let mut other = header;
        other[0] ^= 1;
        assert!(open(&kek, &aad(&other, SLOT_PASSPHRASE), &slot).is_err());
    }

    #[test]
    fn malformed_files_are_rejected_generically() {
        let (kf, _, _) = sample(true);
        let good = kf.to_bytes();
        let mut cases: Vec<Vec<u8>> = vec![vec![], good[..HEADER_LEN - 1].to_vec()];
        cases.push(good[..good.len() - 1].to_vec()); // truncated
        let mut extra = good.clone();
        extra.push(0); // trailing garbage
        cases.push(extra);
        let mut magic = good.clone();
        magic[0] = b'X';
        cases.push(magic);
        let mut ver = good.clone();
        ver[4] = 2;
        cases.push(ver);
        let mut flags = good.clone();
        flags[5] = 0b10;
        cases.push(flags);
        let mut zero_p = good.clone();
        zero_p[30..34].copy_from_slice(&0u32.to_le_bytes());
        cases.push(zero_p);
        let mut huge_m = good.clone();
        huge_m[22..26].copy_from_slice(&u32::MAX.to_le_bytes());
        cases.push(huge_m);
        for c in cases {
            assert!(matches!(Keyfile::from_bytes(&c), Err(CoreError::Unlock)));
        }
    }
}
