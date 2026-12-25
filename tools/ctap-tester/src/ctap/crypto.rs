// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

use crate::ctap::types::{CoseKey, PinProtocolVersion};
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::Generate as _;
use p256::elliptic_curve::sec1::ToSec1Point;
use rand::Rng as _;
use sha2::{Digest, Sha256};

const AES_BLOCK_SIZE: usize = 16;

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

pub fn authenticate_token(token: &[u8], message: &[u8], protocol: PinProtocolVersion) -> Vec<u8> {
    let mac = hmac_sha256(token, message);
    match protocol {
        PinProtocolVersion::V1 => mac[..16].to_vec(),
        PinProtocolVersion::V2 => mac.to_vec(),
    }
}

pub fn pad_pin(pin: &[u8]) -> Result<Vec<u8>, String> {
    if pin.len() > 64 {
        return Err(format!("PIN exceeds 64 bytes: {}", pin.len()));
    }
    let mut padded = vec![0u8; 64];
    padded[..pin.len()].copy_from_slice(pin);
    Ok(padded)
}

#[derive(Clone, Debug)]
pub struct HostSharedSecret {
    protocol: PinProtocolVersion,
    aes_key: [u8; 32],
    hmac_key: [u8; 32],
}

impl HostSharedSecret {
    pub fn protocol(&self) -> PinProtocolVersion {
        self.protocol
    }

    pub fn from_raw_z(protocol: PinProtocolVersion, z: &[u8; 32]) -> Self {
        match protocol {
            PinProtocolVersion::V1 => {
                let common = sha256(z);
                Self {
                    protocol,
                    aes_key: common,
                    hmac_key: common,
                }
            }
            PinProtocolVersion::V2 => {
                let salt = [0u8; 32];
                let hk = Hkdf::<Sha256>::new(Some(&salt), z);
                let mut hmac_key = [0u8; 32];
                let mut aes_key = [0u8; 32];
                hk.expand(b"CTAP2 HMAC key", &mut hmac_key)
                    .expect("valid HKDF length");
                hk.expand(b"CTAP2 AES key", &mut aes_key)
                    .expect("valid HKDF length");
                Self {
                    protocol,
                    aes_key,
                    hmac_key,
                }
            }
        }
    }

    pub fn encrypt(&self, plaintext: &[u8]) -> Result<Vec<u8>, String> {
        if !plaintext.len().is_multiple_of(AES_BLOCK_SIZE) {
            return Err(format!(
                "plaintext length {} is not a multiple of {AES_BLOCK_SIZE}",
                plaintext.len()
            ));
        }
        let mut buf = plaintext.to_vec();
        match self.protocol {
            PinProtocolVersion::V1 => {
                let iv = [0u8; AES_BLOCK_SIZE];
                let mut enc = cbc::Encryptor::<aes::Aes256>::new_from_slices(&self.aes_key, &iv)
                    .map_err(|e| format!("AES-CBC init failed: {e}"))?;
                for block in buf.chunks_mut(AES_BLOCK_SIZE) {
                    enc.encrypt_block(block.try_into().unwrap());
                }
                Ok(buf)
            }
            PinProtocolVersion::V2 => {
                let mut iv = [0u8; AES_BLOCK_SIZE];
                let mut rng = rand::rng();
                rng.fill_bytes(&mut iv);
                let mut enc = cbc::Encryptor::<aes::Aes256>::new_from_slices(&self.aes_key, &iv)
                    .map_err(|e| format!("AES-CBC init failed: {e}"))?;
                for block in buf.chunks_mut(AES_BLOCK_SIZE) {
                    enc.encrypt_block(block.try_into().unwrap());
                }
                let mut out = Vec::with_capacity(AES_BLOCK_SIZE + buf.len());
                out.extend_from_slice(&iv);
                out.extend_from_slice(&buf);
                Ok(out)
            }
        }
    }

    pub fn decrypt(&self, ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        if !ciphertext.len().is_multiple_of(AES_BLOCK_SIZE) {
            return Err(format!(
                "ciphertext length {} is not a multiple of {AES_BLOCK_SIZE}",
                ciphertext.len()
            ));
        }
        match self.protocol {
            PinProtocolVersion::V1 => {
                let iv = [0u8; AES_BLOCK_SIZE];
                let mut buf = ciphertext.to_vec();
                let mut dec = cbc::Decryptor::<aes::Aes256>::new_from_slices(&self.aes_key, &iv)
                    .map_err(|e| format!("AES-CBC init failed: {e}"))?;
                for block in buf.chunks_mut(AES_BLOCK_SIZE) {
                    dec.decrypt_block(block.try_into().unwrap());
                }
                Ok(buf)
            }
            PinProtocolVersion::V2 => {
                if ciphertext.len() < AES_BLOCK_SIZE {
                    return Err("V2 ciphertext shorter than IV".into());
                }
                let (iv, rest) = ciphertext.split_at(AES_BLOCK_SIZE);
                let mut buf = rest.to_vec();
                let mut dec = cbc::Decryptor::<aes::Aes256>::new_from_slices(&self.aes_key, iv)
                    .map_err(|e| format!("AES-CBC init failed: {e}"))?;
                for block in buf.chunks_mut(AES_BLOCK_SIZE) {
                    dec.decrypt_block(block.try_into().unwrap());
                }
                Ok(buf)
            }
        }
    }

    pub fn authenticate(&self, message: &[u8]) -> Vec<u8> {
        authenticate_token(&self.hmac_key, message, self.protocol)
    }
}

/// Performs host-side P-256 ECDH encapsulation against an authenticator's COSE key agreement key.
pub fn ecdh_encapsulate(
    peer_cose: &CoseKey,
    protocol: PinProtocolVersion,
) -> Result<(CoseKey, HostSharedSecret), String> {
    let x: [u8; 32] = peer_cose
        .x
        .as_deref()
        .ok_or("peer COSE key missing x")?
        .try_into()
        .map_err(|_| "peer COSE key x is not 32 bytes")?;
    let y: [u8; 32] = peer_cose
        .y
        .as_deref()
        .ok_or("peer COSE key missing y")?
        .try_into()
        .map_err(|_| "peer COSE key y is not 32 bytes")?;

    let point = p256::Sec1Point::from_affine_coordinates(&x.into(), &y.into(), false);
    let peer_pk = p256::PublicKey::from_sec1_bytes(point.as_bytes())
        .map_err(|e| format!("invalid peer P-256 public key: {e}"))?;

    let mut rng = rand::rng();
    let secret = EphemeralSecret::generate_from_rng(&mut rng);
    let public = secret.public_key();
    let pub_point = public.to_sec1_point(false);
    let platform_cose = CoseKey {
        kty: 2,
        alg: -25,
        crv: Some(1),
        x: Some(pub_point.x().ok_or("missing x")?.to_vec()),
        y: Some(pub_point.y().ok_or("missing y")?.to_vec()),
    };

    let shared = secret.diffie_hellman(&peer_pk);
    let z: [u8; 32] = shared
        .raw_secret_bytes()
        .as_slice()
        .try_into()
        .map_err(|_| "invalid ECDH shared secret length")?;
    Ok((platform_cose, HostSharedSecret::from_raw_z(protocol, &z)))
}

pub fn verify_es256(x: &[u8], y: &[u8], message: &[u8], der_sig: &[u8]) -> Result<(), String> {
    use p256::ecdsa::signature::Verifier;
    let mut sec1 = Vec::with_capacity(1 + x.len() + y.len());
    sec1.push(0x04);
    sec1.extend_from_slice(x);
    sec1.extend_from_slice(y);
    let vk = p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
        .map_err(|e| format!("invalid P-256 verifying key: {e}"))?;
    let sig = p256::ecdsa::Signature::from_der(der_sig)
        .map_err(|e| format!("invalid ES256 DER signature: {e}"))?;
    vk.verify(message, &sig)
        .map_err(|e| format!("ES256 signature verification failed: {e}"))
}

pub fn verify_es384(x: &[u8], y: &[u8], message: &[u8], der_sig: &[u8]) -> Result<(), String> {
    use p384::ecdsa::signature::Verifier;
    let mut sec1 = Vec::with_capacity(1 + x.len() + y.len());
    sec1.push(0x04);
    sec1.extend_from_slice(x);
    sec1.extend_from_slice(y);
    let vk = p384::ecdsa::VerifyingKey::from_sec1_bytes(&sec1)
        .map_err(|e| format!("invalid P-384 verifying key: {e}"))?;
    let sig = p384::ecdsa::Signature::from_der(der_sig)
        .map_err(|e| format!("invalid ES384 DER signature: {e}"))?;
    vk.verify(message, &sig)
        .map_err(|e| format!("ES384 signature verification failed: {e}"))
}

pub fn verify_es256_with_private_key(
    priv_key_bytes: &[u8],
    message: &[u8],
    der_sig: &[u8],
) -> Result<(), String> {
    use p256::ecdsa::signature::Verifier;
    let sk = p256::ecdsa::SigningKey::from_slice(priv_key_bytes)
        .map_err(|e| format!("invalid P-256 private key: {e}"))?;
    let sig = p256::ecdsa::Signature::from_der(der_sig)
        .map_err(|e| format!("invalid ES256 DER signature: {e}"))?;
    sk.verifying_key()
        .verify(message, &sig)
        .map_err(|e| format!("ES256 attestation signature verification failed: {e}"))
}
