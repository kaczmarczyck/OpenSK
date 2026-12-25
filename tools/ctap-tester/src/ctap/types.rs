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

use sk_cbor as cbor;
use sk_cbor::{
    Value, cbor_array_vec, cbor_bool, cbor_int, cbor_map_collection, cbor_map_options, cbor_text,
    destructure_cbor_map,
};

pub const AUTH_FLAG_UP: u8 = 0x01;
pub const AUTH_FLAG_UV: u8 = 0x04;
pub const AUTH_FLAG_AT: u8 = 0x40;
pub const AUTH_FLAG_ED: u8 = 0x80;

pub const CTAP2_CMD_MAKE_CREDENTIAL: u8 = 0x01;
pub const CTAP2_CMD_GET_ASSERTION: u8 = 0x02;
pub const CTAP2_CMD_GET_INFO: u8 = 0x04;
pub const CTAP2_CMD_CLIENT_PIN: u8 = 0x06;
pub const CTAP2_CMD_RESET: u8 = 0x07;
pub const CTAP2_CMD_GET_NEXT_ASSERTION: u8 = 0x08;
pub const CTAP2_CMD_BIO_ENROLLMENT: u8 = 0x09;
pub const CTAP2_CMD_CREDENTIAL_MANAGEMENT: u8 = 0x0A;
pub const CTAP2_CMD_SELECTION: u8 = 0x0B;
pub const CTAP2_CMD_LARGE_BLOBS: u8 = 0x0C;
pub const CTAP2_CMD_CONFIG: u8 = 0x0D;
pub const CTAP2_CMD_VENDOR_CREDENTIAL_MANAGEMENT: u8 = 0x41;
pub const CTAP2_CMD_VENDOR_REPLUG: u8 = 0x42;

pub fn cbor_encode(value: Value) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    cbor::write(value, &mut out).map_err(|e| format!("CBOR encode failed: {e:?}"))?;
    Ok(out)
}

pub fn cbor_decode(bytes: &[u8]) -> Result<Value, String> {
    cbor::read(bytes).map_err(|e| format!("CBOR decode failed: {e:?}"))
}

/// Computes the byte length of the first complete CBOR item in `bytes`.
pub fn cbor_item_len(bytes: &[u8]) -> Result<usize, String> {
    fn read_head(bytes: &[u8], pos: &mut usize) -> Result<(u8, u64), String> {
        let first = *bytes.get(*pos).ok_or("unexpected EOF in CBOR")?;
        *pos += 1;
        let major = first >> 5;
        let ai = first & 0x1F;
        let val = match ai {
            0..=23 => ai as u64,
            24 => {
                let b = *bytes.get(*pos).ok_or("unexpected EOF in CBOR u8")?;
                *pos += 1;
                b as u64
            }
            25 => {
                let s: [u8; 2] = bytes
                    .get(*pos..*pos + 2)
                    .ok_or("unexpected EOF in CBOR u16")?
                    .try_into()
                    .unwrap();
                *pos += 2;
                u16::from_be_bytes(s) as u64
            }
            26 => {
                let s: [u8; 4] = bytes
                    .get(*pos..*pos + 4)
                    .ok_or("unexpected EOF in CBOR u32")?
                    .try_into()
                    .unwrap();
                *pos += 4;
                u32::from_be_bytes(s) as u64
            }
            27 => {
                let s: [u8; 8] = bytes
                    .get(*pos..*pos + 8)
                    .ok_or("unexpected EOF in CBOR u64")?
                    .try_into()
                    .unwrap();
                *pos += 8;
                u64::from_be_bytes(s)
            }
            _ => return Err(format!("unsupported CBOR additional info {ai}")),
        };
        Ok((major, val))
    }

    fn skip_item(bytes: &[u8], pos: &mut usize) -> Result<(), String> {
        let (major, val) = read_head(bytes, pos)?;
        match major {
            0 | 1 | 7 => Ok(()),
            2 | 3 => {
                let len = usize::try_from(val).map_err(|_| "CBOR length overflow")?;
                if *pos + len > bytes.len() {
                    return Err("truncated CBOR byte/text string".into());
                }
                *pos += len;
                Ok(())
            }
            4 => {
                for _ in 0..val {
                    skip_item(bytes, pos)?;
                }
                Ok(())
            }
            5 => {
                for _ in 0..val {
                    skip_item(bytes, pos)?;
                    skip_item(bytes, pos)?;
                }
                Ok(())
            }
            6 => skip_item(bytes, pos),
            _ => Err(format!("invalid CBOR major type {major}")),
        }
    }

    let mut pos = 0;
    skip_item(bytes, &mut pos)?;
    Ok(pos)
}

fn extract_map(val: Value) -> Result<Vec<(Value, Value)>, String> {
    val.extract_map()
        .ok_or_else(|| "expected CBOR map".to_string())
}

fn extract_array(val: Value) -> Result<Vec<Value>, String> {
    val.extract_array()
        .ok_or_else(|| "expected CBOR array".to_string())
}

fn extract_bytes(val: Value) -> Result<Vec<u8>, String> {
    val.extract_byte_string()
        .ok_or_else(|| "expected CBOR byte string".to_string())
}

fn extract_text(val: Value) -> Result<String, String> {
    val.extract_text_string()
        .ok_or_else(|| "expected CBOR text string".to_string())
}

fn extract_u64(val: Value) -> Result<u64, String> {
    val.extract_unsigned()
        .ok_or_else(|| "expected CBOR unsigned int".to_string())
}

fn extract_i64(val: Value) -> Result<i64, String> {
    val.extract_integer()
        .ok_or_else(|| "expected CBOR integer".to_string())
}

fn extract_bool(val: Value) -> Result<bool, String> {
    val.extract_bool()
        .ok_or_else(|| "expected CBOR bool".to_string())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum PinProtocolVersion {
    V1 = 1,
    V2 = 2,
}

impl From<PinProtocolVersion> for Value {
    fn from(v: PinProtocolVersion) -> Self {
        (v as u64).into()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(i64)]
pub enum SignatureAlgorithm {
    Es256 = -7,
    Eddsa = -8,
    Es384 = -35,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum CredentialProtectionPolicy {
    UserVerificationOptional = 1,
    UserVerificationOptionalWithCredentialIdList = 2,
    UserVerificationRequired = 3,
}

impl CredentialProtectionPolicy {
    pub fn from_u64(v: u64) -> Result<Self, String> {
        match v {
            1 => Ok(Self::UserVerificationOptional),
            2 => Ok(Self::UserVerificationOptionalWithCredentialIdList),
            3 => Ok(Self::UserVerificationRequired),
            _ => Err(format!("invalid credProtect policy {v}")),
        }
    }
}

impl From<CredentialProtectionPolicy> for Value {
    fn from(v: CredentialProtectionPolicy) -> Self {
        (v as u64).into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyCredentialRpEntity {
    pub id: String,
    pub name: Option<String>,
    pub icon: Option<String>,
}

impl PublicKeyCredentialRpEntity {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: None,
            icon: None,
        }
    }

    pub fn from_cbor(val: Value) -> Result<Self, String> {
        destructure_cbor_map! {
            let {
                "id" => id,
                "icon" => icon,
                "name" => name,
            } = extract_map(val)?;
        }
        Ok(Self {
            id: extract_text(id.ok_or("RP entity missing id")?)?,
            name: name.map(extract_text).transpose()?,
            icon: icon.map(extract_text).transpose()?,
        })
    }
}

impl From<PublicKeyCredentialRpEntity> for Value {
    fn from(rp: PublicKeyCredentialRpEntity) -> Self {
        cbor_map_options! {
            "id" => rp.id,
            "icon" => rp.icon,
            "name" => rp.name,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyCredentialUserEntity {
    pub id: Vec<u8>,
    pub name: Option<String>,
    pub display_name: Option<String>,
    pub icon: Option<String>,
}

impl PublicKeyCredentialUserEntity {
    pub fn new(id: Vec<u8>) -> Self {
        Self {
            id,
            name: None,
            display_name: None,
            icon: None,
        }
    }

    pub fn from_cbor(val: Value) -> Result<Self, String> {
        destructure_cbor_map! {
            let {
                "id" => id,
                "icon" => icon,
                "name" => name,
                "displayName" => display_name,
            } = extract_map(val)?;
        }
        Ok(Self {
            id: extract_bytes(id.ok_or("user entity missing id")?)?,
            name: name.map(extract_text).transpose()?,
            display_name: display_name.map(extract_text).transpose()?,
            icon: icon.map(extract_text).transpose()?,
        })
    }
}

impl From<PublicKeyCredentialUserEntity> for Value {
    fn from(user: PublicKeyCredentialUserEntity) -> Self {
        cbor_map_options! {
            "id" => user.id,
            "icon" => user.icon,
            "name" => user.name,
            "displayName" => user.display_name,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyCredentialParameter {
    pub cred_type: String,
    pub alg: i64,
}

impl PublicKeyCredentialParameter {
    pub fn public_key(alg: SignatureAlgorithm) -> Self {
        Self {
            cred_type: "public-key".to_string(),
            alg: alg as i64,
        }
    }

    pub fn from_cbor(val: Value) -> Result<Self, String> {
        destructure_cbor_map! {
            let {
                "alg" => alg,
                "type" => cred_type,
            } = extract_map(val)?;
        }
        Ok(Self {
            cred_type: extract_text(cred_type.ok_or("cred param missing type")?)?,
            alg: extract_i64(alg.ok_or("cred param missing alg")?)?,
        })
    }
}

impl From<PublicKeyCredentialParameter> for Value {
    fn from(p: PublicKeyCredentialParameter) -> Self {
        cbor_map_options! {
            "alg" => p.alg,
            "type" => p.cred_type,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyCredentialDescriptor {
    pub cred_type: String,
    pub id: Vec<u8>,
    pub transports: Option<Vec<String>>,
}

impl PublicKeyCredentialDescriptor {
    pub fn public_key(id: Vec<u8>) -> Self {
        Self {
            cred_type: "public-key".to_string(),
            id,
            transports: None,
        }
    }

    pub fn from_cbor(val: Value) -> Result<Self, String> {
        destructure_cbor_map! {
            let {
                "id" => id,
                "type" => cred_type,
                "transports" => transports,
            } = extract_map(val)?;
        }
        let transports = match transports {
            Some(v) => Some(
                extract_array(v)?
                    .into_iter()
                    .map(extract_text)
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            None => None,
        };
        Ok(Self {
            cred_type: extract_text(cred_type.ok_or("descriptor missing type")?)?,
            id: extract_bytes(id.ok_or("descriptor missing id")?)?,
            transports,
        })
    }
}

impl From<PublicKeyCredentialDescriptor> for Value {
    fn from(d: PublicKeyCredentialDescriptor) -> Self {
        cbor_map_options! {
            "id" => d.id,
            "type" => d.cred_type,
            "transports" => d.transports.map(|t| cbor_array_vec!(t)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CoseKey {
    pub kty: i64,
    pub alg: i64,
    pub crv: Option<i64>,
    pub x: Option<Vec<u8>>,
    pub y: Option<Vec<u8>>,
}

impl CoseKey {
    pub fn from_cbor(val: Value) -> Result<Self, String> {
        destructure_cbor_map! {
            let {
                1 => kty,
                3 => alg,
                -1 => crv,
                -2 => x,
                -3 => y,
            } = extract_map(val)?;
        }
        Ok(Self {
            kty: extract_i64(kty.ok_or("COSE key missing kty")?)?,
            alg: extract_i64(alg.ok_or("COSE key missing alg")?)?,
            crv: crv.map(extract_i64).transpose()?,
            x: x.map(extract_bytes).transpose()?,
            y: y.map(extract_bytes).transpose()?,
        })
    }
}

impl From<CoseKey> for Value {
    fn from(k: CoseKey) -> Self {
        cbor_map_options! {
            1 => k.kty,
            3 => k.alg,
            -1 => k.crv,
            -2 => k.x,
            -3 => k.y,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MakeCredentialExtensions {
    pub hmac_secret: Option<bool>,
    pub cred_protect: Option<CredentialProtectionPolicy>,
    pub min_pin_length: Option<bool>,
    pub cred_blob: Option<Vec<u8>>,
    pub large_blob_key: Option<bool>,
}

impl MakeCredentialExtensions {
    pub fn is_empty(&self) -> bool {
        self.hmac_secret.is_none()
            && self.cred_protect.is_none()
            && self.min_pin_length.is_none()
            && self.cred_blob.is_none()
            && self.large_blob_key.is_none()
    }
}

impl From<MakeCredentialExtensions> for Value {
    fn from(ext: MakeCredentialExtensions) -> Self {
        cbor_map_options! {
            "credBlob" => ext.cred_blob,
            "credProtect" => ext.cred_protect,
            "hmac-secret" => ext.hmac_secret,
            "largeBlobKey" => ext.large_blob_key,
            "minPinLength" => ext.min_pin_length,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MakeCredentialOptions {
    pub rk: Option<bool>,
    pub uv: Option<bool>,
}

impl MakeCredentialOptions {
    pub fn is_empty(&self) -> bool {
        self.rk.is_none() && self.uv.is_none()
    }
}

impl From<MakeCredentialOptions> for Value {
    fn from(opts: MakeCredentialOptions) -> Self {
        cbor_map_options! {
            "rk" => opts.rk,
            "uv" => opts.uv,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MakeCredentialRequest {
    pub client_data_hash: Vec<u8>,
    pub rp: PublicKeyCredentialRpEntity,
    pub user: PublicKeyCredentialUserEntity,
    pub pub_key_cred_params: Vec<PublicKeyCredentialParameter>,
    pub exclude_list: Option<Vec<PublicKeyCredentialDescriptor>>,
    pub extensions: MakeCredentialExtensions,
    pub options: MakeCredentialOptions,
    pub pin_uv_auth_param: Option<Vec<u8>>,
    pub pin_uv_auth_protocol: Option<PinProtocolVersion>,
    pub enterprise_attestation: Option<u64>,
}

impl MakeCredentialRequest {
    pub fn minimal(rp_id: impl Into<String>, user_id: Vec<u8>) -> Self {
        Self {
            client_data_hash: vec![0xCD; 32],
            rp: PublicKeyCredentialRpEntity::new(rp_id),
            user: PublicKeyCredentialUserEntity::new(user_id),
            pub_key_cred_params: vec![PublicKeyCredentialParameter::public_key(
                SignatureAlgorithm::Es256,
            )],
            exclude_list: None,
            extensions: MakeCredentialExtensions::default(),
            options: MakeCredentialOptions {
                rk: Some(true),
                uv: None,
            },
            pin_uv_auth_param: None,
            pin_uv_auth_protocol: None,
            enterprise_attestation: None,
        }
    }
}

impl From<MakeCredentialRequest> for Value {
    fn from(req: MakeCredentialRequest) -> Self {
        let extensions = (!req.extensions.is_empty()).then(|| Value::from(req.extensions));
        let options = (!req.options.is_empty()).then(|| Value::from(req.options));
        cbor_map_options! {
            0x01 => req.client_data_hash,
            0x02 => req.rp,
            0x03 => req.user,
            0x04 => cbor_array_vec!(req.pub_key_cred_params),
            0x05 => req.exclude_list.map(|v| cbor_array_vec!(v)),
            0x06 => extensions,
            0x07 => options,
            0x08 => req.pin_uv_auth_param,
            0x09 => req.pin_uv_auth_protocol,
            0x0A => req.enterprise_attestation,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackedAttestationStatement {
    pub alg: i64,
    pub sig: Vec<u8>,
    pub x5c: Option<Vec<Vec<u8>>>,
}

impl PackedAttestationStatement {
    pub fn from_cbor(val: Value) -> Result<Self, String> {
        destructure_cbor_map! {
            let {
                "alg" => alg,
                "sig" => sig,
                "x5c" => x5c,
            } = extract_map(val)?;
        }
        let x5c = match x5c {
            Some(v) => Some(
                extract_array(v)?
                    .into_iter()
                    .map(extract_bytes)
                    .collect::<Result<Vec<_>, _>>()?,
            ),
            None => None,
        };
        Ok(Self {
            alg: extract_i64(alg.ok_or("attStmt missing alg")?)?,
            sig: extract_bytes(sig.ok_or("attStmt missing sig")?)?,
            x5c,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MakeCredentialResponse {
    pub fmt: String,
    pub auth_data: Vec<u8>,
    pub att_stmt: PackedAttestationStatement,
    pub ep_att: Option<bool>,
    pub large_blob_key: Option<Vec<u8>>,
}

impl MakeCredentialResponse {
    pub fn from_cbor(val: Value) -> Result<Self, String> {
        destructure_cbor_map! {
            let {
                0x01 => fmt,
                0x02 => auth_data,
                0x03 => att_stmt,
                0x04 => ep_att,
                0x05 => large_blob_key,
            } = extract_map(val)?;
        }
        Ok(Self {
            fmt: extract_text(fmt.ok_or("MakeCredential missing fmt")?)?,
            auth_data: extract_bytes(auth_data.ok_or("MakeCredential missing authData")?)?,
            att_stmt: PackedAttestationStatement::from_cbor(
                att_stmt.ok_or("MakeCredential missing attStmt")?,
            )?,
            ep_att: ep_att.map(extract_bool).transpose()?,
            large_blob_key: large_blob_key.map(extract_bytes).transpose()?,
        })
    }

    pub fn parse_auth_data(&self) -> Result<ParsedAuthData, String> {
        ParsedAuthData::parse(&self.auth_data)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestedCredentialData {
    pub aaguid: [u8; 16],
    pub credential_id: Vec<u8>,
    pub credential_public_key: CoseKey,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedAuthData {
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
    pub attested_credential_data: Option<AttestedCredentialData>,
    pub extensions_cbor: Option<Vec<u8>>,
    pub extensions: Option<Value>,
}

impl ParsedAuthData {
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() < 37 {
            return Err(format!("authData too short: {} bytes", bytes.len()));
        }
        let mut rp_id_hash = [0u8; 32];
        rp_id_hash.copy_from_slice(&bytes[0..32]);
        let flags = bytes[32];
        let sign_count = u32::from_be_bytes(bytes[33..37].try_into().unwrap());
        let mut rest = &bytes[37..];

        let attested_credential_data = if flags & AUTH_FLAG_AT != 0 {
            if rest.len() < 18 {
                return Err("authData AT section truncated".into());
            }
            let mut aaguid = [0u8; 16];
            aaguid.copy_from_slice(&rest[0..16]);
            let cred_id_len = u16::from_be_bytes([rest[16], rest[17]]) as usize;
            rest = &rest[18..];
            if rest.len() < cred_id_len {
                return Err("authData credentialId truncated".into());
            }
            let credential_id = rest[..cred_id_len].to_vec();
            rest = &rest[cred_id_len..];
            let cose_len = cbor_item_len(rest)?;
            let cose_val = cbor_decode(&rest[..cose_len])?;
            let credential_public_key = CoseKey::from_cbor(cose_val)?;
            rest = &rest[cose_len..];
            Some(AttestedCredentialData {
                aaguid,
                credential_id,
                credential_public_key,
            })
        } else {
            None
        };

        let (extensions_cbor, extensions) = if flags & AUTH_FLAG_ED != 0 {
            let ext_val = cbor_decode(rest)?;
            (Some(rest.to_vec()), Some(ext_val))
        } else {
            if !rest.is_empty() {
                return Err(format!(
                    "unexpected trailing {} bytes in authData without ED flag",
                    rest.len()
                ));
            }
            (None, None)
        };

        Ok(Self {
            rp_id_hash,
            flags,
            sign_count,
            attested_credential_data,
            extensions_cbor,
            extensions,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HmacSecretInput {
    pub key_agreement: CoseKey,
    pub salt_enc: Vec<u8>,
    pub salt_auth: Vec<u8>,
    pub pin_uv_auth_protocol: Option<PinProtocolVersion>,
}

impl From<HmacSecretInput> for Value {
    fn from(h: HmacSecretInput) -> Self {
        cbor_map_options! {
            0x01 => Value::from(h.key_agreement),
            0x02 => h.salt_enc,
            0x03 => h.salt_auth,
            0x04 => h.pin_uv_auth_protocol,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GetAssertionExtensions {
    pub hmac_secret: Option<HmacSecretInput>,
    pub cred_blob: Option<bool>,
    pub large_blob_key: Option<bool>,
}

impl GetAssertionExtensions {
    pub fn is_empty(&self) -> bool {
        self.hmac_secret.is_none() && self.cred_blob.is_none() && self.large_blob_key.is_none()
    }
}

impl From<GetAssertionExtensions> for Value {
    fn from(ext: GetAssertionExtensions) -> Self {
        cbor_map_options! {
            "credBlob" => ext.cred_blob,
            "hmac-secret" => ext.hmac_secret.map(Value::from),
            "largeBlobKey" => ext.large_blob_key,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GetAssertionOptions {
    pub up: Option<bool>,
    pub uv: Option<bool>,
}

impl GetAssertionOptions {
    pub fn is_empty(&self) -> bool {
        self.up.is_none() && self.uv.is_none()
    }
}

impl From<GetAssertionOptions> for Value {
    fn from(opts: GetAssertionOptions) -> Self {
        cbor_map_options! {
            "up" => opts.up,
            "uv" => opts.uv,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetAssertionRequest {
    pub rp_id: String,
    pub client_data_hash: Vec<u8>,
    pub allow_list: Option<Vec<PublicKeyCredentialDescriptor>>,
    pub extensions: GetAssertionExtensions,
    pub options: GetAssertionOptions,
    pub pin_uv_auth_param: Option<Vec<u8>>,
    pub pin_uv_auth_protocol: Option<PinProtocolVersion>,
}

impl GetAssertionRequest {
    pub fn minimal(rp_id: impl Into<String>) -> Self {
        Self {
            rp_id: rp_id.into(),
            client_data_hash: vec![0xCD; 32],
            allow_list: None,
            extensions: GetAssertionExtensions::default(),
            options: GetAssertionOptions::default(),
            pin_uv_auth_param: None,
            pin_uv_auth_protocol: None,
        }
    }
}

impl From<GetAssertionRequest> for Value {
    fn from(req: GetAssertionRequest) -> Self {
        let extensions = (!req.extensions.is_empty()).then(|| Value::from(req.extensions));
        let options = (!req.options.is_empty()).then(|| Value::from(req.options));
        cbor_map_options! {
            0x01 => req.rp_id,
            0x02 => req.client_data_hash,
            0x03 => req.allow_list.map(|v| cbor_array_vec!(v)),
            0x04 => extensions,
            0x05 => options,
            0x06 => req.pin_uv_auth_param,
            0x07 => req.pin_uv_auth_protocol,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetAssertionResponse {
    pub credential: Option<PublicKeyCredentialDescriptor>,
    pub auth_data: Vec<u8>,
    pub signature: Vec<u8>,
    pub user: Option<PublicKeyCredentialUserEntity>,
    pub number_of_credentials: Option<u64>,
    pub large_blob_key: Option<Vec<u8>>,
}

impl GetAssertionResponse {
    pub fn from_cbor(val: Value) -> Result<Self, String> {
        destructure_cbor_map! {
            let {
                0x01 => credential,
                0x02 => auth_data,
                0x03 => signature,
                0x04 => user,
                0x05 => number_of_credentials,
                0x07 => large_blob_key,
            } = extract_map(val)?;
        }
        Ok(Self {
            credential: credential
                .map(PublicKeyCredentialDescriptor::from_cbor)
                .transpose()?,
            auth_data: extract_bytes(auth_data.ok_or("GetAssertion missing authData")?)?,
            signature: extract_bytes(signature.ok_or("GetAssertion missing signature")?)?,
            user: user
                .map(PublicKeyCredentialUserEntity::from_cbor)
                .transpose()?,
            number_of_credentials: number_of_credentials.map(extract_u64).transpose()?,
            large_blob_key: large_blob_key.map(extract_bytes).transpose()?,
        })
    }

    pub fn parse_auth_data(&self) -> Result<ParsedAuthData, String> {
        ParsedAuthData::parse(&self.auth_data)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetInfoResponse {
    pub versions: Vec<String>,
    pub extensions: Option<Vec<String>>,
    pub aaguid: [u8; 16],
    pub options: Option<Vec<(String, bool)>>,
    pub max_msg_size: Option<u64>,
    pub pin_protocols: Option<Vec<u64>>,
    pub max_credential_count_in_list: Option<u64>,
    pub max_credential_id_length: Option<u64>,
    pub transports: Option<Vec<String>>,
    pub algorithms: Option<Vec<PublicKeyCredentialParameter>>,
    pub max_serialized_large_blob_array: Option<u64>,
    pub force_pin_change: Option<bool>,
    pub min_pin_length: Option<u64>,
    pub firmware_version: Option<u64>,
    pub max_cred_blob_length: Option<u64>,
    pub max_rp_ids_for_set_min_pin_length: Option<u64>,
    pub preferred_platform_uv_attempts: Option<u64>,
    pub uv_modality: Option<u64>,
    pub remaining_discoverable_credentials: Option<u64>,
    pub uv_count_since_last_pin_entry: Option<u64>,
}

impl GetInfoResponse {
    pub fn from_cbor(val: Value) -> Result<Self, String> {
        destructure_cbor_map! {
            let {
                0x01 => versions,
                0x02 => extensions,
                0x03 => aaguid,
                0x04 => options,
                0x05 => max_msg_size,
                0x06 => pin_protocols,
                0x07 => max_credential_count_in_list,
                0x08 => max_credential_id_length,
                0x09 => transports,
                0x0A => algorithms,
                0x0B => max_serialized_large_blob_array,
                0x0C => force_pin_change,
                0x0D => min_pin_length,
                0x0E => firmware_version,
                0x0F => max_cred_blob_length,
                0x10 => max_rp_ids_for_set_min_pin_length,
                0x11 => preferred_platform_uv_attempts,
                0x12 => uv_modality,
                0x14 => remaining_discoverable_credentials,
                0x17 => uv_count_since_last_pin_entry,
            } = extract_map(val)?;
        }
        let versions = extract_array(versions.ok_or("GetInfo missing versions")?)?
            .into_iter()
            .map(extract_text)
            .collect::<Result<Vec<_>, _>>()?;
        let extensions = extensions
            .map(|v| {
                extract_array(v)?
                    .into_iter()
                    .map(extract_text)
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        let aaguid_bytes = extract_bytes(aaguid.ok_or("GetInfo missing aaguid")?)?;
        let aaguid: [u8; 16] = aaguid_bytes
            .try_into()
            .map_err(|_| "GetInfo aaguid is not 16 bytes")?;
        let options = options
            .map(|v| {
                extract_map(v)?
                    .into_iter()
                    .map(|(k, v)| Ok((extract_text(k)?, extract_bool(v)?)))
                    .collect::<Result<Vec<_>, String>>()
            })
            .transpose()?;
        let pin_protocols = pin_protocols
            .map(|v| {
                extract_array(v)?
                    .into_iter()
                    .map(extract_u64)
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        let transports = transports
            .map(|v| {
                extract_array(v)?
                    .into_iter()
                    .map(extract_text)
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        let algorithms = algorithms
            .map(|v| {
                extract_array(v)?
                    .into_iter()
                    .map(PublicKeyCredentialParameter::from_cbor)
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;

        Ok(Self {
            versions,
            extensions,
            aaguid,
            options,
            max_msg_size: max_msg_size.map(extract_u64).transpose()?,
            pin_protocols,
            max_credential_count_in_list: max_credential_count_in_list
                .map(extract_u64)
                .transpose()?,
            max_credential_id_length: max_credential_id_length.map(extract_u64).transpose()?,
            transports,
            algorithms,
            max_serialized_large_blob_array: max_serialized_large_blob_array
                .map(extract_u64)
                .transpose()?,
            force_pin_change: force_pin_change.map(extract_bool).transpose()?,
            min_pin_length: min_pin_length.map(extract_u64).transpose()?,
            firmware_version: firmware_version.map(extract_u64).transpose()?,
            max_cred_blob_length: max_cred_blob_length.map(extract_u64).transpose()?,
            max_rp_ids_for_set_min_pin_length: max_rp_ids_for_set_min_pin_length
                .map(extract_u64)
                .transpose()?,
            preferred_platform_uv_attempts: preferred_platform_uv_attempts
                .map(extract_u64)
                .transpose()?,
            uv_modality: uv_modality.map(extract_u64).transpose()?,
            remaining_discoverable_credentials: remaining_discoverable_credentials
                .map(extract_u64)
                .transpose()?,
            uv_count_since_last_pin_entry: uv_count_since_last_pin_entry
                .map(extract_u64)
                .transpose()?,
        })
    }

    pub fn option(&self, key: &str) -> Option<bool> {
        self.options
            .as_ref()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| *v)
    }

    pub fn supports_pin_protocol(&self, protocol: u64) -> bool {
        self.pin_protocols
            .as_ref()
            .is_some_and(|p| p.contains(&protocol))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum ClientPinSubCommand {
    GetPinRetries = 0x01,
    GetKeyAgreement = 0x02,
    SetPin = 0x03,
    ChangePin = 0x04,
    GetPinToken = 0x05,
    GetPinUvAuthTokenUsingUvWithPermissions = 0x06,
    GetUvRetries = 0x07,
    GetPinUvAuthTokenUsingPinWithPermissions = 0x09,
}

impl From<ClientPinSubCommand> for Value {
    fn from(v: ClientPinSubCommand) -> Self {
        (v as u64).into()
    }
}

pub const PERM_MC: u8 = 0x01;
pub const PERM_GA: u8 = 0x02;
pub const PERM_CM: u8 = 0x04;
pub const PERM_BE: u8 = 0x08;
pub const PERM_LBW: u8 = 0x10;
pub const PERM_ACFG: u8 = 0x20;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientPinRequest {
    pub pin_uv_auth_protocol: PinProtocolVersion,
    pub sub_command: ClientPinSubCommand,
    pub key_agreement: Option<CoseKey>,
    pub pin_uv_auth_param: Option<Vec<u8>>,
    pub new_pin_enc: Option<Vec<u8>>,
    pub pin_hash_enc: Option<Vec<u8>>,
    pub permissions: Option<u8>,
    pub permissions_rp_id: Option<String>,
}

impl From<ClientPinRequest> for Value {
    fn from(req: ClientPinRequest) -> Self {
        cbor_map_options! {
            0x01 => req.pin_uv_auth_protocol,
            0x02 => req.sub_command,
            0x03 => req.key_agreement.map(Value::from),
            0x04 => req.pin_uv_auth_param,
            0x05 => req.new_pin_enc,
            0x06 => req.pin_hash_enc,
            0x09 => req.permissions.map(|p| p as u64),
            0x0A => req.permissions_rp_id,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientPinResponse {
    pub key_agreement: Option<CoseKey>,
    pub pin_uv_auth_token: Option<Vec<u8>>,
    pub retries: Option<u64>,
    pub power_cycle_state: Option<bool>,
    pub uv_retries: Option<u64>,
}

impl ClientPinResponse {
    pub fn from_cbor(val: Value) -> Result<Self, String> {
        destructure_cbor_map! {
            let {
                0x01 => key_agreement,
                0x02 => pin_uv_auth_token,
                0x03 => retries,
                0x04 => power_cycle_state,
                0x05 => uv_retries,
            } = extract_map(val)?;
        }
        Ok(Self {
            key_agreement: key_agreement.map(CoseKey::from_cbor).transpose()?,
            pin_uv_auth_token: pin_uv_auth_token.map(extract_bytes).transpose()?,
            retries: retries.map(extract_u64).transpose()?,
            power_cycle_state: power_cycle_state.map(extract_bool).transpose()?,
            uv_retries: uv_retries.map(extract_u64).transpose()?,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum ConfigSubCommand {
    EnableEnterpriseAttestation = 0x01,
    ToggleAlwaysUv = 0x02,
    SetMinPinLength = 0x03,
    VendorPrototype = 0xFF,
}

impl From<ConfigSubCommand> for Value {
    fn from(v: ConfigSubCommand) -> Self {
        (v as u64).into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigRequest {
    pub sub_command: ConfigSubCommand,
    pub sub_command_params: Option<Value>,
    pub pin_uv_auth_protocol: Option<PinProtocolVersion>,
    pub pin_uv_auth_param: Option<Vec<u8>>,
}

impl From<ConfigRequest> for Value {
    fn from(req: ConfigRequest) -> Self {
        cbor_map_options! {
            0x01 => req.sub_command,
            0x02 => req.sub_command_params,
            0x03 => req.pin_uv_auth_protocol,
            0x04 => req.pin_uv_auth_param,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum CredentialManagementSubCommand {
    GetCredsMetadata = 0x01,
    EnumerateRpsBegin = 0x02,
    EnumerateRpsGetNextRp = 0x03,
    EnumerateCredentialsBegin = 0x04,
    EnumerateCredentialsGetNextCredential = 0x05,
    DeleteCredential = 0x06,
    UpdateUserInformation = 0x07,
}

impl From<CredentialManagementSubCommand> for Value {
    fn from(v: CredentialManagementSubCommand) -> Self {
        (v as u64).into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialManagementRequest {
    pub sub_command: CredentialManagementSubCommand,
    pub sub_command_params: Option<Value>,
    pub pin_uv_auth_protocol: Option<PinProtocolVersion>,
    pub pin_uv_auth_param: Option<Vec<u8>>,
}

impl From<CredentialManagementRequest> for Value {
    fn from(req: CredentialManagementRequest) -> Self {
        cbor_map_options! {
            0x01 => req.sub_command,
            0x02 => req.sub_command_params,
            0x03 => req.pin_uv_auth_protocol,
            0x04 => req.pin_uv_auth_param,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CredentialManagementResponse {
    pub existing_resident_credentials_count: Option<u64>,
    pub max_possible_remaining_resident_credentials_count: Option<u64>,
    pub rp: Option<PublicKeyCredentialRpEntity>,
    pub rp_id_hash: Option<Vec<u8>>,
    pub total_rps: Option<u64>,
    pub user: Option<PublicKeyCredentialUserEntity>,
    pub credential_id: Option<PublicKeyCredentialDescriptor>,
    pub public_key: Option<CoseKey>,
    pub total_credentials: Option<u64>,
    pub cred_protect: Option<CredentialProtectionPolicy>,
    pub large_blob_key: Option<Vec<u8>>,
}

impl CredentialManagementResponse {
    pub fn from_cbor(val: Value) -> Result<Self, String> {
        destructure_cbor_map! {
            let {
                0x01 => existing_resident_credentials_count,
                0x02 => max_possible_remaining_resident_credentials_count,
                0x03 => rp,
                0x04 => rp_id_hash,
                0x05 => total_rps,
                0x06 => user,
                0x07 => credential_id,
                0x08 => public_key,
                0x09 => total_credentials,
                0x0A => cred_protect,
                0x0B => large_blob_key,
            } = extract_map(val)?;
        }
        Ok(Self {
            existing_resident_credentials_count: existing_resident_credentials_count
                .map(extract_u64)
                .transpose()?,
            max_possible_remaining_resident_credentials_count:
                max_possible_remaining_resident_credentials_count
                    .map(extract_u64)
                    .transpose()?,
            rp: rp.map(PublicKeyCredentialRpEntity::from_cbor).transpose()?,
            rp_id_hash: rp_id_hash.map(extract_bytes).transpose()?,
            total_rps: total_rps.map(extract_u64).transpose()?,
            user: user
                .map(PublicKeyCredentialUserEntity::from_cbor)
                .transpose()?,
            credential_id: credential_id
                .map(PublicKeyCredentialDescriptor::from_cbor)
                .transpose()?,
            public_key: public_key.map(CoseKey::from_cbor).transpose()?,
            total_credentials: total_credentials.map(extract_u64).transpose()?,
            cred_protect: cred_protect
                .map(|v| CredentialProtectionPolicy::from_u64(extract_u64(v)?))
                .transpose()?,
            large_blob_key: large_blob_key.map(extract_bytes).transpose()?,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LargeBlobsRequest {
    pub get: Option<usize>,
    pub set: Option<Vec<u8>>,
    pub offset: usize,
    pub length: Option<usize>,
    pub pin_uv_auth_param: Option<Vec<u8>>,
    pub pin_uv_auth_protocol: Option<PinProtocolVersion>,
}

impl From<LargeBlobsRequest> for Value {
    fn from(req: LargeBlobsRequest) -> Self {
        cbor_map_options! {
            0x01 => req.get.map(|v| v as u64),
            0x02 => req.set,
            0x03 => req.offset as u64,
            0x04 => req.length.map(|v| v as u64),
            0x05 => req.pin_uv_auth_param,
            0x06 => req.pin_uv_auth_protocol,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LargeBlobsResponse {
    pub config: Vec<u8>,
}

impl LargeBlobsResponse {
    pub fn from_cbor(val: Value) -> Result<Self, String> {
        destructure_cbor_map! {
            let {
                0x01 => config,
            } = extract_map(val)?;
        }
        Ok(Self {
            config: extract_bytes(config.ok_or("LargeBlobs response missing config")?)?,
        })
    }
}

pub const BIO_MODALITY_FINGERPRINT: u64 = 0x01;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum BioEnrollmentSubCommand {
    EnrollBegin = 0x01,
    EnrollCaptureNextSample = 0x02,
    CancelCurrentEnrollment = 0x03,
    EnumerateEnrollments = 0x04,
    SetFriendlyName = 0x05,
    RemoveEnrollment = 0x06,
    GetFingerprintSensorInfo = 0x07,
}

impl From<BioEnrollmentSubCommand> for Value {
    fn from(v: BioEnrollmentSubCommand) -> Self {
        (v as u64).into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BioEnrollmentRequest {
    pub modality: Option<u64>,
    pub sub_command: Option<BioEnrollmentSubCommand>,
    pub sub_command_params: Option<Value>,
    pub pin_uv_auth_protocol: Option<PinProtocolVersion>,
    pub pin_uv_auth_param: Option<Vec<u8>>,
    pub get_modality: Option<bool>,
}

impl From<BioEnrollmentRequest> for Value {
    fn from(req: BioEnrollmentRequest) -> Self {
        cbor_map_options! {
            0x01 => req.modality,
            0x02 => req.sub_command,
            0x03 => req.sub_command_params,
            0x04 => req.pin_uv_auth_protocol,
            0x05 => req.pin_uv_auth_param,
            0x06 => req.get_modality,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TemplateInfo {
    pub template_id: Vec<u8>,
    pub template_friendly_name: Option<String>,
}

impl TemplateInfo {
    pub fn from_cbor(val: Value) -> Result<Self, String> {
        destructure_cbor_map! {
            let {
                0x01 => template_id,
                0x02 => template_friendly_name,
            } = extract_map(val)?;
        }
        Ok(Self {
            template_id: extract_bytes(template_id.ok_or("TemplateInfo missing id")?)?,
            template_friendly_name: template_friendly_name.map(extract_text).transpose()?,
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BioSensorInfo {
    pub modality: Option<u64>,
    pub fingerprint_kind: Option<u64>,
    pub max_capture_samples_required_for_enroll: Option<u64>,
    pub max_template_friendly_name: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BioEnrollmentResponse {
    pub modality: Option<u64>,
    pub fingerprint_kind: Option<u64>,
    pub max_capture_samples_required_for_enroll: Option<u64>,
    pub template_id: Option<Vec<u8>>,
    pub last_enroll_sample_status: Option<u64>,
    pub remaining_samples: Option<u64>,
    pub template_infos: Option<Vec<TemplateInfo>>,
    pub max_template_friendly_name: Option<u64>,
}

impl BioEnrollmentResponse {
    pub fn from_cbor(val: Value) -> Result<Self, String> {
        destructure_cbor_map! {
            let {
                0x01 => modality,
                0x02 => fingerprint_kind,
                0x03 => max_capture_samples_required_for_enroll,
                0x04 => template_id,
                0x05 => last_enroll_sample_status,
                0x06 => remaining_samples,
                0x07 => template_infos,
                0x08 => max_template_friendly_name,
            } = extract_map(val)?;
        }
        let template_infos = template_infos
            .map(|v| {
                extract_array(v)?
                    .into_iter()
                    .map(TemplateInfo::from_cbor)
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        Ok(Self {
            modality: modality.map(extract_u64).transpose()?,
            fingerprint_kind: fingerprint_kind.map(extract_u64).transpose()?,
            max_capture_samples_required_for_enroll: max_capture_samples_required_for_enroll
                .map(extract_u64)
                .transpose()?,
            template_id: template_id.map(extract_bytes).transpose()?,
            last_enroll_sample_status: last_enroll_sample_status.map(extract_u64).transpose()?,
            remaining_samples: remaining_samples.map(extract_u64).transpose()?,
            template_infos,
            max_template_friendly_name: max_template_friendly_name.map(extract_u64).transpose()?,
        })
    }

    pub fn into_sensor_info(self) -> BioSensorInfo {
        BioSensorInfo {
            modality: self.modality,
            fingerprint_kind: self.fingerprint_kind,
            max_capture_samples_required_for_enroll: self.max_capture_samples_required_for_enroll,
            max_template_friendly_name: self.max_template_friendly_name,
        }
    }
}

/// Helper to build a CBOR map with string keys and bool/int values (used in assertions).
pub fn cbor_options_map(entries: Vec<(&str, bool)>) -> Value {
    let items: Vec<(Value, Value)> = entries
        .into_iter()
        .map(|(k, v)| (cbor_text!(k), cbor_bool!(v)))
        .collect();
    cbor_map_collection!(items)
}

pub fn cbor_int_map(entries: Vec<(i64, i64)>) -> Value {
    let items: Vec<(Value, Value)> = entries
        .into_iter()
        .map(|(k, v)| (cbor_int!(k), cbor_int!(v)))
        .collect();
    cbor_map_collection!(items)
}
