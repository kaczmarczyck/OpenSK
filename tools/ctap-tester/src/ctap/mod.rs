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

pub mod crypto;
pub mod status;
pub mod types;
pub mod u2f;

use crate::ctap::crypto::{authenticate_token, ecdh_encapsulate, pad_pin, sha256};
use crate::ctap::status::{Ctap1StatusCode, Ctap2StatusCode};
use crate::ctap::types::{
    BIO_MODALITY_FINGERPRINT, BioEnrollmentRequest, BioEnrollmentResponse, BioEnrollmentSubCommand,
    CTAP2_CMD_BIO_ENROLLMENT, CTAP2_CMD_CLIENT_PIN, CTAP2_CMD_CONFIG,
    CTAP2_CMD_CREDENTIAL_MANAGEMENT, CTAP2_CMD_GET_ASSERTION, CTAP2_CMD_GET_INFO,
    CTAP2_CMD_GET_NEXT_ASSERTION, CTAP2_CMD_LARGE_BLOBS, CTAP2_CMD_MAKE_CREDENTIAL,
    CTAP2_CMD_RESET, CTAP2_CMD_SELECTION, CTAP2_CMD_VENDOR_REPLUG, ClientPinRequest,
    ClientPinResponse, ClientPinSubCommand, ConfigRequest, ConfigSubCommand, CoseKey,
    CredentialManagementRequest, CredentialManagementResponse, CredentialManagementSubCommand,
    GetAssertionRequest, GetAssertionResponse, GetInfoResponse, LargeBlobsRequest,
    LargeBlobsResponse, MakeCredentialRequest, MakeCredentialResponse, PERM_BE, PERM_CM,
    PinProtocolVersion, PublicKeyCredentialDescriptor, cbor_decode, cbor_encode,
};
use crate::ctap::u2f::U2fResponse;
use crate::hid::transport::{BioExpectation, HidTransport, TransportError, UpExpectation};
use crate::hid::{
    CHANNEL_BROADCAST, ChannelID, CtapHidCommand, CtapHidError, Endpoint, HidInitResponse,
    HidMessage, HidPacket, HostMessageAssembler, KeepaliveStatus, build_single_packet,
    split_message,
};
use rand::Rng as _;
use sk_cbor::{Value, cbor_map};
use std::fmt;

pub const DEFAULT_HID_TIMEOUT_MS: usize = 35_000;
pub const EMPTY_LARGE_BLOB_ARRAY: [u8; 17] = [
    0x80, 0x76, 0xBE, 0x8B, 0x52, 0x8D, 0x00, 0x75, 0xF7, 0xAA, 0xE9, 0x8D, 0x6F, 0xA5, 0x7A, 0x6D,
    0x3C,
];

#[derive(Debug)]
pub enum ClientError {
    Transport(TransportError),
    HidError(CtapHidError),
    Ctap2(Ctap2StatusCode),
    Protocol(String),
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(e) => write!(f, "{e}"),
            Self::HidError(e) => write!(f, "CTAPHID error: {e:?}"),
            Self::Ctap2(c) => write!(f, "CTAP2 error: {c}"),
            Self::Protocol(msg) => write!(f, "protocol error: {msg}"),
        }
    }
}

impl std::error::Error for ClientError {}

impl From<TransportError> for ClientError {
    fn from(e: TransportError) -> Self {
        Self::Transport(e)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ctap2RawResponse {
    pub status_byte: u8,
    pub cbor_payload: Vec<u8>,
    pub keepalives: Vec<KeepaliveStatus>,
}

impl Ctap2RawResponse {
    pub fn status(&self) -> Option<Ctap2StatusCode> {
        Ctap2StatusCode::from_byte(self.status_byte)
    }

    pub fn require_ok(&self) -> Result<&[u8], ClientError> {
        match self.status() {
            Some(Ctap2StatusCode::CTAP2_OK) => Ok(&self.cbor_payload),
            Some(err) => Err(ClientError::Ctap2(err)),
            None => Err(ClientError::Protocol(format!(
                "unknown CTAP2 status byte: 0x{:02x}",
                self.status_byte
            ))),
        }
    }
}

/// Three-layer CTAP/HID client (raw HID packets, raw CBOR/U2F, typed CTAP2 commands).
pub struct CtapClient {
    transport: Box<dyn HidTransport>,
    cid: ChannelID,
    vendor_cid: Option<ChannelID>,
    up_expectation: UpExpectation,
}

impl CtapClient {
    pub fn new(transport: Box<dyn HidTransport>) -> Result<(Self, HidInitResponse), ClientError> {
        let mut client = Self {
            transport,
            cid: [0; 4],
            vendor_cid: None,
            up_expectation: UpExpectation::Touch,
        };
        let init = client.init_main_channel()?;
        if client.transport.has_endpoint(Endpoint::VendorHid) {
            let vendor_init = client.hid_init(Endpoint::VendorHid, CHANNEL_BROADCAST, None)?;
            client.vendor_cid = Some(vendor_init.cid);
        }
        Ok((client, init))
    }

    pub fn init_main_channel(&mut self) -> Result<HidInitResponse, ClientError> {
        let init = self.hid_init(Endpoint::MainHid, CHANNEL_BROADCAST, None)?;
        self.cid = init.cid;
        Ok(init)
    }

    pub fn cid(&self) -> ChannelID {
        self.cid
    }

    pub fn vendor_cid(&self) -> Option<ChannelID> {
        self.vendor_cid
    }

    pub fn is_software(&self) -> bool {
        self.transport.is_software()
    }

    pub fn has_endpoint(&self, endpoint: Endpoint) -> bool {
        self.transport.has_endpoint(endpoint)
    }

    pub fn wait_ms(&mut self, ms: usize) {
        self.transport.wait_ms(ms);
    }

    pub fn replug(&mut self) -> Result<HidInitResponse, ClientError> {
        if self.transport.uses_vendor_replug() {
            let raw = self.send_cbor_raw(vec![CTAP2_CMD_VENDOR_REPLUG])?;
            raw.require_ok()?;
        } else {
            self.transport.replug()?;
        }
        let init = self.init_main_channel()?;
        if self.transport.has_endpoint(Endpoint::VendorHid) {
            let vendor_init = self.hid_init(Endpoint::VendorHid, CHANNEL_BROADCAST, None)?;
            self.vendor_cid = Some(vendor_init.cid);
        } else {
            self.vendor_cid = None;
        }
        Ok(init)
    }

    pub fn set_up_expectation(&mut self, expectation: UpExpectation, prompt: Option<&str>) {
        self.up_expectation = expectation;
        self.transport.set_up_expectation(expectation, prompt);
    }

    pub fn take_unexpected_up(&mut self) -> bool {
        self.transport.take_unexpected_up()
    }

    pub fn set_bio_expectation(&mut self, expectation: BioExpectation, prompt: Option<&str>) {
        self.transport.set_bio_expectation(expectation, prompt);
    }

    pub fn provision_attestation(
        &mut self,
        enterprise: bool,
        wrapped_private_key: &[u8],
        certificate: &[u8],
    ) -> Result<(), ClientError> {
        self.transport
            .provision_attestation(enterprise, wrapped_private_key, certificate)?;
        Ok(())
    }

    // =========================================================================
    // Layer 1: Raw CTAPHID packet & message API
    // =========================================================================

    pub fn send_packet(
        &mut self,
        endpoint: Endpoint,
        packet: &HidPacket,
    ) -> Result<(), ClientError> {
        self.transport.send_packet(endpoint, packet)?;
        Ok(())
    }

    pub fn recv_packet(
        &mut self,
        endpoint: Endpoint,
        timeout_ms: usize,
    ) -> Result<Option<HidPacket>, ClientError> {
        Ok(self.transport.recv_packet(endpoint, timeout_ms)?)
    }

    pub fn send_hid_message(
        &mut self,
        endpoint: Endpoint,
        msg: &HidMessage,
    ) -> Result<(), ClientError> {
        let packets = split_message(msg).map_err(ClientError::Protocol)?;
        for pkt in packets {
            self.transport.send_packet(endpoint, &pkt)?;
        }
        Ok(())
    }

    pub fn recv_hid_message(
        &mut self,
        endpoint: Endpoint,
        timeout_ms: usize,
    ) -> Result<Option<HidMessage>, ClientError> {
        let mut assembler = HostMessageAssembler::default();
        loop {
            let Some(pkt) = self.transport.recv_packet(endpoint, timeout_ms)? else {
                return Ok(None);
            };
            if let Some(msg) = assembler.push(&pkt).map_err(ClientError::Protocol)? {
                return Ok(Some(msg));
            }
        }
    }

    pub fn hid_init(
        &mut self,
        endpoint: Endpoint,
        cid: ChannelID,
        nonce: Option<[u8; 8]>,
    ) -> Result<HidInitResponse, ClientError> {
        let nonce = nonce.unwrap_or_else(|| {
            let mut n = [0u8; 8];
            rand::rng().fill_bytes(&mut n);
            n
        });
        let msg = HidMessage::new(cid, CtapHidCommand::Init, nonce.to_vec());
        self.send_hid_message(endpoint, &msg)?;
        let reply = self
            .recv_hid_message(endpoint, 5_000)?
            .ok_or(ClientError::Transport(TransportError::Timeout))?;
        if let Some(err) = reply.hid_error() {
            return Err(ClientError::HidError(err));
        }
        if reply.cmd != CtapHidCommand::Init as u8 {
            return Err(ClientError::Protocol(format!(
                "expected CTAPHID_INIT response, got cmd 0x{:02x}",
                reply.cmd
            )));
        }
        let parsed = HidInitResponse::parse(&reply.payload).map_err(ClientError::Protocol)?;
        if parsed.nonce != nonce {
            return Err(ClientError::Protocol(format!(
                "CTAPHID_INIT nonce mismatch: expected {nonce:02x?}, got {:02x?}",
                parsed.nonce
            )));
        }
        Ok(parsed)
    }

    pub fn allocate_cid(&mut self, endpoint: Endpoint) -> Result<ChannelID, ClientError> {
        Ok(self.hid_init(endpoint, CHANNEL_BROADCAST, None)?.cid)
    }

    pub fn hid_ping(
        &mut self,
        endpoint: Endpoint,
        cid: ChannelID,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, ClientError> {
        let msg = HidMessage::new(cid, CtapHidCommand::Ping, payload);
        self.send_hid_message(endpoint, &msg)?;
        let reply = self
            .recv_hid_message(endpoint, 5_000)?
            .ok_or(ClientError::Transport(TransportError::Timeout))?;
        if let Some(err) = reply.hid_error() {
            return Err(ClientError::HidError(err));
        }
        if reply.cmd != CtapHidCommand::Ping as u8 {
            return Err(ClientError::Protocol(format!(
                "expected PING reply, got cmd 0x{:02x}",
                reply.cmd
            )));
        }
        Ok(reply.payload)
    }

    pub fn hid_lock(
        &mut self,
        endpoint: Endpoint,
        cid: ChannelID,
        seconds: u8,
    ) -> Result<(), ClientError> {
        let msg = HidMessage::new(cid, CtapHidCommand::Lock, vec![seconds]);
        self.send_hid_message(endpoint, &msg)?;
        let reply = self
            .recv_hid_message(endpoint, 5_000)?
            .ok_or(ClientError::Transport(TransportError::Timeout))?;
        if let Some(err) = reply.hid_error() {
            return Err(ClientError::HidError(err));
        }
        if reply.cmd != CtapHidCommand::Lock as u8 {
            return Err(ClientError::Protocol(format!(
                "expected LOCK reply, got cmd 0x{:02x}",
                reply.cmd
            )));
        }
        Ok(())
    }

    pub fn hid_wink(&mut self, endpoint: Endpoint, cid: ChannelID) -> Result<(), ClientError> {
        let msg = HidMessage::new(cid, CtapHidCommand::Wink, vec![]);
        self.send_hid_message(endpoint, &msg)?;
        let reply = self
            .recv_hid_message(endpoint, 5_000)?
            .ok_or(ClientError::Transport(TransportError::Timeout))?;
        if let Some(err) = reply.hid_error() {
            return Err(ClientError::HidError(err));
        }
        if reply.cmd != CtapHidCommand::Wink as u8 {
            return Err(ClientError::Protocol(format!(
                "expected WINK reply, got cmd 0x{:02x}",
                reply.cmd
            )));
        }
        Ok(())
    }

    pub fn hid_cancel(&mut self, endpoint: Endpoint, cid: ChannelID) -> Result<(), ClientError> {
        let pkt = build_single_packet(cid, CtapHidCommand::Cancel as u8, &[]);
        self.send_packet(endpoint, &pkt)
    }

    // =========================================================================
    // Layer 2: Raw CTAP2 CBOR & CTAP1/U2F APDU API
    // =========================================================================

    pub fn send_cbor_on_channel(
        &mut self,
        endpoint: Endpoint,
        cid: ChannelID,
        raw_payload: Vec<u8>,
    ) -> Result<Ctap2RawResponse, ClientError> {
        let msg = HidMessage::new(cid, CtapHidCommand::Cbor, raw_payload);
        self.send_hid_message(endpoint, &msg)?;

        let mut keepalives = Vec::new();
        let mut cancel_sent = false;
        loop {
            let reply = self
                .recv_hid_message(endpoint, DEFAULT_HID_TIMEOUT_MS)?
                .ok_or(ClientError::Transport(TransportError::Timeout))?;
            if reply.cid != cid {
                continue;
            }
            if let Some(status) = reply.keepalive_status() {
                keepalives.push(status);
                if status == KeepaliveStatus::UpNeeded
                    && !self.is_software()
                    && matches!(self.up_expectation, UpExpectation::Cancel { .. })
                    && !cancel_sent
                {
                    cancel_sent = true;
                    self.hid_cancel(endpoint, cid)?;
                }
                continue;
            }
            if let Some(err) = reply.hid_error() {
                return Err(ClientError::HidError(err));
            }
            if reply.cmd != CtapHidCommand::Cbor as u8 {
                return Err(ClientError::Protocol(format!(
                    "expected CBOR reply, got cmd 0x{:02x}",
                    reply.cmd
                )));
            }
            if reply.payload.is_empty() {
                return Err(ClientError::Protocol("empty CTAP2 CBOR response".into()));
            }
            let status_byte = reply.payload[0];
            let cbor_payload = reply.payload[1..].to_vec();
            return Ok(Ctap2RawResponse {
                status_byte,
                cbor_payload,
                keepalives,
            });
        }
    }

    pub fn send_cbor_raw(&mut self, raw_payload: Vec<u8>) -> Result<Ctap2RawResponse, ClientError> {
        self.send_cbor_on_channel(Endpoint::MainHid, self.cid, raw_payload)
    }

    pub fn send_cbor_command(
        &mut self,
        cmd_byte: u8,
        params: Option<Value>,
    ) -> Result<Ctap2RawResponse, ClientError> {
        let mut payload = vec![cmd_byte];
        if let Some(val) = params {
            payload.extend(cbor_encode(val).map_err(ClientError::Protocol)?);
        }
        self.send_cbor_raw(payload)
    }

    pub fn send_u2f_once(&mut self, apdu: &[u8]) -> Result<U2fResponse, ClientError> {
        let msg = HidMessage::new(self.cid, CtapHidCommand::Msg, apdu.to_vec());
        self.send_hid_message(Endpoint::MainHid, &msg)?;
        let reply = self
            .recv_hid_message(Endpoint::MainHid, 5_000)?
            .ok_or(ClientError::Transport(TransportError::Timeout))?;
        if let Some(err) = reply.hid_error() {
            return Err(ClientError::HidError(err));
        }
        if reply.cmd != CtapHidCommand::Msg as u8 {
            return Err(ClientError::Protocol(format!(
                "expected MSG reply, got cmd 0x{:02x}",
                reply.cmd
            )));
        }
        U2fResponse::parse(&reply.payload).map_err(ClientError::Protocol)
    }

    /// Sends a U2F APDU and polls while `SW_COND_USE_NOT_SATISFIED` until touch succeeds.
    pub fn send_u2f_with_touch(&mut self, apdu: &[u8]) -> Result<U2fResponse, ClientError> {
        self.set_up_expectation(UpExpectation::Touch, None);
        for _ in 0..150 {
            let resp = self.send_u2f_once(apdu)?;
            if resp.sw != Ctap1StatusCode::SW_COND_USE_NOT_SATISFIED as u16 {
                return Ok(resp);
            }
            if self.is_software() {
                if !self.transport.grant_u2f_up_if_needed() {
                    return Ok(resp);
                }
            } else {
                self.wait_ms(200);
            }
        }
        Err(ClientError::Transport(TransportError::Timeout))
    }

    // =========================================================================
    // Layer 3: Typed CTAP2 commands & session helpers
    // =========================================================================

    pub fn get_info(&mut self) -> Result<GetInfoResponse, ClientError> {
        let raw = self.send_cbor_command(CTAP2_CMD_GET_INFO, None)?;
        let cbor_bytes = raw.require_ok()?;
        let val = cbor_decode(cbor_bytes).map_err(ClientError::Protocol)?;
        GetInfoResponse::from_cbor(val).map_err(ClientError::Protocol)
    }

    pub fn make_credential(
        &mut self,
        req: MakeCredentialRequest,
    ) -> Result<MakeCredentialResponse, ClientError> {
        let raw = self.send_cbor_command(CTAP2_CMD_MAKE_CREDENTIAL, Some(req.into()))?;
        let cbor_bytes = raw.require_ok()?;
        let val = cbor_decode(cbor_bytes).map_err(ClientError::Protocol)?;
        MakeCredentialResponse::from_cbor(val).map_err(ClientError::Protocol)
    }

    pub fn get_assertion(
        &mut self,
        req: GetAssertionRequest,
    ) -> Result<GetAssertionResponse, ClientError> {
        let raw = self.send_cbor_command(CTAP2_CMD_GET_ASSERTION, Some(req.into()))?;
        let cbor_bytes = raw.require_ok()?;
        let val = cbor_decode(cbor_bytes).map_err(ClientError::Protocol)?;
        GetAssertionResponse::from_cbor(val).map_err(ClientError::Protocol)
    }

    pub fn get_next_assertion(&mut self) -> Result<GetAssertionResponse, ClientError> {
        let raw = self.send_cbor_command(CTAP2_CMD_GET_NEXT_ASSERTION, None)?;
        let cbor_bytes = raw.require_ok()?;
        let val = cbor_decode(cbor_bytes).map_err(ClientError::Protocol)?;
        GetAssertionResponse::from_cbor(val).map_err(ClientError::Protocol)
    }

    pub fn reset(&mut self) -> Result<(), ClientError> {
        let raw = self.send_cbor_command(CTAP2_CMD_RESET, None)?;
        raw.require_ok()?;
        Ok(())
    }

    pub fn selection(&mut self) -> Result<(), ClientError> {
        let raw = self.send_cbor_command(CTAP2_CMD_SELECTION, None)?;
        raw.require_ok()?;
        Ok(())
    }

    pub fn client_pin(
        &mut self,
        req: ClientPinRequest,
    ) -> Result<Option<ClientPinResponse>, ClientError> {
        let raw = self.send_cbor_command(CTAP2_CMD_CLIENT_PIN, Some(req.into()))?;
        let cbor_bytes = raw.require_ok()?;
        if cbor_bytes.is_empty() {
            return Ok(None);
        }
        let val = cbor_decode(cbor_bytes).map_err(ClientError::Protocol)?;
        Ok(Some(
            ClientPinResponse::from_cbor(val).map_err(ClientError::Protocol)?,
        ))
    }

    pub fn get_key_agreement(
        &mut self,
        protocol: PinProtocolVersion,
    ) -> Result<CoseKey, ClientError> {
        let resp = self
            .client_pin(ClientPinRequest {
                pin_uv_auth_protocol: protocol,
                sub_command: ClientPinSubCommand::GetKeyAgreement,
                key_agreement: None,
                pin_uv_auth_param: None,
                new_pin_enc: None,
                pin_hash_enc: None,
                permissions: None,
                permissions_rp_id: None,
            })?
            .ok_or_else(|| {
                ClientError::Protocol("GetKeyAgreement returned empty response".into())
            })?;
        resp.key_agreement
            .ok_or_else(|| ClientError::Protocol("GetKeyAgreement missing key_agreement".into()))
    }

    pub fn get_pin_retries(
        &mut self,
        protocol: PinProtocolVersion,
    ) -> Result<(u64, Option<bool>), ClientError> {
        let resp = self
            .client_pin(ClientPinRequest {
                pin_uv_auth_protocol: protocol,
                sub_command: ClientPinSubCommand::GetPinRetries,
                key_agreement: None,
                pin_uv_auth_param: None,
                new_pin_enc: None,
                pin_hash_enc: None,
                permissions: None,
                permissions_rp_id: None,
            })?
            .ok_or_else(|| ClientError::Protocol("GetPinRetries returned empty response".into()))?;
        let retries = resp
            .retries
            .ok_or_else(|| ClientError::Protocol("GetPinRetries missing retries".into()))?;
        Ok((retries, resp.power_cycle_state))
    }

    pub fn get_uv_retries(&mut self, protocol: PinProtocolVersion) -> Result<u64, ClientError> {
        let resp = self
            .client_pin(ClientPinRequest {
                pin_uv_auth_protocol: protocol,
                sub_command: ClientPinSubCommand::GetUvRetries,
                key_agreement: None,
                pin_uv_auth_param: None,
                new_pin_enc: None,
                pin_hash_enc: None,
                permissions: None,
                permissions_rp_id: None,
            })?
            .ok_or_else(|| ClientError::Protocol("GetUvRetries returned empty response".into()))?;
        resp.uv_retries
            .ok_or_else(|| ClientError::Protocol("GetUvRetries missing uv_retries".into()))
    }

    pub fn set_pin(&mut self, protocol: PinProtocolVersion, pin: &[u8]) -> Result<(), ClientError> {
        let peer_key = self.get_key_agreement(protocol)?;
        let (platform_key, shared) =
            ecdh_encapsulate(&peer_key, protocol).map_err(ClientError::Protocol)?;
        let padded = pad_pin(pin).map_err(ClientError::Protocol)?;
        let new_pin_enc = shared.encrypt(&padded).map_err(ClientError::Protocol)?;
        let pin_uv_auth_param = shared.authenticate(&new_pin_enc);
        self.client_pin(ClientPinRequest {
            pin_uv_auth_protocol: protocol,
            sub_command: ClientPinSubCommand::SetPin,
            key_agreement: Some(platform_key),
            pin_uv_auth_param: Some(pin_uv_auth_param),
            new_pin_enc: Some(new_pin_enc),
            pin_hash_enc: None,
            permissions: None,
            permissions_rp_id: None,
        })?;
        Ok(())
    }

    pub fn change_pin(
        &mut self,
        protocol: PinProtocolVersion,
        old_pin: &[u8],
        new_pin: &[u8],
    ) -> Result<(), ClientError> {
        let peer_key = self.get_key_agreement(protocol)?;
        let (platform_key, shared) =
            ecdh_encapsulate(&peer_key, protocol).map_err(ClientError::Protocol)?;
        let padded = pad_pin(new_pin).map_err(ClientError::Protocol)?;
        let new_pin_enc = shared.encrypt(&padded).map_err(ClientError::Protocol)?;
        let old_hash = sha256(old_pin);
        let pin_hash_enc = shared
            .encrypt(&old_hash[..16])
            .map_err(ClientError::Protocol)?;
        let mut auth_data = new_pin_enc.clone();
        auth_data.extend_from_slice(&pin_hash_enc);
        let pin_uv_auth_param = shared.authenticate(&auth_data);
        self.client_pin(ClientPinRequest {
            pin_uv_auth_protocol: protocol,
            sub_command: ClientPinSubCommand::ChangePin,
            key_agreement: Some(platform_key),
            pin_uv_auth_param: Some(pin_uv_auth_param),
            new_pin_enc: Some(new_pin_enc),
            pin_hash_enc: Some(pin_hash_enc),
            permissions: None,
            permissions_rp_id: None,
        })?;
        Ok(())
    }

    pub fn get_pin_token(
        &mut self,
        protocol: PinProtocolVersion,
        pin: &[u8],
    ) -> Result<Vec<u8>, ClientError> {
        let peer_key = self.get_key_agreement(protocol)?;
        let (platform_key, shared) =
            ecdh_encapsulate(&peer_key, protocol).map_err(ClientError::Protocol)?;
        let pin_hash = sha256(pin);
        let pin_hash_enc = shared
            .encrypt(&pin_hash[..16])
            .map_err(ClientError::Protocol)?;
        let resp = self
            .client_pin(ClientPinRequest {
                pin_uv_auth_protocol: protocol,
                sub_command: ClientPinSubCommand::GetPinToken,
                key_agreement: Some(platform_key),
                pin_uv_auth_param: None,
                new_pin_enc: None,
                pin_hash_enc: Some(pin_hash_enc),
                permissions: None,
                permissions_rp_id: None,
            })?
            .ok_or_else(|| ClientError::Protocol("GetPinToken returned empty response".into()))?;
        let enc_token = resp
            .pin_uv_auth_token
            .ok_or_else(|| ClientError::Protocol("GetPinToken missing token".into()))?;
        shared.decrypt(&enc_token).map_err(ClientError::Protocol)
    }

    pub fn get_pin_uv_auth_token_using_pin(
        &mut self,
        protocol: PinProtocolVersion,
        pin: &[u8],
        permissions: u8,
        rp_id: Option<&str>,
    ) -> Result<Vec<u8>, ClientError> {
        let peer_key = self.get_key_agreement(protocol)?;
        let (platform_key, shared) =
            ecdh_encapsulate(&peer_key, protocol).map_err(ClientError::Protocol)?;
        let pin_hash = sha256(pin);
        let pin_hash_enc = shared
            .encrypt(&pin_hash[..16])
            .map_err(ClientError::Protocol)?;
        let resp = self
            .client_pin(ClientPinRequest {
                pin_uv_auth_protocol: protocol,
                sub_command: ClientPinSubCommand::GetPinUvAuthTokenUsingPinWithPermissions,
                key_agreement: Some(platform_key),
                pin_uv_auth_param: None,
                new_pin_enc: None,
                pin_hash_enc: Some(pin_hash_enc),
                permissions: Some(permissions),
                permissions_rp_id: rp_id.map(ToOwned::to_owned),
            })?
            .ok_or_else(|| {
                ClientError::Protocol("GetPinUvAuthTokenUsingPin returned empty response".into())
            })?;
        let enc_token = resp
            .pin_uv_auth_token
            .ok_or_else(|| ClientError::Protocol("missing pinUvAuthToken".into()))?;
        shared.decrypt(&enc_token).map_err(ClientError::Protocol)
    }

    pub fn get_pin_uv_auth_token_using_uv(
        &mut self,
        protocol: PinProtocolVersion,
        permissions: u8,
        rp_id: Option<&str>,
    ) -> Result<Vec<u8>, ClientError> {
        let peer_key = self.get_key_agreement(protocol)?;
        let (platform_key, shared) =
            ecdh_encapsulate(&peer_key, protocol).map_err(ClientError::Protocol)?;
        let resp = self
            .client_pin(ClientPinRequest {
                pin_uv_auth_protocol: protocol,
                sub_command: ClientPinSubCommand::GetPinUvAuthTokenUsingUvWithPermissions,
                key_agreement: Some(platform_key),
                pin_uv_auth_param: None,
                new_pin_enc: None,
                pin_hash_enc: None,
                permissions: Some(permissions),
                permissions_rp_id: rp_id.map(ToOwned::to_owned),
            })?
            .ok_or_else(|| {
                ClientError::Protocol("GetPinUvAuthTokenUsingUv returned empty response".into())
            })?;
        let enc_token = resp
            .pin_uv_auth_token
            .ok_or_else(|| ClientError::Protocol("missing pinUvAuthToken".into()))?;
        shared.decrypt(&enc_token).map_err(ClientError::Protocol)
    }

    pub fn authenticator_config(&mut self, req: ConfigRequest) -> Result<(), ClientError> {
        let raw = self.send_cbor_command(CTAP2_CMD_CONFIG, Some(req.into()))?;
        raw.require_ok()?;
        Ok(())
    }

    pub fn config_auth_param(
        token: &[u8],
        protocol: PinProtocolVersion,
        sub_command: ConfigSubCommand,
        sub_command_params: Option<&Value>,
    ) -> Result<Vec<u8>, ClientError> {
        let mut data = vec![0xFF; 32];
        data.push(CTAP2_CMD_CONFIG);
        data.push(sub_command as u8);
        if let Some(params) = sub_command_params {
            data.extend(cbor_encode(params.clone()).map_err(ClientError::Protocol)?);
        }
        Ok(authenticate_token(token, &data, protocol))
    }

    pub fn credential_management(
        &mut self,
        req: CredentialManagementRequest,
    ) -> Result<Option<CredentialManagementResponse>, ClientError> {
        let raw = self.send_cbor_command(CTAP2_CMD_CREDENTIAL_MANAGEMENT, Some(req.into()))?;
        let cbor_bytes = raw.require_ok()?;
        if cbor_bytes.is_empty() {
            return Ok(None);
        }
        let val = cbor_decode(cbor_bytes).map_err(ClientError::Protocol)?;
        Ok(Some(
            CredentialManagementResponse::from_cbor(val).map_err(ClientError::Protocol)?,
        ))
    }

    pub fn cred_mgmt_auth_param(
        token: &[u8],
        protocol: PinProtocolVersion,
        sub_command: CredentialManagementSubCommand,
        sub_command_params: Option<&Value>,
    ) -> Result<Vec<u8>, ClientError> {
        let mut data = vec![sub_command as u8];
        if let Some(params) = sub_command_params {
            data.extend(cbor_encode(params.clone()).map_err(ClientError::Protocol)?);
        }
        Ok(authenticate_token(token, &data, protocol))
    }

    pub fn large_blobs(
        &mut self,
        req: LargeBlobsRequest,
    ) -> Result<Option<LargeBlobsResponse>, ClientError> {
        let raw = self.send_cbor_command(CTAP2_CMD_LARGE_BLOBS, Some(req.into()))?;
        let cbor_bytes = raw.require_ok()?;
        if cbor_bytes.is_empty() {
            return Ok(None);
        }
        let val = cbor_decode(cbor_bytes).map_err(ClientError::Protocol)?;
        Ok(Some(
            LargeBlobsResponse::from_cbor(val).map_err(ClientError::Protocol)?,
        ))
    }

    pub fn large_blobs_auth_param(
        token: &[u8],
        protocol: PinProtocolVersion,
        offset: usize,
        set_data: &[u8],
    ) -> Vec<u8> {
        let mut data = vec![0xFF; 32];
        data.extend_from_slice(&[CTAP2_CMD_LARGE_BLOBS, 0x00]);
        data.extend_from_slice(&(offset as u32).to_le_bytes());
        data.extend_from_slice(&sha256(set_data));
        authenticate_token(token, &data, protocol)
    }

    pub fn bio_enrollment(
        &mut self,
        req: BioEnrollmentRequest,
    ) -> Result<Option<BioEnrollmentResponse>, ClientError> {
        let raw = self.send_cbor_command(CTAP2_CMD_BIO_ENROLLMENT, Some(req.into()))?;
        let cbor_bytes = raw.require_ok()?;
        if cbor_bytes.is_empty() {
            return Ok(None);
        }
        let val = cbor_decode(cbor_bytes).map_err(ClientError::Protocol)?;
        Ok(Some(
            BioEnrollmentResponse::from_cbor(val).map_err(ClientError::Protocol)?,
        ))
    }

    pub fn bio_auth_param(
        token: &[u8],
        protocol: PinProtocolVersion,
        sub_command: BioEnrollmentSubCommand,
        sub_command_params: Option<&Value>,
    ) -> Result<Vec<u8>, ClientError> {
        let mut data = vec![BIO_MODALITY_FINGERPRINT as u8, sub_command as u8];
        if let Some(params) = sub_command_params {
            data.extend(cbor_encode(params.clone()).map_err(ClientError::Protocol)?);
        }
        Ok(authenticate_token(token, &data, protocol))
    }

    pub fn get_bio_sensor_info(&mut self) -> Result<BioEnrollmentResponse, ClientError> {
        self.bio_enrollment(BioEnrollmentRequest {
            modality: Some(BIO_MODALITY_FINGERPRINT),
            sub_command: Some(BioEnrollmentSubCommand::GetFingerprintSensorInfo),
            sub_command_params: None,
            pin_uv_auth_protocol: None,
            pin_uv_auth_param: None,
            get_modality: None,
        })?
        .ok_or_else(|| ClientError::Protocol("GetFingerprintSensorInfo returned empty".into()))
    }

    fn enumerate_enrollment_ids(
        &mut self,
        protocol: PinProtocolVersion,
        token: &[u8],
    ) -> Result<Vec<Vec<u8>>, ClientError> {
        let auth = Self::bio_auth_param(
            token,
            protocol,
            BioEnrollmentSubCommand::EnumerateEnrollments,
            None,
        )?;
        match self.bio_enrollment(BioEnrollmentRequest {
            modality: Some(BIO_MODALITY_FINGERPRINT),
            sub_command: Some(BioEnrollmentSubCommand::EnumerateEnrollments),
            sub_command_params: None,
            pin_uv_auth_protocol: Some(protocol),
            pin_uv_auth_param: Some(auth),
            get_modality: None,
        }) {
            Ok(Some(r)) => Ok(r
                .template_infos
                .unwrap_or_default()
                .into_iter()
                .map(|info| info.template_id)
                .collect()),
            Ok(None) | Err(ClientError::Ctap2(Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION)) => {
                Ok(Vec::new())
            }
            Err(e) => Err(e),
        }
    }

    /// Completes a full fingerprint enrollment using `token` (requires `PERM_BE`), returning the
    /// stored template ID.
    pub fn enroll_fingerprint(
        &mut self,
        protocol: PinProtocolVersion,
        token: &[u8],
    ) -> Result<Vec<u8>, ClientError> {
        let existing_ids = self.enumerate_enrollment_ids(protocol, token)?;
        let params = cbor_map! { 0x03 => 10_000u64 };
        let auth = Self::bio_auth_param(
            token,
            protocol,
            BioEnrollmentSubCommand::EnrollBegin,
            Some(&params),
        )?;
        self.set_bio_expectation(
            BioExpectation::Match,
            Some("Place finger on sensor to start enrollment."),
        );
        let resp = self
            .bio_enrollment(BioEnrollmentRequest {
                modality: Some(BIO_MODALITY_FINGERPRINT),
                sub_command: Some(BioEnrollmentSubCommand::EnrollBegin),
                sub_command_params: Some(params),
                pin_uv_auth_protocol: Some(protocol),
                pin_uv_auth_param: Some(auth),
                get_modality: None,
            })?
            .ok_or_else(|| ClientError::Protocol("EnrollBegin returned empty".into()))?;
        let template_id = resp
            .template_id
            .ok_or_else(|| ClientError::Protocol("EnrollBegin missing template_id".into()))?;
        let mut remaining = resp
            .remaining_samples
            .ok_or_else(|| ClientError::Protocol("EnrollBegin missing remaining_samples".into()))?;

        while remaining > 0 {
            let params = cbor_map! {
                0x01 => template_id.clone(),
                0x03 => 10_000u64,
            };
            let auth = Self::bio_auth_param(
                token,
                protocol,
                BioEnrollmentSubCommand::EnrollCaptureNextSample,
                Some(&params),
            )?;
            self.set_bio_expectation(
                BioExpectation::Match,
                Some("Lift and place finger again for next enrollment sample."),
            );
            let next = self
                .bio_enrollment(BioEnrollmentRequest {
                    modality: Some(BIO_MODALITY_FINGERPRINT),
                    sub_command: Some(BioEnrollmentSubCommand::EnrollCaptureNextSample),
                    sub_command_params: Some(params),
                    pin_uv_auth_protocol: Some(protocol),
                    pin_uv_auth_param: Some(auth),
                    get_modality: None,
                })?
                .ok_or_else(|| {
                    ClientError::Protocol("EnrollCaptureNextSample returned empty".into())
                })?;
            remaining = next.remaining_samples.unwrap_or(0);
        }

        let after_ids = self.enumerate_enrollment_ids(protocol, token)?;
        if after_ids.iter().any(|id| id == &template_id) {
            return Ok(template_id);
        }
        if let Some(new_id) = after_ids.into_iter().find(|id| !existing_ids.contains(id)) {
            return Ok(new_id);
        }
        Ok(template_id)
    }

    /// Removes all enrolled fingerprints using a PIN-obtained `PERM_BE` token.
    pub fn remove_all_fingerprints(
        &mut self,
        protocol: PinProtocolVersion,
        pin: &[u8],
    ) -> Result<(), ClientError> {
        let token = self.get_pin_uv_auth_token_using_pin(protocol, pin, PERM_BE, None)?;
        for template_id in self.enumerate_enrollment_ids(protocol, &token)? {
            let params = cbor_map! { 0x01 => template_id };
            let auth = Self::bio_auth_param(
                &token,
                protocol,
                BioEnrollmentSubCommand::RemoveEnrollment,
                Some(&params),
            )?;
            self.bio_enrollment(BioEnrollmentRequest {
                modality: Some(BIO_MODALITY_FINGERPRINT),
                sub_command: Some(BioEnrollmentSubCommand::RemoveEnrollment),
                sub_command_params: Some(params),
                pin_uv_auth_protocol: Some(protocol),
                pin_uv_auth_param: Some(auth),
                get_modality: None,
            })?;
        }
        Ok(())
    }

    /// Deletes all discoverable credentials for `rp_id` using CredentialManagement.
    pub fn delete_credentials_for_rp(
        &mut self,
        protocol: PinProtocolVersion,
        pin: &[u8],
        rp_id: &str,
    ) -> Result<(), ClientError> {
        let token = self.get_pin_uv_auth_token_using_pin(protocol, pin, PERM_CM, None)?;
        let rp_hash = sha256(rp_id.as_bytes()).to_vec();
        let params = cbor_map! { 0x01 => rp_hash };
        let auth = Self::cred_mgmt_auth_param(
            &token,
            protocol,
            CredentialManagementSubCommand::EnumerateCredentialsBegin,
            Some(&params),
        )?;
        let first = match self.credential_management(CredentialManagementRequest {
            sub_command: CredentialManagementSubCommand::EnumerateCredentialsBegin,
            sub_command_params: Some(params),
            pin_uv_auth_protocol: Some(protocol),
            pin_uv_auth_param: Some(auth),
        }) {
            Ok(Some(r)) => r,
            Ok(None) | Err(ClientError::Ctap2(Ctap2StatusCode::CTAP2_ERR_NO_CREDENTIALS)) => {
                return Ok(());
            }
            Err(e) => return Err(e),
        };

        let total = first.total_credentials.unwrap_or(1);
        let mut cred_ids = Vec::new();
        if let Some(desc) = first.credential_id {
            cred_ids.push(desc);
        }
        for _ in 1..total {
            if let Some(next) = self.credential_management(CredentialManagementRequest {
                sub_command: CredentialManagementSubCommand::EnumerateCredentialsGetNextCredential,
                sub_command_params: None,
                pin_uv_auth_protocol: None,
                pin_uv_auth_param: None,
            })? && let Some(desc) = next.credential_id
            {
                cred_ids.push(desc);
            }
        }

        for desc in cred_ids {
            let params = cbor_map! { 0x02 => PublicKeyCredentialDescriptor::public_key(desc.id) };
            let auth = Self::cred_mgmt_auth_param(
                &token,
                protocol,
                CredentialManagementSubCommand::DeleteCredential,
                Some(&params),
            )?;
            self.credential_management(CredentialManagementRequest {
                sub_command: CredentialManagementSubCommand::DeleteCredential,
                sub_command_params: Some(params),
                pin_uv_auth_protocol: Some(protocol),
                pin_uv_auth_param: Some(auth),
            })?;
        }
        Ok(())
    }
}
