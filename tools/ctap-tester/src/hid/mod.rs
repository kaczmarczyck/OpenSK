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

#[cfg(feature = "software")]
pub mod software;
pub mod transport;
#[cfg(feature = "usb")]
pub mod usb;

pub type HidPacket = [u8; 64];
pub type ChannelID = [u8; 4];

pub const CHANNEL_RESERVED: ChannelID = [0x00, 0x00, 0x00, 0x00];
pub const CHANNEL_BROADCAST: ChannelID = [0xFF, 0xFF, 0xFF, 0xFF];
pub const MAX_HID_PAYLOAD_LEN: usize = 7609;

pub const CAPABILITY_WINK: u8 = 0x01;
pub const CAPABILITY_CBOR: u8 = 0x04;
pub const CAPABILITY_NMSG: u8 = 0x08;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Endpoint {
    MainHid,
    VendorHid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CtapHidCommand {
    Ping = 0x01,
    Msg = 0x03,
    Lock = 0x04,
    Init = 0x06,
    Wink = 0x08,
    Cbor = 0x10,
    Cancel = 0x11,
    Keepalive = 0x3B,
    Error = 0x3F,
}

impl CtapHidCommand {
    pub fn from_byte(cmd: u8) -> Option<Self> {
        match cmd & 0x7F {
            0x01 => Some(Self::Ping),
            0x03 => Some(Self::Msg),
            0x04 => Some(Self::Lock),
            0x06 => Some(Self::Init),
            0x08 => Some(Self::Wink),
            0x10 => Some(Self::Cbor),
            0x11 => Some(Self::Cancel),
            0x3B => Some(Self::Keepalive),
            0x3F => Some(Self::Error),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CtapHidError {
    InvalidCmd = 0x01,
    InvalidPar = 0x02,
    InvalidLen = 0x03,
    InvalidSeq = 0x04,
    MsgTimeout = 0x05,
    ChannelBusy = 0x06,
    LockRequired = 0x0A,
    InvalidChannel = 0x0B,
    Other = 0x7F,
}

impl CtapHidError {
    pub fn from_byte(code: u8) -> Option<Self> {
        match code {
            0x01 => Some(Self::InvalidCmd),
            0x02 => Some(Self::InvalidPar),
            0x03 => Some(Self::InvalidLen),
            0x04 => Some(Self::InvalidSeq),
            0x05 => Some(Self::MsgTimeout),
            0x06 => Some(Self::ChannelBusy),
            0x0A => Some(Self::LockRequired),
            0x0B => Some(Self::InvalidChannel),
            0x7F => Some(Self::Other),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum KeepaliveStatus {
    Processing = 0x01,
    UpNeeded = 0x02,
}

impl KeepaliveStatus {
    pub fn from_byte(code: u8) -> Option<Self> {
        match code {
            0x01 => Some(Self::Processing),
            0x02 => Some(Self::UpNeeded),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HidMessage {
    pub cid: ChannelID,
    pub cmd: u8,
    pub payload: Vec<u8>,
}

impl HidMessage {
    pub fn new(cid: ChannelID, cmd: CtapHidCommand, payload: Vec<u8>) -> Self {
        Self {
            cid,
            cmd: cmd as u8,
            payload,
        }
    }

    pub fn command(&self) -> Option<CtapHidCommand> {
        CtapHidCommand::from_byte(self.cmd)
    }

    pub fn hid_error(&self) -> Option<CtapHidError> {
        if self.cmd == CtapHidCommand::Error as u8 && self.payload.len() == 1 {
            CtapHidError::from_byte(self.payload[0])
        } else {
            None
        }
    }

    pub fn keepalive_status(&self) -> Option<KeepaliveStatus> {
        if self.cmd == CtapHidCommand::Keepalive as u8 && self.payload.len() == 1 {
            KeepaliveStatus::from_byte(self.payload[0])
        } else {
            None
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HidInitResponse {
    pub nonce: [u8; 8],
    pub cid: ChannelID,
    pub protocol_version: u8,
    pub device_version_major: u8,
    pub device_version_minor: u8,
    pub device_version_build: u8,
    pub capabilities: u8,
}

impl HidInitResponse {
    pub fn parse(payload: &[u8]) -> Result<Self, String> {
        if payload.len() != 17 {
            return Err(format!(
                "invalid CTAPHID_INIT response length: {}",
                payload.len()
            ));
        }
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&payload[0..8]);
        let mut cid = [0u8; 4];
        cid.copy_from_slice(&payload[8..12]);
        Ok(Self {
            nonce,
            cid,
            protocol_version: payload[12],
            device_version_major: payload[13],
            device_version_minor: payload[14],
            device_version_build: payload[15],
            capabilities: payload[16],
        })
    }

    pub fn supports_wink(&self) -> bool {
        self.capabilities & CAPABILITY_WINK != 0
    }

    pub fn supports_cbor(&self) -> bool {
        self.capabilities & CAPABILITY_CBOR != 0
    }

    pub fn supports_msg(&self) -> bool {
        self.capabilities & CAPABILITY_NMSG == 0
    }
}

/// Splits a CTAPHID message into 64-byte packets.
pub fn split_message(message: &HidMessage) -> Result<Vec<HidPacket>, String> {
    if message.payload.len() > MAX_HID_PAYLOAD_LEN {
        return Err(format!(
            "CTAPHID payload too large: {} > {MAX_HID_PAYLOAD_LEN}",
            message.payload.len()
        ));
    }

    let mut packets = Vec::new();
    let total_len = message.payload.len();
    let mut init = [0u8; 64];
    init[0..4].copy_from_slice(&message.cid);
    init[4] = message.cmd | 0x80;
    init[5] = ((total_len >> 8) & 0xFF) as u8;
    init[6] = (total_len & 0xFF) as u8;

    let first_chunk = total_len.min(57);
    init[7..7 + first_chunk].copy_from_slice(&message.payload[..first_chunk]);
    packets.push(init);

    let mut offset = first_chunk;
    let mut seq: u8 = 0;
    while offset < total_len {
        let mut cont = [0u8; 64];
        cont[0..4].copy_from_slice(&message.cid);
        cont[4] = seq;
        let chunk = (total_len - offset).min(59);
        cont[5..5 + chunk].copy_from_slice(&message.payload[offset..offset + chunk]);
        packets.push(cont);
        offset += chunk;
        seq += 1;
    }

    Ok(packets)
}

/// Builds a single init packet (for payloads <= 57 bytes).
pub fn build_single_packet(cid: ChannelID, cmd: u8, payload: &[u8]) -> HidPacket {
    assert!(payload.len() <= 57);
    let mut packet = [0u8; 64];
    packet[0..4].copy_from_slice(&cid);
    packet[4] = cmd | 0x80;
    packet[5] = ((payload.len() >> 8) & 0xFF) as u8;
    packet[6] = (payload.len() & 0xFF) as u8;
    packet[7..7 + payload.len()].copy_from_slice(payload);
    packet
}

/// Incremental reassembler for host-side CTAPHID response packets.
#[derive(Default)]
pub struct HostMessageAssembler {
    expected_cid: Option<ChannelID>,
    cmd: u8,
    remaining: usize,
    next_seq: u8,
    payload: Vec<u8>,
}

impl HostMessageAssembler {
    pub fn push(&mut self, packet: &HidPacket) -> Result<Option<HidMessage>, String> {
        let mut cid = [0u8; 4];
        cid.copy_from_slice(&packet[0..4]);

        if packet[4] & 0x80 != 0 {
            let cmd = packet[4] & 0x7F;
            let total_len = ((packet[5] as usize) << 8) | (packet[6] as usize);
            let chunk = total_len.min(57);
            let payload = packet[7..7 + chunk].to_vec();
            if chunk == total_len {
                self.reset();
                return Ok(Some(HidMessage { cid, cmd, payload }));
            }
            self.expected_cid = Some(cid);
            self.cmd = cmd;
            self.remaining = total_len - chunk;
            self.next_seq = 0;
            self.payload = payload;
            return Ok(None);
        }

        let Some(expected_cid) = self.expected_cid else {
            return Err(format!(
                "unexpected continuation packet on channel {cid:02x?}"
            ));
        };
        if cid != expected_cid {
            return Err(format!(
                "continuation packet CID mismatch: expected {expected_cid:02x?}, got {cid:02x?}"
            ));
        }
        let seq = packet[4];
        if seq != self.next_seq {
            let expected = self.next_seq;
            self.reset();
            return Err(format!(
                "continuation sequence mismatch: expected {expected}, got {seq}"
            ));
        }
        let chunk = self.remaining.min(59);
        self.payload.extend_from_slice(&packet[5..5 + chunk]);
        self.remaining -= chunk;
        self.next_seq += 1;
        if self.remaining == 0 {
            let msg = HidMessage {
                cid: expected_cid,
                cmd: self.cmd,
                payload: std::mem::take(&mut self.payload),
            };
            self.reset();
            Ok(Some(msg))
        } else {
            Ok(None)
        }
    }

    pub fn reset(&mut self) {
        self.expected_cid = None;
        self.cmd = 0;
        self.remaining = 0;
        self.next_seq = 0;
        self.payload.clear();
    }
}
