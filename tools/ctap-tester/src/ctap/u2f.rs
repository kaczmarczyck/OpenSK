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

use crate::ctap::status::Ctap1StatusCode;

pub const CTAP1_CLA: u8 = 0x00;
pub const U2F_REGISTER: u8 = 0x01;
pub const U2F_AUTHENTICATE: u8 = 0x02;
pub const U2F_VERSION: u8 = 0x03;
pub const U2F_LEGACY_BYTE: u8 = 0x05;
pub const U2F_VERSION_STRING: &[u8] = b"U2F_V2";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum U2fAuthFlags {
    EnforceUpAndSign = 0x03,
    CheckOnly = 0x07,
    DontEnforceUpAndSign = 0x08,
}

pub fn build_version_apdu() -> Vec<u8> {
    vec![CTAP1_CLA, U2F_VERSION, 0x00, 0x00, 0x00, 0x00, 0x02]
}

pub fn build_register_apdu(challenge: &[u8; 32], application: &[u8; 32]) -> Vec<u8> {
    let mut apdu = vec![CTAP1_CLA, U2F_REGISTER, 0x00, 0x00, 0x00, 0x00, 0x40];
    apdu.extend_from_slice(challenge);
    apdu.extend_from_slice(application);
    apdu
}

pub fn build_authenticate_apdu(
    flags: U2fAuthFlags,
    challenge: &[u8; 32],
    application: &[u8; 32],
    key_handle: &[u8],
) -> Vec<u8> {
    let lc = (65 + key_handle.len()) as u16;
    let mut apdu = vec![CTAP1_CLA, U2F_AUTHENTICATE, flags as u8, 0x00, 0x00];
    apdu.extend_from_slice(&lc.to_be_bytes());
    apdu.extend_from_slice(challenge);
    apdu.extend_from_slice(application);
    apdu.push(key_handle.len() as u8);
    apdu.extend_from_slice(key_handle);
    apdu
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct U2fResponse {
    pub data: Vec<u8>,
    pub sw: u16,
}

impl U2fResponse {
    pub fn parse(payload: &[u8]) -> Result<Self, String> {
        if payload.len() < 2 {
            return Err(format!("U2F response too short: {} bytes", payload.len()));
        }
        let split = payload.len() - 2;
        let sw = u16::from_be_bytes([payload[split], payload[split + 1]]);
        Ok(Self {
            data: payload[..split].to_vec(),
            sw,
        })
    }

    pub fn status(&self) -> Option<Ctap1StatusCode> {
        Ctap1StatusCode::from_u16(self.sw)
    }

    pub fn is_ok(&self) -> bool {
        self.sw == Ctap1StatusCode::SW_SUCCESS as u16
    }
}
