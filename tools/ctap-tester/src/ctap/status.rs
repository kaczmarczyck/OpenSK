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

use std::fmt;

#[allow(non_camel_case_types)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Ctap2StatusCode {
    CTAP2_OK = 0x00,
    CTAP1_ERR_INVALID_COMMAND = 0x01,
    CTAP1_ERR_INVALID_PARAMETER = 0x02,
    CTAP1_ERR_INVALID_LENGTH = 0x03,
    CTAP1_ERR_INVALID_SEQ = 0x04,
    CTAP1_ERR_TIMEOUT = 0x05,
    CTAP1_ERR_CHANNEL_BUSY = 0x06,
    CTAP1_ERR_LOCK_REQUIRED = 0x0A,
    CTAP1_ERR_INVALID_CHANNEL = 0x0B,
    CTAP2_ERR_CBOR_UNEXPECTED_TYPE = 0x11,
    CTAP2_ERR_INVALID_CBOR = 0x12,
    CTAP2_ERR_MISSING_PARAMETER = 0x14,
    CTAP2_ERR_LIMIT_EXCEEDED = 0x15,
    CTAP2_ERR_FP_DATABASE_FULL = 0x17,
    CTAP2_ERR_LARGE_BLOB_STORAGE_FULL = 0x18,
    CTAP2_ERR_CREDENTIAL_EXCLUDED = 0x19,
    CTAP2_ERR_PROCESSING = 0x21,
    CTAP2_ERR_INVALID_CREDENTIAL = 0x22,
    CTAP2_ERR_USER_ACTION_PENDING = 0x23,
    CTAP2_ERR_OPERATION_PENDING = 0x24,
    CTAP2_ERR_NO_OPERATIONS = 0x25,
    CTAP2_ERR_UNSUPPORTED_ALGORITHM = 0x26,
    CTAP2_ERR_OPERATION_DENIED = 0x27,
    CTAP2_ERR_KEY_STORE_FULL = 0x28,
    CTAP2_ERR_NO_OPERATION_PENDING = 0x2A,
    CTAP2_ERR_UNSUPPORTED_OPTION = 0x2B,
    CTAP2_ERR_INVALID_OPTION = 0x2C,
    CTAP2_ERR_KEEPALIVE_CANCEL = 0x2D,
    CTAP2_ERR_NO_CREDENTIALS = 0x2E,
    CTAP2_ERR_USER_ACTION_TIMEOUT = 0x2F,
    CTAP2_ERR_NOT_ALLOWED = 0x30,
    CTAP2_ERR_PIN_INVALID = 0x31,
    CTAP2_ERR_PIN_BLOCKED = 0x32,
    CTAP2_ERR_PIN_AUTH_INVALID = 0x33,
    CTAP2_ERR_PIN_AUTH_BLOCKED = 0x34,
    CTAP2_ERR_PIN_NOT_SET = 0x35,
    CTAP2_ERR_PUAT_REQUIRED = 0x36,
    CTAP2_ERR_PIN_POLICY_VIOLATION = 0x37,
    CTAP2_ERR_PIN_TOKEN_EXPIRED = 0x38,
    CTAP2_ERR_REQUEST_TOO_LARGE = 0x39,
    CTAP2_ERR_ACTION_TIMEOUT = 0x3A,
    CTAP2_ERR_UP_REQUIRED = 0x3B,
    CTAP2_ERR_UV_BLOCKED = 0x3C,
    CTAP2_ERR_INTEGRITY_FAILURE = 0x3D,
    CTAP2_ERR_INVALID_SUBCOMMAND = 0x3E,
    CTAP2_ERR_UV_INVALID = 0x3F,
    CTAP2_ERR_UNAUTHORIZED_PERMISSION = 0x40,
    CTAP1_ERR_OTHER = 0x7F,
    CTAP2_ERR_VENDOR_INTERNAL_ERROR = 0xF2,
    CTAP2_ERR_VENDOR_HARDWARE_FAILURE = 0xF3,
}

impl Ctap2StatusCode {
    pub fn from_byte(byte: u8) -> Option<Self> {
        match byte {
            0x00 => Some(Self::CTAP2_OK),
            0x01 => Some(Self::CTAP1_ERR_INVALID_COMMAND),
            0x02 => Some(Self::CTAP1_ERR_INVALID_PARAMETER),
            0x03 => Some(Self::CTAP1_ERR_INVALID_LENGTH),
            0x04 => Some(Self::CTAP1_ERR_INVALID_SEQ),
            0x05 => Some(Self::CTAP1_ERR_TIMEOUT),
            0x06 => Some(Self::CTAP1_ERR_CHANNEL_BUSY),
            0x0A => Some(Self::CTAP1_ERR_LOCK_REQUIRED),
            0x0B => Some(Self::CTAP1_ERR_INVALID_CHANNEL),
            0x11 => Some(Self::CTAP2_ERR_CBOR_UNEXPECTED_TYPE),
            0x12 => Some(Self::CTAP2_ERR_INVALID_CBOR),
            0x14 => Some(Self::CTAP2_ERR_MISSING_PARAMETER),
            0x15 => Some(Self::CTAP2_ERR_LIMIT_EXCEEDED),
            0x17 => Some(Self::CTAP2_ERR_FP_DATABASE_FULL),
            0x18 => Some(Self::CTAP2_ERR_LARGE_BLOB_STORAGE_FULL),
            0x19 => Some(Self::CTAP2_ERR_CREDENTIAL_EXCLUDED),
            0x21 => Some(Self::CTAP2_ERR_PROCESSING),
            0x22 => Some(Self::CTAP2_ERR_INVALID_CREDENTIAL),
            0x23 => Some(Self::CTAP2_ERR_USER_ACTION_PENDING),
            0x24 => Some(Self::CTAP2_ERR_OPERATION_PENDING),
            0x25 => Some(Self::CTAP2_ERR_NO_OPERATIONS),
            0x26 => Some(Self::CTAP2_ERR_UNSUPPORTED_ALGORITHM),
            0x27 => Some(Self::CTAP2_ERR_OPERATION_DENIED),
            0x28 => Some(Self::CTAP2_ERR_KEY_STORE_FULL),
            0x2A => Some(Self::CTAP2_ERR_NO_OPERATION_PENDING),
            0x2B => Some(Self::CTAP2_ERR_UNSUPPORTED_OPTION),
            0x2C => Some(Self::CTAP2_ERR_INVALID_OPTION),
            0x2D => Some(Self::CTAP2_ERR_KEEPALIVE_CANCEL),
            0x2E => Some(Self::CTAP2_ERR_NO_CREDENTIALS),
            0x2F => Some(Self::CTAP2_ERR_USER_ACTION_TIMEOUT),
            0x30 => Some(Self::CTAP2_ERR_NOT_ALLOWED),
            0x31 => Some(Self::CTAP2_ERR_PIN_INVALID),
            0x32 => Some(Self::CTAP2_ERR_PIN_BLOCKED),
            0x33 => Some(Self::CTAP2_ERR_PIN_AUTH_INVALID),
            0x34 => Some(Self::CTAP2_ERR_PIN_AUTH_BLOCKED),
            0x35 => Some(Self::CTAP2_ERR_PIN_NOT_SET),
            0x36 => Some(Self::CTAP2_ERR_PUAT_REQUIRED),
            0x37 => Some(Self::CTAP2_ERR_PIN_POLICY_VIOLATION),
            0x38 => Some(Self::CTAP2_ERR_PIN_TOKEN_EXPIRED),
            0x39 => Some(Self::CTAP2_ERR_REQUEST_TOO_LARGE),
            0x3A => Some(Self::CTAP2_ERR_ACTION_TIMEOUT),
            0x3B => Some(Self::CTAP2_ERR_UP_REQUIRED),
            0x3C => Some(Self::CTAP2_ERR_UV_BLOCKED),
            0x3D => Some(Self::CTAP2_ERR_INTEGRITY_FAILURE),
            0x3E => Some(Self::CTAP2_ERR_INVALID_SUBCOMMAND),
            0x3F => Some(Self::CTAP2_ERR_UV_INVALID),
            0x40 => Some(Self::CTAP2_ERR_UNAUTHORIZED_PERMISSION),
            0x7F => Some(Self::CTAP1_ERR_OTHER),
            0xF2 => Some(Self::CTAP2_ERR_VENDOR_INTERNAL_ERROR),
            0xF3 => Some(Self::CTAP2_ERR_VENDOR_HARDWARE_FAILURE),
            _ => None,
        }
    }
}

impl fmt::Display for Ctap2StatusCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?} (0x{:02x})", *self as u8)
    }
}

#[allow(non_camel_case_types)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum Ctap1StatusCode {
    SW_SUCCESS = 0x9000,
    SW_COND_USE_NOT_SATISFIED = 0x6985,
    SW_COMMAND_NOT_ALLOWED = 0x6986,
    SW_WRONG_DATA = 0x6A80,
    SW_WRONG_LENGTH = 0x6700,
    SW_CLA_INVALID = 0x6E00,
    SW_INS_INVALID = 0x6D00,
    SW_INTERNAL_EXCEPTION = 0x6F00,
}

impl Ctap1StatusCode {
    pub fn from_u16(code: u16) -> Option<Self> {
        match code {
            0x9000 => Some(Self::SW_SUCCESS),
            0x6985 => Some(Self::SW_COND_USE_NOT_SATISFIED),
            0x6986 => Some(Self::SW_COMMAND_NOT_ALLOWED),
            0x6A80 => Some(Self::SW_WRONG_DATA),
            0x6700 => Some(Self::SW_WRONG_LENGTH),
            0x6E00 => Some(Self::SW_CLA_INVALID),
            0x6D00 => Some(Self::SW_INS_INVALID),
            0x6F00 => Some(Self::SW_INTERNAL_EXCEPTION),
            _ => None,
        }
    }
}
