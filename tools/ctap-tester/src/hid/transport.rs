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

use crate::hid::{ChannelID, Endpoint, HidPacket};
use clap::ValueEnum;
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum TouchMode {
    /// Simulated in software (full control over touch, no-touch, cancel, timeout).
    Software,
    /// Human tester prompted on stdout for touch / no-touch actions.
    Human,
    /// Debug firmware that automatically confirms user presence without waiting.
    AutoTouch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum BioMode {
    /// Device has no fingerprint sensor or bio testing is disabled.
    None,
    /// Simulated fingerprint sensor in software.
    Software,
    /// Human tester prompted for fingerprint enrollment/match/mismatch.
    Human,
    /// Debug fingerprint sensor that always matches automatically.
    AutoMatch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReplugMode {
    /// Simulated power cycle in software (resets RAM, keeps flash store).
    Software,
    /// Prompts human tester to unplug and replug USB device.
    Human,
    /// Sends CTAP2 vendor command 0x42 to soft-replug OpenSK dev firmware in place.
    Vendor,
    /// Executes an external shell command to power-cycle the USB device.
    Command(String),
    /// Replug unavailable; tests requiring power cycle are skipped.
    None,
}

/// How user presence should behave during the next command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UpExpectation {
    /// Positive user presence touch expected.
    Touch,
    /// Send CTAPHID_CANCEL while device is waiting for user presence.
    Cancel { cid: ChannelID, endpoint: Endpoint },
    /// Do not touch; wait until user presence times out.
    Timeout,
    /// User presence must NOT be requested by the authenticator.
    ForbidTouch,
}

/// How built-in fingerprint verification should behave during the next command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BioExpectation {
    /// Present an enrolled matching finger.
    Match,
    /// Present a non-matching finger.
    NoMatch,
    /// Do not touch sensor; wait for UV timeout.
    Timeout,
}

#[derive(Debug)]
pub enum TransportError {
    Io(String),
    UnsupportedEndpoint(Endpoint),
    ReplugUnavailable,
    Timeout,
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(msg) => write!(f, "transport I/O error: {msg}"),
            Self::UnsupportedEndpoint(ep) => write!(f, "unsupported HID endpoint: {ep:?}"),
            Self::ReplugUnavailable => write!(f, "replug/power-cycle is unavailable"),
            Self::Timeout => write!(f, "HID read timed out"),
        }
    }
}

impl std::error::Error for TransportError {}

/// Packet-level transport abstraction shared by the software and USB backends.
pub trait HidTransport {
    fn is_software(&self) -> bool;

    fn has_endpoint(&self, endpoint: Endpoint) -> bool;

    fn send_packet(&mut self, endpoint: Endpoint, packet: &HidPacket)
    -> Result<(), TransportError>;

    /// Receives one 64-byte HID packet, or `Ok(None)` if no packet arrived within `timeout_ms`.
    fn recv_packet(
        &mut self,
        endpoint: Endpoint,
        timeout_ms: usize,
    ) -> Result<Option<HidPacket>, TransportError>;

    /// Advances simulated clock (software) or sleeps real wall time (USB).
    fn wait_ms(&mut self, ms: usize);

    /// Simulates or performs a device power cycle (resets RAM state, preserves flash storage).
    fn replug(&mut self) -> Result<(), TransportError>;

    /// Whether replug should use CTAP2 vendor command 0x42 instead of closing/reopening transport.
    fn uses_vendor_replug(&self) -> bool {
        false
    }

    /// Configures expected UP behavior for the next command.
    fn set_up_expectation(&mut self, expectation: UpExpectation, prompt: Option<&str>);

    /// Returns whether an unexpected UP check occurred while `UpExpectation::ForbidTouch` was active.
    fn take_unexpected_up(&mut self) -> bool {
        false
    }

    /// Configures expected fingerprint behavior for the next command.
    fn set_bio_expectation(&mut self, expectation: BioExpectation, prompt: Option<&str>);

    /// For U2F (CTAP1) polling in software mode: grants UP if the authenticator requested it.
    fn grant_u2f_up_if_needed(&mut self) -> bool {
        false
    }

    /// Software-only hook to provision batch or enterprise attestation key material in storage.
    fn provision_attestation(
        &mut self,
        _enterprise: bool,
        _wrapped_private_key: &[u8],
        _certificate: &[u8],
    ) -> Result<(), TransportError> {
        Ok(())
    }
}
