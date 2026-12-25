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

use crate::hid::transport::{
    BioExpectation, BioMode, HidTransport, ReplugMode, TouchMode, TransportError, UpExpectation,
};
use crate::hid::{Endpoint, HidPacket};
use hidapi::{HidApi, HidDevice};
use std::io::Write;
use std::process::Command;
use std::time::{Duration, Instant};

const FIDO_USAGE_PAGE: u16 = 0xF1D0;
const FIDO_USAGE: u16 = 0x01;
const VENDOR_USAGE_PAGE: u16 = 0xFF00;

#[derive(Clone, Debug, Default)]
pub struct UsbFilter {
    pub vid: Option<u16>,
    pub pid: Option<u16>,
    pub serial: Option<String>,
    pub path: Option<String>,
}

pub struct UsbHidBackend {
    api: HidApi,
    filter: UsbFilter,
    selected_vid: u16,
    selected_pid: u16,
    selected_serial: Option<String>,
    main_dev: Option<HidDevice>,
    vendor_dev: Option<HidDevice>,
    touch_mode: TouchMode,
    bio_mode: BioMode,
    replug_mode: ReplugMode,
    pending_prompt: Option<String>,
}

impl UsbHidBackend {
    pub fn open(
        filter: UsbFilter,
        touch_mode: TouchMode,
        bio_mode: BioMode,
        replug_mode: ReplugMode,
    ) -> Result<Self, TransportError> {
        let api = HidApi::new().map_err(|e| TransportError::Io(e.to_string()))?;
        let mut backend = Self {
            api,
            filter,
            selected_vid: 0,
            selected_pid: 0,
            selected_serial: None,
            main_dev: None,
            vendor_dev: None,
            touch_mode,
            bio_mode,
            replug_mode,
            pending_prompt: None,
        };
        backend.open_devices(false)?;
        Ok(backend)
    }

    pub fn device_summary(&self) -> String {
        format!(
            "VID=0x{:04x} PID=0x{:04x} serial={:?} vendor_hid={}",
            self.selected_vid,
            self.selected_pid,
            self.selected_serial,
            self.vendor_dev.is_some()
        )
    }

    fn matches_filter(&self, info: &hidapi::DeviceInfo, match_selected: bool) -> bool {
        if match_selected {
            if info.vendor_id() != self.selected_vid || info.product_id() != self.selected_pid {
                return false;
            }
            if let Some(ref serial) = self.selected_serial
                && info.serial_number() != Some(serial.as_str())
            {
                return false;
            }
            return true;
        }
        if let Some(vid) = self.filter.vid
            && info.vendor_id() != vid
        {
            return false;
        }
        if let Some(pid) = self.filter.pid
            && info.product_id() != pid
        {
            return false;
        }
        if let Some(ref serial) = self.filter.serial
            && info.serial_number() != Some(serial.as_str())
        {
            return false;
        }
        if let Some(ref path) = self.filter.path
            && info.path().to_string_lossy() != path.as_str()
        {
            return false;
        }
        true
    }

    fn open_devices(&mut self, match_selected: bool) -> Result<(), TransportError> {
        self.api
            .refresh_devices()
            .map_err(|e| TransportError::Io(e.to_string()))?;

        let main_info = self
            .api
            .device_list()
            .find(|d| {
                d.usage_page() == FIDO_USAGE_PAGE
                    && d.usage() == FIDO_USAGE
                    && self.matches_filter(d, match_selected)
            })
            .cloned()
            .ok_or_else(|| TransportError::Io("no matching FIDO HID device found".into()))?;

        let vid = main_info.vendor_id();
        let pid = main_info.product_id();
        let serial = main_info.serial_number().map(ToOwned::to_owned);

        let main_dev = main_info
            .open_device(&self.api)
            .map_err(|e| TransportError::Io(format!("failed to open FIDO HID device: {e}")))?;

        let vendor_dev = self
            .api
            .device_list()
            .find(|d| {
                d.usage_page() == VENDOR_USAGE_PAGE
                    && d.vendor_id() == vid
                    && d.product_id() == pid
                    && d.serial_number() == serial.as_deref()
            })
            .and_then(|d| d.open_device(&self.api).ok());

        self.selected_vid = vid;
        self.selected_pid = pid;
        self.selected_serial = serial;
        self.main_dev = Some(main_dev);
        self.vendor_dev = vendor_dev;
        Ok(())
    }

    fn device(&self, endpoint: Endpoint) -> Result<&HidDevice, TransportError> {
        match endpoint {
            Endpoint::MainHid => self
                .main_dev
                .as_ref()
                .ok_or_else(|| TransportError::Io("main HID device not open".into())),
            Endpoint::VendorHid => self
                .vendor_dev
                .as_ref()
                .ok_or(TransportError::UnsupportedEndpoint(Endpoint::VendorHid)),
        }
    }

    fn device_present(&mut self) -> Result<bool, TransportError> {
        self.api
            .refresh_devices()
            .map_err(|e| TransportError::Io(e.to_string()))?;
        Ok(self.api.device_list().any(|d| {
            d.usage_page() == FIDO_USAGE_PAGE
                && d.usage() == FIDO_USAGE
                && self.matches_filter(d, true)
        }))
    }

    fn flush_prompt(&mut self) {
        if let Some(prompt) = self.pending_prompt.take() {
            println!("  [ACTION] {prompt}");
            let _ = std::io::stdout().flush();
        }
    }
}

impl HidTransport for UsbHidBackend {
    fn is_software(&self) -> bool {
        false
    }

    fn has_endpoint(&self, endpoint: Endpoint) -> bool {
        match endpoint {
            Endpoint::MainHid => self.main_dev.is_some(),
            Endpoint::VendorHid => self.vendor_dev.is_some(),
        }
    }

    fn send_packet(
        &mut self,
        endpoint: Endpoint,
        packet: &HidPacket,
    ) -> Result<(), TransportError> {
        self.flush_prompt();
        let dev = self.device(endpoint)?;
        let mut report = [0u8; 65];
        report[1..].copy_from_slice(packet);
        dev.write(&report)
            .map_err(|e| TransportError::Io(format!("HID write failed: {e}")))?;
        Ok(())
    }

    fn recv_packet(
        &mut self,
        endpoint: Endpoint,
        timeout_ms: usize,
    ) -> Result<Option<HidPacket>, TransportError> {
        let dev = self.device(endpoint)?;
        let mut buf = [0u8; 65];
        let timeout = i32::try_from(timeout_ms).unwrap_or(i32::MAX);
        let n = dev
            .read_timeout(&mut buf, timeout)
            .map_err(|e| TransportError::Io(format!("HID read failed: {e}")))?;
        if n == 0 {
            return Ok(None);
        }
        let mut packet = [0u8; 64];
        if n == 64 {
            packet.copy_from_slice(&buf[..64]);
        } else if n == 65 && buf[0] == 0 {
            packet.copy_from_slice(&buf[1..65]);
        } else {
            return Err(TransportError::Io(format!(
                "unexpected HID report length: {n}"
            )));
        }
        Ok(Some(packet))
    }

    fn wait_ms(&mut self, ms: usize) {
        std::thread::sleep(Duration::from_millis(ms as u64));
    }

    fn uses_vendor_replug(&self) -> bool {
        self.replug_mode == ReplugMode::Vendor
    }

    fn replug(&mut self) -> Result<(), TransportError> {
        if self.replug_mode == ReplugMode::Vendor {
            return Ok(());
        }
        self.main_dev = None;
        self.vendor_dev = None;

        match self.replug_mode.clone() {
            ReplugMode::None | ReplugMode::Software | ReplugMode::Vendor => {
                return Err(TransportError::ReplugUnavailable);
            }
            ReplugMode::Command(cmd) => {
                println!("  [REPLUG] Running power-cycle command: {cmd}");
                let status = Command::new("sh")
                    .arg("-c")
                    .arg(&cmd)
                    .status()
                    .map_err(|e| TransportError::Io(format!("replug command failed: {e}")))?;
                if !status.success() {
                    return Err(TransportError::Io(format!(
                        "replug command exited with {status}"
                    )));
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            ReplugMode::Human => {
                println!(
                    "  [ACTION] Please UNPLUG and REPLUG the security key (VID=0x{:04x}, PID=0x{:04x})...",
                    self.selected_vid, self.selected_pid
                );
                let _ = std::io::stdout().flush();
                let deadline = Instant::now() + Duration::from_secs(60);
                while self.device_present()? {
                    if Instant::now() > deadline {
                        return Err(TransportError::Timeout);
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                println!("  [REPLUG] Device disconnected; waiting for reconnection...");
                let _ = std::io::stdout().flush();
            }
        }

        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if self.device_present()? {
                std::thread::sleep(Duration::from_millis(150));
                if self.open_devices(true).is_ok() {
                    return Ok(());
                }
            }
            if Instant::now() > deadline {
                return Err(TransportError::Timeout);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn set_up_expectation(&mut self, expectation: UpExpectation, prompt: Option<&str>) {
        self.pending_prompt = match (self.touch_mode, expectation) {
            (TouchMode::Human, UpExpectation::Touch) => Some(
                prompt
                    .unwrap_or("Please TOUCH the security key button now.")
                    .to_string(),
            ),
            (TouchMode::Human, UpExpectation::Timeout) => Some(
                prompt
                    .unwrap_or("Do NOT touch the security key (waiting for UP timeout).")
                    .to_string(),
            ),
            (TouchMode::Human, UpExpectation::Cancel { .. }) => Some(
                prompt
                    .unwrap_or("Do NOT touch the security key (will cancel automatically).")
                    .to_string(),
            ),
            (TouchMode::Human, UpExpectation::ForbidTouch) => Some(
                prompt
                    .unwrap_or("Do NOT touch the security key (cached UP expected).")
                    .to_string(),
            ),
            _ => None,
        };
    }

    fn set_bio_expectation(&mut self, expectation: BioExpectation, prompt: Option<&str>) {
        self.pending_prompt = match (self.bio_mode, expectation) {
            (BioMode::Human, BioExpectation::Match) => Some(
                prompt
                    .unwrap_or("Please touch the FINGERPRINT sensor with an enrolled finger.")
                    .to_string(),
            ),
            (BioMode::Human, BioExpectation::NoMatch) => Some(
                prompt
                    .unwrap_or("Please touch the FINGERPRINT sensor with a NON-ENROLLED finger.")
                    .to_string(),
            ),
            (BioMode::Human, BioExpectation::Timeout) => Some(
                prompt
                    .unwrap_or("Do NOT touch the fingerprint sensor (waiting for UV timeout).")
                    .to_string(),
            ),
            _ => None,
        };
    }
}
