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

use crate::ctap::status::Ctap2StatusCode;
use crate::ctap::types::{LargeBlobsRequest, PERM_LBW, PinProtocolVersion, SignatureAlgorithm};
use crate::ctap::{ClientError, CtapClient, EMPTY_LARGE_BLOB_ARRAY};
use crate::customization::{DeviceProfile, RunnerCustomization};
#[cfg(feature = "software")]
use crate::hid::software::SoftwareBackend;
use crate::hid::transport::{
    BioExpectation, BioMode, HidTransport, ReplugMode, TouchMode, UpExpectation,
};
use crate::hid::{ChannelID, Endpoint, HidInitResponse};
use std::fmt;
use std::time::Instant;

pub const DEFAULT_TEST_PIN: &[u8] = b"1234";

#[derive(Debug)]
pub struct TestError(pub String);

impl fmt::Display for TestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TestError {}

impl From<ClientError> for TestError {
    fn from(e: ClientError) -> Self {
        Self(e.to_string())
    }
}

impl From<String> for TestError {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for TestError {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

pub type TestResult<T = ()> = Result<T, TestError>;

#[macro_export]
macro_rules! check {
    ($cond:expr) => {
        if !$cond {
            return Err($crate::runner::TestError(format!(
                "assertion failed at {}:{}: {}",
                file!(),
                line!(),
                stringify!($cond)
            )));
        }
    };
    ($cond:expr, $($arg:tt)+) => {
        if !$cond {
            return Err($crate::runner::TestError(format!(
                "assertion failed at {}:{}: {}",
                file!(),
                line!(),
                format!($($arg)+)
            )));
        }
    };
}

#[macro_export]
macro_rules! check_eq {
    ($left:expr, $right:expr) => {{
        let left_val = &$left;
        let right_val = &$right;
        if left_val != right_val {
            return Err($crate::runner::TestError(format!(
                "assertion failed at {}:{}: `{} == {}`\n  left:  {:?}\n  right: {:?}",
                file!(),
                line!(),
                stringify!($left),
                stringify!($right),
                left_val,
                right_val
            )));
        }
    }};
    ($left:expr, $right:expr, $($arg:tt)+) => {{
        let left_val = &$left;
        let right_val = &$right;
        if left_val != right_val {
            return Err($crate::runner::TestError(format!(
                "assertion failed at {}:{}: {}\n  left:  {:?}\n  right: {:?}",
                file!(),
                line!(),
                format!($($arg)+),
                left_val,
                right_val
            )));
        }
    }};
}

#[macro_export]
macro_rules! check_ne {
    ($left:expr, $right:expr) => {{
        let left_val = &$left;
        let right_val = &$right;
        if left_val == right_val {
            return Err($crate::runner::TestError(format!(
                "assertion failed at {}:{}: `{} != {}` (both {:?})",
                file!(),
                line!(),
                stringify!($left),
                stringify!($right),
                left_val
            )));
        }
    }};
}

/// Execution phase ordering to minimize replugs on physical USB hardware.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Phase {
    Stateless = 0,
    NoPinReversible = 1,
    SharedPin = 2,
    Bio = 3,
    Destructive = 4,
}

/// Declarative capability requirements checked before executing a test.
#[derive(Clone, Copy, Debug, Default)]
pub struct Requirements {
    pub ctap1: bool,
    pub config_command: bool,
    pub bio: bool,
    pub no_bio: bool,
    pub vendor_hid: bool,
    pub es384: bool,
    pub ed25519: bool,
    pub wink: bool,
    pub pin_protocol_v1: bool,
    pub pin_protocol_v2: bool,
    pub touch: bool,
    pub no_touch: bool,
    pub verify_no_up: bool,
    pub bio_touch: bool,
    pub bio_fail: bool,
    pub replug: bool,
    pub mutates_state: bool,
    pub slow: bool,
    pub profile_check: Option<fn(&DeviceProfile) -> Option<&'static str>>,
}

pub struct TestSpec {
    pub id: &'static str,
    pub suite: &'static str,
    pub phase: Phase,
    pub requires: Requirements,
    pub software_customization: Option<fn(&mut RunnerCustomization)>,
    pub run: fn(&mut TestContext) -> TestResult,
}

#[derive(Clone, Debug)]
pub struct RunnerConfig {
    pub touch_mode: TouchMode,
    pub bio_mode: BioMode,
    pub replug_mode: ReplugMode,
    pub allow_reset: bool,
    pub include_slow: bool,
    pub filter: Option<String>,
    pub suite_filter: Option<String>,
    pub fail_fast: bool,
    pub verbose: bool,
    pub customization: RunnerCustomization,
    pub has_explicit_customization: bool,
}

pub struct TestContext<'a> {
    client: &'a mut CtapClient,
    profile: DeviceProfile,
    touch_mode: TouchMode,
    bio_mode: BioMode,
    replug_mode: ReplugMode,
    shared_session: bool,
    active_pin: Vec<u8>,
}

impl<'a> TestContext<'a> {
    pub fn new(
        client: &'a mut CtapClient,
        profile: DeviceProfile,
        touch_mode: TouchMode,
        bio_mode: BioMode,
        replug_mode: ReplugMode,
        shared_session: bool,
    ) -> Self {
        Self {
            client,
            profile,
            touch_mode,
            bio_mode,
            replug_mode,
            shared_session,
            active_pin: DEFAULT_TEST_PIN.to_vec(),
        }
    }

    pub fn client(&mut self) -> &mut CtapClient {
        self.client
    }

    pub fn profile(&self) -> &DeviceProfile {
        &self.profile
    }

    pub fn is_software(&self) -> bool {
        self.client.is_software()
    }

    pub fn is_shared_session(&self) -> bool {
        self.shared_session
    }

    pub fn touch_mode(&self) -> TouchMode {
        self.touch_mode
    }

    pub fn bio_mode(&self) -> BioMode {
        self.bio_mode
    }

    pub fn replug_mode(&self) -> &ReplugMode {
        &self.replug_mode
    }

    pub fn is_auto_touch(&self) -> bool {
        self.touch_mode == TouchMode::AutoTouch
    }

    pub fn is_human_touch(&self) -> bool {
        self.touch_mode == TouchMode::Human
    }

    pub fn active_pin(&self) -> &[u8] {
        &self.active_pin
    }

    pub fn set_active_pin(&mut self, pin: Vec<u8>) {
        self.active_pin = pin;
    }

    pub fn scale_count(&self, full: usize, human_max: usize) -> usize {
        if self.is_human_touch() {
            full.min(human_max)
        } else {
            full
        }
    }

    pub fn wait_ms(&mut self, ms: usize) {
        self.client.wait_ms(ms);
    }

    /// Waits just before `timeout_ms` expires (exact `timeout_ms - 1` in software, padded on USB).
    pub fn wait_before_timeout(&mut self, timeout_ms: usize, usb_margin_ms: usize) {
        if self.is_software() {
            self.client.wait_ms(timeout_ms.saturating_sub(1));
        } else {
            self.client
                .wait_ms(timeout_ms.saturating_sub(usb_margin_ms));
        }
    }

    /// Waits past a timeout after `wait_before_timeout` (1ms in software, padded on USB).
    pub fn wait_past_timeout(&mut self, usb_margin_ms: usize) {
        if self.is_software() {
            self.client.wait_ms(1);
        } else {
            self.client.wait_ms(usb_margin_ms + 1_500);
        }
    }

    pub fn replug(&mut self) -> TestResult<HidInitResponse> {
        Ok(self.client.replug()?)
    }

    pub fn with_touch<R>(
        &mut self,
        prompt: Option<&str>,
        f: impl FnOnce(&mut CtapClient) -> R,
    ) -> R {
        self.client.set_up_expectation(UpExpectation::Touch, prompt);
        f(self.client)
    }

    pub fn with_cancel<R>(
        &mut self,
        endpoint: Endpoint,
        cid: ChannelID,
        f: impl FnOnce(&mut CtapClient) -> R,
    ) -> R {
        self.client
            .set_up_expectation(UpExpectation::Cancel { cid, endpoint }, None);
        let result = f(self.client);
        self.client.set_up_expectation(UpExpectation::Touch, None);
        result
    }

    pub fn with_up_timeout<R>(&mut self, f: impl FnOnce(&mut CtapClient) -> R) -> R {
        self.client.set_up_expectation(UpExpectation::Timeout, None);
        let result = f(self.client);
        self.client.set_up_expectation(UpExpectation::Touch, None);
        result
    }

    pub fn with_no_up_expected<R>(
        &mut self,
        f: impl FnOnce(&mut CtapClient) -> TestResult<R>,
    ) -> TestResult<R> {
        self.client
            .set_up_expectation(UpExpectation::ForbidTouch, None);
        let result = f(self.client);
        let unexpected = self.client.take_unexpected_up();
        self.client.set_up_expectation(UpExpectation::Touch, None);
        if unexpected {
            return Err(TestError(
                "authenticator unexpectedly requested user presence".into(),
            ));
        }
        result
    }

    pub fn with_bio<R>(
        &mut self,
        expectation: BioExpectation,
        prompt: Option<&str>,
        f: impl FnOnce(&mut CtapClient) -> R,
    ) -> R {
        self.client.set_bio_expectation(expectation, prompt);
        let result = f(self.client);
        self.client.set_bio_expectation(BioExpectation::Match, None);
        result
    }

    /// Ensures a PIN is set on the device (setting `active_pin` if unset) and returns it.
    pub fn ensure_pin(&mut self, protocol: PinProtocolVersion) -> TestResult<Vec<u8>> {
        let info = self.client.get_info()?;
        if info.option("clientPin") != Some(true) {
            self.client.set_pin(protocol, &self.active_pin)?;
        }
        Ok(self.active_pin.clone())
    }

    pub fn get_pin_token(&mut self, protocol: PinProtocolVersion) -> TestResult<Vec<u8>> {
        let pin = self.ensure_pin(protocol)?;
        Ok(self.client.get_pin_token(protocol, &pin)?)
    }

    pub fn get_pin_uv_auth_token(
        &mut self,
        protocol: PinProtocolVersion,
        permissions: u8,
        rp_id: Option<&str>,
    ) -> TestResult<Vec<u8>> {
        let pin = self.ensure_pin(protocol)?;
        Ok(self
            .client
            .get_pin_uv_auth_token_using_pin(protocol, &pin, permissions, rp_id)?)
    }

    /// Performs AuthenticatorReset, replugging first if the post-boot reset window has elapsed.
    pub fn reset_device(&mut self) -> TestResult<()> {
        match self.with_touch(Some("Touch key to confirm AuthenticatorReset."), |c| {
            c.reset()
        }) {
            Ok(()) => Ok(()),
            Err(ClientError::Ctap2(Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED)) => {
                self.replug()?;
                self.with_touch(Some("Touch key to confirm AuthenticatorReset."), |c| {
                    c.reset()
                })?;
                Ok(())
            }
            Err(e) => Err(e.into()),
        }
    }

    /// On shared sessions, resets the authenticator if persistent state differs from factory defaults.
    pub fn ensure_factory_clean(&mut self) -> TestResult<()> {
        if !self.shared_session {
            return Ok(());
        }
        let info = self.client.get_info()?;
        let default_min = self.profile.customization.default_min_pin_length as u64;
        let dirty = info.option("clientPin") == Some(true)
            || info.option("bioEnroll") == Some(true)
            || info.option("ep") == Some(true)
            || (info.option("alwaysUv") == Some(true)
                && !self.profile.customization.enforce_always_uv)
            || info.force_pin_change == Some(true)
            || info.min_pin_length.is_some_and(|m| m != default_min);
        if dirty {
            self.reset_device()?;
        }
        Ok(())
    }

    /// On shared sessions, removes credentials created for `rp_id` if a PIN is set.
    pub fn cleanup_rp_if_usb(&mut self, rp_id: &str) -> TestResult<()> {
        if !self.shared_session {
            return Ok(());
        }
        let info = self.client.get_info()?;
        if info.option("clientPin") == Some(true) {
            let protocol = self.preferred_pin_protocol();
            self.client
                .delete_credentials_for_rp(protocol, &self.active_pin, rp_id)?;
        }
        Ok(())
    }

    /// On shared sessions, restores the empty large blob array.
    pub fn reset_large_blob_if_usb(&mut self) -> TestResult<()> {
        if !self.shared_session {
            return Ok(());
        }
        let info = self.client.get_info()?;
        let (pin_uv_auth_protocol, pin_uv_auth_param) = if info.option("clientPin") == Some(true) {
            let proto = self.preferred_pin_protocol();
            let token = self.client.get_pin_uv_auth_token_using_pin(
                proto,
                &self.active_pin,
                PERM_LBW,
                None,
            )?;
            let auth =
                CtapClient::large_blobs_auth_param(&token, proto, 0, &EMPTY_LARGE_BLOB_ARRAY);
            (Some(proto), Some(auth))
        } else {
            (None, None)
        };
        self.client.large_blobs(LargeBlobsRequest {
            get: None,
            set: Some(EMPTY_LARGE_BLOB_ARRAY.to_vec()),
            offset: 0,
            length: Some(EMPTY_LARGE_BLOB_ARRAY.len()),
            pin_uv_auth_param,
            pin_uv_auth_protocol,
        })?;
        Ok(())
    }

    pub fn preferred_pin_protocol(&self) -> PinProtocolVersion {
        if self.profile.supports_pin_protocol(2) {
            PinProtocolVersion::V2
        } else {
            PinProtocolVersion::V1
        }
    }
}

pub enum TestOutcome {
    Passed,
    Skipped(String),
    Failed(String),
}

pub struct TestReport {
    pub id: &'static str,
    pub suite: &'static str,
    pub outcome: TestOutcome,
    pub duration_ms: u128,
}

#[derive(Default)]
pub struct RunSummary {
    pub reports: Vec<TestReport>,
    pub passed: usize,
    pub failed: usize,
    pub skipped: usize,
}

impl RunSummary {
    pub fn record(&mut self, report: TestReport) {
        match report.outcome {
            TestOutcome::Passed => self.passed += 1,
            TestOutcome::Failed(_) => self.failed += 1,
            TestOutcome::Skipped(_) => self.skipped += 1,
        }
        self.reports.push(report);
    }

    pub fn is_ok(&self) -> bool {
        self.failed == 0
    }
}

pub fn probe_profile(
    client: &mut CtapClient,
    customization: RunnerCustomization,
    has_explicit_customization: bool,
    init: HidInitResponse,
) -> Result<DeviceProfile, String> {
    let info = client
        .get_info()
        .map_err(|e| format!("GetInfo probe failed: {e}"))?;
    let bio_sensor = if info.option("bioEnroll").is_some() {
        client
            .get_bio_sensor_info()
            .ok()
            .map(|r| r.into_sensor_info())
    } else {
        None
    };
    let has_vendor_hid = client.has_endpoint(Endpoint::VendorHid);
    DeviceProfile::from_probe(
        init,
        info,
        bio_sensor,
        has_vendor_hid,
        customization,
        has_explicit_customization,
        client.is_software(),
    )
}

pub fn skip_reason(
    spec: &TestSpec,
    profile: &DeviceProfile,
    config: &RunnerConfig,
) -> Option<String> {
    let req = &spec.requires;

    if req.ctap1 && !profile.supports_ctap1() {
        return Some("device does not support CTAP1/U2F".into());
    }
    if req.config_command && !profile.supports_config() {
        return Some("device does not support AuthenticatorConfig".into());
    }
    if req.bio && !profile.supports_bio_enroll() {
        return Some("device does not support BioEnrollment".into());
    }
    if req.no_bio && profile.supports_bio_enroll() {
        return Some("test requires device without BioEnrollment".into());
    }
    if req.vendor_hid && !profile.has_vendor_hid {
        return Some("device does not expose VendorHid interface".into());
    }
    if req.es384 && !profile.supports_algorithm(SignatureAlgorithm::Es384) {
        return Some("device does not support ES384".into());
    }
    if req.ed25519 && !profile.supports_algorithm(SignatureAlgorithm::Eddsa) {
        return Some("device does not support Ed25519".into());
    }
    if req.wink && !profile.supports_wink() {
        return Some("device does not support CTAPHID_WINK".into());
    }
    if req.pin_protocol_v1 && !profile.supports_pin_protocol(1) {
        return Some("device does not support PIN protocol v1".into());
    }
    if req.pin_protocol_v2 && !profile.supports_pin_protocol(2) {
        return Some("device does not support PIN protocol v2".into());
    }
    if req.no_touch && config.touch_mode == TouchMode::AutoTouch {
        return Some("auto-touch debug device cannot run no-touch/cancel/timeout test".into());
    }
    if req.verify_no_up && config.touch_mode == TouchMode::AutoTouch {
        return Some("auto-touch debug device cannot verify UP was skipped".into());
    }
    if req.bio_touch && config.bio_mode == BioMode::None {
        return Some("bio testing disabled (--bio=none)".into());
    }
    if req.bio_fail && matches!(config.bio_mode, BioMode::None | BioMode::AutoMatch) {
        return Some("requires non-matching fingerprint or timeout (--bio=human/software)".into());
    }
    if req.replug && config.replug_mode == ReplugMode::None {
        return Some(
            "requires replug/power-cycle (--replug=human, --replug=vendor, or --replug-cmd)".into(),
        );
    }
    if req.slow && !config.include_slow {
        return Some("slow timing test (pass --include-slow to enable)".into());
    }
    if !profile.is_software && (req.mutates_state || req.replug) && !config.allow_reset {
        return Some("mutates device state (pass --allow-reset to enable on USB)".into());
    }
    if let Some(check_fn) = req.profile_check
        && let Some(reason) = check_fn(profile)
    {
        return Some(reason.to_string());
    }
    None
}

fn matches_filters(spec: &TestSpec, config: &RunnerConfig) -> bool {
    if let Some(ref suite) = config.suite_filter
        && spec.suite != suite
    {
        return false;
    }
    if let Some(ref filter) = config.filter
        && !spec.id.contains(filter.as_str())
    {
        return false;
    }
    true
}

/// Runs all selected tests in software mode, creating a fresh `SoftwareBackend` per test.
#[cfg(feature = "software")]
pub fn run_software_suite(specs: &[TestSpec], config: &RunnerConfig) -> Result<RunSummary, String> {
    let mut summary = RunSummary::default();

    for spec in specs {
        if !matches_filters(spec, config) {
            continue;
        }
        let mut custom = config.customization.clone();
        if let Some(override_fn) = spec.software_customization {
            override_fn(&mut custom);
        }
        let backend = SoftwareBackend::new(custom.clone());
        let (mut client, init) =
            CtapClient::new(Box::new(backend)).map_err(|e| format!("software init failed: {e}"))?;
        let profile = probe_profile(&mut client, custom, true, init)?;

        let started = Instant::now();
        let outcome = if let Some(reason) = skip_reason(spec, &profile, config) {
            TestOutcome::Skipped(reason)
        } else {
            let mut ctx = TestContext::new(
                &mut client,
                profile,
                config.touch_mode,
                config.bio_mode,
                config.replug_mode.clone(),
                false,
            );
            match (spec.run)(&mut ctx) {
                Ok(()) => TestOutcome::Passed,
                Err(e) => TestOutcome::Failed(e.to_string()),
            }
        };
        let duration_ms = started.elapsed().as_millis();
        print_report(spec.id, &outcome, duration_ms, config.verbose);
        let failed = matches!(outcome, TestOutcome::Failed(_));
        summary.record(TestReport {
            id: spec.id,
            suite: spec.suite,
            outcome,
            duration_ms,
        });
        if failed && config.fail_fast {
            break;
        }
    }
    Ok(summary)
}

/// Runs all selected tests against a persistent transport (USB HID), ordered by state phase.
pub fn run_hardware_suite(
    specs: &[TestSpec],
    transport: Box<dyn HidTransport>,
    config: &RunnerConfig,
) -> Result<RunSummary, String> {
    let (mut client, init) =
        CtapClient::new(transport).map_err(|e| format!("failed to initialize device: {e}"))?;
    let profile = probe_profile(
        &mut client,
        config.customization.clone(),
        config.has_explicit_customization,
        init,
    )?;

    let mut ordered: Vec<&TestSpec> = specs
        .iter()
        .filter(|s| matches_filters(s, config))
        .collect();
    ordered.sort_by_key(|s| s.phase);

    let mut summary = RunSummary::default();

    for spec in ordered {
        let started = Instant::now();
        let outcome = if let Some(reason) = skip_reason(spec, &profile, config) {
            TestOutcome::Skipped(reason)
        } else {
            let mut ctx = TestContext::new(
                &mut client,
                profile.clone(),
                config.touch_mode,
                config.bio_mode,
                config.replug_mode.clone(),
                true,
            );
            match (spec.run)(&mut ctx) {
                Ok(()) => TestOutcome::Passed,
                Err(e) => TestOutcome::Failed(e.to_string()),
            }
        };
        let duration_ms = started.elapsed().as_millis();
        print_report(spec.id, &outcome, duration_ms, config.verbose);
        let failed = matches!(outcome, TestOutcome::Failed(_));
        summary.record(TestReport {
            id: spec.id,
            suite: spec.suite,
            outcome,
            duration_ms,
        });
        if failed && config.fail_fast {
            break;
        }
    }
    Ok(summary)
}

fn print_report(id: &str, outcome: &TestOutcome, duration_ms: u128, verbose: bool) {
    match outcome {
        TestOutcome::Passed => {
            if verbose {
                println!("PASS  {id} ({duration_ms}ms)");
            } else {
                println!("PASS  {id}");
            }
        }
        TestOutcome::Skipped(reason) => {
            println!("SKIP  {id} — {reason}");
        }
        TestOutcome::Failed(err) => {
            println!("FAIL  {id} ({duration_ms}ms)\n      {err}");
        }
    }
}
