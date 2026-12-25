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

use crate::customization::RunnerCustomization;
use crate::hid::transport::{BioExpectation, HidTransport, TransportError, UpExpectation};
use crate::hid::{CtapHidCommand, Endpoint, HidPacket, build_single_packet};
use opensk::api::clock::Clock;
use opensk::api::connection::{HidConnection, RecvStatus, UsbEndpoint};
use opensk::api::crypto::software_crypto::SoftwareCrypto;
#[cfg(feature = "software_bio")]
use opensk::api::fingerprint::{
    Ctap2EnrollFeedback, Fingerprint, FingerprintCheckError, FingerprintKind, helper,
};
use opensk::api::key_store;
use opensk::api::persist::{Attestation, AttestationId, Persist, PersistIter};
use opensk::api::rng::Rng;
use opensk::api::user_presence::{UserPresence, UserPresenceError, UserPresenceWaitResult};
#[cfg(feature = "software_bio")]
use opensk::ctap::fingerprint::TemplateInfo;
#[cfg(feature = "software_bio")]
use opensk::ctap::status_code::Ctap2StatusCode;
use opensk::ctap::status_code::CtapResult;
use opensk::env::Env;
use opensk::{Ctap, Transport};
use rand::SeedableRng;
use rand::rngs::StdRng;
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;
use wasefire_store::{BufferOptions, BufferStorage, Store};

fn new_storage() -> Store<BufferStorage> {
    const PAGE_SIZE: usize = 0x1000;
    const NUM_PAGES: usize = 20;
    let store = vec![0xff; NUM_PAGES * PAGE_SIZE].into_boxed_slice();
    let options = BufferOptions {
        word_size: 4,
        page_size: PAGE_SIZE,
        max_word_writes: 2,
        max_page_erases: 10000,
        strict_mode: true,
    };
    Store::new(BufferStorage::new(store, options))
        .ok()
        .expect("valid buffer storage")
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct SimTimer {
    end_ms: usize,
}

#[derive(Clone, Debug, Default)]
pub struct SimClock {
    now_ms: Rc<Cell<usize>>,
}

impl SimClock {
    pub fn now(&self) -> usize {
        self.now_ms.get()
    }

    pub fn advance(&self, ms: usize) {
        self.now_ms.set(self.now_ms.get().saturating_add(ms));
    }
}

impl Clock for SimClock {
    type Timer = SimTimer;

    fn make_timer(&mut self, milliseconds: usize) -> Self::Timer {
        SimTimer {
            end_ms: self.now().saturating_add(milliseconds),
        }
    }

    fn is_elapsed(&mut self, timer: &Self::Timer) -> bool {
        self.now() >= timer.end_ms
    }
}

struct UpState {
    expectation: UpExpectation,
    cancel_keepalive_sent: bool,
    unexpected_up: bool,
}

impl Default for UpState {
    fn default() -> Self {
        Self {
            expectation: UpExpectation::Touch,
            cancel_keepalive_sent: false,
            unexpected_up: false,
        }
    }
}

pub struct SimUserPresence {
    clock: SimClock,
    state: Rc<RefCell<UpState>>,
}

impl UserPresence for SimUserPresence {
    fn check_init(&mut self) {
        self.state.borrow_mut().cancel_keepalive_sent = false;
    }

    fn wait_with_timeout(
        &mut self,
        packet: &mut [u8; 64],
        timeout_ms: usize,
    ) -> UserPresenceWaitResult {
        let mut state = self.state.borrow_mut();
        match state.expectation {
            UpExpectation::Touch => Ok((Ok(()), RecvStatus::Timeout)),
            UpExpectation::Timeout => {
                self.clock.advance(timeout_ms);
                Ok((Err(UserPresenceError::Timeout), RecvStatus::Timeout))
            }
            UpExpectation::Cancel { cid, endpoint } => {
                if !state.cancel_keepalive_sent {
                    // First poll times out so OpenSK sends a real CTAPHID_KEEPALIVE(UpNeeded).
                    state.cancel_keepalive_sent = true;
                    self.clock.advance(timeout_ms);
                    Ok((Err(UserPresenceError::Timeout), RecvStatus::Timeout))
                } else {
                    *packet = build_single_packet(cid, CtapHidCommand::Cancel as u8, &[]);
                    let usb_ep = match endpoint {
                        Endpoint::MainHid => UsbEndpoint::MainHid,
                        Endpoint::VendorHid => UsbEndpoint::VendorHid,
                    };
                    Ok((
                        Err(UserPresenceError::Timeout),
                        RecvStatus::Received(usb_ep),
                    ))
                }
            }
            UpExpectation::ForbidTouch => {
                state.unexpected_up = true;
                Ok((Err(UserPresenceError::Canceled), RecvStatus::Timeout))
            }
        }
    }

    fn check_complete(&mut self) {}
}

#[cfg(feature = "software_bio")]
struct BioState {
    sensor_templates: Vec<Vec<u8>>,
    template_counter: usize,
    progress: Option<usize>,
    expectation: BioExpectation,
}

#[cfg(feature = "software_bio")]
impl Default for BioState {
    fn default() -> Self {
        Self {
            sensor_templates: Vec::new(),
            template_counter: 0,
            progress: None,
            expectation: BioExpectation::Match,
        }
    }
}

#[cfg(feature = "software_bio")]
impl BioState {
    fn add_sensor_template(&mut self) -> Vec<u8> {
        self.template_counter += 1;
        let id = self.template_counter.to_be_bytes().to_vec();
        self.sensor_templates.push(id.clone());
        id
    }

    fn remove_sensor_template(&mut self, template_id: &[u8]) {
        if let Some(pos) = self.sensor_templates.iter().position(|t| t == template_id) {
            self.sensor_templates.remove(pos);
        }
    }
}

pub struct SimRng(StdRng);

impl rand_core::TryRng for SimRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.0.try_next_u32()
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0.try_next_u64()
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        self.0.try_fill_bytes(dst)
    }
}

impl rand_core::TryCryptoRng for SimRng {}
impl Rng for SimRng {}

pub struct SimWrite;

impl core::fmt::Write for SimWrite {
    fn write_str(&mut self, _: &str) -> core::fmt::Result {
        Ok(())
    }
}

#[derive(Default)]
struct TxQueues {
    main: VecDeque<HidPacket>,
    vendor: VecDeque<HidPacket>,
}

/// Software environment wrapping OpenSK with shared flash storage and HID packet queues.
pub struct SoftwareEnv {
    rng: SimRng,
    user_presence: SimUserPresence,
    store: Rc<RefCell<Store<BufferStorage>>>,
    customization: RunnerCustomization,
    clock: SimClock,
    tx: Rc<RefCell<TxQueues>>,
    #[cfg(feature = "software_bio")]
    bio: Rc<RefCell<BioState>>,
}

impl Persist for SoftwareEnv {
    fn find(&self, key: usize) -> CtapResult<Option<Vec<u8>>> {
        Ok(self.store.borrow().find(key)?)
    }

    fn insert(&mut self, key: usize, value: &[u8]) -> CtapResult<()> {
        Ok(self.store.borrow_mut().insert(key, value)?)
    }

    fn remove(&mut self, key: usize) -> CtapResult<()> {
        Ok(self.store.borrow_mut().remove(key)?)
    }

    fn iter(&self) -> CtapResult<PersistIter<'_>> {
        let keys: CtapResult<Vec<usize>> = self
            .store
            .borrow()
            .iter()?
            .map(|h| match h {
                Ok(handle) => Ok(handle.get_key()),
                Err(e) => Err(e.into()),
            })
            .collect();
        Ok(Box::new(keys?.into_iter().map(Ok)))
    }
}

impl HidConnection for SoftwareEnv {
    fn send(&mut self, buf: &[u8; 64], endpoint: UsbEndpoint) -> CtapResult<()> {
        let mut queues = self.tx.borrow_mut();
        match endpoint {
            UsbEndpoint::MainHid => queues.main.push_back(*buf),
            UsbEndpoint::VendorHid => queues.vendor.push_back(*buf),
        }
        Ok(())
    }

    fn recv(&mut self, _buf: &mut [u8; 64], _timeout_ms: usize) -> CtapResult<RecvStatus> {
        Ok(RecvStatus::Timeout)
    }
}

#[cfg(feature = "software_bio")]
impl Fingerprint for SoftwareEnv {
    fn init(&mut self) -> CtapResult<()> {
        let enrollments: Vec<Vec<u8>> = helper::list_templates(self)?
            .into_iter()
            .map(|info| info.template_id)
            .collect();
        let mut bio = self.bio.borrow_mut();
        bio.sensor_templates.retain(|id| enrollments.contains(id));
        bio.progress = None;
        Ok(())
    }

    fn list_enrollments(&mut self) -> CtapResult<Vec<TemplateInfo>> {
        helper::list_templates(self)
    }

    fn set_friendly_name(&mut self, template_id: &[u8], friendly_name: String) -> CtapResult<()> {
        helper::set_friendly_name(self, template_id, friendly_name)
    }

    fn prepare_enrollment(&mut self) -> CtapResult<()> {
        self.bio.borrow_mut().progress = Some(0);
        Ok(())
    }

    fn capture_sample(
        &mut self,
        _timeout_ms: Option<usize>,
    ) -> CtapResult<(Ctap2EnrollFeedback, usize, Option<Vec<u8>>)> {
        let maybe_template_id = {
            let mut bio = self.bio.borrow_mut();
            let Some(progress) = bio.progress else {
                return Err(Ctap2StatusCode::CTAP2_ERR_VENDOR_INTERNAL_ERROR);
            };
            if progress == 0 {
                bio.progress = Some(1);
                None
            } else {
                bio.progress = None;
                Some(bio.add_sensor_template())
            }
        };

        let Some(template_id) = maybe_template_id else {
            return Ok((Ctap2EnrollFeedback::FpPoorQuality, 1, None));
        };

        if let Err(error) = helper::insert_template(self, template_id.clone()) {
            self.bio.borrow_mut().remove_sensor_template(&template_id);
            return Err(error);
        }
        Ok((Ctap2EnrollFeedback::FpGood, 0, Some(template_id)))
    }

    fn cancel_enrollment(&mut self) -> CtapResult<()> {
        self.bio.borrow_mut().progress = None;
        Ok(())
    }

    fn remove_enrollment(&mut self, template_id: &[u8]) -> CtapResult<()> {
        helper::remove_template(self, template_id)?;
        self.bio.borrow_mut().remove_sensor_template(template_id);
        Ok(())
    }

    fn check_fingerprint_init(&mut self) -> CtapResult<()> {
        Ok(())
    }

    fn check_fingerprint(&mut self, _timeout_ms: usize) -> Result<(), FingerprintCheckError> {
        let (expectation, last_template) = {
            let bio = self.bio.borrow();
            (bio.expectation, bio.sensor_templates.last().cloned())
        };
        let template_id = last_template.ok_or(FingerprintCheckError::NoMatch)?;
        match helper::is_template_enrolled(self, &template_id) {
            Ok(true) => match expectation {
                BioExpectation::Match => Ok(()),
                BioExpectation::NoMatch => Err(FingerprintCheckError::NoMatch),
                BioExpectation::Timeout => Err(FingerprintCheckError::Timeout),
            },
            Ok(false) => Err(FingerprintCheckError::NoMatch),
            Err(_) => Err(FingerprintCheckError::Other),
        }
    }

    fn check_fingerprint_complete(&mut self) -> CtapResult<()> {
        Ok(())
    }

    fn fingerprint_kind(&self) -> FingerprintKind {
        FingerprintKind::Touch
    }

    fn max_capture_samples_required_for_enroll(&self) -> usize {
        2
    }
}

impl key_store::Helper for SoftwareEnv {}

impl Env for SoftwareEnv {
    type Rng = SimRng;
    type UserPresence = SimUserPresence;
    type Persist = Self;
    type KeyStore = Self;
    type Clock = SimClock;
    type Write = SimWrite;
    type Customization = RunnerCustomization;
    type HidConnection = Self;
    type Crypto = SoftwareCrypto;
    #[cfg(feature = "software_bio")]
    type Fingerprint = Self;

    fn rng(&mut self) -> &mut Self::Rng {
        &mut self.rng
    }

    fn user_presence(&mut self) -> &mut Self::UserPresence {
        &mut self.user_presence
    }

    #[cfg(feature = "software_bio")]
    fn fingerprint(&mut self) -> &mut Self {
        self
    }

    fn persist(&mut self) -> &mut Self {
        self
    }

    fn key_store(&mut self) -> &mut Self {
        self
    }

    fn clock(&mut self) -> &mut Self::Clock {
        &mut self.clock
    }

    fn write(&mut self) -> Self::Write {
        SimWrite
    }

    fn customization(&self) -> &Self::Customization {
        &self.customization
    }

    fn hid_connection(&mut self) -> &mut Self {
        self
    }

    fn boots_after_soft_reset(&self) -> bool {
        false
    }

    fn firmware_version(&self) -> Option<u64> {
        Some(0)
    }
}

/// Software-mode transport driving `opensk::Ctap` directly via 64-byte HID packets.
pub struct SoftwareBackend {
    ctap: Ctap<SoftwareEnv>,
    store: Rc<RefCell<Store<BufferStorage>>>,
    customization: RunnerCustomization,
    clock: SimClock,
    tx: Rc<RefCell<TxQueues>>,
    up_state: Rc<RefCell<UpState>>,
    #[cfg(feature = "software_bio")]
    bio: Rc<RefCell<BioState>>,
    rng_seed: u64,
}

impl SoftwareBackend {
    pub fn new(customization: RunnerCustomization) -> Self {
        let store = Rc::new(RefCell::new(new_storage()));
        let clock = SimClock::default();
        let tx = Rc::new(RefCell::new(TxQueues::default()));
        let up_state = Rc::new(RefCell::new(UpState::default()));
        #[cfg(feature = "software_bio")]
        let bio = Rc::new(RefCell::new(BioState::default()));

        let env = SoftwareEnv {
            rng: SimRng(StdRng::seed_from_u64(0)),
            user_presence: SimUserPresence {
                clock: clock.clone(),
                state: up_state.clone(),
            },
            store: store.clone(),
            customization: customization.clone(),
            clock: clock.clone(),
            tx: tx.clone(),
            #[cfg(feature = "software_bio")]
            bio: bio.clone(),
        };
        let ctap = Ctap::new(env);
        Self {
            ctap,
            store,
            customization,
            clock,
            tx,
            up_state,
            #[cfg(feature = "software_bio")]
            bio,
            rng_seed: 1,
        }
    }

    pub fn customization(&self) -> &RunnerCustomization {
        &self.customization
    }
}

impl HidTransport for SoftwareBackend {
    fn is_software(&self) -> bool {
        true
    }

    fn has_endpoint(&self, _endpoint: Endpoint) -> bool {
        true
    }

    fn send_packet(
        &mut self,
        endpoint: Endpoint,
        packet: &HidPacket,
    ) -> Result<(), TransportError> {
        let transport = match endpoint {
            Endpoint::MainHid => Transport::MainHid,
            Endpoint::VendorHid => Transport::VendorHid,
        };
        let replies: Vec<HidPacket> = self.ctap.process_hid_packet(packet, transport).collect();
        let mut queues = self.tx.borrow_mut();
        let queue = match endpoint {
            Endpoint::MainHid => &mut queues.main,
            Endpoint::VendorHid => &mut queues.vendor,
        };
        for reply in replies {
            queue.push_back(reply);
        }
        Ok(())
    }

    fn recv_packet(
        &mut self,
        endpoint: Endpoint,
        _timeout_ms: usize,
    ) -> Result<Option<HidPacket>, TransportError> {
        let mut queues = self.tx.borrow_mut();
        let queue = match endpoint {
            Endpoint::MainHid => &mut queues.main,
            Endpoint::VendorHid => &mut queues.vendor,
        };
        Ok(queue.pop_front())
    }

    fn wait_ms(&mut self, ms: usize) {
        self.clock.advance(ms);
    }

    fn replug(&mut self) -> Result<(), TransportError> {
        self.tx.borrow_mut().main.clear();
        self.tx.borrow_mut().vendor.clear();
        self.up_state.borrow_mut().cancel_keepalive_sent = false;
        let seed = self.rng_seed;
        self.rng_seed += 1;

        let env = SoftwareEnv {
            rng: SimRng(StdRng::seed_from_u64(seed)),
            user_presence: SimUserPresence {
                clock: self.clock.clone(),
                state: self.up_state.clone(),
            },
            store: self.store.clone(),
            customization: self.customization.clone(),
            clock: self.clock.clone(),
            tx: self.tx.clone(),
            #[cfg(feature = "software_bio")]
            bio: self.bio.clone(),
        };
        self.ctap = Ctap::new(env);
        Ok(())
    }

    fn set_up_expectation(&mut self, expectation: UpExpectation, _prompt: Option<&str>) {
        let mut state = self.up_state.borrow_mut();
        state.expectation = expectation;
        state.cancel_keepalive_sent = false;
        state.unexpected_up = false;
    }

    fn take_unexpected_up(&mut self) -> bool {
        let mut state = self.up_state.borrow_mut();
        let was = state.unexpected_up;
        state.unexpected_up = false;
        was
    }

    fn set_bio_expectation(&mut self, _expectation: BioExpectation, _prompt: Option<&str>) {
        #[cfg(feature = "software_bio")]
        {
            self.bio.borrow_mut().expectation = _expectation;
        }
    }

    fn grant_u2f_up_if_needed(&mut self) -> bool {
        if !self.ctap.u2f_needs_user_presence() {
            return false;
        }
        match self.up_state.borrow().expectation {
            UpExpectation::Touch => {
                self.ctap.u2f_grant_user_presence();
                true
            }
            UpExpectation::ForbidTouch => {
                self.up_state.borrow_mut().unexpected_up = true;
                false
            }
            UpExpectation::Cancel { .. } | UpExpectation::Timeout => false,
        }
    }

    fn provision_attestation(
        &mut self,
        enterprise: bool,
        wrapped_private_key: &[u8],
        certificate: &[u8],
    ) -> Result<(), TransportError> {
        let id = if enterprise {
            AttestationId::Enterprise
        } else {
            AttestationId::Batch
        };
        let att = Attestation {
            wrapped_private_key: wrapped_private_key.to_vec(),
            certificate: certificate.to_vec(),
        };
        self.ctap
            .env()
            .persist()
            .set_attestation(id, Some(&att))
            .map_err(|e| TransportError::Io(format!("failed to provision attestation: {e:?}")))
    }
}
