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

use crate::ctap::types::{
    BioSensorInfo, CredentialProtectionPolicy, GetInfoResponse, SignatureAlgorithm,
};
use crate::hid::HidInitResponse;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnterpriseAttestationMode {
    VendorFacilitated,
    PlatformManaged,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CredProtectPolicyConfig {
    UserVerificationOptional,
    UserVerificationOptionalWithCredentialIdList,
    UserVerificationRequired,
}

impl From<CredProtectPolicyConfig> for CredentialProtectionPolicy {
    fn from(value: CredProtectPolicyConfig) -> Self {
        match value {
            CredProtectPolicyConfig::UserVerificationOptional => {
                CredentialProtectionPolicy::UserVerificationOptional
            }
            CredProtectPolicyConfig::UserVerificationOptionalWithCredentialIdList => {
                CredentialProtectionPolicy::UserVerificationOptionalWithCredentialIdList
            }
            CredProtectPolicyConfig::UserVerificationRequired => {
                CredentialProtectionPolicy::UserVerificationRequired
            }
        }
    }
}

/// Customization parameters matching OpenSK's `Customization` trait plus hardware test metadata.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RunnerCustomization {
    pub allows_pin_protocol_v1: bool,
    pub default_cred_protect: Option<CredProtectPolicyConfig>,
    pub default_min_pin_length: u8,
    pub default_min_pin_length_rp_ids: Vec<String>,
    pub enforce_always_uv: bool,
    pub enterprise_attestation_mode: Option<EnterpriseAttestationMode>,
    pub enterprise_rp_id_list: Vec<String>,
    pub max_msg_size: usize,
    pub max_pin_retries: u8,
    pub max_uv_attempts_for_internal_retries: u8,
    pub max_uv_retries: u8,
    pub preferred_platform_uv_attempts: usize,
    pub use_batch_attestation: bool,
    pub use_signature_counter: bool,
    pub max_cred_blob_length: usize,
    pub max_credential_count_in_list: Option<usize>,
    pub max_rp_ids_length: usize,
    pub max_supported_resident_keys: usize,
    pub max_template_friendly_name: usize,
    /// Whether a batch/U2F attestation key and certificate are provisioned on the device.
    pub has_u2f_attestation: bool,
    /// Whether this target is an OpenSK authenticator (enables OpenSK-specific assertions).
    pub is_opensk: bool,
}

impl Default for RunnerCustomization {
    fn default() -> Self {
        Self {
            allows_pin_protocol_v1: true,
            default_cred_protect: None,
            default_min_pin_length: 4,
            default_min_pin_length_rp_ids: Vec::new(),
            enforce_always_uv: false,
            enterprise_attestation_mode: None,
            enterprise_rp_id_list: Vec::new(),
            max_msg_size: 7609,
            max_pin_retries: 8,
            max_uv_attempts_for_internal_retries: 1,
            max_uv_retries: 8,
            preferred_platform_uv_attempts: 1,
            use_batch_attestation: false,
            use_signature_counter: true,
            max_cred_blob_length: 32,
            max_credential_count_in_list: None,
            max_rp_ids_length: 8,
            max_supported_resident_keys: 150,
            max_template_friendly_name: 64,
            has_u2f_attestation: false,
            is_opensk: true,
        }
    }
}

impl RunnerCustomization {
    pub fn from_toml_file(path: &Path) -> Result<Self, String> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read customization file {}: {e}", path.display()))?;
        toml::from_str(&content)
            .map_err(|e| format!("failed to parse customization file {}: {e}", path.display()))
    }
}

#[cfg(feature = "software")]
impl opensk::api::customization::Customization for RunnerCustomization {
    fn allows_pin_protocol_v1(&self) -> bool {
        self.allows_pin_protocol_v1
    }

    fn default_cred_protect(
        &self,
    ) -> Option<opensk::ctap::data_formats::CredentialProtectionPolicy> {
        self.default_cred_protect.map(|p| match p {
            CredProtectPolicyConfig::UserVerificationOptional => {
                opensk::ctap::data_formats::CredentialProtectionPolicy::UserVerificationOptional
            }
            CredProtectPolicyConfig::UserVerificationOptionalWithCredentialIdList => {
                opensk::ctap::data_formats::CredentialProtectionPolicy::UserVerificationOptionalWithCredentialIdList
            }
            CredProtectPolicyConfig::UserVerificationRequired => {
                opensk::ctap::data_formats::CredentialProtectionPolicy::UserVerificationRequired
            }
        })
    }

    fn default_min_pin_length(&self) -> u8 {
        self.default_min_pin_length
    }

    fn default_min_pin_length_rp_ids(&self) -> Vec<String> {
        self.default_min_pin_length_rp_ids.clone()
    }

    fn enforce_always_uv(&self) -> bool {
        self.enforce_always_uv
    }

    fn enterprise_attestation_mode(
        &self,
    ) -> Option<opensk::ctap::data_formats::EnterpriseAttestationMode> {
        self.enterprise_attestation_mode.map(|m| match m {
            EnterpriseAttestationMode::VendorFacilitated => {
                opensk::ctap::data_formats::EnterpriseAttestationMode::VendorFacilitated
            }
            EnterpriseAttestationMode::PlatformManaged => {
                opensk::ctap::data_formats::EnterpriseAttestationMode::PlatformManaged
            }
        })
    }

    fn enterprise_rp_id_list(&self) -> Vec<String> {
        self.enterprise_rp_id_list.clone()
    }

    fn is_enterprise_rp_id(&self, rp_id: &str) -> bool {
        self.enterprise_rp_id_list.iter().any(|id| id == rp_id)
    }

    fn max_msg_size(&self) -> usize {
        self.max_msg_size
    }

    fn max_pin_retries(&self) -> u8 {
        self.max_pin_retries
    }

    #[cfg(feature = "software_bio")]
    fn max_uv_attempts_for_internal_retries(&self) -> u8 {
        self.max_uv_attempts_for_internal_retries
    }

    #[cfg(feature = "software_bio")]
    fn max_uv_retries(&self) -> u8 {
        self.max_uv_retries
    }

    #[cfg(feature = "software_bio")]
    fn preferred_platform_uv_attempts(&self) -> usize {
        self.preferred_platform_uv_attempts
    }

    fn use_batch_attestation(&self) -> bool {
        self.use_batch_attestation
    }

    fn use_signature_counter(&self) -> bool {
        self.use_signature_counter
    }

    fn max_cred_blob_length(&self) -> usize {
        self.max_cred_blob_length
    }

    fn max_credential_count_in_list(&self) -> Option<usize> {
        self.max_credential_count_in_list
    }

    fn max_rp_ids_length(&self) -> usize {
        self.max_rp_ids_length
    }

    fn max_supported_resident_keys(&self) -> usize {
        self.max_supported_resident_keys
    }

    #[cfg(feature = "software_bio")]
    fn max_template_friendly_name(&self) -> usize {
        self.max_template_friendly_name
    }
}

/// Combined auto-probed capabilities and customization metadata for the device under test.
#[derive(Clone, Debug)]
pub struct DeviceProfile {
    pub init: HidInitResponse,
    pub info: GetInfoResponse,
    pub bio_sensor: Option<BioSensorInfo>,
    pub has_vendor_hid: bool,
    pub customization: RunnerCustomization,
    pub is_software: bool,
}

impl DeviceProfile {
    pub fn from_probe(
        init: HidInitResponse,
        info: GetInfoResponse,
        bio_sensor: Option<BioSensorInfo>,
        has_vendor_hid: bool,
        mut customization: RunnerCustomization,
        has_explicit_customization: bool,
        is_software: bool,
    ) -> Result<Self, String> {
        let probed_pin_v1 = info.supports_pin_protocol(1);
        let probed_ep = info.option("ep").is_some();

        if has_explicit_customization {
            if customization.allows_pin_protocol_v1 != probed_pin_v1 {
                return Err(format!(
                    "customization mismatch: allows_pin_protocol_v1={} but GetInfo reports pin_protocols={:?}",
                    customization.allows_pin_protocol_v1, info.pin_protocols
                ));
            }
            if customization.enterprise_attestation_mode.is_some() != probed_ep {
                return Err(format!(
                    "customization mismatch: enterprise_attestation_mode={:?} but GetInfo ep option={:?}",
                    customization.enterprise_attestation_mode,
                    info.option("ep")
                ));
            }
        } else {
            customization.allows_pin_protocol_v1 = probed_pin_v1;
            if let Some(max_msg) = info.max_msg_size {
                customization.max_msg_size = max_msg as usize;
            }
            if let Some(max_blob) = info.max_cred_blob_length {
                customization.max_cred_blob_length = max_blob as usize;
            }
            if let Some(max_rp) = info.max_rp_ids_for_set_min_pin_length {
                customization.max_rp_ids_length = max_rp as usize;
            }
            customization.max_credential_count_in_list =
                info.max_credential_count_in_list.map(|n| n as usize);
            if let Some(attempts) = info.preferred_platform_uv_attempts {
                customization.preferred_platform_uv_attempts = attempts as usize;
            }
            if let Some(sensor) = &bio_sensor
                && let Some(max_name) = sensor.max_template_friendly_name
            {
                customization.max_template_friendly_name = max_name as usize;
            }
        }

        Ok(Self {
            init,
            info,
            bio_sensor,
            has_vendor_hid,
            customization,
            is_software,
        })
    }

    pub fn supports_ctap1(&self) -> bool {
        self.init.supports_msg() || self.info.versions.iter().any(|v| v == "U2F_V2")
    }

    pub fn supports_config(&self) -> bool {
        self.info.option("authnrCfg") == Some(true)
    }

    pub fn supports_bio_enroll(&self) -> bool {
        self.info.option("bioEnroll").is_some()
    }

    pub fn supports_cred_mgmt(&self) -> bool {
        self.info.option("credMgmt") == Some(true)
    }

    pub fn supports_large_blobs(&self) -> bool {
        self.info.option("largeBlobs") == Some(true)
    }

    pub fn supports_wink(&self) -> bool {
        self.init.supports_wink()
    }

    pub fn supports_pin_protocol(&self, protocol: u64) -> bool {
        self.info.supports_pin_protocol(protocol)
    }

    pub fn supports_algorithm(&self, alg: SignatureAlgorithm) -> bool {
        self.info
            .algorithms
            .as_ref()
            .is_some_and(|algs| algs.iter().any(|p| p.alg == alg as i64))
    }

    pub fn max_serialized_large_blob_array(&self) -> usize {
        self.info.max_serialized_large_blob_array.unwrap_or(1024) as usize
    }

    pub fn max_cred_blob_length(&self) -> usize {
        self.info
            .max_cred_blob_length
            .map(|n| n as usize)
            .unwrap_or(self.customization.max_cred_blob_length)
    }
}
