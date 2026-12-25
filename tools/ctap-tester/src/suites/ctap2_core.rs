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

use crate::ctap::crypto::{
    authenticate_token, ecdh_encapsulate, sha256, verify_es256, verify_es256_with_private_key,
    verify_es384,
};
use crate::ctap::status::Ctap2StatusCode;
use crate::ctap::types::{
    AUTH_FLAG_AT, AUTH_FLAG_ED, AUTH_FLAG_UP, AUTH_FLAG_UV, CTAP2_CMD_GET_INFO,
    CTAP2_CMD_GET_NEXT_ASSERTION, CTAP2_CMD_RESET, ConfigRequest, ConfigSubCommand,
    CredentialProtectionPolicy, GetAssertionExtensions, GetAssertionOptions, GetAssertionRequest,
    GetInfoResponse, HmacSecretInput, MakeCredentialOptions, MakeCredentialRequest,
    MakeCredentialResponse, PERM_ACFG, PERM_GA, PERM_MC, ParsedAuthData, PinProtocolVersion,
    PublicKeyCredentialDescriptor, PublicKeyCredentialParameter, PublicKeyCredentialUserEntity,
    SignatureAlgorithm, cbor_decode,
};
use crate::ctap::{ClientError, CtapClient};
use crate::customization::{DeviceProfile, EnterpriseAttestationMode};
use crate::hid::Endpoint;
use crate::runner::{Phase, Requirements, TestContext, TestError, TestResult, TestSpec};
use crate::{check, check_eq, check_ne};
use sk_cbor::{Value, cbor_array_vec, cbor_map};

const CBOR_CREDENTIAL_ID_SIZE: usize = 241;

pub fn tests() -> Vec<TestSpec> {
    vec![
        TestSpec {
            id: "ctap2_core::test_get_info",
            suite: "ctap2_core",
            phase: Phase::Stateless,
            requires: Requirements::default(),
            software_customization: None,
            run: test_get_info,
        },
        TestSpec {
            id: "ctap2_core::test_get_info_no_pin_protocol_v1",
            suite: "ctap2_core",
            phase: Phase::Stateless,
            requires: Requirements {
                pin_protocol_v2: true,
                profile_check: Some(skip_if_pin_v1_supported),
                ..Default::default()
            },
            software_customization: Some(|c| c.allows_pin_protocol_v1 = false),
            run: test_get_info_no_pin_protocol_v1,
        },
        TestSpec {
            id: "ctap2_core::test_get_info_command",
            suite: "ctap2_core",
            phase: Phase::Stateless,
            requires: Requirements::default(),
            software_customization: None,
            run: test_get_info_command,
        },
        TestSpec {
            id: "ctap2_core::test_vendor_hid",
            suite: "ctap2_core",
            phase: Phase::Stateless,
            requires: Requirements {
                vendor_hid: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_vendor_hid,
        },
        TestSpec {
            id: "ctap2_core::test_vendor_hid_does_not_support_fido_command",
            suite: "ctap2_core",
            phase: Phase::Stateless,
            requires: Requirements {
                vendor_hid: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_vendor_hid_does_not_support_fido_command,
        },
        TestSpec {
            id: "ctap2_core::test_process_make_credential_unsupported_algorithm",
            suite: "ctap2_core",
            phase: Phase::Stateless,
            requires: Requirements::default(),
            software_customization: None,
            run: test_process_make_credential_unsupported_algorithm,
        },
        TestSpec {
            id: "ctap2_core::test_process_unknown_command",
            suite: "ctap2_core",
            phase: Phase::Stateless,
            requires: Requirements::default(),
            software_customization: None,
            run: test_process_unknown_command,
        },
        TestSpec {
            id: "ctap2_core::test_check_user_presence",
            suite: "ctap2_core",
            phase: Phase::Stateless,
            requires: Requirements {
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_check_user_presence,
        },
        TestSpec {
            id: "ctap2_core::test_check_user_presence_timeout",
            suite: "ctap2_core",
            phase: Phase::Stateless,
            requires: Requirements {
                no_touch: true,
                slow: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_check_user_presence_timeout,
        },
        TestSpec {
            id: "ctap2_core::es384_registration_and_assertion",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                es384: true,
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: es384_registration_and_assertion,
        },
        TestSpec {
            id: "ctap2_core::es384_batch_attestation_uses_attestation_key_algorithm",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                es384: true,
                touch: true,
                profile_check: Some(|p| {
                    (!p.customization.use_batch_attestation)
                        .then_some("device does not use batch attestation")
                }),
                ..Default::default()
            },
            software_customization: Some(|c| c.use_batch_attestation = true),
            run: es384_batch_attestation_uses_attestation_key_algorithm,
        },
        TestSpec {
            id: "ctap2_core::test_resident_process_make_credential",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_resident_process_make_credential,
        },
        TestSpec {
            id: "ctap2_core::test_non_resident_process_make_credential",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_non_resident_process_make_credential,
        },
        TestSpec {
            id: "ctap2_core::test_process_make_credential_credential_excluded",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_make_credential_credential_excluded,
        },
        TestSpec {
            id: "ctap2_core::test_process_make_credential_credential_excluded_timeout",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                no_touch: true,
                slow: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_make_credential_credential_excluded_timeout,
        },
        TestSpec {
            id: "ctap2_core::test_process_make_credential_credential_excluded_cancelled",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                no_touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_make_credential_credential_excluded_cancelled,
        },
        TestSpec {
            id: "ctap2_core::test_process_make_credential_credential_with_cred_protect",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_make_credential_credential_with_cred_protect,
        },
        TestSpec {
            id: "ctap2_core::test_non_resident_process_make_credential_credential_with_cred_protect",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_non_resident_process_make_credential_credential_with_cred_protect,
        },
        TestSpec {
            id: "ctap2_core::test_process_make_credential_hmac_secret",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_make_credential_hmac_secret,
        },
        TestSpec {
            id: "ctap2_core::test_process_make_credential_hmac_secret_resident_key",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_make_credential_hmac_secret_resident_key,
        },
        TestSpec {
            id: "ctap2_core::test_process_make_credential_min_pin_length",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_make_credential_min_pin_length,
        },
        TestSpec {
            id: "ctap2_core::test_process_make_credential_cred_blob_ok",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_make_credential_cred_blob_ok,
        },
        TestSpec {
            id: "ctap2_core::test_process_make_credential_cred_blob_too_big",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_make_credential_cred_blob_too_big,
        },
        TestSpec {
            id: "ctap2_core::test_process_make_credential_large_blob_key",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                profile_check: Some(skip_if_no_large_blobs),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_make_credential_large_blob_key,
        },
        TestSpec {
            id: "ctap2_core::test_process_make_credential_with_enterprise_attestation_invalid",
            suite: "ctap2_core",
            phase: Phase::Destructive,
            requires: Requirements {
                config_command: true,
                touch: true,
                replug: true,
                mutates_state: true,
                profile_check: Some(|p| {
                    if p.customization.enterprise_attestation_mode
                        != Some(EnterpriseAttestationMode::PlatformManaged)
                    {
                        return Some(
                            "device not configured for PlatformManaged enterprise attestation",
                        );
                    }
                    None
                }),
                ..Default::default()
            },
            software_customization: Some(|c| {
                c.enterprise_attestation_mode = Some(EnterpriseAttestationMode::PlatformManaged);
            }),
            run: test_process_make_credential_with_enterprise_attestation_invalid,
        },
        TestSpec {
            id: "ctap2_core::test_process_make_credential_with_enterprise_attestation_vendor_facilitated",
            suite: "ctap2_core",
            phase: Phase::Destructive,
            requires: Requirements {
                config_command: true,
                touch: true,
                replug: true,
                mutates_state: true,
                profile_check: Some(|p| {
                    if p.customization.enterprise_attestation_mode
                        != Some(EnterpriseAttestationMode::VendorFacilitated)
                    {
                        return Some(
                            "device not configured for VendorFacilitated enterprise attestation",
                        );
                    }
                    if p.customization.enterprise_rp_id_list.is_empty() {
                        return Some("enterprise_rp_id_list is empty");
                    }
                    None
                }),
                ..Default::default()
            },
            software_customization: Some(|c| {
                c.enterprise_attestation_mode = Some(EnterpriseAttestationMode::VendorFacilitated);
                c.enterprise_rp_id_list = vec!["example.com".to_string()];
            }),
            run: test_process_make_credential_with_enterprise_attestation_vendor_facilitated,
        },
        TestSpec {
            id: "ctap2_core::test_process_make_credential_with_enterprise_attestation_platform_managed",
            suite: "ctap2_core",
            phase: Phase::Destructive,
            requires: Requirements {
                config_command: true,
                touch: true,
                replug: true,
                mutates_state: true,
                profile_check: Some(|p| {
                    if p.customization.enterprise_attestation_mode
                        != Some(EnterpriseAttestationMode::PlatformManaged)
                    {
                        return Some(
                            "device not configured for PlatformManaged enterprise attestation",
                        );
                    }
                    if p.customization.enterprise_rp_id_list.is_empty() {
                        return Some("enterprise_rp_id_list is empty");
                    }
                    None
                }),
                ..Default::default()
            },
            software_customization: Some(|c| {
                c.enterprise_attestation_mode = Some(EnterpriseAttestationMode::PlatformManaged);
                c.enterprise_rp_id_list = vec!["example.com".to_string()];
            }),
            run: test_process_make_credential_with_enterprise_attestation_platform_managed,
        },
        TestSpec {
            id: "ctap2_core::test_process_make_credential_cancelled",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                no_touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_make_credential_cancelled,
        },
        TestSpec {
            id: "ctap2_core::test_resident_process_get_assertion",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_resident_process_get_assertion,
        },
        TestSpec {
            id: "ctap2_core::test_process_get_assertion_cancelled",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                no_touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_get_assertion_cancelled,
        },
        TestSpec {
            id: "ctap2_core::test_process_make_credential_with_token_without_uv_method",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                profile_check: Some(|p| {
                    if p.info.option("clientPin") == Some(true) {
                        return Some("PIN is already set");
                    }
                    if p.info.option("uv") == Some(true) {
                        return Some("built-in UV is already enrolled");
                    }
                    None
                }),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_make_credential_with_token_without_uv_method,
        },
        TestSpec {
            id: "ctap2_core::test_process_get_assertion_no_uv_from_fingerprint",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                no_bio: true,
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_get_assertion_no_uv_from_fingerprint,
        },
        TestSpec {
            id: "ctap2_core::test_unknown_credential_descriptor_type_ignored",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_unknown_credential_descriptor_type_ignored,
        },
        TestSpec {
            id: "ctap2_core::test_process_get_assertion_hmac_secret_v1",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                pin_protocol_v1: true,
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_get_assertion_hmac_secret_v1,
        },
        TestSpec {
            id: "ctap2_core::test_process_get_assertion_hmac_secret_v2",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                pin_protocol_v2: true,
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_get_assertion_hmac_secret_v2,
        },
        TestSpec {
            id: "ctap2_core::test_process_resident_get_assertion_hmac_secret_v1",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                pin_protocol_v1: true,
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_resident_get_assertion_hmac_secret_v1,
        },
        TestSpec {
            id: "ctap2_core::test_process_resident_get_assertion_hmac_secret_v2",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                pin_protocol_v2: true,
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_resident_get_assertion_hmac_secret_v2,
        },
        TestSpec {
            id: "ctap2_core::test_process_hmac_secret_bad_salt_auth_v1",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                pin_protocol_v1: true,
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_hmac_secret_bad_salt_auth_v1,
        },
        TestSpec {
            id: "ctap2_core::test_process_hmac_secret_bad_salt_auth_v2",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                pin_protocol_v2: true,
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_hmac_secret_bad_salt_auth_v2,
        },
        TestSpec {
            id: "ctap2_core::test_process_hmac_secret_wrong_length_v1",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                pin_protocol_v1: true,
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_hmac_secret_wrong_length_v1,
        },
        TestSpec {
            id: "ctap2_core::test_process_hmac_secret_wrong_length_v2",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                pin_protocol_v2: true,
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_hmac_secret_wrong_length_v2,
        },
        TestSpec {
            id: "ctap2_core::test_process_hmac_secret_v1_not_allowed",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                pin_protocol_v2: true,
                touch: true,
                profile_check: Some(skip_if_pin_v1_supported),
                ..Default::default()
            },
            software_customization: Some(|c| c.allows_pin_protocol_v1 = false),
            run: test_process_hmac_secret_v1_not_allowed,
        },
        TestSpec {
            id: "ctap2_core::test_resident_process_get_assertion_with_cred_protect",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_resident_process_get_assertion_with_cred_protect,
        },
        TestSpec {
            id: "ctap2_core::test_non_resident_process_get_assertion_with_cred_protect",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_non_resident_process_get_assertion_with_cred_protect,
        },
        TestSpec {
            id: "ctap2_core::test_process_get_assertion_with_cred_blob",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_get_assertion_with_cred_blob,
        },
        TestSpec {
            id: "ctap2_core::test_non_resident_process_get_assertion_with_cred_blob",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_non_resident_process_get_assertion_with_cred_blob,
        },
        TestSpec {
            id: "ctap2_core::test_process_get_assertion_with_large_blob_key",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                profile_check: Some(skip_if_no_large_blobs),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_get_assertion_with_large_blob_key,
        },
        TestSpec {
            id: "ctap2_core::test_process_get_next_assertion_three_credentials_no_uv",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_get_next_assertion_three_credentials_no_uv,
        },
        TestSpec {
            id: "ctap2_core::test_process_get_next_assertion_not_allowed",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_get_next_assertion_not_allowed,
        },
        TestSpec {
            id: "ctap2_core::test_signature_counter",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_signature_counter,
        },
        TestSpec {
            id: "ctap2_core::test_permission_timeout",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                slow: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_permission_timeout,
        },
        TestSpec {
            id: "ctap2_core::test_channel_interleaving",
            suite: "ctap2_core",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_channel_interleaving,
        },
        TestSpec {
            id: "ctap2_core::test_process_make_credential_with_pin_and_uv_v1",
            suite: "ctap2_core",
            phase: Phase::SharedPin,
            requires: Requirements {
                pin_protocol_v1: true,
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_make_credential_with_pin_and_uv_v1,
        },
        TestSpec {
            id: "ctap2_core::test_process_make_credential_with_pin_and_uv_v2",
            suite: "ctap2_core",
            phase: Phase::SharedPin,
            requires: Requirements {
                pin_protocol_v2: true,
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_make_credential_with_pin_and_uv_v2,
        },
        TestSpec {
            id: "ctap2_core::test_non_resident_process_make_credential_with_pin",
            suite: "ctap2_core",
            phase: Phase::SharedPin,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                profile_check: Some(|p| {
                    (p.info.option("alwaysUv") == Some(true) || p.customization.enforce_always_uv)
                        .then_some("alwaysUv is enabled")
                }),
                ..Default::default()
            },
            software_customization: None,
            run: test_non_resident_process_make_credential_with_pin,
        },
        TestSpec {
            id: "ctap2_core::test_resident_process_make_credential_with_pin",
            suite: "ctap2_core",
            phase: Phase::SharedPin,
            requires: Requirements {
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_resident_process_make_credential_with_pin,
        },
        TestSpec {
            id: "ctap2_core::test_process_make_credential_with_pin_always_uv",
            suite: "ctap2_core",
            phase: Phase::SharedPin,
            requires: Requirements {
                config_command: true,
                mutates_state: true,
                profile_check: Some(|p| {
                    p.customization
                        .enforce_always_uv
                        .then_some("enforce_always_uv is enabled")
                }),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_make_credential_with_pin_always_uv,
        },
        TestSpec {
            id: "ctap2_core::test_process_get_next_assertion_two_credentials_with_uv_v1",
            suite: "ctap2_core",
            phase: Phase::SharedPin,
            requires: Requirements {
                pin_protocol_v1: true,
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_get_next_assertion_two_credentials_with_uv_v1,
        },
        TestSpec {
            id: "ctap2_core::test_process_get_next_assertion_two_credentials_with_uv_v2",
            suite: "ctap2_core",
            phase: Phase::SharedPin,
            requires: Requirements {
                pin_protocol_v2: true,
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_get_next_assertion_two_credentials_with_uv_v2,
        },
        TestSpec {
            id: "ctap2_core::test_token_expiration_clears_authenticated_get_assertion",
            suite: "ctap2_core",
            phase: Phase::SharedPin,
            requires: Requirements {
                touch: true,
                slow: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_token_expiration_clears_authenticated_get_assertion,
        },
        TestSpec {
            id: "ctap2_core::test_token_expiration_preserves_unauthenticated_get_assertion",
            suite: "ctap2_core",
            phase: Phase::SharedPin,
            requires: Requirements {
                touch: true,
                slow: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_token_expiration_preserves_unauthenticated_get_assertion,
        },
        TestSpec {
            id: "ctap2_core::test_process_reset",
            suite: "ctap2_core",
            phase: Phase::Destructive,
            requires: Requirements {
                replug: true,
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_reset,
        },
        TestSpec {
            id: "ctap2_core::test_hard_reset",
            suite: "ctap2_core",
            phase: Phase::Destructive,
            requires: Requirements {
                replug: true,
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_hard_reset,
        },
        TestSpec {
            id: "ctap2_core::test_process_reset_cancelled",
            suite: "ctap2_core",
            phase: Phase::Destructive,
            requires: Requirements {
                replug: true,
                no_touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_reset_cancelled,
        },
        TestSpec {
            id: "ctap2_core::test_process_reset_not_first",
            suite: "ctap2_core",
            phase: Phase::Destructive,
            requires: Requirements {
                replug: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_reset_not_first,
        },
        TestSpec {
            id: "ctap2_core::test_reset_timeout",
            suite: "ctap2_core",
            phase: Phase::Destructive,
            requires: Requirements {
                replug: true,
                slow: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_reset_timeout,
        },
        TestSpec {
            id: "ctap2_core::malformed_command_clears_pending_reset",
            suite: "ctap2_core",
            phase: Phase::Destructive,
            requires: Requirements {
                replug: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: malformed_command_clears_pending_reset,
        },
        TestSpec {
            id: "ctap2_core::reset_survives_failed_make_credential",
            suite: "ctap2_core",
            phase: Phase::Destructive,
            requires: Requirements {
                replug: true,
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: reset_survives_failed_make_credential,
        },
        TestSpec {
            id: "ctap2_core::reset_survives_user_presence_cancellation",
            suite: "ctap2_core",
            phase: Phase::Destructive,
            requires: Requirements {
                replug: true,
                touch: true,
                no_touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: reset_survives_user_presence_cancellation,
        },
    ]
}

fn skip_if_pin_v1_supported(profile: &DeviceProfile) -> Option<&'static str> {
    profile
        .supports_pin_protocol(1)
        .then_some("device supports PIN protocol v1")
}

fn skip_if_no_large_blobs(profile: &DeviceProfile) -> Option<&'static str> {
    (!profile.supports_large_blobs()).then_some("device does not support largeBlobs")
}

fn expect_ctap2_error<T: std::fmt::Debug>(
    result: Result<T, ClientError>,
    expected: Ctap2StatusCode,
) -> TestResult {
    match result {
        Err(ClientError::Ctap2(actual)) => {
            check_eq!(actual, expected);
            Ok(())
        }
        Err(other) => Err(TestError(format!(
            "expected CTAP2 error {expected}, got {other}"
        ))),
        Ok(val) => Err(TestError(format!(
            "expected CTAP2 error {expected}, got Ok({val:?})"
        ))),
    }
}

fn extension_entry(auth: &ParsedAuthData, key: &str) -> TestResult<Option<Value>> {
    let Some(ext) = auth.extensions.clone() else {
        return Ok(None);
    };
    let entries = ext
        .extract_map()
        .ok_or("authData extensions is not a CBOR map")?;
    for (k, v) in entries {
        if k.extract_text_string().as_deref() == Some(key) {
            return Ok(Some(v));
        }
    }
    Ok(None)
}

fn credential_id_from_response(resp: &MakeCredentialResponse) -> TestResult<Vec<u8>> {
    let auth = resp.parse_auth_data()?;
    Ok(auth
        .attested_credential_data
        .ok_or("MakeCredential authData missing attestedCredentialData")?
        .credential_id)
}

fn send_config(
    ctx: &mut TestContext,
    sub_command: ConfigSubCommand,
    sub_command_params: Option<Value>,
) -> TestResult {
    let info = ctx.client().get_info()?;
    let (pin_uv_auth_protocol, pin_uv_auth_param) = if info.option("clientPin") == Some(true) {
        let proto = ctx.preferred_pin_protocol();
        let token = ctx.get_pin_uv_auth_token(proto, PERM_ACFG, None)?;
        let auth =
            CtapClient::config_auth_param(&token, proto, sub_command, sub_command_params.as_ref())?;
        (Some(proto), Some(auth))
    } else {
        (None, None)
    };
    ctx.client().authenticator_config(ConfigRequest {
        sub_command,
        sub_command_params,
        pin_uv_auth_protocol,
        pin_uv_auth_param,
    })?;
    Ok(())
}

fn make_rk_with_pin(
    ctx: &mut TestContext,
    protocol: PinProtocolVersion,
    rp_id: &str,
    user: PublicKeyCredentialUserEntity,
) -> TestResult<MakeCredentialResponse> {
    let token = ctx.get_pin_uv_auth_token(protocol, PERM_MC, Some(rp_id))?;
    let mut req = MakeCredentialRequest::minimal(rp_id, user.id.clone());
    req.user = user;
    req.pin_uv_auth_param = Some(authenticate_token(&token, &req.client_data_hash, protocol));
    req.pin_uv_auth_protocol = Some(protocol);
    Ok(ctx.with_touch(None, |c| c.make_credential(req))?)
}

fn make_rk_auto_auth(
    ctx: &mut TestContext,
    rp_id: &str,
    user_id: Vec<u8>,
) -> TestResult<MakeCredentialResponse> {
    let info = ctx.client().get_info()?;
    if info.option("clientPin") == Some(true) {
        let proto = ctx.preferred_pin_protocol();
        make_rk_with_pin(
            ctx,
            proto,
            rp_id,
            PublicKeyCredentialUserEntity::new(user_id),
        )
    } else {
        let req = MakeCredentialRequest::minimal(rp_id, user_id);
        Ok(ctx.with_touch(None, |c| c.make_credential(req))?)
    }
}

fn get_info_on_vendor_hid(ctx: &mut TestContext) -> TestResult<GetInfoResponse> {
    let vendor_cid = ctx
        .client()
        .vendor_cid()
        .ok_or("VendorHid channel not initialized")?;
    let raw = ctx.client().send_cbor_on_channel(
        Endpoint::VendorHid,
        vendor_cid,
        vec![CTAP2_CMD_GET_INFO],
    )?;
    let cbor_bytes = raw.require_ok()?;
    let val = cbor_decode(cbor_bytes)?;
    Ok(GetInfoResponse::from_cbor(val)?)
}

fn test_get_info(ctx: &mut TestContext) -> TestResult {
    let profile = ctx.profile().clone();
    let info = ctx.client().get_info()?;

    check!(info.versions.iter().any(|v| v == "FIDO_2_0"));
    check!(info.versions.iter().any(|v| v == "FIDO_2_1"));
    if profile.supports_ctap1() && info.option("alwaysUv") != Some(true) {
        check!(info.versions.iter().any(|v| v == "U2F_V2"));
    }

    let extensions = info
        .extensions
        .as_ref()
        .ok_or("GetInfo missing extensions")?;
    if profile.customization.is_opensk {
        for ext in [
            "hmac-secret",
            "credProtect",
            "minPinLength",
            "credBlob",
            "largeBlobKey",
        ] {
            check!(
                extensions.iter().any(|e| e == ext),
                "missing extension {ext}"
            );
        }
    }

    check_eq!(info.aaguid.len(), 16);
    check_eq!(info.aaguid, profile.info.aaguid);

    check_eq!(info.option("rk"), Some(true));
    check_eq!(info.option("up"), Some(true));
    check_eq!(info.option("pinUvAuthToken"), Some(true));
    check_eq!(info.option("credMgmt"), Some(true));
    check_eq!(info.option("largeBlobs"), Some(true));
    check!(info.option("clientPin").is_some());
    check!(info.option("alwaysUv").is_some());
    if profile.supports_config() {
        check_eq!(info.option("authnrCfg"), Some(true));
        check_eq!(info.option("setMinPINLength"), Some(true));
    }
    if profile.supports_bio_enroll() {
        check!(info.option("bioEnroll").is_some());
        check!(info.option("uv").is_some());
        if profile.customization.is_opensk {
            if profile.supports_config() {
                check_eq!(info.option("uvAcfg"), Some(true));
            }
            check_eq!(
                info.preferred_platform_uv_attempts,
                Some(profile.customization.preferred_platform_uv_attempts as u64)
            );
            check_eq!(info.uv_modality, Some(0x02));
            check!(info.uv_count_since_last_pin_entry.is_some());
        }
    } else if profile.customization.is_opensk {
        check_eq!(info.option("bioEnroll"), None);
        check_eq!(info.option("uv"), None);
        check_eq!(info.preferred_platform_uv_attempts, None);
        check_eq!(info.uv_modality, None);
        check_eq!(info.uv_count_since_last_pin_entry, None);
    }
    if profile.customization.is_opensk {
        check_eq!(
            info.option("ep").is_some(),
            profile.customization.enterprise_attestation_mode.is_some()
        );
        check_eq!(
            info.option("makeCredUvNotRqd"),
            Some(info.option("alwaysUv") != Some(true))
        );
        check_eq!(
            info.max_msg_size,
            Some(profile.customization.max_msg_size as u64)
        );
        let expected_protocols = if profile.customization.allows_pin_protocol_v1 {
            vec![PinProtocolVersion::V2 as u64, PinProtocolVersion::V1 as u64]
        } else {
            vec![PinProtocolVersion::V2 as u64]
        };
        check_eq!(info.pin_protocols, Some(expected_protocols));
    } else {
        check!(info.max_msg_size.is_some());
        check!(info.pin_protocols.as_ref().is_some_and(|p| !p.is_empty()));
    }

    let transports = info
        .transports
        .as_ref()
        .ok_or("GetInfo missing transports")?;
    check!(transports.iter().any(|t| t == "usb"));

    let algorithms = info
        .algorithms
        .as_ref()
        .ok_or("GetInfo missing algorithms")?;
    check!(
        algorithms
            .iter()
            .any(|a| { a.cred_type == "public-key" && a.alg == SignatureAlgorithm::Es256 as i64 })
    );
    if profile.supports_algorithm(SignatureAlgorithm::Es384) {
        check!(
            algorithms
                .iter()
                .any(|a| a.alg == SignatureAlgorithm::Es384 as i64)
        );
    }
    if profile.supports_algorithm(SignatureAlgorithm::Eddsa) {
        check!(
            algorithms
                .iter()
                .any(|a| a.alg == SignatureAlgorithm::Eddsa as i64)
        );
    }

    let max_blob_array = info
        .max_serialized_large_blob_array
        .ok_or("GetInfo missing max_serialized_large_blob_array")?;
    check!(max_blob_array >= 1024);

    let min_pin = info
        .min_pin_length
        .ok_or("GetInfo missing min_pin_length")?;
    if !ctx.is_shared_session() {
        check_eq!(min_pin, profile.customization.default_min_pin_length as u64);
        check_eq!(info.force_pin_change, Some(false));
    } else {
        check!(min_pin >= profile.customization.default_min_pin_length as u64);
    }

    check_eq!(
        info.max_cred_blob_length,
        Some(profile.customization.max_cred_blob_length as u64)
    );
    check_eq!(
        info.max_rp_ids_for_set_min_pin_length,
        Some(profile.customization.max_rp_ids_length as u64)
    );

    let remaining = info
        .remaining_discoverable_credentials
        .ok_or("GetInfo missing remaining_discoverable_credentials")?;
    if !ctx.is_shared_session() {
        check!(remaining > 0);
        check!(remaining <= profile.customization.max_supported_resident_keys as u64);
    }
    Ok(())
}

fn test_get_info_no_pin_protocol_v1(ctx: &mut TestContext) -> TestResult {
    let info = ctx.client().get_info()?;
    check_eq!(
        info.pin_protocols,
        Some(vec![PinProtocolVersion::V2 as u64])
    );
    Ok(())
}

fn test_get_info_command(ctx: &mut TestContext) -> TestResult {
    let main_info = ctx.client().get_info()?;
    check!(!main_info.versions.is_empty());
    if ctx.profile().has_vendor_hid {
        let vendor_info = get_info_on_vendor_hid(ctx)?;
        check_eq!(vendor_info.aaguid, main_info.aaguid);
        check_eq!(vendor_info.versions, main_info.versions);
    }
    Ok(())
}

fn test_vendor_hid(ctx: &mut TestContext) -> TestResult {
    let vendor_info = get_info_on_vendor_hid(ctx)?;
    check!(!vendor_info.versions.is_empty());
    Ok(())
}

fn test_vendor_hid_does_not_support_fido_command(ctx: &mut TestContext) -> TestResult {
    let vendor_cid = ctx
        .client()
        .vendor_cid()
        .ok_or("VendorHid channel not initialized")?;
    let raw = ctx.client().send_cbor_on_channel(
        Endpoint::VendorHid,
        vendor_cid,
        vec![CTAP2_CMD_GET_NEXT_ASSERTION],
    )?;
    check_eq!(
        raw.status(),
        Some(Ctap2StatusCode::CTAP1_ERR_INVALID_COMMAND)
    );
    Ok(())
}

fn es384_registration_and_assertion(ctx: &mut TestContext) -> TestResult {
    for (resident, rp_id) in [
        (false, "es384-non-rk.example.com"),
        (true, "es384-rk.example.com"),
    ] {
        let registration_hash = sha256(b"registration client data").to_vec();
        let mut make = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
        make.client_data_hash = registration_hash.clone();
        make.pub_key_cred_params = vec![PublicKeyCredentialParameter::public_key(
            SignatureAlgorithm::Es384,
        )];
        make.options.rk = Some(resident);

        let reg = ctx.with_touch(None, |c| c.make_credential(make))?;
        let reg_auth = reg.parse_auth_data()?;
        let cred_data = reg_auth
            .attested_credential_data
            .ok_or("ES384 MakeCredential missing attestedCredentialData")?;
        let cose = &cred_data.credential_public_key;
        check_eq!(cose.kty, 2);
        check_eq!(cose.alg, SignatureAlgorithm::Es384 as i64);
        check_eq!(cose.crv, Some(2));
        let x = cose.x.as_deref().ok_or("ES384 COSE key missing x")?;
        let y = cose.y.as_deref().ok_or("ES384 COSE key missing y")?;
        check_eq!((x.len(), y.len()), (48, 48));

        if reg.att_stmt.x5c.is_none() {
            check_eq!(reg.att_stmt.alg, SignatureAlgorithm::Es384 as i64);
            let mut att_msg = reg.auth_data.clone();
            att_msg.extend_from_slice(&registration_hash);
            verify_es384(x, y, &att_msg, &reg.att_stmt.sig)?;
        }

        let assertion_hash = sha256(b"assertion client data").to_vec();
        let mut get = GetAssertionRequest::minimal(rp_id);
        get.client_data_hash = assertion_hash.clone();
        if !resident {
            if ctx.is_software() {
                check_eq!(cred_data.credential_id.len(), CBOR_CREDENTIAL_ID_SIZE);
            }
            get.allow_list = Some(vec![PublicKeyCredentialDescriptor::public_key(
                cred_data.credential_id,
            )]);
        }
        let assertion = ctx.with_touch(None, |c| c.get_assertion(get))?;
        let assertion_auth = assertion.parse_auth_data()?;
        check_eq!(assertion_auth.rp_id_hash, sha256(rp_id.as_bytes()));
        let mut ga_msg = assertion.auth_data.clone();
        ga_msg.extend_from_slice(&assertion_hash);
        verify_es384(x, y, &ga_msg, &assertion.signature)?;
    }
    Ok(())
}

fn es384_batch_attestation_uses_attestation_key_algorithm(ctx: &mut TestContext) -> TestResult {
    if ctx.is_software() {
        ctx.client()
            .provision_attestation(false, &[0x41; 32], &[0x99; 20])?;
    }
    let client_hash = sha256(b"registration client data").to_vec();
    let mut make = MakeCredentialRequest::minimal("es384-batch.example.com", vec![0x1D]);
    make.client_data_hash = client_hash.clone();
    make.pub_key_cred_params = vec![PublicKeyCredentialParameter::public_key(
        SignatureAlgorithm::Es384,
    )];
    make.options.rk = Some(false);

    let reg = ctx.with_touch(None, |c| c.make_credential(make))?;
    check_eq!(reg.att_stmt.alg, SignatureAlgorithm::Es256 as i64);
    check!(reg.att_stmt.x5c.is_some());
    if ctx.is_software() {
        check_eq!(reg.att_stmt.x5c, Some(vec![vec![0x99; 20]]));
        let mut msg = reg.auth_data.clone();
        msg.extend_from_slice(&client_hash);
        verify_es256_with_private_key(&[0x41; 32], &msg, &reg.att_stmt.sig)?;
    }
    Ok(())
}

fn test_resident_process_make_credential(ctx: &mut TestContext) -> TestResult {
    let rp_id = "resident-mc.example.com";
    let req = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    let cdh = req.client_data_hash.clone();
    let resp = ctx.with_touch(None, |c| c.make_credential(req))?;
    check_eq!(resp.fmt, "packed");
    check_eq!(resp.ep_att, None);
    check_eq!(resp.large_blob_key, None);
    check_eq!(resp.att_stmt.alg, SignatureAlgorithm::Es256 as i64);

    let auth = resp.parse_auth_data()?;
    check_eq!(auth.rp_id_hash, sha256(rp_id.as_bytes()));
    check_eq!(auth.flags, AUTH_FLAG_AT | AUTH_FLAG_UP);
    check_eq!(auth.extensions, None);
    let cred_data = auth
        .attested_credential_data
        .ok_or("missing attestedCredentialData")?;
    check_eq!(cred_data.aaguid, ctx.profile().info.aaguid);
    if ctx.profile().customization.is_opensk {
        check_eq!(cred_data.credential_id.len(), 32);
    } else {
        check!(!cred_data.credential_id.is_empty());
    }
    if resp.att_stmt.x5c.is_none() {
        let x = cred_data
            .credential_public_key
            .x
            .as_deref()
            .ok_or("missing x")?;
        let y = cred_data
            .credential_public_key
            .y
            .as_deref()
            .ok_or("missing y")?;
        let mut msg = resp.auth_data.clone();
        msg.extend_from_slice(&cdh);
        verify_es256(x, y, &msg, &resp.att_stmt.sig)?;
    }
    Ok(())
}

fn test_non_resident_process_make_credential(ctx: &mut TestContext) -> TestResult {
    let rp_id = "non-resident-mc.example.com";
    let mut req = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    req.options.rk = Some(false);
    let resp = ctx.with_touch(None, |c| c.make_credential(req))?;
    check_eq!(resp.fmt, "packed");
    check_eq!(resp.ep_att, None);
    check_eq!(resp.large_blob_key, None);
    check_eq!(resp.att_stmt.alg, SignatureAlgorithm::Es256 as i64);

    let auth = resp.parse_auth_data()?;
    check_eq!(auth.rp_id_hash, sha256(rp_id.as_bytes()));
    check_eq!(auth.flags, AUTH_FLAG_AT | AUTH_FLAG_UP);
    check_eq!(auth.extensions, None);
    let cred_data = auth
        .attested_credential_data
        .ok_or("missing attestedCredentialData")?;
    check_eq!(cred_data.aaguid, ctx.profile().info.aaguid);
    if ctx.is_software() {
        check_eq!(cred_data.credential_id.len(), CBOR_CREDENTIAL_ID_SIZE);
    } else {
        check!(!cred_data.credential_id.is_empty());
    }
    Ok(())
}

fn test_process_make_credential_unsupported_algorithm(ctx: &mut TestContext) -> TestResult {
    let mut req = MakeCredentialRequest::minimal("unsupported-alg.example.com", vec![0x1D]);
    req.pub_key_cred_params = vec![];
    expect_ctap2_error(
        ctx.client().make_credential(req),
        Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM,
    )
}

fn test_process_make_credential_credential_excluded(ctx: &mut TestContext) -> TestResult {
    let rp_id = "cred-excluded.example.com";
    let resp = ctx.with_touch(None, |c| {
        c.make_credential(MakeCredentialRequest::minimal(rp_id, vec![0x1D]))
    })?;
    let cred_id = credential_id_from_response(&resp)?;

    let mut excluded = MakeCredentialRequest::minimal(rp_id, vec![0x2D]);
    excluded.exclude_list = Some(vec![PublicKeyCredentialDescriptor::public_key(cred_id)]);
    let res = ctx.with_touch(None, |c| c.make_credential(excluded));
    expect_ctap2_error(res, Ctap2StatusCode::CTAP2_ERR_CREDENTIAL_EXCLUDED)
}

fn test_process_make_credential_credential_excluded_timeout(ctx: &mut TestContext) -> TestResult {
    let rp_id = "cred-excluded-timeout.example.com";
    let resp = ctx.with_touch(None, |c| {
        c.make_credential(MakeCredentialRequest::minimal(rp_id, vec![0x1D]))
    })?;
    let cred_id = credential_id_from_response(&resp)?;

    let mut excluded = MakeCredentialRequest::minimal(rp_id, vec![0x2D]);
    excluded.exclude_list = Some(vec![PublicKeyCredentialDescriptor::public_key(cred_id)]);
    let res = ctx.with_up_timeout(|c| c.make_credential(excluded));
    expect_ctap2_error(res, Ctap2StatusCode::CTAP2_ERR_CREDENTIAL_EXCLUDED)
}

fn test_process_make_credential_credential_excluded_cancelled(ctx: &mut TestContext) -> TestResult {
    let rp_id = "cred-excluded-cancel.example.com";
    let resp = ctx.with_touch(None, |c| {
        c.make_credential(MakeCredentialRequest::minimal(rp_id, vec![0x1D]))
    })?;
    let cred_id = credential_id_from_response(&resp)?;

    let mut excluded = MakeCredentialRequest::minimal(rp_id, vec![0x2D]);
    excluded.exclude_list = Some(vec![PublicKeyCredentialDescriptor::public_key(cred_id)]);
    let cid = ctx.client().cid();
    let res = ctx.with_cancel(Endpoint::MainHid, cid, |c| c.make_credential(excluded));
    expect_ctap2_error(res, Ctap2StatusCode::CTAP2_ERR_KEEPALIVE_CANCEL)
}

fn run_make_credential_cred_protect_exclusion(
    ctx: &mut TestContext,
    rp_id: &str,
    resident: bool,
) -> TestResult {
    let mut req_l2 = MakeCredentialRequest::minimal(rp_id, vec![0x01]);
    req_l2.options.rk = Some(resident);
    req_l2.extensions.cred_protect =
        Some(CredentialProtectionPolicy::UserVerificationOptionalWithCredentialIdList);
    let resp_l2 = ctx.with_touch(None, |c| c.make_credential(req_l2))?;
    let auth_l2 = resp_l2.parse_auth_data()?;
    check_eq!(auth_l2.flags, AUTH_FLAG_AT | AUTH_FLAG_UP | AUTH_FLAG_ED);
    check_eq!(
        extension_entry(&auth_l2, "credProtect")?.and_then(|v| v.extract_unsigned()),
        Some(2)
    );
    let cred_id_l2 = auth_l2
        .attested_credential_data
        .ok_or("missing attestedCredentialData")?
        .credential_id;

    let mut excl_l2 = MakeCredentialRequest::minimal(rp_id, vec![0x02]);
    excl_l2.options.rk = Some(resident);
    excl_l2.exclude_list = Some(vec![PublicKeyCredentialDescriptor::public_key(cred_id_l2)]);
    let res = ctx.with_touch(None, |c| c.make_credential(excl_l2));
    expect_ctap2_error(res, Ctap2StatusCode::CTAP2_ERR_CREDENTIAL_EXCLUDED)?;

    let mut req_l3 = MakeCredentialRequest::minimal(rp_id, vec![0x03]);
    req_l3.options.rk = Some(resident);
    req_l3.extensions.cred_protect = Some(CredentialProtectionPolicy::UserVerificationRequired);
    let resp_l3 = ctx.with_touch(None, |c| c.make_credential(req_l3))?;
    let auth_l3 = resp_l3.parse_auth_data()?;
    check_eq!(
        extension_entry(&auth_l3, "credProtect")?.and_then(|v| v.extract_unsigned()),
        Some(3)
    );
    let cred_id_l3 = auth_l3
        .attested_credential_data
        .ok_or("missing attestedCredentialData")?
        .credential_id;

    let mut excl_l3 = MakeCredentialRequest::minimal(rp_id, vec![0x04]);
    excl_l3.options.rk = Some(resident);
    excl_l3.exclude_list = Some(vec![PublicKeyCredentialDescriptor::public_key(cred_id_l3)]);
    ctx.with_touch(None, |c| c.make_credential(excl_l3))?;
    Ok(())
}

fn test_process_make_credential_credential_with_cred_protect(ctx: &mut TestContext) -> TestResult {
    run_make_credential_cred_protect_exclusion(ctx, "rk-cred-protect-mc.example.com", true)
}

fn test_non_resident_process_make_credential_credential_with_cred_protect(
    ctx: &mut TestContext,
) -> TestResult {
    run_make_credential_cred_protect_exclusion(ctx, "non-rk-cred-protect-mc.example.com", false)
}

fn run_make_credential_hmac_secret(
    ctx: &mut TestContext,
    rp_id: &str,
    resident: bool,
) -> TestResult {
    let mut req = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    req.options.rk = Some(resident);
    req.extensions.hmac_secret = Some(true);
    let resp = ctx.with_touch(None, |c| c.make_credential(req))?;
    let auth = resp.parse_auth_data()?;
    check_eq!(auth.rp_id_hash, sha256(rp_id.as_bytes()));
    check_eq!(auth.flags, AUTH_FLAG_AT | AUTH_FLAG_UP | AUTH_FLAG_ED);
    check_eq!(
        extension_entry(&auth, "hmac-secret")?.and_then(|v| v.extract_bool()),
        Some(true)
    );
    Ok(())
}

fn test_process_make_credential_hmac_secret(ctx: &mut TestContext) -> TestResult {
    run_make_credential_hmac_secret(ctx, "mc-hmac-non-rk.example.com", false)
}

fn test_process_make_credential_hmac_secret_resident_key(ctx: &mut TestContext) -> TestResult {
    run_make_credential_hmac_secret(ctx, "mc-hmac-rk.example.com", true)
}

fn test_process_make_credential_min_pin_length(ctx: &mut TestContext) -> TestResult {
    let rp_id = "min-pin-len.example.com";
    let mut req = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    req.options.rk = Some(false);
    req.extensions.min_pin_length = Some(true);
    let resp = ctx.with_touch(None, |c| c.make_credential(req.clone()))?;
    let auth = resp.parse_auth_data()?;
    check_eq!(auth.flags, AUTH_FLAG_AT | AUTH_FLAG_UP);
    check_eq!(auth.extensions, None);

    if ctx.profile().supports_config() {
        let expected_min_pin = ctx.client().get_info()?.min_pin_length.unwrap_or(4);
        let params = cbor_map! {
            0x02 => cbor_array_vec!(vec![rp_id.to_string()]),
        };
        send_config(ctx, ConfigSubCommand::SetMinPinLength, Some(params))?;

        let result = (|| -> TestResult {
            let resp = ctx.with_touch(None, |c| c.make_credential(req))?;
            let auth = resp.parse_auth_data()?;
            check_eq!(auth.flags, AUTH_FLAG_AT | AUTH_FLAG_UP | AUTH_FLAG_ED);
            check_eq!(
                extension_entry(&auth, "minPinLength")?.and_then(|v| v.extract_unsigned()),
                Some(expected_min_pin)
            );
            Ok(())
        })();

        if ctx.is_shared_session() {
            let restore = cbor_map! {
                0x02 => cbor_array_vec!(ctx.profile().customization.default_min_pin_length_rp_ids.clone()),
            };
            let _ = send_config(ctx, ConfigSubCommand::SetMinPinLength, Some(restore));
        }
        result?;
    }
    Ok(())
}

fn test_process_make_credential_cred_blob_ok(ctx: &mut TestContext) -> TestResult {
    let rp_id = "cred-blob-ok.example.com";
    let mut req = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    req.extensions.cred_blob = Some(vec![0xCB]);
    let resp = ctx.with_touch(None, |c| c.make_credential(req))?;
    let auth = resp.parse_auth_data()?;
    check_eq!(auth.flags, AUTH_FLAG_AT | AUTH_FLAG_UP | AUTH_FLAG_ED);
    check_eq!(
        extension_entry(&auth, "credBlob")?.and_then(|v| v.extract_bool()),
        Some(true)
    );

    let mut get = GetAssertionRequest::minimal(rp_id);
    get.options = GetAssertionOptions {
        up: Some(false),
        uv: Some(false),
    };
    get.extensions.cred_blob = Some(true);
    let ga = ctx.client().get_assertion(get)?;
    let ga_auth = ga.parse_auth_data()?;
    check_eq!(ga_auth.flags, AUTH_FLAG_ED);
    check_eq!(
        extension_entry(&ga_auth, "credBlob")?.and_then(|v| v.extract_byte_string()),
        Some(vec![0xCB])
    );
    Ok(())
}

fn test_process_make_credential_cred_blob_too_big(ctx: &mut TestContext) -> TestResult {
    let rp_id = "cred-blob-too-big.example.com";
    let max_len = ctx.profile().max_cred_blob_length();
    let mut req = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    req.extensions.cred_blob = Some(vec![0xCB; max_len + 1]);
    let resp = ctx.with_touch(None, |c| c.make_credential(req))?;
    let auth = resp.parse_auth_data()?;
    check_eq!(auth.flags, AUTH_FLAG_AT | AUTH_FLAG_UP | AUTH_FLAG_ED);
    check_eq!(
        extension_entry(&auth, "credBlob")?.and_then(|v| v.extract_bool()),
        Some(false)
    );

    let mut get = GetAssertionRequest::minimal(rp_id);
    get.options = GetAssertionOptions {
        up: Some(false),
        uv: Some(false),
    };
    get.extensions.cred_blob = Some(true);
    let ga = ctx.client().get_assertion(get)?;
    let ga_auth = ga.parse_auth_data()?;
    if let Some(val) = extension_entry(&ga_auth, "credBlob")? {
        let bytes = val
            .extract_byte_string()
            .ok_or("credBlob extension is not a byte string")?;
        check!(bytes.is_empty(), "expected empty credBlob, got {bytes:?}");
    }
    Ok(())
}

fn test_process_make_credential_large_blob_key(ctx: &mut TestContext) -> TestResult {
    let rp_id = "mc-large-blob-key.example.com";
    let mut non_rk = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    non_rk.options.rk = Some(false);
    non_rk.extensions.large_blob_key = Some(true);
    let res = ctx.with_touch(None, |c| c.make_credential(non_rk));
    expect_ctap2_error(res, Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION)?;

    let mut rk = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    rk.extensions.large_blob_key = Some(true);
    let resp = ctx.with_touch(None, |c| c.make_credential(rk))?;
    let key = resp
        .large_blob_key
        .ok_or("MakeCredential response missing largeBlobKey")?;
    check_eq!(key.len(), 32);

    let mut get = GetAssertionRequest::minimal(rp_id);
    get.options = GetAssertionOptions {
        up: Some(false),
        uv: Some(false),
    };
    get.extensions.large_blob_key = Some(true);
    let ga = ctx.client().get_assertion(get)?;
    check_eq!(ga.large_blob_key, Some(key));
    Ok(())
}

fn run_make_credential_with_pin_and_uv(
    ctx: &mut TestContext,
    protocol: PinProtocolVersion,
    rp_id: &str,
) -> TestResult {
    let token = ctx.get_pin_uv_auth_token(protocol, PERM_MC, Some(rp_id))?;
    let mut req = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    req.pin_uv_auth_param = Some(authenticate_token(&token, &req.client_data_hash, protocol));
    req.pin_uv_auth_protocol = Some(protocol);

    let resp = ctx.with_touch(None, |c| c.make_credential(req.clone()))?;
    let auth = resp.parse_auth_data()?;
    check_eq!(auth.rp_id_hash, sha256(rp_id.as_bytes()));
    check_eq!(auth.flags, AUTH_FLAG_AT | AUTH_FLAG_UP | AUTH_FLAG_UV);

    let second = ctx.client().make_credential(req);
    expect_ctap2_error(second, Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_INVALID)?;

    ctx.cleanup_rp_if_usb(rp_id)?;
    Ok(())
}

fn test_process_make_credential_with_pin_and_uv_v1(ctx: &mut TestContext) -> TestResult {
    run_make_credential_with_pin_and_uv(ctx, PinProtocolVersion::V1, "mc-pin-uv-v1.example.com")
}

fn test_process_make_credential_with_pin_and_uv_v2(ctx: &mut TestContext) -> TestResult {
    run_make_credential_with_pin_and_uv(ctx, PinProtocolVersion::V2, "mc-pin-uv-v2.example.com")
}

fn test_non_resident_process_make_credential_with_pin(ctx: &mut TestContext) -> TestResult {
    let proto = ctx.preferred_pin_protocol();
    ctx.ensure_pin(proto)?;

    let rp_id = "non-rk-mc-pin.example.com";
    let mut req = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    req.options.rk = Some(false);
    let resp = ctx.with_touch(None, |c| c.make_credential(req))?;
    let auth = resp.parse_auth_data()?;
    check_eq!(auth.rp_id_hash, sha256(rp_id.as_bytes()));
    check_eq!(auth.flags, AUTH_FLAG_AT | AUTH_FLAG_UP);
    Ok(())
}

fn test_resident_process_make_credential_with_pin(ctx: &mut TestContext) -> TestResult {
    let proto = ctx.preferred_pin_protocol();
    ctx.ensure_pin(proto)?;

    let req = MakeCredentialRequest::minimal("rk-mc-pin.example.com", vec![0x1D]);
    expect_ctap2_error(
        ctx.client().make_credential(req),
        Ctap2StatusCode::CTAP2_ERR_PUAT_REQUIRED,
    )
}

fn test_process_make_credential_with_pin_always_uv(ctx: &mut TestContext) -> TestResult {
    let proto = ctx.preferred_pin_protocol();
    let initially_always_uv = ctx.client().get_info()?.option("alwaysUv") == Some(true);
    if !initially_always_uv {
        send_config(ctx, ConfigSubCommand::ToggleAlwaysUv, None)?;
    }

    let result = (|| -> TestResult {
        let mut non_rk = MakeCredentialRequest::minimal("always-uv.example.com", vec![0x1D]);
        non_rk.options.rk = Some(false);
        expect_ctap2_error(
            ctx.client().make_credential(non_rk),
            Ctap2StatusCode::CTAP2_ERR_PUAT_REQUIRED,
        )?;

        ctx.ensure_pin(proto)?;
        let bad_len = match proto {
            PinProtocolVersion::V1 => 16,
            PinProtocolVersion::V2 => 32,
        };
        let mut bad_auth = MakeCredentialRequest::minimal("always-uv.example.com", vec![0x1D]);
        bad_auth.pin_uv_auth_param = Some(vec![0xA4; bad_len]);
        bad_auth.pin_uv_auth_protocol = Some(proto);
        expect_ctap2_error(
            ctx.client().make_credential(bad_auth),
            Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_INVALID,
        )?;
        Ok(())
    })();

    if !initially_always_uv && ctx.client().get_info()?.option("alwaysUv") == Some(true) {
        let _ = send_config(ctx, ConfigSubCommand::ToggleAlwaysUv, None);
    }
    result
}

fn test_process_make_credential_with_enterprise_attestation_vendor_facilitated(
    ctx: &mut TestContext,
) -> TestResult {
    ctx.ensure_factory_clean()?;
    if ctx.is_software() {
        ctx.client()
            .provision_attestation(true, &[0x41; 32], &[0xDD; 20])?;
    }
    send_config(ctx, ConfigSubCommand::EnableEnterpriseAttestation, None)?;

    let enterprise_rp = ctx.profile().customization.enterprise_rp_id_list[0].clone();
    let non_enterprise_rp = "counter-example.com";

    for (rp_id, ea, expected) in [
        (non_enterprise_rp, 1, None),
        (non_enterprise_rp, 2, None),
        (enterprise_rp.as_str(), 1, Some(true)),
        (enterprise_rp.as_str(), 2, Some(true)),
    ] {
        let mut req = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
        req.options.rk = Some(false);
        req.enterprise_attestation = Some(ea);
        let resp = ctx.with_touch(None, |c| c.make_credential(req))?;
        check_eq!(resp.ep_att, expected);
    }
    Ok(())
}

fn test_process_make_credential_with_enterprise_attestation_platform_managed(
    ctx: &mut TestContext,
) -> TestResult {
    ctx.ensure_factory_clean()?;
    if ctx.is_software() {
        ctx.client()
            .provision_attestation(true, &[0x41; 32], &[0xDD; 20])?;
    }
    send_config(ctx, ConfigSubCommand::EnableEnterpriseAttestation, None)?;

    let enterprise_rp = ctx.profile().customization.enterprise_rp_id_list[0].clone();
    let non_enterprise_rp = "counter-example.com";

    for (rp_id, ea, expected) in [
        (non_enterprise_rp, 1, None),
        (enterprise_rp.as_str(), 1, Some(true)),
        (non_enterprise_rp, 2, Some(true)),
    ] {
        let mut req = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
        req.options.rk = Some(false);
        req.enterprise_attestation = Some(ea);
        let resp = ctx.with_touch(None, |c| c.make_credential(req))?;
        check_eq!(resp.ep_att, expected);
    }
    Ok(())
}

fn test_process_make_credential_with_enterprise_attestation_invalid(
    ctx: &mut TestContext,
) -> TestResult {
    ctx.ensure_factory_clean()?;
    let mut before = MakeCredentialRequest::minimal("ea-invalid.example.com", vec![0x1D]);
    before.options.rk = Some(false);
    before.enterprise_attestation = Some(2);
    expect_ctap2_error(
        ctx.client().make_credential(before),
        Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER,
    )?;

    if ctx.is_software() {
        ctx.client()
            .provision_attestation(true, &[0x41; 32], &[0xDD; 20])?;
    }
    send_config(ctx, ConfigSubCommand::EnableEnterpriseAttestation, None)?;

    let mut invalid = MakeCredentialRequest::minimal("ea-invalid.example.com", vec![0x1D]);
    invalid.options.rk = Some(false);
    invalid.enterprise_attestation = Some(3);
    expect_ctap2_error(
        ctx.client().make_credential(invalid),
        Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION,
    )
}

fn test_process_make_credential_cancelled(ctx: &mut TestContext) -> TestResult {
    let mut req = MakeCredentialRequest::minimal("cancel-mc.example.com", vec![0x1D]);
    req.options.rk = Some(false);
    let cid = ctx.client().cid();
    let res = ctx.with_cancel(Endpoint::MainHid, cid, |c| c.make_credential(req));
    expect_ctap2_error(res, Ctap2StatusCode::CTAP2_ERR_KEEPALIVE_CANCEL)
}

fn test_resident_process_get_assertion(ctx: &mut TestContext) -> TestResult {
    let rp_id = "resident-ga.example.com";
    let make_resp = ctx.with_touch(None, |c| {
        c.make_credential(MakeCredentialRequest::minimal(rp_id, vec![0x1D]))
    })?;
    let make_auth = make_resp.parse_auth_data()?;
    let pub_key = make_auth
        .attested_credential_data
        .ok_or("missing attestedCredentialData")?
        .credential_public_key;

    let mut get = GetAssertionRequest::minimal(rp_id);
    get.options = GetAssertionOptions {
        up: Some(false),
        uv: Some(false),
    };
    let cdh = get.client_data_hash.clone();
    let ga = ctx.client().get_assertion(get)?;
    let ga_auth = ga.parse_auth_data()?;
    check_eq!(ga_auth.rp_id_hash, sha256(rp_id.as_bytes()));
    check_eq!(ga_auth.flags, 0x00);
    check_eq!(
        ga.user,
        Some(PublicKeyCredentialUserEntity::new(vec![0x1D]))
    );
    check_eq!(ga.number_of_credentials, None);

    let x = pub_key.x.as_deref().ok_or("missing x")?;
    let y = pub_key.y.as_deref().ok_or("missing y")?;
    let mut msg = ga.auth_data.clone();
    msg.extend_from_slice(&cdh);
    verify_es256(x, y, &msg, &ga.signature)?;
    Ok(())
}

fn test_process_get_assertion_cancelled(ctx: &mut TestContext) -> TestResult {
    let rp_id = "cancel-ga.example.com";
    ctx.with_touch(None, |c| {
        c.make_credential(MakeCredentialRequest::minimal(rp_id, vec![0x1D]))
    })?;

    let mut get = GetAssertionRequest::minimal(rp_id);
    get.options = GetAssertionOptions {
        up: Some(true),
        uv: Some(false),
    };
    let cid = ctx.client().cid();
    let res = ctx.with_cancel(Endpoint::MainHid, cid, |c| c.get_assertion(get));
    expect_ctap2_error(res, Ctap2StatusCode::CTAP2_ERR_KEEPALIVE_CANCEL)
}

fn test_process_make_credential_with_token_without_uv_method(ctx: &mut TestContext) -> TestResult {
    let proto = ctx.preferred_pin_protocol();
    let auth_len = match proto {
        PinProtocolVersion::V1 => 16,
        PinProtocolVersion::V2 => 32,
    };
    let mut req = MakeCredentialRequest::minimal("tok-no-uv.example.com", vec![0x1D]);
    req.pin_uv_auth_param = Some(vec![0xA4; auth_len]);
    req.pin_uv_auth_protocol = Some(proto);
    expect_ctap2_error(
        ctx.client().make_credential(req),
        Ctap2StatusCode::CTAP2_ERR_PIN_NOT_SET,
    )
}

fn test_process_get_assertion_no_uv_from_fingerprint(ctx: &mut TestContext) -> TestResult {
    let rp_id = "no-uv-fp.example.com";
    ctx.with_touch(None, |c| {
        c.make_credential(MakeCredentialRequest::minimal(rp_id, vec![0x1D]))
    })?;

    let mut get = GetAssertionRequest::minimal(rp_id);
    get.options = GetAssertionOptions {
        up: Some(true),
        uv: Some(true),
    };
    expect_ctap2_error(
        ctx.client().get_assertion(get),
        Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION,
    )
}

fn test_unknown_credential_descriptor_type_ignored(ctx: &mut TestContext) -> TestResult {
    let rp_id = "unknown-desc.example.com";
    let resp = ctx.with_touch(None, |c| {
        c.make_credential(MakeCredentialRequest::minimal(rp_id, vec![0x01]))
    })?;
    let cred_id = credential_id_from_response(&resp)?;

    let unknown_desc = PublicKeyCredentialDescriptor {
        cred_type: "future-type".to_string(),
        id: cred_id,
        transports: None,
    };

    let mut make = MakeCredentialRequest::minimal(rp_id, vec![0x02]);
    make.options.rk = Some(false);
    make.exclude_list = Some(vec![unknown_desc.clone()]);
    ctx.with_touch(None, |c| c.make_credential(make))?;

    let mut get = GetAssertionRequest::minimal(rp_id);
    get.allow_list = Some(vec![unknown_desc]);
    get.options = GetAssertionOptions {
        up: Some(false),
        uv: Some(false),
    };
    expect_ctap2_error(
        ctx.client().get_assertion(get),
        Ctap2StatusCode::CTAP2_ERR_NO_CREDENTIALS,
    )
}

fn run_get_assertion_hmac_secret(
    ctx: &mut TestContext,
    rp_id: &str,
    resident: bool,
    protocol: PinProtocolVersion,
) -> TestResult {
    let mut make = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    make.options.rk = Some(resident);
    make.extensions.hmac_secret = Some(true);
    let resp = ctx.with_touch(None, |c| c.make_credential(make))?;
    let cred_id = credential_id_from_response(&resp)?;

    let peer_key = ctx.client().get_key_agreement(protocol)?;
    let (platform_key, shared) = ecdh_encapsulate(&peer_key, protocol)?;

    let salt1 = [0x01u8; 32];
    let salt_enc = shared.encrypt(&salt1)?;
    let salt_auth = shared.authenticate(&salt_enc);
    let mut get = GetAssertionRequest::minimal(rp_id);
    get.allow_list =
        (!resident).then(|| vec![PublicKeyCredentialDescriptor::public_key(cred_id.clone())]);
    get.options = GetAssertionOptions {
        up: Some(true),
        uv: Some(false),
    };
    get.extensions = GetAssertionExtensions {
        hmac_secret: Some(HmacSecretInput {
            key_agreement: platform_key.clone(),
            salt_enc,
            salt_auth,
            pin_uv_auth_protocol: Some(protocol),
        }),
        ..Default::default()
    };
    let ga1 = ctx.with_touch(None, |c| c.get_assertion(get))?;
    let auth1 = ga1.parse_auth_data()?;
    check_eq!(auth1.flags, AUTH_FLAG_UP | AUTH_FLAG_ED);
    let enc_out1 = extension_entry(&auth1, "hmac-secret")?
        .and_then(|v| v.extract_byte_string())
        .ok_or("GetAssertion missing hmac-secret output")?;
    let out1 = shared.decrypt(&enc_out1)?;
    check_eq!(out1.len(), 32);

    let salt2 = [0x02u8; 32];
    let mut salt12 = Vec::with_capacity(64);
    salt12.extend_from_slice(&salt1);
    salt12.extend_from_slice(&salt2);
    let salt_enc2 = shared.encrypt(&salt12)?;
    let salt_auth2 = shared.authenticate(&salt_enc2);
    let mut get2 = GetAssertionRequest::minimal(rp_id);
    get2.allow_list = (!resident).then(|| vec![PublicKeyCredentialDescriptor::public_key(cred_id)]);
    get2.options = GetAssertionOptions {
        up: Some(true),
        uv: Some(false),
    };
    get2.extensions = GetAssertionExtensions {
        hmac_secret: Some(HmacSecretInput {
            key_agreement: platform_key,
            salt_enc: salt_enc2,
            salt_auth: salt_auth2,
            pin_uv_auth_protocol: Some(protocol),
        }),
        ..Default::default()
    };
    let ga2 = ctx.with_touch(None, |c| c.get_assertion(get2))?;
    let auth2 = ga2.parse_auth_data()?;
    let enc_out2 = extension_entry(&auth2, "hmac-secret")?
        .and_then(|v| v.extract_byte_string())
        .ok_or("GetAssertion missing two-salt hmac-secret output")?;
    let out2 = shared.decrypt(&enc_out2)?;
    check_eq!(out2.len(), 64);
    check_eq!(&out2[..32], &out1[..]);
    check_ne!(&out2[..32], &out2[32..]);
    Ok(())
}

fn test_process_get_assertion_hmac_secret_v1(ctx: &mut TestContext) -> TestResult {
    run_get_assertion_hmac_secret(
        ctx,
        "ga-hmac-non-rk-v1.example.com",
        false,
        PinProtocolVersion::V1,
    )
}

fn test_process_get_assertion_hmac_secret_v2(ctx: &mut TestContext) -> TestResult {
    run_get_assertion_hmac_secret(
        ctx,
        "ga-hmac-non-rk-v2.example.com",
        false,
        PinProtocolVersion::V2,
    )
}

fn test_process_resident_get_assertion_hmac_secret_v1(ctx: &mut TestContext) -> TestResult {
    run_get_assertion_hmac_secret(
        ctx,
        "ga-hmac-rk-v1.example.com",
        true,
        PinProtocolVersion::V1,
    )
}

fn test_process_resident_get_assertion_hmac_secret_v2(ctx: &mut TestContext) -> TestResult {
    run_get_assertion_hmac_secret(
        ctx,
        "ga-hmac-rk-v2.example.com",
        true,
        PinProtocolVersion::V2,
    )
}

fn run_hmac_secret_bad_salt_auth(
    ctx: &mut TestContext,
    rp_id: &str,
    protocol: PinProtocolVersion,
) -> TestResult {
    let mut make = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    make.options.rk = Some(false);
    make.extensions.hmac_secret = Some(true);
    let resp = ctx.with_touch(None, |c| c.make_credential(make))?;
    let cred_id = credential_id_from_response(&resp)?;

    let peer_key = ctx.client().get_key_agreement(protocol)?;
    let (platform_key, shared) = ecdh_encapsulate(&peer_key, protocol)?;
    let salt_enc = shared.encrypt(&[0x01; 32])?;
    let mut salt_auth = shared.authenticate(&salt_enc);
    salt_auth[0] ^= 0x01;

    let mut get = GetAssertionRequest::minimal(rp_id);
    get.allow_list = Some(vec![PublicKeyCredentialDescriptor::public_key(cred_id)]);
    get.options = GetAssertionOptions {
        up: Some(true),
        uv: Some(false),
    };
    get.extensions.hmac_secret = Some(HmacSecretInput {
        key_agreement: platform_key,
        salt_enc,
        salt_auth,
        pin_uv_auth_protocol: Some(protocol),
    });
    let res = ctx.with_touch(None, |c| c.get_assertion(get));
    expect_ctap2_error(res, Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_INVALID)
}

fn test_process_hmac_secret_bad_salt_auth_v1(ctx: &mut TestContext) -> TestResult {
    run_hmac_secret_bad_salt_auth(ctx, "hmac-bad-auth-v1.example.com", PinProtocolVersion::V1)
}

fn test_process_hmac_secret_bad_salt_auth_v2(ctx: &mut TestContext) -> TestResult {
    run_hmac_secret_bad_salt_auth(ctx, "hmac-bad-auth-v2.example.com", PinProtocolVersion::V2)
}

fn run_hmac_secret_wrong_length(
    ctx: &mut TestContext,
    rp_id: &str,
    protocol: PinProtocolVersion,
) -> TestResult {
    let mut make = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    make.options.rk = Some(false);
    make.extensions.hmac_secret = Some(true);
    let resp = ctx.with_touch(None, |c| c.make_credential(make))?;
    let cred_id = credential_id_from_response(&resp)?;

    let peer_key = ctx.client().get_key_agreement(protocol)?;
    let (platform_key, shared) = ecdh_encapsulate(&peer_key, protocol)?;
    let salt_enc = shared.encrypt(&[0x5E; 48])?;
    let salt_auth = shared.authenticate(&salt_enc);

    let mut get = GetAssertionRequest::minimal(rp_id);
    get.allow_list = Some(vec![PublicKeyCredentialDescriptor::public_key(cred_id)]);
    get.options = GetAssertionOptions {
        up: Some(true),
        uv: Some(false),
    };
    get.extensions.hmac_secret = Some(HmacSecretInput {
        key_agreement: platform_key,
        salt_enc,
        salt_auth,
        pin_uv_auth_protocol: Some(protocol),
    });
    let res = ctx.with_touch(None, |c| c.get_assertion(get));
    expect_ctap2_error(res, Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)
}

fn test_process_hmac_secret_wrong_length_v1(ctx: &mut TestContext) -> TestResult {
    run_hmac_secret_wrong_length(ctx, "hmac-wrong-len-v1.example.com", PinProtocolVersion::V1)
}

fn test_process_hmac_secret_wrong_length_v2(ctx: &mut TestContext) -> TestResult {
    run_hmac_secret_wrong_length(ctx, "hmac-wrong-len-v2.example.com", PinProtocolVersion::V2)
}

fn test_process_hmac_secret_v1_not_allowed(ctx: &mut TestContext) -> TestResult {
    let rp_id = "hmac-v1-disallowed.example.com";
    let mut make = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    make.options.rk = Some(false);
    make.extensions.hmac_secret = Some(true);
    let resp = ctx.with_touch(None, |c| c.make_credential(make))?;
    let cred_id = credential_id_from_response(&resp)?;

    let peer_key = ctx.client().get_key_agreement(PinProtocolVersion::V2)?;
    let (platform_key, shared) = ecdh_encapsulate(&peer_key, PinProtocolVersion::V1)?;
    let salt_enc = shared.encrypt(&[0x01; 32])?;
    let salt_auth = shared.authenticate(&salt_enc);

    let mut get = GetAssertionRequest::minimal(rp_id);
    get.allow_list = Some(vec![PublicKeyCredentialDescriptor::public_key(cred_id)]);
    get.options = GetAssertionOptions {
        up: Some(true),
        uv: Some(false),
    };
    get.extensions.hmac_secret = Some(HmacSecretInput {
        key_agreement: platform_key,
        salt_enc,
        salt_auth,
        pin_uv_auth_protocol: Some(PinProtocolVersion::V1),
    });
    let res = ctx.with_touch(None, |c| c.get_assertion(get));
    expect_ctap2_error(res, Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)
}

fn test_resident_process_get_assertion_with_cred_protect(ctx: &mut TestContext) -> TestResult {
    let rp_id = "rk-cred-protect-ga.example.com";
    let mut make_l2 = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    make_l2.extensions.cred_protect =
        Some(CredentialProtectionPolicy::UserVerificationOptionalWithCredentialIdList);
    let resp_l2 = ctx.with_touch(None, |c| c.make_credential(make_l2))?;
    let cred_id_l2 = credential_id_from_response(&resp_l2)?;

    let mut get_no_list = GetAssertionRequest::minimal(rp_id);
    get_no_list.options = GetAssertionOptions {
        up: Some(false),
        uv: Some(false),
    };
    expect_ctap2_error(
        ctx.client().get_assertion(get_no_list),
        Ctap2StatusCode::CTAP2_ERR_NO_CREDENTIALS,
    )?;

    let mut get_l2 = GetAssertionRequest::minimal(rp_id);
    get_l2.allow_list = Some(vec![PublicKeyCredentialDescriptor::public_key(cred_id_l2)]);
    get_l2.options = GetAssertionOptions {
        up: Some(false),
        uv: Some(false),
    };
    let ga_l2 = ctx.client().get_assertion(get_l2)?;
    check_eq!(
        ga_l2.user,
        Some(PublicKeyCredentialUserEntity::new(vec![0x1D]))
    );

    let mut make_l3 = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    make_l3.extensions.cred_protect = Some(CredentialProtectionPolicy::UserVerificationRequired);
    let resp_l3 = ctx.with_touch(None, |c| c.make_credential(make_l3))?;
    let cred_id_l3 = credential_id_from_response(&resp_l3)?;

    let mut get_l3 = GetAssertionRequest::minimal(rp_id);
    get_l3.allow_list = Some(vec![PublicKeyCredentialDescriptor::public_key(cred_id_l3)]);
    get_l3.options = GetAssertionOptions {
        up: Some(false),
        uv: Some(false),
    };
    expect_ctap2_error(
        ctx.client().get_assertion(get_l3),
        Ctap2StatusCode::CTAP2_ERR_NO_CREDENTIALS,
    )
}

fn test_non_resident_process_get_assertion_with_cred_protect(ctx: &mut TestContext) -> TestResult {
    let rp_id = "non-rk-cred-protect-ga.example.com";
    let mut make_l2 = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    make_l2.options.rk = Some(false);
    make_l2.extensions.cred_protect =
        Some(CredentialProtectionPolicy::UserVerificationOptionalWithCredentialIdList);
    let resp_l2 = ctx.with_touch(None, |c| c.make_credential(make_l2))?;
    let cred_id_l2 = credential_id_from_response(&resp_l2)?;

    let mut get_l2 = GetAssertionRequest::minimal(rp_id);
    get_l2.allow_list = Some(vec![PublicKeyCredentialDescriptor::public_key(cred_id_l2)]);
    get_l2.options = GetAssertionOptions {
        up: Some(false),
        uv: Some(false),
    };
    ctx.client().get_assertion(get_l2)?;

    let mut make_l3 = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    make_l3.options.rk = Some(false);
    make_l3.extensions.cred_protect = Some(CredentialProtectionPolicy::UserVerificationRequired);
    let resp_l3 = ctx.with_touch(None, |c| c.make_credential(make_l3))?;
    let cred_id_l3 = credential_id_from_response(&resp_l3)?;

    let mut get_l3 = GetAssertionRequest::minimal(rp_id);
    get_l3.allow_list = Some(vec![PublicKeyCredentialDescriptor::public_key(cred_id_l3)]);
    get_l3.options = GetAssertionOptions {
        up: Some(false),
        uv: Some(false),
    };
    expect_ctap2_error(
        ctx.client().get_assertion(get_l3),
        Ctap2StatusCode::CTAP2_ERR_NO_CREDENTIALS,
    )
}

fn test_process_get_assertion_with_cred_blob(ctx: &mut TestContext) -> TestResult {
    let rp_id = "rk-ga-cred-blob.example.com";
    let mut make = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    make.extensions.cred_blob = Some(vec![0xCB]);
    ctx.with_touch(None, |c| c.make_credential(make))?;

    let mut get = GetAssertionRequest::minimal(rp_id);
    get.options = GetAssertionOptions {
        up: Some(false),
        uv: Some(false),
    };
    get.extensions.cred_blob = Some(true);
    let ga = ctx.client().get_assertion(get)?;
    let auth = ga.parse_auth_data()?;
    check_eq!(auth.flags, AUTH_FLAG_ED);
    check_eq!(
        ga.user,
        Some(PublicKeyCredentialUserEntity::new(vec![0x1D]))
    );
    check_eq!(
        extension_entry(&auth, "credBlob")?.and_then(|v| v.extract_byte_string()),
        Some(vec![0xCB])
    );
    Ok(())
}

fn test_non_resident_process_get_assertion_with_cred_blob(ctx: &mut TestContext) -> TestResult {
    let rp_id = "non-rk-ga-cred-blob.example.com";
    let mut make = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    make.options.rk = Some(false);
    make.extensions.cred_blob = Some(vec![0xCB]);
    let resp = ctx.with_touch(None, |c| c.make_credential(make))?;
    let make_auth = resp.parse_auth_data()?;
    check_eq!(make_auth.flags, AUTH_FLAG_AT | AUTH_FLAG_UP | AUTH_FLAG_ED);
    check_eq!(
        extension_entry(&make_auth, "credBlob")?.and_then(|v| v.extract_bool()),
        Some(true)
    );
    let cred_id = make_auth
        .attested_credential_data
        .ok_or("missing attestedCredentialData")?
        .credential_id;

    let mut get = GetAssertionRequest::minimal(rp_id);
    get.allow_list = Some(vec![PublicKeyCredentialDescriptor::public_key(cred_id)]);
    get.options = GetAssertionOptions {
        up: Some(false),
        uv: Some(false),
    };
    get.extensions.cred_blob = Some(true);
    let ga = ctx.client().get_assertion(get)?;
    let auth = ga.parse_auth_data()?;
    check_eq!(auth.flags, AUTH_FLAG_ED);
    check_eq!(ga.user, None);
    check_eq!(
        extension_entry(&auth, "credBlob")?.and_then(|v| v.extract_byte_string()),
        Some(vec![0xCB])
    );
    Ok(())
}

fn test_process_get_assertion_with_large_blob_key(ctx: &mut TestContext) -> TestResult {
    let rp_id = "ga-large-blob-key.example.com";
    let mut make = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    make.extensions.large_blob_key = Some(true);
    let resp = ctx.with_touch(None, |c| c.make_credential(make))?;
    let expected_key = resp
        .large_blob_key
        .ok_or("MakeCredential missing largeBlobKey")?;
    check_eq!(expected_key.len(), 32);

    let mut get = GetAssertionRequest::minimal(rp_id);
    get.options = GetAssertionOptions {
        up: Some(false),
        uv: Some(false),
    };
    get.extensions.large_blob_key = Some(true);
    let ga = ctx.client().get_assertion(get)?;
    check_eq!(ga.large_blob_key, Some(expected_key));
    Ok(())
}

fn run_get_next_assertion_two_credentials_with_uv(
    ctx: &mut TestContext,
    protocol: PinProtocolVersion,
    rp_id: &str,
) -> TestResult {
    let user1 = PublicKeyCredentialUserEntity {
        id: vec![0x01],
        name: Some("user1".to_string()),
        display_name: Some("User One".to_string()),
        icon: Some("icon1".to_string()),
    };
    let user2 = PublicKeyCredentialUserEntity {
        id: vec![0x02],
        name: Some("user2".to_string()),
        display_name: Some("User Two".to_string()),
        icon: Some("icon2".to_string()),
    };
    make_rk_with_pin(ctx, protocol, rp_id, user1.clone())?;
    make_rk_with_pin(ctx, protocol, rp_id, user2.clone())?;

    let token = ctx.get_pin_uv_auth_token(protocol, PERM_GA, Some(rp_id))?;
    let mut get = GetAssertionRequest::minimal(rp_id);
    get.options = GetAssertionOptions {
        up: Some(false),
        uv: None,
    };
    get.pin_uv_auth_param = Some(authenticate_token(&token, &get.client_data_hash, protocol));
    get.pin_uv_auth_protocol = Some(protocol);

    let first = ctx.client().get_assertion(get)?;
    check_eq!(first.parse_auth_data()?.flags, AUTH_FLAG_UV);
    check_eq!(first.user, Some(user2));
    check_eq!(first.number_of_credentials, Some(2));

    let second = ctx.client().get_next_assertion()?;
    check_eq!(second.parse_auth_data()?.flags, AUTH_FLAG_UV);
    check_eq!(second.user, Some(user1));
    check_eq!(second.number_of_credentials, None);

    expect_ctap2_error(
        ctx.client().get_next_assertion(),
        Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED,
    )?;

    ctx.cleanup_rp_if_usb(rp_id)?;
    Ok(())
}

fn test_process_get_next_assertion_two_credentials_with_uv_v1(ctx: &mut TestContext) -> TestResult {
    run_get_next_assertion_two_credentials_with_uv(
        ctx,
        PinProtocolVersion::V1,
        "next-2-uv-v1.example.com",
    )
}

fn test_process_get_next_assertion_two_credentials_with_uv_v2(ctx: &mut TestContext) -> TestResult {
    run_get_next_assertion_two_credentials_with_uv(
        ctx,
        PinProtocolVersion::V2,
        "next-2-uv-v2.example.com",
    )
}

fn test_process_get_next_assertion_three_credentials_no_uv(ctx: &mut TestContext) -> TestResult {
    let rp_id = "next-3-no-uv.example.com";
    for user_id in [0x01u8, 0x02, 0x03] {
        let mut req = MakeCredentialRequest::minimal(rp_id, vec![user_id]);
        req.user.name = Some("removed".to_string());
        req.user.display_name = Some("removed".to_string());
        req.user.icon = Some("removed".to_string());
        ctx.with_touch(None, |c| c.make_credential(req))?;
    }

    let mut get = GetAssertionRequest::minimal(rp_id);
    get.options = GetAssertionOptions {
        up: Some(false),
        uv: Some(false),
    };
    let first = ctx.client().get_assertion(get)?;
    check_eq!(first.parse_auth_data()?.flags, 0x00);
    check_eq!(
        first.user,
        Some(PublicKeyCredentialUserEntity::new(vec![0x03]))
    );
    check_eq!(first.number_of_credentials, Some(3));

    let second = ctx.client().get_next_assertion()?;
    check_eq!(second.parse_auth_data()?.flags, 0x00);
    check_eq!(
        second.user,
        Some(PublicKeyCredentialUserEntity::new(vec![0x02]))
    );
    check_eq!(second.number_of_credentials, None);

    let third = ctx.client().get_next_assertion()?;
    check_eq!(third.parse_auth_data()?.flags, 0x00);
    check_eq!(
        third.user,
        Some(PublicKeyCredentialUserEntity::new(vec![0x01]))
    );
    check_eq!(third.number_of_credentials, None);

    expect_ctap2_error(
        ctx.client().get_next_assertion(),
        Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED,
    )
}

fn test_process_get_next_assertion_not_allowed(ctx: &mut TestContext) -> TestResult {
    expect_ctap2_error(
        ctx.client().get_next_assertion(),
        Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED,
    )?;

    let rp_id = "next-not-allowed.example.com";
    for user_id in [0x01u8, 0x02] {
        ctx.with_touch(None, |c| {
            c.make_credential(MakeCredentialRequest::minimal(rp_id, vec![user_id]))
        })?;
    }

    let mut get = GetAssertionRequest::minimal(rp_id);
    get.options = GetAssertionOptions {
        up: Some(false),
        uv: Some(false),
    };
    ctx.client().get_assertion(get)?;

    let mut interrupt = MakeCredentialRequest::minimal(rp_id, vec![0x1D; 4]);
    interrupt.options = MakeCredentialOptions {
        rk: Some(false),
        uv: None,
    };
    ctx.with_touch(None, |c| c.make_credential(interrupt))?;

    expect_ctap2_error(
        ctx.client().get_next_assertion(),
        Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED,
    )
}

fn test_process_reset(ctx: &mut TestContext) -> TestResult {
    ctx.ensure_factory_clean()?;
    let rp_id = "reset-test.example.com";
    make_rk_auto_auth(ctx, rp_id, vec![0x1D])?;

    ctx.replug()?;
    ctx.with_touch(None, |c| c.reset())?;

    let mut get = GetAssertionRequest::minimal(rp_id);
    get.options = GetAssertionOptions {
        up: Some(false),
        uv: Some(false),
    };
    expect_ctap2_error(
        ctx.client().get_assertion(get),
        Ctap2StatusCode::CTAP2_ERR_NO_CREDENTIALS,
    )?;
    check_eq!(ctx.client().get_info()?.option("clientPin"), Some(false));
    Ok(())
}

fn test_hard_reset(ctx: &mut TestContext) -> TestResult {
    ctx.replug()?;
    let raw = ctx.with_touch(None, |c| c.send_cbor_raw(vec![CTAP2_CMD_RESET]))?;
    check_eq!(raw.status(), Some(Ctap2StatusCode::CTAP2_OK));
    check!(raw.cbor_payload.is_empty());
    Ok(())
}

fn test_process_reset_cancelled(ctx: &mut TestContext) -> TestResult {
    ctx.replug()?;
    let cid = ctx.client().cid();
    let res = ctx.with_cancel(Endpoint::MainHid, cid, |c| c.reset());
    expect_ctap2_error(res, Ctap2StatusCode::CTAP2_ERR_KEEPALIVE_CANCEL)
}

fn test_process_reset_not_first(ctx: &mut TestContext) -> TestResult {
    ctx.replug()?;
    let _ = ctx.client().get_next_assertion();
    expect_ctap2_error(ctx.client().reset(), Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED)
}

fn test_process_unknown_command(ctx: &mut TestContext) -> TestResult {
    let raw = ctx.client().send_cbor_raw(vec![0xDF])?;
    check_eq!(
        raw.status(),
        Some(Ctap2StatusCode::CTAP1_ERR_INVALID_COMMAND)
    );
    check!(raw.cbor_payload.is_empty());
    Ok(())
}

fn test_signature_counter(ctx: &mut TestContext) -> TestResult {
    let rp_id = "sig-counter.example.com";
    let mut make = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
    make.options.rk = Some(false);
    let make_resp = ctx.with_touch(None, |c| c.make_credential(make))?;
    let make_auth = make_resp.parse_auth_data()?;
    let cred_id = make_auth
        .attested_credential_data
        .ok_or("missing attestedCredentialData")?
        .credential_id;

    let use_counter = ctx.profile().customization.use_signature_counter;
    let mut last_counter = make_auth.sign_count;
    if !use_counter {
        check_eq!(last_counter, 0);
    }

    for _ in 0..3 {
        let mut get = GetAssertionRequest::minimal(rp_id);
        get.allow_list = Some(vec![PublicKeyCredentialDescriptor::public_key(
            cred_id.clone(),
        )]);
        get.options = GetAssertionOptions {
            up: Some(false),
            uv: Some(false),
        };
        let ga = ctx.client().get_assertion(get)?;
        let next_counter = ga.parse_auth_data()?.sign_count;
        if use_counter {
            check!(
                next_counter > last_counter,
                "expected signature counter to increase ({last_counter} -> {next_counter})"
            );
        } else {
            check_eq!(next_counter, 0);
        }
        last_counter = next_counter;
    }
    Ok(())
}

fn test_permission_timeout(ctx: &mut TestContext) -> TestResult {
    let rp_id = "perm-timeout.example.com";
    for i in 0u8..3 {
        ctx.with_touch(None, |c| {
            c.make_credential(MakeCredentialRequest::minimal(rp_id, vec![i]))
        })?;
    }

    let mut get = GetAssertionRequest::minimal(rp_id);
    get.options = GetAssertionOptions {
        up: Some(false),
        uv: Some(false),
    };
    ctx.client().get_assertion(get)?;

    ctx.wait_before_timeout(30_000, 3_000);
    ctx.client().get_next_assertion()?;

    ctx.wait_past_timeout(3_000);
    expect_ctap2_error(
        ctx.client().get_next_assertion(),
        Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED,
    )
}

fn test_reset_timeout(ctx: &mut TestContext) -> TestResult {
    ctx.replug()?;
    if ctx.is_software() {
        ctx.wait_ms(10_000);
    } else {
        ctx.wait_ms(11_500);
    }
    expect_ctap2_error(ctx.client().reset(), Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED)
}

fn test_token_expiration_clears_authenticated_get_assertion(ctx: &mut TestContext) -> TestResult {
    let proto = ctx.preferred_pin_protocol();
    let rp_id = "tok-exp-auth-ga.example.com";
    for i in 0u8..3 {
        make_rk_with_pin(
            ctx,
            proto,
            rp_id,
            PublicKeyCredentialUserEntity::new(vec![i]),
        )?;
    }

    let token = ctx.get_pin_uv_auth_token(proto, PERM_GA, Some(rp_id))?;
    ctx.wait_ms(20_000);

    let mut get = GetAssertionRequest::minimal(rp_id);
    get.options = GetAssertionOptions {
        up: Some(false),
        uv: None,
    };
    get.pin_uv_auth_param = Some(authenticate_token(&token, &get.client_data_hash, proto));
    get.pin_uv_auth_protocol = Some(proto);
    ctx.client().get_assertion(get)?;

    ctx.wait_before_timeout(10_000, 2_000);
    ctx.client().get_next_assertion()?;

    ctx.wait_past_timeout(2_000);
    expect_ctap2_error(
        ctx.client().get_next_assertion(),
        Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED,
    )?;

    ctx.cleanup_rp_if_usb(rp_id)?;
    Ok(())
}

fn test_token_expiration_preserves_unauthenticated_get_assertion(
    ctx: &mut TestContext,
) -> TestResult {
    let proto = ctx.preferred_pin_protocol();
    let rp_id = "tok-exp-unauth-ga.example.com";
    for i in 0u8..3 {
        make_rk_with_pin(
            ctx,
            proto,
            rp_id,
            PublicKeyCredentialUserEntity::new(vec![i]),
        )?;
    }

    let _token = ctx.get_pin_uv_auth_token(proto, PERM_GA, Some(rp_id))?;
    ctx.wait_ms(20_000);

    let mut get = GetAssertionRequest::minimal(rp_id);
    get.options = GetAssertionOptions {
        up: Some(false),
        uv: Some(false),
    };
    ctx.client().get_assertion(get)?;

    if ctx.is_software() {
        ctx.wait_ms(10_000);
    } else {
        ctx.wait_ms(11_500);
    }
    ctx.client().get_next_assertion()?;

    ctx.cleanup_rp_if_usb(rp_id)?;
    Ok(())
}

fn test_check_user_presence(ctx: &mut TestContext) -> TestResult {
    ctx.with_touch(None, |c| c.selection())?;
    Ok(())
}

fn test_check_user_presence_timeout(ctx: &mut TestContext) -> TestResult {
    let res = ctx.with_up_timeout(|c| c.selection());
    expect_ctap2_error(res, Ctap2StatusCode::CTAP2_ERR_USER_ACTION_TIMEOUT)
}

fn test_channel_interleaving(ctx: &mut TestContext) -> TestResult {
    let rp_id = "chan-interleave.example.com";
    for i in 0u8..3 {
        ctx.with_touch(None, |c| {
            c.make_credential(MakeCredentialRequest::minimal(rp_id, vec![i]))
        })?;
    }

    let cid1 = ctx.client().cid();
    let mut get = GetAssertionRequest::minimal(rp_id);
    get.options = GetAssertionOptions {
        up: Some(false),
        uv: Some(false),
    };
    ctx.client().get_assertion(get)?;
    ctx.client().get_next_assertion()?;

    let cid2 = ctx.client().allocate_cid(Endpoint::MainHid)?;
    check_ne!(cid1, cid2);
    let raw = ctx.client().send_cbor_on_channel(
        Endpoint::MainHid,
        cid2,
        vec![CTAP2_CMD_GET_NEXT_ASSERTION],
    )?;
    check_eq!(raw.status(), Some(Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED));

    expect_ctap2_error(
        ctx.client().get_next_assertion(),
        Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED,
    )
}

fn malformed_command_clears_pending_reset(ctx: &mut TestContext) -> TestResult {
    for command in [&[][..], &[0xFF][..], &[0x0C, 0xFF][..]] {
        ctx.replug()?;
        let raw = ctx.client().send_cbor_raw(command.to_vec())?;
        check_ne!(raw.status_byte, Ctap2StatusCode::CTAP2_OK as u8);
        expect_ctap2_error(ctx.client().reset(), Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED)?;
    }
    Ok(())
}

fn reset_survives_failed_make_credential(ctx: &mut TestContext) -> TestResult {
    ctx.replug()?;
    let mut req = MakeCredentialRequest::minimal("reset-survives-mc.example.com", vec![0x1D]);
    req.pub_key_cred_params = vec![];
    expect_ctap2_error(
        ctx.client().make_credential(req),
        Ctap2StatusCode::CTAP2_ERR_UNSUPPORTED_ALGORITHM,
    )?;
    ctx.with_touch(None, |c| c.reset())?;
    Ok(())
}

fn reset_survives_user_presence_cancellation(ctx: &mut TestContext) -> TestResult {
    ctx.replug()?;
    let cid = ctx.client().cid();
    let res = ctx.with_cancel(Endpoint::MainHid, cid, |c| c.reset());
    expect_ctap2_error(res, Ctap2StatusCode::CTAP2_ERR_KEEPALIVE_CANCEL)?;
    ctx.with_touch(None, |c| c.reset())?;
    Ok(())
}
