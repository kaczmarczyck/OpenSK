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

use crate::ctap::crypto::{authenticate_token, sha256, verify_es256};
use crate::ctap::status::Ctap2StatusCode;
use crate::ctap::types::{
    AUTH_FLAG_AT, AUTH_FLAG_UP, AUTH_FLAG_UV, BIO_MODALITY_FINGERPRINT, BioEnrollmentRequest,
    BioEnrollmentResponse, BioEnrollmentSubCommand, ClientPinRequest, ClientPinSubCommand,
    ConfigRequest, ConfigSubCommand, GetAssertionOptions, GetAssertionRequest, LargeBlobsRequest,
    MakeCredentialRequest, MakeCredentialResponse, PERM_BE, PERM_GA, PERM_MC, PinProtocolVersion,
    TemplateInfo,
};
use crate::ctap::{ClientError, CtapClient};
use crate::customization::DeviceProfile;
use crate::hid::transport::{BioExpectation, ReplugMode};
use crate::runner::{Phase, Requirements, TestContext, TestError, TestResult, TestSpec};
use crate::{check, check_eq, check_ne};
use sk_cbor::{Value, cbor_map};

const ENROLL_TIMEOUT_MS: u64 = 10_000;
const TRUNCATED_HASH_LEN: usize = 16;

fn require_large_blobs(profile: &DeviceProfile) -> Option<&'static str> {
    (!profile.supports_large_blobs()).then_some("device does not support LargeBlobs")
}

pub fn tests() -> Vec<TestSpec> {
    vec![
        TestSpec {
            id: "bio::test_modality",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_modality,
        },
        TestSpec {
            id: "bio::test_sensor_info",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_sensor_info,
        },
        TestSpec {
            id: "bio::test_enumerate_enrollments_no_fingerprint",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_enumerate_enrollments_no_fingerprint,
        },
        TestSpec {
            id: "bio::test_enumerate_enrollments_no_pin",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_enumerate_enrollments_no_pin,
        },
        TestSpec {
            id: "bio::test_enumerate_enrollments",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_enumerate_enrollments,
        },
        TestSpec {
            id: "bio::test_enrollment_cycle",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_enrollment_cycle,
        },
        TestSpec {
            id: "bio::test_enroll_second_fingerprint",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_enroll_second_fingerprint,
        },
        TestSpec {
            id: "bio::test_enrollment_database_full",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_enrollment_database_full,
        },
        TestSpec {
            id: "bio::test_enroll_capture_rejects_wrong_template_id",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_enroll_capture_rejects_wrong_template_id,
        },
        TestSpec {
            id: "bio::test_cancel_enrollment",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_cancel_enrollment,
        },
        TestSpec {
            id: "bio::test_set_friendly_name_with_unknown_key",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_set_friendly_name_with_unknown_key,
        },
        TestSpec {
            id: "bio::test_perform_built_in_uv",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: Some(|c| c.preferred_platform_uv_attempts = 2),
            run: test_perform_built_in_uv,
        },
        TestSpec {
            id: "bio::test_perform_built_in_uv_unenrolled",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                bio_fail: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: Some(|c| c.preferred_platform_uv_attempts = 2),
            run: test_perform_built_in_uv_unenrolled,
        },
        TestSpec {
            id: "bio::test_perform_built_in_uv_unenrolled_internal_retry",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                bio_fail: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_perform_built_in_uv_unenrolled_internal_retry,
        },
        TestSpec {
            id: "bio::test_perform_built_in_uv_timeout",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                bio_fail: true,
                no_touch: true,
                slow: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_perform_built_in_uv_timeout,
        },
        TestSpec {
            id: "bio::test_uv_count_since_last_pin_entry",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                bio_fail: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: Some(|c| c.preferred_platform_uv_attempts = 2),
            run: test_uv_count_since_last_pin_entry,
        },
        TestSpec {
            id: "bio::test_uv_retries",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                bio_fail: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: Some(|c| c.preferred_platform_uv_attempts = 2),
            run: test_uv_retries,
        },
        TestSpec {
            id: "bio::test_process_get_uv_retries_v1",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                pin_protocol_v1: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_get_uv_retries_v1,
        },
        TestSpec {
            id: "bio::test_process_get_uv_retries_v2",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                pin_protocol_v2: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_get_uv_retries_v2,
        },
        TestSpec {
            id: "bio::test_process_get_pin_uv_auth_token_using_uv_with_permissions_v1",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                pin_protocol_v1: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_get_pin_uv_auth_token_using_uv_with_permissions_v1,
        },
        TestSpec {
            id: "bio::test_process_get_pin_uv_auth_token_using_uv_with_permissions_v2",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                pin_protocol_v2: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_get_pin_uv_auth_token_using_uv_with_permissions_v2,
        },
        TestSpec {
            id: "bio::test_verify_pin_hash_enc_resets_uv_count",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_verify_pin_hash_enc_resets_uv_count,
        },
        TestSpec {
            id: "bio::test_get_info_uv_count_since_last_pin_entry",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_get_info_uv_count_since_last_pin_entry,
        },
        TestSpec {
            id: "bio::test_process_make_credential_cached_up",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                verify_no_up: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_make_credential_cached_up,
        },
        TestSpec {
            id: "bio::test_process_get_assertion_cached_up",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                verify_no_up: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_get_assertion_cached_up,
        },
        TestSpec {
            id: "bio::test_process_get_assertion_up_through_fingerprint",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                verify_no_up: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_get_assertion_up_through_fingerprint,
        },
        TestSpec {
            id: "bio::test_process_make_credential_with_uv_token_v1",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                pin_protocol_v1: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_make_credential_with_uv_token_v1,
        },
        TestSpec {
            id: "bio::test_process_make_credential_with_uv_token_v2",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                pin_protocol_v2: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_make_credential_with_uv_token_v2,
        },
        TestSpec {
            id: "bio::test_process_get_assertion_with_uv_token_v1",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                pin_protocol_v1: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_get_assertion_with_uv_token_v1,
        },
        TestSpec {
            id: "bio::test_process_get_assertion_with_uv_token_v2",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                pin_protocol_v2: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_get_assertion_with_uv_token_v2,
        },
        TestSpec {
            id: "bio::test_process_toggle_always_uv_with_uv_method_without_token",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                config_command: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_toggle_always_uv_with_uv_method_without_token,
        },
        TestSpec {
            id: "bio::test_process_command_commit_with_uv_method_without_token",
            suite: "bio",
            phase: Phase::Bio,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                mutates_state: true,
                profile_check: Some(require_large_blobs),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_command_commit_with_uv_method_without_token,
        },
        TestSpec {
            id: "bio::test_reset_removes_fingerprints",
            suite: "bio",
            phase: Phase::Destructive,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                touch: true,
                replug: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_reset_removes_fingerprints,
        },
        TestSpec {
            id: "bio::test_perform_built_in_uv_pin_blocked",
            suite: "bio",
            phase: Phase::Destructive,
            requires: Requirements {
                bio: true,
                bio_touch: true,
                touch: true,
                replug: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_perform_built_in_uv_pin_blocked,
        },
    ]
}

fn expect_ctap2_err<T: std::fmt::Debug>(
    res: Result<T, ClientError>,
    expected: Ctap2StatusCode,
) -> TestResult {
    match res {
        Err(ClientError::Ctap2(actual)) => {
            check_eq!(actual, expected);
            Ok(())
        }
        other => Err(TestError(format!(
            "expected CTAP2 error {expected}, got {other:?}"
        ))),
    }
}

fn wrong_pin(active_pin: &[u8]) -> Vec<u8> {
    if active_pin == b"9999" {
        b"8888".to_vec()
    } else {
        b"9999".to_vec()
    }
}

fn bio_command(
    client: &mut CtapClient,
    protocol: PinProtocolVersion,
    token: &[u8],
    sub_command: BioEnrollmentSubCommand,
    sub_command_params: Option<Value>,
) -> Result<Option<BioEnrollmentResponse>, ClientError> {
    let auth =
        CtapClient::bio_auth_param(token, protocol, sub_command, sub_command_params.as_ref())?;
    client.bio_enrollment(BioEnrollmentRequest {
        modality: Some(BIO_MODALITY_FINGERPRINT),
        sub_command: Some(sub_command),
        sub_command_params,
        pin_uv_auth_protocol: Some(protocol),
        pin_uv_auth_param: Some(auth),
        get_modality: None,
    })
}

fn cancel_enrollment(
    client: &mut CtapClient,
) -> Result<Option<BioEnrollmentResponse>, ClientError> {
    client.bio_enrollment(BioEnrollmentRequest {
        modality: Some(BIO_MODALITY_FINGERPRINT),
        sub_command: Some(BioEnrollmentSubCommand::CancelCurrentEnrollment),
        sub_command_params: None,
        pin_uv_auth_protocol: None,
        pin_uv_auth_param: None,
        get_modality: None,
    })
}

fn cleanup_fingerprints(ctx: &mut TestContext) -> TestResult {
    let info = ctx.client().get_info()?;
    if info.option("bioEnroll") == Some(true) && info.option("clientPin") == Some(true) {
        let proto = ctx.preferred_pin_protocol();
        let pin = ctx.active_pin().to_vec();
        ctx.client().remove_all_fingerprints(proto, &pin)?;
    }
    Ok(())
}

fn with_bio_cleanup(
    ctx: &mut TestContext,
    rp_id: Option<&str>,
    f: impl FnOnce(&mut TestContext) -> TestResult,
) -> TestResult {
    cleanup_fingerprints(ctx)?;
    let result = f(ctx);
    if result.is_err() {
        let _ = cancel_enrollment(ctx.client());
    }
    let fp_cleanup = cleanup_fingerprints(ctx);
    let rp_cleanup = match rp_id {
        Some(rp) => ctx.cleanup_rp_if_usb(rp),
        None => Ok(()),
    };
    result?;
    fp_cleanup?;
    rp_cleanup
}

fn enroll_one(ctx: &mut TestContext, proto: PinProtocolVersion) -> TestResult<Vec<u8>> {
    let token = ctx.get_pin_uv_auth_token(proto, PERM_BE, None)?;
    Ok(ctx.client().enroll_fingerprint(proto, &token)?)
}

fn make_resident_cred_via_uv(
    ctx: &mut TestContext,
    proto: PinProtocolVersion,
    rp_id: &str,
    user_id: Vec<u8>,
) -> TestResult<MakeCredentialResponse> {
    let token = ctx.with_bio(BioExpectation::Match, None, |c| {
        c.get_pin_uv_auth_token_using_uv(proto, PERM_MC, Some(rp_id))
    })?;
    let mut req = MakeCredentialRequest::minimal(rp_id, user_id);
    req.pin_uv_auth_param = Some(authenticate_token(&token, &req.client_data_hash, proto));
    req.pin_uv_auth_protocol = Some(proto);
    Ok(ctx.client().make_credential(req)?)
}

fn test_modality(ctx: &mut TestContext) -> TestResult {
    let resp = ctx
        .client()
        .bio_enrollment(BioEnrollmentRequest {
            modality: None,
            sub_command: None,
            sub_command_params: None,
            pin_uv_auth_protocol: None,
            pin_uv_auth_param: None,
            get_modality: Some(true),
        })?
        .ok_or("getModality returned empty response")?;
    let expected = BioEnrollmentResponse {
        modality: Some(BIO_MODALITY_FINGERPRINT),
        ..Default::default()
    };
    check_eq!(resp, expected);
    Ok(())
}

fn test_sensor_info(ctx: &mut TestContext) -> TestResult {
    let resp = ctx.client().get_bio_sensor_info()?;
    check_eq!(resp.modality, Some(BIO_MODALITY_FINGERPRINT));
    check!(
        matches!(resp.fingerprint_kind, Some(1 | 2)),
        "unexpected fingerprint_kind: {:?}",
        resp.fingerprint_kind
    );
    check!(
        resp.max_capture_samples_required_for_enroll
            .is_some_and(|n| n > 0),
        "expected positive max_capture_samples_required_for_enroll, got {:?}",
        resp.max_capture_samples_required_for_enroll
    );
    check_eq!(
        resp.max_template_friendly_name,
        Some(ctx.profile().customization.max_template_friendly_name as u64)
    );
    check_eq!(resp.template_id, None);
    check_eq!(resp.last_enroll_sample_status, None);
    check_eq!(resp.remaining_samples, None);
    check_eq!(resp.template_infos, None);
    Ok(())
}

fn test_enumerate_enrollments_no_fingerprint(ctx: &mut TestContext) -> TestResult {
    with_bio_cleanup(ctx, None, |ctx| {
        let proto = ctx.preferred_pin_protocol();
        let token = ctx.get_pin_uv_auth_token(proto, PERM_BE, None)?;
        let res = bio_command(
            ctx.client(),
            proto,
            &token,
            BioEnrollmentSubCommand::EnumerateEnrollments,
            None,
        );
        expect_ctap2_err(res, Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION)
    })
}

fn test_enumerate_enrollments_no_pin(ctx: &mut TestContext) -> TestResult {
    with_bio_cleanup(ctx, None, |ctx| {
        let proto = ctx.preferred_pin_protocol();
        enroll_one(ctx, proto)?;

        let res = ctx.client().bio_enrollment(BioEnrollmentRequest {
            modality: Some(BIO_MODALITY_FINGERPRINT),
            sub_command: Some(BioEnrollmentSubCommand::EnumerateEnrollments),
            sub_command_params: None,
            pin_uv_auth_protocol: Some(proto),
            pin_uv_auth_param: None,
            get_modality: None,
        });
        expect_ctap2_err(res, Ctap2StatusCode::CTAP2_ERR_PUAT_REQUIRED)
    })
}

fn test_enumerate_enrollments(ctx: &mut TestContext) -> TestResult {
    with_bio_cleanup(ctx, None, |ctx| {
        let proto = ctx.preferred_pin_protocol();
        let token = ctx.get_pin_uv_auth_token(proto, PERM_BE, None)?;
        let template_id = ctx.client().enroll_fingerprint(proto, &token)?;

        let resp = bio_command(
            ctx.client(),
            proto,
            &token,
            BioEnrollmentSubCommand::EnumerateEnrollments,
            None,
        )?
        .ok_or("EnumerateEnrollments returned empty response")?;
        let expected = BioEnrollmentResponse {
            template_infos: Some(vec![TemplateInfo {
                template_id,
                template_friendly_name: None,
            }]),
            ..Default::default()
        };
        check_eq!(resp, expected);
        Ok(())
    })
}

fn test_enrollment_cycle(ctx: &mut TestContext) -> TestResult {
    with_bio_cleanup(ctx, None, |ctx| {
        let proto = ctx.preferred_pin_protocol();
        let token = ctx.get_pin_uv_auth_token(proto, PERM_BE, None)?;
        let template_id = ctx.client().enroll_fingerprint(proto, &token)?;

        let enumerated = bio_command(
            ctx.client(),
            proto,
            &token,
            BioEnrollmentSubCommand::EnumerateEnrollments,
            None,
        )?
        .ok_or("EnumerateEnrollments returned empty response")?;
        check_eq!(
            enumerated.template_infos,
            Some(vec![TemplateInfo {
                template_id: template_id.clone(),
                template_friendly_name: None,
            }])
        );

        let unknown_id = if template_id == [0xAA; 32] {
            vec![0xBB; 32]
        } else {
            vec![0xAA; 32]
        };
        let bad_rename = bio_command(
            ctx.client(),
            proto,
            &token,
            BioEnrollmentSubCommand::SetFriendlyName,
            Some(cbor_map! {
                0x01 => unknown_id.clone(),
                0x02 => "Wrong",
            }),
        );
        expect_ctap2_err(bad_rename, Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION)?;

        let rename_resp = bio_command(
            ctx.client(),
            proto,
            &token,
            BioEnrollmentSubCommand::SetFriendlyName,
            Some(cbor_map! {
                0x01 => template_id.clone(),
                0x02 => "Name",
            }),
        )?;
        check_eq!(rename_resp, None);

        if ctx.is_software() && *ctx.replug_mode() != ReplugMode::None {
            ctx.replug()?;
        }
        let uv_token = ctx.with_bio(BioExpectation::Match, None, |c| {
            c.get_pin_uv_auth_token_using_uv(proto, PERM_BE, None)
        })?;

        let enumerated = bio_command(
            ctx.client(),
            proto,
            &uv_token,
            BioEnrollmentSubCommand::EnumerateEnrollments,
            None,
        )?
        .ok_or("EnumerateEnrollments returned empty response")?;
        check_eq!(
            enumerated.template_infos,
            Some(vec![TemplateInfo {
                template_id: template_id.clone(),
                template_friendly_name: Some(String::from("Name")),
            }])
        );

        let bad_remove = bio_command(
            ctx.client(),
            proto,
            &uv_token,
            BioEnrollmentSubCommand::RemoveEnrollment,
            Some(cbor_map! { 0x01 => unknown_id }),
        );
        expect_ctap2_err(bad_remove, Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION)?;

        let remove_resp = bio_command(
            ctx.client(),
            proto,
            &uv_token,
            BioEnrollmentSubCommand::RemoveEnrollment,
            Some(cbor_map! { 0x01 => template_id }),
        )?;
        check_eq!(remove_resp, None);

        let after_remove = bio_command(
            ctx.client(),
            proto,
            &uv_token,
            BioEnrollmentSubCommand::EnumerateEnrollments,
            None,
        );
        expect_ctap2_err(after_remove, Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION)
    })
}

fn test_enroll_second_fingerprint(ctx: &mut TestContext) -> TestResult {
    with_bio_cleanup(ctx, None, |ctx| {
        let proto = ctx.preferred_pin_protocol();
        let token = ctx.get_pin_uv_auth_token(proto, PERM_BE, None)?;
        let first_id = ctx.client().enroll_fingerprint(proto, &token)?;
        let token = ctx.get_pin_uv_auth_token(proto, PERM_BE, None)?;
        let second_id = ctx.client().enroll_fingerprint(proto, &token)?;
        check_ne!(first_id, second_id);

        let rename_resp = bio_command(
            ctx.client(),
            proto,
            &token,
            BioEnrollmentSubCommand::SetFriendlyName,
            Some(cbor_map! {
                0x01 => second_id.clone(),
                0x02 => "Second",
            }),
        )?;
        check_eq!(rename_resp, None);

        let token = if ctx.is_software() && *ctx.replug_mode() != ReplugMode::None {
            ctx.replug()?;
            ctx.get_pin_uv_auth_token(proto, PERM_BE, None)?
        } else {
            token
        };

        let listed = bio_command(
            ctx.client(),
            proto,
            &token,
            BioEnrollmentSubCommand::EnumerateEnrollments,
            None,
        )?
        .ok_or("EnumerateEnrollments returned empty response")?
        .template_infos
        .ok_or("EnumerateEnrollments missing template_infos")?;
        check_eq!(listed.len(), 2);
        check!(listed.contains(&TemplateInfo {
            template_id: first_id.clone(),
            template_friendly_name: None,
        }));
        check!(listed.contains(&TemplateInfo {
            template_id: second_id.clone(),
            template_friendly_name: Some(String::from("Second")),
        }));

        let remove_second = bio_command(
            ctx.client(),
            proto,
            &token,
            BioEnrollmentSubCommand::RemoveEnrollment,
            Some(cbor_map! { 0x01 => second_id }),
        )?;
        check_eq!(remove_second, None);

        let uv_token = ctx.with_bio(
            BioExpectation::Match,
            Some("Touch fingerprint sensor with the FIRST enrolled finger."),
            |c| c.get_pin_uv_auth_token_using_uv(proto, PERM_BE, None),
        )?;

        let remove_first = bio_command(
            ctx.client(),
            proto,
            &uv_token,
            BioEnrollmentSubCommand::RemoveEnrollment,
            Some(cbor_map! { 0x01 => first_id }),
        )?;
        check_eq!(remove_first, None);
        Ok(())
    })
}

fn test_enrollment_database_full(ctx: &mut TestContext) -> TestResult {
    with_bio_cleanup(ctx, None, |ctx| {
        let proto = ctx.preferred_pin_protocol();
        let mut enrolled = Vec::new();
        let mut hit_full = false;
        for _ in 0..20 {
            let token = ctx.get_pin_uv_auth_token(proto, PERM_BE, None)?;
            match ctx.client().enroll_fingerprint(proto, &token) {
                Ok(id) => enrolled.push(id),
                Err(ClientError::Ctap2(Ctap2StatusCode::CTAP2_ERR_FP_DATABASE_FULL)) => {
                    hit_full = true;
                    break;
                }
                Err(e) => return Err(e.into()),
            }
        }
        check!(
            hit_full,
            "expected CTAP2_ERR_FP_DATABASE_FULL within 20 enrollments"
        );
        check!(!enrolled.is_empty());

        let token = ctx.with_bio(BioExpectation::Match, None, |c| {
            c.get_pin_uv_auth_token_using_uv(proto, PERM_BE, None)
        })?;
        let listed = bio_command(
            ctx.client(),
            proto,
            &token,
            BioEnrollmentSubCommand::EnumerateEnrollments,
            None,
        )?
        .ok_or("EnumerateEnrollments returned empty response")?
        .template_infos
        .ok_or("EnumerateEnrollments missing template_infos")?;
        check_eq!(listed.len(), enrolled.len());

        for id in enrolled {
            let token = ctx.get_pin_uv_auth_token(proto, PERM_BE, None)?;
            bio_command(
                ctx.client(),
                proto,
                &token,
                BioEnrollmentSubCommand::RemoveEnrollment,
                Some(cbor_map! { 0x01 => id }),
            )?;
        }
        let token = ctx.get_pin_uv_auth_token(proto, PERM_BE, None)?;
        let res = bio_command(
            ctx.client(),
            proto,
            &token,
            BioEnrollmentSubCommand::EnumerateEnrollments,
            None,
        );
        expect_ctap2_err(res, Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION)
    })
}

fn test_enroll_capture_rejects_wrong_template_id(ctx: &mut TestContext) -> TestResult {
    with_bio_cleanup(ctx, None, |ctx| {
        let proto = ctx.preferred_pin_protocol();
        let token = ctx.get_pin_uv_auth_token(proto, PERM_BE, None)?;
        let begin_resp = ctx
            .with_bio(
                BioExpectation::Match,
                Some("Place finger on sensor to start enrollment."),
                |c| {
                    bio_command(
                        c,
                        proto,
                        &token,
                        BioEnrollmentSubCommand::EnrollBegin,
                        Some(cbor_map! { 0x03 => ENROLL_TIMEOUT_MS }),
                    )
                },
            )?
            .ok_or("EnrollBegin returned empty response")?;
        let template_id = begin_resp
            .template_id
            .ok_or("EnrollBegin missing template_id")?;
        let mut remaining = begin_resp
            .remaining_samples
            .ok_or("EnrollBegin missing remaining_samples")?;
        check!(remaining > 0, "expected remaining_samples > 0");

        let wrong_id = if template_id == [0xFF; 32] {
            vec![0xFE; 32]
        } else {
            vec![0xFF; 32]
        };
        let wrong_res = bio_command(
            ctx.client(),
            proto,
            &token,
            BioEnrollmentSubCommand::EnrollCaptureNextSample,
            Some(cbor_map! {
                0x01 => wrong_id,
                0x03 => ENROLL_TIMEOUT_MS,
            }),
        );
        expect_ctap2_err(wrong_res, Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?;

        while remaining > 0 {
            let next = ctx
                .with_bio(
                    BioExpectation::Match,
                    Some("Lift and place finger again for next enrollment sample."),
                    |c| {
                        bio_command(
                            c,
                            proto,
                            &token,
                            BioEnrollmentSubCommand::EnrollCaptureNextSample,
                            Some(cbor_map! {
                                0x01 => template_id.clone(),
                                0x03 => ENROLL_TIMEOUT_MS,
                            }),
                        )
                    },
                )?
                .ok_or("EnrollCaptureNextSample returned empty response")?;
            remaining = next.remaining_samples.unwrap_or(0);
        }

        let reuse_res = bio_command(
            ctx.client(),
            proto,
            &token,
            BioEnrollmentSubCommand::EnrollCaptureNextSample,
            Some(cbor_map! {
                0x01 => template_id,
                0x03 => ENROLL_TIMEOUT_MS,
            }),
        );
        expect_ctap2_err(reuse_res, Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)
    })
}

fn test_cancel_enrollment(ctx: &mut TestContext) -> TestResult {
    with_bio_cleanup(ctx, None, |ctx| {
        let proto = ctx.preferred_pin_protocol();
        let token = ctx.get_pin_uv_auth_token(proto, PERM_BE, None)?;
        let begin_resp = ctx
            .with_bio(
                BioExpectation::Match,
                Some("Place finger on sensor to start enrollment (will be cancelled)."),
                |c| {
                    bio_command(
                        c,
                        proto,
                        &token,
                        BioEnrollmentSubCommand::EnrollBegin,
                        Some(cbor_map! { 0x03 => ENROLL_TIMEOUT_MS }),
                    )
                },
            )?
            .ok_or("EnrollBegin returned empty response")?;
        let template_id = begin_resp
            .template_id
            .ok_or("EnrollBegin missing template_id")?;
        check!(
            begin_resp.remaining_samples.unwrap_or(0) > 0,
            "expected remaining_samples > 0 before cancel"
        );

        let cancel_resp = cancel_enrollment(ctx.client())?;
        check_eq!(cancel_resp, None);

        let enum_res = bio_command(
            ctx.client(),
            proto,
            &token,
            BioEnrollmentSubCommand::EnumerateEnrollments,
            None,
        );
        expect_ctap2_err(enum_res, Ctap2StatusCode::CTAP2_ERR_INVALID_OPTION)?;

        let capture_res = bio_command(
            ctx.client(),
            proto,
            &token,
            BioEnrollmentSubCommand::EnrollCaptureNextSample,
            Some(cbor_map! {
                0x01 => template_id,
                0x03 => ENROLL_TIMEOUT_MS,
            }),
        );
        expect_ctap2_err(capture_res, Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?;

        let new_id = ctx.client().enroll_fingerprint(proto, &token)?;
        let enumerated = bio_command(
            ctx.client(),
            proto,
            &token,
            BioEnrollmentSubCommand::EnumerateEnrollments,
            None,
        )?
        .ok_or("EnumerateEnrollments returned empty response")?;
        check_eq!(
            enumerated.template_infos,
            Some(vec![TemplateInfo {
                template_id: new_id,
                template_friendly_name: None,
            }])
        );
        Ok(())
    })
}

fn test_set_friendly_name_with_unknown_key(ctx: &mut TestContext) -> TestResult {
    with_bio_cleanup(ctx, None, |ctx| {
        let proto = ctx.preferred_pin_protocol();
        let token = ctx.get_pin_uv_auth_token(proto, PERM_BE, None)?;
        let template_id = ctx.client().enroll_fingerprint(proto, &token)?;

        let sub_command_params = cbor_map! {
            0x01 => template_id.clone(),
            0x02 => "Name",
            0x10 => "future parameter",
        };
        let resp = bio_command(
            ctx.client(),
            proto,
            &token,
            BioEnrollmentSubCommand::SetFriendlyName,
            Some(sub_command_params),
        )?;
        check_eq!(resp, None);

        let enumerated = bio_command(
            ctx.client(),
            proto,
            &token,
            BioEnrollmentSubCommand::EnumerateEnrollments,
            None,
        )?
        .ok_or("EnumerateEnrollments returned empty response")?;
        check_eq!(
            enumerated.template_infos,
            Some(vec![TemplateInfo {
                template_id,
                template_friendly_name: Some(String::from("Name")),
            }])
        );
        Ok(())
    })
}

fn test_perform_built_in_uv(ctx: &mut TestContext) -> TestResult {
    let rp_id = "bio-uv.example.com";
    with_bio_cleanup(ctx, Some(rp_id), |ctx| {
        let proto = ctx.preferred_pin_protocol();
        enroll_one(ctx, proto)?;
        make_resident_cred_via_uv(ctx, proto, rp_id, vec![0x1D])?;

        let token = ctx.with_bio(BioExpectation::Match, None, |c| {
            c.get_pin_uv_auth_token_using_uv(proto, PERM_GA, Some(rp_id))
        })?;
        check_eq!(token.len(), 32);

        let mut get_req = GetAssertionRequest::minimal(rp_id);
        get_req.options = GetAssertionOptions {
            up: Some(true),
            uv: Some(true),
        };
        let get_resp = ctx.with_bio(BioExpectation::Match, None, |c| c.get_assertion(get_req))?;
        let auth = get_resp.parse_auth_data()?;
        check_eq!(auth.flags, AUTH_FLAG_UP | AUTH_FLAG_UV);
        Ok(())
    })
}

fn test_perform_built_in_uv_unenrolled(ctx: &mut TestContext) -> TestResult {
    with_bio_cleanup(ctx, None, |ctx| {
        let proto = ctx.preferred_pin_protocol();
        let res = ctx
            .client()
            .get_pin_uv_auth_token_using_uv(proto, PERM_GA, Some("example.com"));
        expect_ctap2_err(res, Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED)?;

        enroll_one(ctx, proto)?;
        let res = ctx.with_bio(BioExpectation::NoMatch, None, |c| {
            c.get_pin_uv_auth_token_using_uv(proto, PERM_GA, Some("example.com"))
        });
        expect_ctap2_err(res, Ctap2StatusCode::CTAP2_ERR_UV_INVALID)
    })
}

fn test_perform_built_in_uv_unenrolled_internal_retry(ctx: &mut TestContext) -> TestResult {
    let rp_id = "bio-uv-retry.example.com";
    with_bio_cleanup(ctx, Some(rp_id), |ctx| {
        let proto = ctx.preferred_pin_protocol();
        enroll_one(ctx, proto)?;
        make_resident_cred_via_uv(ctx, proto, rp_id, vec![0x1D])?;

        let retries_before = ctx.client().get_uv_retries(proto)?;
        let mut get_req = GetAssertionRequest::minimal(rp_id);
        get_req.options = GetAssertionOptions {
            up: Some(true),
            uv: Some(true),
        };
        let res = ctx.with_bio(BioExpectation::NoMatch, None, |c| c.get_assertion(get_req));
        if ctx.is_software() {
            let expected = if ctx
                .profile()
                .customization
                .max_uv_attempts_for_internal_retries
                == ctx.profile().customization.max_uv_retries
            {
                Ctap2StatusCode::CTAP2_ERR_PIN_BLOCKED
            } else {
                Ctap2StatusCode::CTAP2_ERR_UV_INVALID
            };
            expect_ctap2_err(res, expected)?;
        } else {
            match res {
                Err(ClientError::Ctap2(
                    Ctap2StatusCode::CTAP2_ERR_UV_INVALID
                    | Ctap2StatusCode::CTAP2_ERR_PIN_BLOCKED
                    | Ctap2StatusCode::CTAP2_ERR_UV_BLOCKED,
                )) => {}
                other => {
                    return Err(TestError(format!(
                        "expected UV_INVALID/PIN_BLOCKED/UV_BLOCKED, got {other:?}"
                    )));
                }
            }
        }
        let retries_after = ctx.client().get_uv_retries(proto)?;
        check!(
            retries_after < retries_before,
            "expected uv_retries to decrease (before={retries_before}, after={retries_after})"
        );
        Ok(())
    })
}

fn test_perform_built_in_uv_timeout(ctx: &mut TestContext) -> TestResult {
    with_bio_cleanup(ctx, None, |ctx| {
        let proto = ctx.preferred_pin_protocol();
        enroll_one(ctx, proto)?;
        let retries_before = ctx.client().get_uv_retries(proto)?;

        let res = ctx.with_bio(BioExpectation::Timeout, None, |c| {
            c.get_pin_uv_auth_token_using_uv(proto, PERM_GA, Some("example.com"))
        });
        expect_ctap2_err(res, Ctap2StatusCode::CTAP2_ERR_USER_ACTION_TIMEOUT)?;

        let retries_after = ctx.client().get_uv_retries(proto)?;
        check_eq!(retries_after, retries_before);
        Ok(())
    })
}

fn test_uv_count_since_last_pin_entry(ctx: &mut TestContext) -> TestResult {
    with_bio_cleanup(ctx, None, |ctx| {
        let proto = ctx.preferred_pin_protocol();
        enroll_one(ctx, proto)?;
        check_eq!(
            ctx.client().get_info()?.uv_count_since_last_pin_entry,
            Some(0)
        );

        let res = ctx.with_bio(BioExpectation::NoMatch, None, |c| {
            c.get_pin_uv_auth_token_using_uv(proto, PERM_GA, Some("example.com"))
        });
        expect_ctap2_err(res, Ctap2StatusCode::CTAP2_ERR_UV_INVALID)?;
        check_eq!(
            ctx.client().get_info()?.uv_count_since_last_pin_entry,
            Some(1)
        );

        ctx.with_bio(BioExpectation::Match, None, |c| {
            c.get_pin_uv_auth_token_using_uv(proto, PERM_GA, Some("example.com"))
        })?;
        check_eq!(
            ctx.client().get_info()?.uv_count_since_last_pin_entry,
            Some(2)
        );
        Ok(())
    })
}

fn test_uv_retries(ctx: &mut TestContext) -> TestResult {
    with_bio_cleanup(ctx, None, |ctx| {
        let proto = ctx.preferred_pin_protocol();
        enroll_one(ctx, proto)?;
        let max_retries = ctx.client().get_uv_retries(proto)?;
        check!(max_retries > 0);

        let mut remaining = max_retries;
        let mut blocked = false;
        for _ in 0..32 {
            let res = ctx.with_bio(BioExpectation::NoMatch, None, |c| {
                c.get_pin_uv_auth_token_using_uv(proto, PERM_GA, Some("example.com"))
            });
            let next_remaining = ctx.client().get_uv_retries(proto)?;
            check!(
                next_remaining < remaining,
                "expected uv_retries to decrease from {remaining}, got {next_remaining}"
            );
            remaining = next_remaining;
            match res {
                Err(ClientError::Ctap2(Ctap2StatusCode::CTAP2_ERR_UV_INVALID)) => {
                    check!(remaining > 0);
                }
                Err(ClientError::Ctap2(Ctap2StatusCode::CTAP2_ERR_UV_BLOCKED)) => {
                    check_eq!(remaining, 0);
                    blocked = true;
                    break;
                }
                other => {
                    return Err(TestError(format!(
                        "expected UV_INVALID or UV_BLOCKED, got {other:?}"
                    )));
                }
            }
        }
        check!(blocked, "UV was not blocked within 32 mismatches");

        let blocked_res =
            ctx.client()
                .get_pin_uv_auth_token_using_uv(proto, PERM_GA, Some("example.com"));
        expect_ctap2_err(blocked_res, Ctap2StatusCode::CTAP2_ERR_UV_BLOCKED)?;
        check_eq!(ctx.client().get_uv_retries(proto)?, 0);

        let pin = ctx.active_pin().to_vec();
        ctx.client().get_pin_token(proto, &pin)?;
        check_eq!(ctx.client().get_uv_retries(proto)?, max_retries);
        Ok(())
    })
}

fn helper_get_uv_retries(ctx: &mut TestContext, proto: PinProtocolVersion) -> TestResult {
    let resp = ctx
        .client()
        .client_pin(ClientPinRequest {
            pin_uv_auth_protocol: proto,
            sub_command: ClientPinSubCommand::GetUvRetries,
            key_agreement: None,
            pin_uv_auth_param: None,
            new_pin_enc: None,
            pin_hash_enc: None,
            permissions: None,
            permissions_rp_id: None,
        })?
        .ok_or("GetUvRetries returned empty response")?;
    check_eq!(resp.key_agreement, None);
    check_eq!(resp.pin_uv_auth_token, None);
    check_eq!(resp.retries, None);
    check_eq!(resp.power_cycle_state, None);
    let retries = resp.uv_retries.ok_or("GetUvRetries missing uv_retries")?;
    check!(retries > 0);
    if !ctx.is_shared_session() {
        check_eq!(retries, ctx.profile().customization.max_uv_retries as u64);
    }
    Ok(())
}

fn test_process_get_uv_retries_v1(ctx: &mut TestContext) -> TestResult {
    helper_get_uv_retries(ctx, PinProtocolVersion::V1)
}

fn test_process_get_uv_retries_v2(ctx: &mut TestContext) -> TestResult {
    helper_get_uv_retries(ctx, PinProtocolVersion::V2)
}

fn helper_get_pin_uv_auth_token_using_uv_with_permissions(
    ctx: &mut TestContext,
    proto: PinProtocolVersion,
) -> TestResult {
    with_bio_cleanup(ctx, None, |ctx| {
        ctx.ensure_pin(proto)?;
        let res = ctx.client().get_pin_uv_auth_token_using_uv(
            proto,
            PERM_MC | PERM_GA,
            Some("example.com"),
        );
        expect_ctap2_err(res, Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED)?;

        enroll_one(ctx, proto)?;

        let token = ctx.with_bio(BioExpectation::Match, None, |c| {
            c.get_pin_uv_auth_token_using_uv(proto, PERM_MC | PERM_GA, Some("example.com"))
        })?;
        check_eq!(token.len(), 32);

        let zero_perm =
            ctx.client()
                .get_pin_uv_auth_token_using_uv(proto, 0x00, Some("example.com"));
        expect_ctap2_err(zero_perm, Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?;

        let missing_rp =
            ctx.client()
                .get_pin_uv_auth_token_using_uv(proto, PERM_MC | PERM_GA, None);
        expect_ctap2_err(missing_rp, Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)
    })
}

fn test_process_get_pin_uv_auth_token_using_uv_with_permissions_v1(
    ctx: &mut TestContext,
) -> TestResult {
    helper_get_pin_uv_auth_token_using_uv_with_permissions(ctx, PinProtocolVersion::V1)
}

fn test_process_get_pin_uv_auth_token_using_uv_with_permissions_v2(
    ctx: &mut TestContext,
) -> TestResult {
    helper_get_pin_uv_auth_token_using_uv_with_permissions(ctx, PinProtocolVersion::V2)
}

fn test_verify_pin_hash_enc_resets_uv_count(ctx: &mut TestContext) -> TestResult {
    with_bio_cleanup(ctx, None, |ctx| {
        let proto = ctx.preferred_pin_protocol();
        enroll_one(ctx, proto)?;

        ctx.with_bio(BioExpectation::Match, None, |c| {
            c.get_pin_uv_auth_token_using_uv(proto, PERM_GA, Some("example.com"))
        })?;
        check_eq!(
            ctx.client().get_info()?.uv_count_since_last_pin_entry,
            Some(1)
        );

        let active = ctx.active_pin().to_vec();
        let bad = wrong_pin(&active);
        let bad_res = ctx.client().get_pin_token(proto, &bad);
        expect_ctap2_err(bad_res, Ctap2StatusCode::CTAP2_ERR_PIN_INVALID)?;
        check_eq!(
            ctx.client().get_info()?.uv_count_since_last_pin_entry,
            Some(1)
        );

        ctx.client().get_pin_token(proto, &active)?;
        check_eq!(
            ctx.client().get_info()?.uv_count_since_last_pin_entry,
            Some(0)
        );
        Ok(())
    })
}

fn test_get_info_uv_count_since_last_pin_entry(ctx: &mut TestContext) -> TestResult {
    with_bio_cleanup(ctx, None, |ctx| {
        let proto = ctx.preferred_pin_protocol();
        enroll_one(ctx, proto)?;

        ctx.with_bio(BioExpectation::Match, None, |c| {
            c.get_pin_uv_auth_token_using_uv(proto, PERM_GA, Some("example.com"))
        })?;
        let count = ctx.client().get_info()?.uv_count_since_last_pin_entry;
        check!(
            count.is_some_and(|c| c >= 1),
            "expected uv_count_since_last_pin_entry >= 1, got {count:?}"
        );
        Ok(())
    })
}

fn test_process_make_credential_cached_up(ctx: &mut TestContext) -> TestResult {
    let rp_id = "bio-mc-cached-up.example.com";
    with_bio_cleanup(ctx, Some(rp_id), |ctx| {
        let proto = ctx.preferred_pin_protocol();
        enroll_one(ctx, proto)?;

        let token = ctx.with_bio(BioExpectation::Match, None, |c| {
            c.get_pin_uv_auth_token_using_uv(proto, PERM_MC, Some(rp_id))
        })?;
        let mut req = MakeCredentialRequest::minimal(rp_id, vec![0x1D]);
        req.pin_uv_auth_param = Some(authenticate_token(&token, &req.client_data_hash, proto));
        req.pin_uv_auth_protocol = Some(proto);

        let resp = ctx.with_no_up_expected(|c| Ok(c.make_credential(req)?))?;
        let auth = resp.parse_auth_data()?;
        check_eq!(auth.flags, AUTH_FLAG_AT | AUTH_FLAG_UV | AUTH_FLAG_UP);
        Ok(())
    })
}

fn test_process_get_assertion_cached_up(ctx: &mut TestContext) -> TestResult {
    let rp_id = "bio-ga-cached-up.example.com";
    with_bio_cleanup(ctx, Some(rp_id), |ctx| {
        let proto = ctx.preferred_pin_protocol();
        enroll_one(ctx, proto)?;
        make_resident_cred_via_uv(ctx, proto, rp_id, vec![0x1D])?;

        let token = ctx.with_bio(BioExpectation::Match, None, |c| {
            c.get_pin_uv_auth_token_using_uv(proto, PERM_GA, Some(rp_id))
        })?;
        let mut req = GetAssertionRequest::minimal(rp_id);
        req.options = GetAssertionOptions {
            up: Some(true),
            uv: Some(false),
        };
        req.pin_uv_auth_param = Some(authenticate_token(&token, &req.client_data_hash, proto));
        req.pin_uv_auth_protocol = Some(proto);

        let first = ctx.with_no_up_expected(|c| Ok(c.get_assertion(req.clone())?))?;
        let auth = first.parse_auth_data()?;
        check_eq!(auth.flags, AUTH_FLAG_UP | AUTH_FLAG_UV);
        check_eq!(
            first.user.as_ref().map(|u| u.id.as_slice()),
            Some(&[0x1D][..])
        );

        let second = ctx.with_no_up_expected(|c| Ok(c.get_assertion(req)))?;
        expect_ctap2_err(second, Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_INVALID)
    })
}

fn test_process_get_assertion_up_through_fingerprint(ctx: &mut TestContext) -> TestResult {
    let rp_id = "bio-ga-up-fp.example.com";
    with_bio_cleanup(ctx, Some(rp_id), |ctx| {
        let proto = ctx.preferred_pin_protocol();
        enroll_one(ctx, proto)?;
        make_resident_cred_via_uv(ctx, proto, rp_id, vec![0x1D])?;

        let mut req = GetAssertionRequest::minimal(rp_id);
        req.options = GetAssertionOptions {
            up: Some(true),
            uv: Some(true),
        };
        let resp = ctx.with_no_up_expected(|c| {
            c.set_bio_expectation(
                BioExpectation::Match,
                Some("Touch the FINGERPRINT sensor with an enrolled finger (do NOT press button)."),
            );
            Ok(c.get_assertion(req)?)
        })?;
        let auth = resp.parse_auth_data()?;
        check_eq!(auth.flags, AUTH_FLAG_UP | AUTH_FLAG_UV);
        check_eq!(
            resp.user.as_ref().map(|u| u.id.as_slice()),
            Some(&[0x1D][..])
        );
        Ok(())
    })
}

fn helper_make_credential_with_uv_token(
    ctx: &mut TestContext,
    proto: PinProtocolVersion,
    rp_id: &str,
) -> TestResult {
    with_bio_cleanup(ctx, Some(rp_id), |ctx| {
        enroll_one(ctx, proto)?;
        let resp = make_resident_cred_via_uv(ctx, proto, rp_id, vec![0x1D])?;
        check_eq!(resp.fmt, "packed");
        let auth = resp.parse_auth_data()?;
        check_eq!(auth.rp_id_hash, sha256(rp_id.as_bytes()));
        check_eq!(auth.flags, AUTH_FLAG_AT | AUTH_FLAG_UV | AUTH_FLAG_UP);
        let acd = auth
            .attested_credential_data
            .ok_or("MakeCredential missing attested credential data")?;
        check!(!acd.credential_id.is_empty());
        if ctx.profile().customization.is_opensk {
            check_eq!(acd.credential_id.len(), 32);
        }
        Ok(())
    })
}

fn test_process_make_credential_with_uv_token_v1(ctx: &mut TestContext) -> TestResult {
    helper_make_credential_with_uv_token(ctx, PinProtocolVersion::V1, "bio-mc-uv-v1.example.com")
}

fn test_process_make_credential_with_uv_token_v2(ctx: &mut TestContext) -> TestResult {
    helper_make_credential_with_uv_token(ctx, PinProtocolVersion::V2, "bio-mc-uv-v2.example.com")
}

fn helper_get_assertion_with_uv_token(
    ctx: &mut TestContext,
    proto: PinProtocolVersion,
    rp_id: &str,
) -> TestResult {
    with_bio_cleanup(ctx, Some(rp_id), |ctx| {
        enroll_one(ctx, proto)?;
        let make_resp = make_resident_cred_via_uv(ctx, proto, rp_id, vec![0x1D])?;
        let make_auth = make_resp.parse_auth_data()?;
        let pub_key = make_auth
            .attested_credential_data
            .ok_or("missing attested credential data")?
            .credential_public_key;

        let token = ctx.with_bio(BioExpectation::Match, None, |c| {
            c.get_pin_uv_auth_token_using_uv(proto, PERM_GA, Some(rp_id))
        })?;
        let mut req = GetAssertionRequest::minimal(rp_id);
        req.options = GetAssertionOptions {
            up: Some(true),
            uv: Some(false),
        };
        req.pin_uv_auth_param = Some(authenticate_token(&token, &req.client_data_hash, proto));
        req.pin_uv_auth_protocol = Some(proto);
        let client_data_hash = req.client_data_hash.clone();

        let resp = ctx.client().get_assertion(req)?;
        let auth = resp.parse_auth_data()?;
        check_eq!(auth.rp_id_hash, sha256(rp_id.as_bytes()));
        check_eq!(auth.flags, AUTH_FLAG_UP | AUTH_FLAG_UV);
        check_eq!(
            resp.user.as_ref().map(|u| u.id.as_slice()),
            Some(&[0x1D][..])
        );

        let mut signed = resp.auth_data.clone();
        signed.extend_from_slice(&client_data_hash);
        verify_es256(
            pub_key.x.as_deref().ok_or("COSE key missing x")?,
            pub_key.y.as_deref().ok_or("COSE key missing y")?,
            &signed,
            &resp.signature,
        )?;
        Ok(())
    })
}

fn test_process_get_assertion_with_uv_token_v1(ctx: &mut TestContext) -> TestResult {
    helper_get_assertion_with_uv_token(ctx, PinProtocolVersion::V1, "bio-ga-uv-v1.example.com")
}

fn test_process_get_assertion_with_uv_token_v2(ctx: &mut TestContext) -> TestResult {
    helper_get_assertion_with_uv_token(ctx, PinProtocolVersion::V2, "bio-ga-uv-v2.example.com")
}

fn test_process_toggle_always_uv_with_uv_method_without_token(ctx: &mut TestContext) -> TestResult {
    with_bio_cleanup(ctx, None, |ctx| {
        let proto = ctx.preferred_pin_protocol();
        let always_uv_before = ctx.client().get_info()?.option("alwaysUv");
        enroll_one(ctx, proto)?;

        let res = ctx.client().authenticator_config(ConfigRequest {
            sub_command: ConfigSubCommand::ToggleAlwaysUv,
            sub_command_params: None,
            pin_uv_auth_protocol: None,
            pin_uv_auth_param: None,
        });
        expect_ctap2_err(res, Ctap2StatusCode::CTAP2_ERR_PUAT_REQUIRED)?;
        check_eq!(
            ctx.client().get_info()?.option("alwaysUv"),
            always_uv_before
        );
        Ok(())
    })
}

fn test_process_command_commit_with_uv_method_without_token(ctx: &mut TestContext) -> TestResult {
    with_bio_cleanup(ctx, None, |ctx| {
        let proto = ctx.preferred_pin_protocol();
        enroll_one(ctx, proto)?;

        const BLOB_LEN: usize = 20;
        const DATA_LEN: usize = BLOB_LEN - TRUNCATED_HASH_LEN;
        let mut large_blob = vec![0x1B; DATA_LEN];
        large_blob.extend_from_slice(&sha256(&large_blob)[..TRUNCATED_HASH_LEN]);

        let res = ctx.client().large_blobs(LargeBlobsRequest {
            get: None,
            set: Some(large_blob),
            offset: 0,
            length: Some(BLOB_LEN),
            pin_uv_auth_param: None,
            pin_uv_auth_protocol: None,
        });
        expect_ctap2_err(res, Ctap2StatusCode::CTAP2_ERR_PUAT_REQUIRED)
    })
}

fn test_reset_removes_fingerprints(ctx: &mut TestContext) -> TestResult {
    ctx.ensure_factory_clean()?;
    let proto = ctx.preferred_pin_protocol();
    cleanup_fingerprints(ctx)?;
    enroll_one(ctx, proto)?;

    let info = ctx.client().get_info()?;
    check_eq!(info.option("bioEnroll"), Some(true));
    check_eq!(info.option("uv"), Some(true));

    ctx.with_bio(BioExpectation::Match, None, |c| {
        c.get_pin_uv_auth_token_using_uv(proto, PERM_GA, Some("example.com"))
    })?;

    ctx.replug()?;
    ctx.with_touch(Some("Touch button to confirm AuthenticatorReset."), |c| {
        c.reset()
    })?;

    let info_after = ctx.client().get_info()?;
    check_eq!(info_after.option("bioEnroll"), Some(false));
    check_eq!(info_after.option("uv"), Some(false));
    check_eq!(info_after.option("clientPin"), Some(false));

    let res = ctx
        .client()
        .get_pin_uv_auth_token_using_uv(proto, PERM_GA, Some("example.com"));
    expect_ctap2_err(res, Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED)
}

fn test_perform_built_in_uv_pin_blocked(ctx: &mut TestContext) -> TestResult {
    ctx.ensure_factory_clean()?;
    let proto = ctx.preferred_pin_protocol();
    cleanup_fingerprints(ctx)?;
    enroll_one(ctx, proto)?;

    let initial_uv_retries = ctx.client().get_uv_retries(proto)?;
    check!(initial_uv_retries > 0);

    let bad = wrong_pin(ctx.active_pin());
    let mut blocked = false;
    for _ in 0..32 {
        match ctx.client().get_pin_token(proto, &bad) {
            Err(ClientError::Ctap2(Ctap2StatusCode::CTAP2_ERR_PIN_INVALID)) => {
                check_eq!(ctx.client().get_uv_retries(proto)?, initial_uv_retries);
            }
            Err(ClientError::Ctap2(Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_BLOCKED)) => {
                check_eq!(ctx.client().get_uv_retries(proto)?, initial_uv_retries);
                ctx.replug()?;
            }
            Err(ClientError::Ctap2(Ctap2StatusCode::CTAP2_ERR_PIN_BLOCKED)) => {
                blocked = true;
                break;
            }
            other => {
                return Err(TestError(format!(
                    "expected PIN_INVALID/PIN_AUTH_BLOCKED/PIN_BLOCKED, got {other:?}"
                )));
            }
        }
    }
    check!(blocked, "PIN was not blocked within 32 mismatches");
    if ctx.profile().customization.is_opensk {
        check_eq!(ctx.client().get_uv_retries(proto)?, 0);
    }

    let check_res = (|| -> TestResult {
        let uv_res =
            ctx.client()
                .get_pin_uv_auth_token_using_uv(proto, PERM_GA, Some("example.com"));
        expect_ctap2_err(uv_res, Ctap2StatusCode::CTAP2_ERR_UV_BLOCKED)?;
        check_eq!(ctx.client().get_uv_retries(proto)?, 0);
        Ok(())
    })();

    ctx.reset_device()?;
    check_eq!(ctx.client().get_uv_retries(proto)?, initial_uv_retries);
    check_res
}
