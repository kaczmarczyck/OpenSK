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

use crate::ctap::crypto::{authenticate_token, sha256};
use crate::ctap::status::Ctap2StatusCode;
use crate::ctap::types::{
    CredentialManagementRequest, CredentialManagementResponse, CredentialManagementSubCommand,
    MakeCredentialRequest, MakeCredentialResponse, PERM_CM, PERM_MC, PinProtocolVersion,
    PublicKeyCredentialDescriptor, PublicKeyCredentialParameter, PublicKeyCredentialUserEntity,
    SignatureAlgorithm,
};
use crate::ctap::{ClientError, CtapClient};
use crate::customization::DeviceProfile;
use crate::runner::{Phase, Requirements, TestContext, TestResult, TestSpec};
use crate::{check, check_eq, check_ne};
use sk_cbor::{Value, cbor_array_vec, cbor_map};
use std::collections::BTreeSet;

fn require_cred_mgmt(profile: &DeviceProfile) -> Option<&'static str> {
    (!profile.supports_cred_mgmt()).then_some("device does not support CredentialManagement")
}

pub fn tests() -> Vec<TestSpec> {
    vec![
        TestSpec {
            id: "cred_mgmt::test_process_get_creds_metadata_v1",
            suite: "cred_mgmt",
            phase: Phase::SharedPin,
            requires: Requirements {
                pin_protocol_v1: true,
                touch: true,
                mutates_state: true,
                profile_check: Some(require_cred_mgmt),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_get_creds_metadata_v1,
        },
        TestSpec {
            id: "cred_mgmt::test_process_get_creds_metadata_v2",
            suite: "cred_mgmt",
            phase: Phase::SharedPin,
            requires: Requirements {
                pin_protocol_v2: true,
                touch: true,
                mutates_state: true,
                profile_check: Some(require_cred_mgmt),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_get_creds_metadata_v2,
        },
        TestSpec {
            id: "cred_mgmt::test_process_enumerate_rps_with_uv",
            suite: "cred_mgmt",
            phase: Phase::SharedPin,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                profile_check: Some(require_cred_mgmt),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_enumerate_rps_with_uv,
        },
        TestSpec {
            id: "cred_mgmt::test_process_enumerate_rps_completeness",
            suite: "cred_mgmt",
            phase: Phase::SharedPin,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                profile_check: Some(require_cred_mgmt),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_enumerate_rps_completeness,
        },
        TestSpec {
            id: "cred_mgmt::test_process_enumerate_credentials_with_uv",
            suite: "cred_mgmt",
            phase: Phase::SharedPin,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                profile_check: Some(require_cred_mgmt),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_enumerate_credentials_with_uv,
        },
        TestSpec {
            id: "cred_mgmt::enumerate_es384_credential_public_key",
            suite: "cred_mgmt",
            phase: Phase::SharedPin,
            requires: Requirements {
                es384: true,
                touch: true,
                mutates_state: true,
                profile_check: Some(require_cred_mgmt),
                ..Default::default()
            },
            software_customization: None,
            run: enumerate_es384_credential_public_key,
        },
        TestSpec {
            id: "cred_mgmt::test_process_delete_credential",
            suite: "cred_mgmt",
            phase: Phase::SharedPin,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                profile_check: Some(require_cred_mgmt),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_delete_credential,
        },
        TestSpec {
            id: "cred_mgmt::test_process_delete_credential_with_unknown_transport",
            suite: "cred_mgmt",
            phase: Phase::SharedPin,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                profile_check: Some(require_cred_mgmt),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_delete_credential_with_unknown_transport,
        },
        TestSpec {
            id: "cred_mgmt::test_process_update_user_information",
            suite: "cred_mgmt",
            phase: Phase::SharedPin,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                profile_check: Some(require_cred_mgmt),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_update_user_information,
        },
        TestSpec {
            id: "cred_mgmt::test_process_update_user_information_truncates_long_names",
            suite: "cred_mgmt",
            phase: Phase::SharedPin,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                profile_check: Some(require_cred_mgmt),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_update_user_information_truncates_long_names,
        },
        TestSpec {
            id: "cred_mgmt::test_process_credential_management_invalid_pin_uv_auth_param",
            suite: "cred_mgmt",
            phase: Phase::SharedPin,
            requires: Requirements {
                mutates_state: true,
                profile_check: Some(require_cred_mgmt),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_credential_management_invalid_pin_uv_auth_param,
        },
        TestSpec {
            id: "cred_mgmt::test_process_delete_credential_with_unknown_entries",
            suite: "cred_mgmt",
            phase: Phase::SharedPin,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                profile_check: Some(require_cred_mgmt),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_delete_credential_with_unknown_entries,
        },
        TestSpec {
            id: "cred_mgmt::test_process_delete_credential_with_unknown_type",
            suite: "cred_mgmt",
            phase: Phase::SharedPin,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                profile_check: Some(require_cred_mgmt),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_delete_credential_with_unknown_type,
        },
        TestSpec {
            id: "cred_mgmt::test_process_delete_credential_checks_auth_before_parameters",
            suite: "cred_mgmt",
            phase: Phase::SharedPin,
            requires: Requirements {
                mutates_state: true,
                profile_check: Some(require_cred_mgmt),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_delete_credential_checks_auth_before_parameters,
        },
        TestSpec {
            id: "cred_mgmt::test_process_credential_management_unknown_subcommand",
            suite: "cred_mgmt",
            phase: Phase::Stateless,
            requires: Requirements {
                profile_check: Some(require_cred_mgmt),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_credential_management_unknown_subcommand,
        },
        TestSpec {
            id: "cred_mgmt::test_credential_management_timeout",
            suite: "cred_mgmt",
            phase: Phase::SharedPin,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                slow: true,
                profile_check: Some(require_cred_mgmt),
                ..Default::default()
            },
            software_customization: None,
            run: test_credential_management_timeout,
        },
        TestSpec {
            id: "cred_mgmt::test_token_expiration_clears_enumerate_rps",
            suite: "cred_mgmt",
            phase: Phase::SharedPin,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                slow: true,
                profile_check: Some(require_cred_mgmt),
                ..Default::default()
            },
            software_customization: None,
            run: test_token_expiration_clears_enumerate_rps,
        },
        TestSpec {
            id: "cred_mgmt::test_token_expiration_clears_enumerate_credentials",
            suite: "cred_mgmt",
            phase: Phase::SharedPin,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                slow: true,
                profile_check: Some(require_cred_mgmt),
                ..Default::default()
            },
            software_customization: None,
            run: test_token_expiration_clears_enumerate_credentials,
        },
    ]
}

fn zero_auth_param(protocol: PinProtocolVersion) -> Vec<u8> {
    match protocol {
        PinProtocolVersion::V1 => vec![0u8; 16],
        PinProtocolVersion::V2 => vec![0u8; 32],
    }
}

fn make_rk(
    ctx: &mut TestContext,
    protocol: PinProtocolVersion,
    rp_id: &str,
    user: PublicKeyCredentialUserEntity,
    alg: SignatureAlgorithm,
) -> TestResult<MakeCredentialResponse> {
    let token = ctx.get_pin_uv_auth_token(protocol, PERM_MC, Some(rp_id))?;
    let mut req = MakeCredentialRequest::minimal(rp_id, user.id.clone());
    req.user = user;
    req.pub_key_cred_params = vec![PublicKeyCredentialParameter::public_key(alg)];
    req.pin_uv_auth_param = Some(authenticate_token(&token, &req.client_data_hash, protocol));
    req.pin_uv_auth_protocol = Some(protocol);
    Ok(ctx.with_touch(None, |c| c.make_credential(req))?)
}

fn extract_cred_id(resp: &MakeCredentialResponse) -> TestResult<Vec<u8>> {
    let auth_data = resp.parse_auth_data()?;
    let cred_data = auth_data
        .attested_credential_data
        .ok_or("MakeCredential response missing attested credential data")?;
    Ok(cred_data.credential_id)
}

fn cred_mgmt_auth(
    ctx: &mut TestContext,
    token: &[u8],
    protocol: PinProtocolVersion,
    sub_command: CredentialManagementSubCommand,
    sub_command_params: Option<Value>,
) -> Result<Option<CredentialManagementResponse>, ClientError> {
    let auth = CtapClient::cred_mgmt_auth_param(
        token,
        protocol,
        sub_command,
        sub_command_params.as_ref(),
    )?;
    ctx.client()
        .credential_management(CredentialManagementRequest {
            sub_command,
            sub_command_params,
            pin_uv_auth_protocol: Some(protocol),
            pin_uv_auth_param: Some(auth),
        })
}

fn cred_mgmt_next(
    ctx: &mut TestContext,
    sub_command: CredentialManagementSubCommand,
) -> Result<Option<CredentialManagementResponse>, ClientError> {
    ctx.client()
        .credential_management(CredentialManagementRequest {
            sub_command,
            sub_command_params: None,
            pin_uv_auth_protocol: None,
            pin_uv_auth_param: None,
        })
}

fn with_rp_cleanup(
    ctx: &mut TestContext,
    rp_ids: &[&str],
    f: impl FnOnce(&mut TestContext) -> TestResult,
) -> TestResult {
    let result = f(ctx);
    let cleanup = (|| -> TestResult {
        for rp_id in rp_ids {
            ctx.cleanup_rp_if_usb(rp_id)?;
        }
        Ok(())
    })();
    result.and(cleanup)
}

fn check_ctap2_err<T: std::fmt::Debug>(
    result: Result<T, ClientError>,
    expected: Ctap2StatusCode,
) -> TestResult {
    match result {
        Err(ClientError::Ctap2(actual)) => {
            check_eq!(actual, expected);
            Ok(())
        }
        Err(other) => Err(format!("expected CTAP2 error {expected}, got {other}").into()),
        Ok(val) => Err(format!("expected CTAP2 error {expected}, got Ok({val:?})").into()),
    }
}

fn helper_get_creds_metadata(ctx: &mut TestContext, protocol: PinProtocolVersion) -> TestResult {
    let rp_id = "cm-metadata.example.com";
    let token = ctx.get_pin_uv_auth_token(protocol, PERM_CM, None)?;
    let before = cred_mgmt_auth(
        ctx,
        &token,
        protocol,
        CredentialManagementSubCommand::GetCredsMetadata,
        None,
    )?
    .ok_or("GetCredsMetadata returned empty response")?;
    let before_existing = before
        .existing_resident_credentials_count
        .ok_or("missing existing_resident_credentials_count")?;
    let before_remaining = before
        .max_possible_remaining_resident_credentials_count
        .ok_or("missing max_possible_remaining_resident_credentials_count")?;
    check!(before_remaining > 0);
    if !ctx.is_shared_session() {
        check_eq!(before_existing, 0);
    }

    with_rp_cleanup(ctx, &[rp_id], |ctx| {
        make_rk(
            ctx,
            protocol,
            rp_id,
            PublicKeyCredentialUserEntity::new(vec![0x01]),
            SignatureAlgorithm::Es256,
        )?;
        let token = ctx.get_pin_uv_auth_token(protocol, PERM_CM, None)?;
        let after = cred_mgmt_auth(
            ctx,
            &token,
            protocol,
            CredentialManagementSubCommand::GetCredsMetadata,
            None,
        )?
        .ok_or("GetCredsMetadata returned empty response")?;
        check_eq!(
            after.existing_resident_credentials_count,
            Some(before_existing + 1)
        );
        check_eq!(
            after.max_possible_remaining_resident_credentials_count,
            Some(before_remaining - 1)
        );
        Ok(())
    })
}

fn test_process_get_creds_metadata_v1(ctx: &mut TestContext) -> TestResult {
    helper_get_creds_metadata(ctx, PinProtocolVersion::V1)
}

fn test_process_get_creds_metadata_v2(ctx: &mut TestContext) -> TestResult {
    helper_get_creds_metadata(ctx, PinProtocolVersion::V2)
}

fn test_process_enumerate_rps_with_uv(ctx: &mut TestContext) -> TestResult {
    let protocol = ctx.preferred_pin_protocol();
    let rp1 = "cm-enum-rp1.example.com";
    let rp2 = "cm-enum-rp2.example.com";

    with_rp_cleanup(ctx, &[rp1, rp2], |ctx| {
        for rp_id in [rp1, rp2] {
            make_rk(
                ctx,
                protocol,
                rp_id,
                PublicKeyCredentialUserEntity::new(vec![0x01]),
                SignatureAlgorithm::Es256,
            )?;
        }

        let token = ctx.get_pin_uv_auth_token(protocol, PERM_CM, None)?;
        let first = cred_mgmt_auth(
            ctx,
            &token,
            protocol,
            CredentialManagementSubCommand::EnumerateRpsBegin,
            None,
        )?
        .ok_or("EnumerateRpsBegin returned empty response")?;
        let total_rps = first.total_rps.ok_or("missing total_rps")?;
        if !ctx.is_shared_session() {
            check_eq!(total_rps, 2);
        } else {
            check!(total_rps >= 2);
        }

        let mut seen = BTreeSet::new();
        let first_rp = first.rp.ok_or("missing rp")?.id;
        check_eq!(first.rp_id_hash, Some(sha256(first_rp.as_bytes()).to_vec()));
        seen.insert(first_rp);

        for _ in 1..total_rps {
            let next = cred_mgmt_next(ctx, CredentialManagementSubCommand::EnumerateRpsGetNextRp)?
                .ok_or("EnumerateRpsGetNextRp returned empty response")?;
            check_eq!(next.total_rps, None);
            let rp_id = next.rp.ok_or("missing rp")?.id;
            check_eq!(next.rp_id_hash, Some(sha256(rp_id.as_bytes()).to_vec()));
            check!(seen.insert(rp_id));
        }
        check!(seen.contains(rp1));
        check!(seen.contains(rp2));

        let extra = cred_mgmt_next(ctx, CredentialManagementSubCommand::EnumerateRpsGetNextRp);
        check_ctap2_err(extra, Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED)
    })
}

fn test_process_enumerate_rps_completeness(ctx: &mut TestContext) -> TestResult {
    let protocol = ctx.preferred_pin_protocol();
    let num_rps = ctx.scale_count(20, 4);
    let rp_ids: Vec<String> = (0..num_rps)
        .map(|i| format!("cm-complete-{i}.example.com"))
        .collect();
    let rp_refs: Vec<&str> = rp_ids.iter().map(String::as_str).collect();

    with_rp_cleanup(ctx, &rp_refs, |ctx| {
        for rp_id in &rp_ids {
            make_rk(
                ctx,
                protocol,
                rp_id,
                PublicKeyCredentialUserEntity::new(vec![0x01]),
                SignatureAlgorithm::Es256,
            )?;
        }

        let token = ctx.get_pin_uv_auth_token(protocol, PERM_CM, None)?;
        let first = cred_mgmt_auth(
            ctx,
            &token,
            protocol,
            CredentialManagementSubCommand::EnumerateRpsBegin,
            None,
        )?
        .ok_or("EnumerateRpsBegin returned empty response")?;
        let total_rps = first.total_rps.ok_or("missing total_rps")?;
        if !ctx.is_shared_session() {
            check_eq!(total_rps, num_rps as u64);
        } else {
            check!(total_rps >= num_rps as u64);
        }

        let mut seen = BTreeSet::new();
        let first_rp = first.rp.ok_or("missing rp")?.id;
        check_eq!(first.rp_id_hash, Some(sha256(first_rp.as_bytes()).to_vec()));
        seen.insert(first_rp);

        for _ in 1..total_rps {
            let next = cred_mgmt_next(ctx, CredentialManagementSubCommand::EnumerateRpsGetNextRp)?
                .ok_or("EnumerateRpsGetNextRp returned empty response")?;
            check_eq!(next.total_rps, None);
            let rp_id = next.rp.ok_or("missing rp")?.id;
            check_eq!(next.rp_id_hash, Some(sha256(rp_id.as_bytes()).to_vec()));
            check!(seen.insert(rp_id));
        }

        for rp_id in &rp_ids {
            check!(seen.contains(rp_id));
        }

        let extra = cred_mgmt_next(ctx, CredentialManagementSubCommand::EnumerateRpsGetNextRp);
        check_ctap2_err(extra, Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED)
    })
}

fn test_process_enumerate_credentials_with_uv(ctx: &mut TestContext) -> TestResult {
    let protocol = ctx.preferred_pin_protocol();
    let rp_id = "cm-enum-creds.example.com";

    with_rp_cleanup(ctx, &[rp_id], |ctx| {
        let user1 = PublicKeyCredentialUserEntity {
            id: vec![0x01],
            name: Some("name".to_string()),
            display_name: Some("display_name".to_string()),
            icon: Some("icon".to_string()),
        };
        let user2 = PublicKeyCredentialUserEntity {
            id: vec![0x02],
            name: Some("user2".to_string()),
            display_name: Some("User Two".to_string()),
            icon: Some("icon2".to_string()),
        };
        make_rk(ctx, protocol, rp_id, user1, SignatureAlgorithm::Es256)?;
        make_rk(ctx, protocol, rp_id, user2, SignatureAlgorithm::Es256)?;

        let token = ctx.get_pin_uv_auth_token(protocol, PERM_CM, None)?;
        let params = cbor_map! { 0x01 => sha256(rp_id.as_bytes()).to_vec() };
        let first = cred_mgmt_auth(
            ctx,
            &token,
            protocol,
            CredentialManagementSubCommand::EnumerateCredentialsBegin,
            Some(params),
        )?
        .ok_or("EnumerateCredentialsBegin returned empty response")?;
        check_eq!(first.total_credentials, Some(2));
        let first_user = first.user.ok_or("missing user")?;
        let first_cred_id = first.credential_id.ok_or("missing credential_id")?.id;
        let first_pk = first.public_key.ok_or("missing public_key")?;

        let second = cred_mgmt_next(
            ctx,
            CredentialManagementSubCommand::EnumerateCredentialsGetNextCredential,
        )?
        .ok_or("EnumerateCredentialsGetNextCredential returned empty response")?;
        check_eq!(second.total_credentials, None);
        let second_user = second.user.ok_or("missing user")?;
        let second_cred_id = second.credential_id.ok_or("missing credential_id")?.id;
        let second_pk = second.public_key.ok_or("missing public_key")?;

        check_ne!(first_cred_id, second_cred_id);
        check_ne!(first_user.id, second_user.id);
        check_ne!(first_pk, second_pk);

        let extra = cred_mgmt_next(
            ctx,
            CredentialManagementSubCommand::EnumerateCredentialsGetNextCredential,
        );
        check_ctap2_err(extra, Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED)
    })
}

fn enumerate_es384_credential_public_key(ctx: &mut TestContext) -> TestResult {
    let protocol = ctx.preferred_pin_protocol();
    let rp_id = "cm-es384.example.com";

    with_rp_cleanup(ctx, &[rp_id], |ctx| {
        let make_resp = make_rk(
            ctx,
            protocol,
            rp_id,
            PublicKeyCredentialUserEntity::new(vec![0x01]),
            SignatureAlgorithm::Es384,
        )?;
        let expected_pk = make_resp
            .parse_auth_data()?
            .attested_credential_data
            .ok_or("missing attested credential data")?
            .credential_public_key;

        let token = ctx.get_pin_uv_auth_token(protocol, PERM_CM, None)?;
        let params = cbor_map! { 0x01 => sha256(rp_id.as_bytes()).to_vec() };
        let resp = cred_mgmt_auth(
            ctx,
            &token,
            protocol,
            CredentialManagementSubCommand::EnumerateCredentialsBegin,
            Some(params),
        )?
        .ok_or("EnumerateCredentialsBegin returned empty response")?;
        let pk = resp.public_key.ok_or("missing public_key")?;
        check_eq!(pk.kty, 2);
        check_eq!(pk.alg, -35);
        check_eq!(pk.crv, Some(2));
        check_eq!(pk, expected_pk);
        Ok(())
    })
}

fn test_process_delete_credential(ctx: &mut TestContext) -> TestResult {
    let protocol = ctx.preferred_pin_protocol();
    let rp_id = "cm-delete.example.com";

    with_rp_cleanup(ctx, &[rp_id], |ctx| {
        let make_resp = make_rk(
            ctx,
            protocol,
            rp_id,
            PublicKeyCredentialUserEntity::new(vec![0x01]),
            SignatureAlgorithm::Es256,
        )?;
        let cred_id = extract_cred_id(&make_resp)?;
        let token = ctx.get_pin_uv_auth_token(protocol, PERM_CM, None)?;
        let params = cbor_map! { 0x02 => PublicKeyCredentialDescriptor::public_key(cred_id) };

        let first = cred_mgmt_auth(
            ctx,
            &token,
            protocol,
            CredentialManagementSubCommand::DeleteCredential,
            Some(params.clone()),
        )?;
        check_eq!(first, None);

        let second = cred_mgmt_auth(
            ctx,
            &token,
            protocol,
            CredentialManagementSubCommand::DeleteCredential,
            Some(params),
        );
        check_ctap2_err(second, Ctap2StatusCode::CTAP2_ERR_NO_CREDENTIALS)
    })
}

fn test_process_delete_credential_with_unknown_transport(ctx: &mut TestContext) -> TestResult {
    let protocol = ctx.preferred_pin_protocol();
    let rp_id = "cm-delete-transport.example.com";

    for transports in [vec!["usb"], vec!["usb", "smart-card"]] {
        with_rp_cleanup(ctx, &[rp_id], |ctx| {
            let make_resp = make_rk(
                ctx,
                protocol,
                rp_id,
                PublicKeyCredentialUserEntity::new(vec![0x01]),
                SignatureAlgorithm::Es256,
            )?;
            let cred_id = extract_cred_id(&make_resp)?;
            let token = ctx.get_pin_uv_auth_token(protocol, PERM_CM, None)?;
            let params = cbor_map! {
                0x02 => cbor_map! {
                    "id" => cred_id,
                    "type" => "public-key",
                    "transports" => cbor_array_vec!(transports),
                },
            };

            let resp = cred_mgmt_auth(
                ctx,
                &token,
                protocol,
                CredentialManagementSubCommand::DeleteCredential,
                Some(params),
            )?;
            check_eq!(resp, None);

            let enum_params = cbor_map! { 0x01 => sha256(rp_id.as_bytes()).to_vec() };
            let enum_res = cred_mgmt_auth(
                ctx,
                &token,
                protocol,
                CredentialManagementSubCommand::EnumerateCredentialsBegin,
                Some(enum_params),
            );
            check_ctap2_err(enum_res, Ctap2StatusCode::CTAP2_ERR_NO_CREDENTIALS)
        })?;
    }
    Ok(())
}

fn test_process_update_user_information(ctx: &mut TestContext) -> TestResult {
    let protocol = ctx.preferred_pin_protocol();
    let rp_id = "cm-update-user.example.com";

    with_rp_cleanup(ctx, &[rp_id], |ctx| {
        let initial_user = PublicKeyCredentialUserEntity {
            id: vec![0x01],
            name: Some("name".to_string()),
            display_name: Some("display_name".to_string()),
            icon: Some("icon".to_string()),
        };
        let make_resp = make_rk(
            ctx,
            protocol,
            rp_id,
            initial_user,
            SignatureAlgorithm::Es256,
        )?;
        let cred_id = extract_cred_id(&make_resp)?;
        let descriptor = PublicKeyCredentialDescriptor::public_key(cred_id);
        let token = ctx.get_pin_uv_auth_token(protocol, PERM_CM, None)?;

        let mismatched_user = PublicKeyCredentialUserEntity {
            id: vec![0xFF],
            name: Some("new_name".to_string()),
            display_name: Some("new_display_name".to_string()),
            icon: Some("new_icon".to_string()),
        };
        let mismatch_params = cbor_map! {
            0x02 => descriptor.clone(),
            0x03 => mismatched_user,
        };
        let mismatch_res = cred_mgmt_auth(
            ctx,
            &token,
            protocol,
            CredentialManagementSubCommand::UpdateUserInformation,
            Some(mismatch_params),
        );
        check_ctap2_err(mismatch_res, Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?;

        let updated_user = PublicKeyCredentialUserEntity {
            id: vec![0x01],
            name: Some("new_name".to_string()),
            display_name: Some("new_display_name".to_string()),
            icon: Some(String::new()),
        };
        let update_params = cbor_map! {
            0x02 => descriptor,
            0x03 => updated_user,
        };
        let update_res = cred_mgmt_auth(
            ctx,
            &token,
            protocol,
            CredentialManagementSubCommand::UpdateUserInformation,
            Some(update_params),
        )?;
        check_eq!(update_res, None);

        let enum_params = cbor_map! { 0x01 => sha256(rp_id.as_bytes()).to_vec() };
        let enumerated = cred_mgmt_auth(
            ctx,
            &token,
            protocol,
            CredentialManagementSubCommand::EnumerateCredentialsBegin,
            Some(enum_params),
        )?
        .ok_or("EnumerateCredentialsBegin returned empty response")?;
        let user = enumerated.user.ok_or("missing user")?;
        check_eq!(user.id, vec![0x01]);
        check_eq!(user.name.as_deref(), Some("new_name"));
        check_eq!(user.display_name.as_deref(), Some("new_display_name"));
        check_eq!(user.icon, None);
        Ok(())
    })
}

fn test_process_update_user_information_truncates_long_names(ctx: &mut TestContext) -> TestResult {
    let protocol = ctx.preferred_pin_protocol();
    let rp_id = "cm-update-trunc.example.com";

    with_rp_cleanup(ctx, &[rp_id], |ctx| {
        let make_resp = make_rk(
            ctx,
            protocol,
            rp_id,
            PublicKeyCredentialUserEntity::new(vec![0x01]),
            SignatureAlgorithm::Es256,
        )?;
        let cred_id = extract_cred_id(&make_resp)?;
        let token = ctx.get_pin_uv_auth_token(protocol, PERM_CM, None)?;

        let new_user = PublicKeyCredentialUserEntity {
            id: vec![0x01],
            name: Some("n".repeat(100)),
            display_name: Some(format!("{}é", "d".repeat(63))),
            icon: None,
        };
        let params = cbor_map! {
            0x02 => PublicKeyCredentialDescriptor::public_key(cred_id),
            0x03 => new_user,
        };
        let res = cred_mgmt_auth(
            ctx,
            &token,
            protocol,
            CredentialManagementSubCommand::UpdateUserInformation,
            Some(params),
        )?;
        check_eq!(res, None);

        let enum_params = cbor_map! { 0x01 => sha256(rp_id.as_bytes()).to_vec() };
        let enumerated = cred_mgmt_auth(
            ctx,
            &token,
            protocol,
            CredentialManagementSubCommand::EnumerateCredentialsBegin,
            Some(enum_params),
        )?
        .ok_or("EnumerateCredentialsBegin returned empty response")?;
        let user = enumerated.user.ok_or("missing user")?;
        check_eq!(user.name.as_deref().map(str::len), Some(64));
        check_eq!(user.display_name.as_deref().map(str::len), Some(63));
        Ok(())
    })
}

fn test_process_credential_management_invalid_pin_uv_auth_param(
    ctx: &mut TestContext,
) -> TestResult {
    let protocol = ctx.preferred_pin_protocol();
    ctx.ensure_pin(protocol)?;

    let res = ctx
        .client()
        .credential_management(CredentialManagementRequest {
            sub_command: CredentialManagementSubCommand::GetCredsMetadata,
            sub_command_params: None,
            pin_uv_auth_protocol: Some(protocol),
            pin_uv_auth_param: Some(zero_auth_param(protocol)),
        });
    check_ctap2_err(res, Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_INVALID)
}

fn test_process_delete_credential_with_unknown_entries(ctx: &mut TestContext) -> TestResult {
    let protocol = ctx.preferred_pin_protocol();
    let rp_id = "cm-delete-unknown-entry.example.com";

    for include_top_level_key in [true, false] {
        with_rp_cleanup(ctx, &[rp_id], |ctx| {
            let make_resp = make_rk(
                ctx,
                protocol,
                rp_id,
                PublicKeyCredentialUserEntity::new(vec![0x01]),
                SignatureAlgorithm::Es256,
            )?;
            let cred_id = extract_cred_id(&make_resp)?;
            let token = ctx.get_pin_uv_auth_token(protocol, PERM_CM, None)?;

            let params = if include_top_level_key {
                cbor_map! {
                    0x02 => cbor_map! {
                        "id" => cred_id,
                        "type" => "public-key",
                    },
                    0x10 => "future parameter",
                }
            } else {
                cbor_map! {
                    0x02 => cbor_map! {
                        "id" => cred_id,
                        "type" => "public-key",
                        "futureMember" => true,
                    },
                }
            };

            let resp = cred_mgmt_auth(
                ctx,
                &token,
                protocol,
                CredentialManagementSubCommand::DeleteCredential,
                Some(params),
            )?;
            check_eq!(resp, None);

            let enum_params = cbor_map! { 0x01 => sha256(rp_id.as_bytes()).to_vec() };
            let enum_res = cred_mgmt_auth(
                ctx,
                &token,
                protocol,
                CredentialManagementSubCommand::EnumerateCredentialsBegin,
                Some(enum_params),
            );
            check_ctap2_err(enum_res, Ctap2StatusCode::CTAP2_ERR_NO_CREDENTIALS)
        })?;
    }
    Ok(())
}

fn test_process_delete_credential_with_unknown_type(ctx: &mut TestContext) -> TestResult {
    let protocol = ctx.preferred_pin_protocol();
    let rp_id = "cm-delete-unknown-type.example.com";

    with_rp_cleanup(ctx, &[rp_id], |ctx| {
        let make_resp = make_rk(
            ctx,
            protocol,
            rp_id,
            PublicKeyCredentialUserEntity::new(vec![0x01]),
            SignatureAlgorithm::Es256,
        )?;
        let cred_id = extract_cred_id(&make_resp)?;
        let token = ctx.get_pin_uv_auth_token(protocol, PERM_CM, None)?;

        let params = cbor_map! {
            0x02 => cbor_map! {
                "id" => cred_id.clone(),
                "type" => "future-type",
            },
        };
        let delete_res = cred_mgmt_auth(
            ctx,
            &token,
            protocol,
            CredentialManagementSubCommand::DeleteCredential,
            Some(params),
        );
        check_ctap2_err(delete_res, Ctap2StatusCode::CTAP2_ERR_NO_CREDENTIALS)?;

        let enum_params = cbor_map! { 0x01 => sha256(rp_id.as_bytes()).to_vec() };
        let enumerated = cred_mgmt_auth(
            ctx,
            &token,
            protocol,
            CredentialManagementSubCommand::EnumerateCredentialsBegin,
            Some(enum_params),
        )?
        .ok_or("EnumerateCredentialsBegin returned empty response")?;
        check_eq!(enumerated.credential_id.map(|d| d.id), Some(cred_id));
        Ok(())
    })
}

fn test_process_delete_credential_checks_auth_before_parameters(
    ctx: &mut TestContext,
) -> TestResult {
    let protocol = ctx.preferred_pin_protocol();
    let token = ctx.get_pin_uv_auth_token(protocol, PERM_CM, None)?;

    let params = cbor_map! {
        0x02 => cbor_map! {
            "id" => "not a byte string",
            "type" => "public-key",
        },
    };
    let valid_auth = CtapClient::cred_mgmt_auth_param(
        &token,
        protocol,
        CredentialManagementSubCommand::DeleteCredential,
        Some(&params),
    )?;

    let cases = [
        (None, Ctap2StatusCode::CTAP2_ERR_PUAT_REQUIRED),
        (
            Some(zero_auth_param(protocol)),
            Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_INVALID,
        ),
        (
            Some(valid_auth),
            Ctap2StatusCode::CTAP2_ERR_CBOR_UNEXPECTED_TYPE,
        ),
    ];
    for (pin_uv_auth_param, expected) in cases {
        let res = ctx
            .client()
            .credential_management(CredentialManagementRequest {
                sub_command: CredentialManagementSubCommand::DeleteCredential,
                sub_command_params: Some(params.clone()),
                pin_uv_auth_protocol: Some(protocol),
                pin_uv_auth_param,
            });
        check_ctap2_err(res, expected)?;
    }
    Ok(())
}

fn test_process_credential_management_unknown_subcommand(ctx: &mut TestContext) -> TestResult {
    let raw = ctx
        .client()
        .send_cbor_raw(vec![0x0A, 0xA1, 0x01, 0x18, 0xEE])?;
    check_eq!(
        raw.status(),
        Some(Ctap2StatusCode::CTAP2_ERR_INVALID_SUBCOMMAND)
    );
    check!(raw.cbor_payload.is_empty());
    Ok(())
}

fn test_credential_management_timeout(ctx: &mut TestContext) -> TestResult {
    let protocol = ctx.preferred_pin_protocol();
    let rp_ids = [
        "cm-timeout-0.example.com",
        "cm-timeout-1.example.com",
        "cm-timeout-2.example.com",
    ];

    with_rp_cleanup(ctx, &rp_ids, |ctx| {
        for rp_id in rp_ids {
            make_rk(
                ctx,
                protocol,
                rp_id,
                PublicKeyCredentialUserEntity::new(vec![0x01]),
                SignatureAlgorithm::Es256,
            )?;
        }

        let token = ctx.get_pin_uv_auth_token(protocol, PERM_CM, None)?;
        let first = cred_mgmt_auth(
            ctx,
            &token,
            protocol,
            CredentialManagementSubCommand::EnumerateRpsBegin,
            None,
        )?;
        check!(first.is_some());

        ctx.wait_before_timeout(30_000, 3_000);
        let second = cred_mgmt_next(ctx, CredentialManagementSubCommand::EnumerateRpsGetNextRp)?;
        check!(second.is_some());

        ctx.wait_past_timeout(3_000);
        let third = cred_mgmt_next(ctx, CredentialManagementSubCommand::EnumerateRpsGetNextRp);
        check_ctap2_err(third, Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED)
    })
}

fn test_token_expiration_clears_enumerate_rps(ctx: &mut TestContext) -> TestResult {
    let protocol = ctx.preferred_pin_protocol();
    let rp_ids = [
        "cm-tok-rp-0.example.com",
        "cm-tok-rp-1.example.com",
        "cm-tok-rp-2.example.com",
    ];

    with_rp_cleanup(ctx, &rp_ids, |ctx| {
        for rp_id in rp_ids {
            make_rk(
                ctx,
                protocol,
                rp_id,
                PublicKeyCredentialUserEntity::new(vec![0x01]),
                SignatureAlgorithm::Es256,
            )?;
        }

        let token = ctx.get_pin_uv_auth_token(protocol, PERM_CM, None)?;
        ctx.wait_ms(20_000);

        let first = cred_mgmt_auth(
            ctx,
            &token,
            protocol,
            CredentialManagementSubCommand::EnumerateRpsBegin,
            None,
        )?;
        check!(first.is_some());

        ctx.wait_before_timeout(10_000, 2_000);
        let second = cred_mgmt_next(ctx, CredentialManagementSubCommand::EnumerateRpsGetNextRp)?;
        check!(second.is_some());

        ctx.wait_past_timeout(2_000);
        let third = cred_mgmt_next(ctx, CredentialManagementSubCommand::EnumerateRpsGetNextRp);
        check_ctap2_err(third, Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED)
    })
}

fn test_token_expiration_clears_enumerate_credentials(ctx: &mut TestContext) -> TestResult {
    let protocol = ctx.preferred_pin_protocol();
    let rp_id = "cm-tok-creds.example.com";

    with_rp_cleanup(ctx, &[rp_id], |ctx| {
        for i in 0..3u8 {
            make_rk(
                ctx,
                protocol,
                rp_id,
                PublicKeyCredentialUserEntity::new(vec![i]),
                SignatureAlgorithm::Es256,
            )?;
        }

        let token = ctx.get_pin_uv_auth_token(protocol, PERM_CM, None)?;
        ctx.wait_ms(20_000);

        let params = cbor_map! { 0x01 => sha256(rp_id.as_bytes()).to_vec() };
        let first = cred_mgmt_auth(
            ctx,
            &token,
            protocol,
            CredentialManagementSubCommand::EnumerateCredentialsBegin,
            Some(params),
        )?;
        check!(first.is_some());

        ctx.wait_before_timeout(10_000, 2_000);
        let second = cred_mgmt_next(
            ctx,
            CredentialManagementSubCommand::EnumerateCredentialsGetNextCredential,
        )?;
        check!(second.is_some());

        ctx.wait_past_timeout(2_000);
        let third = cred_mgmt_next(
            ctx,
            CredentialManagementSubCommand::EnumerateCredentialsGetNextCredential,
        );
        check_ctap2_err(third, Ctap2StatusCode::CTAP2_ERR_NOT_ALLOWED)
    })
}
