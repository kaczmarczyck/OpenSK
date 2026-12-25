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

use crate::ctap::crypto::{authenticate_token, ecdh_encapsulate, pad_pin, sha256};
use crate::ctap::status::Ctap2StatusCode;
use crate::ctap::types::{
    AUTH_FLAG_UV, ClientPinRequest, ClientPinResponse, ClientPinSubCommand, ConfigRequest,
    ConfigSubCommand, CredentialManagementRequest, CredentialManagementSubCommand,
    GetAssertionOptions, GetAssertionRequest, MakeCredentialRequest, PERM_ACFG, PERM_CM, PERM_GA,
    PERM_MC, PinProtocolVersion, PublicKeyCredentialDescriptor,
};
use crate::ctap::{ClientError, CtapClient};
use crate::runner::{
    DEFAULT_TEST_PIN, Phase, Requirements, TestContext, TestError, TestResult, TestSpec,
};
use crate::{check, check_eq, check_ne};
use sk_cbor::cbor_map;
use std::fmt::Debug;

const SUITE: &str = "client_pin";
const ALT_TEST_PIN: &[u8] = b"5678";
const WRONG_TEST_PIN: &[u8] = b"9999";
const PIN_TOKEN_LENGTH: usize = 32;
const PIN_TOKEN_TIMEOUT_MS: usize = 30_000;
const USB_TIMEOUT_MARGIN_MS: usize = 3_000;

fn protocol_reqs(protocol: PinProtocolVersion) -> Requirements {
    Requirements {
        pin_protocol_v1: protocol == PinProtocolVersion::V1,
        pin_protocol_v2: protocol == PinProtocolVersion::V2,
        ..Default::default()
    }
}

pub fn tests() -> Vec<TestSpec> {
    vec![
        TestSpec {
            id: "client_pin::test_process_get_key_agreement_v1",
            suite: SUITE,
            phase: Phase::Stateless,
            requires: protocol_reqs(PinProtocolVersion::V1),
            software_customization: None,
            run: test_process_get_key_agreement_v1,
        },
        TestSpec {
            id: "client_pin::test_process_get_key_agreement_v2",
            suite: SUITE,
            phase: Phase::Stateless,
            requires: protocol_reqs(PinProtocolVersion::V2),
            software_customization: None,
            run: test_process_get_key_agreement_v2,
        },
        TestSpec {
            id: "client_pin::test_process_get_key_agreement_v1_not_allowed",
            suite: SUITE,
            phase: Phase::Stateless,
            requires: Requirements {
                profile_check: Some(|p| {
                    p.supports_pin_protocol(1)
                        .then_some("device supports PIN protocol v1")
                }),
                ..Default::default()
            },
            software_customization: Some(|c| c.allows_pin_protocol_v1 = false),
            run: test_process_get_key_agreement_v1_not_allowed,
        },
        TestSpec {
            id: "client_pin::test_process_get_pin_token_v1",
            suite: SUITE,
            phase: Phase::SharedPin,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                ..protocol_reqs(PinProtocolVersion::V1)
            },
            software_customization: None,
            run: test_process_get_pin_token_v1,
        },
        TestSpec {
            id: "client_pin::test_process_get_pin_token_v2",
            suite: SUITE,
            phase: Phase::SharedPin,
            requires: Requirements {
                touch: true,
                mutates_state: true,
                ..protocol_reqs(PinProtocolVersion::V2)
            },
            software_customization: None,
            run: test_process_get_pin_token_v2,
        },
        TestSpec {
            id: "client_pin::test_process_get_pin_uv_auth_token_using_pin_with_permissions_v1",
            suite: SUITE,
            phase: Phase::SharedPin,
            requires: Requirements {
                mutates_state: true,
                ..protocol_reqs(PinProtocolVersion::V1)
            },
            software_customization: None,
            run: test_process_get_pin_uv_auth_token_using_pin_with_permissions_v1,
        },
        TestSpec {
            id: "client_pin::test_process_get_pin_uv_auth_token_using_pin_with_permissions_v2",
            suite: SUITE,
            phase: Phase::SharedPin,
            requires: Requirements {
                mutates_state: true,
                ..protocol_reqs(PinProtocolVersion::V2)
            },
            software_customization: None,
            run: test_process_get_pin_uv_auth_token_using_pin_with_permissions_v2,
        },
        TestSpec {
            id: "client_pin::test_process_change_pin_v1",
            suite: SUITE,
            phase: Phase::SharedPin,
            requires: Requirements {
                mutates_state: true,
                ..protocol_reqs(PinProtocolVersion::V1)
            },
            software_customization: None,
            run: test_process_change_pin_v1,
        },
        TestSpec {
            id: "client_pin::test_process_change_pin_v2",
            suite: SUITE,
            phase: Phase::SharedPin,
            requires: Requirements {
                mutates_state: true,
                ..protocol_reqs(PinProtocolVersion::V2)
            },
            software_customization: None,
            run: test_process_change_pin_v2,
        },
        TestSpec {
            id: "client_pin::test_process_change_pin_force_pin_change_v1",
            suite: SUITE,
            phase: Phase::SharedPin,
            requires: Requirements {
                config_command: true,
                mutates_state: true,
                ..protocol_reqs(PinProtocolVersion::V1)
            },
            software_customization: None,
            run: test_process_change_pin_force_pin_change_v1,
        },
        TestSpec {
            id: "client_pin::test_process_change_pin_force_pin_change_v2",
            suite: SUITE,
            phase: Phase::SharedPin,
            requires: Requirements {
                config_command: true,
                mutates_state: true,
                ..protocol_reqs(PinProtocolVersion::V2)
            },
            software_customization: None,
            run: test_process_change_pin_force_pin_change_v2,
        },
        TestSpec {
            id: "client_pin::test_process_get_pin_token_force_pin_change_v1",
            suite: SUITE,
            phase: Phase::SharedPin,
            requires: Requirements {
                config_command: true,
                mutates_state: true,
                ..protocol_reqs(PinProtocolVersion::V1)
            },
            software_customization: None,
            run: test_process_get_pin_token_force_pin_change_v1,
        },
        TestSpec {
            id: "client_pin::test_process_get_pin_token_force_pin_change_v2",
            suite: SUITE,
            phase: Phase::SharedPin,
            requires: Requirements {
                config_command: true,
                mutates_state: true,
                ..protocol_reqs(PinProtocolVersion::V2)
            },
            software_customization: None,
            run: test_process_get_pin_token_force_pin_change_v2,
        },
        TestSpec {
            id: "client_pin::test_process_get_pin_uv_auth_token_using_pin_with_permissions_force_pin_change_v1",
            suite: SUITE,
            phase: Phase::SharedPin,
            requires: Requirements {
                config_command: true,
                mutates_state: true,
                ..protocol_reqs(PinProtocolVersion::V1)
            },
            software_customization: None,
            run: test_process_get_pin_uv_auth_token_using_pin_with_permissions_force_pin_change_v1,
        },
        TestSpec {
            id: "client_pin::test_process_get_pin_uv_auth_token_using_pin_with_permissions_force_pin_change_v2",
            suite: SUITE,
            phase: Phase::SharedPin,
            requires: Requirements {
                config_command: true,
                mutates_state: true,
                ..protocol_reqs(PinProtocolVersion::V2)
            },
            software_customization: None,
            run: test_process_get_pin_uv_auth_token_using_pin_with_permissions_force_pin_change_v2,
        },
        TestSpec {
            id: "client_pin::test_has_token_expires",
            suite: SUITE,
            phase: Phase::SharedPin,
            requires: Requirements {
                slow: true,
                mutates_state: true,
                profile_check: Some(|p| {
                    (!p.supports_cred_mgmt())
                        .then_some("device does not support CredentialManagement")
                }),
                ..Default::default()
            },
            software_customization: None,
            run: test_has_token_expires,
        },
        TestSpec {
            id: "client_pin::test_process_set_pin_v1",
            suite: SUITE,
            phase: Phase::Destructive,
            requires: Requirements {
                mutates_state: true,
                replug: true,
                touch: true,
                ..protocol_reqs(PinProtocolVersion::V1)
            },
            software_customization: None,
            run: test_process_set_pin_v1,
        },
        TestSpec {
            id: "client_pin::test_process_set_pin_v2",
            suite: SUITE,
            phase: Phase::Destructive,
            requires: Requirements {
                mutates_state: true,
                replug: true,
                touch: true,
                ..protocol_reqs(PinProtocolVersion::V2)
            },
            software_customization: None,
            run: test_process_set_pin_v2,
        },
        TestSpec {
            id: "client_pin::test_check_and_store_new_pin_v1",
            suite: SUITE,
            phase: Phase::Destructive,
            requires: Requirements {
                mutates_state: true,
                replug: true,
                touch: true,
                ..protocol_reqs(PinProtocolVersion::V1)
            },
            software_customization: None,
            run: test_check_and_store_new_pin_v1,
        },
        TestSpec {
            id: "client_pin::test_check_and_store_new_pin_v2",
            suite: SUITE,
            phase: Phase::Destructive,
            requires: Requirements {
                mutates_state: true,
                replug: true,
                touch: true,
                ..protocol_reqs(PinProtocolVersion::V2)
            },
            software_customization: None,
            run: test_check_and_store_new_pin_v2,
        },
        TestSpec {
            id: "client_pin::test_process_get_pin_retries_v1",
            suite: SUITE,
            phase: Phase::Destructive,
            requires: Requirements {
                mutates_state: true,
                replug: true,
                touch: true,
                ..protocol_reqs(PinProtocolVersion::V1)
            },
            software_customization: None,
            run: test_process_get_pin_retries_v1,
        },
        TestSpec {
            id: "client_pin::test_process_get_pin_retries_v2",
            suite: SUITE,
            phase: Phase::Destructive,
            requires: Requirements {
                mutates_state: true,
                replug: true,
                touch: true,
                ..protocol_reqs(PinProtocolVersion::V2)
            },
            software_customization: None,
            run: test_process_get_pin_retries_v2,
        },
        TestSpec {
            id: "client_pin::test_verify_pin_hash_enc_v1",
            suite: SUITE,
            phase: Phase::Destructive,
            requires: Requirements {
                mutates_state: true,
                replug: true,
                touch: true,
                ..protocol_reqs(PinProtocolVersion::V1)
            },
            software_customization: None,
            run: test_verify_pin_hash_enc_v1,
        },
        TestSpec {
            id: "client_pin::test_verify_pin_hash_enc_v2",
            suite: SUITE,
            phase: Phase::Destructive,
            requires: Requirements {
                mutates_state: true,
                replug: true,
                touch: true,
                ..protocol_reqs(PinProtocolVersion::V2)
            },
            software_customization: None,
            run: test_verify_pin_hash_enc_v2,
        },
        TestSpec {
            id: "client_pin::test_process_change_pin_blocked_v1",
            suite: SUITE,
            phase: Phase::Destructive,
            requires: Requirements {
                mutates_state: true,
                replug: true,
                touch: true,
                ..protocol_reqs(PinProtocolVersion::V1)
            },
            software_customization: None,
            run: test_process_change_pin_blocked_v1,
        },
        TestSpec {
            id: "client_pin::test_process_change_pin_blocked_v2",
            suite: SUITE,
            phase: Phase::Destructive,
            requires: Requirements {
                mutates_state: true,
                replug: true,
                touch: true,
                ..protocol_reqs(PinProtocolVersion::V2)
            },
            software_customization: None,
            run: test_process_change_pin_blocked_v2,
        },
    ]
}

fn check_ctap2_err<T: Debug>(
    result: Result<T, ClientError>,
    expected: Ctap2StatusCode,
) -> TestResult {
    match result {
        Err(ClientError::Ctap2(code)) => {
            check_eq!(code, expected);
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

fn ensure_fresh_device(ctx: &mut TestContext) -> TestResult {
    ctx.ensure_factory_clean()
}

fn ensure_usable_pin(ctx: &mut TestContext, protocol: PinProtocolVersion) -> TestResult<Vec<u8>> {
    let info = ctx.client().get_info()?;
    let pin = ctx.active_pin().to_vec();
    let min_too_high = info.min_pin_length.is_some_and(|m| m > pin.len() as u64);
    if min_too_high {
        ctx.reset_device()?;
        ctx.client().set_pin(protocol, &pin)?;
    } else if info.option("clientPin") == Some(true) {
        let (retries, power_cycle) = ctx.client().get_pin_retries(protocol)?;
        if retries == 0 || info.force_pin_change == Some(true) {
            ctx.reset_device()?;
            ctx.client().set_pin(protocol, &pin)?;
        } else {
            if power_cycle == Some(true) {
                ctx.replug()?;
            }
            ctx.client().get_pin_token(protocol, &pin)?;
        }
    } else {
        ctx.client().set_pin(protocol, &pin)?;
    }
    Ok(pin)
}

fn send_get_pin_token_raw_hash(
    client: &mut CtapClient,
    protocol: PinProtocolVersion,
    pin_hash_enc: Vec<u8>,
) -> Result<Option<ClientPinResponse>, ClientError> {
    let peer_key = client.get_key_agreement(protocol)?;
    let (platform_key, _) = ecdh_encapsulate(&peer_key, protocol).map_err(ClientError::Protocol)?;
    client.client_pin(ClientPinRequest {
        pin_uv_auth_protocol: protocol,
        sub_command: ClientPinSubCommand::GetPinToken,
        key_agreement: Some(platform_key),
        pin_uv_auth_param: None,
        new_pin_enc: None,
        pin_hash_enc: Some(pin_hash_enc),
        permissions: None,
        permissions_rp_id: None,
    })
}

fn send_get_pin_token_wrong_encrypted_hash(
    client: &mut CtapClient,
    protocol: PinProtocolVersion,
) -> Result<Option<ClientPinResponse>, ClientError> {
    let peer_key = client.get_key_agreement(protocol)?;
    let (platform_key, shared) =
        ecdh_encapsulate(&peer_key, protocol).map_err(ClientError::Protocol)?;
    let pin_hash_enc = shared.encrypt(&[0xEE; 16]).map_err(ClientError::Protocol)?;
    client.client_pin(ClientPinRequest {
        pin_uv_auth_protocol: protocol,
        sub_command: ClientPinSubCommand::GetPinToken,
        key_agreement: Some(platform_key),
        pin_uv_auth_param: None,
        new_pin_enc: None,
        pin_hash_enc: Some(pin_hash_enc),
        permissions: None,
        permissions_rp_id: None,
    })
}

fn trigger_force_pin_change(
    ctx: &mut TestContext,
    protocol: PinProtocolVersion,
    pin: &[u8],
) -> TestResult<Vec<u8>> {
    let token = ctx
        .client()
        .get_pin_uv_auth_token_using_pin(protocol, pin, PERM_ACFG, None)?;
    let params = cbor_map! { 0x03 => true };
    let auth = CtapClient::config_auth_param(
        &token,
        protocol,
        ConfigSubCommand::SetMinPinLength,
        Some(&params),
    )?;
    ctx.client().authenticator_config(ConfigRequest {
        sub_command: ConfigSubCommand::SetMinPinLength,
        sub_command_params: Some(params),
        pin_uv_auth_protocol: Some(protocol),
        pin_uv_auth_param: Some(auth),
    })?;
    Ok(token)
}

fn test_process_get_key_agreement(
    ctx: &mut TestContext,
    protocol: PinProtocolVersion,
) -> TestResult {
    let resp = ctx
        .client()
        .client_pin(ClientPinRequest {
            pin_uv_auth_protocol: protocol,
            sub_command: ClientPinSubCommand::GetKeyAgreement,
            key_agreement: None,
            pin_uv_auth_param: None,
            new_pin_enc: None,
            pin_hash_enc: None,
            permissions: None,
            permissions_rp_id: None,
        })?
        .ok_or("GetKeyAgreement returned empty response")?;
    check_eq!(resp.pin_uv_auth_token, None);
    check_eq!(resp.retries, None);
    check_eq!(resp.power_cycle_state, None);
    check_eq!(resp.uv_retries, None);

    let key = resp
        .key_agreement
        .ok_or("GetKeyAgreement missing key_agreement")?;
    check_eq!(key.kty, 2);
    check_eq!(key.alg, -25);
    check_eq!(key.crv, Some(1));
    check_eq!(key.x.as_deref().map(<[u8]>::len), Some(32));
    check_eq!(key.y.as_deref().map(<[u8]>::len), Some(32));
    ecdh_encapsulate(&key, protocol)?;
    Ok(())
}

fn test_process_get_key_agreement_v1(ctx: &mut TestContext) -> TestResult {
    test_process_get_key_agreement(ctx, PinProtocolVersion::V1)
}

fn test_process_get_key_agreement_v2(ctx: &mut TestContext) -> TestResult {
    test_process_get_key_agreement(ctx, PinProtocolVersion::V2)
}

fn test_process_get_key_agreement_v1_not_allowed(ctx: &mut TestContext) -> TestResult {
    check_ctap2_err(
        ctx.client().get_key_agreement(PinProtocolVersion::V1),
        Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER,
    )
}

fn test_process_set_pin(ctx: &mut TestContext, protocol: PinProtocolVersion) -> TestResult {
    ensure_fresh_device(ctx)?;
    check_eq!(ctx.client().get_info()?.option("clientPin"), Some(false));

    ctx.client().set_pin(protocol, DEFAULT_TEST_PIN)?;
    check_eq!(ctx.client().get_info()?.option("clientPin"), Some(true));

    let token = ctx.client().get_pin_token(protocol, DEFAULT_TEST_PIN)?;
    check_eq!(token.len(), PIN_TOKEN_LENGTH);
    Ok(())
}

fn test_process_set_pin_v1(ctx: &mut TestContext) -> TestResult {
    test_process_set_pin(ctx, PinProtocolVersion::V1)
}

fn test_process_set_pin_v2(ctx: &mut TestContext) -> TestResult {
    test_process_set_pin(ctx, PinProtocolVersion::V2)
}

fn test_check_and_store_new_pin(ctx: &mut TestContext, protocol: PinProtocolVersion) -> TestResult {
    ensure_fresh_device(ctx)?;
    check_eq!(ctx.client().get_info()?.option("clientPin"), Some(false));

    let invalid_pins: [&[u8]; 3] = [b"123", &[b'1', b'2', 0, b'4'], &[0x30; 64]];
    for pin in invalid_pins {
        check_ctap2_err(
            ctx.client().set_pin(protocol, pin),
            Ctap2StatusCode::CTAP2_ERR_PIN_POLICY_VIOLATION,
        )?;
        check_eq!(ctx.client().get_info()?.option("clientPin"), Some(false));
    }

    ctx.client().set_pin(protocol, DEFAULT_TEST_PIN)?;
    check_eq!(ctx.client().get_info()?.option("clientPin"), Some(true));
    let token = ctx.client().get_pin_token(protocol, DEFAULT_TEST_PIN)?;
    check_eq!(token.len(), PIN_TOKEN_LENGTH);
    Ok(())
}

fn test_check_and_store_new_pin_v1(ctx: &mut TestContext) -> TestResult {
    test_check_and_store_new_pin(ctx, PinProtocolVersion::V1)
}

fn test_check_and_store_new_pin_v2(ctx: &mut TestContext) -> TestResult {
    test_check_and_store_new_pin(ctx, PinProtocolVersion::V2)
}

fn test_process_get_pin_token(ctx: &mut TestContext, protocol: PinProtocolVersion) -> TestResult {
    let pin = ctx.ensure_pin(protocol)?;
    let rp_id = "example.com";

    let mc_token = ctx.client().get_pin_token(protocol, &pin)?;
    check_eq!(mc_token.len(), PIN_TOKEN_LENGTH);

    let mut mc_req = MakeCredentialRequest::minimal(rp_id, vec![0x01]);
    mc_req.options.rk = Some(false);
    mc_req.pin_uv_auth_protocol = Some(protocol);
    mc_req.pin_uv_auth_param = Some(authenticate_token(
        &mc_token,
        &mc_req.client_data_hash,
        protocol,
    ));
    let mc_resp = ctx.with_touch(None, |c| c.make_credential(mc_req))?;
    let mc_auth = mc_resp.parse_auth_data()?;
    check!(mc_auth.flags & AUTH_FLAG_UV != 0);
    let cred_id = mc_auth
        .attested_credential_data
        .ok_or("MakeCredential missing attested credential data")?
        .credential_id;

    let ga_token = ctx.client().get_pin_token(protocol, &pin)?;
    check_eq!(ga_token.len(), PIN_TOKEN_LENGTH);
    check_ne!(mc_token, ga_token);

    let mut ga_req = GetAssertionRequest::minimal(rp_id);
    ga_req.allow_list = Some(vec![PublicKeyCredentialDescriptor::public_key(cred_id)]);
    ga_req.options = GetAssertionOptions {
        up: Some(false),
        uv: None,
    };
    ga_req.pin_uv_auth_protocol = Some(protocol);
    ga_req.pin_uv_auth_param = Some(authenticate_token(
        &ga_token,
        &ga_req.client_data_hash,
        protocol,
    ));
    let ga_resp = ctx.client().get_assertion(ga_req)?;
    let ga_auth = ga_resp.parse_auth_data()?;
    check!(ga_auth.flags & AUTH_FLAG_UV != 0);

    check_ctap2_err(
        send_get_pin_token_wrong_encrypted_hash(ctx.client(), protocol),
        Ctap2StatusCode::CTAP2_ERR_PIN_INVALID,
    )?;

    let reset_token = ctx.client().get_pin_token(protocol, &pin)?;
    check_eq!(reset_token.len(), PIN_TOKEN_LENGTH);
    Ok(())
}

fn test_process_get_pin_token_v1(ctx: &mut TestContext) -> TestResult {
    test_process_get_pin_token(ctx, PinProtocolVersion::V1)
}

fn test_process_get_pin_token_v2(ctx: &mut TestContext) -> TestResult {
    test_process_get_pin_token(ctx, PinProtocolVersion::V2)
}

fn test_process_get_pin_uv_auth_token_using_pin_with_permissions(
    ctx: &mut TestContext,
    protocol: PinProtocolVersion,
) -> TestResult {
    let pin = ctx.ensure_pin(protocol)?;
    let rp_id = "example.com";

    let token = ctx.client().get_pin_uv_auth_token_using_pin(
        protocol,
        &pin,
        PERM_MC | PERM_GA,
        Some(rp_id),
    )?;
    check_eq!(token.len(), PIN_TOKEN_LENGTH);

    // Token is scoped to example.com and must reject another RP ID.
    let mut wrong_rp_req = GetAssertionRequest::minimal("another.example.com");
    wrong_rp_req.options = GetAssertionOptions {
        up: Some(false),
        uv: None,
    };
    wrong_rp_req.pin_uv_auth_protocol = Some(protocol);
    wrong_rp_req.pin_uv_auth_param = Some(authenticate_token(
        &token,
        &wrong_rp_req.client_data_hash,
        protocol,
    ));
    check_ctap2_err(
        ctx.client().get_assertion(wrong_rp_req),
        Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_INVALID,
    )?;

    if ctx.profile().supports_cred_mgmt() {
        let auth = CtapClient::cred_mgmt_auth_param(
            &token,
            protocol,
            CredentialManagementSubCommand::GetCredsMetadata,
            None,
        )?;
        check_ctap2_err(
            ctx.client()
                .credential_management(CredentialManagementRequest {
                    sub_command: CredentialManagementSubCommand::GetCredsMetadata,
                    sub_command_params: None,
                    pin_uv_auth_protocol: Some(protocol),
                    pin_uv_auth_param: Some(auth),
                }),
            Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_INVALID,
        )?;
    }

    check_ctap2_err(
        ctx.client()
            .get_pin_uv_auth_token_using_pin(protocol, &pin, 0x00, Some(rp_id)),
        Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER,
    )?;

    check_ctap2_err(
        ctx.client()
            .get_pin_uv_auth_token_using_pin(protocol, &pin, PERM_MC | PERM_GA, None),
        Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER,
    )?;

    let peer_key = ctx.client().get_key_agreement(protocol)?;
    let (platform_key, shared) = ecdh_encapsulate(&peer_key, protocol)?;
    let bad_pin_hash_enc = shared.encrypt(&[0xEE; 16])?;
    check_ctap2_err(
        ctx.client().client_pin(ClientPinRequest {
            pin_uv_auth_protocol: protocol,
            sub_command: ClientPinSubCommand::GetPinUvAuthTokenUsingPinWithPermissions,
            key_agreement: Some(platform_key),
            pin_uv_auth_param: None,
            new_pin_enc: None,
            pin_hash_enc: Some(bad_pin_hash_enc),
            permissions: Some(PERM_MC | PERM_GA),
            permissions_rp_id: Some(rp_id.to_string()),
        }),
        Ctap2StatusCode::CTAP2_ERR_PIN_INVALID,
    )?;

    let reset_token = ctx.client().get_pin_uv_auth_token_using_pin(
        protocol,
        &pin,
        PERM_MC | PERM_GA,
        Some(rp_id),
    )?;
    check_eq!(reset_token.len(), PIN_TOKEN_LENGTH);
    Ok(())
}

fn test_process_get_pin_uv_auth_token_using_pin_with_permissions_v1(
    ctx: &mut TestContext,
) -> TestResult {
    test_process_get_pin_uv_auth_token_using_pin_with_permissions(ctx, PinProtocolVersion::V1)
}

fn test_process_get_pin_uv_auth_token_using_pin_with_permissions_v2(
    ctx: &mut TestContext,
) -> TestResult {
    test_process_get_pin_uv_auth_token_using_pin_with_permissions(ctx, PinProtocolVersion::V2)
}

fn test_process_change_pin(ctx: &mut TestContext, protocol: PinProtocolVersion) -> TestResult {
    let pin = ctx.ensure_pin(protocol)?;
    ctx.client().change_pin(protocol, &pin, ALT_TEST_PIN)?;

    let check_res = (|| -> TestResult {
        let peer_key = ctx.client().get_key_agreement(protocol)?;
        let (platform_key, shared) = ecdh_encapsulate(&peer_key, protocol)?;
        let new_pin_enc = shared.encrypt(&pad_pin(&pin)?)?;
        let valid_pin_hash_enc = shared.encrypt(&sha256(ALT_TEST_PIN)[..16])?;
        let mut auth_data = new_pin_enc.clone();
        auth_data.extend_from_slice(&valid_pin_hash_enc);
        let pin_uv_auth_param = shared.authenticate(&auth_data);

        let mut bad_pin_hash_enc = valid_pin_hash_enc;
        bad_pin_hash_enc[0] ^= 0xFF;
        check_ctap2_err(
            ctx.client().client_pin(ClientPinRequest {
                pin_uv_auth_protocol: protocol,
                sub_command: ClientPinSubCommand::ChangePin,
                key_agreement: Some(platform_key),
                pin_uv_auth_param: Some(pin_uv_auth_param),
                new_pin_enc: Some(new_pin_enc),
                pin_hash_enc: Some(bad_pin_hash_enc),
                permissions: None,
                permissions_rp_id: None,
            }),
            Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_INVALID,
        )?;

        let token = ctx.client().get_pin_token(protocol, ALT_TEST_PIN)?;
        check_eq!(token.len(), PIN_TOKEN_LENGTH);
        Ok(())
    })();

    ctx.client().change_pin(protocol, ALT_TEST_PIN, &pin)?;
    let restored_token = ctx.client().get_pin_token(protocol, &pin)?;
    check_eq!(restored_token.len(), PIN_TOKEN_LENGTH);
    check_res
}

fn test_process_change_pin_v1(ctx: &mut TestContext) -> TestResult {
    test_process_change_pin(ctx, PinProtocolVersion::V1)
}

fn test_process_change_pin_v2(ctx: &mut TestContext) -> TestResult {
    test_process_change_pin(ctx, PinProtocolVersion::V2)
}

fn test_process_change_pin_blocked(
    ctx: &mut TestContext,
    protocol: PinProtocolVersion,
) -> TestResult {
    let pin = ensure_usable_pin(ctx, protocol)?;
    let (initial_retries, power_cycle) = ctx.client().get_pin_retries(protocol)?;
    check!(initial_retries > 0);
    check_eq!(power_cycle, Some(false));

    let mut consecutive = 0u64;
    for remaining in (1..=initial_retries).rev() {
        let res = ctx.client().get_pin_token(protocol, WRONG_TEST_PIN);
        if remaining == 1 {
            check_ctap2_err(res, Ctap2StatusCode::CTAP2_ERR_PIN_BLOCKED)?;
            break;
        }
        consecutive += 1;
        if consecutive == 3 {
            check_ctap2_err(res, Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_BLOCKED)?;
            ctx.replug()?;
            consecutive = 0;
        } else {
            check_ctap2_err(res, Ctap2StatusCode::CTAP2_ERR_PIN_INVALID)?;
        }
    }

    let (retries, _) = ctx.client().get_pin_retries(protocol)?;
    check_eq!(retries, 0);
    check_ctap2_err(
        ctx.client().change_pin(protocol, &pin, ALT_TEST_PIN),
        Ctap2StatusCode::CTAP2_ERR_PIN_BLOCKED,
    )
}

fn test_process_change_pin_blocked_v1(ctx: &mut TestContext) -> TestResult {
    test_process_change_pin_blocked(ctx, PinProtocolVersion::V1)
}

fn test_process_change_pin_blocked_v2(ctx: &mut TestContext) -> TestResult {
    test_process_change_pin_blocked(ctx, PinProtocolVersion::V2)
}

fn test_process_get_pin_retries(ctx: &mut TestContext, protocol: PinProtocolVersion) -> TestResult {
    let pin = ensure_usable_pin(ctx, protocol)?;
    let (initial_retries, power_cycle) = ctx.client().get_pin_retries(protocol)?;
    check!(
        initial_retries >= 4,
        "expected at least 4 initial PIN retries, got {initial_retries}"
    );
    if ctx.is_software() {
        check_eq!(
            initial_retries,
            u64::from(ctx.profile().customization.max_pin_retries)
        );
    }
    check_eq!(power_cycle, Some(false));

    check_ctap2_err(
        ctx.client().get_pin_token(protocol, WRONG_TEST_PIN),
        Ctap2StatusCode::CTAP2_ERR_PIN_INVALID,
    )?;
    check_ctap2_err(
        ctx.client().get_pin_token(protocol, WRONG_TEST_PIN),
        Ctap2StatusCode::CTAP2_ERR_PIN_INVALID,
    )?;
    check_ctap2_err(
        ctx.client().get_pin_token(protocol, WRONG_TEST_PIN),
        Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_BLOCKED,
    )?;

    let (after_retries, power_cycle) = ctx.client().get_pin_retries(protocol)?;
    check_eq!(after_retries, initial_retries - 3);
    check_eq!(power_cycle, Some(true));

    ctx.replug()?;
    let (replug_retries, power_cycle) = ctx.client().get_pin_retries(protocol)?;
    check_eq!(replug_retries, initial_retries - 3);
    check_eq!(power_cycle, Some(false));

    let token = ctx.client().get_pin_token(protocol, &pin)?;
    check_eq!(token.len(), PIN_TOKEN_LENGTH);
    let (reset_retries, power_cycle) = ctx.client().get_pin_retries(protocol)?;
    check_eq!(reset_retries, initial_retries);
    check_eq!(power_cycle, Some(false));
    Ok(())
}

fn test_process_get_pin_retries_v1(ctx: &mut TestContext) -> TestResult {
    test_process_get_pin_retries(ctx, PinProtocolVersion::V1)
}

fn test_process_get_pin_retries_v2(ctx: &mut TestContext) -> TestResult {
    test_process_get_pin_retries(ctx, PinProtocolVersion::V2)
}

fn test_verify_pin_hash_enc(ctx: &mut TestContext, protocol: PinProtocolVersion) -> TestResult {
    let pin = ensure_usable_pin(ctx, protocol)?;

    let token = ctx.client().get_pin_token(protocol, &pin)?;
    check_eq!(token.len(), PIN_TOKEN_LENGTH);

    check_ctap2_err(
        send_get_pin_token_wrong_encrypted_hash(ctx.client(), protocol),
        Ctap2StatusCode::CTAP2_ERR_PIN_INVALID,
    )?;

    // Reset consecutive mismatch count before testing malformed ciphertext lengths.
    let token = ctx.client().get_pin_token(protocol, &pin)?;
    check_eq!(token.len(), PIN_TOKEN_LENGTH);

    check_ctap2_err(
        send_get_pin_token_raw_hash(ctx.client(), protocol, vec![0x77; 15]),
        Ctap2StatusCode::CTAP2_ERR_PIN_INVALID,
    )?;
    check_ctap2_err(
        send_get_pin_token_raw_hash(ctx.client(), protocol, vec![0x77; 17]),
        Ctap2StatusCode::CTAP2_ERR_PIN_INVALID,
    )?;
    check_ctap2_err(
        send_get_pin_token_raw_hash(ctx.client(), protocol, vec![0x77; 15]),
        Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_BLOCKED,
    )?;

    check_ctap2_err(
        ctx.client().get_pin_token(protocol, &pin),
        Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_BLOCKED,
    )?;

    ctx.replug()?;
    let token = ctx.client().get_pin_token(protocol, &pin)?;
    check_eq!(token.len(), PIN_TOKEN_LENGTH);
    Ok(())
}

fn test_verify_pin_hash_enc_v1(ctx: &mut TestContext) -> TestResult {
    test_verify_pin_hash_enc(ctx, PinProtocolVersion::V1)
}

fn test_verify_pin_hash_enc_v2(ctx: &mut TestContext) -> TestResult {
    test_verify_pin_hash_enc(ctx, PinProtocolVersion::V2)
}

fn test_process_change_pin_force_pin_change(
    ctx: &mut TestContext,
    protocol: PinProtocolVersion,
) -> TestResult {
    let pin = ctx.ensure_pin(protocol)?;
    let old_token = trigger_force_pin_change(ctx, protocol, &pin)?;
    let mut changed_to_alt = false;

    let check_res = (|| -> TestResult {
        check_eq!(ctx.client().get_info()?.force_pin_change, Some(true));

        check_ctap2_err(
            ctx.client().change_pin(protocol, &pin, &pin),
            Ctap2StatusCode::CTAP2_ERR_PIN_POLICY_VIOLATION,
        )?;
        check_eq!(ctx.client().get_info()?.force_pin_change, Some(true));

        ctx.client().change_pin(protocol, &pin, ALT_TEST_PIN)?;
        changed_to_alt = true;
        check_eq!(ctx.client().get_info()?.force_pin_change, Some(false));

        let params = cbor_map! { 0x03 => false };
        let auth = CtapClient::config_auth_param(
            &old_token,
            protocol,
            ConfigSubCommand::SetMinPinLength,
            Some(&params),
        )?;
        check_ctap2_err(
            ctx.client().authenticator_config(ConfigRequest {
                sub_command: ConfigSubCommand::SetMinPinLength,
                sub_command_params: Some(params),
                pin_uv_auth_protocol: Some(protocol),
                pin_uv_auth_param: Some(auth),
            }),
            Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_INVALID,
        )?;
        Ok(())
    })();

    if !changed_to_alt {
        ctx.client().change_pin(protocol, &pin, ALT_TEST_PIN)?;
    }
    ctx.client().change_pin(protocol, ALT_TEST_PIN, &pin)?;
    check_eq!(ctx.client().get_info()?.force_pin_change, Some(false));
    check_res
}

fn test_process_change_pin_force_pin_change_v1(ctx: &mut TestContext) -> TestResult {
    test_process_change_pin_force_pin_change(ctx, PinProtocolVersion::V1)
}

fn test_process_change_pin_force_pin_change_v2(ctx: &mut TestContext) -> TestResult {
    test_process_change_pin_force_pin_change(ctx, PinProtocolVersion::V2)
}

fn test_process_get_pin_token_force_pin_change(
    ctx: &mut TestContext,
    protocol: PinProtocolVersion,
) -> TestResult {
    let pin = ctx.ensure_pin(protocol)?;
    trigger_force_pin_change(ctx, protocol, &pin)?;

    let check_res = check_ctap2_err(
        ctx.client().get_pin_token(protocol, &pin),
        Ctap2StatusCode::CTAP2_ERR_PIN_INVALID,
    );

    ctx.client().change_pin(protocol, &pin, ALT_TEST_PIN)?;
    ctx.client().change_pin(protocol, ALT_TEST_PIN, &pin)?;
    check_eq!(ctx.client().get_info()?.force_pin_change, Some(false));
    check_res
}

fn test_process_get_pin_token_force_pin_change_v1(ctx: &mut TestContext) -> TestResult {
    test_process_get_pin_token_force_pin_change(ctx, PinProtocolVersion::V1)
}

fn test_process_get_pin_token_force_pin_change_v2(ctx: &mut TestContext) -> TestResult {
    test_process_get_pin_token_force_pin_change(ctx, PinProtocolVersion::V2)
}

fn test_process_get_pin_uv_auth_token_using_pin_with_permissions_force_pin_change(
    ctx: &mut TestContext,
    protocol: PinProtocolVersion,
) -> TestResult {
    let pin = ctx.ensure_pin(protocol)?;
    trigger_force_pin_change(ctx, protocol, &pin)?;

    let check_res = check_ctap2_err(
        ctx.client().get_pin_uv_auth_token_using_pin(
            protocol,
            &pin,
            PERM_MC | PERM_GA,
            Some("example.com"),
        ),
        Ctap2StatusCode::CTAP2_ERR_PIN_INVALID,
    );

    ctx.client().change_pin(protocol, &pin, ALT_TEST_PIN)?;
    ctx.client().change_pin(protocol, ALT_TEST_PIN, &pin)?;
    check_eq!(ctx.client().get_info()?.force_pin_change, Some(false));
    check_res
}

fn test_process_get_pin_uv_auth_token_using_pin_with_permissions_force_pin_change_v1(
    ctx: &mut TestContext,
) -> TestResult {
    test_process_get_pin_uv_auth_token_using_pin_with_permissions_force_pin_change(
        ctx,
        PinProtocolVersion::V1,
    )
}

fn test_process_get_pin_uv_auth_token_using_pin_with_permissions_force_pin_change_v2(
    ctx: &mut TestContext,
) -> TestResult {
    test_process_get_pin_uv_auth_token_using_pin_with_permissions_force_pin_change(
        ctx,
        PinProtocolVersion::V2,
    )
}

fn test_has_token_expires(ctx: &mut TestContext) -> TestResult {
    let protocol = ctx.preferred_pin_protocol();
    let token = ctx.get_pin_uv_auth_token(protocol, PERM_CM, None)?;
    let auth = CtapClient::cred_mgmt_auth_param(
        &token,
        protocol,
        CredentialManagementSubCommand::GetCredsMetadata,
        None,
    )?;

    let make_req = || CredentialManagementRequest {
        sub_command: CredentialManagementSubCommand::GetCredsMetadata,
        sub_command_params: None,
        pin_uv_auth_protocol: Some(protocol),
        pin_uv_auth_param: Some(auth.clone()),
    };

    check!(ctx.client().credential_management(make_req())?.is_some());

    ctx.wait_before_timeout(PIN_TOKEN_TIMEOUT_MS, USB_TIMEOUT_MARGIN_MS);
    check!(ctx.client().credential_management(make_req())?.is_some());

    ctx.wait_past_timeout(USB_TIMEOUT_MARGIN_MS);
    check_ctap2_err(
        ctx.client().credential_management(make_req()),
        Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_INVALID,
    )
}
