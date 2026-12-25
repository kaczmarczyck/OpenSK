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

use crate::ctap::crypto::authenticate_token;
use crate::ctap::status::Ctap2StatusCode;
use crate::ctap::types::{
    ConfigRequest, ConfigSubCommand, MakeCredentialRequest, MakeCredentialResponse, PERM_ACFG,
    PERM_MC, PinProtocolVersion,
};
use crate::ctap::{ClientError, CtapClient};
use crate::runner::{Phase, Requirements, TestContext, TestError, TestResult, TestSpec};
use crate::{check, check_eq};
use sk_cbor::{cbor_array_vec, cbor_map, destructure_cbor_map};

const MAX_PIN_LENGTH: u64 = 63;

pub fn tests() -> Vec<TestSpec> {
    vec![
        TestSpec {
            id: "config::test_process_config_vendor_prototype",
            suite: "config",
            phase: Phase::Stateless,
            requires: Requirements {
                config_command: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_config_vendor_prototype,
        },
        TestSpec {
            id: "config::test_process_toggle_always_uv",
            suite: "config",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                config_command: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_toggle_always_uv,
        },
        TestSpec {
            id: "config::test_process_toggle_always_uv_with_pin_v1",
            suite: "config",
            phase: Phase::SharedPin,
            requires: Requirements {
                config_command: true,
                pin_protocol_v1: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_toggle_always_uv_with_pin_v1,
        },
        TestSpec {
            id: "config::test_process_toggle_always_uv_with_pin_v2",
            suite: "config",
            phase: Phase::SharedPin,
            requires: Requirements {
                config_command: true,
                pin_protocol_v2: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_toggle_always_uv_with_pin_v2,
        },
        TestSpec {
            id: "config::test_process_set_min_pin_length_force_pin_change_explicit",
            suite: "config",
            phase: Phase::SharedPin,
            requires: Requirements {
                config_command: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_set_min_pin_length_force_pin_change_explicit,
        },
        TestSpec {
            id: "config::test_process_enable_enterprise_attestation",
            suite: "config",
            phase: Phase::Destructive,
            requires: Requirements {
                config_command: true,
                touch: true,
                replug: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_enable_enterprise_attestation,
        },
        TestSpec {
            id: "config::test_process_set_min_pin_length",
            suite: "config",
            phase: Phase::Destructive,
            requires: Requirements {
                config_command: true,
                touch: true,
                replug: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_set_min_pin_length,
        },
        TestSpec {
            id: "config::test_process_set_min_pin_length_rp_ids_failure_keeps_state",
            suite: "config",
            phase: Phase::Destructive,
            requires: Requirements {
                config_command: true,
                touch: true,
                replug: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_set_min_pin_length_rp_ids_failure_keeps_state,
        },
        TestSpec {
            id: "config::test_process_set_min_pin_length_too_long",
            suite: "config",
            phase: Phase::Destructive,
            requires: Requirements {
                config_command: true,
                touch: true,
                replug: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_set_min_pin_length_too_long,
        },
        TestSpec {
            id: "config::test_process_set_min_pin_length_rp_ids",
            suite: "config",
            phase: Phase::Destructive,
            requires: Requirements {
                config_command: true,
                replug: true,
                touch: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_set_min_pin_length_rp_ids,
        },
        TestSpec {
            id: "config::test_process_set_min_pin_length_force_pin_change_implicit",
            suite: "config",
            phase: Phase::Destructive,
            requires: Requirements {
                config_command: true,
                touch: true,
                replug: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_set_min_pin_length_force_pin_change_implicit,
        },
        TestSpec {
            id: "config::test_process_set_min_pin_length_with_unknown_key",
            suite: "config",
            phase: Phase::Destructive,
            requires: Requirements {
                config_command: true,
                touch: true,
                replug: true,
                mutates_state: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_set_min_pin_length_with_unknown_key,
        },
    ]
}

fn expect_ctap2_err<T: std::fmt::Debug>(
    res: Result<T, ClientError>,
    expected: Ctap2StatusCode,
) -> TestResult {
    match res {
        Err(ClientError::Ctap2(code)) => {
            check_eq!(code, expected);
            Ok(())
        }
        other => Err(TestError(format!(
            "expected CTAP2 error {expected}, got {other:?}"
        ))),
    }
}

fn reset_if_usb(ctx: &mut TestContext) -> TestResult {
    ctx.ensure_factory_clean()
}

fn extract_min_pin_length_extension(resp: &MakeCredentialResponse) -> TestResult<Option<u64>> {
    let auth = resp.parse_auth_data()?;
    let Some(ext) = auth.extensions else {
        return Ok(None);
    };
    let map = ext
        .extract_map()
        .ok_or("expected CBOR map for authData extensions")?;
    destructure_cbor_map! {
        let {
            "minPinLength" => min_pin_length,
        } = map;
    }
    min_pin_length
        .map(|v| {
            v.extract_unsigned()
                .ok_or_else(|| TestError("expected unsigned minPinLength extension".into()))
        })
        .transpose()
}

fn test_process_enable_enterprise_attestation(ctx: &mut TestContext) -> TestResult {
    reset_if_usb(ctx)?;
    let ep_supported = ctx
        .profile()
        .customization
        .enterprise_attestation_mode
        .is_some()
        || ctx.profile().info.option("ep").is_some();

    if ep_supported {
        ctx.client()
            .provision_attestation(true, &[0x41; 32], &[0x42; 32])?;
    }

    let res = ctx.client().authenticator_config(ConfigRequest {
        sub_command: ConfigSubCommand::EnableEnterpriseAttestation,
        sub_command_params: None,
        pin_uv_auth_protocol: None,
        pin_uv_auth_param: None,
    });
    if ep_supported {
        res?;
        check_eq!(ctx.client().get_info()?.option("ep"), Some(true));
    } else {
        expect_ctap2_err(res, Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)?;
    }
    Ok(())
}

fn test_process_toggle_always_uv(ctx: &mut TestContext) -> TestResult {
    let enforce_always_uv = ctx.profile().customization.enforce_always_uv;
    let req = ConfigRequest {
        sub_command: ConfigSubCommand::ToggleAlwaysUv,
        sub_command_params: None,
        pin_uv_auth_protocol: None,
        pin_uv_auth_param: None,
    };
    let first = ctx.client().authenticator_config(req.clone());
    if enforce_always_uv {
        expect_ctap2_err(first, Ctap2StatusCode::CTAP2_ERR_OPERATION_DENIED)?;
        check_eq!(ctx.client().get_info()?.option("alwaysUv"), Some(true));
        return Ok(());
    }
    first?;
    check_eq!(ctx.client().get_info()?.option("alwaysUv"), Some(true));

    ctx.client().authenticator_config(req)?;
    check_eq!(ctx.client().get_info()?.option("alwaysUv"), Some(false));
    Ok(())
}

fn test_toggle_always_uv_with_pin(
    ctx: &mut TestContext,
    protocol: PinProtocolVersion,
) -> TestResult {
    let enforce_always_uv = ctx.profile().customization.enforce_always_uv;
    let token = ctx.get_pin_uv_auth_token(protocol, PERM_ACFG, None)?;
    let auth_param =
        CtapClient::config_auth_param(&token, protocol, ConfigSubCommand::ToggleAlwaysUv, None)?;
    let req = ConfigRequest {
        sub_command: ConfigSubCommand::ToggleAlwaysUv,
        sub_command_params: None,
        pin_uv_auth_protocol: Some(protocol),
        pin_uv_auth_param: Some(auth_param),
    };

    let first = ctx.client().authenticator_config(req.clone());
    if enforce_always_uv {
        expect_ctap2_err(first, Ctap2StatusCode::CTAP2_ERR_OPERATION_DENIED)?;
        return Ok(());
    }
    first?;
    check_eq!(ctx.client().get_info()?.option("alwaysUv"), Some(true));

    ctx.client().authenticator_config(req)?;
    check_eq!(ctx.client().get_info()?.option("alwaysUv"), Some(false));
    Ok(())
}

fn test_process_toggle_always_uv_with_pin_v1(ctx: &mut TestContext) -> TestResult {
    test_toggle_always_uv_with_pin(ctx, PinProtocolVersion::V1)
}

fn test_process_toggle_always_uv_with_pin_v2(ctx: &mut TestContext) -> TestResult {
    test_toggle_always_uv_with_pin(ctx, PinProtocolVersion::V2)
}

fn test_process_set_min_pin_length(ctx: &mut TestContext) -> TestResult {
    reset_if_usb(ctx)?;
    let protocol = ctx.preferred_pin_protocol();

    ctx.client().authenticator_config(ConfigRequest {
        sub_command: ConfigSubCommand::SetMinPinLength,
        sub_command_params: Some(cbor_map! { 0x01 => 6u64 }),
        pin_uv_auth_protocol: None,
        pin_uv_auth_param: None,
    })?;
    check_eq!(ctx.client().get_info()?.min_pin_length, Some(6));

    ctx.client().set_pin(protocol, b"12345678")?;
    let token =
        ctx.client()
            .get_pin_uv_auth_token_using_pin(protocol, b"12345678", PERM_ACFG, None)?;

    let params_8 = cbor_map! { 0x01 => 8u64 };
    let auth_8 = CtapClient::config_auth_param(
        &token,
        protocol,
        ConfigSubCommand::SetMinPinLength,
        Some(&params_8),
    )?;
    ctx.client().authenticator_config(ConfigRequest {
        sub_command: ConfigSubCommand::SetMinPinLength,
        sub_command_params: Some(params_8),
        pin_uv_auth_protocol: Some(protocol),
        pin_uv_auth_param: Some(auth_8),
    })?;
    check_eq!(ctx.client().get_info()?.min_pin_length, Some(8));

    let params_7 = cbor_map! { 0x01 => 7u64 };
    let auth_7 = CtapClient::config_auth_param(
        &token,
        protocol,
        ConfigSubCommand::SetMinPinLength,
        Some(&params_7),
    )?;
    let res = ctx.client().authenticator_config(ConfigRequest {
        sub_command: ConfigSubCommand::SetMinPinLength,
        sub_command_params: Some(params_7),
        pin_uv_auth_protocol: Some(protocol),
        pin_uv_auth_param: Some(auth_7),
    });
    expect_ctap2_err(res, Ctap2StatusCode::CTAP2_ERR_PIN_POLICY_VIOLATION)?;
    check_eq!(ctx.client().get_info()?.min_pin_length, Some(8));
    Ok(())
}

fn test_process_set_min_pin_length_rp_ids_failure_keeps_state(ctx: &mut TestContext) -> TestResult {
    reset_if_usb(ctx)?;
    let initial_min = ctx.client().get_info()?.min_pin_length;

    let rp_ids = vec!["r".repeat(500), "s".repeat(500), "t".repeat(500)];
    let params = cbor_map! {
        0x01 => 6u64,
        0x02 => cbor_array_vec!(rp_ids),
    };
    let res = ctx.client().authenticator_config(ConfigRequest {
        sub_command: ConfigSubCommand::SetMinPinLength,
        sub_command_params: Some(params),
        pin_uv_auth_protocol: None,
        pin_uv_auth_param: None,
    });
    check!(
        matches!(res, Err(ClientError::Ctap2(_))),
        "expected CTAP2 error for oversized RP ID list, got {res:?}"
    );
    check_eq!(ctx.client().get_info()?.min_pin_length, initial_min);
    Ok(())
}

fn test_process_set_min_pin_length_too_long(ctx: &mut TestContext) -> TestResult {
    reset_if_usb(ctx)?;

    ctx.client().authenticator_config(ConfigRequest {
        sub_command: ConfigSubCommand::SetMinPinLength,
        sub_command_params: Some(cbor_map! { 0x01 => MAX_PIN_LENGTH }),
        pin_uv_auth_protocol: None,
        pin_uv_auth_param: None,
    })?;
    check_eq!(
        ctx.client().get_info()?.min_pin_length,
        Some(MAX_PIN_LENGTH)
    );

    let res = ctx.client().authenticator_config(ConfigRequest {
        sub_command: ConfigSubCommand::SetMinPinLength,
        sub_command_params: Some(cbor_map! { 0x01 => MAX_PIN_LENGTH + 1 }),
        pin_uv_auth_protocol: None,
        pin_uv_auth_param: None,
    });
    expect_ctap2_err(res, Ctap2StatusCode::CTAP2_ERR_PIN_POLICY_VIOLATION)?;
    check_eq!(
        ctx.client().get_info()?.min_pin_length,
        Some(MAX_PIN_LENGTH)
    );
    Ok(())
}

fn test_process_set_min_pin_length_rp_ids(ctx: &mut TestContext) -> TestResult {
    reset_if_usb(ctx)?;
    let protocol = ctx.preferred_pin_protocol();

    let params_first = cbor_map! {
        0x01 => 6u64,
        0x02 => cbor_array_vec!(vec!["example.com".to_string()]),
    };
    ctx.client().authenticator_config(ConfigRequest {
        sub_command: ConfigSubCommand::SetMinPinLength,
        sub_command_params: Some(params_first),
        pin_uv_auth_protocol: None,
        pin_uv_auth_param: None,
    })?;
    check_eq!(ctx.client().get_info()?.min_pin_length, Some(6));

    let mut mc = MakeCredentialRequest::minimal("example.com", vec![0x01]);
    mc.options.rk = Some(false);
    mc.extensions.min_pin_length = Some(true);
    let mc_resp = ctx.with_touch(None, |c| c.make_credential(mc))?;
    check_eq!(extract_min_pin_length_extension(&mc_resp)?, Some(6));

    ctx.client().set_pin(protocol, b"12345678")?;
    let acfg_token =
        ctx.client()
            .get_pin_uv_auth_token_using_pin(protocol, b"12345678", PERM_ACFG, None)?;

    let params_second = cbor_map! {
        0x01 => 8u64,
        0x02 => cbor_array_vec!(vec!["another.example.com".to_string()]),
    };
    let auth_second = CtapClient::config_auth_param(
        &acfg_token,
        protocol,
        ConfigSubCommand::SetMinPinLength,
        Some(&params_second),
    )?;
    ctx.client().authenticator_config(ConfigRequest {
        sub_command: ConfigSubCommand::SetMinPinLength,
        sub_command_params: Some(params_second),
        pin_uv_auth_protocol: Some(protocol),
        pin_uv_auth_param: Some(auth_second.clone()),
    })?;
    check_eq!(ctx.client().get_info()?.min_pin_length, Some(8));

    // Reuse the previous auth param while the token is still active to verify parameter binding.
    let res_wrong_len = ctx.client().authenticator_config(ConfigRequest {
        sub_command: ConfigSubCommand::SetMinPinLength,
        sub_command_params: Some(cbor_map! {
            0x01 => 9u64,
            0x02 => cbor_array_vec!(vec!["another.example.com".to_string()]),
        }),
        pin_uv_auth_protocol: Some(protocol),
        pin_uv_auth_param: Some(auth_second.clone()),
    });
    expect_ctap2_err(res_wrong_len, Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_INVALID)?;
    check_eq!(ctx.client().get_info()?.min_pin_length, Some(8));

    let res_wrong_rp = ctx.client().authenticator_config(ConfigRequest {
        sub_command: ConfigSubCommand::SetMinPinLength,
        sub_command_params: Some(cbor_map! {
            0x01 => 8u64,
            0x02 => cbor_array_vec!(vec!["counter.example.com".to_string()]),
        }),
        pin_uv_auth_protocol: Some(protocol),
        pin_uv_auth_param: Some(auth_second),
    });
    expect_ctap2_err(res_wrong_rp, Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_INVALID)?;
    check_eq!(ctx.client().get_info()?.min_pin_length, Some(8));

    let mc_token = ctx.client().get_pin_uv_auth_token_using_pin(
        protocol,
        b"12345678",
        PERM_MC,
        Some("another.example.com"),
    )?;
    let mut mc2 = MakeCredentialRequest::minimal("another.example.com", vec![0x02]);
    mc2.options.rk = Some(false);
    mc2.extensions.min_pin_length = Some(true);
    mc2.pin_uv_auth_protocol = Some(protocol);
    mc2.pin_uv_auth_param = Some(authenticate_token(
        &mc_token,
        &mc2.client_data_hash,
        protocol,
    ));
    let mc2_resp = ctx.with_touch(None, |c| c.make_credential(mc2))?;
    check_eq!(extract_min_pin_length_extension(&mc2_resp)?, Some(8));
    Ok(())
}

fn test_process_set_min_pin_length_force_pin_change_implicit(ctx: &mut TestContext) -> TestResult {
    reset_if_usb(ctx)?;
    let protocol = ctx.preferred_pin_protocol();

    ctx.client().set_pin(protocol, b"1234")?;
    let token = ctx
        .client()
        .get_pin_uv_auth_token_using_pin(protocol, b"1234", PERM_ACFG, None)?;

    let params = cbor_map! { 0x01 => 6u64 };
    let auth = CtapClient::config_auth_param(
        &token,
        protocol,
        ConfigSubCommand::SetMinPinLength,
        Some(&params),
    )?;
    let req = ConfigRequest {
        sub_command: ConfigSubCommand::SetMinPinLength,
        sub_command_params: Some(params),
        pin_uv_auth_protocol: Some(protocol),
        pin_uv_auth_param: Some(auth),
    };
    ctx.client().authenticator_config(req.clone())?;

    let info = ctx.client().get_info()?;
    check_eq!(info.min_pin_length, Some(6));
    check_eq!(info.force_pin_change, Some(true));

    let res = ctx.client().authenticator_config(req);
    expect_ctap2_err(res, Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_INVALID)?;
    Ok(())
}

fn test_process_set_min_pin_length_force_pin_change_explicit(ctx: &mut TestContext) -> TestResult {
    let protocol = ctx.preferred_pin_protocol();
    let original_pin = ctx.ensure_pin(protocol)?;
    let token =
        ctx.client()
            .get_pin_uv_auth_token_using_pin(protocol, &original_pin, PERM_ACFG, None)?;
    let current_min = ctx
        .client()
        .get_info()?
        .min_pin_length
        .ok_or("GetInfo missing min_pin_length")?;

    let params = cbor_map! {
        0x01 => current_min,
        0x03 => true,
    };
    let auth = CtapClient::config_auth_param(
        &token,
        protocol,
        ConfigSubCommand::SetMinPinLength,
        Some(&params),
    )?;
    let req = ConfigRequest {
        sub_command: ConfigSubCommand::SetMinPinLength,
        sub_command_params: Some(params),
        pin_uv_auth_protocol: Some(protocol),
        pin_uv_auth_param: Some(auth),
    };
    ctx.client().authenticator_config(req.clone())?;

    check_eq!(ctx.client().get_info()?.force_pin_change, Some(true));
    let res = ctx.client().authenticator_config(req);
    expect_ctap2_err(res, Ctap2StatusCode::CTAP2_ERR_PIN_AUTH_INVALID)?;

    // Clear force_pin_change and restore original_pin for subsequent SharedPin tests on USB.
    let temp_pin: &[u8] = if original_pin == b"5678" {
        b"1234"
    } else {
        b"5678"
    };
    ctx.client().change_pin(protocol, &original_pin, temp_pin)?;
    ctx.client().change_pin(protocol, temp_pin, &original_pin)?;
    check_eq!(ctx.client().get_info()?.force_pin_change, Some(false));
    Ok(())
}

fn test_process_config_vendor_prototype(ctx: &mut TestContext) -> TestResult {
    let res = ctx.client().authenticator_config(ConfigRequest {
        sub_command: ConfigSubCommand::VendorPrototype,
        sub_command_params: None,
        pin_uv_auth_protocol: None,
        pin_uv_auth_param: None,
    });
    expect_ctap2_err(res, Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)
}

fn test_process_set_min_pin_length_with_unknown_key(ctx: &mut TestContext) -> TestResult {
    reset_if_usb(ctx)?;
    let protocol = ctx.preferred_pin_protocol();

    ctx.client().set_pin(protocol, b"12345678")?;
    let token =
        ctx.client()
            .get_pin_uv_auth_token_using_pin(protocol, b"12345678", PERM_ACFG, None)?;

    let sub_command_params = cbor_map! {
        0x01 => 6u64,
        0x10 => "future parameter",
    };
    let auth = CtapClient::config_auth_param(
        &token,
        protocol,
        ConfigSubCommand::SetMinPinLength,
        Some(&sub_command_params),
    )?;
    ctx.client().authenticator_config(ConfigRequest {
        sub_command: ConfigSubCommand::SetMinPinLength,
        sub_command_params: Some(sub_command_params),
        pin_uv_auth_protocol: Some(protocol),
        pin_uv_auth_param: Some(auth),
    })?;
    check_eq!(ctx.client().get_info()?.min_pin_length, Some(6));
    Ok(())
}
