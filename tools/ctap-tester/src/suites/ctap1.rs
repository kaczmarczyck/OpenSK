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

use crate::ctap::crypto::{sha256, verify_es256, verify_es256_with_private_key};
use crate::ctap::status::Ctap1StatusCode;
use crate::ctap::types::{
    ConfigRequest, ConfigSubCommand, CoseKey, CredentialProtectionPolicy, MakeCredentialRequest,
    PublicKeyCredentialParameter, SignatureAlgorithm,
};
use crate::ctap::u2f::{
    U2F_LEGACY_BYTE, U2F_VERSION_STRING, U2fAuthFlags, build_authenticate_apdu,
    build_register_apdu, build_version_apdu,
};
use crate::customization::DeviceProfile;
use crate::runner::{Phase, Requirements, TestContext, TestResult, TestSpec};
use crate::{check, check_eq};

const TEST_CHALLENGE: [u8; 32] = [0x0C; 32];
const TEST_APPLICATION: [u8; 32] = [0x0A; 32];

fn require_u2f_attestation(profile: &DeviceProfile) -> Option<&'static str> {
    if !profile.is_software && !profile.customization.has_u2f_attestation {
        return Some("device does not have U2F/batch attestation configured");
    }
    None
}

fn require_toggleable_always_uv(profile: &DeviceProfile) -> Option<&'static str> {
    if profile.customization.enforce_always_uv {
        return Some("device enforces alwaysUv and cannot toggle it");
    }
    None
}

pub fn tests() -> Vec<TestSpec> {
    vec![
        TestSpec {
            id: "ctap1::test_process_version",
            suite: "ctap1",
            phase: Phase::Stateless,
            requires: Requirements {
                ctap1: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_version,
        },
        TestSpec {
            id: "ctap1::test_process_register",
            suite: "ctap1",
            phase: Phase::Stateless,
            requires: Requirements {
                ctap1: true,
                touch: true,
                profile_check: Some(require_u2f_attestation),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_register,
        },
        TestSpec {
            id: "ctap1::test_process_register_bad_message",
            suite: "ctap1",
            phase: Phase::Stateless,
            requires: Requirements {
                ctap1: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_register_bad_message,
        },
        TestSpec {
            id: "ctap1::test_process_register_without_up",
            suite: "ctap1",
            phase: Phase::Stateless,
            requires: Requirements {
                ctap1: true,
                no_touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_register_without_up,
        },
        TestSpec {
            id: "ctap1::test_process_allowed",
            suite: "ctap1",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                ctap1: true,
                config_command: true,
                mutates_state: true,
                profile_check: Some(require_toggleable_always_uv),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_allowed,
        },
        TestSpec {
            id: "ctap1::es384_handle_is_invalid_for_u2f",
            suite: "ctap1",
            phase: Phase::Stateless,
            requires: Requirements {
                ctap1: true,
                es384: true,
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: es384_handle_is_invalid_for_u2f,
        },
        TestSpec {
            id: "ctap1::test_process_authenticate_check_only",
            suite: "ctap1",
            phase: Phase::Stateless,
            requires: Requirements {
                ctap1: true,
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_authenticate_check_only,
        },
        TestSpec {
            id: "ctap1::test_process_authenticate_check_only_wrong_rp",
            suite: "ctap1",
            phase: Phase::Stateless,
            requires: Requirements {
                ctap1: true,
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_authenticate_check_only_wrong_rp,
        },
        TestSpec {
            id: "ctap1::test_process_authenticate_check_only_wrong_length",
            suite: "ctap1",
            phase: Phase::Stateless,
            requires: Requirements {
                ctap1: true,
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_authenticate_check_only_wrong_length,
        },
        TestSpec {
            id: "ctap1::test_process_authenticate_check_only_wrong_cla",
            suite: "ctap1",
            phase: Phase::Stateless,
            requires: Requirements {
                ctap1: true,
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_authenticate_check_only_wrong_cla,
        },
        TestSpec {
            id: "ctap1::test_process_authenticate_check_only_wrong_ins",
            suite: "ctap1",
            phase: Phase::Stateless,
            requires: Requirements {
                ctap1: true,
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_authenticate_check_only_wrong_ins,
        },
        TestSpec {
            id: "ctap1::test_process_authenticate_check_only_wrong_flags",
            suite: "ctap1",
            phase: Phase::Stateless,
            requires: Requirements {
                ctap1: true,
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_authenticate_check_only_wrong_flags,
        },
        TestSpec {
            id: "ctap1::test_process_authenticate_enforce",
            suite: "ctap1",
            phase: Phase::Stateless,
            requires: Requirements {
                ctap1: true,
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_authenticate_enforce,
        },
        TestSpec {
            id: "ctap1::test_process_authenticate_dont_enforce",
            suite: "ctap1",
            phase: Phase::Stateless,
            requires: Requirements {
                ctap1: true,
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_authenticate_dont_enforce,
        },
        TestSpec {
            id: "ctap1::test_process_authenticate_bad_key_handle",
            suite: "ctap1",
            phase: Phase::Stateless,
            requires: Requirements {
                ctap1: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_authenticate_bad_key_handle,
        },
        TestSpec {
            id: "ctap1::test_process_authenticate_without_up",
            suite: "ctap1",
            phase: Phase::Stateless,
            requires: Requirements {
                ctap1: true,
                touch: true,
                no_touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_authenticate_without_up,
        },
        TestSpec {
            id: "ctap1::test_process_authenticate_cred_protect",
            suite: "ctap1",
            phase: Phase::Stateless,
            requires: Requirements {
                ctap1: true,
                touch: true,
                ..Default::default()
            },
            software_customization: None,
            run: test_process_authenticate_cred_protect,
        },
    ]
}

struct WrappedHandle {
    key_handle: Vec<u8>,
    application: [u8; 32],
    prev_sign_count: u32,
    public_key: CoseKey,
}

fn create_wrapped_handle(
    ctx: &mut TestContext,
    alg: SignatureAlgorithm,
    cred_protect: Option<CredentialProtectionPolicy>,
) -> TestResult<WrappedHandle> {
    let rp_id = "example.com";
    let mut req = MakeCredentialRequest::minimal(rp_id, vec![0x01]);
    req.options.rk = Some(false);
    req.pub_key_cred_params = vec![PublicKeyCredentialParameter::public_key(alg)];
    req.extensions.cred_protect = cred_protect;
    let resp = ctx.with_touch(None, |c| c.make_credential(req))?;
    let auth_data = resp.parse_auth_data()?;
    let cred_data = auth_data
        .attested_credential_data
        .ok_or("MakeCredential response missing attested credential data")?;
    check!(cred_data.credential_id.len() <= u8::MAX as usize);
    Ok(WrappedHandle {
        key_handle: cred_data.credential_id,
        application: sha256(rp_id.as_bytes()),
        prev_sign_count: auth_data.sign_count,
        public_key: cred_data.credential_public_key,
    })
}

fn verify_u2f_auth_response(
    ctx: &TestContext,
    handle: &WrappedHandle,
    expected_up: u8,
    data: &[u8],
) -> TestResult {
    check!(data.len() > 5);
    check_eq!(data[0], expected_up);
    let counter = u32::from_be_bytes(data[1..5].try_into().unwrap());
    if ctx.profile().customization.use_signature_counter {
        check!(counter > handle.prev_sign_count);
    } else {
        check_eq!(counter, 0);
    }

    let mut signed_data = Vec::with_capacity(69);
    signed_data.extend_from_slice(&handle.application);
    signed_data.extend_from_slice(&data[0..5]);
    signed_data.extend_from_slice(&TEST_CHALLENGE);
    let x = handle
        .public_key
        .x
        .as_deref()
        .ok_or("missing public key x")?;
    let y = handle
        .public_key
        .y
        .as_deref()
        .ok_or("missing public key y")?;
    verify_es256(x, y, &signed_data, &data[5..])?;
    Ok(())
}

fn test_process_version(ctx: &mut TestContext) -> TestResult {
    let resp = ctx.client().send_u2f_once(&build_version_apdu())?;
    check_eq!(resp.status(), Some(Ctap1StatusCode::SW_SUCCESS));
    check_eq!(resp.data.as_slice(), U2F_VERSION_STRING);
    Ok(())
}

fn test_process_register(ctx: &mut TestContext) -> TestResult {
    let apdu = build_register_apdu(&TEST_CHALLENGE, &TEST_APPLICATION);
    let soft_priv_key = [0x41u8; 32];
    let soft_cert = [0x99u8; 20];

    if ctx.is_software() {
        let missing = ctx.client().send_u2f_with_touch(&apdu)?;
        check_eq!(
            missing.status(),
            Some(Ctap1StatusCode::SW_INTERNAL_EXCEPTION)
        );
        ctx.client()
            .provision_attestation(false, &soft_priv_key, &soft_cert)?;
    }

    let resp = ctx.client().send_u2f_with_touch(&apdu)?;
    check_eq!(resp.status(), Some(Ctap1StatusCode::SW_SUCCESS));
    check!(resp.data.len() > 67);
    check_eq!(resp.data[0], U2F_LEGACY_BYTE);
    check_eq!(resp.data[1], 0x04);

    let kh_len = resp.data[66] as usize;
    let cert_start = 67 + kh_len;
    check!(resp.data.len() > cert_start);
    let user_pk = &resp.data[1..66];
    let key_handle = &resp.data[67..cert_start];

    if ctx.is_software() {
        check!(resp.data.len() > cert_start + soft_cert.len());
        check_eq!(
            &resp.data[cert_start..cert_start + soft_cert.len()],
            &soft_cert
        );
        let mut signed_data = Vec::with_capacity(1 + 32 + 32 + kh_len + 65);
        signed_data.push(0x00);
        signed_data.extend_from_slice(&TEST_APPLICATION);
        signed_data.extend_from_slice(&TEST_CHALLENGE);
        signed_data.extend_from_slice(key_handle);
        signed_data.extend_from_slice(user_pk);
        verify_es256_with_private_key(
            &soft_priv_key,
            &signed_data,
            &resp.data[cert_start + soft_cert.len()..],
        )?;
    }

    let check_apdu = build_authenticate_apdu(
        U2fAuthFlags::CheckOnly,
        &TEST_CHALLENGE,
        &TEST_APPLICATION,
        key_handle,
    );
    let check_resp = ctx.client().send_u2f_once(&check_apdu)?;
    check_eq!(
        check_resp.status(),
        Some(Ctap1StatusCode::SW_COND_USE_NOT_SATISFIED)
    );
    Ok(())
}

fn test_process_register_bad_message(ctx: &mut TestContext) -> TestResult {
    let apdu = build_register_apdu(&TEST_CHALLENGE, &TEST_APPLICATION);
    let resp = ctx.client().send_u2f_once(&apdu[..apdu.len() - 1])?;
    check_eq!(resp.status(), Some(Ctap1StatusCode::SW_WRONG_LENGTH));
    Ok(())
}

fn test_process_register_without_up(ctx: &mut TestContext) -> TestResult {
    let apdu = build_register_apdu(&TEST_CHALLENGE, &TEST_APPLICATION);
    let resp = ctx.client().send_u2f_once(&apdu)?;
    check_eq!(
        resp.status(),
        Some(Ctap1StatusCode::SW_COND_USE_NOT_SATISFIED)
    );
    Ok(())
}

fn test_process_allowed(ctx: &mut TestContext) -> TestResult {
    let toggle = || ConfigRequest {
        sub_command: ConfigSubCommand::ToggleAlwaysUv,
        sub_command_params: None,
        pin_uv_auth_protocol: None,
        pin_uv_auth_param: None,
    };
    let initially_always_uv = ctx.client().get_info()?.option("alwaysUv") == Some(true);
    if !initially_always_uv {
        ctx.client().authenticator_config(toggle())?;
    }

    let apdu = build_register_apdu(&TEST_CHALLENGE, &TEST_APPLICATION);
    let resp_result = ctx.client().send_u2f_once(&apdu);
    let restore = if !initially_always_uv {
        ctx.client().authenticator_config(toggle())
    } else {
        Ok(())
    };

    let resp = resp_result?;
    restore?;
    check_eq!(resp.status(), Some(Ctap1StatusCode::SW_COMMAND_NOT_ALLOWED));
    Ok(())
}

fn es384_handle_is_invalid_for_u2f(ctx: &mut TestContext) -> TestResult {
    let handle = create_wrapped_handle(ctx, SignatureAlgorithm::Es384, None)?;
    for flags in [
        U2fAuthFlags::CheckOnly,
        U2fAuthFlags::EnforceUpAndSign,
        U2fAuthFlags::DontEnforceUpAndSign,
    ] {
        let apdu = build_authenticate_apdu(
            flags,
            &TEST_CHALLENGE,
            &handle.application,
            &handle.key_handle,
        );
        let resp = ctx.client().send_u2f_once(&apdu)?;
        check_eq!(resp.status(), Some(Ctap1StatusCode::SW_WRONG_DATA));
    }
    Ok(())
}

fn test_process_authenticate_check_only(ctx: &mut TestContext) -> TestResult {
    let handle = create_wrapped_handle(ctx, SignatureAlgorithm::Es256, None)?;
    let apdu = build_authenticate_apdu(
        U2fAuthFlags::CheckOnly,
        &TEST_CHALLENGE,
        &handle.application,
        &handle.key_handle,
    );
    let resp = ctx.client().send_u2f_once(&apdu)?;
    check_eq!(
        resp.status(),
        Some(Ctap1StatusCode::SW_COND_USE_NOT_SATISFIED)
    );
    Ok(())
}

fn test_process_authenticate_check_only_wrong_rp(ctx: &mut TestContext) -> TestResult {
    let mut handle = create_wrapped_handle(ctx, SignatureAlgorithm::Es256, None)?;
    handle.application[0] ^= 0x01;
    let apdu = build_authenticate_apdu(
        U2fAuthFlags::CheckOnly,
        &TEST_CHALLENGE,
        &handle.application,
        &handle.key_handle,
    );
    let resp = ctx.client().send_u2f_once(&apdu)?;
    check_eq!(resp.status(), Some(Ctap1StatusCode::SW_WRONG_DATA));
    Ok(())
}

fn test_process_authenticate_check_only_wrong_length(ctx: &mut TestContext) -> TestResult {
    let handle = create_wrapped_handle(ctx, SignatureAlgorithm::Es256, None)?;
    let mut apdu = build_authenticate_apdu(
        U2fAuthFlags::DontEnforceUpAndSign,
        &TEST_CHALLENGE,
        &handle.application,
        &handle.key_handle,
    );

    apdu.push(0x00);
    check_eq!(
        ctx.client().send_u2f_once(&apdu)?.status(),
        Some(Ctap1StatusCode::SW_SUCCESS)
    );

    apdu.push(0x00);
    check_eq!(
        ctx.client().send_u2f_once(&apdu)?.status(),
        Some(Ctap1StatusCode::SW_SUCCESS)
    );

    apdu.push(0x00);
    check_eq!(
        ctx.client().send_u2f_once(&apdu)?.status(),
        Some(Ctap1StatusCode::SW_WRONG_LENGTH)
    );

    apdu.push(0x00);
    check_eq!(
        ctx.client().send_u2f_once(&apdu)?.status(),
        Some(Ctap1StatusCode::SW_WRONG_LENGTH)
    );
    Ok(())
}

fn test_process_authenticate_check_only_wrong_cla(ctx: &mut TestContext) -> TestResult {
    let handle = create_wrapped_handle(ctx, SignatureAlgorithm::Es256, None)?;
    let mut apdu = build_authenticate_apdu(
        U2fAuthFlags::CheckOnly,
        &TEST_CHALLENGE,
        &handle.application,
        &handle.key_handle,
    );
    apdu[0] = 0xEE;
    let resp = ctx.client().send_u2f_once(&apdu)?;
    check_eq!(resp.status(), Some(Ctap1StatusCode::SW_CLA_INVALID));
    Ok(())
}

fn test_process_authenticate_check_only_wrong_ins(ctx: &mut TestContext) -> TestResult {
    let handle = create_wrapped_handle(ctx, SignatureAlgorithm::Es256, None)?;
    let mut apdu = build_authenticate_apdu(
        U2fAuthFlags::CheckOnly,
        &TEST_CHALLENGE,
        &handle.application,
        &handle.key_handle,
    );
    apdu[1] = 0xEE;
    let resp = ctx.client().send_u2f_once(&apdu)?;
    check_eq!(resp.status(), Some(Ctap1StatusCode::SW_INS_INVALID));
    Ok(())
}

fn test_process_authenticate_check_only_wrong_flags(ctx: &mut TestContext) -> TestResult {
    let handle = create_wrapped_handle(ctx, SignatureAlgorithm::Es256, None)?;
    let mut apdu = build_authenticate_apdu(
        U2fAuthFlags::CheckOnly,
        &TEST_CHALLENGE,
        &handle.application,
        &handle.key_handle,
    );
    apdu[2] = 0xEE;
    let resp = ctx.client().send_u2f_once(&apdu)?;
    check_eq!(resp.status(), Some(Ctap1StatusCode::SW_WRONG_DATA));
    Ok(())
}

fn test_process_authenticate_enforce(ctx: &mut TestContext) -> TestResult {
    let handle = create_wrapped_handle(ctx, SignatureAlgorithm::Es256, None)?;
    let apdu = build_authenticate_apdu(
        U2fAuthFlags::EnforceUpAndSign,
        &TEST_CHALLENGE,
        &handle.application,
        &handle.key_handle,
    );
    let resp = ctx.client().send_u2f_with_touch(&apdu)?;
    check_eq!(resp.status(), Some(Ctap1StatusCode::SW_SUCCESS));
    verify_u2f_auth_response(ctx, &handle, 0x01, &resp.data)
}

fn test_process_authenticate_dont_enforce(ctx: &mut TestContext) -> TestResult {
    let handle = create_wrapped_handle(ctx, SignatureAlgorithm::Es256, None)?;
    let apdu = build_authenticate_apdu(
        U2fAuthFlags::DontEnforceUpAndSign,
        &TEST_CHALLENGE,
        &handle.application,
        &handle.key_handle,
    );
    let resp = ctx.client().send_u2f_once(&apdu)?;
    check_eq!(resp.status(), Some(Ctap1StatusCode::SW_SUCCESS));
    verify_u2f_auth_response(ctx, &handle, 0x00, &resp.data)
}

fn test_process_authenticate_bad_key_handle(ctx: &mut TestContext) -> TestResult {
    let key_handle = vec![0x00; 241];
    let apdu = build_authenticate_apdu(
        U2fAuthFlags::EnforceUpAndSign,
        &TEST_CHALLENGE,
        &TEST_APPLICATION,
        &key_handle,
    );
    let resp = ctx.client().send_u2f_once(&apdu)?;
    check_eq!(resp.status(), Some(Ctap1StatusCode::SW_WRONG_DATA));
    Ok(())
}

fn test_process_authenticate_without_up(ctx: &mut TestContext) -> TestResult {
    let handle = create_wrapped_handle(ctx, SignatureAlgorithm::Es256, None)?;
    let apdu = build_authenticate_apdu(
        U2fAuthFlags::EnforceUpAndSign,
        &TEST_CHALLENGE,
        &handle.application,
        &handle.key_handle,
    );
    let resp = ctx.client().send_u2f_once(&apdu)?;
    check_eq!(
        resp.status(),
        Some(Ctap1StatusCode::SW_COND_USE_NOT_SATISFIED)
    );
    Ok(())
}

fn test_process_authenticate_cred_protect(ctx: &mut TestContext) -> TestResult {
    let handle = create_wrapped_handle(
        ctx,
        SignatureAlgorithm::Es256,
        Some(CredentialProtectionPolicy::UserVerificationRequired),
    )?;
    let apdu = build_authenticate_apdu(
        U2fAuthFlags::DontEnforceUpAndSign,
        &TEST_CHALLENGE,
        &handle.application,
        &handle.key_handle,
    );
    let resp = ctx.client().send_u2f_once(&apdu)?;
    check_eq!(resp.status(), Some(Ctap1StatusCode::SW_WRONG_DATA));
    Ok(())
}
