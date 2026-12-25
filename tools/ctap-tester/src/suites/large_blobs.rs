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

use crate::ctap::crypto::sha256;
use crate::ctap::status::Ctap2StatusCode;
use crate::ctap::types::{LargeBlobsRequest, LargeBlobsResponse, PERM_LBW, PinProtocolVersion};
use crate::ctap::{ClientError, CtapClient, EMPTY_LARGE_BLOB_ARRAY};
use crate::customization::DeviceProfile;
use crate::runner::{Phase, Requirements, TestContext, TestError, TestResult, TestSpec};
use crate::{check, check_eq};

const TRUNCATED_HASH_LEN: usize = 16;

fn require_large_blobs(profile: &DeviceProfile) -> Option<&'static str> {
    if !profile.supports_large_blobs() {
        Some("device does not support AuthenticatorLargeBlobs")
    } else {
        None
    }
}

pub fn tests() -> Vec<TestSpec> {
    vec![
        TestSpec {
            id: "large_blobs::test_process_command_get_empty",
            suite: "large_blobs",
            phase: Phase::Stateless,
            requires: Requirements {
                profile_check: Some(require_large_blobs),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_command_get_empty,
        },
        TestSpec {
            id: "large_blobs::test_process_command_commit_unexpected_offset",
            suite: "large_blobs",
            phase: Phase::Stateless,
            requires: Requirements {
                profile_check: Some(require_large_blobs),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_command_commit_unexpected_offset,
        },
        TestSpec {
            id: "large_blobs::test_process_command_commit_unexpected_length",
            suite: "large_blobs",
            phase: Phase::Stateless,
            requires: Requirements {
                profile_check: Some(require_large_blobs),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_command_commit_unexpected_length,
        },
        TestSpec {
            id: "large_blobs::test_process_command_commit_end_offset_overflow",
            suite: "large_blobs",
            phase: Phase::Stateless,
            requires: Requirements {
                profile_check: Some(require_large_blobs),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_command_commit_end_offset_overflow,
        },
        TestSpec {
            id: "large_blobs::test_process_command_commit_unexpected_hash",
            suite: "large_blobs",
            phase: Phase::Stateless,
            requires: Requirements {
                profile_check: Some(require_large_blobs),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_command_commit_unexpected_hash,
        },
        TestSpec {
            id: "large_blobs::test_commit_get_large_blob_array_no_commit",
            suite: "large_blobs",
            phase: Phase::Stateless,
            requires: Requirements {
                profile_check: Some(require_large_blobs),
                ..Default::default()
            },
            software_customization: None,
            run: test_commit_get_large_blob_array_no_commit,
        },
        TestSpec {
            id: "large_blobs::test_commit_large_blob_array_invalid",
            suite: "large_blobs",
            phase: Phase::Stateless,
            requires: Requirements {
                profile_check: Some(require_large_blobs),
                ..Default::default()
            },
            software_customization: None,
            run: test_commit_large_blob_array_invalid,
        },
        TestSpec {
            id: "large_blobs::failed_large_blob_fragment_clears_transfer",
            suite: "large_blobs",
            phase: Phase::Stateless,
            requires: Requirements {
                profile_check: Some(require_large_blobs),
                ..Default::default()
            },
            software_customization: None,
            run: failed_large_blob_fragment_clears_transfer,
        },
        TestSpec {
            id: "large_blobs::test_process_command_commit_and_get",
            suite: "large_blobs",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                mutates_state: true,
                profile_check: Some(require_large_blobs),
                ..Default::default()
            },
            software_customization: None,
            run: test_process_command_commit_and_get,
        },
        TestSpec {
            id: "large_blobs::test_commit_get_large_blob_array",
            suite: "large_blobs",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                mutates_state: true,
                profile_check: Some(require_large_blobs),
                ..Default::default()
            },
            software_customization: None,
            run: test_commit_get_large_blob_array,
        },
        TestSpec {
            id: "large_blobs::test_commit_get_large_blob_array_overwrite",
            suite: "large_blobs",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                mutates_state: true,
                profile_check: Some(require_large_blobs),
                ..Default::default()
            },
            software_customization: None,
            run: test_commit_get_large_blob_array_overwrite,
        },
        TestSpec {
            id: "large_blobs::test_commit_large_blob_array_parts",
            suite: "large_blobs",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                mutates_state: true,
                profile_check: Some(require_large_blobs),
                ..Default::default()
            },
            software_customization: None,
            run: test_commit_large_blob_array_parts,
        },
        TestSpec {
            id: "large_blobs::test_invalid_first_chunk_does_not_corrupt_state",
            suite: "large_blobs",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                mutates_state: true,
                profile_check: Some(require_large_blobs),
                ..Default::default()
            },
            software_customization: None,
            run: test_invalid_first_chunk_does_not_corrupt_state,
        },
        TestSpec {
            id: "large_blobs::test_large_blob_stateful",
            suite: "large_blobs",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                mutates_state: true,
                profile_check: Some(require_large_blobs),
                ..Default::default()
            },
            software_customization: None,
            run: test_large_blob_stateful,
        },
        TestSpec {
            id: "large_blobs::test_large_blob_stateful_interleaved",
            suite: "large_blobs",
            phase: Phase::NoPinReversible,
            requires: Requirements {
                touch: true,
                profile_check: Some(require_large_blobs),
                ..Default::default()
            },
            software_customization: None,
            run: test_large_blob_stateful_interleaved,
        },
        TestSpec {
            id: "large_blobs::test_commit_with_pin_v1",
            suite: "large_blobs",
            phase: Phase::SharedPin,
            requires: Requirements {
                pin_protocol_v1: true,
                mutates_state: true,
                profile_check: Some(require_large_blobs),
                ..Default::default()
            },
            software_customization: None,
            run: test_commit_with_pin_v1,
        },
        TestSpec {
            id: "large_blobs::test_commit_with_pin_v2",
            suite: "large_blobs",
            phase: Phase::SharedPin,
            requires: Requirements {
                pin_protocol_v2: true,
                mutates_state: true,
                profile_check: Some(require_large_blobs),
                ..Default::default()
            },
            software_customization: None,
            run: test_commit_with_pin_v2,
        },
        TestSpec {
            id: "large_blobs::test_token_expiration_clears_authenticated_large_blob",
            suite: "large_blobs",
            phase: Phase::SharedPin,
            requires: Requirements {
                slow: true,
                mutates_state: true,
                profile_check: Some(require_large_blobs),
                ..Default::default()
            },
            software_customization: None,
            run: test_token_expiration_clears_authenticated_large_blob,
        },
    ]
}

fn make_blob(payload: &[u8]) -> Vec<u8> {
    let mut blob = payload.to_vec();
    blob.extend_from_slice(&sha256(payload)[..TRUNCATED_HASH_LEN]);
    blob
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

fn get_large_blob(ctx: &mut TestContext, offset: usize, count: usize) -> TestResult<Vec<u8>> {
    let resp = ctx
        .client()
        .large_blobs(LargeBlobsRequest {
            get: Some(count),
            set: None,
            offset,
            length: None,
            pin_uv_auth_param: None,
            pin_uv_auth_protocol: None,
        })?
        .ok_or("expected LargeBlobs get response")?;
    Ok(resp.config)
}

fn set_large_blob_chunk(
    ctx: &mut TestContext,
    data: &[u8],
    offset: usize,
    length: Option<usize>,
) -> Result<Option<LargeBlobsResponse>, ClientError> {
    ctx.client().large_blobs(LargeBlobsRequest {
        get: None,
        set: Some(data.to_vec()),
        offset,
        length,
        pin_uv_auth_param: None,
        pin_uv_auth_protocol: None,
    })
}

fn test_process_command_get_empty(ctx: &mut TestContext) -> TestResult {
    let config = get_large_blob(ctx, 0, EMPTY_LARGE_BLOB_ARRAY.len())?;
    check_eq!(config, EMPTY_LARGE_BLOB_ARRAY);
    Ok(())
}

fn test_process_command_commit_and_get(ctx: &mut TestContext) -> TestResult {
    const BLOB_LEN: usize = 200;
    const DATA_LEN: usize = BLOB_LEN - TRUNCATED_HASH_LEN;
    let large_blob = make_blob(&[0x1B; DATA_LEN]);

    check_eq!(
        set_large_blob_chunk(ctx, &large_blob[..BLOB_LEN / 2], 0, Some(BLOB_LEN))?,
        None
    );
    check_eq!(
        set_large_blob_chunk(ctx, &large_blob[BLOB_LEN / 2..], BLOB_LEN / 2, None)?,
        None
    );

    let config = get_large_blob(ctx, 0, BLOB_LEN)?;
    check_eq!(config, large_blob);

    ctx.reset_large_blob_if_usb()?;
    Ok(())
}

fn test_process_command_commit_unexpected_offset(ctx: &mut TestContext) -> TestResult {
    const BLOB_LEN: usize = 200;
    const DATA_LEN: usize = BLOB_LEN - TRUNCATED_HASH_LEN;
    let large_blob = make_blob(&[0x1B; DATA_LEN]);

    check_eq!(
        set_large_blob_chunk(ctx, &large_blob[..BLOB_LEN / 2], 0, Some(BLOB_LEN))?,
        None
    );
    let res = set_large_blob_chunk(ctx, &large_blob[BLOB_LEN / 2..], BLOB_LEN / 2 + 1, None);
    expect_ctap2_err(res, Ctap2StatusCode::CTAP1_ERR_INVALID_SEQ)
}

fn test_process_command_commit_unexpected_length(ctx: &mut TestContext) -> TestResult {
    const BLOB_LEN: usize = 200;
    const DATA_LEN: usize = BLOB_LEN - TRUNCATED_HASH_LEN;
    let large_blob = make_blob(&[0x1B; DATA_LEN]);

    check_eq!(
        set_large_blob_chunk(ctx, &large_blob[..BLOB_LEN / 2], 0, Some(BLOB_LEN - 1))?,
        None
    );
    let res = set_large_blob_chunk(ctx, &large_blob[BLOB_LEN / 2..], BLOB_LEN / 2, None);
    expect_ctap2_err(res, Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)
}

fn test_process_command_commit_end_offset_overflow(ctx: &mut TestContext) -> TestResult {
    let res = ctx.client().large_blobs(LargeBlobsRequest {
        get: Some(1),
        set: None,
        offset: usize::MAX,
        length: None,
        pin_uv_auth_param: None,
        pin_uv_auth_protocol: None,
    });
    if ctx.is_software() {
        return expect_ctap2_err(res, Ctap2StatusCode::CTAP1_ERR_INVALID_LENGTH);
    }
    // 32-bit USB targets reject u64::MAX during CBOR parsing; retry at u32::MAX to test overflow.
    match res {
        Err(ClientError::Ctap2(Ctap2StatusCode::CTAP1_ERR_INVALID_LENGTH)) => Ok(()),
        Err(ClientError::Ctap2(Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER)) => {
            let res32 = ctx.client().large_blobs(LargeBlobsRequest {
                get: Some(1),
                set: None,
                offset: u32::MAX as usize,
                length: None,
                pin_uv_auth_param: None,
                pin_uv_auth_protocol: None,
            });
            expect_ctap2_err(res32, Ctap2StatusCode::CTAP1_ERR_INVALID_LENGTH)
        }
        other => Err(TestError(format!(
            "expected CTAP1_ERR_INVALID_LENGTH or CTAP1_ERR_INVALID_PARAMETER, got {other:?}"
        ))),
    }
}

fn test_process_command_commit_unexpected_hash(ctx: &mut TestContext) -> TestResult {
    const BLOB_LEN: usize = 20;
    let large_blob = vec![0x1B; BLOB_LEN];
    let res = set_large_blob_chunk(ctx, &large_blob, 0, Some(BLOB_LEN));
    expect_ctap2_err(res, Ctap2StatusCode::CTAP2_ERR_INTEGRITY_FAILURE)
}

fn test_commit_with_pin(ctx: &mut TestContext, protocol: PinProtocolVersion) -> TestResult {
    let token = ctx.get_pin_uv_auth_token(protocol, PERM_LBW, None)?;

    const BLOB_LEN: usize = 20;
    const DATA_LEN: usize = BLOB_LEN - TRUNCATED_HASH_LEN;
    let large_blob = make_blob(&[0x1B; DATA_LEN]);

    let auth = CtapClient::large_blobs_auth_param(&token, protocol, 0, &large_blob);
    let set_resp = ctx.client().large_blobs(LargeBlobsRequest {
        get: None,
        set: Some(large_blob.clone()),
        offset: 0,
        length: Some(BLOB_LEN),
        pin_uv_auth_param: Some(auth),
        pin_uv_auth_protocol: Some(protocol),
    })?;
    check_eq!(set_resp, None);

    let config = get_large_blob(ctx, 0, BLOB_LEN)?;
    check_eq!(config, large_blob);

    ctx.reset_large_blob_if_usb()?;
    Ok(())
}

fn test_commit_with_pin_v1(ctx: &mut TestContext) -> TestResult {
    test_commit_with_pin(ctx, PinProtocolVersion::V1)
}

fn test_commit_with_pin_v2(ctx: &mut TestContext) -> TestResult {
    test_commit_with_pin(ctx, PinProtocolVersion::V2)
}

fn test_commit_get_large_blob_array(ctx: &mut TestContext) -> TestResult {
    let data = make_blob(&[0x01, 0x02, 0x03]);
    check_eq!(set_large_blob_chunk(ctx, &data, 0, Some(data.len()))?, None);

    check_eq!(get_large_blob(ctx, 0, 1)?, vec![0x01]);
    check_eq!(get_large_blob(ctx, 1, 1)?, vec![0x02]);
    check_eq!(get_large_blob(ctx, 2, 1)?, vec![0x03]);
    check_eq!(get_large_blob(ctx, 2 + TRUNCATED_HASH_LEN, 2)?.len(), 1);
    check_eq!(
        get_large_blob(ctx, 3 + TRUNCATED_HASH_LEN, 1)?,
        Vec::<u8>::new()
    );
    check_eq!(
        get_large_blob(ctx, 4 + TRUNCATED_HASH_LEN, 1)?,
        Vec::<u8>::new()
    );

    ctx.reset_large_blob_if_usb()?;
    Ok(())
}

fn test_commit_get_large_blob_array_overwrite(ctx: &mut TestContext) -> TestResult {
    let first = make_blob(&[0x11; 5]);
    check_eq!(
        set_large_blob_chunk(ctx, &first, 0, Some(first.len()))?,
        None
    );

    let second = make_blob(&[0x22; 4]);
    check_eq!(
        set_large_blob_chunk(ctx, &second, 0, Some(second.len()))?,
        None
    );

    check_eq!(get_large_blob(ctx, 0, second.len())?, second);
    check_eq!(get_large_blob(ctx, second.len(), 1)?, Vec::<u8>::new());

    ctx.reset_large_blob_if_usb()?;
    Ok(())
}

fn test_commit_get_large_blob_array_no_commit(ctx: &mut TestContext) -> TestResult {
    check_eq!(get_large_blob(ctx, 0, 17)?, EMPTY_LARGE_BLOB_ARRAY);
    check_eq!(get_large_blob(ctx, 0, 1)?, vec![0x80]);
    check_eq!(get_large_blob(ctx, 16, 1)?, vec![0x3C]);
    Ok(())
}

fn test_commit_large_blob_array_parts(ctx: &mut TestContext) -> TestResult {
    let data = make_blob(&[0x01, 0x02, 0x03]);
    check_eq!(
        set_large_blob_chunk(ctx, &data[0..1], 0, Some(data.len()))?,
        None
    );
    check_eq!(set_large_blob_chunk(ctx, &data[1..2], 1, None)?, None);
    check_eq!(set_large_blob_chunk(ctx, &data[2..], 2, None)?, None);

    check_eq!(get_large_blob(ctx, 0, data.len())?, data);
    check_eq!(get_large_blob(ctx, data.len(), 1)?, Vec::<u8>::new());

    ctx.reset_large_blob_if_usb()?;
    Ok(())
}

fn test_commit_large_blob_array_invalid(ctx: &mut TestContext) -> TestResult {
    let data = make_blob(&[0x01, 0x02, 0x03]);

    check_eq!(
        set_large_blob_chunk(ctx, &data[0..1], 0, Some(data.len()))?,
        None
    );
    expect_ctap2_err(
        set_large_blob_chunk(ctx, &data[1..2], 2, None),
        Ctap2StatusCode::CTAP1_ERR_INVALID_SEQ,
    )?;

    expect_ctap2_err(
        set_large_blob_chunk(ctx, &data, 0, Some(2 + TRUNCATED_HASH_LEN)),
        Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER,
    )?;

    check_eq!(
        set_large_blob_chunk(ctx, &data[0..2 + TRUNCATED_HASH_LEN], 0, Some(data.len()))?,
        None
    );
    expect_ctap2_err(
        set_large_blob_chunk(ctx, &[data.last().unwrap() ^ 0x01], 0, None),
        Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER,
    )
}

fn test_invalid_first_chunk_does_not_corrupt_state(ctx: &mut TestContext) -> TestResult {
    let data = make_blob(&[0x01, 0x02, 0x03]);
    let oversized_len = ctx.profile().max_serialized_large_blob_array() + 1;

    check_eq!(
        set_large_blob_chunk(ctx, &data[0..1], 0, Some(data.len()))?,
        None
    );

    expect_ctap2_err(
        set_large_blob_chunk(ctx, &data[0..1], 0, Some(oversized_len)),
        Ctap2StatusCode::CTAP2_ERR_LARGE_BLOB_STORAGE_FULL,
    )?;

    // Over CTAP2, CtapState clears the transfer on error (INVALID_SEQ); authenticators that retain
    // the prior transfer must still reject the oversized 2nd chunk with INVALID_PARAMETER.
    let res = set_large_blob_chunk(ctx, &[0x00; 32], 1, None);
    check!(
        matches!(
            res,
            Err(ClientError::Ctap2(
                Ctap2StatusCode::CTAP1_ERR_INVALID_SEQ
                    | Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER
            ))
        ),
        "expected INVALID_SEQ or INVALID_PARAMETER for oversized 2nd chunk, got {res:?}"
    );

    check_eq!(
        set_large_blob_chunk(ctx, &data[0..1], 0, Some(data.len()))?,
        None
    );
    expect_ctap2_err(
        set_large_blob_chunk(ctx, &data, 0, Some(2 + TRUNCATED_HASH_LEN)),
        Ctap2StatusCode::CTAP1_ERR_INVALID_PARAMETER,
    )?;

    match set_large_blob_chunk(ctx, &data[1..], 1, None) {
        Ok(None) => {}
        Err(ClientError::Ctap2(Ctap2StatusCode::CTAP1_ERR_INVALID_SEQ)) => {
            check_eq!(
                set_large_blob_chunk(ctx, &data[0..1], 0, Some(data.len()))?,
                None
            );
            check_eq!(set_large_blob_chunk(ctx, &data[1..], 1, None)?, None);
        }
        other => {
            return Err(TestError(format!(
                "expected Ok(None) or CTAP1_ERR_INVALID_SEQ, got {other:?}"
            )));
        }
    }
    check_eq!(get_large_blob(ctx, 0, data.len())?, data);

    ctx.reset_large_blob_if_usb()?;
    Ok(())
}

fn failed_large_blob_fragment_clears_transfer(ctx: &mut TestContext) -> TestResult {
    check_eq!(set_large_blob_chunk(ctx, &[0x80], 0, Some(17))?, None);
    expect_ctap2_err(
        set_large_blob_chunk(ctx, &[0x80], 2, None),
        Ctap2StatusCode::CTAP1_ERR_INVALID_SEQ,
    )?;
    expect_ctap2_err(
        set_large_blob_chunk(ctx, &[0x80], 1, None),
        Ctap2StatusCode::CTAP1_ERR_INVALID_SEQ,
    )?;
    check_eq!(set_large_blob_chunk(ctx, &[0x80], 0, Some(17))?, None);

    // Clear the uncommitted transfer left in RAM so subsequent stateless tests start clean on USB.
    ctx.client().get_info()?;
    Ok(())
}

fn test_large_blob_stateful(ctx: &mut TestContext) -> TestResult {
    check_eq!(
        set_large_blob_chunk(
            ctx,
            &EMPTY_LARGE_BLOB_ARRAY[..1],
            0,
            Some(EMPTY_LARGE_BLOB_ARRAY.len()),
        )?,
        None
    );
    check_eq!(
        set_large_blob_chunk(ctx, &EMPTY_LARGE_BLOB_ARRAY[1..], 1, None)?,
        None
    );
    check_eq!(
        get_large_blob(ctx, 0, EMPTY_LARGE_BLOB_ARRAY.len())?,
        EMPTY_LARGE_BLOB_ARRAY
    );
    Ok(())
}

fn test_large_blob_stateful_interleaved(ctx: &mut TestContext) -> TestResult {
    check_eq!(
        set_large_blob_chunk(
            ctx,
            &EMPTY_LARGE_BLOB_ARRAY[..1],
            0,
            Some(EMPTY_LARGE_BLOB_ARRAY.len()),
        )?,
        None
    );
    ctx.with_touch(Some("Touch to confirm AuthenticatorSelection."), |c| {
        c.selection()
    })?;
    let res = set_large_blob_chunk(ctx, &EMPTY_LARGE_BLOB_ARRAY[1..], 1, None);
    expect_ctap2_err(res, Ctap2StatusCode::CTAP1_ERR_INVALID_SEQ)
}

fn test_token_expiration_clears_authenticated_large_blob(ctx: &mut TestContext) -> TestResult {
    let protocol = ctx.preferred_pin_protocol();
    let token = ctx.get_pin_uv_auth_token(protocol, PERM_LBW, None)?;

    let token_elapsed_before_start = 20_000;
    ctx.wait_ms(token_elapsed_before_start);

    let chunk1 = vec![0xAA; 20];
    let auth1 = CtapClient::large_blobs_auth_param(&token, protocol, 0, &chunk1);
    let resp1 = ctx.client().large_blobs(LargeBlobsRequest {
        get: None,
        set: Some(chunk1),
        offset: 0,
        length: Some(40),
        pin_uv_auth_param: Some(auth1),
        pin_uv_auth_protocol: Some(protocol),
    })?;
    check_eq!(resp1, None);

    // Wait past the 30s token lifetime while staying well within the 30s stateful command timeout.
    let remaining_wait_ms = if ctx.is_software() { 10_000 } else { 11_500 };
    ctx.wait_ms(remaining_wait_ms);

    let chunk2 = vec![0xBB; 20];
    let auth2 = CtapClient::large_blobs_auth_param(&token, protocol, 20, &chunk2);
    let res = ctx.client().large_blobs(LargeBlobsRequest {
        get: None,
        set: Some(chunk2),
        offset: 20,
        length: None,
        pin_uv_auth_param: Some(auth2),
        pin_uv_auth_protocol: Some(protocol),
    });
    expect_ctap2_err(res, Ctap2StatusCode::CTAP1_ERR_INVALID_SEQ)
}
