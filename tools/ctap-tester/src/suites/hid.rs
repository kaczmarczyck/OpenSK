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

use crate::ctap::ClientError;
use crate::hid::{
    CHANNEL_BROADCAST, CHANNEL_RESERVED, ChannelID, CtapHidCommand, CtapHidError, Endpoint,
    HidInitResponse, HidMessage, HidPacket, MAX_HID_PAYLOAD_LEN, build_single_packet,
};
use crate::runner::{Phase, Requirements, TestContext, TestError, TestResult, TestSpec};
use crate::{check, check_eq, check_ne};

const UNALLOCATED_CID: ChannelID = [0xFF, 0xFF, 0xFF, 0xFE];
const RECV_TIMEOUT_MS: usize = 5_000;
const NO_REPLY_TIMEOUT_MS: usize = 100;

fn spec(
    id: &'static str,
    requires: Requirements,
    run: fn(&mut TestContext) -> TestResult,
) -> TestSpec {
    TestSpec {
        id,
        suite: "hid",
        phase: Phase::Stateless,
        requires,
        software_customization: None,
        run,
    }
}

pub fn tests() -> Vec<TestSpec> {
    let default = Requirements::default();
    let wink = Requirements {
        wink: true,
        ..Default::default()
    };
    let vendor_hid = Requirements {
        vendor_hid: true,
        ..Default::default()
    };
    let max_hid_payload = Requirements {
        profile_check: Some(|p| {
            (p.customization.max_msg_size < MAX_HID_PAYLOAD_LEN)
                .then_some("device max_msg_size is smaller than 7609 bytes")
        }),
        ..Default::default()
    };

    vec![
        spec("hid::test_wink", wink, test_wink),
        spec(
            "hid::test_locked_channel_id",
            default,
            test_locked_channel_id,
        ),
        spec(
            "hid::test_locked_transport",
            vendor_hid,
            test_locked_transport,
        ),
        spec(
            "hid::test_process_hid_packet",
            default,
            test_process_hid_packet,
        ),
        spec(
            "hid::test_process_hid_packet_empty",
            default,
            test_process_hid_packet_empty,
        ),
        spec("hid::test_wink_main_hid", wink, test_wink_main_hid),
        spec(
            "hid::test_vendor_hid_ping",
            vendor_hid,
            test_vendor_hid_ping,
        ),
        spec(
            "hid::test_vendor_hid_cancel_empty",
            vendor_hid,
            test_vendor_hid_cancel_empty,
        ),
        spec(
            "hid::test_vendor_hid_blocked_commands",
            vendor_hid,
            test_vendor_hid_blocked_commands,
        ),
        spec(
            "hid::test_spurious_continuation_packet",
            default,
            test_spurious_continuation_packet,
        ),
        spec("hid::test_command_init", default, test_command_init),
        spec(
            "hid::test_command_init_for_sync",
            default,
            test_command_init_for_sync,
        ),
        spec("hid::test_command_ping", default, test_command_ping),
        spec("hid::test_command_cancel", default, test_command_cancel),
        spec(
            "hid::test_hid_locked_channel_id",
            default,
            test_hid_locked_channel_id,
        ),
        spec(
            "hid::test_command_lock_expires",
            default,
            test_command_lock_expires,
        ),
        spec(
            "hid::test_command_lock_releases",
            default,
            test_command_lock_releases,
        ),
        spec(
            "hid::test_command_lock_invalid",
            default,
            test_command_lock_invalid,
        ),
        spec(
            "hid::test_unallocated_channel",
            default,
            test_unallocated_channel,
        ),
        spec("hid::test_reserved_channel", default, test_reserved_channel),
        spec(
            "hid::test_broadcast_invalid_command",
            default,
            test_broadcast_invalid_command,
        ),
        spec(
            "hid::test_allocated_invalid_command",
            default,
            test_allocated_invalid_command,
        ),
        spec("hid::test_init_invalid_len", default, test_init_invalid_len),
        spec("hid::test_empty_payload", default, test_empty_payload),
        spec("hid::test_one_packet", default, test_one_packet),
        spec("hid::test_nonzero_padding", default, test_nonzero_padding),
        spec("hid::test_two_packets", default, test_two_packets),
        spec("hid::test_three_packets", default, test_three_packets),
        spec("hid::test_max_packets", max_hid_payload, test_max_packets),
        spec(
            "hid::test_multiple_messages",
            default,
            test_multiple_messages,
        ),
        spec("hid::test_channel_switch", default, test_channel_switch),
        spec(
            "hid::test_unexpected_channel",
            default,
            test_unexpected_channel,
        ),
        spec(
            "hid::test_spurious_continuation_packets",
            default,
            test_spurious_continuation_packets,
        ),
        spec("hid::test_unexpected_init", default, test_unexpected_init),
        spec("hid::test_unexpected_seq", default, test_unexpected_seq),
        spec("hid::test_timed_out_packet", default, test_timed_out_packet),
        spec(
            "hid::test_timed_out_new_init",
            default,
            test_timed_out_new_init,
        ),
        spec("hid::test_init_sync", default, test_init_sync),
    ]
}

fn byte_extend(bytes: &[u8], padding: u8) -> HidPacket {
    assert!(bytes.len() <= 64);
    let mut packet = [padding; 64];
    packet[..bytes.len()].copy_from_slice(bytes);
    packet
}

fn zero_extend(bytes: &[u8]) -> HidPacket {
    byte_extend(bytes, 0x00)
}

fn hid_msg_timeout_ms(ctx: &TestContext) -> usize {
    if ctx.is_software() { 100 } else { 600 }
}

fn recv_message_or_err(ctx: &mut TestContext, endpoint: Endpoint) -> TestResult<HidMessage> {
    ctx.client()
        .recv_hid_message(endpoint, RECV_TIMEOUT_MS)?
        .ok_or_else(|| TestError("timed out waiting for CTAPHID response".into()))
}

fn expect_hid_error(
    ctx: &mut TestContext,
    endpoint: Endpoint,
    expected_cid: ChannelID,
    expected_err: CtapHidError,
) -> TestResult {
    let reply = recv_message_or_err(ctx, endpoint)?;
    check_eq!(reply.cid, expected_cid);
    check_eq!(reply.hid_error(), Some(expected_err));
    Ok(())
}

fn test_wink(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    ctx.client().hid_wink(Endpoint::MainHid, cid)?;
    Ok(())
}

fn test_locked_channel_id(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    ctx.client().hid_lock(Endpoint::MainHid, cid, 1)?;
    let init_res = ctx
        .client()
        .hid_init(Endpoint::MainHid, CHANNEL_BROADCAST, None);
    let unlock_res = ctx.client().hid_lock(Endpoint::MainHid, cid, 0);
    check!(
        matches!(
            init_res,
            Err(ClientError::HidError(CtapHidError::ChannelBusy))
        ),
        "expected ChannelBusy on broadcast INIT while locked, got {init_res:?}"
    );
    unlock_res?;
    Ok(())
}

fn test_locked_transport(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let vendor_cid = ctx
        .client()
        .vendor_cid()
        .ok_or("missing VendorHid channel ID")?;
    ctx.client().hid_lock(Endpoint::MainHid, cid, 1)?;
    let init_res = ctx
        .client()
        .hid_init(Endpoint::VendorHid, CHANNEL_BROADCAST, None);
    let ping_res = ctx
        .client()
        .hid_ping(Endpoint::VendorHid, vendor_cid, vec![0x99, 0x99]);
    let unlock_res = ctx.client().hid_lock(Endpoint::MainHid, cid, 0);
    check!(
        matches!(
            init_res,
            Err(ClientError::HidError(CtapHidError::ChannelBusy))
        ),
        "expected ChannelBusy on VendorHid broadcast INIT while MainHid locked, got {init_res:?}"
    );
    check!(
        matches!(
            ping_res,
            Err(ClientError::HidError(CtapHidError::ChannelBusy))
        ),
        "expected ChannelBusy on VendorHid PING while MainHid locked, got {ping_res:?}"
    );
    unlock_res?;

    let reply = ctx
        .client()
        .hid_ping(Endpoint::VendorHid, vendor_cid, vec![0x42])?;
    check_eq!(reply, vec![0x42]);
    Ok(())
}

fn test_process_hid_packet(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let ping_packet = build_single_packet(cid, CtapHidCommand::Ping as u8, &[0x99, 0x99]);
    ctx.client().send_packet(Endpoint::MainHid, &ping_packet)?;
    let reply = ctx
        .client()
        .recv_packet(Endpoint::MainHid, RECV_TIMEOUT_MS)?
        .ok_or("timed out waiting for PING packet")?;
    check_eq!(&reply[..9], &ping_packet[..9]);
    if ctx.profile().customization.is_opensk {
        check_eq!(reply, ping_packet);
    }
    check_eq!(
        ctx.client()
            .recv_packet(Endpoint::MainHid, NO_REPLY_TIMEOUT_MS)?,
        None
    );
    Ok(())
}

fn test_process_hid_packet_empty(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    ctx.client().hid_cancel(Endpoint::MainHid, cid)?;
    check_eq!(
        ctx.client()
            .recv_packet(Endpoint::MainHid, NO_REPLY_TIMEOUT_MS)?,
        None
    );
    Ok(())
}

fn test_wink_main_hid(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let wink_packet = build_single_packet(cid, CtapHidCommand::Wink as u8, &[]);
    ctx.client().send_packet(Endpoint::MainHid, &wink_packet)?;
    let reply = ctx
        .client()
        .recv_packet(Endpoint::MainHid, RECV_TIMEOUT_MS)?
        .ok_or("timed out waiting for WINK packet")?;
    check_eq!(&reply[..7], &wink_packet[..7]);
    if ctx.profile().customization.is_opensk {
        check_eq!(reply, wink_packet);
    }
    check_eq!(
        ctx.client()
            .recv_packet(Endpoint::MainHid, NO_REPLY_TIMEOUT_MS)?,
        None
    );
    if ctx.is_software() {
        ctx.wait_ms(5_000);
    }
    let ping_reply = ctx.client().hid_ping(Endpoint::MainHid, cid, vec![0x5A])?;
    check_eq!(ping_reply, vec![0x5A]);
    Ok(())
}

fn test_vendor_hid_ping(ctx: &mut TestContext) -> TestResult {
    let cid = ctx
        .client()
        .vendor_cid()
        .ok_or("missing VendorHid channel ID")?;
    let ping_packet = build_single_packet(cid, CtapHidCommand::Ping as u8, &[0x99, 0x99]);
    ctx.client()
        .send_packet(Endpoint::VendorHid, &ping_packet)?;
    let reply = ctx
        .client()
        .recv_packet(Endpoint::VendorHid, RECV_TIMEOUT_MS)?
        .ok_or("timed out waiting for VendorHid PING packet")?;
    check_eq!(&reply[..9], &ping_packet[..9]);
    if ctx.profile().customization.is_opensk {
        check_eq!(reply, ping_packet);
    }
    check_eq!(
        ctx.client()
            .recv_packet(Endpoint::VendorHid, NO_REPLY_TIMEOUT_MS)?,
        None
    );
    Ok(())
}

fn test_vendor_hid_cancel_empty(ctx: &mut TestContext) -> TestResult {
    let cid = ctx
        .client()
        .vendor_cid()
        .ok_or("missing VendorHid channel ID")?;
    ctx.client().hid_cancel(Endpoint::VendorHid, cid)?;
    check_eq!(
        ctx.client()
            .recv_packet(Endpoint::VendorHid, NO_REPLY_TIMEOUT_MS)?,
        None
    );
    Ok(())
}

fn test_vendor_hid_blocked_commands(ctx: &mut TestContext) -> TestResult {
    let cid = ctx
        .client()
        .vendor_cid()
        .ok_or("missing VendorHid channel ID")?;
    let msg_packet = build_single_packet(cid, CtapHidCommand::Msg as u8, &[]);
    ctx.client().send_packet(Endpoint::VendorHid, &msg_packet)?;
    expect_hid_error(ctx, Endpoint::VendorHid, cid, CtapHidError::InvalidCmd)?;

    let wink_packet = build_single_packet(cid, CtapHidCommand::Wink as u8, &[]);
    ctx.client()
        .send_packet(Endpoint::VendorHid, &wink_packet)?;
    expect_hid_error(ctx, Endpoint::VendorHid, cid, CtapHidError::InvalidCmd)?;
    Ok(())
}

fn test_spurious_continuation_packet(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let pkt = zero_extend(&[cid[0], cid[1], cid[2], cid[3], 0x00, 0x51, 0x51]);
    ctx.client().send_packet(Endpoint::MainHid, &pkt)?;
    check_eq!(
        ctx.client()
            .recv_packet(Endpoint::MainHid, NO_REPLY_TIMEOUT_MS)?,
        None
    );

    let unallocated_pkt = zero_extend(&[
        UNALLOCATED_CID[0],
        UNALLOCATED_CID[1],
        UNALLOCATED_CID[2],
        UNALLOCATED_CID[3],
        0x00,
        0x51,
        0x51,
    ]);
    ctx.client()
        .send_packet(Endpoint::MainHid, &unallocated_pkt)?;
    check_eq!(
        ctx.client()
            .recv_packet(Endpoint::MainHid, NO_REPLY_TIMEOUT_MS)?,
        None
    );
    Ok(())
}

fn test_command_init(ctx: &mut TestContext) -> TestResult {
    let nonce = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0];
    let existing_cid = ctx.client().cid();
    let expected_caps = ctx.profile().init.capabilities;
    let reply = ctx
        .client()
        .hid_init(Endpoint::MainHid, CHANNEL_BROADCAST, Some(nonce))?;
    check_eq!(reply.nonce, nonce);
    check_ne!(reply.cid, CHANNEL_RESERVED);
    check_ne!(reply.cid, CHANNEL_BROADCAST);
    check_ne!(reply.cid, existing_cid);
    check_eq!(reply.protocol_version, 2);
    check_eq!(reply.capabilities, expected_caps);
    check!(reply.supports_cbor());
    Ok(())
}

fn test_command_init_for_sync(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let expected_caps = ctx.profile().init.capabilities;
    let partial_ping = byte_extend(&[cid[0], cid[1], cid[2], cid[3], 0x81, 0x02, 0x00], 0x51);
    ctx.client().send_packet(Endpoint::MainHid, &partial_ping)?;

    let nonce = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0];
    let reply = ctx.client().hid_init(Endpoint::MainHid, cid, Some(nonce))?;
    check_eq!(reply.nonce, nonce);
    check_eq!(reply.cid, cid);
    check_eq!(reply.protocol_version, 2);
    check_eq!(reply.capabilities, expected_caps);
    Ok(())
}

fn test_command_ping(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let payload = vec![0x99, 0x99];
    let reply = ctx
        .client()
        .hid_ping(Endpoint::MainHid, cid, payload.clone())?;
    check_eq!(reply, payload);
    Ok(())
}

fn test_command_cancel(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    ctx.client().hid_cancel(Endpoint::MainHid, cid)?;
    check_eq!(
        ctx.client()
            .recv_packet(Endpoint::MainHid, NO_REPLY_TIMEOUT_MS)?,
        None
    );
    Ok(())
}

fn test_hid_locked_channel_id(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let new_cid = ctx.client().allocate_cid(Endpoint::MainHid)?;
    check_ne!(new_cid, cid);
    ctx.client().hid_lock(Endpoint::MainHid, cid, 1)?;
    let other_lock = ctx.client().hid_lock(Endpoint::MainHid, new_cid, 0);
    let unlock = ctx.client().hid_lock(Endpoint::MainHid, cid, 0);
    check!(
        matches!(
            other_lock,
            Err(ClientError::HidError(CtapHidError::ChannelBusy))
        ),
        "expected ChannelBusy on 2nd CID lock while 1st CID locked, got {other_lock:?}"
    );
    unlock?;
    Ok(())
}

fn test_command_lock_expires(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let new_cid = ctx.client().allocate_cid(Endpoint::MainHid)?;
    ctx.client().hid_lock(Endpoint::MainHid, cid, 1)?;
    let busy_res = ctx
        .client()
        .hid_ping(Endpoint::MainHid, new_cid, vec![0xAA]);
    if !matches!(
        busy_res,
        Err(ClientError::HidError(CtapHidError::ChannelBusy))
    ) {
        let _ = ctx.client().hid_lock(Endpoint::MainHid, cid, 0);
        return Err(TestError(format!(
            "expected ChannelBusy while lock active, got {busy_res:?}"
        )));
    }
    if ctx.is_software() {
        ctx.wait_ms(999);
        let still_busy = ctx
            .client()
            .hid_ping(Endpoint::MainHid, new_cid, vec![0xAA]);
        if !matches!(
            still_busy,
            Err(ClientError::HidError(CtapHidError::ChannelBusy))
        ) {
            let _ = ctx.client().hid_lock(Endpoint::MainHid, cid, 0);
            return Err(TestError(format!(
                "expected ChannelBusy just before lock expiry, got {still_busy:?}"
            )));
        }
        ctx.wait_ms(1);
    } else {
        ctx.wait_ms(1_100);
    }
    let payload = vec![0xBB, 0xCC];
    let reply = ctx
        .client()
        .hid_ping(Endpoint::MainHid, new_cid, payload.clone())?;
    check_eq!(reply, payload);
    Ok(())
}

fn test_command_lock_releases(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let new_cid = ctx.client().allocate_cid(Endpoint::MainHid)?;
    ctx.client().hid_lock(Endpoint::MainHid, cid, 1)?;
    let busy_res = ctx
        .client()
        .hid_ping(Endpoint::MainHid, new_cid, vec![0xAA]);
    let unlock = ctx.client().hid_lock(Endpoint::MainHid, cid, 0);
    check!(
        matches!(
            busy_res,
            Err(ClientError::HidError(CtapHidError::ChannelBusy))
        ),
        "expected ChannelBusy while lock active, got {busy_res:?}"
    );
    unlock?;
    let payload = vec![0x11, 0x22];
    let reply = ctx
        .client()
        .hid_ping(Endpoint::MainHid, new_cid, payload.clone())?;
    check_eq!(reply, payload);
    Ok(())
}

fn test_command_lock_invalid(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let other_cid = ctx.client().allocate_cid(Endpoint::MainHid)?;

    let invalid_par = ctx.client().hid_lock(Endpoint::MainHid, cid, 0x0B);
    check!(
        matches!(
            invalid_par,
            Err(ClientError::HidError(CtapHidError::InvalidPar))
        ),
        "expected InvalidPar for lock(0x0B), got {invalid_par:?}"
    );
    check_eq!(
        ctx.client()
            .hid_ping(Endpoint::MainHid, other_cid, vec![0x01])?,
        vec![0x01]
    );

    let invalid_len_pkt = build_single_packet(cid, CtapHidCommand::Lock as u8, &[0x01, 0x01]);
    ctx.client()
        .send_packet(Endpoint::MainHid, &invalid_len_pkt)?;
    expect_hid_error(ctx, Endpoint::MainHid, cid, CtapHidError::InvalidLen)?;
    check_eq!(
        ctx.client()
            .hid_ping(Endpoint::MainHid, other_cid, vec![0x02])?,
        vec![0x02]
    );
    Ok(())
}

fn test_unallocated_channel(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let bad_packet = zero_extend(&[
        UNALLOCATED_CID[0],
        UNALLOCATED_CID[1],
        UNALLOCATED_CID[2],
        UNALLOCATED_CID[3],
        0x81,
        0x01,
        0x00,
    ]);
    ctx.client().send_packet(Endpoint::MainHid, &bad_packet)?;
    expect_hid_error(
        ctx,
        Endpoint::MainHid,
        UNALLOCATED_CID,
        CtapHidError::InvalidChannel,
    )?;

    let payload = vec![0x99, 0x99];
    let reply = ctx
        .client()
        .hid_ping(Endpoint::MainHid, cid, payload.clone())?;
    check_eq!(reply, payload);
    Ok(())
}

fn test_reserved_channel(ctx: &mut TestContext) -> TestResult {
    let ping_packet =
        build_single_packet(CHANNEL_RESERVED, CtapHidCommand::Ping as u8, &[0x99, 0x99]);
    ctx.client().send_packet(Endpoint::MainHid, &ping_packet)?;
    expect_hid_error(
        ctx,
        Endpoint::MainHid,
        CHANNEL_RESERVED,
        CtapHidError::InvalidChannel,
    )?;
    Ok(())
}

fn test_broadcast_invalid_command(ctx: &mut TestContext) -> TestResult {
    let ping_packet =
        build_single_packet(CHANNEL_BROADCAST, CtapHidCommand::Ping as u8, &[0x99, 0x99]);
    ctx.client().send_packet(Endpoint::MainHid, &ping_packet)?;
    expect_hid_error(
        ctx,
        Endpoint::MainHid,
        CHANNEL_BROADCAST,
        CtapHidError::InvalidChannel,
    )?;

    let continuation_packet = zero_extend(&CHANNEL_BROADCAST);
    ctx.client()
        .send_packet(Endpoint::MainHid, &continuation_packet)?;
    check_eq!(
        ctx.client()
            .recv_packet(Endpoint::MainHid, NO_REPLY_TIMEOUT_MS)?,
        None
    );
    Ok(())
}

fn test_allocated_invalid_command(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let unknown_cmd_packet = build_single_packet(cid, 0x3E, &[]);
    ctx.client()
        .send_packet(Endpoint::MainHid, &unknown_cmd_packet)?;
    expect_hid_error(ctx, Endpoint::MainHid, cid, CtapHidError::InvalidCmd)?;
    Ok(())
}

fn test_init_invalid_len(ctx: &mut TestContext) -> TestResult {
    let short_init = build_single_packet(
        CHANNEL_BROADCAST,
        CtapHidCommand::Init as u8,
        &[0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE],
    );
    ctx.client().send_packet(Endpoint::MainHid, &short_init)?;
    expect_hid_error(
        ctx,
        Endpoint::MainHid,
        CHANNEL_BROADCAST,
        CtapHidError::InvalidLen,
    )?;

    let oversized_init = zero_extend(&[
        CHANNEL_BROADCAST[0],
        CHANNEL_BROADCAST[1],
        CHANNEL_BROADCAST[2],
        CHANNEL_BROADCAST[3],
        0x86,
        0xFF,
        0xFF,
    ]);
    ctx.client()
        .send_packet(Endpoint::MainHid, &oversized_init)?;
    expect_hid_error(
        ctx,
        Endpoint::MainHid,
        CHANNEL_BROADCAST,
        CtapHidError::InvalidLen,
    )?;
    Ok(())
}

fn test_empty_payload(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let pkt = zero_extend(&[cid[0], cid[1], cid[2], cid[3], 0x81]);
    ctx.client().send_packet(Endpoint::MainHid, &pkt)?;
    let reply = recv_message_or_err(ctx, Endpoint::MainHid)?;
    check_eq!(reply.cid, cid);
    check_eq!(reply.cmd, CtapHidCommand::Ping as u8);
    check_eq!(reply.payload, Vec::<u8>::new());
    Ok(())
}

fn test_one_packet(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let pkt = zero_extend(&[cid[0], cid[1], cid[2], cid[3], 0x81, 0x00, 0x10]);
    ctx.client().send_packet(Endpoint::MainHid, &pkt)?;
    let reply = recv_message_or_err(ctx, Endpoint::MainHid)?;
    check_eq!(reply.cid, cid);
    check_eq!(reply.cmd, CtapHidCommand::Ping as u8);
    check_eq!(reply.payload, vec![0x00; 0x10]);
    Ok(())
}

fn test_nonzero_padding(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let pkt = byte_extend(&[cid[0], cid[1], cid[2], cid[3], 0x81, 0x00, 0x10], 0xFF);
    ctx.client().send_packet(Endpoint::MainHid, &pkt)?;
    let reply = recv_message_or_err(ctx, Endpoint::MainHid)?;
    check_eq!(reply.cid, cid);
    check_eq!(reply.cmd, CtapHidCommand::Ping as u8);
    check_eq!(reply.payload, vec![0xFF; 0x10]);
    Ok(())
}

fn test_two_packets(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let init = zero_extend(&[cid[0], cid[1], cid[2], cid[3], 0x81, 0x00, 0x40]);
    let cont = zero_extend(&[cid[0], cid[1], cid[2], cid[3], 0x00]);
    ctx.client().send_packet(Endpoint::MainHid, &init)?;
    ctx.client().send_packet(Endpoint::MainHid, &cont)?;
    let reply = recv_message_or_err(ctx, Endpoint::MainHid)?;
    check_eq!(reply.cid, cid);
    check_eq!(reply.cmd, CtapHidCommand::Ping as u8);
    check_eq!(reply.payload, vec![0x00; 0x40]);
    Ok(())
}

fn test_three_packets(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let init = zero_extend(&[cid[0], cid[1], cid[2], cid[3], 0x81, 0x00, 0x80]);
    let cont0 = zero_extend(&[cid[0], cid[1], cid[2], cid[3], 0x00]);
    let cont1 = zero_extend(&[cid[0], cid[1], cid[2], cid[3], 0x01]);
    ctx.client().send_packet(Endpoint::MainHid, &init)?;
    ctx.client().send_packet(Endpoint::MainHid, &cont0)?;
    ctx.client().send_packet(Endpoint::MainHid, &cont1)?;
    let reply = recv_message_or_err(ctx, Endpoint::MainHid)?;
    check_eq!(reply.cid, cid);
    check_eq!(reply.cmd, CtapHidCommand::Ping as u8);
    check_eq!(reply.payload, vec![0x00; 0x80]);
    Ok(())
}

fn test_max_packets(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let init = zero_extend(&[cid[0], cid[1], cid[2], cid[3], 0x81, 0x1D, 0xB9]);
    ctx.client().send_packet(Endpoint::MainHid, &init)?;
    for seq in 0..=0x7Fu8 {
        let cont = zero_extend(&[cid[0], cid[1], cid[2], cid[3], seq]);
        ctx.client().send_packet(Endpoint::MainHid, &cont)?;
    }
    let reply = recv_message_or_err(ctx, Endpoint::MainHid)?;
    check_eq!(reply.cid, cid);
    check_eq!(reply.cmd, CtapHidCommand::Ping as u8);
    check_eq!(reply.payload, vec![0x00; MAX_HID_PAYLOAD_LEN]);
    Ok(())
}

fn test_multiple_messages(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    for i in 0..10u8 {
        let byte = 3 * i;
        let init = byte_extend(&[cid[0], cid[1], cid[2], cid[3], 0x81, 0x00, 0x80], byte);
        let cont0 = byte_extend(&[cid[0], cid[1], cid[2], cid[3], 0x00], byte);
        let cont1 = byte_extend(&[cid[0], cid[1], cid[2], cid[3], 0x01], byte);
        ctx.client().send_packet(Endpoint::MainHid, &init)?;
        ctx.client().send_packet(Endpoint::MainHid, &cont0)?;
        ctx.client().send_packet(Endpoint::MainHid, &cont1)?;
        let reply = recv_message_or_err(ctx, Endpoint::MainHid)?;
        check_eq!(reply.cid, cid);
        check_eq!(reply.cmd, CtapHidCommand::Ping as u8);
        check_eq!(reply.payload, vec![byte; 0x80]);
    }
    Ok(())
}

fn test_channel_switch(ctx: &mut TestContext) -> TestResult {
    let mut cids = vec![ctx.client().cid()];
    for _ in 0..3 {
        let new_cid = ctx.client().allocate_cid(Endpoint::MainHid)?;
        check!(!cids.contains(&new_cid), "duplicate allocated CID");
        cids.push(new_cid);
    }
    for i in 0..10u8 {
        let cid = cids[i as usize % cids.len()];
        let byte = 3 * i;
        let init = byte_extend(&[cid[0], cid[1], cid[2], cid[3], 0x81, 0x00, 0x80], byte);
        let cont0 = byte_extend(&[cid[0], cid[1], cid[2], cid[3], 0x00], byte);
        let cont1 = byte_extend(&[cid[0], cid[1], cid[2], cid[3], 0x01], byte);
        ctx.client().send_packet(Endpoint::MainHid, &init)?;
        ctx.client().send_packet(Endpoint::MainHid, &cont0)?;
        ctx.client().send_packet(Endpoint::MainHid, &cont1)?;
        let reply = recv_message_or_err(ctx, Endpoint::MainHid)?;
        check_eq!(reply.cid, cid);
        check_eq!(reply.cmd, CtapHidCommand::Ping as u8);
        check_eq!(reply.payload, vec![byte; 0x80]);
    }
    Ok(())
}

fn test_unexpected_channel(ctx: &mut TestContext) -> TestResult {
    let cid1 = ctx.client().cid();
    let cid2 = ctx.client().allocate_cid(Endpoint::MainHid)?;
    check_ne!(cid2, cid1);

    let interfering: [(u8, u8); 16] = [
        (0x81, 0x00),
        (0x83, 0x11),
        (0x84, 0x22),
        (0x86, 0x33),
        (0x88, 0x44),
        (0x90, 0x55),
        (0x91, 0x66),
        (0xBE, 0x77),
        (0x00, 0x00),
        (0x01, 0x11),
        (0x02, 0x22),
        (0x05, 0x33),
        (0x10, 0x44),
        (0x3F, 0x55),
        (0x55, 0xAA),
        (0x7F, 0xFF),
    ];

    // Send in small batches so cid1 stays well within the HID transaction timeout on USB.
    for chunk in interfering.chunks(4) {
        let init = zero_extend(&[cid1[0], cid1[1], cid1[2], cid1[3], 0x81, 0x00, 0x40]);
        ctx.client().send_packet(Endpoint::MainHid, &init)?;

        for &(b4, pad) in chunk {
            let pkt = byte_extend(&[cid2[0], cid2[1], cid2[2], cid2[3], b4, 0x00], pad);
            ctx.client().send_packet(Endpoint::MainHid, &pkt)?;
            expect_hid_error(ctx, Endpoint::MainHid, cid2, CtapHidError::ChannelBusy)?;
        }

        let cont = zero_extend(&[cid1[0], cid1[1], cid1[2], cid1[3], 0x00]);
        ctx.client().send_packet(Endpoint::MainHid, &cont)?;
        let reply = recv_message_or_err(ctx, Endpoint::MainHid)?;
        check_eq!(reply.cid, cid1);
        check_eq!(reply.cmd, CtapHidCommand::Ping as u8);
        check_eq!(reply.payload, vec![0x00; 0x40]);
    }
    Ok(())
}

fn test_spurious_continuation_packets(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    for i in 0..16u8 {
        let byte = 2 * i;
        let ping = byte_extend(&[cid[0], cid[1], cid[2], cid[3], 0x81, 0x00, 0x10], byte);
        ctx.client().send_packet(Endpoint::MainHid, &ping)?;
        let reply = recv_message_or_err(ctx, Endpoint::MainHid)?;
        check_eq!(reply.cid, cid);
        check_eq!(reply.cmd, CtapHidCommand::Ping as u8);
        check_eq!(reply.payload, vec![byte; 0x10]);

        let cont = zero_extend(&[cid[0], cid[1], cid[2], cid[3], i]);
        ctx.client().send_packet(Endpoint::MainHid, &cont)?;
        if ctx.is_software() {
            check_eq!(
                ctx.client()
                    .recv_packet(Endpoint::MainHid, NO_REPLY_TIMEOUT_MS)?,
                None
            );
        }
    }
    check_eq!(
        ctx.client()
            .recv_packet(Endpoint::MainHid, NO_REPLY_TIMEOUT_MS)?,
        None
    );
    let reply = ctx.client().hid_ping(Endpoint::MainHid, cid, vec![0xAB])?;
    check_eq!(reply, vec![0xAB]);
    Ok(())
}

fn test_unexpected_init(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let init = zero_extend(&[cid[0], cid[1], cid[2], cid[3], 0x81, 0x00, 0x40]);
    let second_init = zero_extend(&[cid[0], cid[1], cid[2], cid[3], 0x80]);
    ctx.client().send_packet(Endpoint::MainHid, &init)?;
    ctx.client().send_packet(Endpoint::MainHid, &second_init)?;
    expect_hid_error(ctx, Endpoint::MainHid, cid, CtapHidError::InvalidSeq)?;
    Ok(())
}

fn test_unexpected_seq(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let init = zero_extend(&[cid[0], cid[1], cid[2], cid[3], 0x81, 0x00, 0x40]);
    let bad_cont = zero_extend(&[cid[0], cid[1], cid[2], cid[3], 0x01]);
    ctx.client().send_packet(Endpoint::MainHid, &init)?;
    ctx.client().send_packet(Endpoint::MainHid, &bad_cont)?;
    expect_hid_error(ctx, Endpoint::MainHid, cid, CtapHidError::InvalidSeq)?;
    Ok(())
}

fn test_timed_out_packet(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let init = zero_extend(&[cid[0], cid[1], cid[2], cid[3], 0x81, 0x00, 0x40]);
    ctx.client().send_packet(Endpoint::MainHid, &init)?;
    ctx.wait_ms(hid_msg_timeout_ms(ctx));
    let cont = zero_extend(&[cid[0], cid[1], cid[2], cid[3], 0x00]);
    ctx.client().send_packet(Endpoint::MainHid, &cont)?;
    expect_hid_error(ctx, Endpoint::MainHid, cid, CtapHidError::MsgTimeout)?;
    Ok(())
}

fn test_timed_out_new_init(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let init = zero_extend(&[cid[0], cid[1], cid[2], cid[3], 0x81, 0x00, 0x40]);
    ctx.client().send_packet(Endpoint::MainHid, &init)?;
    ctx.wait_ms(hid_msg_timeout_ms(ctx));
    let cont = zero_extend(&[cid[0], cid[1], cid[2], cid[3], 0x00]);
    ctx.client().send_packet(Endpoint::MainHid, &init)?;
    ctx.client().send_packet(Endpoint::MainHid, &cont)?;
    let reply = recv_message_or_err(ctx, Endpoint::MainHid)?;
    check_eq!(reply.cid, cid);
    check_eq!(reply.cmd, CtapHidCommand::Ping as u8);
    check_eq!(reply.payload, vec![0x00; 0x40]);
    Ok(())
}

fn test_init_sync(ctx: &mut TestContext) -> TestResult {
    let cid = ctx.client().cid();
    let partial_ping = byte_extend(&[cid[0], cid[1], cid[2], cid[3], 0x81, 0x02, 0x00], 0x51);
    ctx.client().send_packet(Endpoint::MainHid, &partial_ping)?;

    let nonce = [0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0];
    let init_pkt = build_single_packet(cid, CtapHidCommand::Init as u8, &nonce);
    ctx.client().send_packet(Endpoint::MainHid, &init_pkt)?;
    let reply = recv_message_or_err(ctx, Endpoint::MainHid)?;
    check_eq!(reply.cid, cid);
    check_eq!(reply.cmd, CtapHidCommand::Init as u8);
    let parsed = HidInitResponse::parse(&reply.payload)?;
    check_eq!(parsed.nonce, nonce);
    check_eq!(parsed.cid, cid);
    Ok(())
}
