//! AirPods Pro 3 `RTBuddy` heart-rate stream control and `SensorDataWX` frame decoding.

use crate::control::{ControlCommand, ControlId};

/// Opcode of an AACP `RTBuddy` `SensorDataWX` frame (`04 00 04 00 17 00 ...`).
pub const OPCODE_RTBUDDY: u16 = 0x0017;

/// 1 Hz sampling period in microseconds, matching iOS heart-rate cadence.
pub const PERIOD_1HZ_US: u32 = 1_000_000;

/// Legacy `RTBuddy` service identifier for heart-rate stream control (8* firmware).
pub const SERVICE_HEARTRATE: u8 = 0x13;

/// Newer `RTBuddy` service identifier for heart-rate stream control (9* firmware).
pub const SERVICE_HEARTRATE_COMMAND: u8 = 0x54;

const AACP_RTBUDDY_HEADER_LEN: usize = 12;
const MAX_RTBUDDY_PAYLOAD_LEN: usize = 16 * 1024;

/// First 10 bytes of the 12-byte AACP `RTBuddy` `SensorDataWX` header.
const RTBUDDY_FRAME_PREFIX: [u8; 10] = [0x04, 0x00, 0x04, 0x00, 0x17, 0x00, 0x00, 0x00, 0x10, 0x00];

/// Live sensor-data log types observed across AirPods Pro 3 firmware revisions.
const LIVE_SENSOR_DATA_LOG_TYPES: [u64; 2] = [1, 3];

/// Known 3-byte status trailers at bytes 15..18 of an 18-byte HR payload.
const KNOWN_HEART_RATE_STATUS_TAILS: [[u8; 3]; 6] = [
    [0x10, 0x00, 0x00],
    [0x10, 0x00, 0x80],
    [0x20, 0x00, 0x00],
    [0x20, 0x80, 0x00],
    [0x20, 0x02, 0x80],
    [0x20, 0x82, 0x80],
];

const FIELD_LOG_TYPE: u32 = 2;
const FIELD_SERVICE: u32 = 1;
const FIELD_COMMAND_PAYLOAD: u32 = 3;

/// Services that carry heart-rate reports across firmware revisions (19, 20, 84).
const HEART_RATE_REPORT_SERVICES: [u64; 3] = [84, 20, 19];

const HEART_RATE_PAYLOAD_LEN: usize = 18;
const HEART_RATE_BPM_OFFSET: usize = 1;
const HEART_RATE_CONFIDENCE_OFFSET: usize = 2;
/// Warm-up readings have low confidence (~20) and can be inaccurate; locked readings are >= 0x80.
const MIN_HEART_RATE_CONFIDENCE: u8 = 0x80;
const HEART_RATE_STATUS_TAIL_OFFSET: usize = 15;
const MIN_BPM: u8 = 30;
const MAX_BPM: u8 = 220;

const SENSOR_DATA_COMMAND_FIELDS: [u32; 5] = [5, 7, 8, 9, 12];
const MAX_COMMAND_ENVELOPE_DEPTH: u32 = 3;
const MAX_PAYLOAD_WRAPPER_DEPTH: u32 = 3;
const MAX_COMMANDS_PER_FRAME: usize = 16;
const MAX_PAYLOAD_CANDIDATES_PER_COMMAND: usize = 12;
const MAX_PROTO_FIELDS: usize = 96;
const MAX_PROTO_FIELD_NUMBER: u32 = 4_096;

const WIRE_VARINT: u8 = 0;
const WIRE_FIXED64: u8 = 1;
const WIRE_LENGTH_DELIMITED: u8 = 2;
const WIRE_FIXED32: u8 = 5;

/// One validated heart-rate reading decoded from an `RTBuddy` `SensorDataWX` frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeartRateSample {
    /// Beats per minute, validated within `30..=220`.
    pub bpm: u8,
    /// Sensor confidence byte, validated `>= 0x80`.
    pub confidence: u8,
}

/// Control command that powers the PPG measurement engine on (`true`) or off (`false`).
/// Unlike standard `ControlCommand::switch` (which uses `0x02` for off), `HRM_STATE` uses `0x00` for off.
#[must_use]
pub const fn hrm_state_command(enabled: bool) -> ControlCommand {
    ControlCommand {
        id: ControlId::HRM_STATE,
        value: [if enabled { 0x01 } else { 0x00 }, 0, 0, 0],
    }
}

const fn seq_varint2(seq: u16) -> (u8, u8) {
    let low = (seq & 0x007F).to_le_bytes()[0];
    let high = ((seq >> 7) & 0x007F).to_le_bytes()[0];
    (0x80 | low, high)
}

/// Form A sensor-stream control frame (28 bytes, two-byte varint sequence, older 8* firmware).
/// Pass `period_us = 0` to stop the stream.
#[must_use]
pub const fn sensor_stream(seq: u16, stream_id: u8, period_us: u32) -> [u8; 28] {
    let (s0, s1) = seq_varint2(seq);
    let p = period_us.to_le_bytes();
    [
        0x04, 0x00, 0x04, 0x00, // accessory header
        0x17, 0x00, 0x00, 0x00, // opcode (RTBuddy)
        0x10, 0x00, // descriptor (SensorDataWX)
        0x10, 0x00, // payload length = 16
        0x08, s0, s1, // field 1: sequence (2-byte varint)
        0x42, 0x0B, // field 8: ServiceSettings (11 bytes)
        0x08, stream_id, // field 1: service id
        0x10, 0x02, // field 2: setting = 2
        0x1A, 0x05, // field 3: config (5 bytes)
        0x01, p[0], p[1], p[2], p[3], // mode 1 + period µs LE
    ]
}

/// Newer sensor-stream control frame (29 bytes, single-byte varint sequence + top-level field 2 = 2).
/// Pass `period_us = 0` to stop the stream.
#[must_use]
pub const fn hr_stream(seq: u8, service: u8, period_us: u32) -> [u8; 29] {
    let p = period_us.to_le_bytes();
    [
        0x04, 0x00, 0x04, 0x00, // accessory header
        0x17, 0x00, 0x00, 0x00, // opcode (RTBuddy)
        0x10, 0x00, // descriptor (SensorDataWX)
        0x11, 0x00, // payload length = 17
        0x08, seq & 0x7F, // field 1: sequence (1-byte varint)
        0x10, 0x02, // field 2: log_type = 2
        0x42, 0x0B, // field 8: ServiceSettings (11 bytes)
        0x08, service, // field 1: service id
        0x10, 0x02, // field 2: setting = 2
        0x1A, 0x05, // field 3: config (5 bytes)
        0x01, p[0], p[1], p[2], p[3], // mode 1 + period µs LE
    ]
}

/// AACP 1.3 init, service 0 — CONNECT.
pub const HR_CONNECT_SERVICE_0: [u8; 16] = [
    0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
/// AACP 1.3 init, service 0 — CAPABILITIES.
pub const HR_CAPABILITIES_SERVICE_0: [u8; 7] = [0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00];
/// AACP 1.3 init, service 4 — CONNECT.
pub const HR_CONNECT_SERVICE_4: [u8; 16] = [
    0x00, 0x00, 0x04, 0x00, 0x01, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];
/// AACP 1.3 init, service 4 — CAPABILITIES.
pub const HR_CAPABILITIES_SERVICE_4: [u8; 7] = [0x04, 0x00, 0x04, 0x00, 0x01, 0x00, 0x00];

/// `SensorDataWX` `request_all_descriptors` (field 4 empty) to discover `RTBuddy` sensor services.
#[must_use]
pub fn request_all_descriptors(seq: u16, with_log_type: bool) -> Vec<u8> {
    let (s0, s1) = seq_varint2(seq);
    let mut payload = vec![0x08, s0, s1];
    if with_log_type {
        payload.extend_from_slice(&[0x10, 0x02]);
    }
    payload.extend_from_slice(&[0x22, 0x00]);
    let len = u16::try_from(payload.len()).unwrap_or(0).to_le_bytes();
    let mut frame = vec![
        0x04, 0x00, 0x04, 0x00, 0x17, 0x00, 0x00, 0x00, 0x10, 0x00, len[0], len[1],
    ];
    frame.extend_from_slice(&payload);
    frame
}

/// Sequence of packets that performs AACP 1.3 init, discovers `RTBuddy` descriptors, enables the
/// PPG engine, and starts 1 Hz heart-rate reporting on newer (service 84) and older (service 19) firmware.
#[must_use]
pub fn enable_packets(seq: u8) -> [Vec<u8>; 9] {
    let seq16 = u16::from(seq.max(1));
    [
        HR_CONNECT_SERVICE_0.to_vec(),
        HR_CAPABILITIES_SERVICE_0.to_vec(),
        HR_CONNECT_SERVICE_4.to_vec(),
        HR_CAPABILITIES_SERVICE_4.to_vec(),
        request_all_descriptors(seq16, false),
        request_all_descriptors(seq16.saturating_add(1), true),
        hrm_state_command(true).encode(),
        hr_stream(seq, SERVICE_HEARTRATE_COMMAND, PERIOD_1HZ_US).to_vec(),
        sensor_stream(seq16, SERVICE_HEARTRATE, PERIOD_1HZ_US).to_vec(),
    ]
}

/// Sequence of packets that stops 1 Hz heart-rate reporting and powers down the PPG engine.
#[must_use]
pub fn disable_packets(seq: u8) -> [Vec<u8>; 3] {
    let seq16 = u16::from(seq.max(1));
    [
        hr_stream(seq, SERVICE_HEARTRATE_COMMAND, 0).to_vec(),
        sensor_stream(seq16, SERVICE_HEARTRATE, 0).to_vec(),
        hrm_state_command(false).encode(),
    ]
}

/// Parses one complete control-channel SDU as an `RTBuddy` `SensorDataWX` heart-rate frame.
/// Returns the last validated reading in the frame, or `None` if the frame is not a live HR report.
#[must_use]
pub fn parse_sdu(sdu: &[u8]) -> Option<HeartRateSample> {
    if !sdu.starts_with(&RTBUDDY_FRAME_PREFIX) {
        return None;
    }
    let len_bytes: [u8; 2] = sdu.get(10..12)?.try_into().ok()?;
    let payload_len = usize::from(u16::from_le_bytes(len_bytes));
    if payload_len == 0 || payload_len > MAX_RTBUDDY_PAYLOAD_LEN {
        return None;
    }
    let frame_end = AACP_RTBUDDY_HEADER_LEN.checked_add(payload_len)?;
    let payload = sdu.get(AACP_RTBUDDY_HEADER_LEN..frame_end)?;
    decode_sensor_data_frame(payload)
}

struct ProtoField {
    number: u32,
    wire_type: u8,
    varint_value: Option<u64>,
    value_start: usize,
    value_end: usize,
}

fn decode_sensor_data_frame(payload: &[u8]) -> Option<HeartRateSample> {
    let top = parse_proto_message(payload, 0, payload.len())?;
    let log_type = top
        .iter()
        .find(|f| f.number == FIELD_LOG_TYPE && f.wire_type == WIRE_VARINT)
        .and_then(|f| f.varint_value)?;
    if !LIVE_SENSOR_DATA_LOG_TYPES.contains(&log_type) {
        return None;
    }

    let mut commands = Vec::new();
    for field in &top {
        if field.wire_type == WIRE_LENGTH_DELIMITED
            && SENSOR_DATA_COMMAND_FIELDS.contains(&field.number)
            && commands.len() < MAX_COMMANDS_PER_FRAME
        {
            collect_heart_rate_commands(
                payload,
                field.value_start,
                field.value_end,
                0,
                &mut commands,
            );
        }
    }

    let mut latest = None;
    for cmd_fields in &commands {
        for field in cmd_fields {
            if field.number != FIELD_COMMAND_PAYLOAD || field.wire_type != WIRE_LENGTH_DELIMITED {
                continue;
            }
            let mut candidates = Vec::new();
            collect_payload_candidates(
                payload,
                field.value_start,
                field.value_end,
                0,
                &mut candidates,
            );
            for candidate in &candidates {
                if let Some(sample) = validate_heart_rate_payload(candidate) {
                    latest = Some(sample);
                }
            }
        }
    }
    latest
}

fn collect_heart_rate_commands(
    data: &[u8],
    start: usize,
    end: usize,
    depth: u32,
    commands: &mut Vec<Vec<ProtoField>>,
) {
    if commands.len() >= MAX_COMMANDS_PER_FRAME {
        return;
    }
    let Some(fields) = parse_proto_message(data, start, end) else {
        return;
    };
    let is_hr_command = fields.iter().any(|f| {
        f.number == FIELD_SERVICE
            && f.wire_type == WIRE_VARINT
            && f.varint_value
                .is_some_and(|v| HEART_RATE_REPORT_SERVICES.contains(&v))
    }) && fields
        .iter()
        .any(|f| f.number == FIELD_COMMAND_PAYLOAD && f.wire_type == WIRE_LENGTH_DELIMITED);

    if is_hr_command {
        commands.push(fields);
        return;
    }
    if depth >= MAX_COMMAND_ENVELOPE_DEPTH {
        return;
    }
    let next_depth = depth.saturating_add(1);
    for field in &fields {
        if field.wire_type == WIRE_LENGTH_DELIMITED && commands.len() < MAX_COMMANDS_PER_FRAME {
            collect_heart_rate_commands(
                data,
                field.value_start,
                field.value_end,
                next_depth,
                commands,
            );
        }
    }
}

fn collect_payload_candidates<'a>(
    data: &'a [u8],
    start: usize,
    end: usize,
    depth: u32,
    candidates: &mut Vec<&'a [u8]>,
) {
    if candidates.len() >= MAX_PAYLOAD_CANDIDATES_PER_COMMAND {
        return;
    }
    let Some(direct) = data.get(start..end) else {
        return;
    };
    if !candidates.contains(&direct) {
        candidates.push(direct);
    }
    if depth >= MAX_PAYLOAD_WRAPPER_DEPTH {
        return;
    }
    let Some(wrapper) = parse_proto_message(data, start, end) else {
        return;
    };
    let next_depth = depth.saturating_add(1);
    for field in &wrapper {
        if field.wire_type == WIRE_LENGTH_DELIMITED
            && candidates.len() < MAX_PAYLOAD_CANDIDATES_PER_COMMAND
        {
            collect_payload_candidates(
                data,
                field.value_start,
                field.value_end,
                next_depth,
                candidates,
            );
        }
    }
}

fn validate_heart_rate_payload(payload: &[u8]) -> Option<HeartRateSample> {
    if payload.len() != HEART_RATE_PAYLOAD_LEN {
        return None;
    }
    let bpm = *payload.get(HEART_RATE_BPM_OFFSET)?;
    if !(MIN_BPM..=MAX_BPM).contains(&bpm) {
        return None;
    }
    let confidence = *payload.get(HEART_RATE_CONFIDENCE_OFFSET)?;
    if confidence < MIN_HEART_RATE_CONFIDENCE {
        return None;
    }
    let tail = payload.get(HEART_RATE_STATUS_TAIL_OFFSET..HEART_RATE_PAYLOAD_LEN)?;
    if !KNOWN_HEART_RATE_STATUS_TAILS
        .iter()
        .any(|known| known.as_slice() == tail)
    {
        return None;
    }
    Some(HeartRateSample { bpm, confidence })
}

fn parse_proto_message(data: &[u8], start: usize, end: usize) -> Option<Vec<ProtoField>> {
    let span = end.checked_sub(start)?;
    if end > data.len() || span > MAX_RTBUDDY_PAYLOAD_LEN {
        return None;
    }
    let mut fields = Vec::new();
    let mut offset = start;
    while offset < end {
        if fields.len() >= MAX_PROTO_FIELDS {
            return None;
        }
        let (tag, next) = read_varint(data, offset, end)?;
        let field_number = u32::try_from(tag >> 3).ok()?;
        let wire_type = u8::try_from(tag & 0x07).ok()?;
        if field_number == 0 || field_number > MAX_PROTO_FIELD_NUMBER {
            return None;
        }
        offset = next;
        match wire_type {
            WIRE_VARINT => {
                let (value, after) = read_varint(data, offset, end)?;
                fields.push(ProtoField {
                    number: field_number,
                    wire_type,
                    varint_value: Some(value),
                    value_start: offset,
                    value_end: after,
                });
                offset = after;
            }
            WIRE_FIXED64 => {
                let after = offset.checked_add(8)?;
                if after > end {
                    return None;
                }
                fields.push(ProtoField {
                    number: field_number,
                    wire_type,
                    varint_value: None,
                    value_start: offset,
                    value_end: after,
                });
                offset = after;
            }
            WIRE_LENGTH_DELIMITED => {
                let (len_u64, after_len) = read_varint(data, offset, end)?;
                let len = usize::try_from(len_u64).ok()?;
                let after = after_len.checked_add(len)?;
                if after > end {
                    return None;
                }
                fields.push(ProtoField {
                    number: field_number,
                    wire_type,
                    varint_value: None,
                    value_start: after_len,
                    value_end: after,
                });
                offset = after;
            }
            WIRE_FIXED32 => {
                let after = offset.checked_add(4)?;
                if after > end {
                    return None;
                }
                fields.push(ProtoField {
                    number: field_number,
                    wire_type,
                    varint_value: None,
                    value_start: offset,
                    value_end: after,
                });
                offset = after;
            }
            _ => return None,
        }
    }
    Some(fields)
}

fn read_varint(data: &[u8], start: usize, end: usize) -> Option<(u64, usize)> {
    let mut value = 0u64;
    let mut shift = 0u32;
    let mut offset = start;
    while offset < end {
        let byte = *data.get(offset)?;
        offset = offset.checked_add(1)?;
        value |= u64::from(byte & 0x7F).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some((value, offset));
        }
        shift = shift.checked_add(7)?;
        if shift >= 64 {
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_rtbuddy_sdu(log_type: u8, service: u8, payload: &[u8]) -> Vec<u8> {
        let mut cmd = vec![
            0x08, // field 1 (service), varint
            service,
            0x1A, // field 3 (payload), length-delimited
            u8::try_from(payload.len()).expect("short test payload"),
        ];
        cmd.extend_from_slice(payload);

        let mut body = vec![
            0x10, // field 2 (log_type), varint
            log_type,
            0x3A, // field 7 (command), length-delimited
            u8::try_from(cmd.len()).expect("short test cmd"),
        ];
        body.extend_from_slice(&cmd);
        let len = u16::try_from(body.len())
            .expect("short test body")
            .to_le_bytes();
        let mut sdu = RTBUDDY_FRAME_PREFIX.to_vec();
        sdu.extend_from_slice(&len);
        sdu.extend_from_slice(&body);
        sdu
    }

    fn hr_payload(bpm: u8, confidence: u8, tail: [u8; 3]) -> [u8; 18] {
        let mut p = [0u8; 18];
        p[0] = 0x01;
        p[1] = bpm;
        p[2] = confidence;
        p[15..18].copy_from_slice(&tail);
        p
    }

    #[test]
    fn sensor_stream_matches_captured_heart_rate_start() {
        let frame = sensor_stream(152, SERVICE_HEARTRATE, PERIOD_1HZ_US);
        let expected: [u8; 28] = [
            0x04, 0x00, 0x04, 0x00, 0x17, 0x00, 0x00, 0x00, 0x10, 0x00, 0x10, 0x00, 0x08, 0x98,
            0x01, 0x42, 0x0b, 0x08, 0x13, 0x10, 0x02, 0x1a, 0x05, 0x01, 0x40, 0x42, 0x0f, 0x00,
        ];
        assert_eq!(frame, expected);
    }

    #[test]
    fn hr_stream_encodes_service_84_and_stop() {
        let start = hr_stream(1, SERVICE_HEARTRATE_COMMAND, PERIOD_1HZ_US);
        assert_eq!(start[10..12], [0x11, 0x00]);
        assert_eq!(start[14..16], [0x10, 0x02]);
        assert_eq!(start[19], SERVICE_HEARTRATE_COMMAND);
        assert_eq!(start[25..29], PERIOD_1HZ_US.to_le_bytes());

        let stop = hr_stream(2, SERVICE_HEARTRATE_COMMAND, 0);
        assert_eq!(stop[25..29], [0, 0, 0, 0]);
    }

    #[test]
    fn hrm_state_command_uses_zero_for_off() {
        assert_eq!(
            hrm_state_command(true).frame(),
            [0x04, 0x00, 0x04, 0x00, 0x09, 0x00, 0x30, 0x01, 0x00, 0x00, 0x00]
        );
        assert_eq!(
            hrm_state_command(false).frame(),
            [0x04, 0x00, 0x04, 0x00, 0x09, 0x00, 0x30, 0x00, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn parse_sdu_accepts_valid_frames_across_services_and_log_types() {
        for (log_type, service, tail) in [
            (1, 19, [0x10, 0x00, 0x00]),
            (3, 20, [0x20, 0x80, 0x00]),
            (1, 84, [0x20, 0x82, 0x80]),
        ] {
            let payload = hr_payload(72, 0xC8, tail);
            let sdu = build_rtbuddy_sdu(log_type, service, &payload);
            assert_eq!(
                parse_sdu(&sdu),
                Some(HeartRateSample {
                    bpm: 72,
                    confidence: 0xC8,
                })
            );
        }
    }

    #[test]
    fn parse_sdu_rejects_warmup_out_of_range_and_non_live_frames() {
        let warmup = build_rtbuddy_sdu(1, 20, &hr_payload(137, 0x14, [0x10, 0x00, 0x00]));
        assert_eq!(parse_sdu(&warmup), None);

        let low_bpm = build_rtbuddy_sdu(1, 20, &hr_payload(29, 0xC0, [0x10, 0x00, 0x00]));
        assert_eq!(parse_sdu(&low_bpm), None);
        let high_bpm = build_rtbuddy_sdu(1, 20, &hr_payload(221, 0xC0, [0x10, 0x00, 0x00]));
        assert_eq!(parse_sdu(&high_bpm), None);

        let bad_tail = build_rtbuddy_sdu(1, 20, &hr_payload(72, 0xC0, [0xFF, 0x00, 0x00]));
        assert_eq!(parse_sdu(&bad_tail), None);

        let non_live = build_rtbuddy_sdu(2, 20, &hr_payload(72, 0xC0, [0x10, 0x00, 0x00]));
        assert_eq!(parse_sdu(&non_live), None);

        let motion = build_rtbuddy_sdu(1, 16, &hr_payload(72, 0xC0, [0x10, 0x00, 0x00]));
        assert_eq!(parse_sdu(&motion), None);
    }
}
