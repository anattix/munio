use super::*;
use crate::xml::parse_document;

const RPID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const PID: [u8; 16] = [16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1];

#[test]
fn fragment_encode_decode_stream_and_reassembly_roundtrip() {
    let fragmenter = PsrpFragmenter::new(8).ok();
    assert!(fragmenter.is_some());
    let Some(fragmenter) = fragmenter else {
        return;
    };
    let payload = b"0123456789abcdefghij";
    let frags = fragmenter.fragment(7, payload).ok();
    assert!(frags.is_some());
    let Some(frags) = frags else {
        return;
    };
    assert_eq!(frags.len(), 3);
    assert!(frags[0].is_start() && !frags[0].is_end());
    assert!(!frags[1].is_start() && !frags[1].is_end());
    assert!(!frags[2].is_start() && frags[2].is_end());

    let mut stream = Vec::new();
    for f in &frags {
        let encoded = f.encode().ok();
        assert!(encoded.is_some());
        if let Some(enc) = encoded {
            assert_eq!(PsrpFragment::decode_single(&enc).ok().as_ref(), Some(f));
            stream.extend_from_slice(&enc);
        }
    }
    let decoded_stream = decode_fragment_stream(&stream).ok();
    assert_eq!(decoded_stream, Some(frags));

    let mut reassembler = PsrpReassembler::default();
    assert_eq!(reassembler.buffered_bytes(), 0);
    assert_eq!(reassembler.inflight_count(), 0);
    if let Some(decoded) = decoded_stream {
        assert_eq!(reassembler.push(decoded[0].clone()), Ok(None));
        assert_eq!(reassembler.buffered_bytes(), 8);
        assert_eq!(reassembler.inflight_count(), 1);
        assert_eq!(reassembler.push(decoded[1].clone()), Ok(None));
        assert_eq!(reassembler.buffered_bytes(), 16);
        let done = reassembler.push(decoded[2].clone());
        assert_eq!(done, Ok(Some(payload.to_vec())));
        assert_eq!(reassembler.buffered_bytes(), 0);
        assert_eq!(reassembler.inflight_count(), 0);
        // Replay of completed object_id must fail closed
        assert!(reassembler.push(decoded[0].clone()).is_err());
    }
}

#[test]
fn fragment_validation_and_reassembler_reject_malformed_and_oversized() {
    assert!(PsrpFragmenter::new(0).is_err());
    assert!(PsrpFragmenter::new(MAX_PSRP_FRAGMENT_BYTES + 1).is_err());
    if let Ok(f) = PsrpFragmenter::new(4) {
        assert!(f.fragment(0, b"abc").is_err());
        assert!(f.fragment(1, b"").is_err());
        assert!(f.fragment(1, &vec![b'a'; 4 * 129]).is_err());
        assert!(
            f.fragment(1, &vec![b'a'; MAX_PSRP_MESSAGE_BYTES + 1])
                .is_err()
        );
    }

    // Reserved flags, object_id 0, missing START on 0, START on >0, empty blob
    assert!(validate_fragment_header(0, 0, PSRP_FLAG_START, 1, 16).is_err());
    assert!(validate_fragment_header(1, 0, 0x04 | PSRP_FLAG_START, 1, 16).is_err());
    assert!(validate_fragment_header(1, 0, 0x00, 1, 16).is_err());
    assert!(validate_fragment_header(1, 1, PSRP_FLAG_START, 1, 16).is_err());
    assert!(validate_fragment_header(1, 0, PSRP_FLAG_START, 0, 16).is_err());
    assert!(validate_fragment_header(1, 0, PSRP_FLAG_START, 17, 16).is_err());

    assert!(PsrpFragment::decode_single(&[0u8; 10]).is_err());
    assert!(decode_fragment_stream(&[]).is_err());

    let valid = PsrpFragment {
        object_id: 1,
        fragment_id: 0,
        flags: PSRP_FLAG_START | PSRP_FLAG_END,
        data: b"hi".to_vec(),
    };
    if let Ok(mut enc) = valid.encode() {
        enc.push(0x99);
        assert!(PsrpFragment::decode_single(&enc).is_err());
        // Truncated payload
        enc.truncate(PSRP_FRAGMENT_HEADER_BYTES + 1);
        assert!(PsrpFragment::decode_single(&enc).is_err());
    }

    // Reassembler bounds and ordering checks
    let mut r = PsrpReassembler::with_limits(1, 2, 6, 6);
    // Unknown continuation
    assert!(
        r.push(PsrpFragment {
            object_id: 99,
            fragment_id: 1,
            flags: PSRP_FLAG_END,
            data: b"a".to_vec(),
        })
        .is_err()
    );
    // Single fragment exceeding max_message_bytes
    assert!(
        r.push(PsrpFragment {
            object_id: 50,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: b"1234567".to_vec(),
        })
        .is_err()
    );
    // Start object 1 (4 bytes)
    assert_eq!(
        r.push(PsrpFragment {
            object_id: 1,
            fragment_id: 0,
            flags: PSRP_FLAG_START,
            data: b"abcd".to_vec(),
        }),
        Ok(None)
    );
    // Duplicate START
    assert!(
        r.push(PsrpFragment {
            object_id: 1,
            fragment_id: 0,
            flags: PSRP_FLAG_START,
            data: b"ab".to_vec(),
        })
        .is_err()
    );
    // Max inflight objects exceeded (limit 1)
    assert!(
        r.push(PsrpFragment {
            object_id: 2,
            fragment_id: 0,
            flags: PSRP_FLAG_START,
            data: b"x".to_vec(),
        })
        .is_err()
    );
    // Out-of-order / exceeds max_fragments_per_object
    assert!(
        r.push(PsrpFragment {
            object_id: 1,
            fragment_id: 2,
            flags: PSRP_FLAG_END,
            data: b"e".to_vec(),
        })
        .is_err()
    );
    // Overflow max_message_bytes on continuation
    assert!(
        r.push(PsrpFragment {
            object_id: 1,
            fragment_id: 1,
            flags: PSRP_FLAG_END,
            data: b"efg".to_vec(),
        })
        .is_err()
    );
    // Valid completion
    assert_eq!(
        r.push(PsrpFragment {
            object_id: 1,
            fragment_id: 1,
            flags: PSRP_FLAG_END,
            data: b"ef".to_vec(),
        }),
        Ok(Some(b"abcdef".to_vec()))
    );

    // Total buffer limit across two objects
    let mut r2 = PsrpReassembler::with_limits(2, 4, 8, 5);
    assert_eq!(
        r2.push(PsrpFragment {
            object_id: 10,
            fragment_id: 0,
            flags: PSRP_FLAG_START,
            data: b"1234".to_vec(),
        }),
        Ok(None)
    );
    assert!(
        r2.push(PsrpFragment {
            object_id: 11,
            fragment_id: 0,
            flags: PSRP_FLAG_START,
            data: b"56".to_vec(),
        })
        .is_err()
    );
    assert!(
        r2.push(PsrpFragment {
            object_id: 10,
            fragment_id: 1,
            flags: 0,
            data: b"56".to_vec(),
        })
        .is_err()
    );
}

#[test]
fn psrp_message_and_runspace_pipeline_fsms_enforce_strict_transitions()
-> Result<(), Box<dyn std::error::Error>> {
    assert!(RunspacePoolFsm::new([0u8; 16]).is_err());
    let mut pool = RunspacePoolFsm::new(RPID)?;
    assert_eq!(pool.rpid(), RPID);
    assert_eq!(pool.state(), RunspacePoolState::BeforeOpen);
    assert_eq!(pool.application_private_data_xml(), None);
    assert!(pool.require_opened().is_err());
    pool.begin_open()?;
    assert!(pool.begin_open().is_err());

    // Opened or APPLICATION_PRIVATE_DATA before SESSION_CAPABILITY must fail
    let opened_msg = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_RUNSPACEPOOL_STATE,
        RPID,
        [0u8; 16],
        String::from("<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>"),
    )?;
    assert!(pool.apply_server_message(&opened_msg).is_err());
    let app_data_msg = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_APPLICATION_PRIVATE_DATA,
        RPID,
        [0u8; 16],
        String::from(
            "<Obj RefId=\"0\"><MS><Obj N=\"PSVersionTable\" RefId=\"1\"><MS><Version N=\"PSVersion\">5.1</Version></MS></Obj></MS></Obj>",
        ),
    )?;
    assert!(pool.apply_server_message(&app_data_msg).is_err());

    // Server SESSION_CAPABILITY MUST carry all-zero RPID per [MS-PSRP] §3.2.5.4.1.2.
    let cap_msg = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_SESSION_CAPABILITY,
        [0u8; 16],
        [0u8; 16],
        String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
    )?;
    assert_eq!(cap_msg.destination(), PSRP_DESTINATION_CLIENT);
    assert_eq!(cap_msg.message_type(), PSRP_MSG_SESSION_CAPABILITY);
    assert_eq!(cap_msg.rpid(), [0u8; 16]);
    assert_eq!(cap_msg.pid(), [0u8; 16]);
    assert_eq!(cap_msg.xml_document().root.local_name, "Obj");

    let enc = cap_msg.encode();
    assert_eq!(PsrpMessage::decode(&enc), Ok(cap_msg.clone()));
    let mut with_bom = enc[..PSRP_MESSAGE_HEADER_BYTES].to_vec();
    with_bom.extend_from_slice(&[0xEF, 0xBB, 0xBF]);
    with_bom.extend_from_slice(&enc[PSRP_MESSAGE_HEADER_BYTES..]);
    assert_eq!(PsrpMessage::decode(&with_bom), Ok(cap_msg.clone()));

    // Wrong destination / non-zero rpid on SESSION_CAPABILITY / non-zero pid rejected
    let wrong_dest = PsrpMessage::new(
        PSRP_DESTINATION_SERVER,
        PSRP_MSG_SESSION_CAPABILITY,
        [0u8; 16],
        [0u8; 16],
        cap_msg.data_xml().to_owned(),
    )?;
    assert!(pool.apply_server_message(&wrong_dest).is_err());
    let nonzero_rpid_cap = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_SESSION_CAPABILITY,
        RPID,
        [0u8; 16],
        cap_msg.data_xml().to_owned(),
    )?;
    assert_eq!(
        pool.apply_server_message(&nonzero_rpid_cap),
        Err(WinRmError::Psrp(
            "SESSION_CAPABILITY must carry all-zero rpid"
        ))
    );
    let wrong_pid_cap = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_SESSION_CAPABILITY,
        [0u8; 16],
        PID,
        cap_msg.data_xml().to_owned(),
    )?;
    assert!(pool.apply_server_message(&wrong_pid_cap).is_err());

    pool.apply_server_message(&cap_msg)?;
    assert_eq!(pool.peer_protocol_version(), Some((2, 3)));
    // Duplicate SESSION_CAPABILITY during Opening fails closed.
    assert_eq!(
        pool.apply_server_message(&cap_msg),
        Err(WinRmError::Psrp(
            "unexpected SESSION_CAPABILITY outside initial Opening state"
        ))
    );
    // Zero-RPID pool-scoped messages (APPLICATION_PRIVATE_DATA / RUNSPACEPOOL_STATE) fail closed.
    let zero_rpid_app_data = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_APPLICATION_PRIVATE_DATA,
        [0u8; 16],
        [0u8; 16],
        app_data_msg.data_xml().to_owned(),
    )?;
    assert_eq!(
        pool.apply_server_message(&zero_rpid_app_data),
        Err(WinRmError::Psrp("psrp runspace pool rpid mismatch"))
    );
    let zero_rpid_state = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_RUNSPACEPOOL_STATE,
        [0u8; 16],
        [0u8; 16],
        opened_msg.data_xml().to_owned(),
    )?;
    assert_eq!(
        pool.apply_server_message(&zero_rpid_state),
        Err(WinRmError::Psrp("psrp runspace pool rpid mismatch"))
    );
    let wrong_rpid_state = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_RUNSPACEPOOL_STATE,
        PID,
        [0u8; 16],
        opened_msg.data_xml().to_owned(),
    )?;
    assert_eq!(
        pool.apply_server_message(&wrong_rpid_state),
        Err(WinRmError::Psrp("psrp runspace pool rpid mismatch"))
    );

    // Standard server creation sequence emits APPLICATION_PRIVATE_DATA before Opened.
    pool.apply_server_message(&app_data_msg)?;
    assert_eq!(
        pool.application_private_data_xml(),
        Some(app_data_msg.data_xml())
    );
    // Duplicate APPLICATION_PRIVATE_DATA fails closed.
    assert!(pool.apply_server_message(&app_data_msg).is_err());
    // Reconnect-only RUNSPACEPOOL_INIT_DATA and interactive RUNSPACEPOOL_HOST_CALL fail distinctly.
    let init_data_msg = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_RUNSPACEPOOL_INIT_DATA,
        RPID,
        [0u8; 16],
        String::from("<Obj><MS><I32 N=\"MinRunspaces\">1</I32></MS></Obj>"),
    )?;
    assert_eq!(
        pool.apply_server_message(&init_data_msg),
        Err(WinRmError::Psrp(
            "RUNSPACEPOOL_INIT_DATA is unsupported during fresh runspace pool creation"
        ))
    );
    let pool_host_call = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_RUNSPACEPOOL_HOST_CALL,
        RPID,
        [0u8; 16],
        String::from("<Obj><MS><I64 N=\"ci\">1</I64></MS></Obj>"),
    )?;
    assert_eq!(
        pool.apply_server_message(&pool_host_call),
        Err(WinRmError::Psrp(
            "unsupported RUNSPACEPOOL_HOST_CALL interactive host callback"
        ))
    );

    pool.apply_server_message(&opened_msg)?;
    assert_eq!(pool.state(), RunspacePoolState::Opened);
    pool.require_opened()?;

    // Pipeline FSM checks
    assert!(PipelineFsm::new([0u8; 16], PID).is_err());
    assert!(PipelineFsm::new(RPID, [0u8; 16]).is_err());
    let mut pipe = PipelineFsm::new(RPID, PID)?;
    assert!(!pipe.state().is_terminal());
    pipe.mark_running()?;
    assert!(pipe.mark_running().is_err());

    let out_msg = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_PIPELINE_OUTPUT,
        RPID,
        PID,
        String::from("<S>{\"status\":\"applied\",\"tag\":\"name_x005F_x0041_\"}</S>"),
    )?;
    pipe.apply_server_message(&out_msg)?;
    assert_eq!(
        pipe.outputs(),
        &[String::from(
            "{\"status\":\"applied\",\"tag\":\"name_x0041_\"}"
        )]
    );

    let err_msg = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_ERROR_RECORD,
        RPID,
        PID,
        String::from("<Obj><MS><S N=\"Message\">access_x0020_denied</S></MS></Obj>"),
    )?;
    pipe.apply_server_message(&err_msg)?;
    assert_eq!(pipe.error_records(), &[String::from("access denied")]);

    // All 5 informational stream record types accepted with PSRP string decoding.
    for (msg_type, xml, expected_stream, expected_text) in [
        (
            PSRP_MSG_PROGRESS_RECORD,
            "<Obj><MS><S N=\"Activity\">Installing_x0020_KB</S></MS></Obj>",
            PipelineInfoStream::Progress,
            "Installing KB",
        ),
        (
            PSRP_MSG_VERBOSE_RECORD,
            "<S>verbose_x005F_x0041_</S>",
            PipelineInfoStream::Verbose,
            "verbose_x0041_",
        ),
        (
            PSRP_MSG_WARNING_RECORD,
            "<S>warn_x000A_line2</S>",
            PipelineInfoStream::Warning,
            "warn\nline2",
        ),
        (
            PSRP_MSG_DEBUG_RECORD,
            "<S>dbg</S>",
            PipelineInfoStream::Debug,
            "dbg",
        ),
        (
            PSRP_MSG_INFORMATION_RECORD,
            "<Obj><MS><S N=\"MessageData\">info_x0020_msg</S></MS></Obj>",
            PipelineInfoStream::Information,
            "info msg",
        ),
    ] {
        let info_msg = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            msg_type,
            RPID,
            PID,
            String::from(xml),
        )?;
        pipe.apply_server_message(&info_msg)?;
        assert_eq!(
            pipe.info_records().last(),
            Some(&PipelineInfoRecord {
                stream: expected_stream,
                message: String::from(expected_text),
            })
        );
    }
    assert_eq!(pipe.info_records().len(), 5);

    // Interactive PIPELINE_HOST_CALL rejected with distinct error.
    let pipe_host_call = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_PIPELINE_HOST_CALL,
        RPID,
        PID,
        String::from("<Obj><MS><I64 N=\"ci\">2</I64></MS></Obj>"),
    )?;
    assert_eq!(
        pipe.apply_server_message(&pipe_host_call),
        Err(WinRmError::Psrp(
            "unsupported PIPELINE_HOST_CALL interactive host callback"
        ))
    );

    let running_state = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_PIPELINE_STATE,
        RPID,
        PID,
        String::from("<Obj><MS><I32 N=\"PipelineState\">1</I32></MS></Obj>"),
    )?;
    pipe.apply_server_message(&running_state)?;

    let done_state = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_PIPELINE_STATE,
        RPID,
        PID,
        String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
    )?;
    pipe.apply_server_message(&done_state)?;
    assert_eq!(pipe.state(), PipelineState::Completed);
    assert!(pipe.state().is_terminal());
    // Post-terminal message rejected
    assert!(pipe.apply_server_message(&out_msg).is_err());

    // Broken / Closing / Closed / unknown pool transitions
    let mut p2 = RunspacePoolFsm::new(RPID)?;
    p2.begin_open()?;
    let low_ver = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_SESSION_CAPABILITY,
        [0u8; 16],
        [0u8; 16],
        String::from("<Obj><MS><Version N=\"protocolversion\">2.2</Version></MS></Obj>"),
    )?;
    assert!(p2.apply_server_message(&low_ver).is_err());
    assert_eq!(p2.state(), RunspacePoolState::Broken);
    // Unexpected SESSION_CAPABILITY outside Opening fails
    assert!(p2.apply_server_message(&cap_msg).is_err());

    // Oversized APPLICATION_PRIVATE_DATA fails closed.
    let mut p3 = RunspacePoolFsm::new(RPID)?;
    p3.begin_open()?;
    p3.apply_server_message(&cap_msg)?;
    let oversized_app = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_APPLICATION_PRIVATE_DATA,
        RPID,
        [0u8; 16],
        format!("<S>{}</S>", "a".repeat(MAX_APPLICATION_PRIVATE_DATA_BYTES)),
    )?;
    assert!(p3.apply_server_message(&oversized_app).is_err());

    let closing_msg = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_RUNSPACEPOOL_STATE,
        RPID,
        [0u8; 16],
        String::from("<Obj><MS><I32 N=\"RunspaceState\">4</I32></MS></Obj>"),
    )?;
    pool.apply_server_message(&closing_msg)?;
    assert_eq!(pool.state(), RunspacePoolState::Closing);
    let closed_msg = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_RUNSPACEPOOL_STATE,
        RPID,
        [0u8; 16],
        String::from("<Obj><MS><I32 N=\"RunspaceState\">3</I32></MS></Obj>"),
    )?;
    pool.apply_server_message(&closed_msg)?;
    assert_eq!(pool.state(), RunspacePoolState::Closed);
    // Closed is absorbing: Broken, Closing, and Opened are all rejected and keep state Closed.
    let broken_msg = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_RUNSPACEPOOL_STATE,
        RPID,
        [0u8; 16],
        String::from("<Obj><MS><I32 N=\"RunspaceState\">5</I32></MS></Obj>"),
    )?;
    assert!(pool.apply_server_message(&broken_msg).is_err());
    assert_eq!(pool.state(), RunspacePoolState::Closed);
    assert!(pool.apply_server_message(&closing_msg).is_err());
    assert_eq!(pool.state(), RunspacePoolState::Closed);
    assert!(pool.apply_server_message(&opened_msg).is_err());
    assert_eq!(pool.state(), RunspacePoolState::Closed);

    // Opened -> Broken transitions to Broken, and Broken is absorbing.
    let mut p_broken = RunspacePoolFsm::new(RPID)?;
    p_broken.begin_open()?;
    p_broken.apply_server_message(&cap_msg)?;
    p_broken.apply_server_message(&opened_msg)?;
    assert_eq!(p_broken.state(), RunspacePoolState::Opened);
    assert!(p_broken.apply_server_message(&broken_msg).is_err());
    assert_eq!(p_broken.state(), RunspacePoolState::Broken);
    assert!(p_broken.apply_server_message(&closing_msg).is_err());
    assert_eq!(p_broken.state(), RunspacePoolState::Broken);
    assert!(p_broken.apply_server_message(&closed_msg).is_err());
    assert_eq!(p_broken.state(), RunspacePoolState::Broken);
    assert!(p_broken.apply_server_message(&opened_msg).is_err());
    assert_eq!(p_broken.state(), RunspacePoolState::Broken);

    // BeforeOpen and Opening reject invalid RunspacePoolState transitions.
    let mut p_before = RunspacePoolFsm::new(RPID)?;
    assert!(p_before.apply_server_message(&opened_msg).is_err());
    assert_eq!(p_before.state(), RunspacePoolState::BeforeOpen);
    p_before.begin_open()?;
    p_before.apply_server_message(&cap_msg)?;
    assert!(p_before.apply_server_message(&closing_msg).is_err());
    assert!(p_before.apply_server_message(&closed_msg).is_err());

    // Top-level CLIXML member strictness: reject nested MS spoof, wrong tag, duplicate, mixed content.
    for bad_cap_xml in [
        "<Obj><MS><Obj N=\"Nested\"><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj></MS></Obj>",
        "<Obj><MS><S N=\"protocolversion\">2.3</S></MS></Obj>",
        "<Obj><MS><Version N=\"protocolversion\">2.3</Version><Version N=\"protocolversion\">2.3</Version></MS></Obj>",
        "<Obj><MS><Version N=\"protocolversion\">2.<x/>3</Version></MS></Obj>",
        "<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS><MS/></Obj>",
        "<S>not-an-obj</S>",
    ] {
        let mut p_bad = RunspacePoolFsm::new(RPID)?;
        p_bad.begin_open()?;
        let bad_cap = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from(bad_cap_xml),
        )?;
        assert!(
            p_bad.apply_server_message(&bad_cap).is_err(),
            "expected rejection for malformed capability CLIXML: {bad_cap_xml}"
        );
    }
    for bad_state_xml in [
        "<Obj><MS><Obj N=\"Nested\"><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj></MS></Obj>",
        "<Obj><MS><S N=\"RunspaceState\">2</S></MS></Obj>",
        "<Obj><MS><I32 N=\"RunspaceState\">2</I32><I32 N=\"RunspaceState\">2</I32></MS></Obj>",
        "<Obj><MS><I32 N=\"RunspaceState\">2<x/></I32></MS></Obj>",
    ] {
        let mut p_bad = RunspacePoolFsm::new(RPID)?;
        p_bad.begin_open()?;
        p_bad.apply_server_message(&cap_msg)?;
        let bad_st = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_RUNSPACEPOOL_STATE,
            RPID,
            [0u8; 16],
            String::from(bad_state_xml),
        )?;
        assert!(
            p_bad.apply_server_message(&bad_st).is_err(),
            "expected rejection for malformed RunspaceState CLIXML: {bad_state_xml}"
        );
    }

    // PipelineState::Stopping (2) is non-terminal; accepts in-flight messages and terminal states,
    // rejects regression back to Running or duplicate Stopping.
    let mut pipe_stopping = PipelineFsm::new(RPID, PID)?;
    pipe_stopping.mark_running()?;
    let stopping_state = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_PIPELINE_STATE,
        RPID,
        PID,
        String::from("<Obj><MS><I32 N=\"PipelineState\">2</I32></MS></Obj>"),
    )?;
    pipe_stopping.apply_server_message(&stopping_state)?;
    assert_eq!(pipe_stopping.state(), PipelineState::Stopping);
    assert!(!pipe_stopping.state().is_terminal());
    pipe_stopping.apply_server_message(&out_msg)?;
    assert_eq!(pipe_stopping.outputs().len(), 1);
    assert!(pipe_stopping.apply_server_message(&running_state).is_err());
    assert!(pipe_stopping.apply_server_message(&stopping_state).is_err());
    let completed_from_stopping = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_PIPELINE_STATE,
        RPID,
        PID,
        String::from("<Obj><MS><I32 N=\"PipelineState\">4</I32></MS></Obj>"),
    )?;
    assert!(
        pipe_stopping
            .apply_server_message(&completed_from_stopping)
            .is_err()
    );
    assert_eq!(pipe_stopping.state(), PipelineState::Stopping);
    let stopped_state = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_PIPELINE_STATE,
        RPID,
        PID,
        String::from("<Obj><MS><I32 N=\"PipelineState\">3</I32></MS></Obj>"),
    )?;
    pipe_stopping.apply_server_message(&stopped_state)?;
    assert_eq!(pipe_stopping.state(), PipelineState::Stopped);
    assert!(pipe_stopping.state().is_terminal());

    let mut pipe_bad_state = PipelineFsm::new(RPID, PID)?;
    pipe_bad_state.mark_running()?;
    for bad_pipe_xml in [
        "<Obj><MS><Obj N=\"Nested\"><MS><I32 N=\"PipelineState\">4</I32></MS></Obj></MS></Obj>",
        "<Obj><MS><S N=\"PipelineState\">4</S></MS></Obj>",
        "<Obj><MS><I32 N=\"PipelineState\">4</I32><I32 N=\"PipelineState\">4</I32></MS></Obj>",
        "<Obj><MS><I32 N=\"PipelineState\">4<x/></I32></MS></Obj>",
    ] {
        let msg = PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PIPELINE_STATE,
            RPID,
            PID,
            String::from(bad_pipe_xml),
        )?;
        assert!(
            pipe_bad_state.apply_server_message(&msg).is_err(),
            "expected rejection for malformed PipelineState CLIXML: {bad_pipe_xml}"
        );
    }

    let bad_state_msg = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_RUNSPACEPOOL_STATE,
        RPID,
        [0u8; 16],
        String::from("<Obj><MS><I32 N=\"RunspaceState\">99</I32></MS></Obj>"),
    )?;
    assert!(pool.apply_server_message(&bad_state_msg).is_err());
    let bad_type_msg = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_PIPELINE_OUTPUT,
        RPID,
        [0u8; 16],
        String::from("<S>x</S>"),
    )?;
    assert!(pool.apply_server_message(&bad_type_msg).is_err());

    // Pipeline FSM additional states, info record caps, & mismatch rejections
    let mut pipe2 = PipelineFsm::new(RPID, PID)?;
    assert_eq!(pipe2.rpid, RPID);
    assert_eq!(pipe2.pid, PID);
    assert!(pipe2.apply_server_message(&out_msg).is_err()); // NotStarted
    pipe2.mark_running()?;
    assert!(
        pipe2
            .apply_server_message(&PsrpMessage::new(
                PSRP_DESTINATION_SERVER,
                PSRP_MSG_PIPELINE_OUTPUT,
                RPID,
                PID,
                out_msg.data_xml().to_owned(),
            )?)
            .is_err()
    );
    assert!(
        pipe2
            .apply_server_message(&PsrpMessage::new(
                PSRP_DESTINATION_CLIENT,
                PSRP_MSG_PIPELINE_OUTPUT,
                PID,
                PID,
                out_msg.data_xml().to_owned(),
            )?)
            .is_err()
    );
    assert!(
        pipe2
            .apply_server_message(&PsrpMessage::new(
                PSRP_DESTINATION_CLIENT,
                PSRP_MSG_PIPELINE_OUTPUT,
                RPID,
                RPID,
                out_msg.data_xml().to_owned(),
            )?)
            .is_err()
    );
    assert!(
        pipe2
            .apply_server_message(&PsrpMessage::new(
                PSRP_DESTINATION_CLIENT,
                PSRP_MSG_SESSION_CAPABILITY,
                RPID,
                PID,
                out_msg.data_xml().to_owned(),
            )?)
            .is_err()
    );
    let missing_str_out = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_PIPELINE_OUTPUT,
        RPID,
        PID,
        String::from("<Obj><MS><I32 N=\"X\">1</I32></MS></Obj>"),
    )?;
    assert!(pipe2.apply_server_message(&missing_str_out).is_err());

    // Wrapped <S> child skips preceding non-<S> children (kills `child.local_name == "S"` mutation).
    let wrapped_str_out = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_PIPELINE_OUTPUT,
        RPID,
        PID,
        String::from("<Obj><X>not-string</X><S>picked-string</S></Obj>"),
    )?;
    pipe2.apply_server_message(&wrapped_str_out)?;
    assert_eq!(pipe2.outputs(), &[String::from("picked-string")]);

    let stopped_msg = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_PIPELINE_STATE,
        RPID,
        PID,
        String::from("<Obj><MS><I32 N=\"PipelineState\">3</I32></MS></Obj>"),
    )?;
    pipe2.apply_server_message(&stopped_msg)?;
    assert_eq!(pipe2.state(), PipelineState::Stopped);
    assert!(pipe2.state().is_terminal());

    let mut pipe3 = PipelineFsm::new(RPID, PID)?;
    pipe3.mark_running()?;
    let failed = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_PIPELINE_STATE,
        RPID,
        PID,
        String::from("<Obj><MS><I32 N=\"PipelineState\">5</I32></MS></Obj>"),
    )?;
    pipe3.apply_server_message(&failed)?;
    assert_eq!(pipe3.state(), PipelineState::Failed);
    assert!(pipe3.state().is_terminal());

    let mut pipe4 = PipelineFsm::new(RPID, PID)?;
    pipe4.mark_running()?;
    let bad_code = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_PIPELINE_STATE,
        RPID,
        PID,
        String::from("<Obj><MS><I32 N=\"PipelineState\">99</I32></MS></Obj>"),
    )?;
    assert!(pipe4.apply_server_message(&bad_code).is_err());

    // Duplicate PIPELINE_OUTPUT fails closed immediately.
    let mut pipe_dup = PipelineFsm::new(RPID, PID)?;
    pipe_dup.mark_running()?;
    pipe_dup.apply_server_message(&out_msg)?;
    assert!(pipe_dup.apply_server_message(&out_msg).is_err());

    // Info record count cap drops-and-counts excess records without aborting the pipeline.
    let mut pipe5 = PipelineFsm::new(RPID, PID)?;
    pipe5.mark_running()?;
    let short_info = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_PROGRESS_RECORD,
        RPID,
        PID,
        String::from("<S>progress-tick</S>"),
    )?;
    for _ in 0..1_000 {
        pipe5.apply_server_message(&short_info)?;
    }
    assert_eq!(pipe5.info_records().len(), MAX_PIPELINE_INFO_RECORDS);
    assert_eq!(
        pipe5.dropped_info_records(),
        u64::try_from(1_000 - MAX_PIPELINE_INFO_RECORDS).unwrap_or(0)
    );
    pipe5.apply_server_message(&out_msg)?;
    assert_eq!(pipe5.outputs().len(), 1);

    // Info record byte cap drops-and-counts excess records without aborting the pipeline.
    let mut pipe6 = PipelineFsm::new(RPID, PID)?;
    pipe6.mark_running()?;
    let big_chunk = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_WARNING_RECORD,
        RPID,
        PID,
        format!("<S>{}</S>", "w".repeat(32 * 1024)),
    )?;
    pipe6.apply_server_message(&big_chunk)?;
    pipe6.apply_server_message(&big_chunk)?;
    pipe6.apply_server_message(&short_info)?;
    assert_eq!(pipe6.info_records().len(), 2);
    assert_eq!(pipe6.dropped_info_records(), 1);

    // Error record count & byte caps drop-and-count without aborting the pipeline.
    assert_eq!(MAX_PIPELINE_ERROR_RECORDS, 64);
    assert_eq!(MAX_PIPELINE_ERROR_BYTES, 32 * 1024);
    let mut pipe7 = PipelineFsm::new(RPID, PID)?;
    pipe7.mark_running()?;
    let short_err = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_ERROR_RECORD,
        RPID,
        PID,
        String::from("<S>e</S>"),
    )?;
    for _ in 0..(MAX_PIPELINE_ERROR_RECORDS + 10) {
        pipe7.apply_server_message(&short_err)?;
    }
    assert_eq!(pipe7.error_records().len(), MAX_PIPELINE_ERROR_RECORDS);
    assert_eq!(pipe7.dropped_error_records(), 10);

    let mut pipe8 = PipelineFsm::new(RPID, PID)?;
    pipe8.mark_running()?;
    let big_err = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_ERROR_RECORD,
        RPID,
        PID,
        format!("<S>{}</S>", "e".repeat(16 * 1024)),
    )?;
    pipe8.apply_server_message(&big_err)?;
    pipe8.apply_server_message(&big_err)?;
    pipe8.apply_server_message(&short_err)?;
    assert_eq!(pipe8.error_records().len(), 2);
    assert_eq!(pipe8.dropped_error_records(), 1);

    // Local mark_closed() transitions an Opened pool to Closed and rejects require_opened().
    let mut p_local_close = RunspacePoolFsm::new(RPID)?;
    p_local_close.begin_open()?;
    p_local_close.apply_server_message(&cap_msg)?;
    p_local_close.apply_server_message(&opened_msg)?;
    assert_eq!(p_local_close.state(), RunspacePoolState::Opened);
    p_local_close.require_opened()?;
    p_local_close.mark_closed();
    assert_eq!(p_local_close.state(), RunspacePoolState::Closed);
    assert!(p_local_close.require_opened().is_err());

    pool.mark_closed();
    assert_eq!(pool.state(), RunspacePoolState::Closed);
    Ok(())
}

#[test]
fn ms_psrp_wire_constants_and_independently_encoded_raw_frames()
-> Result<(), Box<dyn std::error::Error>> {
    // Normative [MS-PSRP] §2.2.1 message type numeric values.
    assert_eq!(PSRP_MSG_SESSION_CAPABILITY, 0x0001_0002);
    assert_eq!(PSRP_MSG_INIT_RUNSPACEPOOL, 0x0001_0004);
    assert_eq!(PSRP_MSG_RUNSPACEPOOL_STATE, 0x0002_1005);
    assert_eq!(PSRP_MSG_CREATE_PIPELINE, 0x0002_1006);
    assert_eq!(PSRP_MSG_APPLICATION_PRIVATE_DATA, 0x0002_1009);
    assert_eq!(PSRP_MSG_RUNSPACEPOOL_INIT_DATA, 0x0002_100B);
    assert_eq!(PSRP_MSG_RUNSPACEPOOL_HOST_CALL, 0x0002_1100);
    assert_eq!(PSRP_MSG_PIPELINE_INPUT, 0x0004_1002);
    assert_eq!(PSRP_MSG_END_OF_PIPELINE_INPUT, 0x0004_1003);
    assert_eq!(PSRP_MSG_PIPELINE_OUTPUT, 0x0004_1004);
    assert_eq!(PSRP_MSG_ERROR_RECORD, 0x0004_1005);
    assert_eq!(PSRP_MSG_PIPELINE_STATE, 0x0004_1006);
    assert_eq!(PSRP_MSG_DEBUG_RECORD, 0x0004_1007);
    assert_eq!(PSRP_MSG_VERBOSE_RECORD, 0x0004_1008);
    assert_eq!(PSRP_MSG_WARNING_RECORD, 0x0004_1009);
    assert_eq!(PSRP_MSG_PROGRESS_RECORD, 0x0004_1010);
    assert_eq!(PSRP_MSG_INFORMATION_RECORD, 0x0004_1011);
    assert_eq!(PSRP_MSG_PIPELINE_HOST_CALL, 0x0004_1100);

    let build_raw_frame = |msg_type_le: [u8; 4], rpid: [u8; 16], pid: [u8; 16], xml: &[u8]| {
        let mut raw = Vec::with_capacity(40 + xml.len());
        raw.extend_from_slice(&[0x01, 0x00, 0x00, 0x00]); // Client destination = 1 LE
        raw.extend_from_slice(&msg_type_le);
        raw.extend_from_slice(&rpid);
        raw.extend_from_slice(&pid);
        raw.extend_from_slice(xml);
        raw
    };

    // Independently hand-encoded raw wire acquisition sequence:
    // 1. SESSION_CAPABILITY (0x00010002) with all-zero RPID
    // 2. RUNSPACEPOOL_HOST_CALL (0x00021100) rejected with distinct host-call error
    // 3. RUNSPACEPOOL_STATE (0x00021005) with bound RPID transitions pool to Opened
    let mut pool = RunspacePoolFsm::new(RPID)?;
    pool.begin_open()?;
    let raw_cap = build_raw_frame(
        [0x02, 0x00, 0x01, 0x00],
        [0u8; 16],
        [0u8; 16],
        b"<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>",
    );
    pool.apply_server_message(&PsrpMessage::decode(&raw_cap)?)?;
    assert_eq!(pool.peer_protocol_version(), Some((2, 3)));

    let raw_pool_host_call = build_raw_frame(
        [0x00, 0x11, 0x02, 0x00],
        RPID,
        [0u8; 16],
        b"<Obj><MS><I64 N=\"ci\">7</I64></MS></Obj>",
    );
    assert_eq!(
        pool.apply_server_message(&PsrpMessage::decode(&raw_pool_host_call)?),
        Err(WinRmError::Psrp(
            "unsupported RUNSPACEPOOL_HOST_CALL interactive host callback"
        ))
    );

    let raw_opened = build_raw_frame(
        [0x05, 0x10, 0x02, 0x00],
        RPID,
        [0u8; 16],
        b"<Obj><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>",
    );
    pool.apply_server_message(&PsrpMessage::decode(&raw_opened)?)?;
    assert_eq!(pool.state(), RunspacePoolState::Opened);

    // Independently hand-encoded pipeline stream & host-call wire frames.
    let mut pipe = PipelineFsm::new(RPID, PID)?;
    pipe.mark_running()?;
    for (raw_type_le, xml, expected_stream, expected_msg) in [
        (
            [0x07, 0x10, 0x04, 0x00],
            &b"<S>wire-debug</S>"[..],
            PipelineInfoStream::Debug,
            "wire-debug",
        ),
        (
            [0x08, 0x10, 0x04, 0x00],
            &b"<S>wire-verbose</S>"[..],
            PipelineInfoStream::Verbose,
            "wire-verbose",
        ),
        (
            [0x09, 0x10, 0x04, 0x00],
            &b"<S>wire-warning</S>"[..],
            PipelineInfoStream::Warning,
            "wire-warning",
        ),
        (
            [0x10, 0x10, 0x04, 0x00],
            &b"<Obj><MS><S N=\"Activity\">wire-progress</S></MS></Obj>"[..],
            PipelineInfoStream::Progress,
            "wire-progress",
        ),
        (
            [0x11, 0x10, 0x04, 0x00],
            &b"<Obj><MS><S N=\"MessageData\">wire-info</S></MS></Obj>"[..],
            PipelineInfoStream::Information,
            "wire-info",
        ),
    ] {
        let raw = build_raw_frame(raw_type_le, RPID, PID, xml);
        pipe.apply_server_message(&PsrpMessage::decode(&raw)?)?;
        assert_eq!(
            pipe.info_records().last(),
            Some(&PipelineInfoRecord {
                stream: expected_stream,
                message: String::from(expected_msg),
            })
        );
    }

    let raw_pipe_host_call = build_raw_frame(
        [0x00, 0x11, 0x04, 0x00],
        RPID,
        PID,
        b"<Obj><MS><I64 N=\"ci\">8</I64></MS></Obj>",
    );
    assert_eq!(
        pipe.apply_server_message(&PsrpMessage::decode(&raw_pipe_host_call)?),
        Err(WinRmError::Psrp(
            "unsupported PIPELINE_HOST_CALL interactive host callback"
        ))
    );
    Ok(())
}

#[test]
fn psrp_string_escape_roundtrip_underscore_protection_and_surrogates()
-> Result<(), Box<dyn std::error::Error>> {
    // Underscore protection for literal escape-shaped text and overlapping chains.
    assert_eq!(encode_psrp_string("name_x0041_")?, "name_x005F_x0041_");
    assert_eq!(decode_psrp_string("name_x005F_x0041_")?, "name_x0041_");
    assert_eq!(
        encode_psrp_string("_x005F_x0041_")?,
        "_x005F_x005F_x005F_x0041_"
    );
    assert_eq!(
        decode_psrp_string("_x005F_x005F_x005F_x0041_")?,
        "_x005F_x0041_"
    );
    // Every `_x` / `_X` sequence is defensively escaped so 4-hex and 8-hex peer decoders
    // preserve literals verbatim, while non-`_x`/`_X` underscores stay untouched.
    assert_eq!(
        encode_psrp_string("plain_x123_text_xGGGG_")?,
        "plain_x005F_x123_text_x005F_xGGGG_"
    );
    assert_eq!(
        decode_psrp_string("plain_x005F_x123_text_x005F_xGGGG_")?,
        "plain_x123_text_xGGGG_"
    );
    assert_eq!(encode_psrp_string("plain_y123_text")?, "plain_y123_text");
    // 8-hex `_xHHHHHHHH_` and uppercase `_X` sequences are protected on encode and decoded.
    assert_eq!(
        encode_psrp_string("node_x00000022_prod")?,
        "node_x005F_x00000022_prod"
    );
    assert_eq!(
        decode_psrp_string("node_x005F_x00000022_prod")?,
        "node_x00000022_prod"
    );
    assert_eq!(decode_psrp_string("node_x00000022_prod")?, "node\"prod");
    assert_eq!(decode_psrp_string("_X0001F600_")?, "😀");
    assert_eq!(encode_psrp_string("_X0041_")?, "_x005F_X0041_");
    assert_eq!(decode_psrp_string("_X0041_")?, "A");
    assert!(decode_psrp_string("_x0000D800_").is_err());
    assert!(decode_psrp_string("_x00110000_").is_err());
    // Lowercase hex decoded and protected on encode.
    assert_eq!(encode_psrp_string("_x004a_")?, "_x005F_x004a_");
    assert_eq!(decode_psrp_string("_x004a_")?, "J");
    // Control chars and supplementary Unicode scalar (UTF-16 surrogate pair).
    let sample = "line1\r\n\t\0_x0041_😀_x005F_end";
    let enc = encode_psrp_string(sample)?;
    assert_eq!(
        enc,
        "line1_x000D__x000A__x0009__x0000__x005F_x0041__xD83D__xDE00__x005F_x005F_end"
    );
    assert_eq!(decode_psrp_string(&enc)?, sample);
    // Unpaired surrogates rejected in strict decode, replaced with U+FFFD in lossy decode.
    assert!(decode_psrp_string("_xD83D_").is_err());
    assert!(decode_psrp_string("_xD83D_abc").is_err());
    assert!(decode_psrp_string("_xD83D__x0041_").is_err());
    assert!(decode_psrp_string("_xDE00_").is_err());
    assert_eq!(decode_psrp_string_lossy("_xD83D_abc")?, "\u{FFFD}abc");
    assert_eq!(decode_psrp_string_lossy("_xD83D__x0041_")?, "\u{FFFD}A");
    assert_eq!(decode_psrp_string_lossy("_xDE00_")?, "\u{FFFD}");
    assert_eq!(decode_psrp_string_lossy("_x00110000_")?, "\u{FFFD}");
    assert_eq!(decode_psrp_string_lossy("_xD83D__xDE00_")?, "😀");
    assert_eq!(decode_psrp_string_lossy("_X0001F600_")?, "😀");
    // Size ceiling enforced.
    let over = "a".repeat(crate::xml::MAX_XML_TEXT_BYTES + 1);
    assert!(encode_psrp_string(&over).is_err());
    assert!(decode_psrp_string(&over).is_err());
    assert!(decode_psrp_string_lossy(&over).is_err());
    Ok(())
}

#[test]
fn exact_psrp_boundaries_concurrent_reassembly_and_clixml_lookup()
-> Result<(), Box<dyn std::error::Error>> {
    // Exact normative constant values.
    assert_eq!(PSRP_VALID_FLAGS_MASK, PSRP_FLAG_START + PSRP_FLAG_END);
    assert_eq!(MAX_PSRP_FRAGMENT_BYTES, 65_536);
    assert_eq!(MAX_PSRP_MESSAGE_BYTES, 524_288);
    assert_eq!(MAX_REASSEMBLER_BUFFER_BYTES, 1_048_576);

    // validate_fragment_header exact max_fragment_bytes boundary.
    assert!(validate_fragment_header(1, 0, PSRP_FLAG_START, 16, 16).is_ok());
    assert!(validate_fragment_header(1, 0, PSRP_FLAG_START, 17, 16).is_err());

    // decode_fragment_prefix distinguishes < 21 (header) vs == 21 (payload).
    assert_eq!(
        decode_fragment_prefix(&[0u8; 20], 64),
        Err(WinRmError::Psrp("truncated psrp fragment header"))
    );
    let mut hdr_only = [0u8; PSRP_FRAGMENT_HEADER_BYTES];
    hdr_only[7] = 1; // object_id = 1
    hdr_only[16] = PSRP_FLAG_START;
    hdr_only[20] = 1; // blob_len = 1
    assert_eq!(
        decode_fragment_prefix(&hdr_only, 64),
        Err(WinRmError::Psrp("truncated psrp fragment payload"))
    );

    // PsrpFragmenter exact MAX_PSRP_MESSAGE_BYTES & MAX_FRAGMENTS_PER_OBJECT boundaries.
    let big_frag = PsrpFragmenter::new(MAX_PSRP_FRAGMENT_BYTES)?;
    let exact_msg = vec![b'x'; MAX_PSRP_MESSAGE_BYTES];
    assert_eq!(big_frag.fragment(1, &exact_msg)?.len(), 8);
    let over_msg = vec![b'x'; MAX_PSRP_MESSAGE_BYTES + 1];
    assert!(big_frag.fragment(1, &over_msg).is_err());

    let one_byte_frag = PsrpFragmenter::new(1)?;
    let exact_chunks = vec![b'a'; 128];
    assert_eq!(one_byte_frag.fragment(1, &exact_chunks)?.len(), 128);
    let over_chunks = vec![b'a'; 129];
    assert!(one_byte_frag.fragment(1, &over_chunks).is_err());

    // PsrpReassembler concurrent multi-object continuation + exact message & buffer ceilings.
    let mut exact_single = PsrpReassembler::with_limits(2, 4, 8, 8);
    assert_eq!(
        exact_single.push(PsrpFragment {
            object_id: 5,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: b"12345678".to_vec(),
        })?,
        Some(b"12345678".to_vec())
    );
    assert_eq!(
        exact_single.push(PsrpFragment {
            object_id: 6,
            fragment_id: 0,
            flags: PSRP_FLAG_START,
            data: b"12345678".to_vec(),
        })?,
        None
    );

    let mut reasm = PsrpReassembler::with_limits(2, 4, 8, 10);
    assert_eq!(
        reasm.push(PsrpFragment {
            object_id: 10,
            fragment_id: 0,
            flags: PSRP_FLAG_START,
            data: b"AA".to_vec(),
        })?,
        None
    );
    assert_eq!(
        reasm.push(PsrpFragment {
            object_id: 20,
            fragment_id: 0,
            flags: PSRP_FLAG_START,
            data: b"BB".to_vec(),
        })?,
        None
    );
    // Complete object 20 (second in-flight slot) while hitting exact 8-byte message & 10-byte total buffer ceilings.
    assert_eq!(
        reasm.push(PsrpFragment {
            object_id: 20,
            fragment_id: 1,
            flags: PSRP_FLAG_END,
            data: b"BBBBBB".to_vec(),
        })?,
        Some(b"BBBBBBBB".to_vec())
    );
    assert_eq!(
        reasm.push(PsrpFragment {
            object_id: 10,
            fragment_id: 1,
            flags: PSRP_FLAG_END,
            data: b"AAAAAA".to_vec(),
        })?,
        Some(b"AAAAAAAA".to_vec())
    );

    // PsrpMessage::encode and decode exact MAX_PSRP_MESSAGE_BYTES & exact 40-byte header boundary.
    let mut header_only_msg = [0u8; PSRP_MESSAGE_HEADER_BYTES];
    header_only_msg[0..4].copy_from_slice(&PSRP_DESTINATION_CLIENT.to_le_bytes());
    assert_eq!(
        PsrpMessage::decode(&header_only_msg[..PSRP_MESSAGE_HEADER_BYTES - 1]),
        Err(WinRmError::Psrp("truncated psrp message header"))
    );
    assert_eq!(
        PsrpMessage::decode(&[]),
        Err(WinRmError::Psrp("truncated psrp message header"))
    );
    assert!(matches!(
        PsrpMessage::decode(&header_only_msg),
        Err(WinRmError::Xml(_))
    ));

    let inner_cap = MAX_PSRP_MESSAGE_BYTES - PSRP_MESSAGE_HEADER_BYTES - "<r></r>".len();
    // Use valid nested XML children so no single text node exceeds MAX_XML_TEXT_BYTES.
    let chunk_text = "a".repeat(200_000);
    let tail_len = inner_cap - "<x>".len() * 2 - "</x>".len() * 2 - chunk_text.len() * 2;
    let tail_text = "b".repeat(tail_len - "<y>".len() - "</y>".len());
    let exact_xml = format!("<r><x>{chunk_text}</x><x>{chunk_text}</x><y>{tail_text}</y></r>");
    assert_eq!(
        PSRP_MESSAGE_HEADER_BYTES + exact_xml.len(),
        MAX_PSRP_MESSAGE_BYTES
    );
    let exact_psrp = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_PIPELINE_OUTPUT,
        RPID,
        PID,
        exact_xml.clone(),
    )?;
    let encoded_exact = exact_psrp.encode();
    assert_eq!(encoded_exact.len(), MAX_PSRP_MESSAGE_BYTES);
    assert_eq!(PsrpMessage::decode(&encoded_exact)?, exact_psrp);

    let mut over_xml = exact_xml;
    over_xml.push(' ');
    assert!(
        PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PIPELINE_OUTPUT,
            RPID,
            PID,
            over_xml,
        )
        .is_err()
    );
    let mut over_raw = encoded_exact;
    over_raw.push(b' ');
    assert!(PsrpMessage::decode(&over_raw).is_err());

    // Non-recursive schema-specific CLIXML extractors ignore prefixed attributes, non-<S>
    // elements, empty values, and deeply nested spoofed nodes.
    let clixml_err = parse_document(
        b"<Obj xmlns:p=\"urn:p\"><MS><S p:N=\"Message\">spoof</S><Obj N=\"Nested\"><MS><S N=\"Message\">deep-spoof</S></MS></Obj><Obj N=\"Exception\"><Props><S N=\"Message\">real-exc</S></Props></Obj><S N=\"Message\">outer</S></MS></Obj>",
    )?;
    assert_eq!(extract_error_record_message(&clixml_err), Some("real-exc"));
    let clixml_err_details = parse_document(
        b"<Obj><Props><S N=\"ErrorDetails_Message\">details-msg</S><S N=\"Message\">fallback</S></Props></Obj>",
    )?;
    assert_eq!(
        extract_error_record_message(&clixml_err_details),
        Some("details-msg")
    );
    let clixml_info = parse_document(
        b"<Obj><MS><S N=\"Message\">not-info-data</S><Obj N=\"Nested\"><MS><S N=\"MessageData\">deep-spoof</S></MS></Obj></MS></Obj>",
    )?;
    assert_eq!(extract_information_record_message(&clixml_info), None);
    let clixml_info_ok = parse_document(
        b"<Obj><MS><I32 N=\"MessageData\">42</I32><S N=\"MessageData\">real-info</S></MS></Obj>",
    )?;
    assert_eq!(
        extract_information_record_message(&clixml_info_ok),
        Some("real-info")
    );
    Ok(())
}

#[test]
fn psrp_error_branches_and_clixml_fallbacks() -> Result<(), WinRmError> {
    // String encode/decode size-ceiling guards.
    let near_cap_plain = "a".repeat(crate::xml::MAX_XML_TEXT_BYTES);
    assert!(encode_psrp_string(&format!("{near_cap_plain}b")).is_err());
    assert!(encode_psrp_string(&format!("{near_cap_plain}\u{0007}")).is_err());
    let near_cap_escaped = "a".repeat(crate::xml::MAX_XML_TEXT_BYTES - 1);
    assert!(decode_psrp_string(&format!("{near_cap_escaped}_x0041__x0042_")).is_err());
    let near_cap_surrogate = "a".repeat(crate::xml::MAX_XML_TEXT_BYTES - 2);
    assert!(decode_psrp_string(&format!("{near_cap_surrogate}_xD83D__xDE00_")).is_err());
    assert!(decode_psrp_string(&format!("{near_cap_plain}x")).is_err());

    // Reassembler out-of-order fragment_id, frontier compaction over > MAX_COMPLETED_OBJECT_HISTORY
    // sequential objects, replay rejection, and out-of-order gap ceiling enforcement.
    let mut r = PsrpReassembler::with_limits(4, 4, 1024, 1024);
    r.push(PsrpFragment {
        object_id: 1,
        fragment_id: 0,
        flags: PSRP_FLAG_START,
        data: vec![b'a'],
    })?;
    assert!(
        r.push(PsrpFragment {
            object_id: 1,
            fragment_id: 2,
            flags: PSRP_FLAG_END,
            data: vec![b'b'],
        })
        .is_err()
    );
    r.push(PsrpFragment {
        object_id: 1,
        fragment_id: 1,
        flags: PSRP_FLAG_END,
        data: vec![b'b'],
    })?;
    // 5,000 sequential objects succeed with O(1) frontier state and full replay rejection.
    for idx in 2..=5_000u64 {
        r.push(PsrpFragment {
            object_id: idx,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: vec![b'c'],
        })?;
    }
    assert!(
        r.push(PsrpFragment {
            object_id: 1,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: vec![b'r'],
        })
        .is_err()
    );
    assert!(
        r.push(PsrpFragment {
            object_id: 5_000,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: vec![b'r'],
        })
        .is_err()
    );

    // Stalling object 5_001 in-flight while completing out-of-order higher objects enforces the
    // bounded above-frontier ceiling, and completing 5_001 retires the contiguous frontier.
    r.push(PsrpFragment {
        object_id: 5_001,
        fragment_id: 0,
        flags: PSRP_FLAG_START,
        data: vec![b's'],
    })?;
    let max_gap = u64::try_from(MAX_COMPLETED_OBJECT_HISTORY).unwrap_or(0);
    for offset in 1..=max_gap {
        r.push(PsrpFragment {
            object_id: 5_001 + offset,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: vec![b'g'],
        })?;
    }
    // Replaying an above-frontier completed object fails closed.
    assert!(
        r.push(PsrpFragment {
            object_id: 5_002,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: vec![b'x'],
        })
        .is_err()
    );
    // Exceeding the above-frontier gap ceiling fails closed.
    assert!(
        r.push(PsrpFragment {
            object_id: 5_001 + max_gap + 1,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: vec![b'd'],
        })
        .is_err()
    );
    // Completing stalled object 5_001 drains the entire contiguous frontier so 5_001 + max_gap + 1 succeeds.
    r.push(PsrpFragment {
        object_id: 5_001,
        fragment_id: 1,
        flags: PSRP_FLAG_END,
        data: vec![b'e'],
    })?;
    r.push(PsrpFragment {
        object_id: 5_001 + max_gap + 1,
        fragment_id: 0,
        flags: PSRP_FLAG_START | PSRP_FLAG_END,
        data: vec![b'd'],
    })?;

    // Persistent skipped object IDs without a stalled in-flight object below the fence slide
    // the monotonic retired frontier forward instead of wedging long-lived sessions.
    let mut sparse = PsrpReassembler::new();
    for id in 2..=(max_gap + 64) {
        let out = sparse.push(PsrpFragment {
            object_id: id,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: vec![b's'],
        })?;
        assert_eq!(out, Some(vec![b's']));
    }
    // Permanently skipped ID 1 and already-completed IDs are retired and fail closed on replay.
    for replayed in [1u64, 2, max_gap + 1, max_gap + 64] {
        assert!(
            sparse
                .push(PsrpFragment {
                    object_id: replayed,
                    fragment_id: 0,
                    flags: PSRP_FLAG_START | PSRP_FLAG_END,
                    data: vec![b'r'],
                })
                .is_err()
        );
    }

    // Focused sliding-fence matrix with small history window:
    // 1) In-flight object strictly above oldest completed ID does NOT block fence advancement.
    // 2) Multi-fragment object completing below completed_above_frontier[0] at capacity slides
    //    the fence cleanly without rejecting itself.
    let mut small = PsrpReassembler::with_limits_and_history(4, 4, 64, 256, 2);
    // Leave ID 1 permanently skipped; start in-flight object 10 above the window.
    assert_eq!(
        small.push(PsrpFragment {
            object_id: 10,
            fragment_id: 0,
            flags: PSRP_FLAG_START,
            data: vec![b'a'],
        })?,
        None
    );
    // Complete IDs 4 and 6 (fills max_completed_history = 2 with gap at 1..=3 and 5).
    assert_eq!(
        small.push(PsrpFragment {
            object_id: 4,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: vec![b'4'],
        })?,
        Some(vec![b'4'])
    );
    assert_eq!(
        small.push(PsrpFragment {
            object_id: 6,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: vec![b'6'],
        })?,
        Some(vec![b'6'])
    );
    // Completing ID 8 advances retired_through to 4 (in-flight 10 > 4 is unaffected).
    assert_eq!(
        small.push(PsrpFragment {
            object_id: 8,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: vec![b'8'],
        })?,
        Some(vec![b'8'])
    );
    assert!(
        small
            .push(PsrpFragment {
                object_id: 1,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![b'x'],
            })
            .is_err()
    );
    assert!(
        small
            .push(PsrpFragment {
                object_id: 4,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![b'x'],
            })
            .is_err()
    );
    // Complete in-flight object 10; succeeds cleanly.
    assert_eq!(
        small.push(PsrpFragment {
            object_id: 10,
            fragment_id: 1,
            flags: PSRP_FLAG_END,
            data: vec![b'b'],
        })?,
        Some(vec![b'a', b'b'])
    );
    // Now test multi-fragment completion where completing object_id < completed_above_frontier[0]
    // at capacity (self is still in-flight while record_completed runs).
    let mut self_lowest = PsrpReassembler::with_limits_and_history(4, 4, 64, 256, 2);
    assert_eq!(
        self_lowest.push(PsrpFragment {
            object_id: 3,
            fragment_id: 0,
            flags: PSRP_FLAG_START,
            data: vec![b'3'],
        })?,
        None
    );
    assert_eq!(
        self_lowest.push(PsrpFragment {
            object_id: 4,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: vec![b'4'],
        })?,
        Some(vec![b'4'])
    );
    assert_eq!(
        self_lowest.push(PsrpFragment {
            object_id: 6,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: vec![b'6'],
        })?,
        Some(vec![b'6'])
    );
    // Completing multi-fragment object 3 sets oldest = min(4, 3) = 3, retires 1..=4, retains 6.
    assert_eq!(
        self_lowest.push(PsrpFragment {
            object_id: 3,
            fragment_id: 1,
            flags: PSRP_FLAG_END,
            data: vec![b'!'],
        })?,
        Some(vec![b'3', b'!'])
    );
    assert!(
        self_lowest
            .push(PsrpFragment {
                object_id: 2,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![b'x'],
            })
            .is_err()
    );
    assert!(
        self_lowest
            .push(PsrpFragment {
                object_id: 6,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![b'x'],
            })
            .is_err()
    );
    // Multi-fragment completion failing because of a lower stalled in-flight object leaves
    // the completing object intact in inflight without losing its buffered bytes.
    let mut atomic = PsrpReassembler::with_limits_and_history(4, 4, 64, 256, 1);
    assert_eq!(
        atomic.push(PsrpFragment {
            object_id: 1,
            fragment_id: 0,
            flags: PSRP_FLAG_START,
            data: vec![b'1'],
        })?,
        None
    );
    assert_eq!(
        atomic.push(PsrpFragment {
            object_id: 2,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: vec![b'2'],
        })?,
        Some(vec![b'2'])
    );
    assert_eq!(
        atomic.push(PsrpFragment {
            object_id: 3,
            fragment_id: 0,
            flags: PSRP_FLAG_START,
            data: vec![b'3'],
        })?,
        None
    );
    assert!(
        atomic
            .push(PsrpFragment {
                object_id: 3,
                fragment_id: 1,
                flags: PSRP_FLAG_END,
                data: vec![b'!'],
            })
            .is_err()
    );
    assert_eq!(atomic.inflight_count(), 2);
    assert_eq!(atomic.buffered_bytes(), 2);

    // Message destination and UTF-8 validation.
    assert!(
        PsrpMessage::new(
            99,
            PSRP_MSG_RUNSPACEPOOL_STATE,
            RPID,
            [0u8; 16],
            String::from("<Obj/>"),
        )
        .is_err()
    );
    let mut raw_msg = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_RUNSPACEPOOL_STATE,
        RPID,
        [0u8; 16],
        String::from("<Obj/>"),
    )?
    .encode();
    raw_msg[0..4].copy_from_slice(&99u32.to_le_bytes());
    assert!(PsrpMessage::decode(&raw_msg).is_err());
    raw_msg[0..4].copy_from_slice(&PSRP_DESTINATION_CLIENT.to_le_bytes());
    raw_msg.truncate(PSRP_MESSAGE_HEADER_BYTES);
    raw_msg.extend_from_slice(&[0xFF, 0xFE]);
    assert!(PsrpMessage::decode(&raw_msg).is_err());

    // Invalid RunspaceState, PipelineState, and protocolversion major/minor.
    let mut pool = RunspacePoolFsm::new(RPID)?;
    pool.begin_open()?;
    assert!(
        pool.apply_server_message(&PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from("<Obj><MS><Version N=\"protocolversion\">x.3</Version></MS></Obj>"),
        )?)
        .is_err()
    );
    assert!(
        pool.apply_server_message(&PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_SESSION_CAPABILITY,
            [0u8; 16],
            [0u8; 16],
            String::from("<Obj><MS><Version N=\"protocolversion\">2.y</Version></MS></Obj>"),
        )?)
        .is_err()
    );
    pool.apply_server_message(&PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_SESSION_CAPABILITY,
        [0u8; 16],
        [0u8; 16],
        String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
    )?)?;
    assert!(
        pool.apply_server_message(&PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_RUNSPACEPOOL_STATE,
            RPID,
            [0u8; 16],
            String::from("<Obj><MS><I32 N=\"RunspaceState\">NaN</I32></MS></Obj>"),
        )?)
        .is_err()
    );

    // Pipeline CLIXML fallback paths (Progress/Verbose/Warning/Debug + invalid PipelineState).
    let mut pipe = PipelineFsm::new(RPID, PID)?;
    pipe.mark_running()?;
    pipe.apply_server_message(&PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_PROGRESS_RECORD,
        RPID,
        PID,
        String::from("<Obj><MS><S N=\"StatusDescription\">halfway</S></MS></Obj>"),
    )?)?;
    pipe.apply_server_message(&PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_PROGRESS_RECORD,
        RPID,
        PID,
        String::from("<Obj><S>plain-progress</S></Obj>"),
    )?)?;
    for (msg_type, expected) in [
        (PSRP_MSG_VERBOSE_RECORD, "v-msg"),
        (PSRP_MSG_WARNING_RECORD, "w-msg"),
        (PSRP_MSG_DEBUG_RECORD, "d-msg"),
    ] {
        pipe.apply_server_message(&PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            msg_type,
            RPID,
            PID,
            format!("<Obj><MS><S N=\"Message\">{expected}</S></MS></Obj>"),
        )?)?;
    }
    assert_eq!(pipe.info_records().len(), 5);
    assert!(
        pipe.apply_server_message(&PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PIPELINE_STATE,
            RPID,
            PID,
            String::from("<Obj><MS><I32 N=\"PipelineState\">bad</I32></MS></Obj>"),
        )?)
        .is_err()
    );
    Ok(())
}

#[test]
fn psrp_escape_helpers_and_exact_size_boundaries() -> Result<(), WinRmError> {
    // Direct predicate checks for every delimiter byte in `_xHHHH_`.
    assert_eq!(is_psrp_escape_at(b"_x1234_"), Some(0x1234));
    assert_eq!(is_psrp_escape_at(b"_x1234"), None);
    assert_eq!(is_psrp_escape_at(b"Ax1234_"), None);
    assert_eq!(is_psrp_escape_at(b"_y1234_"), None);
    assert_eq!(is_psrp_escape_at(b"_x1234Z"), None);

    // Exact BMP ceiling U+FFFF must emit SingleUnit, not a surrogate pair.
    assert_eq!(
        encode_psrp_char('\u{FFFF}')?,
        PsrpEncodedChar::SingleUnit(0xFFFF)
    );

    // Exact MAX_XML_TEXT_BYTES boundaries for push_psrp_code_unit, encode, and decode.
    let max_len = crate::xml::MAX_XML_TEXT_BYTES;
    let mut exact_buf = "a".repeat(max_len - 7);
    push_psrp_code_unit(&mut exact_buf, 0x0001)?;
    assert_eq!(exact_buf.len(), max_len);

    let mut over_buf_1 = "a".repeat(max_len - 6);
    assert_eq!(
        push_psrp_code_unit(&mut over_buf_1, 0x0001),
        Err(WinRmError::Psrp(
            "PSRP encoded string exceeds MAX_XML_TEXT_BYTES"
        ))
    );
    let mut over_buf_2 = "a".repeat(max_len - 5);
    assert_eq!(
        push_psrp_code_unit(&mut over_buf_2, 0x0001),
        Err(WinRmError::Psrp(
            "PSRP encoded string exceeds MAX_XML_TEXT_BYTES"
        ))
    );

    let exact_ascii = "a".repeat(max_len);
    assert_eq!(encode_psrp_string(&exact_ascii)?.len(), max_len);
    assert_eq!(decode_psrp_string(&exact_ascii)?.len(), max_len);

    let over_ascii = "a".repeat(max_len + 1);
    assert_eq!(
        encode_psrp_string(&over_ascii),
        Err(WinRmError::Psrp(
            "PSRP input string exceeds MAX_XML_TEXT_BYTES"
        ))
    );
    assert_eq!(
        decode_psrp_string(&over_ascii),
        Err(WinRmError::Psrp(
            "PSRP encoded string exceeds MAX_XML_TEXT_BYTES"
        ))
    );

    let exact_expanded = format!("\x01{}", "a".repeat(max_len - 7));
    assert_eq!(encode_psrp_string(&exact_expanded)?.len(), max_len);
    let over_expanded_1 = format!("\x01{}", "a".repeat(max_len - 6));
    assert_eq!(
        encode_psrp_string(&over_expanded_1),
        Err(WinRmError::Psrp(
            "PSRP encoded string exceeds MAX_XML_TEXT_BYTES"
        ))
    );
    let over_expanded_2 = format!("\x01{}", "a".repeat(max_len - 5));
    assert_eq!(
        encode_psrp_string(&over_expanded_2),
        Err(WinRmError::Psrp(
            "PSRP encoded string exceeds MAX_XML_TEXT_BYTES"
        ))
    );

    // RunspacePoolFsm APPLICATION_PRIVATE_DATA exact MAX_APPLICATION_PRIVATE_DATA_BYTES boundary.
    assert_eq!(MAX_APPLICATION_PRIVATE_DATA_BYTES, 65_536);
    assert_eq!(MAX_PIPELINE_INFO_BYTES, 65_536);
    let mut pool_exact = RunspacePoolFsm::new(RPID)?;
    pool_exact.begin_open()?;
    pool_exact.apply_server_message(&PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_SESSION_CAPABILITY,
        [0u8; 16],
        [0u8; 16],
        String::from("<Obj><MS><Version N=\"protocolversion\">2.3</Version></MS></Obj>"),
    )?)?;
    let apd_prefix = "<Obj><S>";
    let apd_suffix = "</S></Obj>";
    let exact_apd_xml = format!(
        "{apd_prefix}{}{apd_suffix}",
        "x".repeat(MAX_APPLICATION_PRIVATE_DATA_BYTES - apd_prefix.len() - apd_suffix.len())
    );
    assert_eq!(exact_apd_xml.len(), MAX_APPLICATION_PRIVATE_DATA_BYTES);
    pool_exact.apply_server_message(&PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_APPLICATION_PRIVATE_DATA,
        RPID,
        [0u8; 16],
        exact_apd_xml,
    )?)?;

    // PipelineFsm cumulative info byte limit accepts exact ceiling and drops > ceiling.
    let mut pipe = PipelineFsm::new(RPID, PID)?;
    pipe.mark_running()?;
    let info_chunk = "i".repeat(2048);
    for _ in 0..(MAX_PIPELINE_INFO_BYTES / 2048) {
        pipe.apply_server_message(&PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_INFORMATION_RECORD,
            RPID,
            PID,
            format!("<Obj><MS><S N=\"MessageData\">{info_chunk}</S></MS></Obj>"),
        )?)?;
    }
    assert_eq!(pipe.info_records().len(), MAX_PIPELINE_INFO_BYTES / 2048);
    assert_eq!(pipe.dropped_info_records(), 0);
    // One more 2-byte info record exceeds MAX_PIPELINE_INFO_BYTES strictly (kills > -> >= and > -> ==).
    pipe.apply_server_message(&PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_INFORMATION_RECORD,
        RPID,
        PID,
        String::from("<Obj><MS><S N=\"MessageData\">xx</S></MS></Obj>"),
    )?)?;
    assert_eq!(pipe.info_records().len(), MAX_PIPELINE_INFO_BYTES / 2048);
    assert_eq!(pipe.dropped_info_records(), 1);

    // PipelineFsm cumulative error byte limit accepts exact ceiling and drops > ceiling.
    let err_chunk = "e".repeat(2048);
    for _ in 0..(MAX_PIPELINE_ERROR_BYTES / 2048) {
        pipe.apply_server_message(&PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_ERROR_RECORD,
            RPID,
            PID,
            format!("<Obj><MS><S N=\"Message\">{err_chunk}</S></MS></Obj>"),
        )?)?;
    }
    assert_eq!(pipe.error_records().len(), MAX_PIPELINE_ERROR_BYTES / 2048);
    assert_eq!(pipe.dropped_error_records(), 0);
    pipe.apply_server_message(&PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_ERROR_RECORD,
        RPID,
        PID,
        String::from("<Obj><MS><S N=\"Message\">yy</S></MS></Obj>"),
    )?)?;
    assert_eq!(pipe.error_records().len(), MAX_PIPELINE_ERROR_BYTES / 2048);
    assert_eq!(pipe.dropped_error_records(), 1);

    // Out-of-order completion drains retired frontier entries once the gap closes.
    let mut r = PsrpReassembler::default();
    for obj_id in [2u64, 3u64, 1u64] {
        let assembled = r.push(PsrpFragment {
            object_id: obj_id,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: vec![0x42],
        })?;
        assert_eq!(assembled, Some(vec![0x42]));
    }
    assert_eq!(r.retired_through, 3);
    assert!(r.completed_above_frontier.is_empty());

    // Bounded completed history eviction at capacity:
    // 1) Completing an object older than `completed_above_frontier[0]` retires that object
    //    directly without evicting `completed_above_frontier[0]` or re-inserting `object_id`.
    let mut r_older = PsrpReassembler {
        max_completed_history: 2,
        ..Default::default()
    };
    for obj_id in [4u64, 6u64] {
        assert_eq!(
            r_older.push(PsrpFragment {
                object_id: obj_id,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![0x11],
            })?,
            Some(vec![0x11])
        );
    }
    assert_eq!(r_older.retired_through, 0);
    assert_eq!(r_older.completed_above_frontier, VecDeque::from([4, 6]));
    assert_eq!(
        r_older.push(PsrpFragment {
            object_id: 2,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: vec![0x22],
        })?,
        Some(vec![0x22])
    );
    assert_eq!(r_older.retired_through, 2);
    assert_eq!(r_older.completed_above_frontier, VecDeque::from([4, 6]));
    assert!(
        r_older
            .push(PsrpFragment {
                object_id: 4,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![0x11],
            })
            .is_err()
    );

    // 2) Completing an object newer than `completed_above_frontier[0]` retires `first`
    //    (`4`), evicts it from `completed_above_frontier`, and retains `[6, 8]`.
    let mut r_newer = PsrpReassembler {
        max_completed_history: 2,
        ..Default::default()
    };
    for obj_id in [4u64, 6u64, 8u64] {
        assert_eq!(
            r_newer.push(PsrpFragment {
                object_id: obj_id,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![0x33],
            })?,
            Some(vec![0x33])
        );
    }
    assert_eq!(r_newer.retired_through, 4);
    assert_eq!(r_newer.completed_above_frontier, VecDeque::from([6, 8]));
    assert!(
        r_newer
            .push(PsrpFragment {
                object_id: 8,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![0x33],
            })
            .is_err()
    );

    // Interleaved near-cap completion: filling max_total_buffer_bytes across two objects
    // (including via a continuation fragment reaching the exact cap) must succeed, a further
    // non-END continuation fragment must fail closed on max_total_buffer_bytes, and a valid
    // END fragment within max_message_bytes must still complete and free memory.
    let mut r_cap = PsrpReassembler::with_limits(4, 8, 12, 16);
    assert_eq!(
        r_cap.push(PsrpFragment {
            object_id: 1,
            fragment_id: 0,
            flags: PSRP_FLAG_START,
            data: vec![0xAA; 6],
        })?,
        None
    );
    assert_eq!(
        r_cap.push(PsrpFragment {
            object_id: 2,
            fragment_id: 0,
            flags: PSRP_FLAG_START,
            data: vec![0xBB; 6],
        })?,
        None
    );
    assert_eq!(
        r_cap.push(PsrpFragment {
            object_id: 1,
            fragment_id: 1,
            flags: 0,
            data: vec![0xCC; 4],
        })?,
        None
    );
    assert_eq!(r_cap.buffered_bytes(), 16);
    assert!(
        r_cap
            .push(PsrpFragment {
                object_id: 2,
                fragment_id: 1,
                flags: 0,
                data: vec![0xCC; 1],
            })
            .is_err()
    );
    let done_1 = r_cap.push(PsrpFragment {
        object_id: 1,
        fragment_id: 2,
        flags: PSRP_FLAG_END,
        data: vec![0xDD; 2],
    })?;
    assert_eq!(done_1.as_deref().map(<[u8]>::len), Some(12));
    assert_eq!(r_cap.buffered_bytes(), 6);

    // Descending-ID out-of-order single-fragment completion inserts at the front of the
    // sorted VecDeque up to MAX_COMPLETED_OBJECT_HISTORY, then drains contiguously to the
    // frontier via O(1) pop_front when object_id 1 arrives; exceeding
    // MAX_COMPLETED_OBJECT_HISTORY in ascending sparse order enforces the sliding fence via
    // O(1) pop_front + back insert, and middle insertions remain sorted via binary search.
    let mut r_desc = PsrpReassembler::new();
    // Verify middle insertion into sorted VecDeque (non-monotonic out-of-order IDs).
    for obj_id in [2u64, 6u64, 4u64] {
        assert_eq!(
            r_desc.push(PsrpFragment {
                object_id: obj_id,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![0x54],
            })?,
            Some(vec![0x54])
        );
    }
    assert_eq!(r_desc.completed_above_frontier, VecDeque::from([2, 4, 6]));
    let mut r_desc = PsrpReassembler::new();
    let max_hist = u64::try_from(MAX_COMPLETED_OBJECT_HISTORY).unwrap_or(4096);
    for obj_id in (2..=max_hist + 1).rev() {
        assert_eq!(
            r_desc.push(PsrpFragment {
                object_id: obj_id,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![0x55],
            })?,
            Some(vec![0x55])
        );
    }
    assert_eq!(
        r_desc.completed_above_frontier.len(),
        MAX_COMPLETED_OBJECT_HISTORY
    );
    assert_eq!(
        r_desc.push(PsrpFragment {
            object_id: 1,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: vec![0x55],
        })?,
        Some(vec![0x55])
    );
    assert!(r_desc.completed_above_frontier.is_empty());
    assert_eq!(r_desc.retired_through, max_hist + 1);
    assert!(
        r_desc
            .push(PsrpFragment {
                object_id: max_hist + 1,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![0x55],
            })
            .is_err()
    );
    // Exceeding MAX_COMPLETED_OBJECT_HISTORY in ascending sparse order evicts the oldest
    // element and advances retired_through.
    let evict_base = max_hist + 10;
    for offset in 0..=(max_hist + 8) {
        let obj_id = evict_base + offset * 2;
        assert_eq!(
            r_desc.push(PsrpFragment {
                object_id: obj_id,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![0x56],
            })?,
            Some(vec![0x56])
        );
    }
    assert!(r_desc.completed_above_frontier.len() <= MAX_COMPLETED_OBJECT_HISTORY);
    assert!(r_desc.retired_through >= evict_base);
    assert!(
        r_desc
            .push(PsrpFragment {
                object_id: evict_base,
                fragment_id: 0,
                flags: PSRP_FLAG_START | PSRP_FLAG_END,
                data: vec![0x56],
            })
            .is_err()
    );

    // Strict ASCII-digit protocolversion parsing rejects leading `+` or embedded comments/refs.
    for bad_ver in ["+2.3", "2.+3", "+2.+3", ".3", "2."] {
        assert!(parse_protocol_version(bad_ver).is_err());
    }
    let comment_ver_msg = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_SESSION_CAPABILITY,
        [0u8; 16],
        [0u8; 16],
        String::from("<Obj><MS><Version N=\"protocolversion\">2<!--x-->.3</Version></MS></Obj>"),
    )?;
    let mut pool_strict = RunspacePoolFsm::new([0x31; 16])?;
    pool_strict.begin_open()?;
    assert!(pool_strict.apply_server_message(&comment_ver_msg).is_err());

    // 8-hex PSRP escape boundary checks: non-underscore delimiters stay literal; out-of-range
    // high nibbles (h0, h1) reject in strict decode and substitute U+FFFD in lossy decode.
    assert_eq!(decode_psrp_string("Ax0001F600_")?, "Ax0001F600_");
    assert_eq!(decode_psrp_string("_x0001F600A")?, "_x0001F600A");
    assert!(decode_psrp_string("_x10000041_").is_err());
    assert!(decode_psrp_string("_x01000041_").is_err());
    assert_eq!(decode_psrp_string_lossy("Ax0001F600_")?, "Ax0001F600_");
    assert_eq!(decode_psrp_string_lossy("_x0001F600A")?, "_x0001F600A");
    assert_eq!(decode_psrp_string_lossy("_x10000041_")?, "\u{FFFD}");
    assert_eq!(decode_psrp_string_lossy("_x01000041_")?, "\u{FFFD}");

    // Exact MAX_XML_TEXT_BYTES boundary on decode_psrp_string_lossy.
    let exact_lossy = "a".repeat(crate::xml::MAX_XML_TEXT_BYTES);
    assert_eq!(
        decode_psrp_string_lossy(&exact_lossy)?.len(),
        crate::xml::MAX_XML_TEXT_BYTES
    );
    assert!(decode_psrp_string_lossy(&format!("{exact_lossy}a")).is_err());

    // CLIXML <Props> Exception object container and root <Obj> vs non-<Obj> stream extraction.
    let props_err_doc = crate::xml::parse_document(
        b"<Obj><Props><Obj N=\"Exception\"><MS><S N=\"Message\">props-boom</S></MS></Obj></Props></Obj>",
    )?;
    assert_eq!(
        extract_error_record_message(&props_err_doc),
        Some("props-boom")
    );
    let obj_stream_doc =
        crate::xml::parse_document(b"<Obj><MS><S N=\"Message\">warn-obj</S></MS></Obj>")?;
    assert_eq!(
        extract_stream_record_message(&obj_stream_doc),
        Some("warn-obj")
    );
    let non_obj_stream_doc =
        crate::xml::parse_document(b"<Other><MS><S N=\"Message\">warn-non-obj</S></MS></Other>")?;
    assert_eq!(extract_stream_record_message(&non_obj_stream_doc), None);

    // CLIXML namespace policy: unqualified and official PowerShell CLIXML namespace pass,
    // while arbitrary foreign XML namespaces and non-Obj/S string roots fail closed.
    let ns_ok_ctrl = crate::xml::parse_document(
        format!("<Obj xmlns=\"{CLIXML_NS}\"><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>")
            .as_bytes(),
    )?;
    assert_eq!(
        extract_top_level_clixml_member(&ns_ok_ctrl, "I32", "RunspaceState")?,
        "2"
    );
    let ns_ok_str = crate::xml::parse_document(
        format!("<Obj xmlns=\"{CLIXML_NS}\"><S>ns-string</S></Obj>").as_bytes(),
    )?;
    assert_eq!(extract_clixml_string(&ns_ok_str), Some("ns-string"));
    let ns_ok_root_s =
        crate::xml::parse_document(format!("<S xmlns=\"{CLIXML_NS}\">root-s</S>").as_bytes())?;
    assert_eq!(extract_clixml_string(&ns_ok_root_s), Some("root-s"));
    let ns_ok_err = crate::xml::parse_document(format!(
        "<Obj xmlns=\"{CLIXML_NS}\"><Props><Obj N=\"Exception\"><MS><S N=\"Message\">ns-err</S></MS></Obj></Props></Obj>"
    ).as_bytes())?;
    assert_eq!(extract_error_record_message(&ns_ok_err), Some("ns-err"));

    for bad_ctrl in [
        "<Obj xmlns=\"urn:evil\"><MS><I32 N=\"RunspaceState\">2</I32></MS></Obj>",
        "<Obj><e:MS xmlns:e=\"urn:evil\"><I32 N=\"RunspaceState\">2</I32></e:MS></Obj>",
        "<Obj><MS><e:I32 xmlns:e=\"urn:evil\" N=\"RunspaceState\">2</e:I32></MS></Obj>",
    ] {
        let doc = crate::xml::parse_document(bad_ctrl.as_bytes())?;
        assert!(
            extract_top_level_clixml_member(&doc, "I32", "RunspaceState").is_err(),
            "expected foreign namespace rejection for {bad_ctrl}"
        );
    }
    for bad_str in [
        "<Other><S>spoof</S></Other>",
        "<S xmlns=\"urn:evil\">spoof</S>",
        "<Obj xmlns=\"urn:evil\"><S>spoof</S></Obj>",
        "<Obj><e:S xmlns:e=\"urn:evil\">spoof</e:S></Obj>",
    ] {
        let doc = crate::xml::parse_document(bad_str.as_bytes())?;
        assert_eq!(
            extract_clixml_string(&doc),
            None,
            "expected CLIXML string rejection for {bad_str}"
        );
    }
    for bad_err in [
        "<Obj xmlns=\"urn:evil\"><MS><S N=\"Message\">spoof</S></MS></Obj>",
        "<Obj><e:MS xmlns:e=\"urn:evil\"><S N=\"Message\">spoof</S></e:MS></Obj>",
        "<Obj><MS><e:S xmlns:e=\"urn:evil\" N=\"Message\">spoof</e:S></MS></Obj>",
        "<Obj><Props><e:Obj xmlns:e=\"urn:evil\" N=\"Exception\"><MS><S N=\"Message\">spoof</S></MS></e:Obj></Props></Obj>",
    ] {
        let doc = crate::xml::parse_document(bad_err.as_bytes())?;
        assert_eq!(
            extract_error_record_message(&doc),
            None,
            "expected CLIXML error rejection for {bad_err}"
        );
    }
    let bad_prog = crate::xml::parse_document(
        b"<Obj xmlns=\"urn:evil\"><MS><S N=\"Activity\">spoof</S></MS></Obj>",
    )?;
    assert_eq!(extract_progress_record_message(&bad_prog), None);
    let bad_info = crate::xml::parse_document(
        b"<Obj xmlns=\"urn:evil\"><MS><S N=\"MessageData\">spoof</S></MS></Obj>",
    )?;
    assert_eq!(extract_information_record_message(&bad_info), None);

    // Inbound PSRP fragments larger than outbound MAX_PSRP_FRAGMENT_BYTES (64 KiB) up to
    // MAX_INBOUND_PSRP_FRAGMENT_BYTES are admitted, while MAX_INBOUND_PSRP_FRAGMENT_BYTES + 1
    // is rejected.
    assert_eq!(
        MAX_INBOUND_PSRP_FRAGMENT_BYTES,
        (crate::wsman::MAX_WSMAN_ENVELOPE_BYTES / 4) * 3 - PSRP_FRAGMENT_HEADER_BYTES
    );
    let large_inbound = PsrpFragment {
        object_id: 1,
        fragment_id: 0,
        flags: PSRP_FLAG_START | PSRP_FLAG_END,
        data: vec![0x5Au8; MAX_INBOUND_PSRP_FRAGMENT_BYTES],
    };
    let encoded_large = large_inbound.encode()?;
    let decoded_large = PsrpFragment::decode_single(&encoded_large)?;
    assert_eq!(decoded_large.data.len(), MAX_INBOUND_PSRP_FRAGMENT_BYTES);
    let stream_large = decode_fragment_stream(&encoded_large)?;
    assert_eq!(stream_large.len(), 1);
    let mut r_large = PsrpReassembler::new();
    let assembled_large = r_large.push(decoded_large)?;
    assert_eq!(
        assembled_large.as_ref().map(Vec::len),
        Some(MAX_INBOUND_PSRP_FRAGMENT_BYTES)
    );
    let oversized_inbound = PsrpFragment {
        object_id: 2,
        fragment_id: 0,
        flags: PSRP_FLAG_START | PSRP_FLAG_END,
        data: vec![0x5Au8; MAX_INBOUND_PSRP_FRAGMENT_BYTES + 1],
    };
    assert!(oversized_inbound.encode().is_err());

    // Stream chunk cap admits >128 distinct single-fragment objects up to
    // MAX_FRAGMENTS_PER_STREAM_CHUNK and rejects MAX_FRAGMENTS_PER_STREAM_CHUNK + 1.
    let mut batch_stream = Vec::new();
    for obj_id in 1..=u64::try_from(MAX_FRAGMENTS_PER_STREAM_CHUNK)
        .map_err(|_| WinRmError::Psrp("u64 conversion"))?
    {
        let f = PsrpFragment {
            object_id: obj_id,
            fragment_id: 0,
            flags: PSRP_FLAG_START | PSRP_FLAG_END,
            data: vec![0x01],
        }
        .encode()?;
        batch_stream.extend_from_slice(&f);
    }
    let decoded_batch = decode_fragment_stream(&batch_stream)?;
    assert_eq!(decoded_batch.len(), MAX_FRAGMENTS_PER_STREAM_CHUNK);
    let extra_frag = PsrpFragment {
        object_id: u64::try_from(MAX_FRAGMENTS_PER_STREAM_CHUNK + 1)
            .map_err(|_| WinRmError::Psrp("u64 conversion"))?,
        fragment_id: 0,
        flags: PSRP_FLAG_START | PSRP_FLAG_END,
        data: vec![0x01],
    }
    .encode()?;
    batch_stream.extend_from_slice(&extra_frag);
    assert_eq!(
        decode_fragment_stream(&batch_stream),
        Err(WinRmError::Psrp(
            "psrp fragment stream exceeds fragment cap"
        ))
    );

    // PsrpMessage::new rejects any leading UTF-8 BOM in data_xml, and PsrpMessage::decode
    // strips at most one leading UTF-8 BOM and rejects a double BOM.
    assert!(
        PsrpMessage::new(
            PSRP_DESTINATION_CLIENT,
            PSRP_MSG_PIPELINE_OUTPUT,
            RPID,
            PID,
            String::from("\u{FEFF}<S>bom</S>"),
        )
        .is_err()
    );
    let mut double_bom_wire = PsrpMessage::new(
        PSRP_DESTINATION_CLIENT,
        PSRP_MSG_PIPELINE_OUTPUT,
        RPID,
        PID,
        String::from("<S>ok</S>"),
    )?
    .encode();
    double_bom_wire.splice(
        PSRP_MESSAGE_HEADER_BYTES..PSRP_MESSAGE_HEADER_BYTES,
        [0xEF, 0xBB, 0xBF, 0xEF, 0xBB, 0xBF],
    );
    assert!(PsrpMessage::decode(&double_bom_wire).is_err());

    Ok(())
}
