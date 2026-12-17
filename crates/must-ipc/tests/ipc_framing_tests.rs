use must_ipc::{
    decode_frame, encode_frame, IpcChannelKind, IpcEnvelope, IpcError, IPC_MAGIC, MAX_FRAME_BYTES,
};

#[test]
fn test_ipc_roundtrip_and_hostile_frame_rejection() {
    let env = IpcEnvelope {
        channel: IpcChannelKind::BrowserToRenderer,
        correlation_id: 42,
        payload: b"{\"cmd\":\"navigate\"}".to_vec(),
    };
    let wire = encode_frame(&env).unwrap();
    let decoded = decode_frame(&wire).unwrap();
    assert_eq!(decoded, env);

    // Bad magic
    let mut bad_magic = wire.clone();
    bad_magic[0] = b'X';
    assert_eq!(decode_frame(&bad_magic), Err(IpcError::InvalidMagic));

    // Unsupported version
    let mut bad_ver = wire.clone();
    bad_ver[4] = 99;
    assert_eq!(
        decode_frame(&bad_ver),
        Err(IpcError::UnsupportedVersion(99))
    );

    // Oversized length claim rejected before allocation
    let mut bomb = Vec::new();
    bomb.extend_from_slice(&IPC_MAGIC);
    bomb.extend_from_slice(&1u16.to_le_bytes());
    bomb.push(1);
    bomb.push(0);
    bomb.extend_from_slice(&1u32.to_le_bytes());
    bomb.extend_from_slice(&((MAX_FRAME_BYTES as u32) + 1).to_le_bytes());
    assert!(matches!(
        decode_frame(&bomb),
        Err(IpcError::PayloadTooLarge(_))
    ));

    // Truncated
    assert_eq!(decode_frame(&wire[..8]), Err(IpcError::Truncated));
}
