use ilpanda_core::downloads::{
    parse_magnet_uri, parse_torrent_bytes, plan_byte_ranges, sha1_digest,
};

#[test]
fn test_sha1_bencode_magnet_and_segmented_ranges() {
    // 1. RFC 3174 SHA-1 known test vector: sha1("abc")
    let digest = sha1_digest(b"abc");
    let hex: String = digest.iter().map(|b| format!("{:02x}", b)).collect();
    assert_eq!(hex, "a9993e364706816aba3e25717850c26c9cd0d89d");

    // 2. Bencode .torrent parsing and info_hash extraction
    let info_dict = b"d6:lengthi1048576e4:name11:ubuntu.json12:piece lengthi16384e6:pieces20:01234567890123456789e";
    let expected_hash: String = sha1_digest(info_dict)
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect();
    let mut torrent = Vec::new();
    torrent.extend_from_slice(b"d8:announce27:https://tracker.example/ann4:info");
    torrent.extend_from_slice(info_dict);
    torrent.push(b'e');

    let parsed_t = parse_torrent_bytes(&torrent).expect("valid bencode torrent");
    assert_eq!(parsed_t.name, "ubuntu.json");
    assert_eq!(parsed_t.total_length, 1_048_576);
    assert_eq!(parsed_t.info_hash_hex, expected_hash);
    assert_eq!(parsed_t.trackers, vec!["https://tracker.example/ann"]);

    // 3. Magnet URI (40-char hex + 32-char base32)
    let magnet_hex = "magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567&dn=Debian%20ISO&tr=https%3A%2F%2Ft.example%2Fann";
    let m1 = parse_magnet_uri(magnet_hex).expect("valid hex magnet");
    assert_eq!(m1.name, "Debian ISO");
    assert_eq!(m1.info_hash_hex, "0123456789abcdef0123456789abcdef01234567");
    assert_eq!(m1.trackers, vec!["https://t.example/ann"]);

    // 32-char Base32 hash ("MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U" -> 20 bytes)
    let magnet_b32 = "magnet:?xt=urn:btih:MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U&dn=Base32Test";
    let m2 = parse_magnet_uri(magnet_b32).expect("valid base32 magnet");
    assert_eq!(m2.name, "Base32Test");
    assert_eq!(m2.info_hash_hex.len(), 40);

    // 4. Multi-connection byte range planner covers every byte seamlessly
    let ranges = plan_byte_ranges(10_000_000, 8);
    assert_eq!(ranges.len(), 8);
    assert_eq!(ranges[0].0, 0);
    assert_eq!(ranges[7].1, 9_999_999);
    for w in ranges.windows(2) {
        assert_eq!(w[0].1 + 1, w[1].0);
    }
}
