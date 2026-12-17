use ilpanda_engine::psl;

const TEST_PSL_DATA: &str = include_str!("data/test_psl.txt");

fn parse_arg(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed == "null" {
        None
    } else if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        Some(inner.to_string())
    } else {
        panic!("Unexpected test_psl.txt argument format: {}", raw);
    }
}

#[test]
fn test_canonical_psl_conformance_vectors() {
    let mut checked = 0usize;
    for (line_no, line) in TEST_PSL_DATA.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }
        let body = trimmed
            .strip_prefix("checkPublicSuffix(")
            .and_then(|s| s.strip_suffix(");"))
            .unwrap_or_else(|| panic!("Malformed line {}: {}", line_no + 1, line));
        let (raw_host, raw_expected) = body
            .split_once(',')
            .unwrap_or_else(|| panic!("Missing comma at line {}: {}", line_no + 1, line));

        let host_opt = parse_arg(raw_host);
        let expected = parse_arg(raw_expected);
        let actual = host_opt.as_deref().and_then(psl::registrable_domain);

        assert_eq!(
            actual,
            expected,
            "PSL vector failed at line {} for input {:?}",
            line_no + 1,
            host_opt
        );
        checked += 1;
    }
    assert!(
        checked >= 77,
        "Expected all active test_psl.txt vectors (>= 77) to run, ran {}",
        checked
    );
}
