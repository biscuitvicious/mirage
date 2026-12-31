use std::io::Write;

use tempfile::NamedTempFile;

use unicat::trunc::Overflow;

use super::*;

#[test]
fn test_output_content_empty() {
    let file = NamedTempFile::new().unwrap();
    let path = file.path();
    let text = std::fs::read_to_string(path).unwrap();
    let content = OutputContent::from_text(
        &text,
        path,
        super::super::settings::MAX_OUTPUT_LINES_PER_STREAM,
        &Truncate::None,
    );
    assert_eq!(content, OutputContent::Empty);
}

#[test]
fn test_output_content_single_line() {
    let mut file = NamedTempFile::new().unwrap();
    writeln!(file, "line1").unwrap();
    let path = file.path();
    let text = std::fs::read_to_string(path).unwrap();
    let content = OutputContent::from_text(
        &text,
        path,
        super::super::settings::MAX_OUTPUT_LINES_PER_STREAM,
        &Truncate::None,
    );
    assert_eq!(
        content,
        OutputContent::SingleLine {
            line: Cow::Borrowed("line1")
        }
    );
}

#[test]
fn test_output_content_single_page_boundary() {
    let mut file = NamedTempFile::new().unwrap();
    let lines: Vec<String> = (1..=super::super::settings::MAX_OUTPUT_LINES_PER_STREAM)
        .map(|i| format!("line{}", i))
        .collect();
    for line in &lines {
        writeln!(file, "{}", line).unwrap();
    }

    let path = file.path();
    let text = std::fs::read_to_string(path).unwrap();
    let content = OutputContent::from_text(
        &text,
        path,
        super::super::settings::MAX_OUTPUT_LINES_PER_STREAM,
        &Truncate::None,
    );
    if let OutputContent::SinglePage {
        lines: actual_lines,
    } = content
    {
        let expected_lines: Vec<Cow<'_, str>> =
            lines.iter().map(|s| Cow::Borrowed(s.as_str())).collect();
        assert_eq!(actual_lines, expected_lines);
    } else {
        panic!("Expected SinglePage, got {:?}", content);
    }
}

#[test]
fn test_output_content_multi_page_truncation() {
    let mut file = NamedTempFile::new().unwrap();
    let total_lines = super::super::settings::MAX_OUTPUT_LINES_PER_STREAM + 2;
    let lines: Vec<String> = (1..=total_lines).map(|i| format!("line{}", i)).collect();
    for line in &lines {
        writeln!(file, "{}", line).unwrap();
    }

    let path = file.path();
    let text = std::fs::read_to_string(path).unwrap();
    let content = OutputContent::from_text(
        &text,
        path,
        super::super::settings::MAX_OUTPUT_LINES_PER_STREAM,
        &Truncate::None,
    );
    if let OutputContent::MultiPage {
        head,
        tail,
        total_line_count,
        omitted_line_count,
        ..
    } = content
    {
        assert_eq!(total_line_count, total_lines);
        assert_eq!(omitted_line_count, 2);
        assert_eq!(
            head.len(),
            super::super::settings::MAX_OUTPUT_LINES_PER_STREAM / 2
        );
        assert_eq!(
            tail.len(),
            super::super::settings::MAX_OUTPUT_LINES_PER_STREAM / 2
        );
        assert_eq!(head[0], "line1");
        assert_eq!(tail[tail.len() - 1], format!("line{}", total_lines));
    } else {
        panic!("Expected MultiPage, got {:?}", content);
    }
}

#[test]
fn test_output_content_custom_page_size() {
    let mut file = NamedTempFile::new().unwrap();
    writeln!(file, "line1").unwrap();
    writeln!(file, "line2").unwrap();
    writeln!(file, "line3").unwrap();

    let path = file.path();
    let text = std::fs::read_to_string(path).unwrap();
    // custom page size of 2
    let content = OutputContent::from_text(&text, path, 2, &Truncate::None);
    if let OutputContent::MultiPage {
        head,
        tail,
        total_line_count,
        omitted_line_count,
        ..
    } = content
    {
        assert_eq!(total_line_count, 3);
        assert_eq!(omitted_line_count, 1);
        assert_eq!(head, vec![Cow::Borrowed("line1")]);
        assert_eq!(tail, vec![Cow::Borrowed("line3")]);
    } else {
        panic!("Expected MultiPage, got {:?}", content);
    }
}

#[test]
fn test_output_content_max_line_length() {
    let mut file = NamedTempFile::new().unwrap();
    let long_line = "this is a very long line that should be truncated";
    writeln!(file, "{}", long_line).unwrap();

    let path = file.path();
    let text = std::fs::read_to_string(path).unwrap();
    // truncate to 10 chars
    let content = OutputContent::from_text(&text, path, 10, &Truncate::at(10));
    if let OutputContent::SingleLine { line } = content {
        // "this is a " is 10 chars. truncate(s, 10, "...") should produce "this is..."
        assert_eq!(line, "this is a…");
        assert!(line.chars().count() <= 10);
    } else {
        panic!("Expected SingleLine, got {:?}", content);
    }
}

#[test]
fn test_output_content_unicode_safety() {
    let mut file = NamedTempFile::new().unwrap();
    // 🦀 is 4 bytes. 3 crabs = 12 bytes.
    let crab_line = "🦀🦀🦀🦀🦀";
    writeln!(file, "{}", crab_line).unwrap();

    let path = file.path();
    // Truncate to 10 characters with ellipsis "..".
    // 10 - 2 = 8 chars for content.
    // Final string: "🦀🦀🦀🦀🦀🦀🦀🦀.." (Wait, 🦀🦀🦀🦀🦀 is 5 chars).
    // Let's use 3 chars limit with ".." ellipsis -> 1 char + ".."
    let content = OutputContent::from_path(path, 10, &Truncate::at(3)).unwrap();

    if let OutputContent::SingleLine { line } = content {
        assert_eq!(line, "🦀🦀…");
        assert_eq!(line.chars().count(), 3);
    } else {
        panic!("Expected SingleLine, got {:?}", content);
    }
}

#[test]
fn test_output_content_crlf_safety() {
    let mut file = NamedTempFile::new().unwrap();
    // Write Windows-style line endings manually
    file.write_all(b"line1\r\nline2\r\n").unwrap();

    let path = file.path();
    let content = OutputContent::from_path(path, 10, &Truncate::None).unwrap();

    if let OutputContent::SinglePage { lines } = content {
        assert_eq!(lines, vec![Cow::Borrowed("line1"), Cow::Borrowed("line2")]);
    } else {
        panic!("Expected SinglePage, got {:?}", content);
    }
}

#[test]
fn test_output_content_format() {
    let path = Path::new("/tmp/test.log");

    // Empty
    let empty = OutputContent::Empty;
    assert_eq!(empty.format("STDOUT", None), "STDOUT: <empty>\n");

    // SingleLine
    let single = OutputContent::SingleLine {
        line: Cow::Borrowed("hello"),
    };
    assert_eq!(single.format("STDOUT", None), "STDOUT: <1 line>: hello\n");

    // SinglePage
    let page = OutputContent::SinglePage {
        lines: vec![Cow::Borrowed("l1"), Cow::Borrowed("l2")],
    };
    assert_eq!(
        page.format("STDOUT", None),
        "STDOUT: <2 lines>:\n  > l1\n  > l2\n"
    );

    // MultiPage
    let multi = OutputContent::MultiPage {
        head: vec![Cow::Borrowed("h1")],
        tail: vec![Cow::Borrowed("t1")],
        path: path.to_owned(),
        total_line_count: 10,
        omitted_line_count: 8,
    };
    let formatted = multi.format("STDOUT", None);
    assert!(formatted.contains("STDOUT: <2/10 lines shown> (see: /tmp/test.log):"));
    assert!(formatted.contains("  > h1\n"));
    assert!(formatted.contains("... 8 lines omitted, see: /tmp/test.log"));
    assert!(formatted.contains("  > t1\n"));

    // ReadError
    let err = OutputContent::ReadError {
        path: path.to_owned(),
        message: "access denied".to_string(),
        source: Some("permission denied".to_string()),
    };
    let formatted = err.format("STDOUT", None);
    assert!(formatted.contains("STDOUT: <read error: access denied"));
    assert!(formatted.contains("(path: /tmp/test.log)"));
    assert!(formatted.contains("source: permission denied"));
}

#[test]
fn test_output_inspector_basic() {
    let mut file = NamedTempFile::new().unwrap();
    writeln!(file, "hello world").unwrap();

    let inspector = OutputInspector::new("test-label", file.path());
    assert_eq!(inspector.line(), "hello world");
}

#[test]
fn test_output_inspector_raw_zero_copy() {
    // Valid UTF-8 raw data uses the zero-copy from_text path.
    let stats = CaptureStats {
        total_uncompressed: 12,
        total_compressed: None,
        state: CaptureState::RawMemory,
    };
    let inspector = OutputInspector::new(
        "OUT",
        OutputSource::Raw(PathBuf::from("test.out"), b"line1\nline2\n".to_vec(), stats),
    );
    assert_eq!(
        inspector.read_lines_ok().collect::<Vec<_>>(),
        vec!["line1", "line2"]
    );

    let content = inspector.content();
    match content {
        OutputContent::SinglePage { lines } => {
            assert_eq!(lines, vec!["line1", "line2"]);
        }
        other => panic!("Expected SinglePage, got {:?}", other),
    }
}

#[test]
fn test_output_inspector_compressed_memory() {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(b"line1\nline2\n").unwrap();
    let compressed = encoder.finish().unwrap();

    let stats = CaptureStats {
        total_uncompressed: 12,
        total_compressed: Some(compressed.len()),
        state: CaptureState::CompressedMemory,
    };
    let inspector = OutputInspector::new(
        "LOG",
        OutputSource::Compressed(PathBuf::from("test.log.gz"), compressed, stats),
    );
    assert_eq!(
        inspector.read_lines_ok().collect::<Vec<_>>(),
        vec!["line1", "line2"]
    );

    let content = inspector.content();
    match content {
        OutputContent::SinglePage { lines } => {
            assert_eq!(lines, vec!["line1", "line2"]);
        }
        other => panic!("Expected SinglePage, got {:?}", other),
    }
}

#[test]
fn test_capture_flush_to_disk() {
    let tmp = tempfile::tempdir().unwrap();
    let out_path = tmp.path().join("stdout");
    let err_path = tmp.path().join("stderr");
    let log_path = tmp.path().join("log");

    let stats = CaptureStats {
        total_uncompressed: 3,
        total_compressed: None,
        state: CaptureState::RawMemory,
    };
    let capture = Capture {
        stdout: OutputInspector::new(
            "OUT",
            OutputSource::Raw(out_path.clone(), b"out".to_vec(), stats),
        ),
        stderr: OutputInspector::new(
            "ERR",
            OutputSource::Raw(err_path.clone(), b"err".to_vec(), stats),
        ),
        log: OutputInspector::new(
            "LOG",
            OutputSource::Raw(log_path.clone(), b"log".to_vec(), stats),
        ),
    };

    capture.flush_to_disk().unwrap();

    assert_eq!(std::fs::read(out_path).unwrap(), b"out");
    assert_eq!(std::fs::read(err_path).unwrap(), b"err");
    assert_eq!(std::fs::read(log_path).unwrap(), b"log");
}

#[test]
fn test_output_inspector_missing_file() {
    let path = Path::new("/tmp/definitely_not_a_real_file_12345");
    let inspector = OutputInspector::new("test", path);
    let content = inspector.content();
    assert_eq!(
        content,
        OutputContent::ReadError {
            path: path.to_path_buf(),
            message: "failed to open file '/tmp/definitely_not_a_real_file_12345' for reading"
                .to_string(),
            source: Some("No such file or directory (os error 2)".to_string())
        }
    );
}

#[test]
fn test_output_inspector_missing_file_content_no_panic() {
    let path = Path::new("/tmp/definitely_not_a_real_file_12345");
    let inspector = OutputInspector::new("test", path);
    let content = inspector.content();
    match content {
        OutputContent::ReadError { path: ref p, .. } => assert_eq!(p, path),
        _ => panic!("Expected ReadError, got {:?}", content),
    }
    assert!(
        content
            .format("STDOUT", None)
            .contains("failed to open file")
    );
    assert!(
        content
            .format("STDOUT", None)
            .contains("/tmp/definitely_not_a_real_file_12345")
    );
}

#[test]
fn test_output_inspector_lines() {
    let mut file = NamedTempFile::new().unwrap();
    writeln!(file, "line1").unwrap();
    writeln!(file, "line2").unwrap();

    let inspector = OutputInspector::new("test", file.path());
    assert_eq!(
        inspector.read_lines_ok().collect::<Vec<_>>(),
        vec!["line1", "line2"]
    );
}

#[test]
fn test_output_inspector_regex_captures() {
    let mut file = NamedTempFile::new().unwrap();
    writeln!(file, "ID: 123, Name: Alice").unwrap();
    writeln!(file, "ID: 456, Name: Bob").unwrap();

    let inspector = OutputInspector::new("test", file.path());
    let captures = inspector.captures(r"ID: (\d+), Name: (\w+)");

    assert_eq!(captures.len(), 2);
    assert_eq!(captures[0], vec!["123", "Alice"]);
    assert_eq!(captures[1], vec!["456", "Bob"]);
}

#[test]
fn test_output_inspector_single_match_captures() {
    let mut file = NamedTempFile::new().unwrap();
    writeln!(file, "Version: 1.2.3").unwrap();

    let inspector = OutputInspector::new("test", file.path());
    let captures = inspector.single_match_captures(r"Version: ([\d.]+)");
    assert_eq!(captures, vec!["1.2.3"]);
}

#[test]
#[should_panic(expected = "Expected a single capture")]
fn test_output_inspector_single_match_captures_panic_on_no_capture_group() {
    let mut file = NamedTempFile::new().unwrap();
    writeln!(file, "Version: 1.2.3").unwrap();

    let inspector = OutputInspector::new("test", file.path());
    // No capture groups in regex
    let _ = inspector.single_match_captures(r"Version: [\d.]+");
}

#[test]
fn test_output_inspector_single_match_single_capture() {
    let mut file = NamedTempFile::new().unwrap();
    writeln!(file, "Result: SUCCESS").unwrap();

    let inspector = OutputInspector::new("test", file.path());
    assert_eq!(
        inspector.single_match_single_capture(r"Result: (\w+)"),
        "SUCCESS"
    );
}

#[test]
fn test_output_inspector_format_truncation() {
    let mut file = NamedTempFile::new().unwrap();
    let long_line = "a".repeat(2000);
    writeln!(file, "{}", long_line).unwrap();

    let inspector = OutputInspector::new("test", file.path());
    let formatted = format!("{}", inspector);
    assert_eq!(formatted.trim_end_matches('\n').chars().last(), Some('…'));
    assert!(formatted.len() < 1200); // Should be truncated around 1024 + label overhead
}

#[test]
fn test_output_content_evil_unicode() {
    let mut file = NamedTempFile::new().unwrap();
    // ZWJ sequence: 👨‍👩‍👧‍👦 is 1 rune (7 scalar values, 25 bytes)
    let family = "👨‍👩‍👧‍👦";
    // 4 families = 4 runes
    writeln!(file, "{}{}{}{}", family, family, family, family).unwrap();

    let path = file.path();
    let four_families = format!("{}{}{}{}", family, family, family, family);

    // Budget of 10 runes — all 4 families fit, no truncation.
    let content = OutputContent::from_path(path, 10, &Truncate::at(10)).unwrap();

    if let OutputContent::SingleLine { line } = content {
        assert_eq!(line, four_families);

        // Same with Cut — still no truncation.
        let content_cut =
            OutputContent::from_path(path, 10, &Truncate::at(10).with(Overflow::Cut)).unwrap();
        if let OutputContent::SingleLine { line: line_cut } = content_cut {
            assert_eq!(line_cut, four_families);
        } else {
            panic!("Expected SingleLine");
        }
    } else {
        panic!("Expected SingleLine, got {:?}", content);
    }

    // Budget of 3 runes — truncate to 2 families + ellipsis.
    let content_truncated = OutputContent::from_path(path, 10, &Truncate::at(3)).unwrap();

    if let OutputContent::SingleLine { line } = content_truncated {
        assert_eq!(line, format!("{}{}…", family, family));
    } else {
        panic!("Expected SingleLine, got {:?}", content_truncated);
    }

    // Budget of 3 runes with Cut — truncate to 3 families, no marker.
    let content_cut =
        OutputContent::from_path(path, 10, &Truncate::at(3).with(Overflow::Cut)).unwrap();

    if let OutputContent::SingleLine { line } = content_cut {
        assert_eq!(line, format!("{}{}{}", family, family, family));
    } else {
        panic!("Expected SingleLine, got {:?}", content_cut);
    }

    // Simple emoji: 1 rune each.
    let mut file2 = NamedTempFile::new().unwrap();
    let crab = "🦀"; // 4 bytes, 1 rune
    writeln!(file2, "{}{}{}", crab, crab, crab).unwrap();

    // Budget of 2 runes — truncate to 1 crab + ellipsis.
    let content2 = OutputContent::from_path(file2.path(), 10, &Truncate::at(2)).unwrap();

    if let OutputContent::SingleLine { line } = content2 {
        assert_eq!(line, "🦀…");
    } else {
        panic!("Expected SingleLine");
    }
}

fn make_check_inspector(text: &str) -> OutputInspector {
    let mut file = NamedTempFile::new().unwrap();
    write!(file, "{text}").unwrap();
    let (file, path) = file.keep().unwrap();
    drop(file);
    OutputInspector::new("OUT", path)
}

#[test]
fn test_output_check_new_predicates_pass_and_fail() {
    let out = make_check_inspector("beta\nalpha\ngamma\n");
    fn check(i: &OutputInspector) -> OutputCheck<'_> {
        OutputCheck {
            output: i,
            failure: None,
        }
    }

    assert!(check(&out).not_contains("delta").failure.is_none());
    assert!(check(&out).not_contains("alpha").failure.is_some());

    assert!(
        check(&out)
            .contains_none(&["delta", "eps"])
            .failure
            .is_none()
    );
    assert!(
        check(&out)
            .contains_none(&["delta", "beta"])
            .failure
            .is_some()
    );

    assert!(check(&out).not_matches(r"^\d+$").failure.is_none());
    assert!(check(&out).not_matches(r"^alp").failure.is_some());

    assert!(check(&out).matches_ci("ALPHA").failure.is_none());
    assert!(check(&out).matches_ci("DELTA").failure.is_some());

    assert!(check(&out).is_not_empty().failure.is_none());
    assert!(check(&out).is_empty().failure.is_some());

    assert!(check(&out).has_line("alpha").failure.is_none());
    assert!(check(&out).has_line("alp").failure.is_some());
    assert!(check(&out).no_line("delta").failure.is_none());
    assert!(check(&out).no_line("alpha").failure.is_some());

    assert!(
        check(&out)
            .lines_unordered(&["gamma", "alpha", "beta"])
            .failure
            .is_none()
    );
    assert!(
        check(&out)
            .lines_unordered(&["alpha", "beta"])
            .failure
            .is_some()
    );

    let trimmed = make_check_inspector("  hello world \n");
    assert!(check(&trimmed).trim_eq("hello world").failure.is_none());
    assert!(check(&trimmed).trim_eq("other").failure.is_some());

    let empty = make_check_inspector("");
    assert!(check(&empty).is_empty().failure.is_none());
    assert!(check(&empty).is_not_empty().failure.is_some());

    // Clean up temp files created via NamedTempFile::keep.
    for i in [out, trimmed, empty] {
        let _ = std::fs::remove_file(i.display_path());
    }
}

#[test]
fn test_report_does_not_contain_overlay_and_bind() {
    let tmp = tempfile::tempdir().unwrap();
    let lo = tmp.path().join("lo");
    let up = tmp.path().join("up");
    let bind_dir = tmp.path().join("bind");
    std::fs::create_dir_all(&lo).unwrap();
    std::fs::create_dir_all(&up).unwrap();
    std::fs::create_dir_all(&bind_dir).unwrap();
    std::fs::write(lo.join("orig.txt"), "base").unwrap();
    std::fs::write(up.join(".wh.gone.txt"), "").unwrap();
    std::fs::write(bind_dir.join("data.txt"), "ok").unwrap();

    let out = make_check_inspector("visible\n");
    let err = make_check_inspector("");
    let log = make_check_inspector("");
    let out_p = out.display_path().to_path_buf();
    let err_p = err.display_path().to_path_buf();
    let log_p = log.display_path().to_path_buf();

    let report = Report::new(
        vec![
            Mount::Overlay {
                mount_point: PathBuf::from("/work"),
                layers: vec![
                    mirage::tracer::vfs::OverlayLayer::Lower { path: lo },
                    mirage::tracer::vfs::OverlayLayer::Upper { path: up },
                ],
            },
            Mount::Bind {
                mount_point: PathBuf::from("/b"),
                host: bind_dir,
                mode: None,
            },
        ],
        HashMap::new(),
        Invocation {
            bin: PathBuf::from("/usr/bin/mirage"),
            args: Vec::new(),
            backend: crate::Execution::Library,
        },
        OsString::from("/bin/sh"),
        Vec::new(),
        CommandStatus::Exit(0),
        Capture {
            stdout: out,
            stderr: err,
            log,
        },
    );

    let report = report
        .does_not_contain("secret")
        .overlay("/work", |ov| {
            ov.lower("orig.txt").content("base");
            ov.has_whiteout("gone.txt").no_whiteout("orig.txt");
        })
        .bind("/b", |b| {
            b.path("data.txt").content("ok");
        });

    let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = report.clone().does_not_contain("visible");
    }));
    assert!(failed.is_err());

    let ov_failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = report.clone().overlay("/work", |ov| {
            ov.has_whiteout("orig.txt");
        });
    }));
    assert!(ov_failed.is_err());

    let bind_failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = report.bind("/b", |b| {
            b.path("data.txt").content("nope");
        });
    }));
    assert!(bind_failed.is_err());

    let _ = std::fs::remove_file(out_p);
    let _ = std::fs::remove_file(err_p);
    let _ = std::fs::remove_file(log_p);
}
