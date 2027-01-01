//! Terminal escape stripping and K-INV-12 secret scrubbing for `mn-xtask`.

pub const MAX_STDERR_SANITIZE_BYTES: usize = 8 * 1024;
const MAX_STDERR_SCAN_BYTES: usize = MAX_STDERR_SANITIZE_BYTES * 8;
const TELEMETRY_REDACTED_TAG: &str = "[REDACTED:K-INV-12]";
const SECRET_CANARY_PREFIXES: &[&str] = &[
    "SRX-PQC-SK1:",
    "SRX-PQC-WRAP1:",
    "SRX-SECRET:",
    "AKIA",
    "ASIA",
    "ghp_",
    "gho_",
    "ghs_",
    "ghu_",
    "ghr_",
    "github_pat_",
    "sk-ant-",
    "sk-proj-",
    "xoxb-",
    "xoxp-",
    "xoxa-",
    "xoxs-",
    "sk_live_",
    "rk_live_",
    "Bearer ",
    "-----BEGIN ",
];

pub fn is_invisible_or_bidi(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180B}'..='\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0000}'..='\u{E007F}'
            | '\u{E0100}'..='\u{E01EF}'
    )
}

fn starts_with_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    haystack
        .get(..needle.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(needle))
}

fn find_ignore_ascii_case(haystack: &str, needle: &str) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    for (idx, _) in haystack.char_indices() {
        if starts_with_ignore_ascii_case(&haystack[idx..], needle) {
            return Some(idx);
        }
    }
    None
}

fn skip_csi_sequence_inner(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
    preserve_bare_tail: bool,
) {
    let mut saw_param_or_inter = false;
    while let Some(&c) = chars.peek() {
        let is_param = if preserve_bare_tail {
            matches!(c, '0'..='9' | ';' | '?')
        } else {
            ('0'..='?').contains(&c)
        };
        if is_param {
            saw_param_or_inter = true;
            let _ = chars.next();
        } else {
            break;
        }
    }
    if !preserve_bare_tail {
        while let Some(&c) = chars.peek() {
            if ('!'..='/').contains(&c) {
                saw_param_or_inter = true;
                let _ = chars.next();
            } else {
                break;
            }
        }
    }
    if (!preserve_bare_tail || saw_param_or_inter)
        && let Some(&c) = chars.peek()
        && ('@'..='~').contains(&c)
    {
        let _ = chars.next();
    }
}

fn skip_st_sequence(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, allow_bel: bool) {
    while let Some(next) = chars.next() {
        if (allow_bel && next == '\x07') || next == '\u{009C}' {
            break;
        }
        if next == '\x1b' && chars.peek().copied() == Some('\\') {
            let _ = chars.next();
            break;
        }
    }
}

fn strip_terminal_escapes_inner(input: &str, preserve_bare_esc_tail: bool) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\x1b' => match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    skip_csi_sequence_inner(&mut chars, preserve_bare_esc_tail);
                }
                Some(']') => {
                    let _ = chars.next();
                    skip_st_sequence(&mut chars, true);
                }
                Some('P' | 'X' | '^' | '_') => {
                    let _ = chars.next();
                    skip_st_sequence(&mut chars, false);
                }
                Some('(' | ')' | '*' | '+' | '#' | '%') => {
                    while let Some(&next) = chars.peek() {
                        if ('!'..='/').contains(&next) {
                            let _ = chars.next();
                        } else {
                            break;
                        }
                    }
                    if let Some(&next) = chars.peek()
                        && ('0'..='~').contains(&next)
                    {
                        let _ = chars.next();
                    }
                }
                Some('0'..='~') if !preserve_bare_esc_tail => {
                    let _ = chars.next();
                }
                _ => {}
            },
            '\u{009B}' => skip_csi_sequence_inner(&mut chars, preserve_bare_esc_tail),
            '\u{009D}' => skip_st_sequence(&mut chars, true),
            '\u{0090}' | '\u{0098}' | '\u{009E}' | '\u{009F}' => {
                skip_st_sequence(&mut chars, false);
            }
            '\r' => {}
            _ if (c.is_control() && !matches!(c, '\n' | '\t')) || is_invisible_or_bidi(c) => {}
            _ => out.push(c),
        }
    }
    out
}

fn is_bearer_word_boundary(raw: &str, cursor: usize) -> bool {
    cursor == 0
        || !matches!(
            raw.as_bytes()[cursor - 1],
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_'
        )
}

fn match_secret_prefix(rest: &str, allow_bearer: bool) -> Option<(&'static str, usize)> {
    if allow_bearer && starts_with_ignore_ascii_case(rest, "Bearer") {
        let after = &rest["Bearer".len()..];
        let ws_len = after
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        if ws_len > 0 {
            return Some(("Bearer ", "Bearer".len() + ws_len));
        }
    }
    SECRET_CANARY_PREFIXES
        .iter()
        .copied()
        .filter(|prefix| *prefix != "Bearer ")
        .find(|prefix| starts_with_ignore_ascii_case(rest, prefix))
        .map(|prefix| (prefix, prefix.len()))
}

fn redact_secrets_impl(input: &str, strip_plain: bool) -> String {
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    while cursor < input.len() {
        let rest = &input[cursor..];
        if let Some((prefix, prefix_len)) =
            match_secret_prefix(rest, is_bearer_word_boundary(input, cursor))
        {
            let after_prefix = &rest[prefix_len..];
            let skip = if prefix == "-----BEGIN " {
                if let Some(end_idx) = find_ignore_ascii_case(after_prefix, "-----END ") {
                    let tail = &after_prefix[end_idx + "-----END ".len()..];
                    if let Some(close_dashes) = tail.find("-----") {
                        prefix_len + end_idx + "-----END ".len() + close_dashes + 5
                    } else {
                        rest.len()
                    }
                } else {
                    rest.len()
                }
            } else if prefix == "Bearer "
                && matches!(
                    match_secret_prefix(after_prefix, true),
                    Some(("Bearer " | "-----BEGIN ", _))
                )
            {
                prefix_len
            } else {
                let end_rel = after_prefix
                    .find(|c: char| {
                        c.is_whitespace()
                            || matches!(
                                c,
                                ',' | ';' | ')' | ']' | '}' | '\'' | '"' | '\n' | '\r' | '\t'
                            )
                    })
                    .unwrap_or(after_prefix.len());
                prefix_len + end_rel
            };
            out.push_str(TELEMETRY_REDACTED_TAG);
            cursor += skip;
        } else if let Some(ch) = rest.chars().next() {
            if strip_plain {
                let mut next_secret = rest.len();
                let mut pos = ch.len_utf8();
                while pos < rest.len() {
                    if match_secret_prefix(
                        &rest[pos..],
                        is_bearer_word_boundary(input, cursor + pos),
                    )
                    .is_some()
                    {
                        next_secret = pos;
                        break;
                    }
                    let Some(c) = rest[pos..].chars().next() else {
                        break;
                    };
                    pos += c.len_utf8();
                }
                out.push_str(&strip_terminal_escapes_inner(&rest[..next_secret], false));
                cursor += next_secret;
            } else {
                out.push(ch);
                cursor += ch.len_utf8();
            }
        } else {
            break;
        }
    }
    out
}

pub fn sanitize_terminal_text(raw: &str) -> String {
    let mut scan_end = raw.len().min(MAX_STDERR_SCAN_BYTES);
    while scan_end > 0 && !raw.is_char_boundary(scan_end) {
        scan_end -= 1;
    }
    let mut truncated = raw.len() > scan_end;
    let slice = &raw[..scan_end];
    let std_pre = redact_secrets_impl(&strip_terminal_escapes_inner(slice, false), false);
    let soft_pre = redact_secrets_impl(&strip_terminal_escapes_inner(slice, true), false);
    let raw_pass1 = redact_secrets_impl(slice, true);
    let raw_scrubbed = redact_secrets_impl(&raw_pass1, false);

    let mut scrubbed = std_pre;
    let mut best_count = scrubbed.matches(TELEMETRY_REDACTED_TAG).count();
    for candidate in [soft_pre, raw_scrubbed] {
        let count = candidate.matches(TELEMETRY_REDACTED_TAG).count();
        if count > best_count {
            best_count = count;
            scrubbed = candidate;
        }
    }
    let mut out = if scrubbed.len() > MAX_STDERR_SANITIZE_BYTES {
        truncated = true;
        let mut end = MAX_STDERR_SANITIZE_BYTES;
        while end > 0 && !scrubbed.is_char_boundary(end) {
            end -= 1;
        }
        scrubbed[..end].to_owned()
    } else {
        scrubbed
    };
    if truncated {
        out.push_str(" ... [truncated]");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_terminal_text_strips_ansi_bidi_and_invisible() {
        let input = "ok \x1b[31mred\x1b[0m \x1b]0;title\x07 \u{202E}bidi\u{200B}z\u{0085}c";
        let out = sanitize_terminal_text(input);
        assert!(!out.contains('\x1b'));
        assert!(!out.contains('\x07'));
        assert!(!out.contains('\u{202E}'));
        assert!(!out.contains('\u{200B}'));
        assert!(!out.contains('\u{0085}'));
        assert!(out.contains("red"));
        assert!(out.contains("bidi"));
    }

    #[test]
    fn sanitize_terminal_text_blocks_csi_hyphen_colon_split_and_pem() {
        for (raw, leaked) in [
            ("sk\x1b[-ant-secret789", "secret789"),
            ("SRX-SECRET\x1b[:topsecret", "topsecret"),
            ("gh\u{009B}p_secret123", "secret123"),
            ("Bearer \x1b[31mtok_hidden", "tok_hidden"),
            ("sk-ant-\x1b[31;1mabc123", "abc123"),
            (
                "\x1b[-----BEGIN PRIVATE KEY-----body-----END PRIVATE KEY-----",
                "PRIVATE KEY",
            ),
            ("SRX-secret:caseleak", "caseleak"),
        ] {
            let out = sanitize_terminal_text(raw);
            assert!(!out.contains(leaked), "leaked {leaked} in {out:?}");
            assert!(
                out.contains(TELEMETRY_REDACTED_TAG),
                "missing redaction tag in {out:?}"
            );
        }
    }

    #[test]
    fn sanitize_terminal_text_truncates_oversize_input() {
        let big = "a".repeat(MAX_STDERR_SANITIZE_BYTES + 256);
        let out = sanitize_terminal_text(&big);
        assert!(out.ends_with(" ... [truncated]"));
        assert!(out.len() <= MAX_STDERR_SANITIZE_BYTES + " ... [truncated]".len());
    }
}
