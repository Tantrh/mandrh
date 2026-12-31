//! Pure-Rust zero-dependency Markdown renderer for Mandrh static pages.
//!
//! Escapes all raw HTML, validates URLs against unsafe schemes, and emits clean
//! semantic HTML5 with zero `<script>` tags or inline event handlers.

use std::fmt::Write as _;

pub fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn slugify(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut last_dash = false;
    for ch in text.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "section".to_owned()
    } else {
        out
    }
}

/// Rejects unsafe URI schemes, empty hosts, userinfo, invisible/BiDi/control chars, and protocol-relative links.
pub fn safe_href(raw: &str) -> Option<String> {
    if raw
        .chars()
        .any(|c| c.is_control() || crate::terminal::is_invisible_or_bidi(c))
    {
        return None;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("//")
        || trimmed.contains('\\')
        || trimmed.chars().any(char::is_whitespace)
    {
        return None;
    }
    if trimmed.starts_with('#') || trimmed.starts_with('/') {
        return Some(trimmed.to_owned());
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
    {
        let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        if authority.is_empty() || authority.contains('@') {
            return None;
        }
        return Some(trimmed.to_owned());
    }
    if trimmed.contains(':') {
        return None;
    }
    Some(trimmed.to_owned())
}

fn rewrite_link(raw: &str, base: &str, section: &str) -> Option<String> {
    let checked = safe_href(raw)?;
    let lower = checked.to_ascii_lowercase();
    if lower.starts_with("http://")
        || lower.starts_with("https://")
        || checked.starts_with('#')
        || checked.starts_with('/')
    {
        return Some(checked);
    }
    let (path_part, frag) = match checked.split_once('#') {
        Some((p, f)) => (p, Some(f)),
        None => (checked.as_str(), None),
    };
    let clean = path_part.strip_prefix("./").unwrap_or(path_part);
    if let Some(stem) = clean.strip_suffix(".md") {
        let mapped = if let Some(rest) = stem.strip_prefix("../") {
            match rest {
                "adr/README" => format!("{base}adr/"),
                "specs/README" => format!("{base}specs/"),
                "design/README" => format!("{base}docs/"),
                _ if rest.starts_with("design/") => {
                    format!("{base}docs/{}/", rest.trim_start_matches("design/"))
                }
                _ if rest.starts_with("specs/") => {
                    format!("{base}specs/{}/", rest.trim_start_matches("specs/"))
                }
                _ if rest.starts_with("adr/") => {
                    format!("{base}adr/{}/", rest.trim_start_matches("adr/"))
                }
                _ => format!("https://github.com/Tantrh/mandrh/blob/main/{clean}"),
            }
        } else if stem == "README" {
            format!("{base}{section}/")
        } else {
            format!("{base}{section}/{stem}/")
        };
        return Some(match frag {
            Some(f) if !f.is_empty() => format!("{mapped}#{f}"),
            _ => mapped,
        });
    }
    Some(format!(
        "https://github.com/Tantrh/mandrh/blob/main/{section}/{clean}"
    ))
}

fn render_inline(input: &str, base: &str, section: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;

    while i < chars.len() {
        // Inline code span
        if chars[i] == '`' {
            let start = i + 1;
            let mut end = start;
            while end < chars.len() && chars[end] != '`' {
                end += 1;
            }
            if end < chars.len() {
                let code: String = chars[start..end].iter().collect();
                let _ = write!(out, "<code>{}</code>", html_escape(&code));
                i = end + 1;
                continue;
            }
        }

        // Markdown link [label](url)
        if chars[i] == '['
            && let Some(close_bracket) = chars[i + 1..].iter().position(|&c| c == ']')
        {
            let b_end = i + 1 + close_bracket;
            if b_end + 1 < chars.len()
                && chars[b_end + 1] == '('
                && let Some(close_paren) = chars[b_end + 2..].iter().position(|&c| c == ')')
            {
                let p_end = b_end + 2 + close_paren;
                let label: String = chars[i + 1..b_end].iter().collect();
                let url: String = chars[b_end + 2..p_end].iter().collect();
                let inner = render_inline(&label, base, section);
                if let Some(href) = rewrite_link(&url, base, section) {
                    let ext = if href.starts_with("http://") || href.starts_with("https://") {
                        " rel=\"noopener noreferrer\""
                    } else {
                        ""
                    };
                    let _ = write!(out, "<a href=\"{}\"{ext}>{inner}</a>", html_escape(&href));
                } else {
                    out.push_str(&inner);
                }
                i = p_end + 1;
                continue;
            }
        }

        // Strong **text**
        if i + 1 < chars.len()
            && chars[i] == '*'
            && chars[i + 1] == '*'
            && let Some(rel) = chars[i + 2..]
                .windows(2)
                .position(|w| w[0] == '*' && w[1] == '*')
            && rel > 0
        {
            let inner_raw: String = chars[i + 2..i + 2 + rel].iter().collect();
            let _ = write!(
                out,
                "<strong>{}</strong>",
                render_inline(&inner_raw, base, section)
            );
            i = i + 2 + rel + 2;
            continue;
        }

        // Emphasis *text*
        if chars[i] == '*'
            && let Some(rel) = chars[i + 1..].iter().position(|&c| c == '*')
            && rel > 0
        {
            let inner_raw: String = chars[i + 1..i + 1 + rel].iter().collect();
            let _ = write!(out, "<em>{}</em>", render_inline(&inner_raw, base, section));
            i = i + 1 + rel + 1;
            continue;
        }

        match chars[i] {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
        i += 1;
    }

    out
}

fn split_table_row(line: &str) -> Vec<String> {
    let trimmed = line.trim().trim_matches('|');
    trimmed.split('|').map(|s| s.trim().to_owned()).collect()
}

fn is_table_sep(line: &str) -> bool {
    let trimmed = line.trim().trim_matches('|');
    if !trimmed.contains('-') {
        return false;
    }
    trimmed
        .split('|')
        .all(|cell| cell.trim().bytes().all(|b| matches!(b, b'-' | b':' | b' ')))
}

fn is_ordered_item(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    let dot = trimmed.find(". ")?;
    if dot > 0 && trimmed[..dot].bytes().all(|b| b.is_ascii_digit()) {
        Some(&trimmed[dot + 2..])
    } else {
        None
    }
}

/// Renders Markdown to escaped semantic HTML5 and returns `(title, html)`.
pub fn render_markdown(raw: &str, base: &str, section: &str) -> (String, String) {
    let mut title = String::new();
    let mut out = String::new();
    let lines: Vec<&str> = raw.lines().collect();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim();

        // Skip HTML sync markers and blank lines
        if trimmed.is_empty()
            || (trimmed.starts_with("<!--") && trimmed.ends_with("-->"))
            || trimmed == "---"
        {
            if trimmed == "---" {
                out.push_str("<hr>\n");
            }
            i += 1;
            continue;
        }

        // Fenced code block
        if let Some(rest) = trimmed.strip_prefix("```") {
            let lang = rest.trim();
            i += 1;
            let mut body = String::new();
            while i < lines.len() && !lines[i].trim().starts_with("```") {
                body.push_str(lines[i]);
                body.push('\n');
                i += 1;
            }
            if i < lines.len() {
                i += 1;
            }
            if lang.is_empty() {
                let _ = writeln!(out, "<pre><code>{}</code></pre>", html_escape(&body));
            } else {
                let _ = writeln!(
                    out,
                    "<pre><code class=\"language-{}\">{}</code></pre>",
                    html_escape(lang),
                    html_escape(&body)
                );
            }
            continue;
        }

        // Headings
        if let Some(hashes) = trimmed.split_once(' ')
            && !hashes.0.is_empty()
            && hashes.0.len() <= 4
            && hashes.0.bytes().all(|b| b == b'#')
        {
            let level = hashes.0.len();
            let text = hashes.1.trim();
            if level == 1 && title.is_empty() {
                title = text.to_owned();
            }
            let id = slugify(text);
            let _ = writeln!(
                out,
                "<h{level} id=\"{id}\">{}</h{level}>",
                render_inline(text, base, section)
            );
            i += 1;
            continue;
        }

        // GFM table
        if trimmed.contains('|') && i + 1 < lines.len() && is_table_sep(lines[i + 1]) {
            let headers = split_table_row(trimmed);
            i += 2;
            out.push_str("<div class=\"table-scroll\" tabindex=\"0\"><table><thead><tr>");
            for h in &headers {
                let _ = write!(out, "<th>{}</th>", render_inline(h, base, section));
            }
            out.push_str("</tr></thead><tbody>");
            while i < lines.len() {
                let row_line = lines[i].trim();
                if row_line.is_empty() || !row_line.contains('|') {
                    break;
                }
                let cells = split_table_row(row_line);
                out.push_str("<tr>");
                for c in &cells {
                    let _ = write!(out, "<td>{}</td>", render_inline(c, base, section));
                }
                out.push_str("</tr>");
                i += 1;
            }
            out.push_str("</tbody></table></div>\n");
            continue;
        }

        // Blockquote
        if trimmed.starts_with('>') {
            let mut buf = Vec::new();
            while i < lines.len() && lines[i].trim().starts_with('>') {
                let content = lines[i].trim().strip_prefix('>').unwrap_or("").trim_start();
                buf.push(render_inline(content, base, section));
                i += 1;
            }
            let _ = writeln!(out, "<blockquote><p>{}</p></blockquote>", buf.join(" "));
            continue;
        }

        // Unordered list
        if trimmed.starts_with("* ") || trimmed.starts_with("- ") {
            out.push_str("<ul>\n");
            while i < lines.len() {
                let t = lines[i].trim();
                if let Some(item) = t.strip_prefix("* ").or_else(|| t.strip_prefix("- ")) {
                    let _ = writeln!(out, "<li>{}</li>", render_inline(item, base, section));
                    i += 1;
                } else {
                    break;
                }
            }
            out.push_str("</ul>\n");
            continue;
        }

        // Ordered list
        if is_ordered_item(trimmed).is_some() {
            out.push_str("<ol>\n");
            while i < lines.len() {
                if let Some(item) = is_ordered_item(lines[i]) {
                    let _ = writeln!(out, "<li>{}</li>", render_inline(item, base, section));
                    i += 1;
                } else {
                    break;
                }
            }
            out.push_str("</ol>\n");
            continue;
        }

        // Paragraph
        let mut para = Vec::new();
        while i < lines.len() {
            let t = lines[i].trim();
            if t.is_empty()
                || t.starts_with('#')
                || t.starts_with("```")
                || t.starts_with("* ")
                || t.starts_with("- ")
                || t.starts_with('>')
                || t == "---"
                || is_ordered_item(t).is_some()
                || (t.contains('|') && i + 1 < lines.len() && is_table_sep(lines[i + 1]))
            {
                break;
            }
            para.push(render_inline(t, base, section));
            i += 1;
        }
        let _ = writeln!(out, "<p>{}</p>", para.join(" "));
    }

    (title, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_raw_html_and_blocks_unsafe_links() {
        let md = "# Title\n\n<script>alert(1)</script> [bad](javascript:alert(1)) [ok](./abi.md)\n";
        let (title, html) = render_markdown(md, "/", "specs");
        assert_eq!(title, "Title");
        assert!(!html.to_ascii_lowercase().contains("<script"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("javascript:"));
        assert!(html.contains("href=\"/specs/abi/\""));
    }

    #[test]
    fn renders_tables_and_code_blocks() {
        let md = "| A | B |\n| :--- | :--- |\n| `x` | **y** |\n\n```rust\nlet n = 1;\n```\n";
        let (_title, html) = render_markdown(md, "/", "docs");
        assert!(html.contains("<th>A</th>"));
        assert!(html.contains("<td><code>x</code></td>"));
        assert!(html.contains("<td><strong>y</strong></td>"));
        assert!(html.contains("<code class=\"language-rust\">let n = 1;\n</code>"));
    }

    #[test]
    fn safe_href_and_rewrite_link_block_c1_bidi_empty_host_and_preserve_case() {
        for bad in [
            "",
            "   ",
            "//evil.test",
            "javascript:alert(1)",
            "https://example.com\\x",
            "https://example.com/a b",
            "https://example.com/\u{0085}",
            "https://example.com/\u{009B}31m",
            "https://example.com/\u{202E}",
            "https://example.com/\u{200B}",
            "https://example.com/\u{FEFF}",
            "https://",
            "https:///path",
            "https://?x=1",
            "https://#frag",
            "https://user:pass@example.com/x",
            "http://user@example.com",
        ] {
            assert_eq!(safe_href(bad), None, "expected None for {bad:?}");
        }
        assert_eq!(
            safe_href("https://mandrh.dev/docs/").as_deref(),
            Some("https://mandrh.dev/docs/")
        );
        assert_eq!(
            rewrite_link("HTTPS://example.com/ok", "/", "docs").as_deref(),
            Some("HTTPS://example.com/ok")
        );
        assert_eq!(
            rewrite_link("/docs/", "/", "docs").as_deref(),
            Some("/docs/")
        );
        assert_eq!(rewrite_link("#top", "/", "docs").as_deref(), Some("#top"));
        assert_eq!(
            rewrite_link("architecture.md", "/", "docs").as_deref(),
            Some("/docs/architecture/")
        );
    }
}
