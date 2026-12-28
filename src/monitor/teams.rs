//! Microsoft Teams channel: one Adaptive Card per alert (docs/05 §2.4.1).

use serde_json::{json, Value};

const MAX_REQUEST: usize = 24 * 1024;
const MAX_FIELD: usize = 256;
const MAX_MENTIONS: usize = 10;
const TRUNCATED: &str = "… [truncated; see /var/log/awxops/monitor.log]";

pub struct Card<'a> {
    pub severity: &'a str,
    pub category: &'a str,
    pub message: &'a str,
    pub hostname: &'a str,
    pub time: &'a str,
}

/// Valid people from `critical_mentions`, in order and without duplicates.
pub fn mentions(configured: &[String], warnings: &mut Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (i, entry) in configured.iter().enumerate() {
        let id = entry.trim();
        if i >= MAX_MENTIONS {
            warnings.push(format!(
                "alerts.teams.critical_mentions: entry {} skipped; at most {MAX_MENTIONS} people can be mentioned",
                i + 1
            ));
            continue;
        }
        if !is_uuid(id) && !is_upn(id) {
            warnings.push(format!(
                "alerts.teams.critical_mentions: entry {} is not a sign-in email or object ID; skipped",
                i + 1
            ));
            continue;
        }
        if !out.iter().any(|o| o.eq_ignore_ascii_case(id)) {
            out.push(id.to_string());
        }
    }
    out
}

fn is_uuid(id: &str) -> bool {
    id.len() == 36
        && id.char_indices().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => c == '-',
            _ => c.is_ascii_hexdigit(),
        })
}

fn is_upn(id: &str) -> bool {
    id.chars().count() <= 113
        && id.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && !domain.is_empty() && !domain.contains('@')
        })
        && !id
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "<>[]()\\*`".contains(c))
}

/// Alert text as pieces that must not be split: each is one character with its escape.
fn escape(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut rest = text;
    let mut line_start = true;
    while let Some(c) = rest.chars().next() {
        let lower: String = rest
            .chars()
            .take(5)
            .collect::<String>()
            .to_ascii_lowercase();
        let tag = ["</at>", "<at>"].into_iter().find(|t| lower.starts_with(t));
        if let Some(tag) = tag {
            let name = &rest[1..tag.len() - 1];
            out.push(format!("＜{name}＞"));
            rest = &rest[tag.len()..];
            line_start = false;
            continue;
        }
        rest = &rest[c.len_utf8()..];
        if c.is_control() && c != '\n' && c != '\t' {
            continue;
        }
        let link = c == ':' && rest.starts_with("//");
        let list = line_start && matches!(c, '-' | '+');
        let numbered = matches!(c, '.' | ')') && {
            let line: String = out
                .iter()
                .rev()
                .take_while(|p| p.as_str() != "\n")
                .cloned()
                .collect();
            !line.is_empty() && line.chars().all(|c| c.is_ascii_digit())
        };
        if link || list || numbered || "\\`*_[]()#~<>|!".contains(c) {
            out.push(format!("\\{c}"));
        } else {
            out.push(c.to_string());
        }
        line_start = c == '\n' || (line_start && c.is_whitespace());
    }
    out
}

fn field(text: &str) -> String {
    let mut out = String::new();
    for piece in escape(&text.replace(['\n', '\t'], " ")) {
        if out.len() + piece.len() > MAX_FIELD {
            break;
        }
        out.push_str(&piece);
    }
    out
}

fn envelope(card: &Card, message: &str, people: &[String]) -> Value {
    let color = match card.severity {
        "critical" => "Attention",
        "warn" => "Warning",
        _ => "Accent",
    };
    let mut body = vec![json!({
        "type": "TextBlock",
        "text": format!("awxops: {} alert", field(card.category)),
        "weight": "Bolder",
        "size": "Medium",
        "wrap": true,
        "color": color,
    })];
    let tag = |p: &String| format!("<at>{p}</at>");
    if !people.is_empty() {
        body.push(json!({
            "type": "TextBlock",
            "text": format!("Attention: {}", people.iter().map(tag).collect::<Vec<_>>().join(", ")),
            "wrap": true,
        }));
    }
    body.push(json!({
        "type": "FactSet",
        "facts": [
            { "title": "Server", "value": field(card.hostname) },
            { "title": "Severity", "value": field(card.severity) },
            { "title": "Category", "value": field(card.category) },
            { "title": "Time (UTC)", "value": field(card.time) },
        ],
    }));
    body.push(json!({ "type": "TextBlock", "text": message, "wrap": true }));

    let mut content = json!({
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.2",
        "body": body,
    });
    if !people.is_empty() {
        let entities: Vec<Value> = people
            .iter()
            .map(|p| {
                json!({
                    "type": "mention",
                    "text": tag(p),
                    "mentioned": { "id": p, "name": p },
                })
            })
            .collect();
        content["msteams"] = json!({ "entities": entities });
    }
    json!({
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.card.adaptive",
            "contentUrl": null,
            "content": content,
        }],
    })
}

/// The request body, at most 24 KiB. `people` are mentioned on critical alerts only.
pub fn request_body(card: &Card, people: &[String]) -> String {
    let people = if card.severity == "critical" {
        people
    } else {
        &[]
    };
    let pieces = escape(card.message);
    let full = envelope(card, &pieces.concat(), people).to_string();
    if full.len() <= MAX_REQUEST {
        return full;
    }
    // The longest beginning that fits
    let shortened = |n: usize| {
        envelope(
            card,
            &format!("{}{TRUNCATED}", pieces[..n].concat()),
            people,
        )
        .to_string()
    };
    let (mut low, mut high) = (0, pieces.len());
    while low < high {
        let mid = (low + high).div_ceil(2);
        if shortened(mid).len() <= MAX_REQUEST {
            low = mid;
        } else {
            high = mid - 1;
        }
    }
    shortened(low)
}

/// Any HTTPS host is fine, because Microsoft generates the workflow's address.
pub fn is_valid_url(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|u| {
        u.scheme() == "https"
            && u.host_str().is_some_and(|h| !h.is_empty())
            && u.username().is_empty()
            && u.password().is_none()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn card<'a>(severity: &'a str, message: &'a str) -> Card<'a> {
        Card {
            severity,
            category: "memory",
            message,
            hostname: "web-01",
            time: "2026-12-28T11:48:00Z",
        }
    }

    fn content(body: &str) -> Value {
        let v: Value = serde_json::from_str(body).unwrap();
        assert_eq!(v["type"], "message");
        v["attachments"][0]["content"].clone()
    }

    #[test]
    fn card_matches_the_spec() {
        for (severity, color) in [
            ("critical", "Attention"),
            ("warn", "Warning"),
            ("info", "Accent"),
        ] {
            let c = content(&request_body(
                &card(severity, "Memory usage is above the critical threshold."),
                &[],
            ));
            assert_eq!(c["version"], "1.2");
            assert_eq!(c["body"][0]["text"], "awxops: memory alert");
            assert_eq!(c["body"][0]["color"], color);
            assert_eq!(c["body"][1]["facts"][0]["value"], "web-01");
            assert_eq!(c["body"][1]["facts"][3]["value"], "2026-12-28T11:48:00Z");
            assert_eq!(
                c["body"][2]["text"],
                "Memory usage is above the critical threshold."
            );
            assert!(c.get("msteams").is_none());
        }
    }

    #[test]
    fn mentions_are_checked_and_only_on_critical_alerts() {
        let mut warnings = Vec::new();
        let mut list: Vec<String> = [
            " alice@example.com ",
            "ALICE@example.com",
            "49c4641c-ab91-4248-aebb-6a7de286397b",
            "no-at-sign",
            "a@b@c",
            "x y@example.com",
            "<at>x</at>@example.com",
        ]
        .map(String::from)
        .to_vec();
        let people = mentions(&list, &mut warnings);
        assert_eq!(
            people,
            ["alice@example.com", "49c4641c-ab91-4248-aebb-6a7de286397b"]
        );
        assert_eq!(warnings.len(), 4);
        assert!(warnings[0].contains("alerts.teams.critical_mentions: entry 4"));
        list = (0..12).map(|i| format!("u{i}@example.com")).collect();
        warnings.clear();
        assert_eq!(mentions(&list, &mut warnings).len(), 10);
        assert_eq!(warnings.len(), 2);

        let c = content(&request_body(
            &card("critical", "x <AT>eve@example.com</At>"),
            &people,
        ));
        assert_eq!(
            c["body"][1]["text"],
            "Attention: <at>alice@example.com</at>, <at>49c4641c-ab91-4248-aebb-6a7de286397b</at>"
        );
        assert_eq!(c["msteams"]["entities"].as_array().unwrap().len(), 2);
        assert_eq!(
            c["msteams"]["entities"][0]["mentioned"]["id"],
            "alice@example.com"
        );
        assert_eq!(c["body"][3]["text"], "x ＜AT＞eve@example.com＜/At＞");
        assert!(content(&request_body(&card("warn", "x"), &people))
            .get("msteams")
            .is_none());
    }

    #[test]
    fn alert_text_cannot_add_markup() {
        let text = |m: &str| {
            content(&request_body(&card("info", m), &[]))["body"][2]["text"]
                .as_str()
                .unwrap()
                .to_string()
        };
        assert_eq!(
            text("[x](https://evil.example)"),
            r"\[x\]\(https\://evil.example\)"
        );
        assert_eq!(text("a \"q\" ü\n- b\u{7}*c*"), "a \"q\" ü\n\\- b\\*c\\*");
        assert_eq!(text("1. x at 1.5"), "1\\. x at 1.5");
    }

    #[test]
    fn long_alerts_are_shortened_without_losing_mentions() {
        let people: Vec<String> = (0..10)
            .map(|i| format!("{i}{}@example.com", "p".repeat(90)))
            .collect();
        for message in [
            "*".repeat(60_000),
            "ü\"".repeat(30_000),
            "\\\n".repeat(20_000),
        ] {
            let body = request_body(&card("critical", &message), &people);
            assert!(
                body.len() <= MAX_REQUEST && body.len() > MAX_REQUEST - 20,
                "{}",
                body.len()
            );
            let c = content(&body);
            let text = c["body"][3]["text"].as_str().unwrap();
            let kept = text.strip_suffix(TRUNCATED).unwrap();
            let trailing = kept.chars().rev().take_while(|c| *c == '\\').count();
            assert_eq!(trailing % 2, 0, "ends inside an escape");
            assert_eq!(c["msteams"]["entities"].as_array().unwrap().len(), 10);
        }
    }

    #[test]
    fn webhook_address_must_be_plain_https() {
        assert!(is_valid_url(
            "https://prod-1.westeurope.logic.azure.com:443/workflows/x?sig=a%2Fb"
        ));
        for bad in [
            "http://example.com/x",
            "https://user:pw@example.com/x",
            "https://",
            "x",
            "",
        ] {
            assert!(!is_valid_url(bad), "{bad}");
        }
    }
}
