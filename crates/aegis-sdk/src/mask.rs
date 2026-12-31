use std::borrow::Cow;

use regex::Regex;

/// Replacement for a masked value.
const MASK: &str = "[masked]";

/// A value as written on a command line or in JSON. A quote that is never
/// closed counts to the end: logs often cut long text short.
/// Text directly after a closing quote still belongs to the value.
const VALUE: &str = r#"(?:(?:\\"[^"]*(?:"|$)|"(?:\\(?s:.)|[^"\\])*(?:"|\\?$)|'[^']*(?:'|$))[^\s,;)}\]]*|\\(?:[^\s"]\S*)?|[^\s"'\\]\S*)"#;

/// Endings of field names whose whole value is a secret.
const SECRET_NAMES: &[&str] = &[
    "password",
    "passwd",
    "passphrase",
    "pwd",
    "secret",
    "token",
    "apikey",
    "accesskey",
    "privatekey",
];

/// Windows fields with such an ending that hold no secret.
const HARMLESS_NAMES: &[&str] = &["elevatedtoken", "publickeytoken"];

/// Hides values that look like secrets. Pattern matching is imperfect: it can
/// miss secrets, so reports still need a check before they are shared.
#[derive(Debug, Clone)]
pub struct Masker {
    patterns: Vec<(Regex, &'static str)>,
}

impl Default for Masker {
    fn default() -> Self {
        // `$1` keeps the part that explains what was masked.
        let patterns = [
            // password=x, "secret": "x", apiKey: x
            (
                format!(
                    r#"(?i)((?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret)\\?["']?\s*[:=]\s*){VALUE}"#
                ),
                "${1}[masked]",
            ),
            // --token x
            (
                format!(
                    r"(?i)((?:^|\s)(?:--?|/)(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key)\s+){VALUE}"
                ),
                "${1}[masked]",
            ),
            // /p:x, /rp:x
            (
                format!(r"(?i)((?:^|\s)/(?:p|rp):){VALUE}"),
                "${1}[masked]",
            ),
            // net user name password /add, with switches anywhere
            (
                r#"(?i)(\bnet1?(?:\.exe)?["']?\s+user\s+(?:/\S+\s+)*(?:"[^"]*"|[^\s/]\S*)\s+(?:/\S+\s+)*)(?:"[^"]*(?:"|$)|[^\s/*&|<>]\S*)"#.to_owned(),
                "${1}[masked]",
            ),
            (
                r"(?i)\b((?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{8,}".to_owned(),
                "${1}[masked]",
            ),
            // https://user:password@host
            (
                r"(?i)(\b[a-z][a-z0-9+.-]*://[^\s:/@]+:)[^\s/]+(@)".to_owned(),
                "${1}[masked]${2}",
            ),
            (r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b".to_owned(), MASK),
            (r"\bgh[pousr]_[A-Za-z0-9]{30,}\b".to_owned(), MASK),
            (
                r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*".to_owned(),
                MASK,
            ),
        ];
        Self {
            patterns: patterns
                .into_iter()
                // The unit test proves that every pattern compiles.
                .filter_map(|(p, r)| Some((Regex::new(&p).ok()?, r)))
                .collect(),
        }
    }
}

impl Masker {
    /// Like [`Masker::mask`], but hides the whole value when the name of its
    /// field says that it is a secret.
    #[must_use]
    pub fn mask_field(&self, name: &str, value: &str) -> String {
        let name: String = name
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .collect();
        let secret = SECRET_NAMES.iter().any(|s| name.ends_with(s))
            && !HARMLESS_NAMES.contains(&name.as_str());
        // Windows writes "-" for a value it does not have.
        if secret && !matches!(value.trim(), "" | "-") {
            MASK.to_owned()
        } else {
            self.mask(value)
        }
    }

    /// Returns `text` with likely secrets replaced.
    #[must_use]
    pub fn mask(&self, text: &str) -> String {
        let mut current = Cow::Borrowed(text);
        for (pattern, replacement) in &self.patterns {
            if let Cow::Owned(changed) = pattern.replace_all(&current, *replacement) {
                current = Cow::Owned(changed);
            }
        }
        current.into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_common_secrets_and_keeps_context() {
        let masker = Masker::default();
        assert_eq!(masker.patterns.len(), 9);
        for (input, expected) in [
            ("tool password=hunter2 -v", "tool password=[masked] -v"),
            (r#"{"token": "abc def"}"#, r#"{"token": [masked]}"#),
            ("tool --password hunter2 -v", "tool --password [masked] -v"),
            (
                "cmdkey /user:a /pass:hunter2",
                "cmdkey /user:a /pass:[masked]",
            ),
            ("schtasks /ru a /rp:hunter2", "schtasks /ru a /rp:[masked]"),
            (
                "net user support2 Hunter2! /add",
                "net user support2 [masked] /add",
            ),
            (
                "Authorization: Bearer abcdefgh12345",
                "Authorization: Bearer [masked]",
            ),
            (
                "https://bob:hunter2@example.com/x",
                "https://bob:[masked]@example.com/x",
            ),
            ("key AKIAABCDEFGHIJKLMNOP", "key [masked]"),
            ("tool password=ab,cd;ef&gh -v", "tool password=[masked] -v"),
            ("tool --password \"cut sho", "tool --password [masked]"),
            (r#"tool /p:"two words" -v"#, "tool /p:[masked] -v"),
            (r#"{\"token\": \"abc def\"}"#, r#"{\"token\": [masked]}"#),
            (r"tool /p:\secret -v", "tool /p:[masked] -v"),
            (r"tool password=\secret -v", "tool password=[masked] -v"),
            (r#"tool /p:"abc"def -v"#, "tool /p:[masked] -v"),
            (r#"password="a\"b c" -v"#, "password=[masked] -v"),
            (
                "net user /add support2 Hunter2!",
                "net user /add support2 [masked]",
            ),
            (
                "net user support2 /domain Hunter2!",
                "net user support2 /domain [masked]",
            ),
            (
                "ftp://bob:p@ss@example.com",
                "ftp://bob:[masked]@example.com",
            ),
        ] {
            assert_eq!(masker.mask(input), expected);
        }
    }

    #[test]
    fn field_names_can_reveal_a_secret() {
        let masker = Masker::default();
        for name in ["Password", "NewPassword", "api_key", "client-secret"] {
            assert_eq!(masker.mask_field(name, "hunter2"), MASK, "{name}");
        }
        assert_eq!(masker.mask_field("Password", "-"), "-");
        assert_eq!(masker.mask_field("ElevatedToken", "%%1842"), "%%1842");
        assert_eq!(masker.mask_field("PasswordLastSet", "today"), "today");
    }

    #[test]
    fn leaves_ordinary_text_alone() {
        let masker = Masker::default();
        for text in [
            r"C:\Windows\System32\cmd.exe /c dir",
            "net user support2 /add",
            "net user",
            "https://example.com/path",
            "vssadmin delete shadows /all /quiet",
            "powershell -ExecutionPolicy Bypass -File token.ps1",
        ] {
            assert_eq!(masker.mask(text), text);
        }
    }
}
