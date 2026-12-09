//! Shared filename policy for private native file staging entries.
//!
//! Keep these names hidden from public filesystem and Git snapshots while
//! leaving the publisher's own staging operations available.

#![forbid(unsafe_code)]

/// Returns whether `name` is an exact reserved native staging filename.
///
/// The check is byte-based so non-UTF-8 Unix filenames are handled without
/// lossy conversion. ASCII portions are compared case-insensitively because
/// APFS and NTFS can resolve differently-cased names to the same entry.
pub fn is_private_staging_name(name: &[u8]) -> bool {
    if let Some(payload) = strip_ascii_case_insensitive_prefix(name, b".lomi-desktop-")
        .and_then(|rest| strip_ascii_case_insensitive_suffix(rest, b".tmp"))
    {
        return payload.len() == 32 && payload.iter().all(|byte| byte.is_ascii_hexdigit());
    }
    if let Some(number) = strip_ascii_case_insensitive_prefix(name, b".lomi-native-") {
        return is_decimal(number, u64::MAX);
    }

    if let Some(payload) = strip_ascii_case_insensitive_prefix(name, b".lomi-object-")
        .and_then(|rest| strip_ascii_case_insensitive_suffix(rest, b".tmp"))
    {
        return payload.len() == 32 && payload.iter().all(|byte| byte.is_ascii_hexdigit());
    }

    if let Some(payload) = strip_ascii_case_insensitive_prefix(name, b".lomi-pull-")
        .and_then(|rest| strip_ascii_case_insensitive_suffix(rest, b".tmp"))
    {
        let Some(separator) = payload.iter().position(|byte| *byte == b'-') else {
            return false;
        };
        return is_decimal(&payload[..separator], u32::MAX as u64)
            && is_decimal(&payload[separator + 1..], u64::MAX);
    }

    if let Some(uuid) = strip_ascii_case_insensitive_prefix(name, b"lomi-temp-")
        .or_else(|| strip_ascii_case_insensitive_prefix(name, b"lomi-link-"))
        .and_then(|rest| strip_ascii_case_insensitive_suffix(rest, b".tmp"))
    {
        return is_uuid(uuid);
    }

    false
}

/// Absolute-path component expressions for the same private namespace.
///
/// Native process sandboxes need to deny access even after a Host operation
/// has finished staging a recoverable item. The numeric alternatives preserve
/// the parser's exact unsigned bounds and reject leading zeroes. Only fixed
/// ASCII policy data enters these expressions; no filesystem input is used.
pub fn private_staging_path_patterns() -> Vec<String> {
    let literal = |value: &str| {
        value
            .chars()
            .map(|ch| match ch {
                '.' => "[.]".to_owned(),
                ch if ch.is_ascii_alphabetic() => {
                    format!("[{}{}]", ch.to_ascii_lowercase(), ch.to_ascii_uppercase())
                }
                ch => ch.to_string(),
            })
            .collect::<String>()
    };
    let decimal = |max: u64| {
        let max = max.to_string();
        let mut alternatives = vec!["0".to_owned()];
        if max.len() > 1 {
            alternatives.push(format!("[1-9][0-9]{{0,{}}}", max.len() - 2));
        }
        for (index, digit) in max.bytes().enumerate() {
            let minimum = if index == 0 { b'1' } else { b'0' };
            if digit > minimum {
                let tail = max.len() - index - 1;
                alternatives.push(format!(
                    "{}[{}-{}][0-9]{{{tail}}}",
                    &max[..index],
                    minimum as char,
                    (digit - 1) as char
                ));
            }
        }
        alternatives.push(max);
        format!("({})", alternatives.join("|"))
    };
    let hex = "[0-9a-fA-F]";
    let uuid = format!("{hex}{{8}}-{hex}{{4}}-{hex}{{4}}-{hex}{{4}}-{hex}{{12}}");
    let native = format!("{}{}", literal(".lomi-native-"), decimal(u64::MAX));
    let object = format!("{}{hex}{{32}}{}", literal(".lomi-object-"), literal(".tmp"));
    let pull = format!(
        "{}{}-{}{}",
        literal(".lomi-pull-"),
        decimal(u32::MAX.into()),
        decimal(u64::MAX),
        literal(".tmp")
    );
    let temporary = format!("{}{uuid}{}", literal("lomi-temp-"), literal(".tmp"));
    let link = format!("{}{uuid}{}", literal("lomi-link-"), literal(".tmp"));
    let desktop = format!(
        "{}{hex}{{32}}{}",
        literal(".lomi-desktop-"),
        literal(".tmp")
    );
    [native, object, pull, temporary, link, desktop]
        .into_iter()
        .map(|name| format!("/({name})(/|$)"))
        .collect()
}

/// Returns whether `name` is `.git` once the code points HFS+ ignores are dropped, compared ASCII
/// case-insensitively (a port of Git's `is_hfs_dotgit`; `.g\u{200c}it` opens `.git` on HFS+).
/// Bytes that are not UTF-8 never match.
pub fn is_hfs_dotgit(name: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(name) else {
        return false;
    };
    let ignorable = |c: char| matches!(c, '\u{200c}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{206a}'..='\u{206f}' | '\u{feff}');
    text.chars()
        .filter(|c| !ignorable(*c))
        .map(|c| c.to_ascii_lowercase())
        .eq(".git".chars())
}

/// True for names that hold secrets or tool credentials (`.git`, `.env*`, `.ssh`, key and
/// certificate files, ...) and the private staging names. The comparison uses a full Unicode case
/// fold because APFS/NTFS open `.\u{17f}sh` as `.ssh`, and also matches the HFS+ spellings of
/// `.git`. A name that is not UTF-8 is matched through its lossy form (invalid bytes become
/// U+FFFD), so it is denied exactly when its readable part matches.
pub fn is_denied_name(name: &[u8]) -> bool {
    if is_private_staging_name(name) || is_hfs_dotgit(name) {
        return true;
    }
    let lower: String = String::from_utf8_lossy(name)
        .chars()
        .flat_map(char::to_uppercase)
        .flat_map(char::to_lowercase)
        .collect();
    lower.starts_with(".env")
        || matches!(
            lower.as_str(),
            ".git"
                | ".ssh"
                | ".aws"
                | ".azure"
                | ".gnupg"
                | ".codex"
                | ".docker"
                | ".kube"
                // Desktop Agent control trust bits (YOLO, auto-start); see X2-5.
                | "agent-control-preferences.json"
                | ".netrc"
                | ".npmrc"
                | ".pypirc"
                | ".pgpass"
                | ".git-credentials"
                | "credentials"
                | "credentials.json"
                | "id_rsa"
                | "id_dsa"
                | "id_ecdsa"
                | "id_ed25519"
        )
        || [".pem", ".key", ".p12", ".pfx", ".keystore", ".jks"]
            .iter()
            .any(|suffix| lower.ends_with(suffix))
}

fn strip_ascii_case_insensitive_prefix<'a>(value: &'a [u8], prefix: &[u8]) -> Option<&'a [u8]> {
    let (candidate, rest) = value.split_at_checked(prefix.len())?;
    candidate.eq_ignore_ascii_case(prefix).then_some(rest)
}

fn strip_ascii_case_insensitive_suffix<'a>(value: &'a [u8], suffix: &[u8]) -> Option<&'a [u8]> {
    let split = value.len().checked_sub(suffix.len())?;
    let (body, candidate) = value.split_at(split);
    candidate.eq_ignore_ascii_case(suffix).then_some(body)
}

fn is_decimal(value: &[u8], max: u64) -> bool {
    if value.is_empty() || (value.len() > 1 && value[0] == b'0') {
        return false;
    }

    let mut number = 0u64;
    for byte in value {
        if !byte.is_ascii_digit() {
            return false;
        }
        let Some(next) = number
            .checked_mul(10)
            .and_then(|number| number.checked_add(u64::from(*byte - b'0')))
        else {
            return false;
        };
        if next > max {
            return false;
        }
        number = next;
    }
    true
}

fn is_uuid(value: &[u8]) -> bool {
    value.len() == 36
        && value.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hfs_dotgit_ignores_the_code_points_hfs_plus_drops() {
        assert!(is_hfs_dotgit(b".git"));
        assert!(is_hfs_dotgit(b".GiT"));
        assert!(is_hfs_dotgit(".g\u{200c}it".as_bytes()));
        assert!(is_hfs_dotgit("\u{feff}.git\u{202e}".as_bytes()));
        assert!(is_hfs_dotgit(".G\u{206a}IT".as_bytes()));
        assert!(!is_hfs_dotgit(b".gitx"));
        assert!(!is_hfs_dotgit(b"git"));
        assert!(!is_hfs_dotgit(b".gi\xffit"));
        assert!(!is_hfs_dotgit(".g\u{e9}it".as_bytes()));
    }

    #[test]
    fn denied_names_cover_secrets_and_spellings() {
        let denied = |path: &str| path.split('/').any(|n| is_denied_name(n.as_bytes()));
        for path in [
            ".git",
            ".GIT",
            ".g\u{200c}it",
            ".env",
            ".env.local",
            "server.pem",
            "a/.ssh/config",
            ".\u{17f}sh",
            "server.\u{212a}ey",
            "Agent-Control-Preferences.json",
            ".lomi-native-7",
        ] {
            assert!(denied(path), "{path}");
        }
        for path in [
            ".github",
            ".gitignore",
            "environment.ts",
            "keyboard.rs",
            "src/main.rs",
            ".g\u{130}t",
        ] {
            assert!(!denied(path), "{path}");
        }
        // Not UTF-8: matched through the lossy form.
        assert!(is_denied_name(b".env\xff"));
        assert!(!is_denied_name(b"notes\xff"));
    }
}
