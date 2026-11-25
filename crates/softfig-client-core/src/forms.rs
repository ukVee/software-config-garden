//! Action-form derivations: the pure half of the TUI's forms, which any
//! frontend shares. The form state itself stays with the toolkit.
//!
//! The validators mirror the daemon's `actions::conventions` rules for instant
//! client-side feedback. The daemon stays the authority: a value that slips
//! through is still refused by keeperd with a typed `ErrorKind`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    LogDecision,
    LogIncident,
    Archive,
    AddProject,
    RefreshSnapshot,
    ReplaceFile,
    VaultSeal,
    VaultUnseal,
}

impl ActionKind {
    pub const ALL: [ActionKind; 8] = [
        ActionKind::LogDecision,
        ActionKind::LogIncident,
        ActionKind::Archive,
        ActionKind::AddProject,
        ActionKind::RefreshSnapshot,
        ActionKind::ReplaceFile,
        ActionKind::VaultSeal,
        ActionKind::VaultUnseal,
    ];

    /// The palette command keyword for this action.
    pub fn command_name(self) -> &'static str {
        match self {
            ActionKind::LogDecision => "log_decision",
            ActionKind::LogIncident => "log_incident",
            ActionKind::Archive => "archive",
            ActionKind::AddProject => "add_project",
            ActionKind::RefreshSnapshot => "refresh_snapshot",
            ActionKind::ReplaceFile => "replace",
            ActionKind::VaultSeal => "seal",
            ActionKind::VaultUnseal => "unseal",
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            ActionKind::LogDecision => "log_decision",
            ActionKind::LogIncident => "log_incident",
            ActionKind::Archive => "archive",
            ActionKind::AddProject => "add_project",
            ActionKind::RefreshSnapshot => "refresh_snapshot",
            ActionKind::ReplaceFile => "replace_file",
            ActionKind::VaultSeal => "vault_seal",
            ActionKind::VaultUnseal => "vault_unseal",
        }
    }
}

/// A glob pattern for seal/unseal. The daemon's `globset` parser is the
/// authority on syntax; this only catches the obvious empty / oversized
/// cases for instant feedback.
pub fn validate_glob(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() {
        return Err("pattern must not be empty".into());
    }
    if pattern.len() > 256 {
        return Err("pattern length must be ≤ 256".into());
    }
    Ok(())
}

pub fn validate_slug(slug: &str) -> Result<(), String> {
    if slug.is_empty() || slug.len() > 64 {
        return Err("slug length must be 1–64".into());
    }
    if !slug
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err("slug charset must be [a-z0-9-]".into());
    }
    Ok(())
}

pub fn validate_project_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 64 {
        return Err("project name length must be 1–64".into());
    }
    let ok_chars = name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let first_last_alnum = {
        let bytes = name.as_bytes();
        let first = bytes[0];
        let last = bytes[bytes.len() - 1];
        (first.is_ascii_lowercase() || first.is_ascii_digit())
            && (last.is_ascii_lowercase() || last.is_ascii_digit())
    };
    if !ok_chars || !first_last_alnum {
        return Err("project name must match [a-z0-9]([a-z0-9-]*[a-z0-9])?".into());
    }
    Ok(())
}

pub fn validate_date(date: &str) -> Result<(), String> {
    if date.len() == 8 && date.bytes().all(|b| b.is_ascii_digit()) {
        Ok(())
    } else {
        Err("date must be 8 digits (YYYYMMDD)".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slug_rules() {
        assert!(validate_slug("softfig-m3b-impl").is_ok());
        assert!(validate_slug("").is_err());
        assert!(validate_slug("Has_Caps").is_err());
        assert!(validate_slug(&"x".repeat(65)).is_err());
    }

    #[test]
    fn project_name_rules() {
        assert!(validate_project_name("sliver-dock").is_ok());
        assert!(validate_project_name("a").is_ok());
        assert!(validate_project_name("-leading").is_err());
        assert!(validate_project_name("trailing-").is_err());
        assert!(validate_project_name("Caps").is_err());
    }

    #[test]
    fn date_rules() {
        assert!(validate_date("20260531").is_ok());
        assert!(validate_date("2026-05-31").is_err());
        assert!(validate_date("123").is_err());
    }
}
