//! Action-form derivations: the pure half of the TUI's forms, which any
//! frontend shares. The form state itself stays with the toolkit.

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
