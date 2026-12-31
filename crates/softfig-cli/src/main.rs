use clap::{Args, Parser, Subcommand};

mod cmd_agents;
mod cmd_claude_login;
mod cmd_daemon;
mod cmd_deploy;
mod cmd_depth;
mod cmd_growlight;
mod cmd_migrate;
mod cmd_onboard;
mod cmd_pair;
mod cmd_replica;
mod cmd_repo;
mod cmd_reveal;
mod cmd_run;
mod cmd_runner;
mod cmd_shared_subtree;
mod cmd_telemetry;
mod cmd_uninstall;
mod cmd_upgrade;
mod cmd_vault;
mod growlight_backend;
mod model_match;
mod model_picker;
mod model_sources;
mod opencode_catalog;
mod slot_layout;

#[derive(Parser, Debug)]
#[command(name = "softfig", version, about = "soft-fig: garden tool", long_about = None)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Scaffold a fresh garden from the default skeleton, init the Vault,
    /// and write a born-in-FUSE genesis commit (first-run wizard).
    Onboard(cmd_onboard::OnboardArgs),

    /// Manage the on-disk Vault (encryption keys, identity, recovery).
    #[command(subcommand)]
    Vault(cmd_vault::VaultCmd),

    /// Initialize a fresh repository in the current garden.
    Init(cmd_repo::InitArgs),
    /// Snapshot the current working tree as a new commit.
    Commit(cmd_repo::CommitArgs),
    /// Show the commit history starting at tip.
    Log(cmd_repo::LogArgs),
    /// Show a single commit + its root tree entries.
    Show(cmd_repo::ShowArgs),
    /// Verify object hashes, tree hashes, signatures, and reachability.
    Fsck(cmd_repo::FsckArgs),

    /// Per-device daemon controls (start/stop/status/unlock).
    #[command(subcommand)]
    Daemon(cmd_daemon::DaemonCmd),

    /// Migrate this garden into M2a's daemon-mounted FUSE layout. With
    /// no subcommand, prints the current migration phase.
    Migrate(MigrateCli),

    /// Reveal a sealed Layer B file's plaintext into
    /// `$XDG_RUNTIME_DIR` (mode 0600); records an audit `vault_reveal`
    /// commit.
    Reveal(cmd_reveal::RevealArgs),

    /// Deploy the garden's `config/deploy.toml` table onto the filesystem
    /// (the `bombadil link` replacement; M4a static spine). Requires the
    /// garden unlocked.
    Deploy(cmd_deploy::DeployArgs),

    /// Pair with another device over the network trust ring (M5a). Runs the
    /// Noise `XX` handshake + SAS confirmation, then persists the peer.
    Pair(cmd_pair::PairArgs),
    /// List paired devices (the network trust ring) + any pending pairings.
    Peers(cmd_pair::PeersArgs),
    /// Remove a device from the ring (unpair) by fingerprint.
    Unpair(cmd_pair::UnpairArgs),

    /// Zero-knowledge device-chain replication (M5b): grant/revoke which paired
    /// hosts may back up this device's chain, and show backup health.
    #[command(subcommand)]
    Replica(cmd_replica::ReplicaCmd),

    /// Shared-subtree lifecycle (M5c): register/un-share subtrees (ring
    /// membership) and enable/disable them per-device (a local toggle).
    #[command(subcommand)]
    SharedSubtree(cmd_shared_subtree::SharedSubtreeCmd),

    /// The remote runner (spec `remote-runner`): enable/grant/apply against
    /// this device's `softfig-runnerd`, and sign its delegated certificate.
    #[command(subcommand)]
    Runner(cmd_runner::RunnerCmd),

    /// Run a job on a remote runner (spec `remote-runner` §9): `softfig run
    /// [--on] [--profile] [--fallback] [-- cmd…]`, with local fallback.
    #[command(subcommand)]
    Run(cmd_run::RunCmd),

    /// growlight — the autonomous work-loop pillar. `init` scaffolds it into
    /// an already-onboarded garden; `start` sets up the loop runtime and
    /// launches the agent in loop mode.
    #[command(subcommand)]
    Growlight(cmd_growlight::GrowlightCmd),

    /// Upgrade this install onto a newer build: fetch source, build, atomic
    /// swap, cycle the daemon, run migrations, confirm the new version.
    Upgrade(cmd_upgrade::UpgradeArgs),

    /// Remove the soft-fig program (binaries, unit, MCP). The store and garden
    /// are never touched without a separate, explicit `--yes-remove-data`
    /// consent.
    Uninstall(cmd_uninstall::UninstallArgs),

    /// Two-account Anthropic login switcher for Claude Code: each slot is a
    /// real `CLAUDE_CONFIG_DIR` in the profile store
    /// (`~/.local/share/softfig/claude-profiles/`); `home` is the default.
    #[command(name = "claude-login", subcommand)]
    ClaudeLogin(cmd_claude_login::ClaudeLoginCmd),

    /// Token telemetry (spec-token-telemetry). `ingest-transcript` is the
    /// semi-auto capture point, run from claude's `SessionEnd` hook.
    #[command(subcommand)]
    Telemetry(cmd_telemetry::TelemetryCmd),

    /// Depth: the rules and routing an agent is given as it enters each
    /// folder (garden `meta/spec-depth.md`). `show` prints a path's stack;
    /// `hook` is the harness glue Claude Code and the opencode plugin call.
    #[command(subcommand)]
    Depth(cmd_depth::DepthCmd),

    /// Coding-harness setup (garden `meta/spec-depth.md` §8): `scaffold`
    /// installs the opencode plugin, the Claude Code depth hook and the
    /// garden's agent config identically on every device; `--check` reports
    /// drift. Install and upgrade run it.
    #[command(subcommand)]
    Agents(cmd_agents::AgentsCmd),
}

#[derive(Args, Debug)]
struct MigrateCli {
    #[command(subcommand)]
    cmd: Option<cmd_migrate::MigrateCmd>,
    #[command(flatten)]
    status: cmd_migrate::StatusArgs,
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Onboard(args) => cmd_onboard::run(args),
        Cmd::Vault(cmd) => cmd_vault::run(cmd),
        Cmd::Init(args) => cmd_repo::init(args),
        Cmd::Commit(args) => cmd_repo::commit(args),
        Cmd::Log(args) => cmd_repo::log(args),
        Cmd::Show(args) => cmd_repo::show(args),
        Cmd::Fsck(args) => cmd_repo::fsck(args),
        Cmd::Daemon(cmd) => cmd_daemon::run(cmd),
        Cmd::Migrate(args) => cmd_migrate::run(args.cmd, args.status),
        Cmd::Reveal(args) => cmd_reveal::run(args),
        Cmd::Deploy(args) => cmd_deploy::run(args),
        Cmd::Pair(args) => cmd_pair::pair(args),
        Cmd::Peers(args) => cmd_pair::peers(args),
        Cmd::Unpair(args) => cmd_pair::unpair(args),
        Cmd::Replica(cmd) => cmd_replica::run(cmd),
        Cmd::SharedSubtree(cmd) => cmd_shared_subtree::run(cmd),
        Cmd::Runner(cmd) => cmd_runner::run(cmd),
        Cmd::Run(cmd) => cmd_run::run(cmd),
        Cmd::Growlight(cmd) => cmd_growlight::run(cmd),
        Cmd::Upgrade(args) => cmd_upgrade::run(args),
        Cmd::Uninstall(args) => cmd_uninstall::run(args),
        Cmd::ClaudeLogin(cmd) => cmd_claude_login::run(cmd),
        Cmd::Telemetry(cmd) => cmd_telemetry::run(cmd),
        Cmd::Depth(cmd) => cmd_depth::run(cmd),
        Cmd::Agents(cmd) => cmd_agents::run(cmd),
    }
}
