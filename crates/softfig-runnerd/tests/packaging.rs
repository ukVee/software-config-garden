//! The shipped unit and tmpfiles fragment must agree with what runnerd actually
//! does at runtime (review 041, B4). `admin_round_trip.rs` runs both ends as one
//! uid, so it can't see a socket the owner can't reach or a unit that forbids
//! the sockets the daemon opens; these tests read the packaging files instead.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use softfig_runnerd::admin::AdminSocket;
use softfig_runnerd::{StateRoot, DEFAULT_ADMIN_SOCKET, DEFAULT_STATE_ROOT};

fn packaging(rel: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging")
        .join(rel);
    fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

/// The value of a `Key=value` directive in the `[Service]` section, comments
/// stripped. Repeated keys are not used by the unit.
fn directive(unit: &str, key: &str) -> Option<String> {
    unit.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .find_map(|l| l.strip_prefix(&format!("{key}=")).map(str::to_string))
}

#[test]
fn unit_allows_the_address_families_runnerd_opens() {
    let unit = packaging("systemd/softfig-runnerd.service");
    let families = directive(&unit, "RestrictAddressFamilies")
        .expect("the unit must set RestrictAddressFamilies");
    let families: Vec<&str> = families.split_whitespace().collect();
    // AF_UNIX: the admin socket. AF_INET/AF_INET6: the wire listener
    // (`TcpListener::bind`) and the mDNS sockets. AF_NETLINK: mdns-sd's
    // if-addrs enumerates interfaces over a NETLINK_ROUTE socket on Linux.
    for needed in ["AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK"] {
        assert!(
            families.contains(&needed),
            "RestrictAddressFamilies must include {needed}: {families:?}"
        );
    }
}

#[test]
fn admin_socket_default_is_outside_the_private_state_root() {
    let socket = Path::new(DEFAULT_ADMIN_SOCKET);
    assert!(
        !socket.starts_with(DEFAULT_STATE_ROOT),
        "{} must not live under the 0700 state root {DEFAULT_STATE_ROOT}: the owner uid \
         has no search permission there",
        socket.display()
    );
    assert_eq!(socket.file_name().unwrap(), "admin.sock");
}

#[test]
fn unit_creates_the_admin_socket_directory_for_the_owner() {
    let unit = packaging("systemd/softfig-runnerd.service");
    let name = directive(&unit, "RuntimeDirectory").expect("the unit must set RuntimeDirectory=");
    let mode = directive(&unit, "RuntimeDirectoryMode")
        .expect("the unit must set RuntimeDirectoryMode= (systemd defaults to 0755, but say so)");
    let mode = u32::from_str_radix(mode.trim_start_matches('0'), 8).unwrap();
    assert!(
        mode & 0o005 == 0o005,
        "the owner is not the runner uid: the directory needs other r-x, got {mode:o}"
    );
    assert_eq!(
        Path::new(DEFAULT_ADMIN_SOCKET).parent().unwrap(),
        PathBuf::from("/run").join(name),
        "DEFAULT_ADMIN_SOCKET must sit in the unit's RuntimeDirectory"
    );
    // The default is what the unit's ExecStart gets: it must not override it
    // back into the state root.
    let exec = directive(&unit, "ExecStart").unwrap();
    assert!(
        !exec.contains("--admin-socket"),
        "ExecStart must use the default admin socket: {exec}"
    );
}

#[test]
fn state_root_stays_private_while_the_socket_directory_is_traversable() {
    // The tmpfiles fragment creates the state root 0700.
    let tmpfiles = packaging("tmpfiles.d/softfig-runner.conf");
    let line = tmpfiles
        .lines()
        .find(|l| l.starts_with("d ") && l.contains(DEFAULT_STATE_ROOT))
        .expect("tmpfiles creates the state root");
    assert_eq!(line.split_whitespace().nth(2), Some("0700"));

    // `ensure_dirs` re-applies 0700 on every start...
    let dir = tempfile::tempdir().unwrap();
    let state = StateRoot::new(dir.path().join("state"));
    state.ensure_dirs().unwrap();
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(state.root()), 0o700);

    // ...and the admin socket, bound in a separate 0755 directory, is 0666 and
    // reachable without touching the state root at all.
    let run = dir.path().join("run");
    fs::create_dir(&run).unwrap();
    fs::set_permissions(&run, fs::Permissions::from_mode(0o755)).unwrap();
    let sock = run.join("admin.sock");
    let _bound = AdminSocket::bind(&sock, 1000).unwrap();
    assert_eq!(mode(&run), 0o755);
    assert_eq!(mode(&sock), 0o666);
    assert!(!sock.starts_with(state.root()));
}
