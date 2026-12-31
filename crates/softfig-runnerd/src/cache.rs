//! LRU eviction (spec §7.3): bound what the runner keeps between jobs to
//! `cache_max`, evicting the least-recently-used entries first. Three trees
//! share that one budget, each with its own unit of eviction:
//!
//! - `cache/<device>/<repo_key>/<fingerprint>/` — a target cache;
//! - `repos/<device>/<repo_key>.git/` — a source mirror;
//! - `cargo/<device>/` — a requester's cargo home.
//!
//! All three are refilled by the next job that needs them. The entries of a
//! requester with another job under way are left alone.
//!
//! The target cache is written by job code — untrusted by definition — so this
//! walk never follows a symlink: a link planted inside a cache must not let the
//! eviction measure (or touch) anything outside the cache tree. A job can also
//! leave directories without owner permissions; they belong to the runner's
//! user, so the walk restores them. No single failure stops the eviction.

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::error::Result;
use crate::state::StateRoot;

/// One evictable entry: its recursive byte size and the newest
/// modification time of anything under it (the "used" instant for LRU).
struct CacheEntry {
    path: PathBuf,
    size: u64,
    newest: SystemTime,
    /// Counted against the budget but not evictable right now.
    in_use: bool,
}

/// The newest modification time seen so far.
fn touch_newest(newest: &mut Option<SystemTime>, t: Option<SystemTime>) {
    if let Some(t) = t
        && newest.is_none_or(|n| t > n)
    {
        *newest = Some(t);
    }
}

/// Give the owner back read, write and search on a real directory (never
/// through a symlink), so it can be measured and removed.
fn unlock(dir: &Path) {
    if let Ok(meta) = fs::symlink_metadata(dir)
        && meta.is_dir()
    {
        let mode = meta.permissions().mode();
        if mode & 0o700 != 0o700 {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode | 0o700));
        }
    }
}

/// Walk `path` recursively, summing file sizes into `size` and tracking the
/// newest modification time into `newest`. Symlinks are counted by their own
/// length and never followed (spec §7.3 — the cache is untrusted job output).
/// What cannot be read (or vanishes underfoot) is left out of the sum.
fn scan(path: &Path, size: &mut u64, newest: &mut Option<SystemTime>) {
    unlock(path);
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            touch_newest(
                newest,
                entry.metadata().ok().and_then(|m| m.modified().ok()),
            );
            scan(&entry.path(), size, newest);
        } else if let Ok(meta) = fs::symlink_metadata(entry.path()) {
            *size += meta.len();
            touch_newest(newest, meta.modified().ok());
        }
    }
}

/// Which entries to evict so the remaining total fits under `max_bytes`,
/// evicting least-recently-used (`newest`) first. Returns the eviction plan in
/// the order it should be applied.
fn plan(entries: &mut [CacheEntry], max_bytes: u64) -> Vec<PathBuf> {
    let total: u64 = entries.iter().map(|e| e.size).sum();
    if total <= max_bytes {
        return Vec::new();
    }
    entries.sort_by_key(|e| e.newest);
    let mut freed = 0u64;
    let mut to_evict = Vec::new();
    for e in entries.iter().filter(|e| !e.in_use) {
        if total - freed <= max_bytes {
            break;
        }
        to_evict.push(e.path.clone());
        freed += e.size;
    }
    to_evict
}

/// The subdirectories of `dir`, in read order; none when `dir` is missing or
/// unreadable. Symlinks are never returned: a job can plant a link and it must
/// not be walked or followed.
fn subdirs(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path())
        .collect()
}

/// Enforce `cache_max` over the runner's `cache/`, `repos/` and `cargo/` trees:
/// when together they exceed `max_bytes`, remove the least-recently-used
/// entries until they fit. `in_use` names the requesters (device hex) whose
/// entries must stay. Returns how many entries were removed; an entry that
/// cannot be removed is reported after the others have been tried.
pub fn evict(root: &StateRoot, max_bytes: u64, in_use: &HashSet<String>) -> Result<usize> {
    let mut entries = Vec::new();
    let mut add = |device: &Path, path: PathBuf| {
        let mut size = 0u64;
        let mut newest = None;
        scan(&path, &mut size, &mut newest);
        entries.push(CacheEntry {
            path,
            size,
            newest: newest.unwrap_or(SystemTime::UNIX_EPOCH),
            in_use: device
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| in_use.contains(n)),
        });
    };
    for device in subdirs(&root.cache_dir()) {
        for repo in subdirs(&device) {
            for fingerprint in subdirs(&repo) {
                add(&device, fingerprint);
            }
        }
    }
    for device in subdirs(&root.repos_dir()) {
        for mirror in subdirs(&device) {
            add(&device, mirror);
        }
    }
    for device in subdirs(&root.cargo_home_dir()) {
        add(&device, device.clone());
    }

    let mut removed = 0;
    let mut failed = None;
    for path in plan(&mut entries, max_bytes) {
        match fs::remove_dir_all(&path) {
            Ok(()) => removed += 1,
            Err(e) => {
                failed.get_or_insert_with(|| {
                    std::io::Error::new(e.kind(), format!("removing {}: {e}", path.display()))
                });
            }
        }
    }
    match failed {
        Some(e) => Err(e.into()),
        None => Ok(removed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn entry(path: &str, size: u64, age_secs: u64) -> CacheEntry {
        CacheEntry {
            path: PathBuf::from(path),
            size,
            newest: SystemTime::UNIX_EPOCH + Duration::from_secs(age_secs),
            in_use: false,
        }
    }

    /// [`evict`] with no other job under way, on the state root above `cache`.
    fn evict_at(cache: &Path, max_bytes: u64) -> Result<usize> {
        let root = StateRoot::new(cache.parent().unwrap());
        evict(&root, max_bytes, &HashSet::new())
    }

    fn mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn filled(dir: PathBuf, bytes: usize) -> PathBuf {
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("out"), vec![0u8; bytes]).unwrap();
        dir
    }

    #[test]
    fn a_locked_directory_is_still_measured_and_evicted() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let target = filled(cache.join("d1/aa/fp/target"), 0);
        let locked = filled(target.join("locked"), 1 << 20);
        mode(&locked, 0o000);

        let evicted = evict_at(&cache, 1 << 10);
        if locked.exists() {
            mode(&locked, 0o700); // let the tempdir clean up
        }
        assert_eq!(
            evicted.unwrap(),
            1,
            "the locked bytes count and can be removed"
        );
        assert!(!cache.join("d1/aa/fp").exists());
    }

    #[test]
    fn an_entry_that_cannot_be_removed_does_not_stop_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        filled(cache.join("d1/aa/fp"), 1 << 20);
        std::thread::sleep(Duration::from_millis(20));
        filled(cache.join("d1/bb/fp"), 1 << 20);
        // Nothing can be removed from a read-only parent.
        mode(&cache.join("d1/aa"), 0o500);

        let result = evict_at(&cache, 0);
        mode(&cache.join("d1/aa"), 0o700);
        assert!(result.is_err(), "the failure is reported: {result:?}");
        assert!(
            !cache.join("d1/bb/fp").exists(),
            "the next entry was still evicted"
        );
    }

    #[test]
    fn mirrors_and_cargo_homes_share_the_budget() {
        let dir = tempfile::tempdir().unwrap();
        let root = StateRoot::new(dir.path());
        let mirror = filled(root.requester_repos_dir("d1").join("aa.git"), 1 << 20);
        std::thread::sleep(Duration::from_millis(20));
        let cargo = filled(root.requester_cargo_home_dir("d1"), 1 << 20);
        std::thread::sleep(Duration::from_millis(20));
        let target = filled(root.requester_cache_dir("d1").join("aa/fp"), 1 << 20);

        assert_eq!(evict(&root, 1 << 20, &HashSet::new()).unwrap(), 2);
        assert!(!mirror.exists(), "the oldest mirror was evicted");
        assert!(!cargo.exists(), "then the cargo home");
        assert!(target.exists(), "the newest entry fits");
    }

    #[test]
    fn a_requester_with_a_job_under_way_keeps_its_entries() {
        let dir = tempfile::tempdir().unwrap();
        let root = StateRoot::new(dir.path());
        let busy = filled(root.requester_cargo_home_dir("busy"), 1 << 20);
        std::thread::sleep(Duration::from_millis(20));
        let idle = filled(root.requester_cargo_home_dir("idle"), 1 << 20);

        let in_use = HashSet::from(["busy".to_string()]);
        assert_eq!(evict(&root, 1 << 20, &in_use).unwrap(), 1);
        assert!(busy.exists(), "older, but in use");
        assert!(!idle.exists());
    }

    #[test]
    fn plan_evicts_lru_first_down_to_max() {
        // Three 1 GiB caches, max 1 GiB: the two least-recently-used must go.
        let mut entries = vec![
            entry("oldest", 1 << 30, 100), // LRU
            entry("middle", 1 << 30, 200),
            entry("newest", 1 << 30, 300), // MRU
        ];
        let plan = super::plan(&mut entries, 1 << 30);
        let paths: Vec<&str> = plan.iter().map(|p| p.to_str().unwrap()).collect();
        assert_eq!(
            paths,
            vec!["oldest", "middle"],
            "LRU caches are evicted first"
        );
    }

    #[test]
    fn plan_evicts_oversized_newest_even_if_it_is_mru() {
        // One cache alone exceeds the cap; it is the only thing to evict.
        let mut entries = vec![entry("huge", 10 << 30, 1)];
        let plan = super::plan(&mut entries, 4 << 30);
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0], PathBuf::from("huge"));
    }

    #[test]
    fn plan_leaves_under_cap_alone() {
        let mut entries = vec![entry("a", 1 << 30, 1), entry("b", 1 << 30, 2)];
        assert!(super::plan(&mut entries, 2 << 30).is_empty());
    }

    #[test]
    fn evict_removes_lru_cache_dirs_down_to_cache_max() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");

        let write = |device: &str, key: &str, bytes: usize| {
            let p = cache.join(device).join(key).join("fp").join("target");
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("out"), vec![0u8; bytes]).unwrap();
            p
        };
        write("d1", "aa", 1 << 20);
        std::thread::sleep(Duration::from_millis(20));
        write("d1", "bb", 1 << 20);
        std::thread::sleep(Duration::from_millis(20));
        write("d1", "cc", 1 << 20);

        // 3 MiB of caches, 2 MiB cap: the least-recently-used `aa` is evicted
        // (its whole fingerprint dir goes; the empty repo-key dir may remain).
        let evicted = evict_at(&cache, 2 << 20).unwrap();
        assert_eq!(evicted, 1);
        assert!(
            !cache.join("d1").join("aa").join("fp").exists(),
            "the LRU cache was removed"
        );
        assert!(cache.join("d1").join("bb").join("fp").exists());
        assert!(cache.join("d1").join("cc").join("fp").exists());
    }

    #[test]
    fn evict_namespaces_across_requesters() {
        // Two requesters' caches are separate entries even for the same repo
        // key, and the LRU eviction treats them independently (M5).
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let write = |device: &str, bytes: usize| {
            let p = cache.join(device).join("repo").join("fp").join("target");
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("out"), vec![0u8; bytes]).unwrap();
            p
        };
        write("d1", 1 << 20);
        std::thread::sleep(Duration::from_millis(20));
        write("d2", 1 << 20);
        // 2 MiB of caches, 1 MiB cap: the LRU requester d1 is evicted, d2 kept.
        let evicted = evict_at(&cache, 1 << 20).unwrap();
        assert_eq!(evicted, 1);
        assert!(!cache.join("d1").join("repo").join("fp").exists());
        assert!(cache.join("d2").join("repo").join("fp").exists());
    }

    #[test]
    fn evict_ignores_symlinks_and_missing_dir() {
        let dir = tempfile::tempdir().unwrap();
        // A missing cache dir is an empty cache.
        assert_eq!(evict_at(&dir.path().join("nope/cache"), 0).unwrap(), 0);

        // A symlink at the top level is not a cache and is never followed.
        let cache = dir.path().join("cache");
        fs::create_dir_all(&cache).unwrap();
        let link = cache.join("link");
        std::os::unix::fs::symlink("/", &link).unwrap();
        assert_eq!(evict_at(&cache, 1).unwrap(), 0);
        assert!(link.exists(), "the symlink is left untouched");
    }

    #[test]
    fn evict_does_not_follow_a_symlink_inside_a_cache() {
        // A job can plant a symlink pointing at a huge tree; the eviction must
        // count the link's own length, never the target's size. Following `/`
        // would either measure the whole filesystem or error on an unreadable
        // dir — `Ok(1)` proves it stayed on the link.
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("cache");
        let key = cache.join("d1").join("aa").join("fp").join("target");
        fs::create_dir_all(&key).unwrap();
        std::os::unix::fs::symlink("/", key.join("escape")).unwrap();
        let evicted = evict_at(&cache, 0).unwrap();
        assert_eq!(
            evicted, 1,
            "the (tiny) cache is evicted, not measured through the link"
        );
        assert!(!cache.join("d1").join("aa").join("fp").exists());
    }
}
