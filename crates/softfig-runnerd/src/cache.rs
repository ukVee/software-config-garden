//! Target-cache LRU eviction (spec §7.3): bound the runner's `cache/` tree to
//! `cache_max`, evicting the least-recently-used per-(device, repo key,
//! toolchain fingerprint) caches first. The tree is
//! `cache/<device>/<repo_key>/<fingerprint>/target`; each fingerprint dir is one
//! cache and one LRU entry.
//!
//! The target cache is written by job code — untrusted by definition — so this
//! walk never follows a symlink: a link planted inside a cache must not let the
//! eviction measure (or touch) anything outside the cache tree.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use crate::error::Result;

/// One per-(repo key) cache entry: its recursive byte size and the newest
/// modification time of anything under it (the "used" instant for LRU).
struct CacheEntry {
    path: PathBuf,
    size: u64,
    newest: SystemTime,
}

/// The newest modification time seen so far.
fn touch_newest(newest: &mut Option<SystemTime>, t: Option<SystemTime>) {
    if let Some(t) = t
        && newest.is_none_or(|n| t > n)
    {
        *newest = Some(t);
    }
}

/// Walk `path` recursively, summing file sizes into `size` and tracking the
/// newest modification time into `newest`. Symlinks are counted by their own
/// length and never followed (spec §7.3 — the cache is untrusted job output).
fn scan(path: &Path, size: &mut u64, newest: &mut Option<SystemTime>) -> Result<()> {
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        if file_type.is_dir() {
            touch_newest(newest, entry.metadata().ok().and_then(|m| m.modified().ok()));
            scan(&entry.path(), size, newest)?;
        } else {
            let meta = fs::symlink_metadata(entry.path())?;
            *size += meta.len();
            touch_newest(newest, meta.modified().ok());
        }
    }
    Ok(())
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
    for e in entries.iter() {
        if total - freed <= max_bytes {
            break;
        }
        to_evict.push(e.path.clone());
        freed += e.size;
    }
    to_evict
}

/// The subdirectories of `dir`, in read order. Symlinks are never returned: a
/// job can plant a link and it must not be walked or followed.
fn subdirs(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            out.push(entry.path());
        }
    }
    Ok(out)
}

/// Enforce `cache_max` on `cache_dir`: sum every per-(device, repo key,
/// toolchain fingerprint) cache under it and, when the total exceeds
/// `max_bytes`, remove the least-recently-used caches until it fits. Returns
/// how many caches were evicted. A missing cache dir is an empty cache, not an
/// error.
pub fn evict(cache_dir: &Path, max_bytes: u64) -> Result<usize> {
    if !cache_dir.exists() {
        return Ok(0);
    }
    let mut entries = Vec::new();
    // `cache/<device>/<repo_key>/<fingerprint>/` — the fingerprint dir is one
    // (device, repo key, toolchain) cache and one LRU entry (M5).
    for device in subdirs(cache_dir)? {
        for repo in subdirs(&device)? {
            for fingerprint in subdirs(&repo)? {
                let mut size = 0u64;
                let mut newest = None;
                scan(&fingerprint, &mut size, &mut newest)?;
                entries.push(CacheEntry {
                    path: fingerprint,
                    size,
                    newest: newest.unwrap_or(SystemTime::UNIX_EPOCH),
                });
            }
        }
    }
    let to_evict = plan(&mut entries, max_bytes);
    let count = to_evict.len();
    for path in to_evict {
        fs::remove_dir_all(path)?;
    }
    Ok(count)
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
        }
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
        assert_eq!(paths, vec!["oldest", "middle"], "LRU caches are evicted first");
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
        let evicted = evict(&cache, 2 << 20).unwrap();
        assert_eq!(evicted, 1);
        assert!(!cache.join("d1").join("aa").join("fp").exists(), "the LRU cache was removed");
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
        let evicted = evict(&cache, 1 << 20).unwrap();
        assert_eq!(evicted, 1);
        assert!(!cache.join("d1").join("repo").join("fp").exists());
        assert!(cache.join("d2").join("repo").join("fp").exists());
    }

    #[test]
    fn evict_ignores_symlinks_and_missing_dir() {
        let dir = tempfile::tempdir().unwrap();
        // A missing cache dir is an empty cache.
        assert_eq!(evict(&dir.path().join("nope"), 0).unwrap(), 0);

        // A symlink at the top level is not a cache and is never followed.
        let cache = dir.path().join("cache");
        fs::create_dir_all(&cache).unwrap();
        let link = cache.join("link");
        std::os::unix::fs::symlink("/", &link).unwrap();
        assert_eq!(evict(&cache, 1).unwrap(), 0);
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
        let evicted = evict(&cache, 0).unwrap();
        assert_eq!(evicted, 1, "the (tiny) cache is evicted, not measured through the link");
        assert!(!cache.join("d1").join("aa").join("fp").exists());
    }
}
