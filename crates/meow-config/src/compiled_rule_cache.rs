//! Process-local writer for disposable, content-addressed rule snapshots.
use meow_rules::rule_set::{rule_set_from_compiled_snapshot, RuleSet, RuleSetBehavior};
use sha2::{Digest, Sha256};
use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
use std::path::{Component, Path};
use std::sync::{mpsc, Arc, Mutex, OnceLock};

pub(crate) type Key = [u8; 32];
const LIMIT: usize = 8 * 1024 * 1024;
const SLOTS: u8 = 32;
type Job = (Key, Arc<dyn RuleSet>);
static CACHE: OnceLock<Cache> = OnceLock::new();

struct Cache {
    dir: File,
    uid: u32,
    tx: mpsc::SyncSender<Job>,
    rx: Mutex<Option<mpsc::Receiver<Job>>>,
}

pub fn initialize() {
    let uid = unsafe { libc::geteuid() };
    let base = if uid == 0 {
        std::path::PathBuf::from("/private/var/db")
    } else {
        if std::env::var_os("MEOW_DISABLE_COMPILED_RULE_CACHE").as_deref() == Some("1".as_ref()) {
            return;
        }
        let Some(home) = std::env::var_os("HOME") else {
            return;
        };
        std::path::PathBuf::from(home)
    };
    if let Ok(dir) = private_dir(&base, uid) {
        let (tx, rx) = mpsc::sync_channel(4);
        let _ = CACHE.set(Cache {
            dir,
            uid,
            tx,
            rx: Mutex::new(Some(rx)),
        });
    }
}

pub fn start_writer() {
    let Some(cache) = CACHE.get() else { return };
    let Some(rx) = cache.rx.lock().ok().and_then(|mut rx| rx.take()) else {
        return;
    };
    let _ = std::thread::Builder::new()
        .name("meow-rule-cache".into())
        .spawn(move || {
            for (key, rules) in rx {
                if let Some(body) = rules.compiled_snapshot() {
                    if body.len() <= LIMIT {
                        let _ = cache.publish(&key, &body);
                    }
                }
            }
        });
}

pub(crate) fn key(
    bytes: &[u8],
    behavior: RuleSetBehavior,
    format: &str,
    strict: bool,
) -> Option<Key> {
    CACHE.get()?;
    if matches!(behavior, RuleSetBehavior::Classical) || bytes.len() < 16 * 1024 {
        return None;
    }
    // Bump when the parser or matcher semantics change.
    let mut hash = Sha256::new();
    hash.update(b"meow-rule-index-v1\0");
    hash.update(env!("CARGO_PKG_VERSION").as_bytes());
    hash.update([0, u8::from(strict)]);
    hash.update(behavior.to_string().as_bytes());
    hash.update([0]);
    hash.update(format.as_bytes());
    hash.update([0]);
    hash.update(bytes);
    Some(hash.finalize().into())
}

pub(crate) fn load(key: &Key, behavior: RuleSetBehavior) -> Option<Box<dyn RuleSet>> {
    let start = std::time::Instant::now();
    let body = CACHE.get()?.read(key).ok()?;
    let rules = rule_set_from_compiled_snapshot(behavior, &body)?;
    tracing::debug!(
        elapsed_ms = start.elapsed().as_millis() as u64,
        "compiled rule cache hit"
    );
    Some(rules)
}

pub(crate) fn enqueue(key: Key, rules: Arc<dyn RuleSet>) {
    if let Some(cache) = CACHE.get() {
        let _ = cache.tx.try_send((key, rules));
    }
}

fn open_at(dir: &File, name: &CStr, flags: i32, mode: libc::mode_t) -> io::Result<File> {
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            mode as libc::c_int,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

fn private_dir(base: &Path, uid: u32) -> io::Result<File> {
    let deny = || io::Error::from(io::ErrorKind::PermissionDenied);
    if !base.is_absolute() || base == Path::new("/") {
        return Err(deny());
    }
    let mut dir = File::open("/")?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY;
    for part in base.components().skip(1) {
        let Component::Normal(part) = part else {
            return Err(deny());
        };
        let name = CString::new(part.as_bytes())?;
        dir = open_at(&dir, &name, flags, 0)?;
        let stat = dir.metadata()?;
        if (stat.uid() != 0 && stat.uid() != uid) || stat.mode() & 0o022 != 0 {
            return Err(deny());
        }
    }
    if dir.metadata()?.uid() != uid {
        return Err(deny());
    }
    let name = c".meow-rule-index-v1";
    unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), 0o700) };
    let dir = open_at(&dir, name, flags, 0)?;
    let stat = dir.metadata()?;
    if stat.uid() != uid || stat.mode() & 0o777 != 0o700 {
        return Err(deny());
    }
    Ok(dir)
}

fn slot(key: &Key) -> CString {
    CString::new(format!("{:02x}", key[0] % SLOTS)).expect("hex slot")
}

impl Cache {
    fn read(&self, key: &Key) -> io::Result<Vec<u8>> {
        let bad = || io::Error::from(io::ErrorKind::InvalidData);
        let mut file = open_at(&self.dir, &slot(key), libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
        let stat = file.metadata()?;
        if !stat.is_file()
            || stat.uid() != self.uid
            || stat.mode() & 0o777 != 0o600
            || stat.nlink() != 1
            || stat.len() > (LIMIT + 64) as u64
        {
            return Err(bad());
        }
        let mut header = [0; 64];
        file.read_exact(&mut header)?;
        if header[..32] != *key {
            return Err(bad());
        }
        let mut body = Vec::new();
        file.take((LIMIT + 1) as u64).read_to_end(&mut body)?;
        if body.len() > LIMIT || Sha256::digest(&body)[..] != header[32..] {
            return Err(bad());
        }
        Ok(body)
    }

    fn publish(&self, key: &Key, body: &[u8]) -> io::Result<()> {
        // One scratch entry per slot bounds space even when a writer is killed.
        let name = slot(key);
        let temp = CString::new(format!("{}.tmp", name.to_string_lossy()))?;
        let fd = self.dir.as_raw_fd();
        // Serialize scratch-file reuse across processes. The lock is
        // released by the OS if a writer exits before publishing.
        let lock = open_at(
            &self.dir,
            c"writer.lock",
            libc::O_RDWR | libc::O_CREAT | libc::O_NONBLOCK,
            0o600,
        )?;
        if !lock.metadata()?.is_file()
            || unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
        {
            return Err(io::Error::from(io::ErrorKind::WouldBlock));
        }
        unsafe { libc::unlinkat(fd, temp.as_ptr(), 0) };
        let mut file = open_at(
            &self.dir,
            &temp,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )?;
        let result = (|| {
            file.write_all(key)?;
            file.write_all(&Sha256::digest(body))?;
            file.write_all(body)?;
            if unsafe { libc::renameat(fd, temp.as_ptr(), fd, name.as_ptr()) } != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        })();
        if result.is_err() {
            unsafe { libc::unlinkat(fd, temp.as_ptr(), 0) };
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::{fs::symlink, fs::PermissionsExt};

    #[test]
    fn rejects_corruption_wrong_key_permissions_and_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let (tx, rx) = mpsc::sync_channel(1);
        let cache = Cache {
            dir: File::open(dir.path()).unwrap(),
            uid: unsafe { libc::geteuid() },
            tx,
            rx: Mutex::new(Some(rx)),
        };
        let key = [0; 32];
        let mut different_key = key;
        different_key[1] = 1;
        let path = dir.path().join("00");
        cache.publish(&key, b"complete snapshot").unwrap();
        assert_eq!(cache.read(&key).unwrap(), b"complete snapshot");
        assert!(cache.read(&different_key).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(cache.read(&key).is_err());
        cache.publish(&key, b"complete snapshot").unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[64] ^= 1;
        std::fs::write(&path, bytes).unwrap();
        assert!(cache.read(&key).is_err());
        cache.publish(&key, b"rebuilt snapshot").unwrap();
        assert_eq!(cache.read(&key).unwrap(), b"rebuilt snapshot");
        let displaced = dir.path().join("displaced");
        std::fs::rename(&path, &displaced).unwrap();
        symlink(&displaced, &path).unwrap();
        assert!(cache.read(&key).is_err());
    }
}
