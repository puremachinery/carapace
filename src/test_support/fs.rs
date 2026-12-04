//! Filesystem helpers for tests.

use std::fs::{FileTimes, OpenOptions};
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Set a regular file's modification time.
///
/// `std::fs::set_times` needs Rust 1.99, above the crate MSRV, so this goes
/// through an open handle with `File::set_times` instead.
pub(crate) fn set_file_mtime(path: &Path, mtime: SystemTime) {
    OpenOptions::new()
        .write(true)
        .open(path)
        .and_then(|file| file.set_times(FileTimes::new().set_modified(mtime)))
        .unwrap_or_else(|err| panic!("set mtime on {}: {err}", path.display()));
}

/// `UNIX_EPOCH` plus `secs` seconds and `nanos` nanoseconds.
pub(crate) fn unix_time(secs: u64, nanos: u32) -> SystemTime {
    UNIX_EPOCH + Duration::new(secs, nanos)
}
