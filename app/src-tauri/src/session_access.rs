//! Best-effort detection of Unix group changes that need a new login session.
//! All identity and filesystem details stay in the native connection worker.
use std::{
    io,
    os::unix::fs::MetadataExt,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub(crate) fn relogin_required(path: &Path, error: &io::Error) -> bool {
    if error.kind() != io::ErrorKind::PermissionDenied {
        return false;
    }
    inspect_access(path).unwrap_or(false)
}

fn id(arguments: &[&str]) -> Option<Vec<u32>> {
    // Without a user operand, id reports inherited process credentials. With
    // a numeric user operand it queries the account database (including NSS).
    let mut child = Command::new("id")
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    // NSS can wait on a remote directory. Keep these probes below the
    // connection supervisor's deadline and reap each child on timeout.
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let output = child.wait_with_output().ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout)
        .ok()?
        .split_whitespace()
        .map(|value| value.parse().ok())
        .collect()
}

fn inspect_access(path: &Path) -> Option<bool> {
    let uid = *id(&["-u"])?.first()?;
    if uid == 0 {
        return Some(false);
    }
    let current = id(&["-G"])?;
    let configured = id(&["-G", &uid.to_string()])?;
    if !configured.iter().any(|group| !current.contains(group)) {
        return Some(false);
    }
    // Resolve symlinks before checking each directory that requires search
    // permission. If metadata cannot be read, do not guess about access.
    let path = path.canonicalize().ok()?;
    let mut gained_access = false;
    for (index, component) in path.ancestors().enumerate() {
        let metadata = component.metadata().ok()?;
        let required = if index == 0 { 0o2 } else { 0o1 };
        let mode = metadata.mode();
        let owner = metadata.uid();
        let group = metadata.gid();
        if !allows(mode, owner, group, uid, &configured, required) {
            return Some(false);
        }
        gained_access |= !allows(mode, owner, group, uid, &current, required);
    }
    Some(gained_access)
}

fn allows(mode: u32, owner: u32, group: u32, uid: u32, groups: &[u32], required: u32) -> bool {
    let shift = if uid == owner {
        6
    } else if groups.contains(&group) {
        3
    } else {
        0
    };
    (mode >> shift) & required == required
}

#[cfg(test)]
mod tests {
    use super::{allows, relogin_required};
    use std::{io, path::Path};

    #[test]
    fn detects_access_added_by_group_membership() {
        assert!(!allows(0o660, 0, 42, 1000, &[1000], 2));
        assert!(allows(0o660, 0, 42, 1000, &[1000, 42], 2));
        assert!(!allows(0o600, 0, 42, 1000, &[42], 2));
        assert!(!allows(0o460, 1000, 42, 1000, &[42], 2));
        assert!(!allows(0o640, 0, 42, 1000, &[42], 2));
        assert!(allows(0o710, 0, 42, 1000, &[42], 1));
        assert!(!allows(0o700, 0, 42, 1000, &[42], 1));
    }

    #[test]
    fn ignores_other_failures_and_missing_metadata() {
        for kind in [
            io::ErrorKind::NotFound,
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::PermissionDenied,
        ] {
            assert!(!relogin_required(
                Path::new("/nonexistent/almagest-test.sock"),
                &io::Error::from(kind)
            ));
        }
    }
}
