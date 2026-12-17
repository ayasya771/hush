use std::fs;
use std::path::Path;

fn remove_matching(dir: &Path, matches: impl Fn(&str) -> bool) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(&matches)
        {
            let _ = fs::remove_file(path);
        }
    }
}

pub fn cleanup_after_meeting(profile_path: &Path) {
    let Some(profile_dir) = profile_path.parent() else {
        return;
    };
    remove_matching(profile_dir, |name| {
        name.starts_with("meeting_")
            || name.starts_with("log_")
            || name.ends_with(".log")
            || name == "session.dat"
    });
    let _ = fs::remove_dir_all(profile_dir.join("cache"));
}

pub fn cleanup_temp_files() {
    remove_matching(&std::env::temp_dir(), |name| {
        name.starts_with("hush-") || name.starts_with("hush_update-")
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn cleanup_uses_the_profile_file_parent_and_keeps_identity() {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("hush-cleanup-{}-{unique}", std::process::id()));
        let profile = root.join("profile_team.txt");
        fs::create_dir_all(root.join("cache")).unwrap();
        fs::write(&profile, "identity").unwrap();
        fs::write(root.join("meeting_1.dat"), "meeting").unwrap();
        fs::write(root.join("log_1.txt"), "log").unwrap();
        fs::write(root.join("app.log"), "log").unwrap();
        fs::write(root.join("session.dat"), "session").unwrap();
        fs::write(root.join("cache").join("entry"), "cache").unwrap();
        cleanup_after_meeting(&profile);
        assert!(profile.exists());
        assert!(!root.join("meeting_1.dat").exists());
        assert!(!root.join("log_1.txt").exists());
        assert!(!root.join("app.log").exists());
        assert!(!root.join("session.dat").exists());
        assert!(!root.join("cache").exists());
        let _ = fs::remove_dir_all(&root);
    }
}
