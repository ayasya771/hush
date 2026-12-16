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

pub fn cleanup_after_meeting(profile_dir: &Path) {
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
