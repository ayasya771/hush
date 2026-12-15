use std::fs;
use std::path::Path;

pub fn cleanup_after_meeting(profile_dir: &Path) {
    let entries = match fs::read_dir(profile_dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.starts_with("meeting_")
            || name.starts_with("log_")
            || name.ends_with(".log")
            || name == "session.dat"
        {
            let _ = fs::remove_file(&path);
        }
    }
    let cache_dir = profile_dir.join("cache");
    if cache_dir.exists() {
        let _ = fs::remove_dir_all(&cache_dir);
    }
}

pub fn cleanup_temp_files() {
    let temp = std::env::temp_dir();
    let entries = match fs::read_dir(&temp) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        if name.starts_with("hush-") || name.starts_with("hush_update-") {
            let _ = fs::remove_file(&path);
        }
    }
}
