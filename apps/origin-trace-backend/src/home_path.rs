//! A local path as an agent is shown it, with the home folder, which names the
//! user, as `~`, and the same path as it comes back. Only a shell expands `~`,
//! and an agent that quotes the path has none.
use std::path::PathBuf;

fn home_dir() -> Option<std::ffi::OsString> {
    if let Some(home) = std::env::var_os("HOME").filter(|home| !home.is_empty()) {
        return Some(home);
    }
    #[cfg(windows)]
    if let Some(home) = std::env::var_os("USERPROFILE").filter(|home| !home.is_empty()) {
        return Some(home);
    }
    None
}

/// The path that `path` stands for: `~/evidence` is in the home folder.
pub fn home_path(path: impl Into<PathBuf>) -> PathBuf {
    let path = path.into();
    if let Some(home) = home_dir()
        && let Ok(rest) = path.strip_prefix("~")
    {
        return PathBuf::from(home).join(rest);
    }
    path
}

/// `text` with the home folder of each path in it as `~`.
pub fn shown(text: &str) -> String {
    match home_dir().and_then(|home| home.into_string().ok()) {
        Some(home) if home.len() > 1 => text.replace(&home, "~"),
        _ => text.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_comes_back_as_it_was_shown() {
        let home = PathBuf::from(home_dir().expect("HOME or USERPROFILE"));
        let session = home.join("sessions").join("7 a");
        let expected = format!(
            "~{}sessions{}7 a",
            std::path::MAIN_SEPARATOR,
            std::path::MAIN_SEPARATOR
        );
        assert_eq!(shown(&session.display().to_string()), expected);
        assert_eq!(home_path("~/sessions/7 a"), session);
        assert_eq!(home_path("~"), home);
        for other in ["~someone/a", "/tmp/~/a", "a/~", ""] {
            assert_eq!(home_path(other), PathBuf::from(other));
        }
    }
}
