//! How things are shown on the console.

use std::path::Path;

/// Windows spells full paths with a leading `\\?\`; show the usual form.
pub fn shown_path(p: &Path) -> String {
    let text = p.display().to_string();
    match text.strip_prefix(r"\\?\") {
        Some(rest) => rest.to_string(),
        None => text,
    }
}

#[cfg(test)]
mod tests {
    use super::shown_path;
    use std::path::Path;

    #[test]
    fn the_windows_long_path_prefix_is_not_shown() {
        assert_eq!(
            shown_path(Path::new(r"\\?\C:\a\b.pdx.toml")),
            r"C:\a\b.pdx.toml"
        );
        assert_eq!(shown_path(Path::new("/tmp/b.pdx.toml")), "/tmp/b.pdx.toml");
    }
}
