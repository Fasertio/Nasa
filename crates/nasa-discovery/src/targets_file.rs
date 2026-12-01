use std::path::Path;

use nasa_core::ComputerInfo;

use crate::error::DiscoveryError;

/// Loads a plain target-list file: one hostname or IP per line, blank lines
/// and lines starting with `#` ignored, as a fallback to AD discovery.
///
/// # Errors
/// Returns [`DiscoveryError::TargetsFileIo`] naming `path` if the file
/// cannot be read.
pub fn load_targets_file(path: &Path) -> Result<Vec<ComputerInfo>, DiscoveryError> {
    let contents =
        std::fs::read_to_string(path).map_err(|source| DiscoveryError::TargetsFileIo {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(parse_targets(&contents))
}

/// Parses the contents of a target-list file into [`ComputerInfo`] entries.
///
/// Split out from [`load_targets_file`] so the parsing rules are testable
/// without touching the filesystem.
fn parse_targets(contents: &str) -> Vec<ComputerInfo> {
    contents
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|host| ComputerInfo {
            hostname: host.to_string(),
            dns_name: None,
            operating_system: None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_hosts() {
        let hosts = parse_targets("filesrv01\nfilesrv02.corp.local\n192.168.1.10");
        assert_eq!(
            hosts
                .iter()
                .map(|h| h.hostname.as_str())
                .collect::<Vec<_>>(),
            vec!["filesrv01", "filesrv02.corp.local", "192.168.1.10"]
        );
    }

    #[test]
    fn skips_blank_lines_and_comments() {
        let hosts =
            parse_targets("# target list\n\nfilesrv01\n   \n# another comment\nfilesrv02\n");
        assert_eq!(
            hosts
                .iter()
                .map(|h| h.hostname.as_str())
                .collect::<Vec<_>>(),
            vec!["filesrv01", "filesrv02"]
        );
    }

    #[test]
    fn empty_file_yields_no_targets() {
        assert!(parse_targets("").is_empty());
    }

    #[test]
    fn trims_surrounding_whitespace() {
        let hosts = parse_targets("  filesrv01  \n\tfilesrv02\t\n");
        assert_eq!(
            hosts
                .iter()
                .map(|h| h.hostname.as_str())
                .collect::<Vec<_>>(),
            vec!["filesrv01", "filesrv02"]
        );
    }

    #[test]
    fn load_targets_file_reads_from_disk() {
        let mut path = std::env::temp_dir();
        path.push(format!("nasa-discovery-test-{}.txt", std::process::id()));
        std::fs::write(&path, "filesrv01\n# comment\nfilesrv02\n")
            .expect("test fixture write must succeed");

        let result = load_targets_file(&path);
        std::fs::remove_file(&path).expect("test fixture cleanup must succeed");

        let hosts = result.expect("reading an existing file must succeed");
        assert_eq!(
            hosts
                .iter()
                .map(|h| h.hostname.as_str())
                .collect::<Vec<_>>(),
            vec!["filesrv01", "filesrv02"]
        );
    }

    #[test]
    fn load_targets_file_names_the_path_on_missing_file() {
        let path = Path::new("this/path/does/not/exist.txt");
        let err = load_targets_file(path).expect_err("missing file must error");
        assert!(err.to_string().contains("this/path/does/not/exist.txt"));
    }
}
