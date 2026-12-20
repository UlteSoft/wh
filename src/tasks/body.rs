//! Shared UTF-8 input for issue descriptions, comments and PR reviews.
use super::*;
use std::io::{self, Read};

#[derive(Args)]
pub struct Body {
    #[arg(short = 'b', long, conflicts_with = "body_file")]
    body: Option<String>,
    /// Read the body from a UTF-8 file, or use - for stdin.
    #[arg(short = 'F', long, value_name = "FILE")]
    body_file: Option<PathBuf>,
}

impl Body {
    fn load(self, write: bool) -> Result<Option<String>> {
        // Reject missing consent before opening a file or blocking on stdin.
        required(write)?;
        const LIMIT: usize = 65_536;
        let text = match self.body_file {
            None => self.body,
            Some(path) => {
                let bytes = if path.as_os_str() == "-" {
                    let mut buf = Vec::new();
                    io::stdin().take(LIMIT as u64 + 1).read_to_end(&mut buf)?;
                    ensure!(buf.len() <= LIMIT, "input exceeds 64 KiB");
                    buf
                } else {
                    read(&path, LIMIT)?
                };
                Some(String::from_utf8(bytes).context("expected UTF-8 text")?)
            }
        };
        if let Some(ref s) = text {
            ensure!(
                !s.contains('\0') && s.len() <= LIMIT,
                "invalid or oversized body"
            );
        }
        Ok(text)
    }
    pub(super) fn pull(self, write: bool) -> Result<Option<String>> {
        let text = self.load(write)?;
        if let Some(ref s) = text {
            ensure!(s.encode_utf16().count() <= 60_000, "PR body too long");
        }
        Ok(text)
    }
    pub(super) fn issue(self, write: bool) -> Result<Option<String>> {
        let text = self.load(write)?;
        if let Some(ref s) = text {
            ensure!(
                !s.is_empty() && s.chars().count() <= 16_000,
                "expected an issue body of 1 to 16000 characters"
            );
        }
        Ok(text)
    }
}
