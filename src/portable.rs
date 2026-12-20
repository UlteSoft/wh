pub mod schema {
    use anyhow::{Result, ensure};
    use sha2::{Digest, Sha256};
    use std::path::Path;
    pub fn hash(bytes: &[u8]) -> String {
        format!("{:x}", Sha256::digest(bytes))
    }
    pub fn uuid(s: &str) -> Result<()> {
        ensure!(
            s.len() == 36
                && s.bytes().enumerate().all(|(i, b)| match i {
                    8 | 13 | 18 | 23 => b == b'-',
                    _ => b.is_ascii_hexdigit(),
                }),
            "invalid UUID"
        );
        Ok(())
    }
    pub fn new_id() -> Result<String> {
        let mut b = [0u8; 16];
        getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("{e}"))?;
        b[6] = b[6] & 15 | 64;
        b[8] = b[8] & 63 | 128;
        let h = format!("{:032x}", u128::from_be_bytes(b));
        Ok(format!(
            "{}-{}-{}-{}-{}",
            &h[..8],
            &h[8..12],
            &h[12..16],
            &h[16..20],
            &h[20..]
        ))
    }
    pub fn read(path: &Path, limit: usize) -> Result<Vec<u8>> {
        use std::io::Read;
        let f = std::fs::File::open(path)
            .map_err(|e| anyhow::anyhow!("open {}: {e}", path.display()))?;
        let meta = f.metadata()?;
        ensure!(
            meta.is_file() && meta.len() <= limit as u64,
            "not a bounded regular file: {}",
            path.display()
        );
        let mut b = Vec::new();
        f.take(limit as u64 + 1).read_to_end(&mut b)?;
        ensure!(b.len() <= limit, "file too large");
        Ok(b)
    }
}
pub mod network {
    use crate::schema::read;
    use anyhow::Result;
    use std::{path::Path, time::Duration};
    use ureq::{
        Agent,
        tls::{Certificate, RootCerts, TlsConfig},
    };
    pub(crate) fn agent(ca: Option<&Path>) -> Result<Agent> {
        let mut cfg = Agent::config_builder()
            .https_only(true)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(90)));
        if let Some(file) = ca {
            let cert = Certificate::from_pem(&read(file, 1024 * 1024)?)?;
            let tls = TlsConfig::builder()
                .root_certs(RootCerts::new_with_certs(&[cert]))
                .build();
            cfg = cfg.proxy(None).tls_config(tls);
        }
        Ok(cfg.build().into())
    }
}
pub mod target {
    use anyhow::{Context, Result};
    use std::{io::Write, path::Path};
    pub fn save(path: &Path, data: &[u8]) -> Result<()> {
        let dir = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
        tmp.write_all(data)?;
        tmp.as_file().sync_all()?;
        tmp.persist_noclobber(path)
            .with_context(|| format!("save {}", path.display()))?;
        Ok(())
    }
}
