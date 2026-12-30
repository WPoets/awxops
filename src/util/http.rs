//! Small HTTPS requests to public services.

use std::time::Duration;

use crate::error::{AwxError, Result};

fn failed(url: &str, detail: String) -> AwxError {
    AwxError::ExternalCommandFailed {
        cmd: format!("GET {url}"),
        detail,
    }
}

/// GET `url` and return its body. Fails on any status but 2xx, and on bodies over `limit`.
pub fn get_bytes(url: &str, limit: usize, timeout: Duration) -> Result<Vec<u8>> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let client = reqwest::Client::builder()
            .user_agent("awxops")
            .timeout(timeout)
            .build()
            .map_err(|e| failed(url, e.to_string()))?;
        let mut res = client
            .get(url)
            .send()
            .await
            .map_err(|e| failed(url, e.to_string()))?;
        if !res.status().is_success() {
            return Err(failed(url, format!("HTTP {}", res.status())));
        }
        let mut body = Vec::new();
        while let Some(chunk) = res.chunk().await.map_err(|e| failed(url, e.to_string()))? {
            body.extend_from_slice(&chunk);
            if body.len() > limit {
                return Err(failed(url, format!("more than {limit} bytes")));
            }
        }
        Ok(body)
    })
}

/// Like [`get_bytes`], for a short text.
pub fn get_text(url: &str, limit: usize) -> Result<String> {
    let body = get_bytes(url, limit, Duration::from_secs(20))?;
    String::from_utf8(body).map_err(|e| failed(url, e.to_string()))
}
