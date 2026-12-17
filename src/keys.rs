use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use crate::protocol::{parse_hex_32, parse_key_id};
use crate::router::{KeyMap, OfferRouter};

const CONFIG_REFRESH_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Debug, Deserialize)]
struct KeyFeedResponse {
    #[serde(default = "default_version")]
    version: u32,
    keys: Vec<KeyFeedEntry>,
}

fn default_version() -> u32 {
    1
}

#[derive(Debug, Deserialize)]
struct KeyFeedEntry {
    key_id: String,
    credential_sha256: String,
}

/// Source for tunnel key snapshots (Luru HTTP feed or static local JSON file).
#[derive(Debug, Clone)]
pub enum KeySource {
    Http { url: String, token: String },
    File(PathBuf),
}

pub fn parse_key_snapshot(bytes: &[u8]) -> Result<KeyMap, String> {
    let parsed: KeyFeedResponse =
        serde_json::from_slice(bytes).map_err(|e| format!("invalid key snapshot JSON: {e}"))?;
    if parsed.version != 1 {
        return Err(format!("unsupported key feed version: {}", parsed.version));
    }

    let mut map = KeyMap::default();
    map.reserve(parsed.keys.len());
    for entry in parsed.keys {
        let key_id = parse_key_id(&entry.key_id)
            .ok_or_else(|| format!("invalid key_id in snapshot: {}", entry.key_id))?;
        let cred = parse_hex_32(&entry.credential_sha256)
            .ok_or_else(|| format!("invalid credential_sha256 for key_id {}", entry.key_id))?;
        if map.insert(key_id, cred).is_some() {
            return Err(format!("duplicate key_id in snapshot: {}", entry.key_id));
        }
    }
    Ok(map)
}

pub fn spawn_key_refresher(source: KeySource, router: Arc<OfferRouter>) {
    tokio::spawn(async move {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(2))
            .timeout(Duration::from_secs(3))
            .build()
            .expect("failed to build reqwest client");

        let mut interval = tokio::time::interval(CONFIG_REFRESH_INTERVAL);
        loop {
            interval.tick().await;
            let result = match &source {
                KeySource::Http { url, token } => fetch_http_keys(&client, url, token).await,
                KeySource::File(path) => tokio::fs::read(path)
                    .await
                    .map_err(|e| format!("failed to read key file {}: {e}", path.display()))
                    .and_then(|bytes| parse_key_snapshot(&bytes)),
            };

            match result {
                Ok(keys) => router.update_keys(keys),
                Err(err) => eprintln!("canopy: key refresh failed: {err}"),
            }
        }
    });
}

async fn fetch_http_keys(
    client: &reqwest::Client,
    url: &str,
    token: &str,
) -> Result<KeyMap, String> {
    let response = client
        .get(url)
        .bearer_auth(token)
        .send()
        .await
        .map_err(|e| format!("HTTP request failed: {e}"))?;
    if !response.status().is_success() {
        return Err(format!("key feed returned HTTP {}", response.status()));
    }
    let body = response
        .bytes()
        .await
        .map_err(|e| format!("failed to read key feed body: {e}"))?;
    parse_key_snapshot(&body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_v1_and_unversioned_snapshots_and_rejects_v2() {
        let cred = "aa".repeat(32);
        let unversioned =
            format!(r#"{{"keys":[{{"key_id":"0102030405060708","credential_sha256":"{cred}"}}]}}"#);
        let parsed = parse_key_snapshot(unversioned.as_bytes()).unwrap();
        assert_eq!(parsed.len(), 1);

        let v2 = format!(
            r#"{{"version":2,"keys":[{{"key_id":"0102030405060708","credential_sha256":"{cred}"}}]}}"#
        );
        assert!(parse_key_snapshot(v2.as_bytes()).is_err());
    }
}
