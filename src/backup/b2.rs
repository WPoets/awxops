//! Checks a Backblaze B2 bucket and key before trusting them with backups (docs/08 §3).

use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::error::{AwxError, Result};

/// Version 4, because keys made by current `b2` tools don't work with older ones.
const API: &str = "https://api.backblazeb2.com/b2api/v4/b2_authorize_account";
const NEEDED: [&str; 4] = ["listBuckets", "listFiles", "readFiles", "writeFiles"];
/// With any of these, somebody who takes over the server could destroy the backups for good.
const TOO_POWERFUL: [&str; 9] = [
    "deleteFiles",
    "writeBuckets",
    "deleteBuckets",
    "writeKeys",
    "deleteKeys",
    "bypassGovernance",
    "writeBucketRetentions",
    "writeBucketReplications",
    "writeBucketEncryption",
];
const HIDDEN_DAYS: i64 = 30;

pub const TEMPLATE: &str = r#"# Backblaze B2 settings for one server's backups. Use a separate bucket and key per server.
# Apply them with your own Backblaze login and the b2 command line tool, on your computer.
# Replace <bucket>. Turn on multi-factor authentication for the account.

b2 account authorize

b2 bucket create <bucket> allPrivate \
  --lifecycle-rule '{"fileNamePrefix": "", "daysFromUploadingToHiding": null, "daysFromHidingToDeleting": 30, "daysFromStartingToCancelingUnfinishedLargeFiles": 7}'

# Prints the key ID and the key once. It can't delete files for good: B2 keeps what the server
# deletes or overwrites for 30 days.
b2 key create --bucket <bucket> <bucket>-server listBuckets,listFiles,readFiles,writeFiles

# Then, on the server:
#   sudo awxops backup init --bucket=<bucket> --kit-out=/root/awxops-recovery-kit.txt
"#;

pub const COPY_TEMPLATE: &str = r#"# Backblaze B2 settings for an independent copy of a server's backups. The copy is made by another
# machine that you trust, never by the server itself: whoever takes over the server must not find
# anything there that can reach the copy.
# Apply them with the b2 command line tool, on your computer.

# 1. In the server's Backblaze account: a key that can only read the server's bucket
b2 account authorize
b2 key create --bucket <server-bucket> <server-bucket>-reader listBuckets,listFiles,readFiles

# 2. In ANOTHER Backblaze account, with its own login and multi-factor authentication: the bucket
#    for the copy and its key. Skip this if the copy goes to a disk of the trusted machine.
b2 account authorize
b2 bucket create <copy-bucket> allPrivate \
  --lifecycle-rule '{"fileNamePrefix": "", "daysFromUploadingToHiding": null, "daysFromHidingToDeleting": 30, "daysFromStartingToCancelingUnfinishedLargeFiles": 7}'
b2 key create --bucket <copy-bucket> <copy-bucket>-writer listBuckets,listFiles,readFiles,writeFiles

# 3. On the trusted machine, with the repository password of the server's recovery kit at hand:
#   sudo awxops backup copy init --from=<server-bucket> --to=<copy-bucket> --kit-out=/root/awxops-copy-kit.txt

# To recover a server from the copy, make a key like the one in step 1 for <copy-bucket>.
"#;

fn failed(detail: String) -> AwxError {
    AwxError::ExternalCommandFailed {
        cmd: "Backblaze B2 API".to_string(),
        detail,
    }
}

/// What Backblaze says about a key and its bucket.
pub struct Checked {
    /// What is wrong with them
    pub problems: Vec<String>,
    pub account: String,
    /// Address of the S3 interface
    pub s3_url: String,
    /// Backblaze's clock
    pub time: Option<DateTime<Utc>>,
}

/// Check a server's own bucket and key. An error means that they could not be checked.
pub fn check(bucket: &str, key_id: &str, key: &str) -> Result<Checked> {
    ask(bucket, key_id, key, true)
}

/// Check a key that may only read `bucket`.
pub fn check_reader(bucket: &str, key_id: &str, key: &str) -> Result<Checked> {
    ask(bucket, key_id, key, false)
}

fn ask(bucket: &str, key_id: &str, key: &str, writes: bool) -> Result<Checked> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let client = reqwest::Client::builder()
            .user_agent("awxops")
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| failed(e.to_string()))?;
        let send = |req: reqwest::RequestBuilder| async {
            let res = req.send().await.map_err(|e| failed(e.to_string()))?;
            let status = res.status();
            let time = res
                .headers()
                .get("date")
                .and_then(|d| DateTime::parse_from_rfc2822(d.to_str().ok()?).ok())
                .map(|d| d.to_utc());
            let body: Value = res.json().await.map_err(|e| failed(e.to_string()))?;
            if status.is_success() {
                Ok((body, time))
            } else {
                Err(failed(format!(
                    "HTTP {}: {}",
                    status.as_u16(),
                    body["message"].as_str().unwrap_or("no message")
                )))
            }
        };
        let (auth, time) = send(client.get(API).basic_auth(key_id, Some(key))).await?;
        let api = &auth["apiInfo"]["storageApi"];
        let mut problems = if writes {
            judge_key(api, bucket)
        } else {
            judge_reader(api, bucket)
        };
        let backblaze = |name: &str| {
            api[name].as_str().filter(|u| {
                reqwest::Url::parse(u).is_ok_and(|u| {
                    u.scheme() == "https"
                        && u.host_str()
                            .is_some_and(|h| h.ends_with(".backblazeb2.com"))
                })
            })
        };
        let (Some(url), Some(s3_url), Some(token), Some(account)) = (
            backblaze("apiUrl"),
            backblaze("s3ApiUrl"),
            auth["authorizationToken"].as_str(),
            auth["accountId"].as_str(),
        ) else {
            return Err(failed("unexpected answer".to_string()));
        };
        if writes {
            let (buckets, _) = send(
                client
                    .post(format!("{url}/b2api/v4/b2_list_buckets"))
                    .header("Authorization", token)
                    .body(
                        serde_json::json!({ "accountId": account, "bucketName": bucket })
                            .to_string(),
                    ),
            )
            .await?;
            match buckets["buckets"].as_array().and_then(|b| b.first()) {
                Some(b) => problems.extend(judge_bucket(b)),
                None => problems.push(format!("the bucket {bucket} does not exist")),
            }
        }
        Ok(Checked {
            problems,
            account: account.to_string(),
            s3_url: s3_url.trim_end_matches('/').to_string(),
            time,
        })
    })
}

fn capabilities(api: &Value) -> Vec<&str> {
    api["allowed"]["capabilities"]
        .as_array()
        .map(|c| c.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

/// Whether the key works with `bucket` and no other.
fn only_bucket(api: &Value, bucket: &str) -> bool {
    matches!(
        api["allowed"]["buckets"].as_array().map(Vec::as_slice),
        Some([b]) if b["name"].as_str() == Some(bucket)
    )
}

/// Anything but listing and reading would let a stolen key change the backups.
fn judge_reader(api: &Value, bucket: &str) -> Vec<String> {
    let has = capabilities(api);
    let mut problems = Vec::new();
    let missing: Vec<&str> = ["listBuckets", "listFiles", "readFiles"]
        .into_iter()
        .filter(|c| !has.contains(c))
        .collect();
    if !missing.is_empty() {
        problems.push(format!("the key lacks {}", missing.join(", ")));
    }
    let extra: Vec<&str> = has
        .iter()
        .filter(|c| !c.starts_with("list") && !c.starts_with("read"))
        .copied()
        .collect();
    if !extra.is_empty() {
        problems.push(format!(
            "the key may only read, but it can also do this: {}",
            extra.join(", ")
        ));
    }
    if !only_bucket(api, bucket) {
        problems.push(format!("the key is not limited to the bucket {bucket}"));
    }
    problems
}

fn judge_key(api: &Value, bucket: &str) -> Vec<String> {
    let has = capabilities(api);
    let mut problems = Vec::new();
    let missing: Vec<&str> = NEEDED.into_iter().filter(|c| !has.contains(c)).collect();
    if !missing.is_empty() {
        problems.push(format!("the key lacks {}", missing.join(", ")));
    }
    let extra: Vec<&str> = TOO_POWERFUL
        .into_iter()
        .filter(|c| has.contains(c))
        .collect();
    if !extra.is_empty() {
        problems.push(format!(
            "the key is too powerful, because it could destroy old backups: {}",
            extra.join(", ")
        ));
    }
    if !only_bucket(api, bucket) {
        problems.push(format!("the key is not limited to the bucket {bucket}"));
    }
    problems
}

fn judge_bucket(b: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    if b["bucketType"].as_str() != Some("allPrivate") {
        problems.push("the bucket is not private".to_string());
    }
    let rules = b["lifecycleRules"].as_array().cloned().unwrap_or_default();
    if rules
        .iter()
        .any(|r| !r["daysFromUploadingToHiding"].is_null())
    {
        problems.push(
            "a lifecycle rule hides files by age, which would destroy backups that are still needed"
                .to_string(),
        );
    }
    let deletes_hidden = rules.iter().any(|r| {
        r["fileNamePrefix"].as_str() == Some("")
            && r["daysFromHidingToDeleting"].as_i64() == Some(HIDDEN_DAYS)
    });
    // A rule for a part of the bucket could also delete sooner
    let too_soon = rules.iter().any(|r| {
        r["daysFromHidingToDeleting"]
            .as_i64()
            .is_some_and(|d| d < HIDDEN_DAYS)
    });
    if !deletes_hidden || too_soon {
        problems.push(format!(
            "the bucket needs a lifecycle rule that deletes hidden files after {HIDDEN_DAYS} days, and none that is faster"
        ));
    }
    problems
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// `apiInfo.storageApi` as version 4 sends it, for a key limited to `buckets`
    fn key(buckets: &[&str], capabilities: &[&str]) -> Value {
        let buckets: Vec<Value> = buckets
            .iter()
            .map(|b| json!({"id": "1", "name": b}))
            .collect();
        json!({"allowed": {"buckets": buckets, "capabilities": capabilities, "namePrefix": null}})
    }

    #[test]
    fn a_key_for_more_than_the_bucket_is_refused() {
        let master = json!({"allowed": {"buckets": null, "capabilities": NEEDED}});
        for api in [master, key(&["b", "other"], &NEEDED), key(&[], &NEEDED)] {
            assert!(judge_key(&api, "b")[0].contains("not limited to the bucket b"));
        }
    }

    #[test]
    fn only_a_restricted_key_is_accepted() {
        let good = key(&["b"], &NEEDED);
        assert!(judge_key(&good, "b").is_empty());
        assert_eq!(judge_key(&good, "other").len(), 1);
        for power in TOO_POWERFUL {
            let mut key = good.clone();
            key["allowed"]["capabilities"]
                .as_array_mut()
                .unwrap()
                .push(json!(power));
            assert!(judge_key(&key, "b")[0].contains(power));
        }
        assert_eq!(judge_key(&json!({}), "b").len(), 2);
    }

    #[test]
    fn a_reader_may_only_read() {
        let good = key(
            &["b"],
            &[
                "listBuckets",
                "listFiles",
                "readFiles",
                "readBucketEncryption",
            ],
        );
        assert!(judge_reader(&good, "b").is_empty());
        assert_eq!(judge_reader(&good, "other").len(), 1);
        let server = key(&["b"], &NEEDED);
        assert!(judge_reader(&server, "b")[0].contains("writeFiles"));
        for power in TOO_POWERFUL {
            let mut key = good.clone();
            key["allowed"]["capabilities"]
                .as_array_mut()
                .unwrap()
                .push(json!(power));
            assert!(judge_reader(&key, "b")[0].contains(power));
        }
        assert_eq!(judge_reader(&json!({}), "b").len(), 2);
    }

    #[test]
    fn bucket_must_be_private_and_keep_deleted_files() {
        let rule = json!({"fileNamePrefix": "", "daysFromUploadingToHiding": null, "daysFromHidingToDeleting": 30});
        let good = json!({"bucketType": "allPrivate", "lifecycleRules": [rule]});
        assert!(judge_bucket(&good).is_empty());
        let mut public = good.clone();
        public["bucketType"] = json!("allPublic");
        assert_eq!(judge_bucket(&public).len(), 1);
        let mut hides = good.clone();
        hides["lifecycleRules"][0]["daysFromUploadingToHiding"] = json!(90);
        assert_eq!(judge_bucket(&hides).len(), 1);
        let mut fast = good.clone();
        fast["lifecycleRules"]
            .as_array_mut()
            .unwrap()
            .push(json!({"fileNamePrefix": "data/", "daysFromHidingToDeleting": 1}));
        assert_eq!(judge_bucket(&fast).len(), 1);
        assert_eq!(judge_bucket(&json!({"bucketType": "allPrivate"})).len(), 1);
    }
}
