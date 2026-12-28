//! Checks a Backblaze B2 bucket and key before trusting them with backups (docs/08 §3).

use std::time::Duration;

use serde_json::Value;

use crate::error::{AwxError, Result};

const API: &str = "https://api.backblazeb2.com/b2api/v3/b2_authorize_account";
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
# Apply them with your own Backblaze login and the b2 command line tool (v4), on your computer.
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

fn failed(detail: String) -> AwxError {
    AwxError::ExternalCommandFailed {
        cmd: "Backblaze B2 API".to_string(),
        detail,
    }
}

/// Returns what is wrong with the bucket or key. An error means that it could not be checked.
pub fn check(bucket: &str, key_id: &str, key: &str) -> Result<Vec<String>> {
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
            let body: Value = res.json().await.map_err(|e| failed(e.to_string()))?;
            if status.is_success() {
                Ok(body)
            } else {
                Err(failed(format!(
                    "HTTP {}: {}",
                    status.as_u16(),
                    body["message"].as_str().unwrap_or("no message")
                )))
            }
        };
        let auth = send(client.get(API).basic_auth(key_id, Some(key))).await?;
        let api = &auth["apiInfo"]["storageApi"];
        let mut problems = judge_key(api, bucket);
        let (Some(url), Some(token), Some(account)) = (
            api["apiUrl"].as_str().filter(|u| {
                reqwest::Url::parse(u).is_ok_and(|u| {
                    u.scheme() == "https"
                        && u.host_str()
                            .is_some_and(|h| h.ends_with(".backblazeb2.com"))
                })
            }),
            auth["authorizationToken"].as_str(),
            auth["accountId"].as_str(),
        ) else {
            return Err(failed("unexpected answer".to_string()));
        };
        let buckets = send(
            client
                .post(format!("{url}/b2api/v3/b2_list_buckets"))
                .header("Authorization", token)
                .body(
                    serde_json::json!({ "accountId": account, "bucketName": bucket }).to_string(),
                ),
        )
        .await?;
        match buckets["buckets"].as_array().and_then(|b| b.first()) {
            Some(b) => problems.extend(judge_bucket(b)),
            None => problems.push(format!("the bucket {bucket} does not exist")),
        }
        Ok(problems)
    })
}

fn judge_key(api: &Value, bucket: &str) -> Vec<String> {
    let has: Vec<&str> = api["capabilities"]
        .as_array()
        .map(|c| c.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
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
    if api["bucketName"].as_str() != Some(bucket) {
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

    #[test]
    fn only_a_restricted_key_is_accepted() {
        let good = json!({"bucketName": "b", "capabilities": NEEDED});
        assert!(judge_key(&good, "b").is_empty());
        assert_eq!(judge_key(&good, "other").len(), 1);
        for power in TOO_POWERFUL {
            let mut key = good.clone();
            key["capabilities"]
                .as_array_mut()
                .unwrap()
                .push(json!(power));
            assert!(judge_key(&key, "b")[0].contains(power));
        }
        assert_eq!(judge_key(&json!({}), "b").len(), 2);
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
