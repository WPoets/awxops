use serde::Serialize;

use crate::error::{AwxError, JsonErrorPayload};

#[derive(Debug, Serialize)]
pub struct JsonSuccess<T: Serialize> {
    pub status: &'static str,
    pub data: T,
    pub warnings: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct JsonFailure {
    pub status: &'static str,
    pub error: JsonErrorPayload,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum PlanStep {
    Write {
        path: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        diff: Option<String>,
    },
    Run {
        command: String,
    },
    Symlink {
        source: String,
        target: String,
    },
    Remove {
        path: String,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct DryRunReport {
    pub dry_run: bool,
    pub plan: Vec<PlanStep>,
}

#[derive(Debug, Default)]
pub struct OutputContext {
    pub json: bool,
    pub quiet: bool,
    #[allow(dead_code)]
    pub verbose: bool,
    pub warnings: Vec<String>,
}

impl OutputContext {
    pub fn warn(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        if !self.json && !self.quiet {
            eprintln!("WARN: {msg}");
        }
        self.warnings.push(msg);
    }

    pub fn info(&self, msg: impl AsRef<str>) {
        if !self.quiet {
            if self.json {
                eprintln!("{}", msg.as_ref());
            } else {
                println!("{}", msg.as_ref());
            }
        }
    }

    pub fn print_json_ok<T: Serialize>(&self, data: &T) {
        let envelope = JsonSuccess {
            status: "ok",
            data,
            warnings: self.warnings.clone(),
        };
        if let Ok(text) = serde_json::to_string_pretty(&envelope) {
            println!("{text}");
        }
    }

    pub fn print_json_err(&self, err: &AwxError) {
        let envelope = JsonFailure {
            status: "error",
            error: err.to_json_payload(),
            warnings: self.warnings.clone(),
        };
        if let Ok(text) = serde_json::to_string_pretty(&envelope) {
            println!("{text}");
        }
    }

    pub fn print_dry_run(&self, steps: &[PlanStep]) {
        if self.json {
            let report = DryRunReport {
                dry_run: true,
                plan: steps.to_vec(),
            };
            self.print_json_ok(&report);
        } else {
            println!("Dry run plan ({} actions):", steps.len());
            for step in steps {
                match step {
                    PlanStep::Write { path, diff } => {
                        println!("  [write] {path}");
                        if let Some(d) = diff {
                            for line in d.lines().take(25) {
                                println!("    {line}");
                            }
                        }
                    }
                    PlanStep::Run { command } => println!("  [run]   {command}"),
                    PlanStep::Symlink { source, target } => {
                        println!("  [link]  {target} -> {source}");
                    }
                    PlanStep::Remove { path } => println!("  [rm]    {path}"),
                }
            }
        }
    }
}
