mod common;

use anyhow::{bail, Context, Result};
use assert_cmd::{cargo_bin, Command};
use common::create_test_files;
use serde_json::Value;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Stdio};

fn run_json_ok(cwd: &std::path::Path, args: &[&str]) -> Result<Value> {
  let output = Command::new(cargo_bin!())
    .current_dir(cwd)
    .args(args)
    .assert()
    .success()
    .get_output()
    .stdout
    .clone();
  serde_json::from_slice(&output).context("stdout should be valid JSON")
}

fn run_json_fail(cwd: &std::path::Path, args: &[&str]) -> Result<Value> {
  let output = Command::new(cargo_bin!())
    .current_dir(cwd)
    .args(args)
    .assert()
    .failure()
    .get_output()
    .stdout
    .clone();
  serde_json::from_slice(&output).context("stdout should be valid JSON")
}

fn spawn_bridge_serve(
  cwd: &std::path::Path,
  state_path: &str,
) -> Result<(Child, ChildStdin, BufReader<ChildStdout>)> {
  let mut child = std::process::Command::new(cargo_bin!())
    .current_dir(cwd)
    .args(["bridge", "-S", state_path, "serve"])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .spawn()
    .context("spawn bridge serve process")?;
  let stdin = child.stdin.take().context("missing child stdin")?;
  let stdout = child.stdout.take().context("missing child stdout")?;
  Ok((child, stdin, BufReader::new(stdout)))
}

fn serve_request(
  stdin: &mut ChildStdin,
  stdout: &mut BufReader<ChildStdout>,
  request: Value,
) -> Result<Value> {
  let raw = serde_json::to_string(&request)?;
  writeln!(stdin, "{raw}")?;
  stdin.flush()?;

  let mut line = String::new();
  let read = stdout.read_line(&mut line)?;
  if read == 0 {
    bail!("bridge serve closed output unexpectedly");
  }
  serde_json::from_str(&line).context("bridge serve response should be valid JSON")
}

#[test]
fn test_bridge_end_to_end_five_interfaces() -> Result<()> {
  let dir = create_test_files([])?;
  let state = dir.path().join("bridge-state.json");
  let state_path = state
    .to_str()
    .context("temp state file path should be valid utf-8")?;

  // 1) Bind interface (includes encoding + scope metadata).
  let bind_worker = run_json_ok(
    dir.path(),
    &[
      "bridge",
      "-S",
      state_path,
      "bind",
      "--target-id",
      "worker-1",
      "--scope",
      "background",
      "--input-encoding",
      "utf-8",
      "--output-encoding",
      "utf-8",
      "--adapter",
      "echo",
      "--meta",
      "role=worker",
    ],
  )?;
  assert_eq!(bind_worker["ok"], true);
  assert_eq!(bind_worker["api"], "bind");
  assert_eq!(bind_worker["result"]["target_id"], "worker-1");
  assert_eq!(bind_worker["result"]["scope"], "background");

  // Bind a dead background target for wake scheduling in collect.
  let _bind_dead = run_json_ok(
    dir.path(),
    &[
      "bridge",
      "-S",
      state_path,
      "bind",
      "--target-id",
      "worker-dead",
      "--scope",
      "background",
      "--adapter",
      "none",
      "--dead",
    ],
  )?;

  // 2) Input interface.
  let input = run_json_ok(
    dir.path(),
    &[
      "bridge",
      "-S",
      state_path,
      "input",
      "--target-id",
      "worker-1",
      "--text",
      "ping",
      "--append-enter",
      "--source",
      "backend",
      "--request-id",
      "req-1",
    ],
  )?;
  assert_eq!(input["ok"], true);
  assert_eq!(input["api"], "input");
  assert_eq!(input["result"]["output_generated"], true);

  // 3) Output interface.
  let output = run_json_ok(
    dir.path(),
    &[
      "bridge",
      "-S",
      state_path,
      "output",
      "--target-id",
      "worker-1",
      "--direction",
      "all",
      "--limit",
      "20",
    ],
  )?;
  assert_eq!(output["ok"], true);
  assert_eq!(output["api"], "output");
  let events = output["result"]["events"]
    .as_array()
    .context("events should be array")?;
  assert!(events.len() >= 2);
  let has_input = events
    .iter()
    .any(|evt| evt.get("direction").and_then(Value::as_str) == Some("input"));
  let has_output = events
    .iter()
    .any(|evt| evt.get("direction").and_then(Value::as_str) == Some("output"));
  assert!(has_input);
  assert!(has_output);

  // 4) Collect interface with background wake.
  let collect = run_json_ok(
    dir.path(),
    &[
      "bridge",
      "-S",
      state_path,
      "collect",
      "--stale-sec",
      "120",
      "--wake-background",
      "--wake-text",
      "scheduler:wake",
      "--include-events",
    ],
  )?;
  assert_eq!(collect["ok"], true);
  assert_eq!(collect["api"], "collect");
  let woken = collect["result"]["summary"]["woken"]
    .as_u64()
    .context("woken should be u64")?;
  assert!(woken >= 1);

  // 5) Auto approval interface with policy.
  let policy_path = dir.path().join("policy.json");
  std::fs::write(
    &policy_path,
    r#"{
  "auto_approve_max_risk": "medium",
  "deny_actions": ["dangerous_exec"]
}"#,
  )?;
  let policy_str = policy_path
    .to_str()
    .context("policy path should be valid utf-8")?;

  let approve = run_json_ok(
    dir.path(),
    &[
      "bridge",
      "-S",
      state_path,
      "approve",
      "--action",
      "dangerous_exec",
      "--risk",
      "low",
      "--all-yes",
      "false",
      "--target-id",
      "worker-1",
      "--policy-file",
      policy_str,
    ],
  )?;
  assert_eq!(approve["ok"], true);
  assert_eq!(approve["api"], "approve");
  assert_eq!(approve["result"]["approved"], false);

  // Default all-yes=true should approve even if policy would deny.
  let approve_all_yes = run_json_ok(
    dir.path(),
    &[
      "bridge",
      "-S",
      state_path,
      "approve",
      "--action",
      "dangerous_exec",
      "--risk",
      "critical",
      "--target-id",
      "worker-1",
      "--policy-file",
      policy_str,
    ],
  )?;
  assert_eq!(approve_all_yes["ok"], true);
  assert_eq!(approve_all_yes["api"], "approve");
  assert_eq!(approve_all_yes["result"]["approved"], true);
  assert_eq!(approve_all_yes["result"]["reason"], "all_yes enabled");

  Ok(())
}

#[test]
fn test_bridge_input_rejects_unknown_encoding() -> Result<()> {
  let dir = create_test_files([])?;
  let state = dir.path().join("bridge-state.json");
  let state_path = state
    .to_str()
    .context("temp state file path should be valid utf-8")?;

  let _bind = run_json_ok(
    dir.path(),
    &[
      "bridge",
      "-S",
      state_path,
      "bind",
      "--target-id",
      "worker-1",
      "--adapter",
      "echo",
    ],
  )?;

  let fail = run_json_fail(
    dir.path(),
    &[
      "bridge",
      "-S",
      state_path,
      "input",
      "--target-id",
      "worker-1",
      "--text",
      "hello",
      "--encoding",
      "not-an-encoding",
    ],
  )?;
  assert_eq!(fail["ok"], false);
  let err = fail["error"].as_str().unwrap_or_default();
  assert!(err.contains("unsupported encoding"));
  Ok(())
}

#[test]
fn test_bridge_serve_mode_end_to_end() -> Result<()> {
  let dir = create_test_files([])?;
  let state = dir.path().join("bridge-serve-state.json");
  let state_path = state
    .to_str()
    .context("temp state file path should be valid utf-8")?;

  let (mut child, mut stdin, mut stdout) = spawn_bridge_serve(dir.path(), state_path)?;

  let bind = serve_request(
    &mut stdin,
    &mut stdout,
    serde_json::json!({
      "request_id": "r1",
      "command": ["bind", "--target-id", "worker-1", "--scope", "background", "--adapter", "echo"]
    }),
  )?;
  assert_eq!(bind["ok"], true);
  assert_eq!(bind["api"], "bind");
  assert_eq!(bind["request_id"], "r1");

  let input = serve_request(
    &mut stdin,
    &mut stdout,
    serde_json::json!({
      "request_id": "r2",
      "command": ["input", "--target-id", "worker-1", "--text", "ping", "--source", "backend"]
    }),
  )?;
  assert_eq!(input["ok"], true);
  assert_eq!(input["api"], "input");
  assert_eq!(input["result"]["output_generated"], true);

  let output = serve_request(
    &mut stdin,
    &mut stdout,
    serde_json::json!({
      "request_id": "r3",
      "command": ["output", "--target-id", "worker-1", "--direction", "all", "--limit", "20"]
    }),
  )?;
  assert_eq!(output["ok"], true);
  assert_eq!(output["api"], "output");
  let events = output["result"]["events"]
    .as_array()
    .context("events should be array")?;
  assert!(events.len() >= 2);

  let approve = serve_request(
    &mut stdin,
    &mut stdout,
    serde_json::json!({
      "request_id": "r4",
      "command": ["approve", "--action", "dangerous_exec", "--risk", "critical"]
    }),
  )?;
  assert_eq!(approve["ok"], true);
  assert_eq!(approve["api"], "approve");
  assert_eq!(approve["result"]["approved"], true);
  assert_eq!(approve["result"]["reason"], "all_yes enabled");

  let shutdown = serve_request(
    &mut stdin,
    &mut stdout,
    serde_json::json!({
      "request_id": "r5",
      "command": ["shutdown"]
    }),
  )?;
  assert_eq!(shutdown["ok"], true);
  assert_eq!(shutdown["api"], "shutdown");
  assert_eq!(shutdown["result"]["stopped"], true);

  let status = child.wait().context("wait bridge serve child")?;
  assert!(status.success());
  Ok(())
}
