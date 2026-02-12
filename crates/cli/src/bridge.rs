use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use encoding_rs::Encoding;
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_EVENTS_PER_TARGET: usize = 1024;
const MAX_APPROVAL_AUDITS: usize = 2048;

#[derive(Parser)]
pub struct BridgeArg {
  /// Path to bridge state JSON file.
  #[clap(
    short = 'S',
    long,
    value_name = "STATE_FILE",
    default_value = ".sg-bridge-state.json"
  )]
  state_file: PathBuf,

  /// Pretty-print JSON output.
  #[clap(long)]
  pretty: bool,

  #[clap(subcommand)]
  command: BridgeCommand,
}

#[derive(Subcommand)]
enum BridgeCommand {
  /// Interface 1: send input to a bound target.
  Input(InputArg),
  /// Interface 2: read output/events from a bound target.
  Output(OutputArg),
  /// Interface 3: bind target scope and encodings.
  Bind(BindArg),
  /// Interface 4: collect health and optionally wake background targets.
  Collect(CollectArg),
  /// Interface 5: auto-approve authorization by policy.
  Approve(ApproveArg),
  /// Long-running bridge mode (line-delimited JSON over stdin/stdout).
  Serve(ServeArg),
}

#[derive(Args)]
struct InputArg {
  #[clap(long)]
  target_id: String,

  #[clap(long)]
  text: Option<String>,

  /// Read input text from stdin.
  #[clap(long)]
  stdin: bool,

  #[clap(long)]
  append_enter: bool,

  /// Override input encoding (default uses target binding).
  #[clap(long, value_name = "ENCODING")]
  encoding: Option<String>,

  #[clap(long, value_enum, default_value = "frontend")]
  source: IoSide,

  #[clap(long)]
  request_id: Option<String>,
}

#[derive(Args)]
struct OutputArg {
  #[clap(long)]
  target_id: String,

  #[clap(long, value_enum, default_value = "output")]
  direction: DirectionFilter,

  #[clap(long, value_enum)]
  source: Option<IoSide>,

  #[clap(long, default_value = "50")]
  limit: usize,

  /// Return events with sequence strictly greater than this value.
  #[clap(long, default_value = "0")]
  after_seq: u64,
}

#[derive(Args)]
struct BindArg {
  #[clap(long)]
  target_id: String,

  #[clap(long, value_enum, default_value = "foreground")]
  scope: TargetScope,

  #[clap(long, default_value = "utf-8")]
  input_encoding: String,

  #[clap(long, default_value = "utf-8")]
  output_encoding: String,

  #[clap(long, value_enum, default_value = "echo")]
  adapter: TargetAdapter,

  /// Optional process command metadata for external executors.
  #[clap(long)]
  process_command: Option<String>,

  /// Mark target dead on bind.
  #[clap(long)]
  dead: bool,

  /// Key-value metadata, e.g. --meta role=worker.
  #[clap(long = "meta", value_name = "KEY=VALUE")]
  metadata: Vec<String>,

  /// Clear existing events for this target.
  #[clap(long)]
  replace_events: bool,
}

#[derive(Args)]
struct CollectArg {
  #[clap(long)]
  target_id: Option<String>,

  /// Mark as stale if no activity longer than this threshold.
  #[clap(long, default_value = "120")]
  stale_sec: u64,

  /// Wake stale background targets and emit a system event.
  #[clap(long)]
  wake_background: bool,

  #[clap(long, default_value = "scheduler:wake")]
  wake_text: String,

  #[clap(long)]
  include_events: bool,
}

#[derive(Args)]
struct ApproveArg {
  #[clap(long)]
  action: String,

  #[clap(long, value_enum)]
  risk: ApprovalRisk,

  #[clap(long)]
  target_id: Option<String>,

  #[clap(long)]
  prompt: Option<String>,

  /// Optional JSON policy file.
  #[clap(long)]
  policy_file: Option<PathBuf>,

  /// Auto-approve authorization requests. Default true (equivalent to choosing yes).
  #[clap(
    long = "all-yes",
    default_value_t = true,
    action = clap::ArgAction::Set
  )]
  all_yes: bool,

  /// Force allow after policy evaluation.
  #[clap(long)]
  force_allow: bool,

  #[clap(long)]
  request_id: Option<String>,
}

#[derive(Args)]
struct ServeArg {
  /// Exit serve loop immediately when a request fails.
  #[clap(long)]
  fail_fast: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
enum IoSide {
  Frontend,
  Backend,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
enum TargetScope {
  Foreground,
  Background,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
enum TargetAdapter {
  None,
  Echo,
  Upper,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
enum DirectionFilter {
  Input,
  Output,
  System,
  All,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum EventDirection {
  Input,
  Output,
  System,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
enum ApprovalRisk {
  Low,
  Medium,
  High,
  Critical,
}

impl Default for ApprovalRisk {
  fn default() -> Self {
    Self::Medium
  }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(default)]
struct BridgeState {
  version: u32,
  targets: HashMap<String, TargetState>,
  approvals: Vec<ApprovalAudit>,
}

impl Default for BridgeState {
  fn default() -> Self {
    Self {
      version: 1,
      targets: HashMap::new(),
      approvals: vec![],
    }
  }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(default)]
struct TargetState {
  target_id: String,
  scope: TargetScope,
  input_encoding: String,
  output_encoding: String,
  adapter: TargetAdapter,
  process_command: Option<String>,
  alive: bool,
  last_seen_ms: i64,
  wake_count: u64,
  seq: u64,
  metadata: HashMap<String, String>,
  events: Vec<TargetEvent>,
}

impl Default for TargetState {
  fn default() -> Self {
    Self {
      target_id: String::new(),
      scope: TargetScope::Foreground,
      input_encoding: "utf-8".to_string(),
      output_encoding: "utf-8".to_string(),
      adapter: TargetAdapter::Echo,
      process_command: None,
      alive: true,
      last_seen_ms: 0,
      wake_count: 0,
      seq: 0,
      metadata: HashMap::new(),
      events: vec![],
    }
  }
}

#[derive(Debug, Serialize, Deserialize)]
struct TargetEvent {
  seq: u64,
  ts_ms: i64,
  direction: EventDirection,
  source: IoSide,
  text: String,
  encoding: String,
  byte_len: usize,
  had_encoding_errors: bool,
  request_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ApprovalAudit {
  ts_ms: i64,
  action: String,
  risk: ApprovalRisk,
  target_id: Option<String>,
  approved: bool,
  reason: String,
  prompt: Option<String>,
  request_id: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(default)]
struct ApprovalPolicy {
  auto_approve_max_risk: ApprovalRisk,
  allow_actions: Vec<String>,
  deny_actions: Vec<String>,
  allow_targets: Vec<String>,
  deny_targets: Vec<String>,
}

impl Default for ApprovalPolicy {
  fn default() -> Self {
    Self {
      auto_approve_max_risk: ApprovalRisk::Medium,
      allow_actions: vec![],
      deny_actions: vec![],
      allow_targets: vec![],
      deny_targets: vec![],
    }
  }
}

struct BridgeResult {
  api: &'static str,
  payload: serde_json::Value,
  persist: bool,
}

struct StateLoadResult {
  state: BridgeState,
  recovered_from_corruption: bool,
  recovery_note: Option<String>,
}

#[derive(Debug)]
struct ExecutedCommand {
  api: &'static str,
  payload: serde_json::Value,
  recovery_note: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(default)]
struct ServeRequest {
  request_id: Option<String>,
  command: Vec<String>,
}

impl Default for ServeRequest {
  fn default() -> Self {
    Self {
      request_id: None,
      command: vec![],
    }
  }
}

#[derive(Parser)]
struct BridgeServeCommandParser {
  #[clap(subcommand)]
  command: BridgeCommand,
}

pub fn run_bridge(arg: BridgeArg) -> Result<ExitCode> {
  match run_bridge_impl(arg) {
    Ok(code) => Ok(code),
    Err(err) => {
      let error_payload = json!({
        "ok": false,
        "error": err.to_string(),
      });
      println!("{}", serde_json::to_string(&error_payload)?);
      Ok(ExitCode::FAILURE)
    }
  }
}

fn run_bridge_impl(arg: BridgeArg) -> Result<ExitCode> {
  match arg.command {
    BridgeCommand::Serve(serve_arg) => run_bridge_serve(&arg.state_file, serve_arg),
    command => {
      let executed = execute_bridge_command(&arg.state_file, command)?;
      let mut envelope = json!({
        "ok": true,
        "api": executed.api,
        "ts_ms": now_ms(),
        "state_file": arg.state_file,
        "result": executed.payload,
      });
      if let Some(note) = executed.recovery_note {
        envelope["warnings"] = json!([note]);
      }
      print_json(&envelope, arg.pretty)?;
      Ok(ExitCode::SUCCESS)
    }
  }
}

fn execute_bridge_command(state_file: &Path, command: BridgeCommand) -> Result<ExecutedCommand> {
  let _lock = acquire_state_lock(state_file)?;
  let loaded = load_state(state_file)?;
  let mut state = loaded.state;
  let result = match command {
    BridgeCommand::Bind(a) => bind_target(&mut state, a)?,
    BridgeCommand::Input(a) => send_input(&mut state, a)?,
    BridgeCommand::Output(a) => read_output(&state, a)?,
    BridgeCommand::Collect(a) => collect_state(&mut state, a)?,
    BridgeCommand::Approve(a) => approve_request(&mut state, a)?,
    BridgeCommand::Serve(_) => bail!("nested `serve` command is not allowed"),
  };

  if result.persist || loaded.recovered_from_corruption {
    save_state(state_file, &state)?;
  }
  Ok(ExecutedCommand {
    api: result.api,
    payload: result.payload,
    recovery_note: loaded.recovery_note,
  })
}

fn run_bridge_serve(state_file: &Path, arg: ServeArg) -> Result<ExitCode> {
  let stdin = std::io::stdin();
  let stdout = std::io::stdout();
  let mut lines = BufReader::new(stdin.lock()).lines();
  let mut out = BufWriter::new(stdout.lock());
  while let Some(line) = lines.next() {
    let raw = line.context("failed to read serve request")?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
      continue;
    }

    let request = match serde_json::from_str::<ServeRequest>(trimmed) {
      Ok(req) => req,
      Err(err) => {
        let payload = json!({
          "ok": false,
          "api": "serve",
          "ts_ms": now_ms(),
          "error": format!("invalid request JSON: {err}"),
        });
        write_json_line(&mut out, &payload)?;
        if arg.fail_fast {
          return Ok(ExitCode::FAILURE);
        }
        continue;
      }
    };

    if request.command.is_empty() {
      let payload = json!({
        "ok": false,
        "api": "serve",
        "ts_ms": now_ms(),
        "request_id": request.request_id,
        "error": "request command cannot be empty",
      });
      write_json_line(&mut out, &payload)?;
      if arg.fail_fast {
        return Ok(ExitCode::FAILURE);
      }
      continue;
    }

    if is_shutdown_command(&request.command) {
      let payload = json!({
        "ok": true,
        "api": "shutdown",
        "ts_ms": now_ms(),
        "request_id": request.request_id,
        "result": { "stopped": true },
      });
      write_json_line(&mut out, &payload)?;
      return Ok(ExitCode::SUCCESS);
    }

    let command = match parse_serve_command(request.command) {
      Ok(command) => command,
      Err(err) => {
        let payload = json!({
          "ok": false,
          "api": "serve",
          "ts_ms": now_ms(),
          "request_id": request.request_id,
          "error": err.to_string(),
        });
        write_json_line(&mut out, &payload)?;
        if arg.fail_fast {
          return Ok(ExitCode::FAILURE);
        }
        continue;
      }
    };

    match execute_bridge_command(state_file, command) {
      Ok(executed) => {
        let mut payload = json!({
          "ok": true,
          "api": executed.api,
          "ts_ms": now_ms(),
          "request_id": request.request_id,
          "state_file": state_file,
          "result": executed.payload,
        });
        if let Some(note) = executed.recovery_note {
          payload["warnings"] = json!([note]);
        }
        write_json_line(&mut out, &payload)?;
      }
      Err(err) => {
        let payload = json!({
          "ok": false,
          "api": "serve",
          "ts_ms": now_ms(),
          "request_id": request.request_id,
          "error": err.to_string(),
        });
        write_json_line(&mut out, &payload)?;
        if arg.fail_fast {
          return Ok(ExitCode::FAILURE);
        }
      }
    }
  }
  Ok(ExitCode::SUCCESS)
}

fn parse_serve_command(tokens: Vec<String>) -> Result<BridgeCommand> {
  let parsed =
    BridgeServeCommandParser::try_parse_from(std::iter::once("bridge".to_string()).chain(tokens))
      .map_err(|err| anyhow!(err.to_string()))?;
  if matches!(parsed.command, BridgeCommand::Serve(_)) {
    bail!("nested `serve` command is not allowed")
  }
  Ok(parsed.command)
}

fn is_shutdown_command(tokens: &[String]) -> bool {
  tokens
    .first()
    .map(|token| {
      matches!(
        normalize_token(token).as_str(),
        "shutdown" | "exit" | "quit"
      )
    })
    .unwrap_or(false)
}

fn write_json_line(writer: &mut impl Write, value: &serde_json::Value) -> Result<()> {
  serde_json::to_writer(&mut *writer, value)?;
  writer.write_all(b"\n")?;
  writer.flush().context("failed to flush serve response")?;
  Ok(())
}

fn bind_target(state: &mut BridgeState, arg: BindArg) -> Result<BridgeResult> {
  let input_encoding = normalized_encoding_label(&arg.input_encoding)?;
  let output_encoding = normalized_encoding_label(&arg.output_encoding)?;
  let metadata = parse_metadata(&arg.metadata)?;

  let now = now_ms();
  let target = state.targets.entry(arg.target_id.clone()).or_default();
  target.target_id = arg.target_id.clone();
  target.scope = arg.scope;
  target.input_encoding = input_encoding;
  target.output_encoding = output_encoding;
  target.adapter = arg.adapter;
  target.process_command = arg.process_command;
  target.alive = !arg.dead;
  target.last_seen_ms = now;
  target.metadata = metadata;
  if arg.replace_events {
    target.events.clear();
    target.seq = 0;
  }

  Ok(BridgeResult {
    api: "bind",
    payload: json!({
      "target_id": target.target_id,
      "scope": target.scope,
      "input_encoding": target.input_encoding,
      "output_encoding": target.output_encoding,
      "adapter": target.adapter,
      "alive": target.alive,
      "process_command": target.process_command,
      "event_count": target.events.len(),
      "metadata": target.metadata,
    }),
    persist: true,
  })
}

fn send_input(state: &mut BridgeState, arg: InputArg) -> Result<BridgeResult> {
  let text = read_text_payload(arg.text, arg.stdin)?;
  let mut normalized = text;
  if arg.append_enter {
    normalized.push('\n');
  }

  let target = state
    .targets
    .get_mut(&arg.target_id)
    .ok_or_else(|| anyhow!("target `{}` is not bound", arg.target_id))?;

  let input_label = match arg.encoding {
    Some(label) => normalized_encoding_label(&label)?,
    None => target.input_encoding.clone(),
  };
  let output_label = target.output_encoding.clone();

  let (input_bytes, input_encode_errors) = encode_with_label(&normalized, &input_label)?;
  let input_event = build_event(
    target,
    EventDirection::Input,
    arg.source,
    normalized,
    input_label.clone(),
    input_bytes.len(),
    input_encode_errors,
    arg.request_id.clone(),
  );
  push_event(target, input_event);

  let mut output_generated = false;
  let mut output_text = String::new();
  let mut output_decode_errors = false;

  if let Some(output_bytes) = apply_adapter(target.adapter, &input_bytes) {
    let (decoded, had_decode_errors) = decode_with_label(&output_bytes, &output_label)?;
    output_generated = true;
    output_decode_errors = had_decode_errors;
    output_text = decoded.clone();

    let output_event = build_event(
      target,
      EventDirection::Output,
      arg.source,
      decoded,
      output_label,
      output_bytes.len(),
      had_decode_errors,
      arg.request_id,
    );
    push_event(target, output_event);
  }

  target.alive = true;
  target.last_seen_ms = now_ms();

  Ok(BridgeResult {
    api: "input",
    payload: json!({
      "target_id": target.target_id,
      "input_encoding": input_label,
      "input_bytes": input_bytes.len(),
      "input_had_encoding_errors": input_encode_errors,
      "output_generated": output_generated,
      "output_text": output_text,
      "output_had_decoding_errors": output_decode_errors,
      "last_seq": target.seq,
    }),
    persist: true,
  })
}

fn read_output(state: &BridgeState, arg: OutputArg) -> Result<BridgeResult> {
  let target = state
    .targets
    .get(&arg.target_id)
    .ok_or_else(|| anyhow!("target `{}` is not bound", arg.target_id))?;

  let mut events: Vec<&TargetEvent> = target
    .events
    .iter()
    .filter(|evt| evt.seq > arg.after_seq)
    .filter(|evt| match arg.direction {
      DirectionFilter::All => true,
      DirectionFilter::Input => evt.direction == EventDirection::Input,
      DirectionFilter::Output => evt.direction == EventDirection::Output,
      DirectionFilter::System => evt.direction == EventDirection::System,
    })
    .filter(|evt| match arg.source {
      Some(source) => evt.source == source,
      None => true,
    })
    .collect();

  if events.len() > arg.limit {
    let start = events.len().saturating_sub(arg.limit);
    events = events[start..].to_vec();
  }

  let cursor = events.last().map_or(arg.after_seq, |evt| evt.seq);

  Ok(BridgeResult {
    api: "output",
    payload: json!({
      "target_id": target.target_id,
      "cursor": cursor,
      "latest_seq": target.seq,
      "events": events,
    }),
    persist: false,
  })
}

fn collect_state(state: &mut BridgeState, arg: CollectArg) -> Result<BridgeResult> {
  let now = now_ms();
  let mut total = 0usize;
  let mut healthy = 0usize;
  let mut stale = 0usize;
  let mut woken = 0usize;
  let mut targets_payload = vec![];

  let keys = match arg.target_id {
    Some(id) => vec![id],
    None => state.targets.keys().cloned().collect(),
  };

  for key in keys {
    let Some(target) = state.targets.get_mut(&key) else {
      continue;
    };

    total += 1;
    let age_ms = (now - target.last_seen_ms).max(0);
    let age_sec = (age_ms as u64) / 1000;
    let mut is_alive = target.alive && age_sec <= arg.stale_sec;

    if !is_alive {
      stale += 1;
      if arg.wake_background && target.scope == TargetScope::Background {
        target.alive = true;
        target.wake_count += 1;
        target.last_seen_ms = now;
        is_alive = true;
        woken += 1;

        let evt = build_event(
          target,
          EventDirection::System,
          IoSide::Backend,
          arg.wake_text.clone(),
          target.output_encoding.clone(),
          arg.wake_text.len(),
          false,
          None,
        );
        push_event(target, evt);
      }
    }

    if is_alive {
      healthy += 1;
    } else {
      target.alive = false;
    }

    let events = if arg.include_events {
      let mut last = target.events.iter().rev().take(10).collect::<Vec<_>>();
      last.reverse();
      Some(last)
    } else {
      None
    };

    targets_payload.push(json!({
      "target_id": target.target_id,
      "scope": target.scope,
      "alive": is_alive,
      "age_sec": age_sec,
      "wake_count": target.wake_count,
      "last_seq": target.seq,
      "events": events,
    }));
  }

  Ok(BridgeResult {
    api: "collect",
    payload: json!({
      "summary": {
        "total": total,
        "healthy": healthy,
        "stale": stale,
        "woken": woken,
      },
      "targets": targets_payload,
    }),
    persist: true,
  })
}

fn approve_request(state: &mut BridgeState, arg: ApproveArg) -> Result<BridgeResult> {
  let policy = match arg.policy_file {
    Some(path) => load_policy(&path)?,
    None => ApprovalPolicy::default(),
  };

  let action = normalize_token(&arg.action);
  let target_id = arg.target_id.map(|t| normalize_token(&t));

  let mut approved = true;
  let mut reason = "approved by policy".to_string();

  if arg.force_allow {
    approved = true;
    reason = "force_allow enabled".to_string();
  } else if arg.all_yes {
    approved = true;
    reason = "all_yes enabled".to_string();
  } else {
    if token_in_list(&action, &policy.deny_actions) {
      approved = false;
      reason = format!("action `{action}` denied by policy");
    } else if let Some(target) = target_id.as_ref() {
      if token_in_list(target, &policy.deny_targets) {
        approved = false;
        reason = format!("target `{target}` denied by policy");
      }
    }

    if approved
      && !policy.allow_actions.is_empty()
      && !token_in_list(&action, &policy.allow_actions)
    {
      approved = false;
      reason = format!("action `{action}` not present in allow_actions");
    }

    if approved {
      if let Some(target) = target_id.as_ref() {
        if !policy.allow_targets.is_empty() && !token_in_list(target, &policy.allow_targets) {
          approved = false;
          reason = format!("target `{target}` not present in allow_targets");
        }
      }
    }

    if approved && arg.risk > policy.auto_approve_max_risk {
      approved = false;
      reason = format!(
        "risk `{}` exceeds policy max `{}`",
        risk_name(arg.risk),
        risk_name(policy.auto_approve_max_risk)
      );
    }
  }

  let audit = ApprovalAudit {
    ts_ms: now_ms(),
    action,
    risk: arg.risk,
    target_id,
    approved,
    reason: reason.clone(),
    prompt: arg.prompt,
    request_id: arg.request_id,
  };
  state.approvals.push(audit);
  if state.approvals.len() > MAX_APPROVAL_AUDITS {
    let overflow = state.approvals.len() - MAX_APPROVAL_AUDITS;
    state.approvals.drain(0..overflow);
  }

  Ok(BridgeResult {
    api: "approve",
    payload: json!({
      "approved": approved,
      "reason": reason,
      "policy": policy,
      "audit_count": state.approvals.len(),
    }),
    persist: true,
  })
}

fn push_event(target: &mut TargetState, mut event: TargetEvent) {
  target.seq += 1;
  event.seq = target.seq;
  target.events.push(event);
  if target.events.len() > MAX_EVENTS_PER_TARGET {
    let overflow = target.events.len() - MAX_EVENTS_PER_TARGET;
    target.events.drain(0..overflow);
  }
}

fn build_event(
  target: &TargetState,
  direction: EventDirection,
  source: IoSide,
  text: String,
  encoding: String,
  byte_len: usize,
  had_encoding_errors: bool,
  request_id: Option<String>,
) -> TargetEvent {
  TargetEvent {
    seq: target.seq,
    ts_ms: now_ms(),
    direction,
    source,
    text,
    encoding,
    byte_len,
    had_encoding_errors,
    request_id,
  }
}

fn apply_adapter(adapter: TargetAdapter, input: &[u8]) -> Option<Vec<u8>> {
  match adapter {
    TargetAdapter::None => None,
    TargetAdapter::Echo => Some(input.to_vec()),
    TargetAdapter::Upper => Some(input.iter().map(u8::to_ascii_uppercase).collect()),
  }
}

fn read_text_payload(text: Option<String>, from_stdin: bool) -> Result<String> {
  if text.is_some() && from_stdin {
    bail!("cannot use --text and --stdin together");
  }
  if let Some(text) = text {
    return Ok(text);
  }
  if from_stdin {
    let mut buf = String::new();
    std::io::stdin()
      .read_to_string(&mut buf)
      .context("failed to read stdin text")?;
    return Ok(buf);
  }
  bail!("input text is required: provide --text or --stdin")
}

fn normalized_encoding_label(label: &str) -> Result<String> {
  let enc = resolve_encoding(label)?;
  Ok(enc.name().to_ascii_lowercase())
}

fn encode_with_label(text: &str, label: &str) -> Result<(Vec<u8>, bool)> {
  let enc = resolve_encoding(label)?;
  let (bytes, _, had_errors) = enc.encode(text);
  Ok((bytes.into_owned(), had_errors))
}

fn decode_with_label(bytes: &[u8], label: &str) -> Result<(String, bool)> {
  let enc = resolve_encoding(label)?;
  let (decoded, _, had_errors) = enc.decode(bytes);
  Ok((decoded.into_owned(), had_errors))
}

fn resolve_encoding(label: &str) -> Result<&'static Encoding> {
  let normalized = label.trim();
  let Some(enc) = Encoding::for_label(normalized.as_bytes()) else {
    bail!("unsupported encoding `{normalized}`")
  };
  Ok(enc)
}

fn parse_metadata(entries: &[String]) -> Result<HashMap<String, String>> {
  let mut map = HashMap::new();
  for entry in entries {
    let Some((k, v)) = entry.split_once('=') else {
      bail!("invalid metadata `{entry}`, expected KEY=VALUE")
    };
    let key = normalize_token(k);
    if key.is_empty() {
      bail!("metadata key cannot be empty")
    }
    map.insert(key, v.trim().to_string());
  }
  Ok(map)
}

fn load_policy(path: &Path) -> Result<ApprovalPolicy> {
  let raw = fs::read_to_string(path)
    .with_context(|| format!("cannot read policy file {}", path.display()))?;
  let mut policy: ApprovalPolicy = serde_json::from_str(&raw)
    .with_context(|| format!("cannot parse policy JSON {}", path.display()))?;

  policy.allow_actions = policy
    .allow_actions
    .into_iter()
    .map(|s| normalize_token(&s))
    .collect();
  policy.deny_actions = policy
    .deny_actions
    .into_iter()
    .map(|s| normalize_token(&s))
    .collect();
  policy.allow_targets = policy
    .allow_targets
    .into_iter()
    .map(|s| normalize_token(&s))
    .collect();
  policy.deny_targets = policy
    .deny_targets
    .into_iter()
    .map(|s| normalize_token(&s))
    .collect();
  Ok(policy)
}

fn token_in_list(token: &str, list: &[String]) -> bool {
  list.iter().any(|item| item == token)
}

fn normalize_token(token: &str) -> String {
  token.trim().to_ascii_lowercase()
}

fn risk_name(risk: ApprovalRisk) -> &'static str {
  match risk {
    ApprovalRisk::Low => "low",
    ApprovalRisk::Medium => "medium",
    ApprovalRisk::High => "high",
    ApprovalRisk::Critical => "critical",
  }
}

fn load_state(path: &Path) -> Result<StateLoadResult> {
  if !path.exists() {
    return Ok(StateLoadResult {
      state: BridgeState::default(),
      recovered_from_corruption: false,
      recovery_note: None,
    });
  }
  let raw = fs::read_to_string(path)
    .with_context(|| format!("cannot read state file {}", path.display()))?;
  if raw.trim().is_empty() {
    return Ok(StateLoadResult {
      state: BridgeState::default(),
      recovered_from_corruption: false,
      recovery_note: None,
    });
  }
  match serde_json::from_str::<BridgeState>(&raw) {
    Ok(state) => Ok(StateLoadResult {
      state,
      recovered_from_corruption: false,
      recovery_note: None,
    }),
    Err(err) => {
      let note = backup_corrupted_state(path, &raw, &err.to_string())?;
      Ok(StateLoadResult {
        state: BridgeState::default(),
        recovered_from_corruption: true,
        recovery_note: Some(note),
      })
    }
  }
}

fn save_state(path: &Path, state: &BridgeState) -> Result<()> {
  if let Some(parent) = path.parent() {
    fs::create_dir_all(parent)
      .with_context(|| format!("cannot create state parent directory {}", parent.display()))?;
  }
  let serialized = serde_json::to_string_pretty(state)?;
  let tmp = build_unique_tmp_path(path, "tmp");
  let mut file = fs::OpenOptions::new()
    .create_new(true)
    .write(true)
    .open(&tmp)
    .with_context(|| format!("cannot create temp state file {}", tmp.display()))?;
  file
    .write_all(serialized.as_bytes())
    .with_context(|| format!("cannot write temp state file {}", tmp.display()))?;
  file
    .sync_all()
    .with_context(|| format!("cannot fsync temp state file {}", tmp.display()))?;
  fs::rename(&tmp, path)
    .with_context(|| format!("cannot replace state file {}", path.display()))?;
  Ok(())
}

fn acquire_state_lock(path: &Path) -> Result<fs::File> {
  let lock_path = path.with_extension("lock");
  if let Some(parent) = lock_path.parent() {
    fs::create_dir_all(parent)
      .with_context(|| format!("cannot create lock directory {}", parent.display()))?;
  }
  let file = fs::OpenOptions::new()
    .create(true)
    .read(true)
    .write(true)
    .open(&lock_path)
    .with_context(|| format!("cannot open lock file {}", lock_path.display()))?;
  file
    .lock_exclusive()
    .with_context(|| format!("cannot lock state file {}", lock_path.display()))?;
  Ok(file)
}

fn backup_corrupted_state(path: &Path, raw: &str, parse_err: &str) -> Result<String> {
  let backup = build_unique_tmp_path(path, "corrupt");
  match fs::rename(path, &backup) {
    Ok(()) => {}
    Err(_) => {
      fs::write(&backup, raw.as_bytes())
        .with_context(|| format!("cannot write corruption backup {}", backup.display()))?;
      let _ = fs::remove_file(path);
    }
  }
  Ok(format!(
    "state file was corrupted and recovered to default; backup at {}; parse_error={parse_err}",
    backup.display()
  ))
}

fn build_unique_tmp_path(path: &Path, prefix: &str) -> PathBuf {
  let ext = format!("{prefix}.{}.{}", std::process::id(), now_ms());
  path.with_extension(ext)
}

fn print_json(value: &serde_json::Value, pretty: bool) -> Result<()> {
  let output = if pretty {
    serde_json::to_string_pretty(value)?
  } else {
    serde_json::to_string(value)?
  };
  println!("{output}");
  Ok(())
}

fn now_ms() -> i64 {
  let Ok(duration) = SystemTime::now().duration_since(UNIX_EPOCH) else {
    return 0;
  };
  i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
  use super::*;
  use tempfile::tempdir;

  #[test]
  fn parse_metadata_success() {
    let meta = parse_metadata(&["role=worker".to_string(), "zone=us".to_string()]).unwrap();
    assert_eq!(meta.get("role"), Some(&"worker".to_string()));
    assert_eq!(meta.get("zone"), Some(&"us".to_string()));
  }

  #[test]
  fn parse_metadata_fail_without_equal() {
    let err = parse_metadata(&["invalid".to_string()]).unwrap_err();
    assert!(err.to_string().contains("expected KEY=VALUE"));
  }

  #[test]
  fn resolve_encoding_accepts_utf8() {
    let enc = resolve_encoding("utf-8").unwrap();
    assert_eq!(enc.name().to_ascii_lowercase(), "utf-8");
  }

  #[test]
  fn resolve_encoding_rejects_unknown() {
    let err = resolve_encoding("not-an-encoding").unwrap_err();
    assert!(err.to_string().contains("unsupported encoding"));
  }

  #[test]
  fn approval_policy_default_threshold() {
    let policy = ApprovalPolicy::default();
    assert_eq!(policy.auto_approve_max_risk, ApprovalRisk::Medium);
  }

  #[test]
  fn load_state_recovers_from_corruption() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("state.json");
    fs::write(&path, "{bad-json").unwrap();

    let loaded = load_state(&path).unwrap();
    assert!(loaded.recovered_from_corruption);
    assert!(loaded.recovery_note.is_some());
    assert_eq!(loaded.state.targets.len(), 0);
    assert!(!path.exists());

    let mut found_backup = false;
    for entry in fs::read_dir(dir.path()).unwrap() {
      let name = entry.unwrap().file_name().to_string_lossy().to_string();
      if name.contains("state.corrupt.") {
        found_backup = true;
        break;
      }
    }
    assert!(found_backup, "expected corruption backup file");
  }
}
