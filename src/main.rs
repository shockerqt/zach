use std::env;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use zach::ledger;
use zach::v2::intake::{
    draft_context_pack_yaml, ingest_export_json, sync_from_ws_task, validate_context_pack_yaml,
};
use zach::v2::pipeline::plan_task_execution;
use zach::v2::socket::{ClientCommand, DaemonServer, write_ndjson};
use zach::v2::store::{DecisionResolution, V2Store};
use zach::v2::web_gateway::{GatewayConfig, GatewayHandle, WebGateway};
use zach::v2::{
    DEFAULT_WEB_PORT, default_db_path, default_socket_path, default_state_dir, default_ws_task_bin,
};
use zach::{AuditRequest, GithubConfig, audit_task_integration};

const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8090";

#[derive(Debug, PartialEq, Eq)]
struct BootstrapConfig {
    bind_addr: String,
}

impl BootstrapConfig {
    fn from_env() -> Self {
        Self {
            bind_addr: env::var("ZACH_BIND_ADDR").unwrap_or_else(|_| DEFAULT_BIND_ADDR.to_owned()),
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let command = args.get(1).map(String::as_str).unwrap_or("--health");
    let config = BootstrapConfig::from_env();

    match command {
        "--health" => println!("zach: healthy"),
        "--config" => println!("bind_addr={}", config.bind_addr),
        operation if ledger::PUBLIC_WEBHOOK_OPERATIONS.contains(&operation) => {
            run_ledger_validator(&config)
        }
        "governance.audit-task-integration" => run_audit(&args[2..]),
        "doctor" => run_doctor(&args[2..]),
        "__sandbox-bridge" => match zach::v2::isolation::sandbox_bridge(&args[2..]) {
            Ok(code) => std::process::exit(code),
            Err(error) => {
                eprintln!("sandbox bridge: {error}");
                std::process::exit(1);
            }
        },
        "status" => run_v2_status(&args[2..], false),
        "ps" => run_v2_status(&args[2..], true),
        "queue" => run_v2_queue(&args[2..]),
        "decisions" => run_v2_decisions(&args[2..]),
        "decide" => run_v2_decide(&args[2..]),
        "sync" => run_v2_sync(&args[2..]),
        "config" => run_v2_config(&args[2..]),
        "cooldown" => run_v2_cooldown(&args[2..]),
        "run" => run_v2_run(&args[2..]),
        "stage" => run_v2_stage(&args[2..]),
        "announce" => run_v2_announce(&args[2..]),
        "sessions" => run_v2_sessions(&args[2..]),
        "explain" => run_v2_explain(&args[2..]),
        "daemon" | "zachd" => run_v2_daemon(&args[2..]),
        "attach" => run_v2_attach(&args[2..]),
        "events" => run_v2_events(&args[2..]),
        "web" => run_v2_web(&args[2..]),
        "audit" => run_v2_audit(&args[2..]),
        "pack-draft" => run_v2_pack_draft(&args[2..]),
        "--help" | "-h" => print_usage(),
        unknown => {
            eprintln!("unknown option: {unknown}");
            print_usage();
            std::process::exit(2);
        }
    }
}

fn run_doctor(args: &[String]) {
    let worktree = flag_value(args, "--worktree").map(PathBuf::from);
    let report = zach::v2::isolation::doctor(worktree.as_deref());
    if has_flag(args, "--json") {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_default()
        );
    } else {
        for probe in &report.probes {
            println!(
                "{} {}: {}",
                if probe.ok { "PASS" } else { "FAIL" },
                probe.name,
                probe.detail
            );
        }
    }
    if !report.ok {
        std::process::exit(1);
    }
}

fn run_v2_pack_draft(args: &[String]) {
    if has_flag(args, "--help") || has_flag(args, "-h") {
        print_usage();
        return;
    }
    let raw_opt = flag_value(args, "--validate")
        .map(|f| fs::read_to_string(&f))
        .or_else(|| has_flag(args, "--stdin").then(|| std::io::read_to_string(std::io::stdin())));
    if let Some(res) = raw_opt {
        let raw = res.unwrap_or_else(|e| {
            eprintln!("pack-draft: {e}");
            std::process::exit(1);
        });
        if let Err(errs) = validate_context_pack_yaml(&raw) {
            for e in errs {
                eprintln!("invalid context pack: {e}");
            }
            std::process::exit(1);
        }
        println!("context pack valid");
        return;
    }
    let repo = flag_value(args, "--repo")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let (mut paths, mut i) = (Vec::new(), 0);
    while i < args.len() {
        if args[i] == "--repo" {
            i += 2;
            continue;
        }
        if !args[i].starts_with('-') {
            paths.push(args[i].clone());
        }
        i += 1;
    }
    if paths.is_empty() {
        usage_error("pack-draft requires candidate file paths, --validate <FILE>, or --stdin");
    }
    print!("{}", draft_context_pack_yaml(&repo, &paths));
}

fn open_store(args: &[String]) -> V2Store {
    let db_path = flag_value(args, "--db")
        .map(PathBuf::from)
        .unwrap_or_else(default_db_path);
    V2Store::open(&db_path).unwrap_or_else(|error| {
        eprintln!("failed to open v2 store at {}: {error}", db_path.display());
        std::process::exit(1);
    })
}

fn format_summary_line(summary: &zach::v2::store::DaemonStatusSummary) -> String {
    format!(
        "Zach v{} · max_parallel={} · tasks={} · ready_eligible={} · in_progress={} · open_decisions={} · locks={} · merge_queue={} · max_seq={}",
        summary.schema_version,
        summary.max_parallel_tasks,
        summary.total_tasks,
        summary.ready_eligible_count,
        summary.in_progress_count,
        summary.open_decisions_count,
        summary.active_locks_count,
        summary.merge_queue_count,
        summary.max_seq_id
    )
}

fn format_detailed_status(report: &zach::v2::store::DetailedStatusReport) -> String {
    let mut lines = vec![format_summary_line(&report.summary)];

    if report.active_tasks.is_empty() {
        lines.push("Active: none".to_owned());
    } else {
        lines.push(format!("Active ({}):", report.active_tasks.len()));
        for a in &report.active_tasks {
            lines.push(format!(
                "  {:<10} [{:<2}] repo={:<16} group={:<6} Effective: {} · GitHub: {} · Decision: {} · exec={:<8} stage={:<11} phase={:<14} slot={} res={} · {}",
                a.task_id,
                a.weight,
                a.repository,
                a.task_group,
                a.status,
                a.board_status.as_deref().unwrap_or("unknown"),
                a.open_decision_id.as_deref().unwrap_or("-"),
                a.executor.as_deref().unwrap_or("-"),
                a.current_stage.as_deref().unwrap_or("-"),
                a.attempt_phase.as_deref().unwrap_or("-"),
                a.occupies_slot,
                a.reservation,
                a.title
            ));
        }
    }

    if report.waiting_tasks.is_empty() {
        lines.push("Waiting: none".to_owned());
    } else {
        lines.push(format!("Waiting ({}):", report.waiting_tasks.len()));
        for w in &report.waiting_tasks {
            lines.push(format!(
                "  {:<10} [{:<2}] repo={:<16} group={:<6} Effective: {} · GitHub: {} · Decision: {} · wait={} · {}",
                w.task_id, w.weight, w.repository, w.task_group, w.status,
                w.board_status.as_deref().unwrap_or("unknown"),
                w.open_decision_id.as_deref().unwrap_or("-"), w.wait_reason, w.title
            ));
        }
    }

    if !report.path_locks.is_empty() {
        lines.push(format!("Path locks ({}):", report.path_locks.len()));
        for lock in &report.path_locks {
            lines.push(format!(
                "  {:<16} {:<10} path={}",
                lock.repo, lock.task_id, lock.path
            ));
        }
    }

    if !report.merge_queue.is_empty() {
        lines.push(format!("Merge queue ({}):", report.merge_queue.len()));
        for m in &report.merge_queue {
            lines.push(format!(
                "  {:<16} {:<10} PR #{:<5} state={}",
                m.repo, m.task_id, m.pr_number, m.state
            ));
        }
    }

    if !report.open_decisions.is_empty() {
        lines.push(format!("Open decisions ({}):", report.open_decisions.len()));
        for d in &report.open_decisions {
            lines.push(format!(
                "  {:<12} task={:<10} kind={:<16} · {}",
                d.decision_id, d.task_id, d.kind, d.question
            ));
        }
    }

    lines.join("\n")
}

fn run_v2_status(args: &[String], force_detail: bool) {
    let mut store = open_store(args);
    if has_flag(args, "--sync") {
        let ws_task = default_ws_task_bin();
        if let Err(error) = sync_from_ws_task(&mut store, &ws_task) {
            eprintln!("warning: ws-task sync failed: {error}");
        }
    }
    let detail = force_detail || has_flag(args, "--detail");
    let group = flag_value(args, "--group");
    if detail {
        let report = store
            .detailed_status(group.as_deref())
            .unwrap_or_else(|error| {
                eprintln!("status query failed: {error}");
                std::process::exit(1);
            });
        if has_flag(args, "--json") {
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_owned())
            );
        } else {
            println!("{}", format_detailed_status(&report));
        }
        return;
    }
    let summary = store.status_summary().unwrap_or_else(|error| {
        eprintln!("status query failed: {error}");
        std::process::exit(1);
    });
    if has_flag(args, "--json") {
        println!(
            "{}",
            serde_json::to_string_pretty(&summary).unwrap_or_else(|_| "{}".to_owned())
        );
    } else {
        println!("{}", format_summary_line(&summary));
    }
}

fn run_v2_queue(args: &[String]) {
    let mut store = open_store(args);
    if has_flag(args, "--sync") {
        let ws_task = default_ws_task_bin();
        if let Err(error) = sync_from_ws_task(&mut store, &ws_task) {
            eprintln!("warning: ws-task sync failed: {error}");
        }
    }
    if has_flag(args, "--merge-queue") {
        let entries = store.list_merge_queue(None).unwrap_or_else(|error| {
            eprintln!("merge queue query failed: {error}");
            std::process::exit(1);
        });
        if has_flag(args, "--json") {
            println!(
                "{}",
                serde_json::to_string_pretty(&entries).unwrap_or_else(|_| "[]".to_owned())
            );
        } else if entries.is_empty() {
            println!("Merge queue is empty.");
        } else {
            for entry in &entries {
                let sha_short = if entry.reviewed_sha.len() > 8 {
                    &entry.reviewed_sha[..8]
                } else {
                    &entry.reviewed_sha
                };
                println!(
                    "{:<16} {:<10} PR #{:<5} sha={:<8} state={}",
                    entry.repo, entry.task_id, entry.pr_number, sha_short, entry.state
                );
            }
        }
        return;
    }
    let group = flag_value(args, "--group");
    let queue = store
        .list_ready_queue(group.as_deref())
        .unwrap_or_else(|error| {
            eprintln!("queue query failed: {error}");
            std::process::exit(1);
        });
    if has_flag(args, "--json") {
        println!(
            "{}",
            serde_json::to_string_pretty(&queue).unwrap_or_else(|_| "[]".to_owned())
        );
    } else if queue.is_empty() {
        println!("Ready queue is empty.");
    } else {
        for task in &queue {
            println!(
                "{:<10} [{:<2}] repo={:<16} group={:<6} stages={} · {}",
                task.task_id,
                task.weight,
                task.repository,
                task.task_group,
                task.required_stages.join("->"),
                task.title
            );
        }
    }
}

fn run_v2_decisions(args: &[String]) {
    let store = open_store(args);
    let open_only = !has_flag(args, "--all");
    let group = flag_value(args, "--group");
    let decisions = store
        .list_decisions(open_only, group.as_deref())
        .unwrap_or_else(|error| {
            eprintln!("decisions query failed: {error}");
            std::process::exit(1);
        });
    if has_flag(args, "--json") {
        println!(
            "{}",
            serde_json::to_string_pretty(&decisions).unwrap_or_else(|_| "[]".to_owned())
        );
    } else if decisions.is_empty() {
        println!("No matching decisions.");
    } else {
        for dec in &decisions {
            println!(
                "{} [{}] task={} kind={} question={:?} options={:?}",
                dec.decision_id, dec.status, dec.task_id, dec.kind, dec.question, dec.options
            );
        }
    }
}

fn run_v2_decide(args: &[String]) {
    let decision_id = args
        .first()
        .filter(|v| !v.starts_with("--"))
        .cloned()
        .or_else(|| flag_value(args, "--id"))
        .unwrap_or_else(|| usage_error("missing <DECISION_ID>"));
    let choice =
        flag_value(args, "--choice").unwrap_or_else(|| usage_error("missing --choice <CHOICE>"));
    let by = flag_value(args, "--by")
        .or_else(|| env::var("USER").ok())
        .unwrap_or_else(|| "operator".to_owned());
    let note = flag_value(args, "--note");

    let mut store = open_store(args);
    match store.resolve_decision(&decision_id, &choice, &by, note.as_deref()) {
        Ok(DecisionResolution::Resolved(rec)) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "outcome": "RESOLVED",
                    "decision": rec,
                }))
                .unwrap_or_default()
            );
        }
        Ok(DecisionResolution::AlreadyResolved(rec)) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "outcome": "ALREADY_RESOLVED",
                    "decision": rec,
                }))
                .unwrap_or_default()
            );
        }
        Ok(DecisionResolution::NotFound) => {
            eprintln!("decision not found: {decision_id}");
            std::process::exit(1);
        }
        Err(error) => {
            eprintln!("decide failed: {error}");
            std::process::exit(1);
        }
    }
}

const OFFLINE_EXPORT_MAX_AGE_SECS: u64 = 300;

fn offline_sync_options(args: &[String]) -> Result<(PathBuf, PathBuf), String> {
    let mut export = None;
    let mut db = None;
    let mut opt_in = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--reconcile-finished-legacy" if !opt_in => opt_in = true,
            "--export-file" | "--db" => {
                let target = if args[i] == "--db" {
                    &mut db
                } else {
                    &mut export
                };
                if target.is_some() {
                    return Err("duplicate offline sync option".into());
                }
                i += 1;
                let value = args
                    .get(i)
                    .filter(|v| !v.starts_with("--"))
                    .ok_or("offline sync option requires a value")?;
                *target = Some(PathBuf::from(value));
            }
            _ => {
                return Err(
                    "offline sync accepts only --reconcile-finished-legacy, --export-file and --db"
                        .into(),
                );
            }
        }
        i += 1;
    }
    if !opt_in {
        return Err("offline reconciliation requires explicit opt-in".into());
    }
    Ok((
        export.ok_or("offline reconciliation requires a fresh local --export-file")?,
        db.unwrap_or_else(default_db_path),
    ))
}

fn read_private_export(path: &std::path::Path) -> Result<(String, std::time::SystemTime), String> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    zach::v2::isolation::reject_symlink_components(path)?;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| e.to_string())?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o077 != 0
        || meta.nlink() != 1
        || meta.len() > 16 * 1024 * 1024
    {
        return Err(
            "export must be a private owned regular file without links (at most 16 MiB)".into(),
        );
    }
    let age = std::time::SystemTime::now()
        .duration_since(meta.modified().map_err(|e| e.to_string())?)
        .map_err(|_| "export timestamp is in the future")?;
    if age > std::time::Duration::from_secs(OFFLINE_EXPORT_MAX_AGE_SECS) {
        return Err("export is older than five minutes".into());
    }
    let mut payload = String::new();
    (&file)
        .take(16 * 1024 * 1024 + 1)
        .read_to_string(&mut payload)
        .map_err(|e| e.to_string())?;
    if payload.len() > 16 * 1024 * 1024 {
        return Err("export grew beyond size limit".into());
    }
    let modified = meta.modified().map_err(|e| e.to_string())?;
    let after = file.metadata().map_err(|e| e.to_string())?;
    if after.modified().map_err(|e| e.to_string())? != modified
        || after.len() != meta.len()
        || payload.len() as u64 != meta.len()
    {
        return Err("export changed while being read".into());
    }
    // Hold the opened content, never reopen a validated pathname for intake.
    zach::v2::intake::decode_export_records(&payload).map_err(|e| e.to_string())?;
    Ok((payload, modified))
}

fn reject_zach_processes(proc_dir: &std::path::Path, own_pid: u32) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    for entry in fs::read_dir(proc_dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if pid == own_pid {
            continue;
        }
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(format!("process identity inspection failed: {e}")),
        };
        if meta.uid() != unsafe { libc::geteuid() } {
            continue;
        }
        let read_identity = |name| match fs::read_to_string(entry.path().join(name)) {
            Ok(s) => Ok(Some(s)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if entry.path().exists() {
                    Err("incomplete process identity inspection".into())
                } else {
                    Ok(None)
                }
            }
            Err(e) => Err(format!("process inspection failed: {e}")),
        };
        let Some(comm) = read_identity("comm")? else {
            continue;
        };
        let Some(cgroup) = read_identity("cgroup")? else {
            continue;
        };
        if comm.trim().is_empty() || cgroup.trim().is_empty() {
            return Err("empty process identity".into());
        }
        if comm.trim().starts_with("zach")
            || cgroup.contains("zach-workers.slice/")
            || cgroup.contains("/zach-stage-")
            || cgroup.contains("/zach-w-")
        {
            return Err("another Zach or worker process exists".into());
        }
    }
    Ok(())
}

fn offline_absence_check(
    controller: &dyn zach::v2::runner::UnitController,
    units: &[String],
    sockets: &[PathBuf],
) -> Result<(), String> {
    use zach::v2::runner::UnitState;
    for socket in sockets {
        match fs::symlink_metadata(socket) {
            Ok(_) => return Err("Zach socket path still exists".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(format!("socket inspection failed: {e}")),
        }
    }
    if !controller.list_units()?.is_empty() {
        return Err("worker units still exist".into());
    }
    for unit in units {
        if controller.inspect(unit)?.state()? != UnitState::Missing {
            return Err("a persisted worker unit still exists".into());
        }
    }
    Ok(())
}

fn reconcile_finished_legacy(args: &[String]) -> Result<zach::v2::intake::IntakeSummary, String> {
    reconcile_finished_legacy_in(
        args,
        &default_state_dir(),
        default_socket_path(),
        check_offline_host,
        |_| Ok(()),
    )
}

fn check_offline_host(units: &[String], sockets: &[PathBuf]) -> Result<(), String> {
    use zach::v2::runner::SystemUnitController;
    // Check old and current worker naming, in addition to exact persisted identities.
    let broad_units = std::process::Command::new("systemctl")
        .args([
            "--user",
            "list-units",
            "--all",
            "zach-*",
            "--no-legend",
            "--plain",
            "--no-pager",
        ])
        .output()
        .map_err(|e| e.to_string())?;
    if !broad_units.status.success() {
        return Err("cannot enumerate all Zach units".into());
    }
    for line in String::from_utf8(broad_units.stdout)
        .map_err(|e| e.to_string())?
        .lines()
    {
        let unit = line
            .split_whitespace()
            .find(|p| p.starts_with("zach-"))
            .ok_or("ambiguous systemctl unit listing")?;
        if !matches!(unit, "zach-workers.slice") {
            return Err("a Zach service/worker unit still exists".into());
        }
    }
    offline_absence_check(&SystemUnitController, units, sockets)?;
    reject_zach_processes(std::path::Path::new("/proc"), std::process::id())?;
    offline_absence_check(&SystemUnitController, units, sockets)?;
    Ok(())
}

fn reconcile_finished_legacy_in(
    args: &[String],
    state: &std::path::Path,
    configured_socket: PathBuf,
    preflight: impl FnOnce(&[String], &[PathBuf]) -> Result<(), String>,
    after_sync: impl FnOnce(&V2Store) -> Result<(), String>,
) -> Result<zach::v2::intake::IntakeSummary, String> {
    let (export, db) = offline_sync_options(args)?;
    let (payload, export_modified) = read_private_export(&export)?;
    let records = zach::v2::intake::decode_export_records(&payload).map_err(|e| e.to_string())?;
    zach::v2::isolation::reject_symlink_components(state)?;
    zach::v2::isolation::reject_symlink_components(&db)?;
    let state = fs::canonicalize(state).map_err(|e| e.to_string())?;
    let db = fs::canonicalize(db).map_err(|e| e.to_string())?;
    if db != state.join("zach-v2.sqlite3") {
        return Err(
            "offline reconciliation requires the canonical state directory's zach-v2.sqlite3"
                .into(),
        );
    }
    let _lock = zach::v2::coordinator::DaemonLock::acquire(&state)?;
    let conn =
        rusqlite::Connection::open_with_flags(&db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .map_err(|e| e.to_string())?;
    let units = conn
        .prepare("SELECT DISTINCT systemd_unit FROM stage_attempts WHERE systemd_unit IS NOT NULL")
        .map_err(|e| e.to_string())?
        .query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    if units.iter().any(|u| {
        u.trim().is_empty() || !u.starts_with("zach-") || u.chars().any(char::is_whitespace)
    }) {
        return Err("ambiguous persisted worker unit identity".into());
    }
    drop(conn);
    let sockets = [state.join("zach.sock"), configured_socket];
    preflight(&units, &sockets)?;
    if std::time::SystemTime::now()
        .duration_since(export_modified)
        .map_err(|_| "export timestamp is in the future")?
        > std::time::Duration::from_secs(OFFLINE_EXPORT_MAX_AGE_SECS)
    {
        return Err("export became stale during preflight".into());
    }
    let mut store = V2Store::open(&db).map_err(|e| e.to_string())?;
    let summary = zach::v2::intake::ingest_task_records_with_mode(
        &mut store,
        records,
        zach::v2::store::SyncMode::ReconcileFinishedLegacy,
    )
    .map_err(|e| e.to_string())?;
    after_sync(&store)?;
    Ok(summary)
}

fn run_v2_sync(args: &[String]) {
    if has_flag(args, "--reconcile-finished-legacy") {
        match reconcile_finished_legacy(args) {
            Ok(result) => println!("{}", serde_json::to_string_pretty(&result).unwrap()),
            Err(error) => {
                eprintln!("offline reconciliation failed: {error}");
                std::process::exit(1);
            }
        }
        return;
    }
    let mut store = open_store(args);
    let summary = if let Some(export_file) = flag_value(args, "--export-file") {
        let payload = fs::read_to_string(&export_file).unwrap_or_else(|error| {
            eprintln!("failed to read {export_file}: {error}");
            std::process::exit(1);
        });
        ingest_export_json(&mut store, &payload)
    } else {
        let ws_task = flag_value(args, "--ws-task-bin")
            .map(PathBuf::from)
            .unwrap_or_else(default_ws_task_bin);
        sync_from_ws_task(&mut store, &ws_task)
    };

    match summary {
        Ok(result) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&result).unwrap_or_else(|_| "{}".to_owned())
            );
        }
        Err(error) => {
            eprintln!("sync failed: {error}");
            std::process::exit(1);
        }
    }
}

fn run_v2_config(args: &[String]) {
    if let Some(sub) = args.first().map(String::as_str) {
        match sub {
            "init" => {
                let explicit = flag_value(&args[1..], "--file");
                let force = has_flag(&args[1..], "--force");
                match zach::v2::router::init_router_config(
                    explicit.as_deref().map(std::path::Path::new),
                    force,
                ) {
                    Ok(written) => {
                        println!("router_config={}", written.display());
                        return;
                    }
                    Err(err) => {
                        eprintln!("router config init failed: {err}");
                        std::process::exit(1);
                    }
                }
            }
            "validate" => {
                let explicit = flag_value(&args[1..], "--file");
                let path = explicit
                    .as_deref()
                    .map(PathBuf::from)
                    .unwrap_or_else(zach::v2::router::default_router_config_path);
                let (cfg, warnings) = if path.exists() {
                    match zach::v2::router::load_router_config_from_path(&path) {
                        Ok(res) => res,
                        Err(err) => {
                            eprintln!("router config validation failed: {err}");
                            std::process::exit(1);
                        }
                    }
                } else if explicit.is_some() {
                    eprintln!("router config file not found: {}", path.display());
                    std::process::exit(1);
                } else {
                    let cfg = zach::v2::router::RouterConfig::default();
                    let warnings =
                        zach::v2::router::validate_router_config(&cfg).unwrap_or_else(|err| {
                            eprintln!("router config validation failed: {err}");
                            std::process::exit(1);
                        });
                    (cfg, warnings)
                };
                println!(
                    "router_config={} ({})",
                    path.display(),
                    if path.exists() {
                        "file"
                    } else {
                        "built-in defaults"
                    }
                );
                for w in &warnings {
                    eprintln!("warning: {w}");
                }
                println!("{}", zach::v2::router::format_effective_routes_table(&cfg));
                return;
            }
            "reload" => {
                let file_path = flag_value(&args[1..], "--file");
                let socket_path = flag_value(&args[1..], "--socket")
                    .map(PathBuf::from)
                    .unwrap_or_else(default_socket_path);
                let mut stream = std::os::unix::net::UnixStream::connect(&socket_path)
                    .unwrap_or_else(|error| {
                        eprintln!("connect to zachd at {}: {error}", socket_path.display());
                        std::process::exit(1)
                    });
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap_or_else(|error| {
                        eprintln!("reload socket timeout: {error}");
                        std::process::exit(1)
                    });
                write_ndjson(
                    &mut stream,
                    &ClientCommand::ReloadConfig { path: file_path },
                )
                .unwrap_or_else(|error| {
                    eprintln!("submit reload: {error}");
                    std::process::exit(1)
                });
                use std::io::BufRead;
                let mut line = String::new();
                std::io::BufReader::new(stream)
                    .read_line(&mut line)
                    .unwrap_or_else(|error| {
                        eprintln!("reload acknowledgment: {error}");
                        std::process::exit(1)
                    });
                let reply: serde_json::Value =
                    serde_json::from_str(&line).unwrap_or_else(|error| {
                        eprintln!("invalid daemon acknowledgment: {error}");
                        std::process::exit(1)
                    });
                println!("{}", line.trim());
                if reply["type"] == "ERROR" || reply["ok"] == false {
                    std::process::exit(1);
                }
                return;
            }
            _ => {}
        }
    }

    let mut store = open_store(args);
    if let Some(raw_max) = flag_value(args, "--max-parallel") {
        let parsed = raw_max
            .parse::<usize>()
            .unwrap_or_else(|_| usage_error("invalid --max-parallel value"));
        if let Err(error) = store.set_max_parallel_tasks(parsed) {
            eprintln!("config update failed: {error}");
            std::process::exit(1);
        }
    }
    let max_parallel = store.max_parallel_tasks().unwrap_or(2);
    let router_path = zach::v2::router::default_router_config_path();
    println!("max_parallel_tasks={max_parallel}");
    println!("router_config={}", router_path.display());
}

fn try_cooldown_socket(
    socket_path: &std::path::Path,
    cmd: &ClientCommand,
) -> Option<Result<zach::v2::socket::ServerMessage, String>> {
    use std::io::BufRead;
    let mut stream = std::os::unix::net::UnixStream::connect(socket_path).ok()?;
    if let Err(err) = stream.set_read_timeout(Some(std::time::Duration::from_secs(5))) {
        return Some(Err(format!("cooldown socket timeout: {err}")));
    }
    if let Err(err) = write_ndjson(&mut stream, cmd) {
        return Some(Err(format!("submit cooldown command: {err}")));
    }
    let mut line = String::new();
    if let Err(err) = std::io::BufReader::new(stream).read_line(&mut line) {
        return Some(Err(format!("read cooldown reply: {err}")));
    }
    Some(
        serde_json::from_str::<zach::v2::socket::ServerMessage>(&line)
            .map_err(|err| format!("invalid daemon reply: {err}")),
    )
}

fn cooldown_list_with_fallback(
    args: &[String],
) -> Result<Vec<zach::v2::store::ProviderCooldownRecord>, String> {
    let socket_path = flag_value(args, "--socket")
        .map(PathBuf::from)
        .unwrap_or_else(default_socket_path);
    if flag_value(args, "--db").is_none()
        && let Some(res) = try_cooldown_socket(&socket_path, &ClientCommand::CooldownList)
    {
        return match res? {
            zach::v2::socket::ServerMessage::Cooldowns { cooldowns } => Ok(cooldowns),
            zach::v2::socket::ServerMessage::Error { error } => Err(error),
            other => Err(format!("unexpected daemon reply: {other:?}")),
        };
    }
    let store = open_store(args);
    store
        .list_provider_cooldowns(Some(zach::v2::now_epoch()))
        .map_err(|e| e.to_string())
}

fn cooldown_clear_with_fallback(args: &[String], family: Option<String>) -> Result<usize, String> {
    let socket_path = flag_value(args, "--socket")
        .map(PathBuf::from)
        .unwrap_or_else(default_socket_path);
    if flag_value(args, "--db").is_none()
        && let Some(res) = try_cooldown_socket(
            &socket_path,
            &ClientCommand::CooldownClear {
                family: family.clone(),
            },
        )
    {
        return match res? {
            zach::v2::socket::ServerMessage::CooldownCleared { cleared } => Ok(cleared),
            zach::v2::socket::ServerMessage::Error { error } => Err(error),
            other => Err(format!("unexpected daemon reply: {other:?}")),
        };
    }
    let mut store = open_store(args);
    store
        .clear_provider_cooldown(family.as_deref())
        .map_err(|e| e.to_string())
}

fn extract_clear_family(args: &[String]) -> Result<Option<String>, String> {
    let clear_all = has_flag(args, "--all");
    let mut positional: Option<String> = None;
    let mut idx = 0;
    while idx < args.len() {
        let arg = args[idx].as_str();
        if matches!(arg, "--db" | "--socket") {
            idx += 2;
            continue;
        }
        if arg == "--all" || arg == "--json" {
            idx += 1;
            continue;
        }
        if arg.starts_with('-') {
            return Err(format!("unknown flag: {arg}"));
        }
        if positional.is_some() {
            return Err("unexpected extra argument".into());
        }
        positional = Some(arg.to_owned());
        idx += 1;
    }
    if clear_all && positional.is_some() {
        return Err("cannot pass both <family> and --all".into());
    }
    if !clear_all && positional.is_none() {
        return Err("specify <family> or --all".into());
    }
    Ok(positional)
}

fn run_v2_cooldown(args: &[String]) {
    let sub = args.first().map(String::as_str).unwrap_or("list");
    let rest = if args.is_empty() { &[][..] } else { &args[1..] };
    match sub {
        "list" => {
            let cooldowns = cooldown_list_with_fallback(rest).unwrap_or_else(|err| {
                eprintln!("cooldown list failed: {err}");
                std::process::exit(1);
            });
            if has_flag(rest, "--json") {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&cooldowns).unwrap_or_default()
                );
            } else if cooldowns.is_empty() {
                println!("no active provider cooldowns");
            } else {
                let now = zach::v2::now_epoch();
                for cd in &cooldowns {
                    let remaining = (cd.until_epoch - now).max(0);
                    println!(
                        "{}\tuntil={}\tremaining={}s\treason={}",
                        cd.family, cd.until_epoch, remaining, cd.reason
                    );
                }
            }
        }
        "clear" => {
            let family = extract_clear_family(rest).unwrap_or_else(|err| usage_error(&err));
            let cleared = cooldown_clear_with_fallback(rest, family).unwrap_or_else(|err| {
                eprintln!("cooldown clear failed: {err}");
                std::process::exit(1);
            });
            println!("cleared={cleared}");
        }
        other => usage_error(&format!("unknown cooldown subcommand: {other}")),
    }
}

fn run_v2_stage(args: &[String]) {
    let sub = args.first().map(String::as_str).unwrap_or("");
    if sub != "run" {
        eprintln!(
            "Usage: zach stage run --task <TASK_ID> --stage <plan|plan-review|impl|pr-review> [--wait] [--json] [--socket <PATH>]"
        );
        std::process::exit(2);
    }
    let rest = &args[1..];
    let Some(task) = flag_value(rest, "--task") else {
        eprintln!("zach stage run requires --task <TASK_ID>");
        std::process::exit(2);
    };
    let Some(stage) = flag_value(rest, "--stage") else {
        eprintln!("zach stage run requires --stage <plan|plan-review|impl|pr-review>");
        std::process::exit(2);
    };
    if !matches!(
        stage.as_str(),
        "plan" | "plan-review" | "impl" | "pr-review"
    ) {
        eprintln!(
            "unsupported stage '{stage}': expected one of plan, plan-review, impl, pr-review"
        );
        std::process::exit(2);
    }
    let wait = has_flag(rest, "--wait");
    let json_out = has_flag(rest, "--json");
    let socket_path = flag_value(rest, "--socket")
        .map(PathBuf::from)
        .unwrap_or_else(default_socket_path);
    let submit_stage = |wait_flag: bool| -> serde_json::Value {
        let mut stream =
            std::os::unix::net::UnixStream::connect(&socket_path).unwrap_or_else(|error| {
                eprintln!("connect to zachd at {}: {error}", socket_path.display());
                std::process::exit(1)
            });
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(10)))
            .unwrap_or_else(|error| {
                eprintln!("stage run socket timeout: {error}");
                std::process::exit(1)
            });
        write_ndjson(
            &mut stream,
            &ClientCommand::StageRun {
                task: task.clone(),
                stage: stage.clone(),
                wait: wait_flag,
            },
        )
        .unwrap_or_else(|error| {
            eprintln!("submit stage run: {error}");
            std::process::exit(1)
        });
        use std::io::BufRead;
        let mut line = String::new();
        std::io::BufReader::new(stream)
            .read_line(&mut line)
            .unwrap_or_else(|error| {
                eprintln!("stage run acknowledgment: {error}");
                std::process::exit(1)
            });
        serde_json::from_str(&line).unwrap_or_else(|error| {
            eprintln!("invalid daemon acknowledgment: {error}");
            std::process::exit(1)
        })
    };

    let mut reply = submit_stage(wait);
    if wait
        && reply["type"] != "ERROR"
        && reply["ok"] == serde_json::Value::Bool(true)
        && reply["status"].as_str() == Some("ACCEPTED")
    {
        let mut sub_stream =
            std::os::unix::net::UnixStream::connect(&socket_path).unwrap_or_else(|error| {
                eprintln!(
                    "connect to zachd for wait at {}: {error}",
                    socket_path.display()
                );
                std::process::exit(1)
            });
        write_ndjson(
            &mut sub_stream,
            &ClientCommand::Subscribe {
                group: None,
                since_seq: Some(0),
                once: Some(false),
            },
        )
        .unwrap_or_else(|error| {
            eprintln!("subscribe for stage run wait: {error}");
            std::process::exit(1)
        });
        use std::io::BufRead;
        let mut reader = std::io::BufReader::new(sub_stream);
        loop {
            let mut ev_line = String::new();
            match reader.read_line(&mut ev_line) {
                Ok(0) => {
                    eprintln!("zachd closed event stream before stage '{stage}' finished");
                    std::process::exit(1);
                }
                Ok(_) => {
                    let trimmed = ev_line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed)
                        && v["type"] == "EVENT"
                        && v["event"]["event_type"] == "STAGE_RUN_FINISHED"
                        && v["event"]["task_id"] == task
                        && v["event"]["payload"]["stage"] == stage
                    {
                        reply = submit_stage(false);
                        break;
                    }
                }
                Err(error) => {
                    eprintln!("waiting for stage run result failed: {error}");
                    std::process::exit(1);
                }
            }
        }
    }

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&reply).unwrap_or_default()
        );
    } else {
        println!(
            "stage run {} [{}]: status={}",
            task,
            stage,
            reply["status"].as_str().unwrap_or("UNKNOWN")
        );
    }
    let final_status = reply["status"].as_str().unwrap_or("");
    if reply["type"] == "ERROR"
        || reply["ok"] == serde_json::Value::Bool(false)
        || (wait && final_status != "PASSED")
    {
        std::process::exit(1);
    }
}

fn run_v2_announce(args: &[String]) {
    let Some(intent) = flag_value(args, "--intent") else {
        eprintln!(
            "zach announce requires --intent <starting|planning|implementing|reviewing|merging|handoff|idle|done|blocked|heartbeat>"
        );
        std::process::exit(2);
    };
    let holder = flag_value(args, "--holder");
    let executor = flag_value(args, "--executor");
    let actor = flag_value(args, "--actor");
    let task_id = flag_value(args, "--task");
    let repo = flag_value(args, "--repo");
    let stage = flag_value(args, "--stage");
    let note = flag_value(args, "--note");
    let ttl_secs = flag_value(args, "--ttl").map(|raw| {
        raw.parse::<i64>().unwrap_or_else(|_| {
            eprintln!("invalid --ttl value '{raw}': expected integer seconds");
            std::process::exit(2);
        })
    });
    let json_out = has_flag(args, "--json");
    let socket_path = flag_value(args, "--socket")
        .map(PathBuf::from)
        .unwrap_or_else(default_socket_path);
    let mut stream =
        std::os::unix::net::UnixStream::connect(&socket_path).unwrap_or_else(|error| {
            eprintln!(
                "zachd is offline or unreachable at {}: {error}",
                socket_path.display()
            );
            std::process::exit(1)
        });
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
    write_ndjson(
        &mut stream,
        &ClientCommand::Announce {
            holder,
            executor,
            actor,
            intent,
            task_id,
            repo,
            stage,
            note,
            ttl_secs,
        },
    )
    .unwrap_or_else(|error| {
        eprintln!("send announce command: {error}");
        std::process::exit(1)
    });
    use std::io::BufRead;
    let mut line = String::new();
    std::io::BufReader::new(stream)
        .read_line(&mut line)
        .unwrap_or_else(|error| {
            eprintln!("read announce response: {error}");
            std::process::exit(1)
        });
    let reply: serde_json::Value = serde_json::from_str(&line).unwrap_or_else(|error| {
        eprintln!("invalid daemon response: {error}");
        std::process::exit(1)
    });
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&reply).unwrap_or_else(|_| line.trim().to_owned())
        );
    } else if reply["type"] == "ERROR" {
        eprintln!(
            "announce rejected: {}",
            reply["error"].as_str().unwrap_or("unknown error")
        );
    } else {
        println!(
            "announced seq={} holder={} intent={}",
            reply["seq_id"].as_i64().unwrap_or(0),
            reply["announcement"]["holder"].as_str().unwrap_or("?"),
            reply["announcement"]["intent"].as_str().unwrap_or("?"),
        );
    }
    if reply["type"] == "ERROR" || reply["ok"] == serde_json::Value::Bool(false) {
        std::process::exit(1);
    }
}

fn run_v2_sessions(args: &[String]) {
    let include_stale = has_flag(args, "--all");
    let follow = has_flag(args, "--follow");
    let json_out = has_flag(args, "--json");
    let socket_path = flag_value(args, "--socket")
        .map(PathBuf::from)
        .unwrap_or_else(default_socket_path);
    let mut stream =
        std::os::unix::net::UnixStream::connect(&socket_path).unwrap_or_else(|error| {
            eprintln!(
                "zachd is offline or unreachable at {}: {error}",
                socket_path.display()
            );
            std::process::exit(1)
        });
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
    write_ndjson(&mut stream, &ClientCommand::Sessions { include_stale }).unwrap_or_else(|error| {
        eprintln!("send sessions command: {error}");
        std::process::exit(1)
    });
    use std::io::BufRead;
    let mut line = String::new();
    std::io::BufReader::new(stream)
        .read_line(&mut line)
        .unwrap_or_else(|error| {
            eprintln!("read sessions response: {error}");
            std::process::exit(1)
        });
    let reply: serde_json::Value = serde_json::from_str(&line).unwrap_or_else(|error| {
        eprintln!("invalid daemon response: {error}");
        std::process::exit(1)
    });
    if reply["type"] == "ERROR" {
        eprintln!(
            "sessions error: {}",
            reply["error"].as_str().unwrap_or("unknown error")
        );
        std::process::exit(1);
    }
    let as_of_seq = reply["as_of_seq"].as_i64().unwrap_or(0);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&reply).unwrap_or_else(|_| line.trim().to_owned())
        );
    } else if let Some(arr) = reply["sessions"].as_array() {
        if arr.is_empty() {
            println!("No active sessions on zachd.");
        } else {
            println!(
                "{:<16} {:<12} {:<13} {:<10} {:<14} NOTE",
                "HOLDER", "ACTOR", "INTENT", "TASK", "REPO"
            );
            for s in arr {
                println!(
                    "{:<16} {:<12} {:<13} {:<10} {:<14} {}",
                    s["holder"].as_str().unwrap_or("?"),
                    s["actor"].as_str().unwrap_or("?"),
                    s["intent"].as_str().unwrap_or("?"),
                    s["task_id"].as_str().unwrap_or("-"),
                    s["repo"].as_str().unwrap_or("-"),
                    s["note"].as_str().unwrap_or(""),
                );
            }
        }
    }
    if !follow {
        return;
    }
    let mut sub_stream =
        std::os::unix::net::UnixStream::connect(&socket_path).unwrap_or_else(|error| {
            eprintln!(
                "zachd is offline or unreachable at {}: {error}",
                socket_path.display()
            );
            std::process::exit(1)
        });
    write_ndjson(
        &mut sub_stream,
        &ClientCommand::Subscribe {
            group: Some(zach::v2::socket::SESSION_GROUP_NAME.to_owned()),
            since_seq: Some(as_of_seq),
            once: Some(false),
        },
    )
    .unwrap_or_else(|error| {
        eprintln!("subscribe to _sessions: {error}");
        std::process::exit(1)
    });
    let mut reader = std::io::BufReader::new(sub_stream);
    loop {
        let mut ev_line = String::new();
        match reader.read_line(&mut ev_line) {
            Ok(0) => break,
            Ok(_) => {
                let trimmed = ev_line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if json_out {
                    println!("{trimmed}");
                } else if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed)
                    && v["type"] == "EVENT"
                {
                    let ev = &v["event"];
                    println!(
                        "seq={} {} task={} payload={}",
                        ev["seq_id"].as_i64().unwrap_or(0),
                        ev["event_type"].as_str().unwrap_or("?"),
                        ev["task_id"].as_str().unwrap_or("-"),
                        ev["payload"],
                    );
                }
            }
            Err(error) => {
                eprintln!("sessions stream closed: {error}");
                std::process::exit(1);
            }
        }
    }
}

fn run_v2_explain(args: &[String]) {
    let task_id = args
        .first()
        .filter(|v| !v.starts_with("--"))
        .cloned()
        .unwrap_or_else(|| usage_error("missing <TASK_ID>"));
    let refresh = has_flag(args, "--refresh");
    let json_out = has_flag(args, "--json");
    let socket_path = flag_value(args, "--socket")
        .map(PathBuf::from)
        .unwrap_or_else(default_socket_path);
    let mut stream =
        std::os::unix::net::UnixStream::connect(&socket_path).unwrap_or_else(|error| {
            eprintln!(
                "zachd is offline or unreachable at {}: {error}",
                socket_path.display()
            );
            std::process::exit(1)
        });
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(12)));
    let _ = stream.set_write_timeout(Some(std::time::Duration::from_secs(5)));
    write_ndjson(
        &mut stream,
        &ClientCommand::ExplainTask {
            task_id: task_id.clone(),
            refresh,
        },
    )
    .unwrap_or_else(|error| {
        eprintln!("send explain command: {error}");
        std::process::exit(1)
    });
    use std::io::BufRead;
    let mut line = String::new();
    std::io::BufReader::new(stream)
        .read_line(&mut line)
        .unwrap_or_else(|error| {
            eprintln!("read explain response: {error}");
            std::process::exit(1)
        });
    let reply: serde_json::Value = serde_json::from_str(&line).unwrap_or_else(|error| {
        eprintln!("invalid daemon response: {error}");
        std::process::exit(1)
    });
    if reply["type"] == "ERROR" {
        eprintln!(
            "explain error: {}",
            reply["error"].as_str().unwrap_or("unknown error")
        );
        std::process::exit(1);
    }
    let ok = reply["ok"].as_bool().unwrap_or(false);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&reply).unwrap_or_default()
        );
        if !ok {
            std::process::exit(1);
        }
        return;
    }
    if !ok {
        eprintln!(
            "explain failed ({}): {}",
            reply["error_code"].as_str().unwrap_or("ERROR"),
            reply["error"].as_str().unwrap_or("unknown error")
        );
        std::process::exit(1);
    }
    let exp = &reply["explanation"];
    let cached_tag = if exp["cached"].as_bool().unwrap_or(false) {
        " (caché)"
    } else {
        ""
    };
    println!(
        "Explicación de {task_id}{cached_tag} [{}]:",
        exp["model"].as_str().unwrap_or("gemini")
    );
    if let Some(goal) = exp["task_goal"].as_str().filter(|s| !s.is_empty()) {
        println!("\nObjetivo:\n  {goal}");
    }
    if let Some(actions) = exp["agent_actions"].as_str().filter(|s| !s.is_empty()) {
        println!("\nAcciones del agente:\n  {actions}");
    }
    if let Some(diag) = exp["failure_diagnosis"].as_str().filter(|s| !s.is_empty()) {
        println!("\nDiagnóstico:\n  {diag}");
    }
    if let Some(opts) = exp["option_guide"].as_array().filter(|a| !a.is_empty()) {
        println!("\nGuía de opciones:");
        for opt in opts {
            if let Some(s) = opt.as_str() {
                println!("  - {s}");
            }
        }
    }
}

fn run_v2_run(args: &[String]) {
    let dry_run = has_flag(args, "--dry-run");
    if !dry_run {
        // The daemon schedules pipelines and poll_post_merge_deliveries on bounded workers.
        let socket_path = flag_value(args, "--socket")
            .map(PathBuf::from)
            .unwrap_or_else(default_socket_path);
        let mut stream =
            std::os::unix::net::UnixStream::connect(&socket_path).unwrap_or_else(|error| {
                eprintln!("connect to zachd at {}: {error}", socket_path.display());
                std::process::exit(1)
            });
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap_or_else(|error| {
                eprintln!("run socket timeout: {error}");
                std::process::exit(1)
            });
        write_ndjson(
            &mut stream,
            &ClientCommand::Run {
                task: flag_value(args, "--task"),
                group: flag_value(args, "--group"),
                once: has_flag(args, "--once"),
            },
        )
        .unwrap_or_else(|error| {
            eprintln!("submit run: {error}");
            std::process::exit(1)
        });
        use std::io::BufRead;
        let mut line = String::new();
        std::io::BufReader::new(stream)
            .read_line(&mut line)
            .unwrap_or_else(|error| {
                eprintln!("run acknowledgment: {error}");
                std::process::exit(1)
            });
        let reply: serde_json::Value = serde_json::from_str(&line).unwrap_or_else(|error| {
            eprintln!("invalid daemon acknowledgment: {error}");
            std::process::exit(1)
        });
        println!("{}", line.trim());
        if reply["type"] == "ERROR" {
            std::process::exit(1);
        }
        return;
    }
    let db = flag_value(args, "--db")
        .map(PathBuf::from)
        .unwrap_or_else(default_db_path);
    let store = V2Store::open_read_only(&db).unwrap_or_else(|error| {
        eprintln!("read-only task store: {error}");
        std::process::exit(1)
    });
    let once = has_flag(args, "--once");
    let group = flag_value(args, "--group");

    let tasks = if let Some(task_id) = flag_value(args, "--task") {
        match store.get_task(&task_id) {
            Ok(Some(t)) => vec![t],
            Ok(None) => {
                eprintln!("task not found: {task_id}");
                std::process::exit(1);
            }
            Err(error) => {
                eprintln!("failed to query task {task_id}: {error}");
                std::process::exit(1);
            }
        }
    } else {
        let mut queue = store
            .list_ready_queue(group.as_deref())
            .unwrap_or_else(|error| {
                eprintln!("failed to query ready queue: {error}");
                std::process::exit(1);
            });
        if !dry_run {
            queue.retain(|t| {
                matches!(
                    t.weight.to_ascii_uppercase().as_str(),
                    "XS" | "S" | "M" | "L"
                )
            });
        }
        if once && queue.len() > 1 {
            queue.truncate(1);
        }
        queue
    };

    if dry_run {
        let mut plans = Vec::new();
        for task in &tasks {
            match plan_task_execution(task) {
                Ok(plan) => plans.push(plan),
                Err(error) => {
                    eprintln!("dry-run planning failed for {}: {error}", task.task_id);
                    std::process::exit(1);
                }
            }
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&plans).unwrap_or_else(|_| "[]".to_owned())
        );
    }
}

fn run_ledger_validator(config: &BootstrapConfig) {
    if let Err(error) = ledger::serve_from_env(&config.bind_addr) {
        eprintln!("ledger validator failed: {error}");
        std::process::exit(1);
    }
}

fn run_audit(args: &[String]) {
    let task_id = flag_value(args, "--task-id").unwrap_or_else(|| usage_error("missing --task-id"));
    let request_id =
        flag_value(args, "--request-id").unwrap_or_else(|| usage_error("missing --request-id"));

    let config = GithubConfig::from_env().unwrap_or_else(|error| {
        eprintln!("configuration error: {error}");
        std::process::exit(2);
    });
    let request = AuditRequest {
        task_id,
        request_id,
    };

    match audit_task_integration(&config, &request) {
        Ok(receipt_json) => println!("{receipt_json}"),
        Err(error) => {
            eprintln!("audit failed: {error}");
            std::process::exit(1);
        }
    }
}

fn parse_v2_audit_args(args: &[String]) -> Result<(String, Option<PathBuf>), String> {
    let mut task_id: Option<String> = None;
    let mut db_path: Option<PathBuf> = None;
    let mut json = false;
    let mut idx = 0usize;
    while idx < args.len() {
        match args[idx].as_str() {
            "--json" => {
                json = true;
                idx += 1;
            }
            "--db" => {
                let value = args
                    .get(idx + 1)
                    .filter(|v| !v.starts_with('-'))
                    .ok_or_else(|| "missing value for --db".to_owned())?;
                db_path = Some(PathBuf::from(value));
                idx += 2;
            }
            "--task" | "--task-id" => {
                let value = args
                    .get(idx + 1)
                    .filter(|v| !v.starts_with('-'))
                    .ok_or_else(|| format!("missing value for {}", args[idx]))?;
                if task_id.is_some() {
                    return Err("duplicate task id".to_owned());
                }
                task_id = Some(value.clone());
                idx += 2;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option for audit: {other}"));
            }
            positional => {
                if task_id.is_some() {
                    return Err(format!("unexpected extra argument: {positional}"));
                }
                task_id = Some(positional.to_owned());
                idx += 1;
            }
        }
    }
    let task_id = task_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "missing <TASK_ID>".to_owned())?;
    if !json {
        return Err("missing required --json flag".to_owned());
    }
    Ok((task_id, db_path))
}

fn run_v2_audit(args: &[String]) {
    if has_flag(args, "--help") || has_flag(args, "-h") {
        print_usage();
        return;
    }
    let (task_id, db_path) = parse_v2_audit_args(args).unwrap_or_else(|err| usage_error(&err));
    let db_path = db_path.unwrap_or_else(default_db_path);
    let store = V2Store::open(&db_path).unwrap_or_else(|error| {
        eprintln!("failed to open v2 store {}: {error}", db_path.display());
        std::process::exit(1);
    });
    match zach::v2::audit::build_task_audit_digest(&store, &task_id) {
        Ok(digest) => match serde_json::to_string_pretty(&digest) {
            Ok(rendered) => println!("{rendered}"),
            Err(error) => {
                eprintln!("audit serialization failed: {error}");
                std::process::exit(1);
            }
        },
        Err(error) => {
            eprintln!("audit failed: {error}");
            std::process::exit(1);
        }
    }
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|pair| pair[0] == flag)
        .map(|pair| pair[1].clone())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|item| item == flag)
}

fn usage_error(message: &str) -> ! {
    eprintln!("{message}");
    print_usage();
    std::process::exit(2);
}

fn run_v2_daemon(args: &[String]) {
    if has_flag(args, "--help") || has_flag(args, "-h") {
        print_usage();
        return;
    }
    let gateway_config = gateway_options(args, true);
    let state_dir = default_state_dir();
    let _lock = zach::v2::coordinator::DaemonLock::acquire(&state_dir).unwrap_or_else(|error| {
        eprintln!("daemon lock: {error}");
        std::process::exit(1)
    });
    let state_dir = std::fs::canonicalize(&state_dir).unwrap_or_else(|error| {
        eprintln!("canonical daemon state directory: {error}");
        std::process::exit(1)
    });
    let store = open_store(args);
    let socket_path = flag_value(args, "--socket")
        .map(PathBuf::from)
        .unwrap_or_else(default_socket_path);
    let once = has_flag(args, "--once");

    let initial_seq = store.max_seq_id().unwrap_or(0);
    let mut server = DaemonServer::bind(&socket_path, initial_seq).unwrap_or_else(|error| {
        eprintln!(
            "failed to bind daemon socket at {}: {error}",
            socket_path.display()
        );
        std::process::exit(1);
    });

    zach::v2::socket::install_shutdown_signals().unwrap_or_else(|error| {
        eprintln!("install shutdown signals: {error}");
        std::process::exit(1)
    });
    let gateway = gateway_config.map(start_web_gateway);
    println!(
        "zachd started · socket={} · initial_seq={} · once={}",
        socket_path.display(),
        initial_seq,
        once
    );
    let coordinator = zach::v2::coordinator::Coordinator::spawn(store, state_dir);
    let result = server.run_coordinated(coordinator, once);
    // Always stop and join the optional listener before any process::exit.
    let web_result = gateway.map(GatewayHandle::shutdown_and_join).transpose();
    if let Err(error) = result {
        eprintln!("daemon error: {error}");
        std::process::exit(1);
    }
    if let Err(error) = web_result {
        eprintln!("web gateway shutdown failed: {error}");
        std::process::exit(1);
    }
    if once {
        println!("zachd: completed single loop execution");
    }
}

fn env_optional(name: &str) -> Option<String> {
    match env::var(name) {
        Ok(value) => Some(value),
        Err(env::VarError::NotPresent) => None,
        Err(_) => usage_error(&format!("{name} must be valid UTF-8")),
    }
}

fn gateway_options(args: &[String], daemon: bool) -> Option<GatewayConfig> {
    let env_bind = env_optional("ZACH_WEB_ADDR");
    let env_cf_team = env_optional("ZACH_WEB_CF_ACCESS_TEAM_DOMAIN");
    let env_cf_aud = env_optional("ZACH_WEB_CF_ACCESS_AUD");
    let env_cf_email = env_optional("ZACH_WEB_CF_ACCESS_EMAIL");
    parse_gateway_options_with_env(
        args,
        daemon,
        env_bind.as_deref(),
        env_cf_team.as_deref(),
        env_cf_aud.as_deref(),
        env_cf_email.as_deref(),
    )
    .unwrap_or_else(|error| usage_error(&error))
}

#[cfg(test)]
fn parse_gateway_options(
    args: &[String],
    daemon: bool,
    env_bind: Option<&str>,
) -> Result<Option<GatewayConfig>, String> {
    parse_gateway_options_with_env(args, daemon, env_bind, None, None, None)
}

fn parse_gateway_options_with_env(
    args: &[String],
    daemon: bool,
    env_bind: Option<&str>,
    env_cf_team: Option<&str>,
    env_cf_aud: Option<&str>,
    env_cf_email: Option<&str>,
) -> Result<Option<GatewayConfig>, String> {
    let mut enabled = !daemon;
    let mut port = None;
    let mut bind = None;
    let mut socket = None;
    let mut allowed_origins = Vec::new();
    let mut allowed_decision_kinds = Vec::new();
    let mut cf_team_domain: Option<String> = None;
    let mut cf_aud: Option<String> = None;
    let mut cf_emails: Vec<String> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut i = 0;
    while i < args.len() {
        let key = match args[i].as_str() {
            "--web" if daemon => "web",
            "--once" if daemon => "once",
            "--db" if daemon => "db",
            "--web-allow-origin" => "origin",
            "--web-allow-decision-kind" => "kind",
            "--web-cf-team-domain" => "cf_team",
            "--web-cf-aud" => "cf_aud",
            "--web-cf-email" => "cf_email",
            "--socket" => "socket",
            "--web-port" => "port",
            "--port" if !daemon => "port",
            "--bind" => "bind",
            "--web-bind" if daemon => "bind",
            _ => return Err("unsupported web/daemon option; see --help".into()),
        };
        if !matches!(key, "origin" | "kind" | "cf_email") && !seen.insert(key) {
            return Err("duplicate web/daemon option".into());
        }
        if key == "web" {
            enabled = true;
        } else if key != "once" {
            i += 1;
            let value = args
                .get(i)
                .filter(|value| !value.is_empty() && !value.starts_with('-'))
                .ok_or("web/daemon option requires a value")?;
            match key {
                "port" => {
                    port = Some(
                        value
                            .parse::<u16>()
                            .ok()
                            .filter(|p| *p > 0)
                            .ok_or("web port must be an integer from 1 to 65535")?,
                    )
                }
                "bind" => bind = Some(value.as_str()),
                "socket" => socket = Some(PathBuf::from(value)),
                "origin" => {
                    if allowed_origins.len() >= 16 {
                        return Err("too many allowed origins".into());
                    }
                    allowed_origins.push(value.clone());
                }
                "kind" => {
                    if allowed_decision_kinds.len() >= 32 {
                        return Err("too many allowed decision kinds".into());
                    }
                    allowed_decision_kinds.push(value.clone());
                }
                "cf_team" => cf_team_domain = Some(value.clone()),
                "cf_aud" => cf_aud = Some(value.clone()),
                "cf_email" => {
                    if cf_emails.len() >= 16 {
                        return Err("too many Cloudflare Access emails".into());
                    }
                    cf_emails.push(value.clone());
                }
                _ => {}
            }
        }
        i += 1;
    }
    zach::v2::web_gateway::validate_web_policy(&allowed_origins, &allowed_decision_kinds)
        .map_err(|_| "invalid web policy configuration")?;
    if !enabled {
        if port.is_some()
            || bind.is_some()
            || !allowed_origins.is_empty()
            || !allowed_decision_kinds.is_empty()
            || cf_team_domain.is_some()
            || cf_aud.is_some()
            || !cf_emails.is_empty()
        {
            return Err("web binding options require --web".into());
        }
        return Ok(None);
    }
    if port.is_some() && bind.is_some() {
        return Err("use a bind address with port, or --web-port; do not combine them".into());
    }
    let resolved_cf_team = cf_team_domain.or_else(|| {
        env_cf_team
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    });
    let resolved_cf_aud = cf_aud.or_else(|| {
        env_cf_aud
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
    });
    let resolved_cf_emails = if !cf_emails.is_empty() {
        cf_emails
    } else if let Some(raw) = env_cf_email.map(str::trim).filter(|v| !v.is_empty()) {
        raw.split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(str::to_string)
            .collect()
    } else {
        Vec::new()
    };
    let cf_access = match (
        resolved_cf_team.as_deref(),
        resolved_cf_aud.as_deref(),
        resolved_cf_emails.is_empty(),
    ) {
        (None, None, true) => None,
        (Some(team), Some(aud), false) => Some(
            zach::v2::web_gateway::normalize_cf_access_config(team, aud, &resolved_cf_emails)
                .map_err(|_| "invalid Cloudflare Access configuration")?,
        ),
        _ => {
            return Err(
                "Cloudflare Access requires team domain, aud, and at least one allowed email"
                    .into(),
            );
        }
    };
    let default = format!("127.0.0.1:{DEFAULT_WEB_PORT}");
    let mut addr: std::net::SocketAddr = bind
        .or(env_bind)
        .unwrap_or(&default)
        .parse()
        .map_err(|_| "web bind must be a numeric loopback address and port")?;
    if let Some(port) = port {
        addr.set_port(port);
    }
    if !addr.ip().is_loopback() || addr.port() == 0 {
        return Err("web gateway must bind to loopback with a nonzero port".into());
    }
    Ok(Some(GatewayConfig {
        bind_addr: addr,
        socket_path: socket.unwrap_or_else(default_socket_path),
        state_dir: default_state_dir(),
        allowed_origins,
        allowed_decision_kinds,
        cf_access,
    }))
}

fn start_web_gateway(config: GatewayConfig) -> GatewayHandle {
    let gateway = WebGateway::bind(config).unwrap_or_else(|_| {
        eprintln!("web gateway setup failed (check bind address and private state directory)");
        std::process::exit(1)
    });
    let addr = gateway.local_addr().unwrap_or_else(|_| {
        eprintln!("cannot inspect bound web listener");
        std::process::exit(1)
    });
    let handle = gateway.spawn().unwrap_or_else(|_| {
        eprintln!("cannot start web gateway worker");
        std::process::exit(1)
    });
    println!("zach web listening on http://{addr}");
    handle
}

static WEB_SHUTDOWN: AtomicBool = AtomicBool::new(false);
extern "C" fn web_shutdown_signal(_: libc::c_int) {
    WEB_SHUTDOWN.store(true, Ordering::Relaxed);
}

fn run_v2_web(args: &[String]) {
    if has_flag(args, "--help") || has_flag(args, "-h") {
        print_usage();
        return;
    }
    let config = gateway_options(args, false).expect("standalone web is enabled");
    WEB_SHUTDOWN.store(false, Ordering::Relaxed);
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = web_shutdown_signal as *const () as usize;
        libc::sigemptyset(&mut action.sa_mask);
        if libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut()) != 0
            || libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut()) != 0
        {
            eprintln!("cannot install web shutdown signals");
            std::process::exit(1)
        }
    }
    let handle = start_web_gateway(config);
    while !WEB_SHUTDOWN.load(Ordering::Relaxed) && !handle.is_finished() {
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    if handle.shutdown_and_join().is_err() {
        eprintln!("web gateway stopped with an error");
        std::process::exit(1)
    }
}

fn run_v2_attach(args: &[String]) {
    let socket_path = flag_value(args, "--socket")
        .map(PathBuf::from)
        .unwrap_or_else(default_socket_path);
    let group = flag_value(args, "--group");
    let since_seq = flag_value(args, "--since-seq").and_then(|v| v.parse::<i64>().ok());
    let once = has_flag(args, "--once");

    let mut stream =
        std::os::unix::net::UnixStream::connect(&socket_path).unwrap_or_else(|error| {
            eprintln!(
                "failed to connect to socket at {}: {error}",
                socket_path.display()
            );
            std::process::exit(1);
        });

    let cmd = ClientCommand::Subscribe {
        group,
        since_seq,
        once: if once { Some(true) } else { None },
    };

    if let Err(error) = write_ndjson(&mut stream, &cmd) {
        eprintln!("failed to send subscribe command: {error}");
        std::process::exit(1);
    }

    use std::io::{BufRead, BufReader};
    let reader = BufReader::new(stream);
    for line_result in reader.lines() {
        match line_result {
            Ok(line) => {
                println!("{line}");
                if once {
                    break;
                }
            }
            Err(error) => {
                eprintln!("connection closed: {error}");
                break;
            }
        }
    }
}

enum EmitOutcome {
    Written,
    BrokenPipe,
    Failed,
}

fn emit_event_line<W: std::io::Write>(out: &mut W, line: &str) -> EmitOutcome {
    match writeln!(out, "{line}") {
        Ok(()) => EmitOutcome::Written,
        Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => EmitOutcome::BrokenPipe,
        Err(error) => {
            eprintln!("failed to write event: {error}");
            EmitOutcome::Failed
        }
    }
}

fn write_event_line(line: &str) -> EmitOutcome {
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    emit_event_line(&mut out, line)
}

fn run_v2_events(args: &[String]) {
    let group = flag_value(args, "--group");
    let since_seq = flag_value(args, "--since-seq").and_then(|v| v.parse::<i64>().ok());
    let wait = has_flag(args, "--wait");

    if wait {
        let socket_path = flag_value(args, "--socket")
            .map(PathBuf::from)
            .unwrap_or_else(default_socket_path);

        let mut stream =
            std::os::unix::net::UnixStream::connect(&socket_path).unwrap_or_else(|error| {
                eprintln!(
                    "failed to connect to socket at {}: {error}",
                    socket_path.display()
                );
                std::process::exit(1);
            });

        let cmd = ClientCommand::Subscribe {
            group,
            since_seq,
            once: Some(false),
        };

        if let Err(error) = write_ndjson(&mut stream, &cmd) {
            eprintln!("failed to send subscribe command: {error}");
            std::process::exit(1);
        }

        use std::io::{BufRead, BufReader};
        let reader = BufReader::new(stream);
        for line_result in reader.lines() {
            match line_result {
                Ok(line) => match write_event_line(&line) {
                    EmitOutcome::Written => {}
                    EmitOutcome::BrokenPipe => return,
                    EmitOutcome::Failed => std::process::exit(1),
                },
                Err(error) => {
                    eprintln!("connection closed: {error}");
                    break;
                }
            }
        }
    } else {
        let store = open_store(args);
        let events = store
            .list_events_since(group.as_deref(), since_seq.unwrap_or(0), 5000)
            .unwrap_or_else(|error| {
                eprintln!("events query failed: {error}");
                std::process::exit(1);
            });

        for event in &events {
            let line = serde_json::to_string(event).unwrap_or_default();
            match write_event_line(&line) {
                EmitOutcome::Written => {}
                EmitOutcome::BrokenPipe => return,
                EmitOutcome::Failed => std::process::exit(1),
            }
        }
    }
}

fn print_usage() {
    println!("Usage: zach [--health | --config]");
    println!("       zach {}", ledger::PUBLIC_WEBHOOK_OPERATIONS[0]);
    println!(
        "       zach governance.audit-task-integration --task-id <TASK-ID> --request-id <REQUEST-ID>"
    );
    println!("       zach status [--detail] [--group <GROUP>] [--sync] [--json] [--db <PATH>]");
    println!("       zach ps [--group <GROUP>] [--sync] [--json] [--db <PATH>]");
    println!("       zach queue [--group <GROUP>] [--merge-queue] [--sync] [--json] [--db <PATH>]");
    println!("       zach decisions [--group <GROUP>] [--all] [--json] [--db <PATH>]");
    println!(
        "       zach decide <DECISION_ID> --choice <CHOICE> [--by <ACTOR>] [--note <NOTE>] [--db <PATH>]"
    );
    println!(
        "       zach sync [--export-file <PATH>] [--ws-task-bin <PATH>] [--db <PATH>] [--reconcile-finished-legacy]"
    );
    println!("       zach config [--max-parallel <1..16>] [--db <PATH>]");
    println!("       zach config init [--file <PATH>] [--force]");
    println!("       zach config validate [--file <PATH>]");
    println!("       zach config reload [--file <PATH>] [--socket <PATH>]");
    println!("       zach cooldown list [--json] [--db <PATH>] [--socket <PATH>]");
    println!("       zach cooldown clear [<FAMILY> | --all] [--db <PATH>] [--socket <PATH>]");
    println!(
        "       zach run [--task <TASK_ID>] [--group <GROUP>] [--once] [--dry-run] [--json] [--db <PATH>]"
    );
    println!(
        "       zach stage run --task <TASK_ID> --stage <plan|plan-review|impl|pr-review> [--wait] [--json] [--socket <PATH>]"
    );
    println!(
        "       zach announce --intent <INTENT> [--task <TASK_ID>] [--repo <REPO>] [--stage <STAGE>] [--note <NOTE>] [--ttl <SECS>] [--json] [--socket <PATH>]"
    );
    println!("       zach sessions [--all] [--follow] [--json] [--socket <PATH>]");
    println!("       zach explain <TASK_ID> [--refresh] [--json] [--socket <PATH>]");
    println!("       zach doctor [--json] [--worktree <PATH>]");
    println!(
        "       zach daemon [--socket <PATH>] [--db <PATH>] [--once] [--web] [--web-port <PORT>] [--web-bind <IP:PORT>]"
    );
    println!("       zach web [--socket <PATH>] [--web-port <PORT>] [--bind <IP:PORT>]");
    println!(
        "       Web policy (both forms): [--web-allow-origin <ORIGIN>] [--web-allow-decision-kind <KIND>] (repeatable)"
    );
    println!(
        "       Web Access auth (both forms): [--web-cf-team-domain <DOMAIN>] [--web-cf-aud <AUD>] [--web-cf-email <EMAIL>] (repeatable)"
    );
    println!("       zach attach [--group <GROUP>] [--since-seq <N>] [--once] [--socket <PATH>]");
    println!(
        "       zach events [--group <GROUP>] [--since-seq <N>] [--wait] [--socket <PATH>] [--db <PATH>]"
    );
    println!("       zach audit <TASK_ID> --json [--db <PATH>]");
    println!("       zach pack-draft [--repo <PATH>] [--validate <FILE> | --stdin] [<FILE>...]");
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BrokenPipeWriter;
    impl std::io::Write for BrokenPipeWriter {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "closed pipe",
            ))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn event_output_stops_cleanly_on_broken_pipe() {
        assert!(matches!(
            emit_event_line(&mut BrokenPipeWriter, "{}"),
            EmitOutcome::BrokenPipe
        ));
        let mut ok = Vec::new();
        assert!(matches!(
            emit_event_line(&mut ok, "{\"seq\":1}"),
            EmitOutcome::Written
        ));
        assert_eq!(ok, b"{\"seq\":1}\n");
    }

    struct OfflineTestDir(PathBuf);
    impl OfflineTestDir {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let path = env::temp_dir().join(format!(
                "zach-offline-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for OfflineTestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    struct OfflineUnits {
        listed: bool,
        exact: bool,
        fail: bool,
    }
    impl zach::v2::runner::UnitController for OfflineUnits {
        fn inspect(&self, _: &str) -> Result<zach::v2::runner::UnitObservation, String> {
            if self.fail {
                return Err("inspection uncertain".into());
            }
            Ok(zach::v2::runner::UnitObservation {
                load_state: if self.exact { "loaded" } else { "not-found" }.into(),
                active_state: "inactive".into(),
                sub_state: "dead".into(),
                ..Default::default()
            })
        }
        fn list_units(&self) -> Result<Vec<String>, String> {
            if self.fail && self.listed {
                return Err("enumeration uncertain".into());
            }
            Ok(if self.listed {
                vec!["zach-stage-synthetic.service".into()]
            } else {
                vec![]
            })
        }
        fn launch(&self, _: &zach::v2::runner::AttemptManifest) -> Result<(), String> {
            panic!("offline must not launch")
        }
        fn stop(&self, _: &str) -> Result<(), String> {
            panic!("offline must not stop")
        }
        fn reset_failed(&self, _: &str) -> Result<(), String> {
            panic!("offline must not reset")
        }
    }

    fn offline_entry_fixture(dir: &OfflineTestDir) -> (PathBuf, Vec<String>) {
        use std::os::unix::fs::PermissionsExt;
        let db = dir.0.join("zach-v2.sqlite3");
        let export = dir.0.join("export.json");
        let payload = r#"{"schema_version":2,"tasks":[{"id":"SYNTHETIC-CLI","repository":"zach","status":"Done","weight":"S","autonomous_consent":true}]}"#;
        fs::write(&export, payload).unwrap();
        fs::set_permissions(&export, fs::Permissions::from_mode(0o600)).unwrap();
        let mut store = V2Store::open(&db).unwrap();
        ingest_export_json(&mut store, payload).unwrap();
        let mut task = store.get_task("SYNTHETIC-CLI").unwrap().unwrap();
        task.status = "Queued for Merge".into();
        task.stages_completed = vec!["impl".into()];
        task.current_stage = Some("impl".into());
        task.active_attempt_id = Some("finished-cli".into());
        store.upsert_task(&task).unwrap();
        store.connection_mut().execute_batch("INSERT INTO stage_attempts(attempt_id,task_id,stage,model,effort,systemd_unit,started_epoch,ended_epoch,status,phase) VALUES('finished-cli','SYNTHETIC-CLI','impl','synthetic','low','zach-stage-finished-cli',1,2,'PASSED','COMPLETE'); INSERT INTO merge_queue(repo,task_id,pr_number,reviewed_sha,enqueued_epoch,state) VALUES('zach','SYNTHETIC-CLI',1,'sha',2,'FAILED'); ALTER TABLE stage_attempts DROP COLUMN phase; UPDATE daemon_meta SET value='2' WHERE key='schema_version'; PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
        drop(store);
        let args = vec![
            "--reconcile-finished-legacy".into(),
            "--export-file".into(),
            export.to_string_lossy().into_owned(),
            "--db".into(),
            db.to_string_lossy().into_owned(),
        ];
        (db, args)
    }
    fn assert_legacy_schema(db: &std::path::Path) {
        let conn =
            rusqlite::Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
                .unwrap();
        assert_eq!(
            conn.query_row(
                "SELECT count(*) FROM pragma_table_info('stage_attempts') WHERE name='phase'",
                [],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0
        );
    }

    #[test]
    fn offline_entry_preopen_failures_preserve_real_legacy_database_bytes_and_schema() {
        for case in [
            "lock",
            "enumeration",
            "exact-unit",
            "exact-error",
            "process",
            "process-error",
            "socket",
            "malformed-export",
            "path",
        ] {
            let dir = OfflineTestDir::new();
            let (db, mut args) = offline_entry_fixture(&dir);
            let bytes = fs::read(&db).unwrap();
            let socket = dir.0.join("zach.sock");
            let _held = if case == "lock" {
                Some(zach::v2::coordinator::DaemonLock::acquire(&dir.0).unwrap())
            } else {
                None
            };
            if case == "socket" {
                fs::write(&socket, "").unwrap();
            }
            if case == "malformed-export" {
                fs::write(&args[2], "not json").unwrap();
            }
            if case == "path" {
                let other = dir.0.join("other.sqlite3");
                fs::copy(&db, &other).unwrap();
                args[4] = other.to_string_lossy().into_owned();
            }
            let reached = std::cell::Cell::new(false);
            let result = reconcile_finished_legacy_in(
                &args,
                &dir.0,
                socket,
                |units, sockets| {
                    reached.set(true);
                    // This is the actual orchestration entry point: the native lock
                    // is already held and writable initialization has not occurred.
                    assert!(zach::v2::coordinator::DaemonLock::acquire(&dir.0).is_err());
                    assert_legacy_schema(&db);
                    assert_eq!(units, &["zach-stage-finished-cli".to_owned()]);
                    let controller = OfflineUnits {
                        listed: case == "enumeration",
                        exact: case == "exact-unit",
                        fail: matches!(case, "enumeration" | "exact-error"),
                    };
                    offline_absence_check(&controller, units, sockets)?;
                    let proc_dir = dir.0.join("proc");
                    if case == "process-error" {
                        return reject_zach_processes(&proc_dir, 999);
                    }
                    fs::create_dir(&proc_dir).unwrap();
                    if case == "process" {
                        let process = proc_dir.join("123");
                        fs::create_dir(&process).unwrap();
                        fs::write(process.join("comm"), "zachd\n").unwrap();
                        fs::write(process.join("cgroup"), "0::/user.slice\n").unwrap();
                    }
                    reject_zach_processes(&proc_dir, 999)
                },
                |_| panic!("failed preflight must not reach writable sync"),
            );
            assert!(result.is_err(), "{case}");
            assert_eq!(
                reached.get(),
                !matches!(case, "lock" | "malformed-export" | "path"),
                "{case}"
            );
            assert_eq!(
                fs::read(&db).unwrap(),
                bytes,
                "database bytes changed on {case}"
            );
            assert_legacy_schema(&db);
        }
    }

    #[test]
    fn offline_entry_success_routes_opt_in_and_holds_native_lock_through_sync() {
        let dir = OfflineTestDir::new();
        let (db, args) = offline_entry_fixture(&dir);
        let before = std::cell::Cell::new(false);
        let after = std::cell::Cell::new(false);
        let result = reconcile_finished_legacy_in(
            &args,
            &dir.0,
            dir.0.join("zach.sock"),
            |units, sockets| {
                before.set(true);
                assert!(zach::v2::coordinator::DaemonLock::acquire(&dir.0).is_err());
                assert_legacy_schema(&db);
                offline_absence_check(
                    &OfflineUnits {
                        listed: false,
                        exact: false,
                        fail: false,
                    },
                    units,
                    sockets,
                )?;
                // Path replacement after validation cannot replace the retained content.
                fs::remove_file(&args[2]).unwrap();
                fs::write(&args[2], "replacement is not JSON").unwrap();
                Ok(())
            },
            |store| {
                after.set(true);
                assert!(zach::v2::coordinator::DaemonLock::acquire(&dir.0).is_err());
                let task = store.get_task("SYNTHETIC-CLI").unwrap().unwrap();
                assert_eq!(task.status, "Done");
                assert!(task.active_attempt_id.is_none());
                assert_eq!(task.stages_completed, vec!["impl"]);
                assert_eq!(
                    store
                        .get_stage_attempt("finished-cli")
                        .unwrap()
                        .unwrap()
                        .phase,
                    "COMPLETE"
                );
                assert!(store.list_merge_queue(None).unwrap().is_empty());
                assert!(store.lifecycle_ops().unwrap().is_empty());
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(result.ingested_count, 1);
        assert!(before.get() && after.get());
        assert!(zach::v2::coordinator::DaemonLock::acquire(&dir.0).is_ok());
    }

    #[test]
    fn offline_sync_requires_explicit_unambiguous_local_export() {
        let args = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        for bad in [
            vec!["--reconcile-finished-legacy"],
            vec![
                "--reconcile-finished-legacy",
                "--export-file",
                "file",
                "--ws-task-bin",
                "bin",
            ],
            vec!["--export-file", "file"],
            vec![
                "--reconcile-finished-legacy",
                "--export-file",
                "file",
                "--export-file",
                "other",
            ],
        ] {
            assert!(offline_sync_options(&args(&bad)).is_err());
        }
        assert!(
            offline_sync_options(&args(&[
                "--reconcile-finished-legacy",
                "--export-file",
                "file"
            ]))
            .is_ok()
        );
    }

    #[test]
    fn offline_export_is_private_fresh_opened_content_without_path_following() {
        use std::os::unix::fs::PermissionsExt;
        let dir = OfflineTestDir::new();
        let path = dir.0.join("export.json");
        fs::write(&path, r#"{"schema_version":2,"tasks":[]}"#).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_private_export(&path).is_ok());
        let link = dir.0.join("link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(read_private_export(&link).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_private_export(&path).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        let old = std::time::SystemTime::now()
            - std::time::Duration::from_secs(OFFLINE_EXPORT_MAX_AGE_SECS + 2);
        file.set_times(fs::FileTimes::new().set_modified(old))
            .unwrap();
        assert!(read_private_export(&path).is_err());
        fs::write(&path, "not json").unwrap();
        assert!(read_private_export(&path).is_err());
    }

    #[test]
    fn offline_preflight_blocks_live_exact_units_sockets_and_uncertainty_without_db_writes() {
        let dir = OfflineTestDir::new();
        let db = dir.0.join("zach-v2.sqlite3");
        let conn = rusqlite::Connection::open(&db).unwrap();
        conn.execute_batch("CREATE TABLE stage_attempts(systemd_unit TEXT);")
            .unwrap();
        drop(conn);
        let bytes = fs::read(&db).unwrap();
        let socket = dir.0.join("zach.sock");
        let units = vec!["zach-stage-synthetic.service".into()];
        for check in [
            OfflineUnits {
                listed: true,
                exact: false,
                fail: false,
            },
            OfflineUnits {
                listed: false,
                exact: true,
                fail: false,
            },
            OfflineUnits {
                listed: false,
                exact: false,
                fail: true,
            },
        ] {
            assert!(offline_absence_check(&check, &units, std::slice::from_ref(&socket)).is_err());
            assert_eq!(fs::read(&db).unwrap(), bytes);
        }
        let safe = OfflineUnits {
            listed: false,
            exact: false,
            fail: false,
        };
        assert!(offline_absence_check(&safe, &units, std::slice::from_ref(&socket)).is_ok());
        fs::write(&socket, "").unwrap();
        assert!(offline_absence_check(&safe, &units, &[socket]).is_err());
        let lock = zach::v2::coordinator::DaemonLock::acquire(&dir.0).unwrap();
        assert!(zach::v2::coordinator::DaemonLock::acquire(&dir.0).is_err());
        drop(lock);
        assert_eq!(fs::read(&db).unwrap(), bytes);
    }

    #[test]
    fn offline_process_checks_use_identity_not_arguments_and_fail_closed() {
        let dir = OfflineTestDir::new();
        let pid = dir.0.join("123");
        fs::create_dir(&pid).unwrap();
        fs::write(pid.join("comm"), "zachd\n").unwrap();
        fs::write(pid.join("cgroup"), "0::/user.slice\n").unwrap();
        assert!(reject_zach_processes(&dir.0, 999).is_err());
        assert!(reject_zach_processes(&dir.0, 123).is_ok());
        fs::write(pid.join("comm"), "codex\n").unwrap();
        fs::write(
            pid.join("cgroup"),
            "0::/zach-workers.slice/worker.service\n",
        )
        .unwrap();
        assert!(reject_zach_processes(&dir.0, 999).is_err());
        fs::write(pid.join("cgroup"), "0::/user.slice\n").unwrap();
        assert!(reject_zach_processes(&dir.0, 999).is_ok());
        assert!(reject_zach_processes(&dir.0.join("missing"), 999).is_err());
    }

    #[test]
    fn default_bind_address_is_loopback() {
        assert_eq!(DEFAULT_BIND_ADDR, "127.0.0.1:8090");
    }

    #[test]
    fn ledger_is_the_only_public_webhook_operation() {
        assert_eq!(
            ledger::PUBLIC_WEBHOOK_OPERATIONS,
            &["governance.validate-ledger"]
        );
    }

    fn web_options(
        args: &[&str],
        daemon: bool,
        env: Option<&str>,
    ) -> Result<Option<GatewayConfig>, String> {
        let args = args.iter().map(|arg| (*arg).to_owned()).collect::<Vec<_>>();
        parse_gateway_options(&args, daemon, env)
    }

    #[test]
    fn gateway_cli_is_explicit_and_keeps_socket_and_bind_configuration() {
        let config = web_options(&[], false, None).unwrap().unwrap();
        assert_eq!(config.bind_addr.to_string(), "127.0.0.1:8096");
        assert!(
            web_options(&[], true, Some("0.0.0.0:9000"))
                .unwrap()
                .is_none()
        );
        assert!(
            web_options(
                &[
                    "--db",
                    "/tmp/example.sqlite",
                    "--socket",
                    "/tmp/control.sock",
                    "--once"
                ],
                true,
                None
            )
            .unwrap()
            .is_none()
        );
        let config = web_options(
            &[
                "--web",
                "--web-port",
                "8097",
                "--socket",
                "/tmp/control.sock",
            ],
            true,
            None,
        )
        .unwrap()
        .unwrap();
        assert_eq!(config.bind_addr.to_string(), "127.0.0.1:8097");
        assert_eq!(config.socket_path, PathBuf::from("/tmp/control.sock"));
        let config = web_options(&["--bind", "127.0.0.1:8098"], false, Some("0.0.0.0:9000"))
            .unwrap()
            .unwrap();
        assert_eq!(
            config.bind_addr.port(),
            8098,
            "explicit address overrides environment default"
        );
        let config = web_options(&["--web", "--web-bind", "[::1]:8099"], true, None)
            .unwrap()
            .unwrap();
        assert!(config.bind_addr.ip().is_loopback());
    }

    #[test]
    fn gateway_cli_rejects_invalid_exposure_and_ambiguous_options_before_startup() {
        for args in [
            vec!["--bind", "0.0.0.0:8096"],
            vec!["--bind", "[::]:8096"],
            vec!["--bind", "192.0.2.1:8096"],
            vec!["--bind", "127.0.0.1:0"],
            vec!["--bind", "localhost:8096"],
            vec!["--web-port", "0"],
            vec!["--web-port", "65536"],
            vec!["--web-port", "bad"],
            vec!["--web-port"],
            vec!["--socket"],
            vec!["--port", "8096", "--web-port", "8097"],
            vec!["--bind", "127.0.0.1:8096", "--web-port", "8097"],
            vec!["--socket", "/tmp/a", "--socket", "/tmp/b"],
            vec!["--db", "/tmp/no-gateway-database"],
            vec!["--unknown"],
        ] {
            assert!(
                web_options(&args, false, None).is_err(),
                "accepted {args:?}"
            );
        }
        for args in [
            vec!["--web-port", "8097"],
            vec!["--web-bind", "127.0.0.1:8097"],
            vec!["--web", "--web"],
            vec!["--once", "--once"],
            vec!["--db"],
            vec!["--socket", "--once"],
            vec!["--web", "--bind", "0.0.0.0:8096"],
            vec!["--unknown"],
        ] {
            assert!(web_options(&args, true, None).is_err(), "accepted {args:?}");
        }
        assert!(web_options(&[], false, Some("0.0.0.0:8096")).is_err());
        assert!(web_options(&[], false, Some("invalid")).is_err());
    }
    #[test]
    fn web_options_policy_validation_and_daemon_requires_web() {
        for daemon in [false, true] {
            let mut args = vec![
                "--web-allow-origin",
                "https://zach.shocker.cl",
                "--web-allow-origin",
                "http://[::1]:8096",
                "--web-allow-decision-kind",
                "merge_approval",
            ];
            if daemon {
                args.push("--web");
            }
            let config = web_options(&args, daemon, None).unwrap().unwrap();
            assert_eq!(config.allowed_origins.len(), 2);
            assert_eq!(config.allowed_decision_kinds, ["merge_approval"]);
            for bad in [
                vec!["--web-allow-origin", "*"],
                vec!["--web-allow-origin", "null"],
                vec!["--web-allow-origin", "https://a/"],
                vec![
                    "--web-allow-origin",
                    "https://a",
                    "--web-allow-origin",
                    "https://a",
                ],
                vec!["--web-allow-decision-kind", "UPPER"],
                vec![
                    "--web-allow-decision-kind",
                    "a",
                    "--web-allow-decision-kind",
                    "a",
                ],
            ] {
                let mut bad = bad;
                if daemon {
                    bad.push("--web");
                }
                assert!(web_options(&bad, daemon, None).is_err());
            }
            for (flag, count) in [
                ("--web-allow-origin", 17),
                ("--web-allow-decision-kind", 33),
            ] {
                let mut args = Vec::new();
                for i in 0..count {
                    args.push(flag.to_string());
                    args.push(if flag.ends_with("origin") {
                        format!("https://a{i}")
                    } else {
                        format!("kind{i}")
                    });
                }
                if daemon {
                    args.push("--web".into());
                }
                assert!(parse_gateway_options(&args, daemon, None).is_err());
            }
        }
        assert!(web_options(&["--web-allow-origin", "https://a"], true, None).is_err());
        assert!(web_options(&["--web-allow-decision-kind", "merge_approval"], true, None).is_err());
    }

    #[test]
    fn web_options_cf_access_cli_and_env_validation() {
        let config = parse_gateway_options_with_env(
            &[],
            false,
            None,
            Some("team.cloudflareaccess.com"),
            Some("aud-tag-123"),
            Some("op@example.com, backup@example.com"),
        )
        .unwrap()
        .unwrap();
        let cf = config.cf_access.unwrap();
        assert_eq!(cf.team_domain, "team.cloudflareaccess.com");
        assert_eq!(cf.aud, "aud-tag-123");
        assert_eq!(
            cf.allowed_emails,
            vec!["op@example.com", "backup@example.com"]
        );

        let args = vec![
            "--web".to_string(),
            "--web-cf-team-domain".to_string(),
            "TEAM.cloudflareaccess.com".to_string(),
            "--web-cf-aud".to_string(),
            "aud-cli".to_string(),
            "--web-cf-email".to_string(),
            "Cli@Example.com".to_string(),
        ];
        let daemon_cf = parse_gateway_options_with_env(&args, true, None, None, None, None)
            .unwrap()
            .unwrap()
            .cf_access
            .unwrap();
        assert_eq!(daemon_cf.team_domain, "team.cloudflareaccess.com");
        assert_eq!(daemon_cf.aud, "aud-cli");
        assert_eq!(daemon_cf.allowed_emails, vec!["cli@example.com"]);

        // Partial configuration fails closed
        assert!(
            parse_gateway_options_with_env(
                &[],
                false,
                None,
                Some("team.cloudflareaccess.com"),
                Some("aud-tag-123"),
                None,
            )
            .is_err()
        );

        // --web-cf-* in daemon mode without --web is rejected
        assert!(
            parse_gateway_options_with_env(
                &[
                    "--web-cf-team-domain".to_string(),
                    "team.cloudflareaccess.com".to_string(),
                ],
                true,
                None,
                None,
                None,
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn detailed_status_formatting_and_flags_preserve_summary_and_render_sections() {
        let mut store = V2Store::open_in_memory().unwrap();
        let mut active = zach::v2::store::TaskRecord {
            task_id: "ZACH-10".to_owned(),
            task_group: "ZACH".to_owned(),
            title: "Active session task".to_owned(),
            repository: "zach".to_owned(),
            github_repo: None,
            issue_number: None,
            weight: "M".to_owned(),
            status: "In Progress".to_owned(),
            worktree_path: None,
            branch: None,
            context_pack: zach::v2::store::ContextPackSpec {
                target_files: vec![zach::v2::store::TargetFileSpec {
                    path: "src/v2/store.rs".to_owned(),
                    ..Default::default()
                }],
                ..Default::default()
            },
            depends_on: vec![],
            required_stages: vec!["impl".to_owned()],
            stages_completed: vec![],
            current_stage: Some("impl".to_owned()),
            active_attempt_id: None,
            plan_base_sha: None,
            reviewed_sha: None,
            pr_number: None,
            executor: Some("session".to_owned()),
            autonomous_consent: true,
            retry_count: 0,
            next_retry_epoch: 0,
            lease_owner: None,
            lease_expires_epoch: None,
            memory: zach::v2::store::TaskMemory::default(),
            version: 1,
            updated_epoch: 0,
        };
        store.upsert_task(&active).unwrap();

        active.task_id = "ZACH-11".to_owned();
        active.status = "Ready".to_owned();
        active.executor = None;
        active.current_stage = None;
        active.title = "Waiting overlapping task".to_owned();
        store.upsert_task(&active).unwrap();

        let summary = store.status_summary().unwrap();
        let summary_line = format_summary_line(&summary);
        assert!(summary_line.contains("tasks=2"));
        assert!(summary_line.contains("in_progress=1"));

        let report = store.detailed_status(Some("ZACH")).unwrap();
        let formatted = format_detailed_status(&report);
        assert!(formatted.contains("Active (1):"));
        assert!(formatted.contains("ZACH-10"));
        assert!(formatted.contains("res=scoped_paths"));
        assert!(formatted.contains("Waiting (1):"));
        assert!(formatted.contains("ZACH-11"));
        assert!(formatted.contains("wait=path_conflict:ZACH-10:src/v2/store.rs"));

        assert!(
            store
                .acquire_path_locks("zach", &["*".to_owned()], "ZACH-10")
                .unwrap()
        );
        let with_locks = store.detailed_status(Some("ZACH")).unwrap();
        let formatted_with_locks = format_detailed_status(&with_locks);
        assert!(formatted_with_locks.contains("Path locks (1):"));
        assert!(formatted_with_locks.contains("zach             ZACH-10    path=*"));

        let json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&with_locks).unwrap()).unwrap();
        assert_eq!(json["active_tasks"][0]["task_id"], "ZACH-10");
        assert_eq!(
            json["waiting_tasks"][0]["wait_reason"],
            "repo_locked:ZACH-10"
        );
        assert_eq!(json["path_locks"][0]["task_id"], "ZACH-10");

        active.status = "Backlog".into();
        active.autonomous_consent = false;
        store.sync_task(&active).unwrap();
        store
            .open_decision(
                "wait-11",
                &active.task_id,
                &active.task_group,
                "failure",
                "Retry?",
                &["Retry stage".into()],
                None,
                "failure context",
                None,
            )
            .unwrap();
        let report = store.detailed_status(Some("ZACH")).unwrap();
        let text = format_detailed_status(&report);
        assert!(text.contains("Effective: In Progress · GitHub: unknown"));
        assert!(text.contains(
            "Effective: Blocked · GitHub: Backlog · Decision: wait-11 · wait=awaiting_consent"
        ));
        let json = serde_json::to_value(&report).unwrap();
        assert_eq!(json["waiting_tasks"][0]["status"], "Blocked");
        assert_eq!(json["waiting_tasks"][0]["board_status"], "Backlog");
        assert_eq!(json["waiting_tasks"][0]["open_decision_id"], "wait-11");
        assert_eq!(json["waiting_tasks"][0]["wait_reason"], "awaiting_consent");
    }

    #[test]
    fn cli_cooldown_list_and_clear_work_offline_via_store_fallback() {
        let dir = OfflineTestDir::new();
        let db_path = dir.0.join("zach.db");
        let sock_path = dir.0.join("missing.sock");
        {
            let mut store = V2Store::open(&db_path).unwrap();
            let future = zach::v2::now_epoch() + 1800;
            store
                .upsert_provider_cooldown("openai-sol", future, "usage limit")
                .unwrap();
            store
                .upsert_provider_cooldown("gemini-agy", future + 60, "429")
                .unwrap();
        }
        let args = vec![
            "--db".to_owned(),
            db_path.to_string_lossy().into_owned(),
            "--socket".to_owned(),
            sock_path.to_string_lossy().into_owned(),
        ];
        let listed = cooldown_list_with_fallback(&args).unwrap();
        assert_eq!(listed.len(), 2);

        let clear_args = vec![
            "openai-sol".to_owned(),
            "--db".to_owned(),
            db_path.to_string_lossy().into_owned(),
            "--socket".to_owned(),
            sock_path.to_string_lossy().into_owned(),
        ];
        let family = extract_clear_family(&clear_args).unwrap();
        assert_eq!(family.as_deref(), Some("openai-sol"));
        assert_eq!(
            cooldown_clear_with_fallback(&clear_args, family).unwrap(),
            1
        );
        assert_eq!(cooldown_list_with_fallback(&args).unwrap().len(), 1);

        let clear_all_args = vec![
            "--all".to_owned(),
            "--db".to_owned(),
            db_path.to_string_lossy().into_owned(),
            "--socket".to_owned(),
            sock_path.to_string_lossy().into_owned(),
        ];
        let all_family = extract_clear_family(&clear_all_args).unwrap();
        assert_eq!(all_family, None);
        assert_eq!(
            cooldown_clear_with_fallback(&clear_all_args, all_family).unwrap(),
            1
        );
        assert!(cooldown_list_with_fallback(&args).unwrap().is_empty());
    }

    #[test]
    fn zach_audit_cli_args_and_json_output_match_governance_validate_audit_digest_contract() {
        let parsed = parse_v2_audit_args(&[
            "ZACH-072".to_owned(),
            "--json".to_owned(),
            "--db".to_owned(),
            "/tmp/test.sqlite3".to_owned(),
        ])
        .expect("parse valid audit args");
        assert_eq!(parsed.0, "ZACH-072");
        assert_eq!(parsed.1, Some(PathBuf::from("/tmp/test.sqlite3")));

        assert!(parse_v2_audit_args(&["ZACH-072".to_owned()]).is_err());
        assert!(parse_v2_audit_args(&["--json".to_owned()]).is_err());
        assert!(
            parse_v2_audit_args(&[
                "ZACH-072".to_owned(),
                "--json".to_owned(),
                "--bogus".to_owned(),
            ])
            .is_err()
        );
        assert!(
            parse_v2_audit_args(&[
                "ZACH-072".to_owned(),
                "EXTRA".to_owned(),
                "--json".to_owned(),
            ])
            .is_err()
        );

        let dir = OfflineTestDir::new();
        let db_path = dir.0.join("audit-cli.sqlite3");
        let mut store = V2Store::open(&db_path).expect("open store");
        let task = zach::v2::store::TaskRecord {
            task_id: "ZACH-072".to_owned(),
            task_group: "zach".to_owned(),
            title: "Extract audit digest".to_owned(),
            repository: "zach".to_owned(),
            github_repo: Some("shockerqt/zach".to_owned()),
            issue_number: Some(146),
            weight: "M".to_owned(),
            status: "Done".to_owned(),
            worktree_path: None,
            branch: None,
            context_pack: zach::v2::store::ContextPackSpec::default(),
            depends_on: vec![],
            required_stages: vec![
                "plan".to_owned(),
                "plan-review".to_owned(),
                "impl".to_owned(),
                "pr-review".to_owned(),
            ],
            stages_completed: vec![
                "plan".to_owned(),
                "plan-review".to_owned(),
                "impl".to_owned(),
                "pr-review".to_owned(),
            ],
            current_stage: None,
            active_attempt_id: None,
            plan_base_sha: None,
            reviewed_sha: Some("abc1234".to_owned()),
            pr_number: Some(155),
            executor: Some("zach".to_owned()),
            autonomous_consent: true,
            retry_count: 1,
            next_retry_epoch: 0,
            lease_owner: None,
            lease_expires_epoch: None,
            memory: zach::v2::store::TaskMemory {
                review_rework_count: 1,
                ..Default::default()
            },
            version: 1,
            updated_epoch: 1_700_000_100,
        };
        store.upsert_task(&task).unwrap();
        store
            .record_stage_attempt(&zach::v2::store::StageAttemptRecord {
                attempt_id: "att-cli-1".to_owned(),
                task_id: "ZACH-072".to_owned(),
                stage: "impl".to_owned(),
                model: "gpt-6.1-sol".to_owned(),
                effort: "medium".to_owned(),
                systemd_unit: None,
                invocation_id: None,
                started_epoch: 1_700_000_010,
                ended_epoch: Some(1_700_000_050),
                status: "FAILED".to_owned(),
                failure_class: Some("semantic".to_owned()),
                summary: Some("prompt: api_key=sk-1234567890abcdefghij123456 test fail".to_owned()),
                input_tokens: Some(1200),
                output_tokens: Some(300),
                total_tokens: Some(1500),
                sha_before: None,
                sha_after: None,
                phase: "COMPLETE".to_owned(),
                last_liveness_epoch: 1_700_000_050,
                last_output_bytes: 0,
                last_cpu_usage_usec: None,
                control_group: None,
                exit_code: Some(1),
                exit_code_kind: Some("exited".to_owned()),
                retry_generation: 0,
            })
            .unwrap();
        store
            .record_attempt_audit(&zach::v2::store::AttemptAuditRecord {
                attempt_id: "att-cli-1".to_owned(),
                task_id: "ZACH-072".to_owned(),
                stage: "impl".to_owned(),
                turn_count: 3,
                tool_call_count: 7,
                tool_error_count: 2,
                edit_compile_fail_loops: 1,
                redundant_read_count: 1,
                cached_input_tokens: Some(400),
                reasoning_tokens: Some(100),
                check_divergence: true,
                error_code: Some("check_failed".to_owned()),
                created_epoch: 1_700_000_050,
            })
            .unwrap();

        let digest = zach::v2::audit::build_task_audit_digest(&store, "ZACH-072")
            .expect("build task audit digest");
        let val = zach::v2::audit::validate_task_audit_digest(&digest)
            .expect("validate digest against TASK_AUDIT_DIGEST v1");
        let obj = val.as_object().unwrap();
        for key in obj.keys() {
            assert!(
                zach::v2::audit::AUDIT_DIGEST_ALLOWED_KEYS.contains(&key.as_str()),
                "unexpected digest key: {key}"
            );
        }
        assert_eq!(obj["schema_version"], 1);
        assert_eq!(obj["task_id"], "ZACH-072");
        assert_eq!(obj["executor"], "zach");
        assert_eq!(obj["stage_attempts_count"], 1);
        assert_eq!(obj["rework_count"], 1);
        assert_eq!(obj["retry_count"], 1);
        assert_eq!(obj["tool_error_count"], 2);
        assert_eq!(obj["edit_compile_fail_loops"], 1);
        assert_eq!(obj["check_divergence"], true);

        let tu = obj["token_usage"].as_object().unwrap();
        assert_eq!(tu.len(), 3);
        assert_eq!(tu["input_tokens"], 1200);
        assert_eq!(tu["output_tokens"], 300);
        assert_eq!(tu["total_tokens"], 1500);

        let sigs = obj["error_signatures"].as_array().unwrap();
        assert!(!sigs.is_empty() && sigs.len() <= 10);
        for sig in sigs {
            let s = sig.as_str().unwrap();
            assert!(!s.is_empty() && s.chars().count() <= 160);
            assert!(!s.contains("sk-1234567890"));
            assert!(!s.to_ascii_lowercase().starts_with("prompt:"));
        }
    }
}
