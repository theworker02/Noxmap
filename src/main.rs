use noxmap::api::serve_loopback;
use noxmap::baseline::{ExpectedState, evaluate, load as load_baseline};
use noxmap::discovery::{HostStatus, discover};
use noxmap::fingerprint::infer_from_services;
use noxmap::monitoring::diff;
use noxmap::report;
use noxmap::scanner::{PortState, exclude_ports, parse_ports, top_tcp_ports};
use noxmap::scripting::{parse_script, run_script};
use noxmap::storage::SnapshotStore;
use noxmap::targets::{
    apply_exclusions, exclusions_from_file, expand_cidr, expand_target_specs, targets_from_file,
};
use noxmap::topology::{SystemTopologyProvider, TopologyProvider};
use noxmap::{ScanOptions, ScanPolicy, Scanner};
use std::env;
use std::fmt::Write as _;
use std::io::Write as _;
use std::thread;
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReportFormat {
    Normal,
    Xml,
    Grepable,
    Json,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CompatMode {
    #[default]
    Connect,
    Discovery,
    List,
}

#[derive(Default)]
struct CompatConfig {
    targets: Vec<String>,
    inventory: Option<String>,
    options: ScanOptions,
    policy: ScanPolicy,
    output: Option<(String, ReportFormat)>,
    output_all_prefix: Option<String>,
    exclusions: Vec<String>,
    excluded_ports: Vec<u16>,
    mode: CompatMode,
    only_open: bool,
    append_output: bool,
    show_reasons: bool,
}

fn main() {
    if let Err(error) = run() {
        eprintln!("error: {error}");
        std::process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let mut args = env::args().skip(1);
    let command = args.next().unwrap_or_else(|| "help".into());
    if matches!(command.as_str(), "help" | "--help" | "-h") {
        print_help();
        return Ok(());
    }
    execute_command(command, args.collect())
}

fn execute_command(command: String, command_args: Vec<String>) -> Result<(), String> {
    let mut args = command_args.into_iter();
    match command.as_str() {
        "scan" | "watch" => {
            let command_args = args.collect::<Vec<_>>();
            let (targets, scan_args) = command_targets(&command_args)?;
            if command == "watch" && targets.len() != 1 {
                return Err(
                    "watch accepts exactly one resolved target; run a separate watch per host"
                        .into(),
                );
            }
            let (options, policy, state_dir, json, interval) =
                scan_arguments(scan_args.into_iter())?;
            for target in targets {
                scan_or_watch(
                    &command,
                    &target,
                    &options,
                    policy,
                    state_dir.clone(),
                    json,
                    interval,
                )?;
            }
            Ok(())
        }
        "fingerprint" => {
            let target = args.next().ok_or("a target is required")?;
            let (options, policy, ..) = scan_arguments(args)?;
            let result = infer_from_services(&Scanner::new(policy).scan(&target, &options)?);
            println!(
                "{}",
                result
                    .guess
                    .unwrap_or_else(|| "No conservative OS identification available".into())
            );
            for evidence in result.evidence {
                println!(
                    "  [{}%] {}",
                    evidence.confidence_percent, evidence.observation
                );
            }
            Ok(())
        }
        "topology" => {
            let target = args.next().ok_or("a target is required")?;
            let path = SystemTopologyProvider::default().trace(&target)?;
            println!("topology: {}", path.target);
            for hop in path.hops {
                println!(
                    "  {:>2}  {}",
                    hop.ttl,
                    hop.address.unwrap_or_else(|| "*".into())
                );
            }
            Ok(())
        }
        "discover" => {
            let target = args.next().ok_or("a target or IP CIDR is required")?;
            let (options, policy, ..) = scan_arguments(args)?;
            for target in expand_cidr(&target, 256)? {
                let result = discover(&Scanner::new(policy), &target, options.ports.clone())?;
                let status = match result.status {
                    HostStatus::Responsive => "up",
                    HostStatus::NoResponse => "no-response",
                    HostStatus::Unknown => "unknown",
                };
                println!("{:<15} {:<12} {}", result.target, status, result.evidence);
            }
            Ok(())
        }
        "diff" => handle_diff(args),
        "audit" => handle_audit(args),
        "script" => {
            let script_path = args.next().ok_or("a .nox script path is required")?;
            let target = args.next().ok_or("a target is required")?;
            let (options, policy, ..) = scan_arguments(args)?;
            let source = std::fs::read_to_string(script_path)
                .map_err(|error| format!("could not read script: {error}"))?;
            let script = parse_script(&source)?;
            let finding = run_script(&script, &Scanner::new(policy).scan(&target, &options)?);
            println!(
                "{}: {} — {}",
                finding.script_id,
                if finding.passed { "passed" } else { "failed" },
                finding.message
            );
            Ok(())
        }
        "api" => {
            let port = args.next().map_or(Ok(8421), |value| {
                value.parse().map_err(|_| "API port must be a number")
            })?;
            let store = SnapshotStore::open(".noxmap")?;
            serve_loopback(port, ScanPolicy::default(), &store)
        }
        _ => compat_scan(command, args.collect()),
    }
}

fn handle_diff(arguments: impl Iterator<Item = String>) -> Result<(), String> {
    let mut arguments = arguments;
    let target = arguments.next().ok_or("a target is required")?;
    let state_dir = diff_arguments(arguments)?;
    let history = SnapshotStore::open(state_dir)?.history(&target)?;
    if history.len() < 2 {
        return Err("diff requires at least two saved snapshots for the target".into());
    }
    let previous = &history[history.len() - 2];
    let current = &history[history.len() - 1];
    let changes = diff(previous, current);
    if changes.is_empty() {
        println!("no port changes between the two latest snapshots for {target}");
    } else {
        println!("Noxmap snapshot diff for {target}");
        for change in changes {
            println!("  {}/tcp {:?}", change.port, change.kind);
        }
    }
    Ok(())
}

fn handle_audit(arguments: impl Iterator<Item = String>) -> Result<(), String> {
    let mut arguments = arguments;
    let baseline_path = arguments.next().ok_or("a baseline path is required")?;
    let (policy, timeout, concurrency) = audit_arguments(arguments)?;
    let baseline = load_baseline(std::path::Path::new(&baseline_path))?;
    let mut options = baseline.scan_options();
    options.timeout = timeout;
    options.concurrency = concurrency;
    let snapshot = Scanner::new(policy).scan(&baseline.target, &options)?;
    let violations = evaluate(&baseline, &snapshot);
    if violations.is_empty() {
        println!("baseline passed for {}", baseline.target);
        return Ok(());
    }
    println!("baseline drift for {}", baseline.target);
    for violation in violations {
        let expected = match violation.expected {
            ExpectedState::Open => "open",
            ExpectedState::Closed => "closed",
        };
        println!(
            "  {}/tcp expected {expected}, observed {}",
            violation.port,
            report::state_name(&violation.observed)
        );
    }
    Err("baseline audit found drift".into())
}

fn audit_arguments(
    arguments: impl Iterator<Item = String>,
) -> Result<(ScanPolicy, Duration, usize), String> {
    let mut policy = ScanPolicy::default();
    let mut timeout = Duration::from_millis(800);
    let mut concurrency = 32;
    let mut arguments = arguments;
    while let Some(flag) = arguments.next() {
        match flag.as_str() {
            "--allow-public" => policy.allow_public = true,
            "--timeout-ms" => {
                timeout = Duration::from_millis(
                    arguments
                        .next()
                        .ok_or("--timeout-ms requires a value")?
                        .parse()
                        .map_err(|_| "timeout must be a number")?,
                );
            }
            "--concurrency" => {
                concurrency = arguments
                    .next()
                    .ok_or("--concurrency requires a value")?
                    .parse()
                    .map_err(|_| "concurrency must be a number")?;
            }
            _ => return Err(format!("unknown audit option: {flag}")),
        }
    }
    Ok((policy, timeout, concurrency))
}

fn diff_arguments(arguments: impl Iterator<Item = String>) -> Result<String, String> {
    let mut state_dir = ".noxmap".to_string();
    let mut arguments = arguments;
    while let Some(flag) = arguments.next() {
        match flag.as_str() {
            "--state-dir" => state_dir = arguments.next().ok_or("--state-dir requires a value")?,
            _ => return Err(format!("unknown diff option: {flag}")),
        }
    }
    Ok(state_dir)
}

/// Splits scan options from target specifications, bounded IPv4/IPv6 CIDRs, or a Nmap-style
/// newline-delimited inventory supplied by `-iL`.
fn command_targets(tokens: &[String]) -> Result<(Vec<String>, Vec<String>), String> {
    let mut positional = Vec::new();
    let mut list_file = None;
    let mut exclusions = Vec::new();
    let mut scan_args = Vec::new();
    let mut index = 0;
    while index < tokens.len() {
        match tokens[index].as_str() {
            "-iL" | "--input-list" => {
                index += 1;
                let path = tokens.get(index).ok_or("-iL requires a file path")?;
                if list_file.replace(path.clone()).is_some() {
                    return Err("only one -iL inventory is supported per invocation".into());
                }
            }
            "--exclude" => {
                index += 1;
                exclusions.push(
                    tokens
                        .get(index)
                        .ok_or("--exclude requires an expression")?
                        .clone(),
                );
            }
            "--excludefile" => {
                index += 1;
                exclusions.extend(exclusions_from_file(std::path::Path::new(
                    tokens
                        .get(index)
                        .ok_or("--excludefile requires a file path")?,
                ))?);
            }
            "--ports" | "--top-ports" | "--exclude-ports" | "--timeout-ms" | "--concurrency"
            | "--interval-secs" | "--state-dir" => {
                scan_args.push(tokens[index].clone());
                index += 1;
                scan_args.push(
                    tokens
                        .get(index)
                        .ok_or("scan option requires a value")?
                        .clone(),
                );
            }
            value if value.starts_with('-') => scan_args.push(value.to_string()),
            value => positional.push(value.to_string()),
        }
        index += 1;
    }
    let mut targets = if let Some(path) = list_file {
        targets_from_file(std::path::Path::new(&path), 256)?
    } else {
        Vec::new()
    };
    if !positional.is_empty() {
        let remaining = 256_usize
            .checked_sub(targets.len())
            .ok_or("target list exceeds the Noxmap limit of 256")?;
        targets.extend(expand_target_specs(&positional, remaining)?);
    }
    if targets.is_empty() {
        return Err("a target or -iL inventory is required".into());
    }
    Ok((apply_exclusions(targets, &exclusions)?, scan_args))
}

fn compat_scan(first: String, rest: Vec<String>) -> Result<(), String> {
    let mut tokens = vec![first];
    tokens.extend(rest);
    let config = parse_compat_config(&tokens)?;
    let targets = compat_targets(&config)?;
    if config.mode == CompatMode::List && config.only_open {
        return Err("--open is not available for -sL target listing".into());
    }
    if config.mode == CompatMode::Discovery && config.only_open {
        return Err("--open is only available for TCP connect scans, not -sn discovery".into());
    }
    validate_append_output(&config)?;
    if let Some(prefix) = &config.output_all_prefix {
        if config.mode == CompatMode::Discovery {
            return Err("-oA is not available for -sn yet; use -oN or -oG".into());
        }
        if config.mode == CompatMode::List {
            write_all_target_list_reports(prefix, &targets)?;
            println!("wrote Noxmap target list bundle with prefix {prefix}");
            return Ok(());
        }
        let snapshots = targets
            .iter()
            .map(|target| Scanner::new(config.policy).scan(target, &config.options))
            .collect::<Result<Vec<_>, _>>()?;
        let snapshots = visible_snapshots(&snapshots, config.only_open);
        write_all_reports(prefix, &snapshots)?;
        println!("wrote Noxmap report bundle with prefix {prefix}");
        return Ok(());
    }
    let rendered = if config.mode == CompatMode::List {
        render_target_list_reports(&config, &targets)
    } else if config.mode == CompatMode::Discovery {
        render_discovery_reports(&config, &targets)?
    } else {
        render_compat_reports(&config, &targets)?
    };
    if let Some((path, _)) = config.output {
        write_report(&path, &rendered, config.append_output)?;
    } else {
        print!("{rendered}");
    }
    Ok(())
}

// The flags intentionally stay in one explicit parser so unsupported
// compatibility options fail clearly instead of falling through to a scan.
#[allow(clippy::too_many_lines)]
fn parse_compat_config(tokens: &[String]) -> Result<CompatConfig, String> {
    let mut config = CompatConfig::default();
    config.options.identify_services = false;
    let mut index = 0;
    while index < tokens.len() {
        match tokens[index].as_str() {
            "-sT" | "--connect" => {}
            "-sn" | "--host-discovery" => set_compat_mode(&mut config, CompatMode::Discovery)?,
            "-sL" | "--list-targets" => set_compat_mode(&mut config, CompatMode::List)?,
            "-sV" | "--service-version" => config.options.identify_services = true,
            "--open" => config.only_open = true,
            "--reason" => config.show_reasons = true,
            "--append-output" => config.append_output = true,
            "-F" | "--fast" => config.options.ports = top_tcp_ports(100)?,
            "--top-ports" => {
                index += 1;
                let count = tokens
                    .get(index)
                    .ok_or("--top-ports requires a count")?
                    .parse()
                    .map_err(|_| "--top-ports must be a number")?;
                config.options.ports = top_tcp_ports(count)?;
            }
            "-p" | "--ports" => {
                index += 1;
                config.options.ports =
                    parse_ports(tokens.get(index).ok_or("-p requires a value")?)?;
            }
            "--exclude-ports" => {
                index += 1;
                config.excluded_ports.extend(parse_ports(
                    tokens
                        .get(index)
                        .ok_or("--exclude-ports requires a value")?,
                )?);
            }
            "-oN" => {
                index += 1;
                set_single_output(
                    &mut config,
                    tokens.get(index).ok_or("-oN requires a file path")?.clone(),
                    ReportFormat::Normal,
                )?;
            }
            "-oX" => {
                index += 1;
                set_single_output(
                    &mut config,
                    tokens.get(index).ok_or("-oX requires a file path")?.clone(),
                    ReportFormat::Xml,
                )?;
            }
            "-oG" => {
                index += 1;
                set_single_output(
                    &mut config,
                    tokens.get(index).ok_or("-oG requires a file path")?.clone(),
                    ReportFormat::Grepable,
                )?;
            }
            "-oJ" => {
                index += 1;
                set_single_output(
                    &mut config,
                    tokens.get(index).ok_or("-oJ requires a file path")?.clone(),
                    ReportFormat::Json,
                )?;
            }
            "-oA" => {
                index += 1;
                if config.output.is_some() || config.output_all_prefix.is_some() {
                    return Err("choose exactly one of -oN, -oX, -oG, -oJ, or -oA".into());
                }
                config.output_all_prefix = Some(
                    tokens
                        .get(index)
                        .ok_or("-oA requires a file prefix")?
                        .clone(),
                );
            }
            "-iL" => {
                index += 1;
                config.inventory =
                    Some(tokens.get(index).ok_or("-iL requires a file path")?.clone());
            }
            "--exclude" => {
                index += 1;
                config.exclusions.push(
                    tokens
                        .get(index)
                        .ok_or("--exclude requires an expression")?
                        .clone(),
                );
            }
            "--excludefile" => {
                index += 1;
                config
                    .exclusions
                    .extend(exclusions_from_file(std::path::Path::new(
                        tokens
                            .get(index)
                            .ok_or("--excludefile requires a file path")?,
                    ))?);
            }
            "--allow-public" => config.policy.allow_public = true,
            "-sS" | "-sU" | "-O" | "-A" | "-Pn" => {
                return Err(format!(
                    "{} is not implemented by Noxmap yet; it is never silently substituted with another scan type",
                    tokens[index]
                ));
            }
            value if value.starts_with('-') => {
                return Err(format!("unsupported compatibility option: {value}"));
            }
            value => config.targets.push(value.to_string()),
        }
        index += 1;
    }
    if !config.excluded_ports.is_empty() {
        exclude_ports(&mut config.options.ports, &config.excluded_ports)?;
    }
    Ok(config)
}

fn compat_targets(config: &CompatConfig) -> Result<Vec<String>, String> {
    let mut targets = if let Some(path) = &config.inventory {
        targets_from_file(std::path::Path::new(&path), 256)?
    } else {
        Vec::new()
    };
    if !config.targets.is_empty() {
        let remaining = 256_usize
            .checked_sub(targets.len())
            .ok_or("target list exceeds the Noxmap limit of 256")?;
        targets.extend(expand_target_specs(&config.targets, remaining)?);
    }
    if targets.is_empty() {
        return Err("a target is required".into());
    }
    let targets = apply_exclusions(targets, &config.exclusions)?;
    Ok(targets)
}

fn set_single_output(
    config: &mut CompatConfig,
    path: String,
    format: ReportFormat,
) -> Result<(), String> {
    if config.output.is_some() || config.output_all_prefix.is_some() {
        return Err("choose exactly one of -oN, -oX, -oG, -oJ, or -oA".into());
    }
    config.output = Some((path, format));
    Ok(())
}

fn set_compat_mode(config: &mut CompatConfig, mode: CompatMode) -> Result<(), String> {
    if config.mode != CompatMode::Connect && config.mode != mode {
        return Err(
            "choose exactly one of TCP connect scanning, -sn host discovery, or -sL target listing"
                .into(),
        );
    }
    config.mode = mode;
    Ok(())
}

fn validate_append_output(config: &CompatConfig) -> Result<(), String> {
    if !config.append_output {
        return Ok(());
    }
    if config.output_all_prefix.is_some() {
        return Err("--append-output cannot be used with -oA because XML and JSON bundles must remain single documents".into());
    }
    match config.output.as_ref().map(|(_, format)| format) {
        Some(ReportFormat::Normal | ReportFormat::Grepable) => Ok(()),
        Some(ReportFormat::Xml | ReportFormat::Json) => Err(
            "--append-output supports only -oN or -oG; appending XML or JSON would create an invalid document".into(),
        ),
        None => Err("--append-output requires -oN or -oG".into()),
    }
}

fn write_report(path: &str, contents: &str, append: bool) -> Result<(), String> {
    if append {
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|error| format!("could not open report for append: {error}"))?;
        file.write_all(contents.as_bytes())
            .map_err(|error| format!("could not append report: {error}"))
    } else {
        std::fs::write(path, contents).map_err(|error| format!("could not write report: {error}"))
    }
}

fn write_all_reports(prefix: &str, snapshots: &[noxmap::ScanSnapshot]) -> Result<(), String> {
    let normal = snapshots.iter().map(report::normal).collect::<String>();
    let grepable = snapshots.iter().map(report::grepable).collect::<String>();
    let json = format!(
        "[{}]\n",
        snapshots
            .iter()
            .map(report::json)
            .collect::<Vec<_>>()
            .join(",")
    );
    for (suffix, contents) in [
        (".nmap", normal),
        (".xml", report::xml_many(snapshots)),
        (".grep", grepable),
        (".json", json),
    ] {
        std::fs::write(format!("{prefix}{suffix}"), contents)
            .map_err(|error| format!("could not write {suffix} report: {error}"))?;
    }
    Ok(())
}

fn write_all_target_list_reports(prefix: &str, targets: &[String]) -> Result<(), String> {
    for (suffix, contents) in [
        (".nmap", report::target_list_normal(targets)),
        (".xml", report::target_list_xml(targets)),
        (".grep", report::target_list_grepable(targets)),
        (".json", report::target_list_json(targets)),
    ] {
        std::fs::write(format!("{prefix}{suffix}"), contents)
            .map_err(|error| format!("could not write {suffix} target list: {error}"))?;
    }
    Ok(())
}

fn render_target_list_reports(config: &CompatConfig, targets: &[String]) -> String {
    match config.output.as_ref().map(|(_, format)| format) {
        Some(ReportFormat::Xml) => report::target_list_xml(targets),
        Some(ReportFormat::Grepable) => report::target_list_grepable(targets),
        Some(ReportFormat::Json) => report::target_list_json(targets),
        _ => report::target_list_normal(targets),
    }
}

fn render_compat_reports(config: &CompatConfig, targets: &[String]) -> Result<String, String> {
    if config
        .output
        .as_ref()
        .is_some_and(|(_, format)| *format == ReportFormat::Json)
    {
        let snapshots = targets
            .iter()
            .map(|target| Scanner::new(config.policy).scan(target, &config.options))
            .collect::<Result<Vec<_>, _>>()?;
        let snapshots = visible_snapshots(&snapshots, config.only_open);
        return Ok(format!(
            "[{}]\n",
            snapshots
                .iter()
                .map(report::json)
                .collect::<Vec<_>>()
                .join(",")
        ));
    }
    let mut rendered = String::new();
    for target in targets {
        let snapshot = Scanner::new(config.policy).scan(target, &config.options)?;
        let snapshot = visible_snapshot(&snapshot, config.only_open);
        let report = match config.output.as_ref().map(|(_, format)| format) {
            Some(ReportFormat::Xml) => report::xml(&snapshot),
            Some(ReportFormat::Grepable) => report::grepable(&snapshot),
            Some(ReportFormat::Json) => unreachable!("JSON reports return above"),
            _ => report::normal_with_reasons(&snapshot, config.show_reasons),
        };
        rendered.push_str(&report);
    }
    Ok(rendered)
}

fn visible_snapshots(
    snapshots: &[noxmap::ScanSnapshot],
    only_open: bool,
) -> Vec<noxmap::ScanSnapshot> {
    snapshots
        .iter()
        .map(|snapshot| visible_snapshot(snapshot, only_open))
        .collect()
}

fn visible_snapshot(snapshot: &noxmap::ScanSnapshot, only_open: bool) -> noxmap::ScanSnapshot {
    let mut visible = snapshot.clone();
    if only_open {
        visible.ports.retain(|port| port.state == PortState::Open);
    }
    visible
}

fn render_discovery_reports(config: &CompatConfig, targets: &[String]) -> Result<String, String> {
    if config
        .output
        .as_ref()
        .is_some_and(|(_, format)| *format == ReportFormat::Xml)
    {
        return Err("-oX is not available for -sn yet; use -oN or -oG".into());
    }
    let scanner = Scanner::new(config.policy);
    let mut rendered = String::new();
    for target in targets {
        let result = discover(&scanner, target, config.options.ports.clone())?;
        let status = match result.status {
            HostStatus::Responsive => "up",
            HostStatus::NoResponse => "no-response",
            HostStatus::Unknown => "unknown",
        };
        if config
            .output
            .as_ref()
            .is_some_and(|(_, format)| *format == ReportFormat::Grepable)
        {
            let _ = writeln!(
                rendered,
                "Host: {}\tStatus: {status}\tEvidence: {}",
                result.target, result.evidence
            );
        } else {
            let _ = writeln!(
                rendered,
                "Noxmap host discovery for {}: {status} ({})",
                result.target, result.evidence
            );
        }
    }
    Ok(rendered)
}

fn scan_arguments(
    arguments: impl Iterator<Item = String>,
) -> Result<(ScanOptions, ScanPolicy, String, bool, u64), String> {
    let mut options = ScanOptions::default();
    let mut policy = ScanPolicy::default();
    let mut state_dir = ".noxmap".into();
    let mut json = false;
    let mut interval = 60;
    let mut excluded_ports = Vec::new();
    let mut args = arguments;
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--ports" => {
                options.ports = parse_ports(&args.next().ok_or("--ports requires a value")?)?;
            }
            "--top-ports" => {
                let count = args
                    .next()
                    .ok_or("--top-ports requires a count")?
                    .parse()
                    .map_err(|_| "--top-ports must be a number")?;
                options.ports = top_tcp_ports(count)?;
            }
            "--exclude-ports" => {
                excluded_ports.extend(parse_ports(
                    &args.next().ok_or("--exclude-ports requires a value")?,
                )?);
            }
            "--timeout-ms" => {
                options.timeout = Duration::from_millis(
                    args.next()
                        .ok_or("--timeout-ms requires a value")?
                        .parse()
                        .map_err(|_| "timeout must be a number")?,
                );
            }
            "--concurrency" => {
                options.concurrency = args
                    .next()
                    .ok_or("--concurrency requires a value")?
                    .parse()
                    .map_err(|_| "concurrency must be a number")?;
            }
            "--interval-secs" => {
                interval = args
                    .next()
                    .ok_or("--interval-secs requires a value")?
                    .parse()
                    .map_err(|_| "interval must be a number")?;
            }
            "--state-dir" => state_dir = args.next().ok_or("--state-dir requires a value")?,
            "--allow-public" => policy.allow_public = true,
            "--json" => json = true,
            _ => return Err(format!("unknown option: {flag}")),
        }
    }
    if !excluded_ports.is_empty() {
        exclude_ports(&mut options.ports, &excluded_ports)?;
    }
    Ok((options, policy, state_dir, json, interval))
}

fn scan_or_watch(
    command: &str,
    target: &str,
    options: &ScanOptions,
    policy: ScanPolicy,
    state_dir: String,
    json: bool,
    interval: u64,
) -> Result<(), String> {
    let scanner = Scanner::new(policy);
    let store = SnapshotStore::open(state_dir)?;
    loop {
        let previous = store.latest(target)?;
        let result = scanner.scan(target, options)?;
        if json {
            println!("{}", report::json(&result));
        } else {
            print_human(&result);
        }
        if let Some(before) = &previous {
            for change in diff(before, &result) {
                println!("change: port {} {:?}", change.port, change.kind);
            }
        }
        store.append(&result)?;
        if command == "scan" {
            return Ok(());
        }
        thread::sleep(Duration::from_secs(interval));
    }
}

fn print_help() {
    println!(
        "Noxmap — local-first network inventory\n\nUSAGE:\n  noxmap scan <target...> [scan options]\n  noxmap scan -iL <inventory.txt> [scan options]\n  noxmap watch <target> [scan options] [--interval-secs 60]\n  noxmap diff <target> [--state-dir .noxmap]\n  noxmap audit <baseline.noxbaseline> [--allow-public]\n  noxmap fingerprint <target> [scan options]\n  noxmap topology <target>\n  noxmap script <file.nox> <target> [scan options]\n  noxmap api [loopback-port]\n  noxmap -sT <target...> [-p <ports>] [--open] [-oN|-oX|-oG|-oJ <file> | -oA <prefix>]\n  noxmap -sL <target...> [-iL <inventory>] [-oN|-oX|-oG|-oJ <file> | -oA <prefix>]\n\nSCAN OPTIONS: --ports 22,80,443 --timeout-ms 800 --concurrency 32 --state-dir .noxmap --json --allow-public\nTARGET INPUT: IPv4/IPv6 CIDRs and -iL inventories are bounded to 256 targets. Use --exclude <host-or-cidr> or --excludefile <path> to remove authorized inventory entries."
    );
}
fn print_human(snapshot: &noxmap::ScanSnapshot) {
    println!(
        "{} ({})",
        snapshot.target,
        snapshot
            .resolved_address
            .map_or_else(|| "unresolved".into(), |address| address.ip().to_string())
    );
    for port in &snapshot.ports {
        if port.state == PortState::Open {
            let service = port
                .service
                .as_ref()
                .map_or("unknown", |item| item.name.as_str());
            println!(
                "  {}/tcp open  {}  {} ms",
                port.port,
                service,
                port.latency_ms.unwrap_or_default()
            );
        }
    }
}
#[cfg(test)]
mod tests {
    use super::{
        CompatMode, command_targets, compat_targets, parse_compat_config,
        render_target_list_reports, scan_arguments, validate_append_output, visible_snapshot,
        write_report,
    };
    use noxmap::scanner::{PortResult, PortState, ScanSnapshot};

    #[test]
    fn accepts_bounded_cidr_as_a_scan_target() {
        let arguments = vec!["192.0.2.0/30".into(), "--ports".into(), "80,443".into()];
        let (targets, options) = command_targets(&arguments).expect("CIDR target should parse");
        assert_eq!(targets.len(), 4);
        assert_eq!(options, vec!["--ports", "80,443"]);
    }

    #[test]
    fn combines_positional_targets_and_inventory_semantics() {
        let arguments = vec![
            "127.0.0.1".into(),
            "::1".into(),
            "192.0.2.0/31".into(),
            "--ports".into(),
            "80".into(),
        ];
        let (targets, options) = command_targets(&arguments).expect("targets should parse");
        assert_eq!(targets, vec!["127.0.0.1", "::1", "192.0.2.0", "192.0.2.1"]);
        assert_eq!(options, vec!["--ports", "80"]);

        let config = parse_compat_config(&[
            "-sT".into(),
            "127.0.0.1".into(),
            "::1".into(),
            "-p".into(),
            "80".into(),
        ])
        .expect("compatibility targets should parse");
        assert_eq!(compat_targets(&config).unwrap(), vec!["127.0.0.1", "::1"]);
    }

    #[test]
    fn reads_nmap_style_input_list_without_mixing_targets() {
        let path = std::env::temp_dir().join(format!(
            "noxmap-input-{}-{}.txt",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock should be after Unix epoch")
                .as_nanos()
        ));
        std::fs::write(&path, "# authorized inventory\n192.0.2.10\n192.0.2.12\n")
            .expect("test inventory should be writable");
        let input = path.to_string_lossy().into_owned();
        let arguments = vec!["-iL".into(), input];
        let result = command_targets(&arguments);
        let _ = std::fs::remove_file(&path);
        assert_eq!(
            result.expect("inventory should parse").0,
            vec!["192.0.2.10", "192.0.2.12"]
        );
    }

    #[test]
    fn compatibility_version_detection_is_explicit_and_fast_profile_is_bounded() {
        let plain = parse_compat_config(&["-sT".into(), "127.0.0.1".into()])
            .expect("TCP connect command should parse");
        assert!(!plain.options.identify_services);

        let versioned =
            parse_compat_config(&["-sT".into(), "-sV".into(), "-F".into(), "127.0.0.1".into()])
                .expect("versioned fast command should parse");
        assert!(versioned.options.identify_services);
        assert_eq!(versioned.options.ports.len(), 100);
    }

    #[test]
    fn excludes_ports_after_cli_profile_selection() {
        let config = parse_compat_config(&[
            "-sT".into(),
            "-F".into(),
            "--exclude-ports".into(),
            "80,443".into(),
            "127.0.0.1".into(),
        ])
        .expect("fast profile exclusion should parse");
        assert_eq!(config.options.ports.len(), 98);
        assert!(!config.options.ports.contains(&80));
        assert!(!config.options.ports.contains(&443));

        let (options, ..) =
            scan_arguments(vec!["--exclude-ports".into(), "22,80".into()].into_iter())
                .expect("native port exclusion should parse");
        assert!(!options.ports.contains(&22));
        assert!(!options.ports.contains(&80));
    }

    #[test]
    fn compatibility_host_discovery_is_explicit() {
        let config = parse_compat_config(&[
            "-sn".into(),
            "-oG".into(),
            "discovery.grep".into(),
            "127.0.0.1".into(),
        ])
        .expect("host-discovery command should parse");
        assert_eq!(config.mode, CompatMode::Discovery);
        assert_eq!(
            config.output.expect("output should be present").0,
            "discovery.grep"
        );
        assert!(parse_compat_config(&["-sL".into(), "-sn".into(), "127.0.0.1".into()]).is_err());
    }

    #[test]
    fn compatibility_list_scan_is_connection_free_and_structured() {
        let config = parse_compat_config(&[
            "-sL".into(),
            "127.0.0.1".into(),
            "::1".into(),
            "-oJ".into(),
            "targets.json".into(),
        ])
        .expect("list scan should parse");
        assert_eq!(config.mode, CompatMode::List);
        let targets = compat_targets(&config).expect("list targets should expand");
        assert_eq!(
            render_target_list_reports(&config, &targets),
            "{\"schema\":1,\"mode\":\"list\",\"targets\":[\"127.0.0.1\",\"::1\"]}\n"
        );
    }

    #[test]
    fn compatibility_all_output_is_exclusive() {
        let config = parse_compat_config(&[
            "-sT".into(),
            "-oA".into(),
            "report".into(),
            "127.0.0.1".into(),
        ])
        .expect("bundle output should parse");
        assert_eq!(config.output_all_prefix.as_deref(), Some("report"));
        assert!(
            parse_compat_config(&[
                "-sT".into(),
                "-oA".into(),
                "report".into(),
                "-oJ".into(),
                "report.json".into(),
                "127.0.0.1".into()
            ])
            .is_err()
        );
    }

    #[test]
    fn appends_only_line_oriented_report_formats() {
        let normal = parse_compat_config(&[
            "-sT".into(),
            "127.0.0.1".into(),
            "-oN".into(),
            "report.nmap".into(),
            "--append-output".into(),
        ])
        .expect("normal append configuration should parse");
        assert!(normal.append_output);
        assert!(validate_append_output(&normal).is_ok());

        let json = parse_compat_config(&[
            "-sL".into(),
            "127.0.0.1".into(),
            "-oJ".into(),
            "report.json".into(),
            "--append-output".into(),
        ])
        .expect("JSON append configuration should parse before validation");
        assert!(validate_append_output(&json).is_err());

        let path = std::env::temp_dir().join(format!(
            "noxmap-append-{}-{}.txt",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock should be after Unix epoch")
                .as_nanos()
        ));
        let output_path = path.to_string_lossy();
        write_report(&output_path, "first\n", false).expect("initial report should write");
        write_report(&output_path, "second\n", true).expect("report should append");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "first\nsecond\n");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn compatibility_open_filter_keeps_only_open_ports() {
        let config = parse_compat_config(&[
            "-sT".into(),
            "--open".into(),
            "--reason".into(),
            "127.0.0.1".into(),
        ])
        .expect("open filter should parse");
        assert!(config.only_open);
        assert!(config.show_reasons);
        let visible = visible_snapshot(
            &ScanSnapshot {
                target: "loopback".into(),
                resolved_address: None,
                scanned_at_unix_ms: 0,
                ports: vec![
                    PortResult {
                        port: 22,
                        state: PortState::Open,
                        latency_ms: None,
                        service: None,
                    },
                    PortResult {
                        port: 23,
                        state: PortState::Closed,
                        latency_ms: None,
                        service: None,
                    },
                ],
            },
            true,
        );
        assert_eq!(visible.ports.len(), 1);
        assert_eq!(visible.ports[0].port, 22);
    }
}

