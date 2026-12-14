//! Aegis CLI
//!
//! Command-line interface for Aegis security scanning.

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

use aegis_cli::{
    adapter, benchmark, config, lean_audit, output, pattern_state, scanner, OutputFormat,
};

#[derive(Parser)]
#[command(name = "aegis")]
#[command(version = env!("CARGO_PKG_VERSION"))]
#[command(about = "Aegis - Security scanning for DevOps and CI/CD", long_about = None)]
struct Cli {
    /// Enable verbose output
    #[arg(short, long, global = true)]
    verbose: bool,

    /// Output format. A top-level flag: it goes before the subcommand
    /// (`aegis --format json scan .`) because `-f` is bound to `--file`
    /// on `scan` and top-level shorts must stay unique.
    #[arg(short, long, value_enum)]
    format: Option<OutputFormat>,

    /// Configuration profile: a built-in preset name (production, pipeline,
    /// development, mcp-integration) or a path to a JSON profile file.
    /// Flags given explicitly on the command line win over profile values.
    #[arg(short, long, global = true)]
    config: Option<String>,

    /// Suppress output except findings
    #[arg(short, long, global = true)]
    quiet: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan files or directories
    Scan {
        /// Path to scan
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Scan a single file
        #[arg(short, long, conflicts_with_all = ["env", "stdin", "diff", "staged"])]
        file: bool,

        /// Scan environment variables
        #[arg(short, long, conflicts_with_all = ["file", "stdin", "diff", "staged"])]
        env: bool,

        /// Scan from stdin
        #[arg(short, long, conflicts_with_all = ["file", "env", "diff", "staged"])]
        stdin: bool,

        /// Follow symbolic links
        #[arg(long)]
        follow_symlinks: bool,

        /// Categories to include
        #[arg(long)]
        categories: Option<String>,

        /// Severity threshold
        #[arg(long)]
        severity_threshold: Option<String>,

        /// Output file
        #[arg(long)]
        output_file: Option<PathBuf>,

        /// Filter out findings recorded in this baseline (JSON output from
        /// a previous --format json scan); exit code reflects new findings only
        #[arg(long)]
        baseline: Option<PathBuf>,

        /// Include disabled patterns in scan
        #[arg(long)]
        all: bool,

        /// Diff file to scan (only changed lines)
        #[arg(long, conflicts_with_all = ["file", "env", "stdin", "staged"])]
        diff: Option<PathBuf>,

        /// Scan the staged (index) content of the git repository instead
        /// of files on disk — pre-commit mode; `[path]` selects the
        /// repository and defaults to the current directory
        #[arg(long, conflicts_with_all = ["file", "env", "stdin", "diff"])]
        staged: bool,

        /// Comma-separated statistical anomaly detectors to run
        /// (comment-ratio-outlier, comment-concentration,
        /// identifier-diversity-outlier, file-size-outlier)
        #[arg(long)]
        anomaly_detectors: Option<String>,

        /// Disable the statistical anomaly layer entirely
        #[arg(long)]
        no_anomalies: bool,

        /// Detect copy-paste code clones and report them in the scan output
        /// (does not affect the exit code)
        #[arg(long)]
        detect_clones: bool,

        /// Classify a path so findings below it are reported at low
        /// severity; repeat the flag for more rules. The value is
        /// `GLOB=KIND`, where KIND is `docs` or `fixture`. Rules given here
        /// take precedence over the ones a profile supplies.
        #[arg(long = "classify-path", value_name = "GLOB=KIND")]
        classify_path: Vec<String>,
    },

    /// List patterns
    List {
        /// List only enabled patterns
        #[arg(long)]
        enabled: bool,

        /// List only disabled patterns
        #[arg(long)]
        disabled: bool,

        /// Filter by category
        #[arg(long)]
        category: Option<String>,
    },

    /// Enable a pattern
    Enable {
        /// Pattern name
        pattern: String,
    },

    /// Disable a pattern
    Disable {
        /// Pattern name
        pattern: String,
    },

    /// Update pattern bundle
    Update,

    /// Run benchmark comparison
    Benchmark {
        /// Path to scan
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Number of warmup runs
        #[arg(long, default_value = "1")]
        warmup: usize,

        /// Number of benchmark runs to average
        ///
        /// At least one run: there is nothing to average over zero runs, and
        /// the average would divide by zero. The count is parsed as `u64`
        /// because only the ranged parsers expose a lower bound.
        #[arg(long, default_value = "3", value_parser = clap::value_parser!(u64).range(1..))]
        runs: u64,

        /// Compare with Atheon-Enhanced if available
        #[arg(long)]
        compare: bool,
    },

    /// Audit Lean project configuration without running Lean or Lake
    Audit {
        #[command(subcommand)]
        command: AuditCommands,
    },

    /// Manage finding baselines
    Baseline {
        #[command(subcommand)]
        command: BaselineCommands,
    },

    /// Run the Control Center pre-pipeline adapter over a single work request
    Adapter {
        #[command(subcommand)]
        command: AdapterCommands,
    },
}

#[derive(Subcommand)]
enum BaselineCommands {
    /// Record findings from a complete scan, replacing the output atomically
    Refresh {
        /// Project or repository root
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Destination JSON baseline
        #[arg(long)]
        output: PathBuf,
    },
}

#[derive(Subcommand)]
enum AuditCommands {
    /// Inspect Lean project roots, toolchain/Lake metadata, and GitHub Actions evidence
    Lean {
        /// Project or repository root
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Require evidence (project, toolchain, manifest, ci-build, ci-test, ci-lint, axiom-audit)
        #[arg(long = "require", value_name = "CHECK")]
        required: Vec<String>,
    },
}

#[derive(Subcommand)]
enum AdapterCommands {
    /// Scan a single work request through the fail-closed adapter
    Scan {
        /// Stable identifier for the work request
        #[arg(long)]
        work_request_id: String,

        /// Source identifier (file path, PR number, etc.)
        #[arg(long)]
        source: String,

        /// Inline content to scan (mutually exclusive with --content-file)
        #[arg(
            long,
            required_unless_present = "content_file",
            conflicts_with = "content_file"
        )]
        content: Option<String>,

        /// Read the content from this file (mutually exclusive with --content)
        #[arg(long, required_unless_present = "content", conflicts_with = "content")]
        content_file: Option<PathBuf>,

        /// Persist redacted evidence records to this JSON path
        #[arg(long)]
        evidence_output: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // Initialize logging. `RUST_LOG` wins when set (the container images
    // set it); otherwise `-v` selects the debug level over the default
    // info level.
    let default_filter = if cli.verbose {
        "aegis=debug"
    } else {
        "aegis=info"
    };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_filter));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    match cli.command {
        Commands::Scan {
            path,
            file,
            env,
            stdin,
            follow_symlinks,
            categories,
            severity_threshold,
            output_file,
            baseline,
            all,
            diff,
            staged,
            anomaly_detectors,
            no_anomalies,
            detect_clones,
            classify_path,
        } => {
            // A `-c/--config` profile supplies defaults for flags the
            // operator did not set; explicit flags always win.
            let profile = cli
                .config
                .as_deref()
                .map(config::resolve_profile)
                .transpose()?;
            let format = cli
                .format
                .or_else(|| {
                    profile
                        .as_ref()
                        .map(|profile| OutputFormat::from(profile.output_format))
                })
                .unwrap_or(OutputFormat::Human);
            let categories = categories.or_else(|| {
                profile
                    .as_ref()
                    .and_then(|profile| profile.enabled_categories.as_ref())
                    .filter(|enabled| !enabled.is_empty())
                    .map(|enabled| enabled.join(","))
            });
            let severity_threshold = severity_threshold.or_else(|| {
                profile
                    .as_ref()
                    .and_then(|profile| profile.severity_threshold.clone())
            });
            // --no-anomalies wins over --anomaly-detectors; both fall back
            // to the profile's `anomaly_detectors` list when unset.
            let anomaly_detectors = if no_anomalies {
                if anomaly_detectors.is_some() {
                    anyhow::bail!("--no-anomalies conflicts with --anomaly-detectors");
                }
                Some(String::new())
            } else {
                anomaly_detectors.or_else(|| {
                    profile
                        .as_ref()
                        .and_then(|profile| profile.anomaly_detectors.as_ref())
                        .map(|detectors| detectors.join(","))
                })
            };
            // Path classifications come from the command line first and
            // from the profile second: the first rule that matches a path
            // wins, so an explicit rule overrides the profile's.
            let mut path_classes = config::parse_path_class_specs(&classify_path)?;
            if let Some(profile) = profile.as_ref() {
                for rule in &profile.path_classes {
                    rule.validate().map_err(|message| {
                        anyhow::anyhow!(
                            "invalid path class in profile `{}`: {message}",
                            profile.name
                        )
                    })?;
                }
                path_classes.extend(profile.path_classes.iter().cloned());
            }
            // The profile supplies defaults for the walk options and the
            // baseline, the same way it does for the categories and the
            // threshold: an explicit flag always wins.
            let (follow_symlinks, detect_clones, baseline) =
                merge_wire_options(follow_symlinks, detect_clones, baseline, profile.as_ref());
            scanner::run_scan(scanner::ScanOptions {
                path,
                scan_file: file,
                scan_env: env,
                scan_stdin: stdin,
                follow_symlinks,
                categories,
                severity_threshold,
                output_file,
                baseline,
                all,
                diff,
                staged,
                anomaly_detectors,
                detect_clones,
                path_classes,
                format,
                quiet: cli.quiet,
            })
            .await?;
        }
        Commands::List {
            enabled,
            disabled,
            category,
        } => {
            let state = pattern_state::load(&pattern_state::state_file()?)?;
            println!(
                "{}",
                output::list_patterns(enabled, disabled, category.as_deref(), &state)?
            );
        }
        Commands::Enable { pattern } => {
            let path = pattern_state::state_file()?;
            println!("{}", pattern_state::enable_pattern(&path, &pattern)?);
        }
        Commands::Disable { pattern } => {
            let path = pattern_state::state_file()?;
            println!("{}", pattern_state::disable_pattern(&path, &pattern)?);
        }
        Commands::Update => {
            scanner::update_bundle().await?;
        }
        Commands::Benchmark {
            path,
            warmup,
            runs,
            compare,
        } => {
            let runs = usize::try_from(runs).unwrap_or(usize::MAX);
            benchmark::run_benchmark(&benchmark::BenchmarkOptions {
                path,
                warmup,
                runs,
                compare,
            })?;
        }
        Commands::Audit {
            command: AuditCommands::Lean { path, required },
        } => {
            lean_audit::validate_requirements(&required)?;
            let json = match cli.format {
                None | Some(OutputFormat::Human) => false,
                Some(OutputFormat::Json) => true,
                Some(OutputFormat::Sarif | OutputFormat::Junit) => anyhow::bail!(
                    "SARIF and JUnit output are not supported for project audits; use --format human or --format json"
                ),
            };
            lean_audit::run(&path, json, &required)?;
        }
        Commands::Baseline {
            command:
                BaselineCommands::Refresh {
                    path,
                    output: destination,
                },
        } => {
            let profile = cli
                .config
                .as_deref()
                .map(config::resolve_profile)
                .transpose()?;
            let categories = profile
                .as_ref()
                .and_then(|profile| profile.enabled_categories.as_ref())
                .filter(|enabled| !enabled.is_empty())
                .map(|enabled| enabled.join(","));
            let severity_threshold = profile
                .as_ref()
                .and_then(|profile| profile.severity_threshold.clone());
            let anomaly_detectors = profile
                .as_ref()
                .and_then(|profile| profile.anomaly_detectors.as_ref())
                .map(|detectors| detectors.join(","));
            let path_classes = if let Some(profile) = profile.as_ref() {
                for rule in &profile.path_classes {
                    rule.validate().map_err(|message| {
                        anyhow::anyhow!(
                            "invalid path class in profile `{}`: {message}",
                            profile.name
                        )
                    })?;
                }
                profile.path_classes.clone()
            } else {
                Vec::new()
            };
            let result = scanner::refresh_baseline(&scanner::ScanOptions {
                path,
                scan_file: false,
                scan_env: false,
                scan_stdin: false,
                follow_symlinks: profile
                    .as_ref()
                    .is_some_and(|profile| profile.follow_symlinks),
                categories,
                severity_threshold,
                output_file: Some(destination.clone()),
                baseline: None,
                all: false,
                diff: None,
                staged: false,
                anomaly_detectors,
                detect_clones: profile
                    .as_ref()
                    .is_some_and(|profile| profile.detect_clones),
                path_classes,
                format: OutputFormat::Json,
                quiet: true,
            })?;
            if !cli.quiet {
                eprintln!(
                    "Baseline refreshed at {} ({} findings, {} files scanned)",
                    destination.display(),
                    result.findings.len(),
                    result.stats.files_scanned
                );
            }
        }
        Commands::Adapter { command } => match command {
            AdapterCommands::Scan {
                work_request_id,
                source,
                content,
                content_file,
                evidence_output,
            } => {
                let outcome = adapter::run_adapter_scan(&adapter::AdapterScanOptions {
                    work_request_id,
                    source,
                    content,
                    content_file,
                    evidence_output,
                });
                let json = serde_json::to_string(&outcome.response)?;
                println!("{json}");
                if outcome.exit_code != adapter::AdapterExitCode::Pass {
                    eprintln!("{}", outcome.response.error.as_deref().unwrap_or(""));
                }
                std::process::exit(outcome.exit_code.as_i32());
            }
        },
    }

    Ok(())
}

/// Merge the walk options and the baseline: the command line wins, the
/// profile supplies defaults.
///
/// The flags are opt-in, so a profile can only turn an option on that the
/// operator did not set; the baseline falls back to the profile's when the
/// flag is absent.
type WireOptions = (bool, bool, Option<PathBuf>);

fn merge_wire_options(
    follow_symlinks: bool,
    detect_clones: bool,
    baseline: Option<PathBuf>,
    profile: Option<&aegis_core::Config>,
) -> WireOptions {
    (
        follow_symlinks || profile.is_some_and(|p| p.follow_symlinks),
        detect_clones || profile.is_some_and(|p| p.detect_clones),
        baseline.or_else(|| profile.and_then(|p| p.baseline.clone())),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_line_wins_over_the_profile() {
        let profile = aegis_core::Config {
            follow_symlinks: true,
            detect_clones: true,
            baseline: Some(PathBuf::from("profile-baseline.json")),
            ..aegis_core::Config::default()
        };
        let (follow, clones, baseline) = merge_wire_options(
            false,
            false,
            Some(PathBuf::from("cli-baseline.json")),
            Some(&profile),
        );
        assert!(follow);
        assert!(clones);
        assert_eq!(baseline, Some(PathBuf::from("cli-baseline.json")));
    }

    #[test]
    fn the_profile_supplies_unset_defaults() {
        let profile = aegis_core::Config {
            follow_symlinks: true,
            detect_clones: false,
            baseline: Some(PathBuf::from("profile-baseline.json")),
            ..aegis_core::Config::default()
        };
        let (follow, clones, baseline) = merge_wire_options(false, false, None, Some(&profile));
        assert!(follow);
        assert!(!clones);
        assert_eq!(baseline, Some(PathBuf::from("profile-baseline.json")));
    }

    #[test]
    fn with_no_profile_the_flags_stand_alone() {
        let (follow, clones, baseline) = merge_wire_options(true, false, None, None);
        assert!(follow);
        assert!(!clones);
        assert_eq!(baseline, None);
    }
}
