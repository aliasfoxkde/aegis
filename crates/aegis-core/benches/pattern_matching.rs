//! Criterion benchmarks for the pattern-matching hot path.
//!
//! Run with `cargo bench -p aegis-core`.

// Benchmark binary: panicking on a broken fixture is the harness's
// failure mechanism, and bench targets do not get clippy.toml's
// test exemptions (they are not `#[test]` code).
#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]
use aegis_core::pattern::PatternDefinition;
use aegis_core::Scanner;
use aegis_patterns::Pattern;
use criterion::{criterion_group, criterion_main, Criterion};

use std::fs;
/// criterion's own `black_box` is deprecated in favor of the std hint.
use std::hint::black_box;
use std::time::Duration;
use tempfile::TempDir;
use walkdir::WalkDir;

/// Build a synthetic-but-realistic source: repetitive code lines (the
/// common case for the combined-regex pre-filter) interspersed with a few
/// lines that match bundled patterns.
fn synthetic_source(lines: usize) -> String {
    let filler = [
        "let total = subtotal + tax_amount;",
        "if user.is_active() {",
        "    logger.debug(\"processing request\");",
        "}",
        "return Ok(Response::json(payload));",
        // Bench filler names its own TODO marker; directive must share the line.
        "# TODO: extract to config", // aegis:ignore:todo-comment,todo-still-present
        "const DEFAULT_TIMEOUT_MS: u64 = 5_000;",
        "self.entries.retain(|e| e.active);",
    ];
    let hot = [
        // The `hot` lines are detection payloads by construction; each names
        // the rule it exercises so results stay attributable.
        "let aws_key = \"AKIAIOSFODNN7EXAMPLE\";", // aegis:ignore:aws-access-key
        "eval(user_input);",                       // aegis:ignore:eval-usage
        "<img src=\"chart.png\">",
        "password = \"hunter2hunter2\";",
    ];
    let mut out = String::with_capacity(lines * 40);
    for i in 0..lines {
        if i % 32 == 0 {
            out.push_str(hot[i % hot.len()]);
        } else {
            out.push_str(filler[i % filler.len()]);
        }
        out.push('\n');
    }
    out
}

fn bundled_scanner() -> Scanner {
    let definitions: Vec<PatternDefinition> = aegis_patterns::all_patterns()
        .into_iter()
        .map(convert)
        .collect();
    // Bench setup may expect; the directive must share the flagged line.
    Scanner::from_definitions(definitions).expect("patterns compile") // aegis:ignore:rust-expect-usage
}

fn convert(p: Pattern) -> PatternDefinition {
    PatternDefinition {
        name: p.name,
        category: p.category,
        match_pattern: p.match_pattern,
        match_target: crate::pattern::MatchTarget::Content,
        enabled: p.enabled,
        severity: aegis_core::Severity::parse(&p.severity).unwrap_or(aegis_core::Severity::Medium),
        confidence: aegis_core::Confidence::parse(&p.confidence)
            .unwrap_or(aegis_core::Confidence::Medium),
        min_entropy: p.min_entropy,
        description: p.description,
        reference: p.reference,
        tags: p.tags,
        env_var: p.env_var,
        binary: p.binary,
        exclude_pattern: p.exclude,
        file_extensions: p.file_extensions,
        ..Default::default()
    }
}

fn bench_scan_string(c: &mut Criterion) {
    let scanner = bundled_scanner();
    let source = synthetic_source(1_024);
    let mut group = c.benchmark_group("scan_string");
    group.throughput(criterion::Throughput::Bytes(source.len() as u64));
    group.bench_function("bundled_registry_1k_lines", |b| {
        b.iter(|| scanner.scan_string(black_box(&source), "bench.rs"));
    });
    group.finish();
}

fn corpus_sources() -> Vec<(String, String)> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus");
    let mut sources = Vec::new();
    for entry in WalkDir::new(&root) {
        let entry = entry.expect("walk corpus fixture");
        if !entry.file_type().is_file() {
            continue;
        }
        let relative = entry
            .path()
            .strip_prefix(&root)
            .expect("corpus file is under corpus root")
            .to_string_lossy()
            .into_owned();
        let content = fs::read_to_string(entry.path()).expect("read corpus fixture");
        sources.push((relative, content));
    }
    sources.sort_by(|left, right| left.0.cmp(&right.0));
    assert!(!sources.is_empty(), "corpus fixture must not be empty");
    sources
}

fn bench_corpus_scan(c: &mut Criterion) {
    let scanner = bundled_scanner();
    let sources = corpus_sources();
    let total_bytes = sources
        .iter()
        .map(|(_, content)| u64::try_from(content.len()).unwrap_or(u64::MAX))
        .sum();
    for (path, content) in &sources {
        drop(scanner.scan_string(content, path));
    }

    let mut group = c.benchmark_group("corpus_scan");
    group.throughput(criterion::Throughput::Bytes(total_bytes));
    group.sample_size(20);
    group.measurement_time(Duration::from_secs(10));
    group.bench_function("labeled_repository_corpus", |b| {
        b.iter(|| {
            for (path, content) in &sources {
                black_box(scanner.scan_string(black_box(content), black_box(path)));
            }
        });
    });
    group.finish();
}

fn bench_extension_dispatch(c: &mut Criterion) {
    let scanner = bundled_scanner();
    let source = synthetic_source(1_024);
    // Warm the per-extension caches once so the benchmark measures the
    // cached dispatch path (the steady state of a real scan), not cache
    // construction.
    for ext in ["rs", "py", "html", "yaml"] {
        let warmup = scanner.scan_string(&source, &format!("warm.{ext}"));
        // Warm-up findings are discarded before the timed section begins.
        drop(warmup);
    }

    let mut group = c.benchmark_group("extension_dispatch");
    for ext in ["rs", "py", "html", "yaml"] {
        group.bench_function(ext, |b| {
            b.iter(|| scanner.scan_string(black_box(&source), &format!("bench.{ext}")));
        });
    }
    group.finish();
}

fn directory_fixture() -> TempDir {
    let dir = tempfile::tempdir().expect("create directory fixture");
    let source = synthetic_source(256);
    for index in 0..128 {
        fs::write(dir.path().join(format!("module_{index}.rs")), &source)
            .expect("write directory fixture");
    }
    dir
}

fn bench_parallel_directory_scan(c: &mut Criterion) {
    let dir = directory_fixture();
    let scanner = bundled_scanner().with_options(aegis_core::ScanOptions {
        workers: 8,
        ..Default::default()
    });
    let sequential = bundled_scanner().with_options(aegis_core::ScanOptions {
        workers: 1,
        ..Default::default()
    });
    // Warm pattern and extension caches before measuring the concurrent walk.
    let (parallel_findings, _) = scanner.scan_dir(dir.path()).expect("warm directory scan");
    let (sequential_findings, _) = sequential
        .scan_dir(dir.path())
        .expect("sequential parity scan");
    let mut parallel_fingerprints: Vec<_> = parallel_findings
        .iter()
        .map(|finding| finding.fingerprint.as_str())
        .collect();
    let mut sequential_fingerprints: Vec<_> = sequential_findings
        .iter()
        .map(|finding| finding.fingerprint.as_str())
        .collect();
    parallel_fingerprints.sort_unstable();
    sequential_fingerprints.sort_unstable();
    assert_eq!(parallel_fingerprints, sequential_fingerprints);

    let mut group = c.benchmark_group("directory_scan");
    group.throughput(criterion::Throughput::Elements(128));
    group.bench_function("bundled_registry_128_rs_files_8_workers", |b| {
        b.iter(|| scanner.scan_dir(black_box(dir.path())));
    });
    group.finish();
}

criterion_group!(
    benches,
    bench_scan_string,
    bench_corpus_scan,
    bench_extension_dispatch,
    bench_parallel_directory_scan
);
criterion_main!(benches);
