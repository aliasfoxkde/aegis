//! End-to-end tests for the `aegis-bundler` binary entry point:
//! usage output with too few arguments, and a real bundle build
//! through `main`'s argument handling.

use std::process::Command;

#[test]
fn binary_without_arguments_prints_usage_and_succeeds() {
    let output = Command::new(env!("CARGO_BIN_EXE_aegis-bundler"))
        .output()
        .expect("spawn aegis-bundler");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("Usage: aegis-bundler <input_dir> <output_file>"),
        "expected usage text, got: {stdout}"
    );
}

#[test]
fn binary_builds_a_bundle_from_a_yaml_directory() {
    let temp = tempfile::tempdir().expect("tempdir");
    std::fs::write(
        temp.path().join("patterns.yaml"),
        "- name: binary-smoke-rule\n  category: secrets\n  match: \"binary-smoke-[0-9]+\"\n  enabled: true\n  severity: high\n  confidence: high\n  description: Binary smoke fixture\n",
    )
    .expect("write fixture");
    let output_file = temp.path().join("bundle.aegis");
    let output = Command::new(env!("CARGO_BIN_EXE_aegis-bundler"))
        .arg(temp.path())
        .arg(&output_file)
        .output()
        .expect("spawn aegis-bundler");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Found 1 valid patterns"), "{stdout}");
    assert!(stdout.contains("Bundle written to"), "{stdout}");
    assert!(output_file.is_file());
}
