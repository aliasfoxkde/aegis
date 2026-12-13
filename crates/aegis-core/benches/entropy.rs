//! Compare production entropy calls with the pre-optimization HashMap path.
//!
//! Run with `cargo bench -p aegis-core --bench entropy`.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use aegis_core::entropy::shannon_entropy;
use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use std::collections::HashMap;
use std::hint::black_box;

fn historical_shannon_entropy(content: &str) -> f64 {
    if content.is_empty() {
        return 0.0;
    }
    let mut frequencies: HashMap<char, usize> = HashMap::new();
    for character in content.chars() {
        *frequencies.entry(character).or_insert(0) += 1;
    }

    let length = content.len() as f64;
    let mut entropy = 0.0;
    for count in frequencies.values() {
        let probability = *count as f64 / length;
        if probability > 0.0 {
            entropy -= probability * probability.log2();
        }
    }
    entropy
}

fn candidate_corpus() -> Vec<String> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-/+";
    (0..512)
        .map(|index| {
            let length = 20 + index % 45;
            let bytes: Vec<u8> = (0..length)
                .map(|offset| ALPHABET[(index * 31 + offset * 17) % ALPHABET.len()])
                .collect();
            String::from_utf8(bytes).expect("ASCII alphabet always produces UTF-8")
        })
        .collect()
}

fn bench_entropy(c: &mut Criterion) {
    let candidates = candidate_corpus();
    let mut group = c.benchmark_group("entropy_per_call");
    group.throughput(Throughput::Elements(candidates.len() as u64));
    group.bench_function("hashmap_reference", |b| {
        b.iter(|| {
            candidates
                .iter()
                .map(|candidate| historical_shannon_entropy(black_box(candidate)))
                .sum::<f64>()
        });
    });
    group.bench_function("production", |b| {
        b.iter(|| {
            candidates
                .iter()
                .map(|candidate| shannon_entropy(black_box(candidate)))
                .sum::<f64>()
        });
    });
    group.finish();
}

criterion_group!(benches, bench_entropy);
criterion_main!(benches);
