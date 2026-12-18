//! Smoke check for the benchmark harness. Replace the sample with reviewed logic.

use criterion::{Criterion, criterion_group, criterion_main};
use std::hint::black_box;

/// Measure a small synthetic method comparison, without loading a patch.
fn measure(criterion: &mut Criterion) {
    criterion.bench_function("sample_method", |bencher| bencher.iter(|| black_box("GET").eq_ignore_ascii_case("get")));
}

criterion_group!(benches, measure);
criterion_main!(benches);
