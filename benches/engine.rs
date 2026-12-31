use chef::engine::{DEFAULT_BYTES, DEFAULT_STEPS, Plan, recipe, recipe_schema};
use criterion::{BatchSize, Criterion, Throughput, criterion_group, criterion_main};
use serde_json::json;
use std::hint::black_box;

fn measure(c: &mut Criterion) {
    let raw = json!([{"op":"to_base64"},{"op":"from_base64"}]);
    c.bench_function("compile_two_steps", |b| {
        b.iter(|| {
            let steps = recipe(black_box(&raw)).unwrap();
            Plan::compile(&steps, DEFAULT_STEPS).unwrap()
        })
    });
    c.bench_function("recipe_schema", |b| {
        b.iter(|| recipe_schema(black_box(DEFAULT_STEPS)).unwrap())
    });
    let plan = Plan::compile(&recipe(&raw).unwrap(), DEFAULT_STEPS).unwrap();
    for size in [64usize, 65536, 1048576] {
        let data: Vec<u8> = (0..size).map(|n| n as u8).collect();
        assert_eq!(plan.execute(data.clone(), DEFAULT_BYTES).unwrap().0, data);
        let mut group = c.benchmark_group(format!("base64_roundtrip/{size}"));
        group.throughput(Throughput::Bytes(size as u64));
        group.bench_function("plain", |b| {
            b.iter_batched(
                || data.clone(),
                |buf| plan.execute(buf, DEFAULT_BYTES).unwrap(),
                BatchSize::LargeInput,
            )
        });
        group.bench_function("trace", |b| {
            b.iter_batched(
                || data.clone(),
                |buf| {
                    let mut trace = Vec::new();
                    let output = plan
                        .execute_traced(buf, DEFAULT_BYTES, Some(&mut trace))
                        .unwrap();
                    (output, trace)
                },
                BatchSize::LargeInput,
            )
        });
        group.finish();
    }
}
criterion_group!(benches, measure);
criterion_main!(benches);
