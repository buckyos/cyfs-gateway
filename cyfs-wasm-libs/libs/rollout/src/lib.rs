//! Deterministic traffic cohorts. The byte framing, seeds and bucket count are
//! part of the v1 contract, independent of the package and host ABI versions.
use std::collections::BTreeSet;
use std::hash::Hasher;

use cyfs_wasm_common::Record;
use pc::export_functions;
use serde::Deserialize;
use twox_hash::XxHash64;

type Result<T> = std::result::Result<T, &'static str>;
const BUCKETS: i64 = 10_000;
const MAX_VARIANTS: usize = 32;

fn bucket(experiment: &str, subject: &str, seed: u64) -> Result<i64> {
    if experiment.is_empty() || experiment.len() > 128 {
        return Err("invalid_experiment");
    }
    if subject.is_empty() || subject.len() > 1024 {
        return Err("invalid_subject");
    }
    let mut hash = XxHash64::with_seed(seed);
    for part in [experiment, subject] {
        hash.write(&(part.len() as u32).to_be_bytes());
        hash.write(part.as_bytes());
    }
    Ok((hash.finish() % BUCKETS as u64) as i64)
}

fn bucket_v1(experiment: &str, subject: &str) -> Result<i64> {
    bucket(experiment, subject, 0)
}

fn included(bucket: i64, basis_points: i64) -> Result<bool> {
    if !(0..=BUCKETS).contains(&basis_points) {
        return Err("invalid_basis_points");
    }
    Ok(bucket < basis_points)
}

fn hit_v1(experiment: &str, subject: &str, basis_points: i64) -> Result<bool> {
    included(bucket_v1(experiment, subject)?, basis_points)
}

fn sample_v1(experiment: &str, subject: &str, basis_points: i64) -> Result<bool> {
    // Independent stream so sampling doesn't always pick the canary cohort.
    included(bucket(experiment, subject, 1)?, basis_points)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Variant<'a> {
    name: &'a str,
    weight: i64,
}

fn variant_v1<'a>(
    experiment: &str,
    subject: &str,
    variants: Vec<Record<Variant<'a>>>,
) -> Result<&'a str> {
    let bucket = bucket_v1(experiment, subject)?;
    if !(1..=MAX_VARIANTS).contains(&variants.len()) {
        return Err("invalid_variant_count");
    }
    let mut names = BTreeSet::new();
    let mut start = 0;
    let mut selected = None;
    for Record(Variant { name, weight }) in variants {
        if name.is_empty() || name.len() > 64 || !names.insert(name) {
            return Err("invalid_variant_name");
        }
        if !(0..=BUCKETS).contains(&weight) {
            return Err("invalid_weight");
        }
        let end = start + weight;
        if (start..end).contains(&bucket) {
            selected = Some(name);
        }
        start = end;
    }
    if start != BUCKETS {
        return Err("invalid_weight_sum");
    }
    selected.ok_or("invalid_weight_sum")
}

export_functions!(
    bucket_v1(experiment, subject),
    hit_v1(experiment, subject, basis_points),
    variant_v1(experiment, subject, variants),
    sample_v1(experiment, subject, basis_points),
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_xxh64_vectors_include_byte_framing_and_long_inputs() {
        // Generated using libxxhash's one-shot XXH64 over the framed bytes.
        for (experiment, subject, expected, sample) in [
            ("checkout-v2", "alice", 3819, 2499),
            ("abc", "d", 2280, 2326),
            ("ab", "cd", 6570, 9760),
            ("灰度", "北京😀", 4162, 8989),
            ("test", &"A".repeat(80), 1176, 2231),
            (&"x".repeat(128), &"y".repeat(1024), 3746, 6338),
        ] {
            assert_eq!(bucket_v1(experiment, subject), Ok(expected));
            assert_eq!(bucket(experiment, subject, 1), Ok(sample));
        }
        assert_eq!(bucket_v1(&"a".repeat(129), "x"), Err("invalid_experiment"));
        assert_eq!(bucket_v1("a", &"x".repeat(1025)), Err("invalid_subject"));
    }

    #[test]
    fn expanding_rollout_preserves_membership_and_variants() {
        for i in 0..10_000 {
            let user = i.to_string();
            let k = bucket_v1("e", &user).unwrap();
            assert!((0..BUCKETS).contains(&k));
            assert!(!hit_v1("e", &user, k).unwrap());
            assert!(hit_v1("e", &user, k + 1).unwrap());
            let old = hit_v1("e", &user, 500).unwrap();
            let new = hit_v1("e", &user, 1000).unwrap();
            assert!(!old || new);
            let variants = vec![
                Record(Variant {
                    name: "off",
                    weight: 0,
                }),
                Record(Variant {
                    name: "canary",
                    weight: 500,
                }),
                Record(Variant {
                    name: "stable",
                    weight: 9500,
                }),
            ];
            assert_eq!(
                variant_v1("e", &user, variants),
                Ok(if old { "canary" } else { "stable" })
            );
        }
    }
}
