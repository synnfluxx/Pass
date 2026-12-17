use rand_core::{OsRng, RngCore};

use crate::models::PasswordOptions;

const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const DIGITS: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"!@#$%^&*-_=+?";

pub fn generate_password(options: &PasswordOptions) -> String {
    let length = options.length.clamp(6, 128) as usize;
    let mut pools: Vec<&[u8]> = Vec::new();
    if options.uppercase {
        pools.push(UPPER);
    }
    if options.lowercase {
        pools.push(LOWER);
    }
    if options.digits {
        pools.push(DIGITS);
    }
    if options.symbols {
        pools.push(SYMBOLS);
    }
    if pools.is_empty() {
        pools.push(LOWER);
        pools.push(DIGITS);
    }

    let combined: Vec<u8> = pools.iter().flat_map(|p| p.iter().copied()).collect();
    let mut out = Vec::with_capacity(length);

    // Guarantee at least one character from each enabled set.
    for pool in &pools {
        if out.len() < length {
            out.push(pick(pool));
        }
    }
    while out.len() < length {
        out.push(pick(&combined));
    }

    // Fisher-Yates shuffle with OsRng.
    for i in (1..out.len()).rev() {
        let j = random_index(i + 1);
        out.swap(i, j);
    }

    String::from_utf8(out).unwrap_or_default()
}

fn pick(slice: &[u8]) -> u8 {
    slice[random_index(slice.len())]
}

fn random_index(bound: usize) -> usize {
    let bound = bound as u64;
    let zone = u64::MAX - (u64::MAX % bound);
    loop {
        let r = OsRng.next_u64();
        if r < zone {
            return (r % bound) as usize;
        }
    }
}
