mod keccak;
mod sha2;

use std::hint::black_box;
use std::sync::Arc;
use std::thread;
use std::time::Instant;

fn detect_hw() -> (bool, bool) {
    #[cfg(target_arch = "aarch64")]
    {
        let sha2_hw = std::arch::is_aarch64_feature_detected!("sha2");
        let sha512_hw = std::arch::is_aarch64_feature_detected!("sha3");
        (sha2_hw, sha512_hw)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        (false, false)
    }
}

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

/// CPU warmup + p10 (2nd fastest) of 15 trials (filters OS preemption spikes cleanly).
fn bench_ns<F: FnMut()>(iters: usize, mut f: F) -> f64 {
    for _ in 0..((iters / 6).max(600)) {
        f();
    }
    let mut samples = [0.0f64; 15];
    for s in &mut samples {
        let t0 = Instant::now();
        for _ in 0..iters {
            f();
        }
        let dt = t0.elapsed().as_nanos() as f64;
        *s = dt / (iters as f64);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    samples[1]
}

fn verify_kats(sha2_hw: bool, sha512_hw: bool) {
    let b103: Vec<u8> = (0u8..103).collect();
    let b104: Vec<u8> = (0u8..104).collect();
    let b136: Vec<u8> = (0u8..136).collect();

    // Ethereum Keccak-256
    assert_eq!(
        to_hex(&keccak::keccak256(b"")),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    );
    assert_eq!(
        to_hex(&keccak::keccak256(b"abc")),
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    );

    // NIST FIPS-202 SHA3-256
    assert_eq!(
        to_hex(&keccak::sha3_256(b"")),
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    );
    assert_eq!(
        to_hex(&keccak::sha3_256(b"abc")),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
    assert_eq!(
        to_hex(&keccak::sha3_256(&b136)),
        "cf3ccff92480a29160c2d38317c430e14749bfee1788106957dfe73f8c4930e5"
    );

    // NIST FIPS-202 SHA3-384 (including exact 103B vs 104B rate-cliff vectors)
    assert_eq!(
        to_hex(&keccak::sha3_384(b"")),
        "0c63a75b845e4f7d01107d852e4c2485c51a50aaaa94fc61995e71bbee983a2ac3713831264adb47fb6bd1e058d5f004"
    );
    assert_eq!(
        to_hex(&keccak::sha3_384(b"abc")),
        "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25"
    );
    assert_eq!(
        to_hex(&keccak::sha3_384(&b103)),
        "1f91ee551ad18f268876d1fc262f137fe196580216c5193819a95ec5222537d2a658dd129c3d8080e65ec7460f1f4704"
    );
    assert_eq!(
        to_hex(&keccak::sha3_384(&b104)),
        "5b8d0d5cf8b41be507be8fcbfcbdbac3a28eb368d430fed6780aaa78a93a8da4a6c50485949ca344f228be91a96005a3"
    );
    assert_eq!(
        to_hex(&keccak::sha3_384(&b136)),
        "ced899b993a69f66251a7872fbb87f8be5967857b2693e3feb032b3440dd94b78cab782debfa10956642ae536a8241e9"
    );
    assert_eq!(&keccak::sha3_384_trunc40(&b103)[..], &keccak::sha3_384(&b103)[..40]);

    // NIST FIPS-202 SHAKE256 (40B and 48B outputs across boundary sizes)
    assert_eq!(
        to_hex(&keccak::shake256_320(b"")),
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200"
    );
    assert_eq!(
        to_hex(&keccak::shake256_320(b"abc")),
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386"
    );
    assert_eq!(
        to_hex(&keccak::shake256_384(b"")),
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6"
    );
    assert_eq!(
        to_hex(&keccak::shake256_384(b"abc")),
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa"
    );
    assert_eq!(
        to_hex(&keccak::shake256_384(&b103)),
        "c7074e7839cca9f1d31ddb64defee4a4a3f461bbbf40613994d3e8ef3aa1a08d1f6047832dd3ed2f6ce7f1cda0b68587"
    );
    assert_eq!(
        to_hex(&keccak::shake256_384(&b104)),
        "c520492ba073679d445df807892cd7900ae5187ea59421f7bf9c4738b4212b13478059f485a1f5a3a147cc5bd26b2fb4"
    );
    assert_eq!(
        to_hex(&keccak::shake256_384(&b136)),
        "b7ff4073b3f5a8eabd6e17705ca7f6761a31058f9df781a6a47e3a3063b9d67a757e8dbf043dac48d2154e46d59c0b9e"
    );

    // NIST FIPS-180-4 SHA-256 (portable + HW parity)
    for use_hw in [false, sha2_hw] {
        assert_eq!(
            to_hex(&sha2::sha256(b"", use_hw)),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex(&sha2::sha256(b"abc", use_hw)),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            to_hex(&sha2::sha256(&b104, use_hw)),
            "ae8e3d799b1353a39815f90eceebefa265cc448fe39faf2008cb20784cb2df9f"
        );
    }

    // NIST FIPS-180-4 SHA-384 (portable + HW parity)
    for use_hw in [false, sha512_hw] {
        assert_eq!(
            to_hex(&sha2::sha384(b"", use_hw)),
            "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"
        );
        assert_eq!(
            to_hex(&sha2::sha384(b"abc", use_hw)),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            to_hex(&sha2::sha384(&b103, use_hw)),
            "20cd15e37f6371020b78579210ffd7756b42bd01eb829c1320c59ac382781ac4224439f1f820e215ee907091ee4f028b"
        );
        assert_eq!(
            to_hex(&sha2::sha384(&b104, use_hw)),
            "7967636e73e440ef1f8751441ade0f4d169167ac270949a758fe0ffe0b90c2773435623160e4bea5f23dbe0678e95ed2"
        );
        assert_eq!(
            to_hex(&sha2::sha384(&b136, use_hw)),
            "97e29e4ae7c7e461196c1d698b5d1186822bb66aca3b3e062a3ae07db9dd0fed83a345014d3e5ad89e9046606ad2cee7"
        );
    }

    // Official IETF RFC 9861 TurboSHAKE256 KATs (single-block empty D=0x1F & 3-block ptn(17^2) D=0x07)
    assert_eq!(
        to_hex(&keccak::turboshake256_64(0x1F, b"")),
        "367a329dafea871c7802ec67f905ae13c57695dc2c6663c61035f59a18f8e7db11edc0e12e91ea60eb6b32df06dd7f002fbafabb6e13ec1cc20d995547600db0"
    );
    let ptn_289: Vec<u8> = (0..289usize).map(|i| (i % 251) as u8).collect();
    assert_eq!(
        to_hex(&keccak::turboshake256_64(0x07, &ptn_289)),
        "c52174abf28295e15dfb37b946ac36bd3a6bcc98c074fc25199e0530425cc5edd4dfd43dc3e7e6491a13179830c3c750c9237e83fd9a3fec4603ff57e4222ef2"
    );
    assert_eq!(
        to_hex(&keccak::turboshake256_384(b"")),
        "367a329dafea871c7802ec67f905ae13c57695dc2c6663c61035f59a18f8e7db11edc0e12e91ea60eb6b32df06dd7f00"
    );

    // Verify exact permutation/compression boundary counts matching Lean 4 theorems
    assert_eq!(keccak::sponge_fixed::<104, 48>(0x06, &b103).1, 1);
    assert_eq!(keccak::sponge_fixed::<104, 48>(0x06, &b104).1, 2);
    assert_eq!(keccak::sponge_fixed::<136, 48>(0x1F, &b103).1, 1);
    assert_eq!(keccak::sponge_fixed::<136, 48>(0x1F, &b104).1, 1);
    assert_eq!(keccak::sponge_fixed::<136, 48>(0x1F, &vec![0u8; 135]).1, 1);
    assert_eq!(keccak::sponge_fixed::<136, 48>(0x1F, &b136).1, 2);
    assert_eq!(keccak::sponge_fixed_12::<136, 48>(0x1F, &vec![0u8; 135]).1, 1);
    assert_eq!(keccak::sponge_fixed_12::<136, 48>(0x1F, &b136).1, 2);
    // EIP-7864 PBT 63B-stem StemNode (`63 + 1 + 48 = 112 B`): SHA3-384 spills even at d=0
    assert_eq!(keccak::sponge_fixed::<104, 48>(0x06, &vec![0u8; 112]).1, 2);
    assert_eq!(keccak::sponge_fixed::<136, 48>(0x1F, &vec![0u8; 112]).1, 1);
    assert_eq!(keccak::sponge_fixed_12::<136, 48>(0x1F, &vec![0u8; 112]).1, 1);
    assert_eq!(sha2::sha256_counted(&vec![0u8; 64], sha2_hw).1, 2);
    assert_eq!(sha2::sha384_counted(&vec![0u8; 111], sha512_hw).1, 1);
    assert_eq!(sha2::sha384_counted(&vec![0u8; 112], sha512_hw).1, 2);
}

fn bench_batched_layer<F>(nodes: usize, threads: usize, chunk_bytes: usize, f: F) -> f64
where
    F: Fn(&[u8]) -> u8 + Send + Sync + 'static,
{
    let mut data = vec![0u8; nodes * chunk_bytes];
    for (i, b) in data.iter_mut().enumerate() {
        *b = (i.wrapping_mul(31).wrapping_add(7)) as u8;
    }
    let data = Arc::new(data);
    let f = Arc::new(f);

    let run_once = || {
        if threads <= 1 {
            let mut acc = 0u8;
            for i in 0..nodes {
                acc ^= f(&data[i * chunk_bytes..(i + 1) * chunk_bytes]);
            }
            black_box(acc);
        } else {
            let per = (nodes + threads - 1) / threads;
            let mut handles = Vec::with_capacity(threads);
            for t in 0..threads {
                let start = t * per;
                let end = (start + per).min(nodes);
                if start >= end {
                    continue;
                }
                let d = Arc::clone(&data);
                let func = Arc::clone(&f);
                handles.push(thread::spawn(move || {
                    let mut acc = 0u8;
                    for i in start..end {
                        acc ^= func(&d[i * chunk_bytes..(i + 1) * chunk_bytes]);
                    }
                    acc
                }));
            }
            let mut acc = 0u8;
            for h in handles {
                acc ^= h.join().unwrap();
            }
            black_box(acc);
        }
    };

    // Warmup twice so L2 cache & P-core boost settle cleanly
    run_once();
    run_once();
    let mut samples = [0.0f64; 15];
    for s in &mut samples {
        let t0 = Instant::now();
        run_once();
        *s = (t0.elapsed().as_nanos() as f64) / (nodes as f64);
    }
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    samples[1]
}

fn main() {
    let (sha2_hw, sha512_hw) = detect_hw();
    verify_kats(sha2_hw, sha512_hw);

    let cores = thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    println!("==========================================================================");
    println!("State-Tree Hash Benchmark (SHA3-384 vs SHAKE256-384 vs TurboSHAKE256 vs SHA-384)");
    println!("Arch: {} | FEAT_SHA256={} | FEAT_SHA512={} | Cores={}",
        std::env::consts::ARCH, sha2_hw, sha512_hw, cores);
    println!("All NIST FIPS-202, RFC 9861 TurboSHAKE256, & FIPS-180-4 KATs PASSED.");
    println!("==========================================================================\n");

    // Global CPU warmup across Keccak (24r/12r, both rates) and SHA-2 HW engines
    let warm = [0x42u8; 128];
    for _ in 0..200_000 {
        black_box(keccak::sha3_384(black_box(&warm)));
        black_box(keccak::turboshake256_384(black_box(&warm[..96])));
        black_box(sha2::sha384(black_box(&warm[..96]), sha512_hw));
        black_box(sha2::sha256(black_box(&warm[..64]), sha2_hw));
    }

    // 1. 2-to-1 Merkle Compression Cliff across domain/tweak lengths d
    println!("### 1. 2-to-1 Merkle Node Compression vs. Domain/Tweak Overhead `d` (ns/op, p10 of 15)");
    println!("| Domain `d` (B) | Keccak-256 (64+d) | SHA-256 HW (64+d) | SHAKE256-384 (96+d) | TurboSHAKE256-384 (96+d) | SHA3-384 (96+d) | SHA-384 HW (96+d) | SHA3/SHAKE | SHA3/Turbo |");
    println!("|---:|---:|---:|---:|---:|---:|---:|---:|---:|");

    for &d in &[0usize, 1, 7, 8, 15, 16, 23, 24, 31, 39, 40] {
        let in64: Vec<u8> = (0..(64 + d)).map(|i| (i * 13 + 5) as u8).collect();
        let in96: Vec<u8> = (0..(96 + d)).map(|i| (i * 19 + 1) as u8).collect();
        let iters = 30_000;

        let t_k256 = bench_ns(iters, || { black_box(keccak::keccak256(black_box(&in64))); });
        let t_s256 = bench_ns(iters, || { black_box(sha2::sha256(black_box(&in64), sha2_hw)); });
        let t_sk48 = bench_ns(iters, || { black_box(keccak::shake256_384(black_box(&in96))); });
        let t_ts48 = bench_ns(iters, || { black_box(keccak::turboshake256_384(black_box(&in96))); });
        let t_s348 = bench_ns(iters, || { black_box(keccak::sha3_384(black_box(&in96))); });
        let t_s384 = bench_ns(iters, || { black_box(sha2::sha384(black_box(&in96), sha512_hw)); });

        let p_s348 = keccak::sponge_fixed::<104, 48>(0x06, &in96).1;
        let p_sk48 = keccak::sponge_fixed::<136, 48>(0x1F, &in96).1;
        let p_ts48 = keccak::sponge_fixed_12::<136, 48>(0x1F, &in96).1;
        let p_s384 = sha2::sha384_counted(&in96, sha512_hw).1;

        println!(
            "| {:2} | {:6.1} | {:6.1} | {:6.1} ({}p) | {:6.1} ({}p) | {:6.1} ({}p) | {:6.1} ({}b) | {:5.2}x | {:5.2}x |",
            d, t_k256, t_s256, t_sk48, p_sk48, t_ts48, p_ts48, t_s348, p_s348, t_s384, p_s384,
            t_s348 / t_sk48, t_s348 / t_ts48
        );
    }

    // 2. Bulk Hashing Throughput (1 KiB, 64 KiB, 1 MiB)
    println!("\n### 2. Bulk Hashing Latency & Throughput (MiB/s, p10 of 15)");
    println!("| Size | Keccak-256 | SHAKE256-384 (r=136) | TurboSHAKE256-384 (12r) | SHA3-384 (r=104) | SHA-256 HW | SHA-384 HW |");
    println!("|---:|---:|---:|---:|---:|---:|---:|");

    for &(label, size, iters) in &[
        ("1 KiB", 1024usize, 4_000usize),
        ("64 KiB", 65_536usize, 200usize),
        ("1 MiB", 1_048_576usize, 15usize),
    ] {
        let buf: Vec<u8> = (0..size).map(|i| (i.wrapping_mul(29)) as u8).collect();
        let t_k256 = bench_ns(iters, || { black_box(keccak::keccak256(black_box(&buf))); });
        let t_sk48 = bench_ns(iters, || { black_box(keccak::shake256_384(black_box(&buf))); });
        let t_ts48 = bench_ns(iters, || { black_box(keccak::turboshake256_384(black_box(&buf))); });
        let t_s348 = bench_ns(iters, || { black_box(keccak::sha3_384(black_box(&buf))); });
        let t_s256 = bench_ns(iters, || { black_box(sha2::sha256(black_box(&buf), sha2_hw)); });
        let t_s384 = bench_ns(iters, || { black_box(sha2::sha384(black_box(&buf), sha512_hw)); });

        let mbps = |ns: f64| (size as f64 / (1024.0 * 1024.0)) / (ns * 1e-9);
        println!(
            "| {:>6} | {:6.0} MiB/s | {:6.0} MiB/s | {:6.0} MiB/s | {:6.0} MiB/s | {:6.0} MiB/s | {:6.0} MiB/s |",
            label, mbps(t_k256), mbps(t_sk48), mbps(t_ts48), mbps(t_s348), mbps(t_s256), mbps(t_s384)
        );
    }

    // 3. Batched 16,384-node Merkle Layer Rebuild (1T and all cores)
    let nodes = 16_384usize;
    println!("\n### 3. Batched {}-Node 2-to-1 Merkle Layer Rebuild (ns/node, p10 of 15)", nodes);
    println!("| Construction | Input (B) | 1T (ns/node) | {}T (ns/node) |", cores);
    println!("|---|---:|---:|---:|");

    let cases: Vec<(&str, usize, Box<dyn Fn(&[u8]) -> u8 + Send + Sync>)> = vec![
        ("Keccak-256 (32B, d=0)", 64, Box::new(|b| keccak::keccak256(b)[0])),
        ("SHA-256 HW (32B, d=0)", 64, Box::new(move |b| sha2::sha256(b, sha2_hw)[0])),
        ("SHAKE256-320 (40B, d=0)", 80, Box::new(|b| keccak::shake256_320(b)[0])),
        ("SHAKE256-384 (48B, d=0)", 96, Box::new(|b| keccak::shake256_384(b)[0])),
        ("TurboSHAKE256-384 (48B, d=0)", 96, Box::new(|b| keccak::turboshake256_384(b)[0])),
        ("SHA3-384 (48B, d=0)", 96, Box::new(|b| keccak::sha3_384(b)[0])),
        ("SHA-384 HW (48B, d=0)", 96, Box::new(move |b| sha2::sha384(b, sha512_hw)[0])),
        ("SHAKE256-384 (48B, d=8 tag)", 104, Box::new(|b| keccak::shake256_384(b)[0])),
        ("TurboSHAKE256-384 (48B, d=8 tag)", 104, Box::new(|b| keccak::turboshake256_384(b)[0])),
        ("SHA3-384 (48B, d=8 tag -> CLIFF)", 104, Box::new(|b| keccak::sha3_384(b)[0])),
        ("SHA-384 HW (48B, d=8 tag)", 104, Box::new(move |b| sha2::sha384(b, sha512_hw)[0])),
    ];
    for (name, len, func) in cases {
        let f_arc: Arc<dyn Fn(&[u8]) -> u8 + Send + Sync> = Arc::from(func);
        let f1 = Arc::clone(&f_arc);
        let t1 = bench_batched_layer(nodes, 1, len, move |b| f1(b));
        let f2 = Arc::clone(&f_arc);
        let tn = bench_batched_layer(nodes, cores, len, move |b| f2(b));
        println!("| {:<34} | {:>3} | {:8.1} | {:8.1} |", name, len, t1, tn);
    }

    // 4. EIP-7864 PBT StemNode Hash (`stem || 0x00 || 48B subtree_root`, d = 0)
    println!("\n### 4. EIP-7864 PBT StemNode Hash (`stem || 0x00 || 48B root`, ns/op, p10 of 15)");
    println!("| Stem Width | Key Width | Input (B) | SHAKE256-384 | TurboSHAKE256-384 | SHA3-384 | SHA-384 HW |");
    println!("|---|---:|---:|---:|---:|---:|---:|");
    for &(label, key_w, len) in &[
        ("31B (current EIP-7864)", 32usize, 80usize),
        ("47B (48B key)", 48usize, 96usize),
        ("48B (49B key, 128b BHT)", 49usize, 97usize),
        ("63B (64B = 2 EVM words)", 64usize, 112usize),
    ] {
        let buf: Vec<u8> = (0..len).map(|i| (i * 23 + 9) as u8).collect();
        let iters = 30_000;
        let t_sk = bench_ns(iters, || { black_box(keccak::shake256_384(black_box(&buf))); });
        let t_ts = bench_ns(iters, || { black_box(keccak::turboshake256_384(black_box(&buf))); });
        let t_s3 = bench_ns(iters, || { black_box(keccak::sha3_384(black_box(&buf))); });
        let t_hw = bench_ns(iters, || { black_box(sha2::sha384(black_box(&buf), sha512_hw)); });
        let p_sk = keccak::sponge_fixed::<136, 48>(0x1F, &buf).1;
        let p_ts = keccak::sponge_fixed_12::<136, 48>(0x1F, &buf).1;
        let p_s3 = keccak::sponge_fixed::<104, 48>(0x06, &buf).1;
        let p_hw = sha2::sha384_counted(&buf, sha512_hw).1;
        println!(
            "| {:<24} | {:>3} B | {:>3} B | {:6.1} ({}p) | {:6.1} ({}p) | {:6.1} ({}p) | {:6.1} ({}b) |",
            label, key_w, len, t_sk, p_sk, t_ts, p_ts, t_s3, p_s3, t_hw, p_hw
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_nist_kats_and_boundaries() {
        let (sha2_hw, sha512_hw) = detect_hw();
        verify_kats(sha2_hw, sha512_hw);
    }

    #[test]
    fn test_sha3_384_vs_shake256_cliff_counts() {
        for d in 0..=64usize {
            let input = vec![0xABu8; 96 + d];
            let p_s3 = keccak::sponge_fixed::<104, 48>(0x06, &input).1;
            let p_sk = keccak::sponge_fixed::<136, 48>(0x1F, &input).1;
            assert_eq!(p_s3, (96 + d) / 104 + 1);
            assert_eq!(p_sk, (96 + d) / 136 + 1);
            if (8..=39).contains(&d) {
                assert_eq!(p_s3, 2 * p_sk);
            }
        }
    }

    #[test]
    fn test_sha2_hw_matches_portable_all_lengths() {
        let (sha2_hw, sha512_hw) = detect_hw();
        for len in [0, 1, 55, 56, 63, 64, 96, 103, 104, 111, 112, 127, 128, 256, 1024] {
            let input: Vec<u8> = (0..len).map(|i| (i * 7 + 11) as u8).collect();
            assert_eq!(sha2::sha256(&input, false), sha2::sha256(&input, sha2_hw));
            assert_eq!(sha2::sha384(&input, false), sha2::sha384(&input, sha512_hw));
        }
    }
}
