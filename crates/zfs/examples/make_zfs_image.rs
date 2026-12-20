//! Host CLI utility to synthesize read-only OpenZFS pool disk images (single, mirror, RAIDZ1,
//! optional snapshot, optional corrupt member 0) for headless OVMF boot-from-ZFS smoke tests.
#![forbid(unsafe_code)]

#[path = "../tests/common/mod.rs"]
mod common;

use common::{PoolTopology, build_populated_pool, corrupt_payload_byte};
use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    let mut args = env::args().skip(1);
    let mut pool_name = String::from("rpool");
    let mut topology = PoolTopology::Single;
    let mut out_dir = PathBuf::from(".");
    let mut prefix = String::from("zfs");
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut snap_name: Option<String> = None;
    let mut snap_post_files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut corrupt_disk0_needle: Option<Vec<u8>> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--pool" => pool_name = args.next().expect("missing --pool value"),
            "--topology" => {
                topology = match args.next().expect("missing --topology value").as_str() {
                    "single" => PoolTopology::Single,
                    "mirror" => PoolTopology::Mirror,
                    "raidz1" => PoolTopology::Raidz1,
                    other => {
                        panic!("unsupported topology '{other}' (expected single|mirror|raidz1)")
                    }
                };
            }
            "--out-dir" => out_dir = PathBuf::from(args.next().expect("missing --out-dir value")),
            "--prefix" => prefix = args.next().expect("missing --prefix value"),
            "--file" => {
                let spec = args.next().expect("missing --file value");
                let (zfs_path, host_path) = spec
                    .split_once('=')
                    .expect("--file must be <zfs-path>=<host-path>");
                let data = fs::read(host_path)
                    .unwrap_or_else(|e| panic!("failed to read '{host_path}': {e}"));
                files.push((zfs_path.to_string(), data));
            }
            "--snapshot" => snap_name = Some(args.next().expect("missing --snapshot value")),
            "--post-file" => {
                let spec = args.next().expect("missing --post-file value");
                let (zfs_path, host_path) = spec
                    .split_once('=')
                    .expect("--post-file must be <zfs-path>=<host-path>");
                let data = fs::read(host_path)
                    .unwrap_or_else(|e| panic!("failed to read '{host_path}': {e}"));
                snap_post_files.push((zfs_path.to_string(), data));
            }
            "--corrupt-disk0-from" => {
                let host_path = args.next().expect("missing --corrupt-disk0-from value");
                let data = fs::read(&host_path)
                    .unwrap_or_else(|e| panic!("failed to read '{host_path}': {e}"));
                let len = data.len().min(64);
                corrupt_disk0_needle = Some(data[..len].to_vec());
            }
            other => panic!("unknown argument '{other}'"),
        }
    }

    fs::create_dir_all(&out_dir).expect("create output dir");
    let init_refs: Vec<(&str, &[u8])> = files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect();
    let post_refs: Vec<(&str, &[u8])> = snap_post_files
        .iter()
        .map(|(p, b)| (p.as_str(), b.as_slice()))
        .collect();
    let snap_spec = snap_name.as_deref().map(|n| (n, post_refs.as_slice()));

    let mut disks = build_populated_pool(&pool_name, topology, true, &init_refs, snap_spec);
    if let Some(ref needle) = corrupt_disk0_needle {
        let corrupted = corrupt_payload_byte(&mut disks[0], needle);
        assert!(
            corrupted,
            "failed to locate needle bytes in disk 0 data region"
        );
    }

    for (idx, disk) in disks.iter().enumerate() {
        let out_path = out_dir.join(format!("{prefix}-disk{idx}.img"));
        fs::write(&out_path, disk)
            .unwrap_or_else(|e| panic!("failed to write '{}': {e}", out_path.display()));
        println!("{}", out_path.display());
    }
}
