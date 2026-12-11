//! vector-gen: prints kastle-mobile's `lib/vault/__tests__/poc-v3-vectors.json`.
//!
//! Run from a clean checkout of this repo (the sha goes into `_source`):
//!
//!   cargo +1.97.1 run --release --locked -q -p vector-gen -- --out ../poc-v3-vectors.json
//!
//! `--out` is required and must lie outside the checkout: the tool refuses a
//! dirty tree, so a shell redirect into the checkout (which creates the file
//! before the tool starts) would always fail. Relative paths resolve against the
//! directory `cargo run` was started in. See README.md.
//!
//! Output is the final file: `JSON.stringify(_, null, 2)` layout plus a trailing
//! newline. No post-processing step.
//!
//! Every hex string and address comes from covenant_poc / silverscript-lang /
//! kaspa-addresses / kaspa-txscript at run time. The only literals below are
//! fixture inputs (seeds, payload bytes, delay values) and one cross-check (the
//! POC test's oracle address). The `spendBindings` section is derived from the
//! compiler too: each `require` line of the template is removed in turn, the
//! template is recompiled, and the bytes that disappear are that binding's
//! sequence. Their order is read from where those bytes sit in the compiled
//! script, not from this file.
//!
//! Set VECTOR_GEN_ALLOW_DIRTY=1 to run on an uncommitted tree (development
//! only). `_source` then says "dirty" and the file must not be committed.

use std::path::{Path, PathBuf};
use std::process::Command;

use covenant_poc::derive::{derive_owner_pubkey, derive_recovery_address};
use covenant_poc::template::{
    build_redeem_script_v2, build_redeem_script_v3, p2sh_address, p2sh_spk_bytes, spk_bytes, Delay,
    VaultParamsV2, VaultParamsV3, MAX_FEE_SOMPI,
};
use kaspa_addresses::{Address, Prefix, Version};
use silverscript_lang::ast::Expr;
use silverscript_lang::compiler::{compile_contract, CompileOptions};

const SIL: &str = include_str!("../../../fixtures/kastle-vault-v3.sil");
const SIL_PATH: &str = "fixtures/kastle-vault-v3.sil";
const REPO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
const SELF_PATH: &str = "tools/vector-gen";
const CLONE_URL: &str = "https://github.com/Rhyzome-Limited/covenant-poc";
const COMMAND: &str = "cargo +1.97.1 run --release --locked -q -p vector-gen";
// Relative to the clone, so it lands next to it: outside the checkout.
const OUT_ARG: &str = "../poc-v3-vectors.json";

// tests/vault_v3.rs `params()` fixture seed, for the outputCountCheck vault.
const OWNER_SEED: &[u8] = b"v3-owner-seed!00";
// Cross-check only: tests/vault_v3.rs `v3_determinism_identical_script_bytes`
// pins the P2SH of `params()`. If this assert fails, the POC test fails too.
const POC_ORACLE_P2SH: &str =
    "kaspatest:pq7w0cygwxmw3v4xqjrp6s7tmavzspy3nvaa03plvsgn2fjnq0yjsfvyz4h9f";

// The template's spend bindings, by the exact statement text in the .sil. Each
// must occur exactly twice (once per entrypoint). This list is only used to
// find the statements; the JSON order comes from the compiled bytes.
const BINDINGS: [(&str, &str); 3] = [
    ("outputCount", "require(tx.outputs.length == 1);"),
    ("inputCount", "require(tx.inputs.length == 1);"),
    (
        "feeCap",
        "require(tx.outputs[0].value >= tx.inputs[this.activeInputIndex].value - maxFeeSompi);",
    ),
];

const OP_EQUAL: u8 = 0x87;
const OP_VERIFY: u8 = 0x69;

// ---------------------------------------------------------------- JSON output

enum J {
    S(String),
    I(i64),
    A(Vec<J>),
    O(Vec<(&'static str, J)>),
}

fn s(x: impl Into<String>) -> J {
    J::S(x.into())
}

fn esc(x: &str, out: &mut String) {
    out.push('"');
    for c in x.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Same layout as `JSON.stringify(value, null, 2)`.
fn write(j: &J, ind: usize, out: &mut String) {
    let pad = |n: usize| " ".repeat(n);
    match j {
        J::S(x) => esc(x, out),
        J::I(n) => out.push_str(&n.to_string()),
        J::A(v) if v.is_empty() => out.push_str("[]"),
        J::O(v) if v.is_empty() => out.push_str("{}"),
        J::A(v) => {
            out.push_str("[\n");
            for (k, e) in v.iter().enumerate() {
                out.push_str(&pad(ind + 2));
                write(e, ind + 2, out);
                out.push_str(if k + 1 < v.len() { ",\n" } else { "\n" });
            }
            out.push_str(&pad(ind));
            out.push(']');
        }
        J::O(v) => {
            out.push_str("{\n");
            for (k, (key, e)) in v.iter().enumerate() {
                out.push_str(&pad(ind + 2));
                esc(key, out);
                out.push_str(": ");
                write(e, ind + 2, out);
                out.push_str(if k + 1 < v.len() { ",\n" } else { "\n" });
            }
            out.push_str(&pad(ind));
            out.push('}');
        }
    }
}

// ------------------------------------------------------------------- helpers

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn addr(prefix: Prefix, ver: Version, payload: &[u8]) -> String {
    Address::new(prefix, ver, payload).to_string()
}

fn opcodes(b: &[u8]) -> String {
    kaspa_txscript::script_to_str(b).expect("disassemble")
}

fn git(args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(REPO)
        .args(args)
        .output()
        .expect("run git");
    assert!(out.status.success(), "git {args:?} failed");
    String::from_utf8(out.stdout)
        .expect("utf8")
        .trim()
        .to_string()
}

/// Compile `src` with the four v3 constructor args, maxFeeSompi always the
/// template constant (as build_redeem_script_v3 does).
fn compile(src: &str, owner: &[u8], spk: &[u8], delay: i64) -> Vec<u8> {
    let args: Vec<Expr> = vec![
        owner.to_vec().into(),
        spk.to_vec().into(),
        delay.into(),
        MAX_FEE_SOMPI.into(),
    ];
    compile_contract(src, &args, CompileOptions::default())
        .expect("compile")
        .script
}

fn raw(owner: &[u8], spk: &[u8], delay: i64) -> Vec<u8> {
    compile(SIL, owner, spk, delay)
}

/// The template with every line that is exactly `stmt` removed (must be 2).
fn without(stmt: &str) -> String {
    let mut removed = 0;
    let kept: Vec<&str> = SIL
        .split_inclusive('\n')
        .filter(|l| {
            let hit = l.trim() == stmt;
            removed += hit as usize;
            !hit
        })
        .collect();
    assert_eq!(removed, 2, "{stmt} must appear once per entrypoint");
    kept.concat()
}

fn first_diff(a: &[u8], b: &[u8]) -> usize {
    a.iter()
        .zip(b)
        .position(|(x, y)| x != y)
        .unwrap_or(a.len().min(b.len()))
}

/// `full` is `short` with one sequence inserted at two places. Returns the two
/// insert offsets (in `full`) and the sequence; asserts that is the whole diff.
fn two_insertions(full: &[u8], short: &[u8]) -> ([usize; 2], Vec<u8>) {
    assert!(full.len() > short.len());
    let d = full.len() - short.len();
    assert_eq!(d % 2, 0, "one sequence per entrypoint");
    let n = d / 2;
    let i = first_diff(full, short);
    let seq = full[i..i + n].to_vec();
    let mut v = short.to_vec();
    v.splice(i..i, seq.iter().copied());
    let j = first_diff(full, &v);
    assert!(j >= i + n && j + n <= full.len());
    assert_eq!(
        &full[j..j + n],
        seq.as_slice(),
        "both entrypoints get the same bytes"
    );
    v.splice(j..j, seq.iter().copied());
    assert_eq!(v, full, "the removed statement is the only difference");
    ([i, j], seq)
}

/// End offset of each `<destSpk> OpEqual OpVerify` in `script`.
fn dest_check_ends(script: &[u8], dest_spk: &[u8]) -> Vec<usize> {
    let mut needle = dest_spk.to_vec();
    needle.extend([OP_EQUAL, OP_VERIFY]);
    script
        .windows(needle.len())
        .enumerate()
        .filter(|(_, w)| *w == needle.as_slice())
        .map(|(i, _)| i + needle.len())
        .collect()
}

struct Seq {
    name: &'static str,
    source: &'static str,
    bytes: Vec<u8>,
}

/// Derive the binding sequences from one compiled vault, in compiled order.
/// Asserts they form one contiguous block right after each destination check.
fn spend_bindings(owner: &[u8], dest_spk: &[u8], delay: i64) -> Vec<Seq> {
    let full = compile(SIL, owner, dest_spk, delay);
    let mut found: Vec<([usize; 2], Seq)> = BINDINGS
        .iter()
        .map(|&(name, stmt)| {
            let short = compile(&without(stmt), owner, dest_spk, delay);
            let (at, bytes) = two_insertions(&full, &short);
            (
                at,
                Seq {
                    name,
                    source: stmt,
                    bytes,
                },
            )
        })
        .collect();
    found.sort_by_key(|(at, _)| at[0]);
    let ends = dest_check_ends(&full, dest_spk);
    assert_eq!(ends.len(), 2, "one destination check per entrypoint");
    for branch in 0..2 {
        let mut at = ends[branch];
        for (pos, seq) in &found {
            assert_eq!(
                pos[branch], at,
                "{} is not contiguous with the block",
                seq.name
            );
            at += seq.bytes.len();
        }
    }
    found.into_iter().map(|(_, s)| s).collect()
}

// ---------------------------------------------------------------------- main

/// `--out <path>` (the only argument). The path must not resolve inside the
/// checkout: writing there would dirty the tree the next run checks.
fn out_path() -> PathBuf {
    let usage = format!("usage: {COMMAND} -- --out <path outside the checkout>");
    let args: Vec<String> = std::env::args().skip(1).collect();
    let out = match args.as_slice() {
        [flag, path] if flag == "--out" => PathBuf::from(path),
        _ => panic!("{usage}"),
    };
    let name = out.file_name().unwrap_or_else(|| panic!("{usage}"));
    let parent = match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let parent = parent
        .canonicalize()
        .unwrap_or_else(|e| panic!("--out directory {}: {e}", parent.display()));
    let repo = Path::new(REPO).canonicalize().expect("canonicalize repo");
    assert!(
        !parent.starts_with(&repo),
        "--out {} is inside the checkout {}; write outside it (e.g. --out {OUT_ARG}) and copy",
        out.display(),
        repo.display()
    );
    parent.join(name)
}

fn main() {
    let out_file = out_path();
    let head = git(&["rev-parse", "HEAD"]);
    let porcelain = git(&["status", "--porcelain"]);
    let dirty = !porcelain.is_empty();
    if dirty && std::env::var("VECTOR_GEN_ALLOW_DIRTY").as_deref() != Ok("1") {
        panic!(
            "covenant-poc tree is dirty; commit first (or VECTOR_GEN_ALLOW_DIRTY=1 for a dev run):\n{porcelain}"
        );
    }
    let template_sha = git(&[
        "log",
        "-1",
        "--format=%H",
        "--",
        SIL_PATH,
        "src/template.rs",
    ]);
    let template_subject = git(&["log", "-1", "--format=%s", &template_sha]);

    let owner_a = derive_owner_pubkey(&[0x11u8; 64], 0, 0).unwrap();
    let owner_b = derive_owner_pubkey(&[0x22u8; 64], 0, 0).unwrap();
    let owner_c = vec![0u8; 32];
    let owner_d = vec![0xffu8; 32];
    let dest_pk_1 = addr(Prefix::Testnet, Version::PubKey, &[7u8; 32]);
    let dest_pk_2 = addr(
        Prefix::Mainnet,
        Version::PubKey,
        &derive_owner_pubkey(&[0x33u8; 64], 0, 0).unwrap(),
    );
    let mut ecdsa = vec![0x02u8];
    ecdsa.extend_from_slice(&[9u8; 32]);
    let dest_ecdsa = addr(Prefix::Mainnet, Version::PubKeyECDSA, &ecdsa);
    let dest_sh = addr(Prefix::Testnet, Version::ScriptHash, &[0xabu8; 32]);
    let delays = [
        ("D1", Delay::D1),
        ("D3", Delay::D3),
        ("D7", Delay::D7),
        ("D30", Delay::D30),
        ("D90", Delay::D90),
    ];

    // Cross-check: the raw compile used for the characterisation rows equals
    // the POC's product path for every delay x owner x destination kind.
    for (_, d) in delays {
        for o in [&owner_a, &owner_b] {
            for dst in [&dest_pk_1, &dest_ecdsa, &dest_sh] {
                let a = raw(o, &spk_bytes(dst), d.relative_units());
                let b = build_redeem_script_v3(&VaultParamsV3 {
                    owner_pubkey: o.clone(),
                    destination_address: dst.clone(),
                    delay: d,
                });
                assert_eq!(a, b, "raw compile != build_redeem_script_v3");
            }
        }
    }

    // product: the POC's public path, address in, bytes out.
    let cases: Vec<(&str, &Vec<u8>, &String, usize)> = vec![
        ("A-pk1-D1", &owner_a, &dest_pk_1, 0),
        ("A-pk1-D3", &owner_a, &dest_pk_1, 1),
        ("A-pk1-D7", &owner_a, &dest_pk_1, 2),
        ("A-pk1-D30", &owner_a, &dest_pk_1, 3),
        ("A-pk1-D90", &owner_a, &dest_pk_1, 4),
        ("B-pk1-D7", &owner_b, &dest_pk_1, 2),
        ("A-pk2-D7", &owner_a, &dest_pk_2, 2),
        ("B-pk2-D90", &owner_b, &dest_pk_2, 4),
        ("A-ecdsa-D1", &owner_a, &dest_ecdsa, 0),
        ("B-sh-D30", &owner_b, &dest_sh, 3),
        ("C-pk1-D1", &owner_c, &dest_pk_1, 0),
        ("D-sh-D90", &owner_d, &dest_sh, 4),
    ];
    let mut product = Vec::new();
    let mut block_per_row: Vec<Vec<u8>> = Vec::new();
    for (name, owner, dest, di) in &cases {
        let (dname, d) = delays[*di];
        let redeem = build_redeem_script_v3(&VaultParamsV3 {
            owner_pubkey: (*owner).clone(),
            destination_address: (*dest).clone(),
            delay: d,
        });
        let spk = p2sh_spk_bytes(&redeem);
        let testnet = p2sh_address(&redeem);
        assert_eq!(
            testnet,
            addr(Prefix::Testnet, Version::ScriptHash, &spk[4..36])
        );
        let mainnet = addr(Prefix::Mainnet, Version::ScriptHash, &spk[4..36]);
        let dest_spk = spk_bytes(dest);
        block_per_row.push(
            spend_bindings(owner, &dest_spk, d.relative_units())
                .into_iter()
                .flat_map(|s| s.bytes)
                .collect(),
        );
        product.push(J::O(vec![
            ("name", s(*name)),
            ("owner", s(hex(owner))),
            ("destinationAddress", s(dest.as_str())),
            ("destinationSpk", s(hex(&dest_spk))),
            ("delay", s(dname)),
            ("delayUnits", s(d.relative_units().to_string())),
            ("discriminant", J::I(d.discriminant() as i64)),
            ("redeem", s(hex(&redeem))),
            ("redeemLength", J::I(redeem.len() as i64)),
            ("p2shSpk", s(hex(&spk))),
            ("p2shTestnet", s(testnet)),
            ("p2shMainnet", s(mainnet)),
        ]));
    }

    // delays: int-encoding characterisation, fixed owner/spk.
    let spk1 = spk_bytes(&dest_pk_1);
    let delay_rows: Vec<J> = [
        0i64,
        1,
        2,
        15,
        16,
        17,
        127,
        128,
        255,
        256,
        32767,
        32768,
        65535,
        65536,
        8388607,
        8388608,
        86400,
        259200,
        604800,
        2592000,
        7776000,
        864000,
        6048000,
        25920000,
        77760000,
        2147483647,
        2147483648,
        549755813887,
        549755813888,
        9007199254740991,
    ]
    .iter()
    .map(|&v| {
        J::O(vec![
            ("delayUnits", s(v.to_string())),
            ("redeem", s(hex(&raw(&owner_a, &spk1, v)))),
        ])
    })
    .collect();

    // spkLengths: destination push-encoding characterisation.
    let spk_rows: Vec<J> = [0usize, 1, 34, 35, 74, 75, 76, 77, 100, 255, 256, 300, 520]
        .iter()
        .map(|&n| {
            let r = raw(&owner_a, &vec![0x5au8; n], 864000);
            J::O(vec![
                ("spkLength", J::I(n as i64)),
                ("spkByte", s("5a")),
                ("redeem", s(hex(&r))),
            ])
        })
        .collect();

    // outputCountCheck + spendBindings: tests/vault_v3.rs params() and its
    // v2-equivalence check (v3 == v2 + the binding block after each
    // destination check).
    let owner = derive_owner_pubkey(OWNER_SEED, 0, 0).unwrap();
    let destination = derive_recovery_address(OWNER_SEED, 0, 1).unwrap();
    let delay = Delay::D1;
    let dest_spk = spk_bytes(&destination);
    let v3 = build_redeem_script_v3(&VaultParamsV3 {
        owner_pubkey: owner.clone(),
        destination_address: destination.clone(),
        delay,
    });
    let v2 = build_redeem_script_v2(&VaultParamsV2 {
        owner_pubkey: owner.clone(),
        recovery_address: destination.clone(),
        clawback_address: destination.clone(),
        delay,
    });
    assert_eq!(
        p2sh_address(&v3),
        POC_ORACLE_P2SH,
        "POC oracle address moved"
    );

    let seqs = spend_bindings(&owner, &dest_spk, delay.relative_units());
    let block: Vec<u8> = seqs.iter().flat_map(|s| s.bytes.clone()).collect();
    for (k, b) in block_per_row.iter().enumerate() {
        assert_eq!(
            b, &block,
            "product row {} has a different binding block",
            cases[k].0
        );
    }
    let ends = dest_check_ends(&v2, &dest_spk);
    assert_eq!(ends.len(), 2);
    let mut expected = v2.clone();
    for &at in ends.iter().rev() {
        expected.splice(at..at, block.iter().copied());
    }
    assert_eq!(
        v3, expected,
        "v3 != v2 + binding block after each destination check"
    );
    let count_check = &seqs
        .iter()
        .find(|s| s.name == "outputCount")
        .expect("outputCount")
        .bytes;

    let output_count = J::O(vec![
        ("countCheck", s(hex(count_check))),
        ("owner", s(hex(&owner))),
        ("destinationAddress", s(destination.as_str())),
        ("destinationSpk", s(hex(&dest_spk))),
        ("delay", s("D1")),
        ("delayUnits", s(delay.relative_units().to_string())),
        ("redeemV2SameDestination", s(hex(&v2))),
        ("redeem", s(hex(&v3))),
        ("redeemLength", J::I(v3.len() as i64)),
        ("p2shTestnet", s(p2sh_address(&v3))),
    ]);

    let spend = J::O(vec![
        ("maxFeeSompi", s(MAX_FEE_SOMPI.to_string())),
        ("order", J::A(seqs.iter().map(|q| s(q.name)).collect())),
        (
            "sequences",
            J::A(
                seqs.iter()
                    .map(|q| {
                        J::O(vec![
                            ("name", s(q.name)),
                            ("source", s(q.source)),
                            ("opcodes", s(opcodes(&q.bytes))),
                            ("bytes", s(hex(&q.bytes))),
                            ("length", J::I(q.bytes.len() as i64)),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("block", s(hex(&block))),
        ("blockOpcodes", s(opcodes(&block))),
        ("blockLength", J::I(block.len() as i64)),
    ]);

    // destinationPrefixes: the same payload under each network prefix, through
    // the POC's spk_bytes (address in, committed SPK out).
    let prefix_rows: Vec<J> = [
        ("PubKey", Version::PubKey, vec![7u8; 32]),
        ("PubKeyECDSA", Version::PubKeyECDSA, ecdsa.clone()),
        ("ScriptHash", Version::ScriptHash, vec![0xabu8; 32]),
    ]
    .into_iter()
    .map(|(ver_name, ver, payload)| {
        let t = addr(Prefix::Testnet, ver, &payload);
        let m = addr(Prefix::Mainnet, ver, &payload);
        let (ts, ms) = (hex(&spk_bytes(&t)), hex(&spk_bytes(&m)));
        J::O(vec![
            ("version", s(ver_name)),
            ("testnetAddress", s(t)),
            ("mainnetAddress", s(m)),
            ("testnetSpk", s(ts)),
            ("mainnetSpk", s(ms)),
        ])
    })
    .collect();

    let state = if dirty {
        " (DIRTY TREE: do not commit this file)"
    } else {
        ""
    };
    let source = format!(
        "Generated by covenant-poc {SELF_PATH} at {head}{state}; template ({SIL_PATH}, src/template.rs) last changed at {template_sha} \"{template_subject}\". \
Regenerate (from a directory with no covenant-poc folder in it): `git clone {CLONE_URL} && cd covenant-poc && git checkout {head} && {COMMAND} -- --out {OUT_ARG}` writes the final file next to the clone; copy it to lib/vault/__tests__/poc-v3-vectors.json. \
'product' rows come from covenant_poc::template::build_redeem_script_v3 + p2sh_spk_bytes + p2sh_address (Testnet) and kaspa_addresses Mainnet ScriptHash over the same hash. \
'delays' and 'spkLengths' rows come from silverscript_lang::compile_contract({SIL_PATH}) with maxFeeSompi = template::MAX_FEE_SOMPI and the owner/destination of product row 'A-pk1-D1' (delays) or owner A + a synthetic N-byte 0x5a destination at delay 864000 (spkLengths); the generator asserts that compile equals build_redeem_script_v3 for every delay x owner x destination kind. \
'spendBindings' sequences are derived by deleting each require statement ('source') from the template, recompiling, and taking the bytes that disappear; 'order' is their order in the compiled script, and the generator asserts they form one contiguous block right after each '<destinationSpk> OpEqual OpVerify', identical for every product row. 'opcodes' is kaspa_txscript::script_to_str of 'bytes'. \
'outputCountCheck' is tests/vault_v3.rs params() (owner seed v3-owner-seed!00): its v3 redeem, the v2 redeem with both destinations equal, and the output-count sequence; the generator asserts v3 == v2 + spendBindings.block after each destination check and that the P2SH equals the POC test's oracle. \
'destinationPrefixes' rows are covenant_poc::template::spk_bytes over the same payload encoded as a kaspatest: and a kaspa: address. Do not hand-edit."
    );

    let doc = J::O(vec![
        ("_source", s(source)),
        ("product", J::A(product)),
        (
            "delays",
            J::O(vec![
                ("owner", s(hex(&owner_a))),
                ("destinationSpk", s(hex(&spk1))),
                ("rows", J::A(delay_rows)),
            ]),
        ),
        (
            "spkLengths",
            J::O(vec![
                ("owner", s(hex(&owner_a))),
                ("delayUnits", s("864000")),
                ("rows", J::A(spk_rows)),
            ]),
        ),
        ("outputCountCheck", output_count),
        ("spendBindings", spend),
        ("destinationPrefixes", J::A(prefix_rows)),
    ]);
    let mut out = String::new();
    write(&doc, 0, &mut out);
    out.push('\n');
    std::fs::write(&out_file, out).unwrap_or_else(|e| panic!("write {}: {e}", out_file.display()));
    eprintln!("wrote {}", out_file.display());
}
