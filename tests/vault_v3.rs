//! kastle-vault-v3 validation matrix (ADR-007), run against the LOCAL rusty-kaspa
//! v2.0.1 TxScriptEngine — no node, no RPC, no testnet.
//!
//! Each spend is a real P2SH spend: the UTXO is locked to `p2sh(redeem)`, the
//! signature script carries the entrypoint args + selector + the redeem script,
//! and the clawback signature is a real schnorr signature over the SIG_HASH_ALL
//! sighash of the exact spend tx.

use covenant_poc::derive::{
    derive_owner_privkey, derive_owner_pubkey, derive_recovery_address, enumerate_delays,
};
use covenant_poc::template::{
    build_redeem_script, build_redeem_script_v2, build_redeem_script_v3, p2sh_address, spk_bytes,
    Delay, VaultParams, VaultParamsV2, VaultParamsV3, MAX_FEE_SOMPI,
};
use kaspa_addresses::Address;
use kaspa_bip32::secp256k1::{schnorr, Keypair, Message, Secp256k1, XOnlyPublicKey};
use kaspa_consensus_core::hashing::sighash::{
    calc_schnorr_signature_hash, SigHashReusedValuesUnsync,
};
use kaspa_consensus_core::hashing::sighash_type::SIG_HASH_ALL;
use kaspa_consensus_core::subnets::SUBNETWORK_ID_NATIVE;
use kaspa_consensus_core::tx::{
    MutableTransaction, Transaction, TransactionId, TransactionInput, TransactionOutpoint,
    TransactionOutput, UtxoEntry, VerifiableTransaction,
};
use kaspa_txscript::caches::Cache;
use kaspa_txscript::script_builder::ScriptBuilder;
use kaspa_txscript::{
    pay_to_address_script, pay_to_script_hash_script, EngineCtx, EngineFlags, TxScriptEngine,
};
use kaspa_txscript_errors::TxScriptError;
use silverscript_lang::compiler::{compile_contract, CompileOptions};

const V3_SIL: &str = include_str!("../fixtures/kastle-vault-v3.sil");

// Owner seed; the attacker holds this seed too (the seed-theft threat model).
const OWNER_SEED: &[u8] = b"v3-owner-seed!00";
// An address the creator never committed.
const ATTACKER_SEED: &[u8] = b"v3-attacker-s!00";

const DELAY: Delay = Delay::D1;
const VAULT_AMOUNT: u64 = 500_000_000;
const FEE: u64 = 1_000_000;
const VAULT_BLOCK_DAA: u64 = 507_000_000;

/// The committed destination. Test placement only: the existing index-1 slot
/// (derive.rs) of the owner seed, so seed-only discovery has everything it needs.
fn destination() -> String {
    derive_recovery_address(OWNER_SEED, 0, 1).unwrap()
}

fn attacker() -> String {
    derive_recovery_address(ATTACKER_SEED, 0, 0).unwrap()
}

fn params() -> VaultParamsV3 {
    VaultParamsV3 {
        owner_pubkey: derive_owner_pubkey(OWNER_SEED, 0, 0).unwrap(),
        destination_address: destination(),
        delay: DELAY,
    }
}

enum Branch {
    /// Owner-signed with this 32-byte secret.
    Clawback([u8; 32]),
    Withdraw,
    /// A raw selector number with no entrypoint args. The ABI cannot build a
    /// selector for a function that does not exist, so it is pushed by hand.
    Selector(i64),
}

/// Spend the v3 vault UTXO to `pay_to` (one output, `VAULT_AMOUNT - FEE`) with
/// input `sequence`, through the local engine. Returns the engine verdict and,
/// for clawback, the schnorr signature with the sighash message it signs.
fn spend(
    branch: Branch,
    pay_to: &str,
    sequence: u64,
) -> (
    Result<(), TxScriptError>,
    Option<(schnorr::Signature, Message)>,
) {
    spend_outputs(branch, &[(pay_to, VAULT_AMOUNT - FEE)], sequence)
}

/// Spend the v3 vault UTXO to the given `(address, amount)` outputs, in order.
/// The amounts must sum to at most `VAULT_AMOUNT`; the rest is the fee.
fn spend_outputs(
    branch: Branch,
    outputs: &[(&str, u64)],
    sequence: u64,
) -> (
    Result<(), TxScriptError>,
    Option<(schnorr::Signature, Message)>,
) {
    spend_inputs(branch, &[In::Vault(VAULT_AMOUNT)], outputs, sequence)
}

/// One input of a spend, in tx order.
#[derive(Clone, Copy)]
enum In {
    /// A UTXO locked to this vault's P2SH, holding this amount. The engine runs
    /// on every one of these.
    Vault(u64),
    /// A UTXO the attacker owns (pay-to-pubkey), holding this amount. Its own
    /// script is not executed here: only its amount is visible to the vault
    /// script through introspection.
    Foreign(u64),
}

/// Spend the given inputs (in order) to the given outputs, with the same
/// `sequence` on every input. Runs the engine on EVERY vault input; the verdict
/// is the first vault input that fails, or Ok. For clawback, each vault input
/// carries its own owner signature over SIG_HASH_ALL; the returned proof is the
/// one for the first vault input.
fn spend_inputs(
    branch: Branch,
    inputs: &[In],
    outputs: &[(&str, u64)],
    sequence: u64,
) -> (
    Result<(), TxScriptError>,
    Option<(schnorr::Signature, Message)>,
) {
    let total_in: u64 = inputs
        .iter()
        .map(|i| match *i {
            In::Vault(v) | In::Foreign(v) => v,
        })
        .sum();
    assert!(outputs.iter().map(|(_, v)| v).sum::<u64>() <= total_in);
    let p = params();
    let redeem = build_redeem_script_v3(&p);

    // Independent oracle for the arg order in template.rs: the test compiles the
    // fixture itself and must get the same bytes. It also gives the ABI that
    // builds the signature script.
    let compiled = compile_contract(
        V3_SIL,
        &[
            p.owner_pubkey.clone().into(),
            spk_bytes(&p.destination_address).into(),
            p.delay.relative_units().into(),
            MAX_FEE_SOMPI.into(),
        ],
        CompileOptions::default(),
    )
    .expect("v3 fixture compiles");
    assert_eq!(
        compiled.script, redeem,
        "template.rs must bind args in order"
    );

    let attacker_spk = pay_to_address_script(&Address::try_from(attacker().as_str()).unwrap());
    let utxos: Vec<UtxoEntry> = inputs
        .iter()
        .map(|i| match *i {
            In::Vault(v) => UtxoEntry::new(
                v,
                pay_to_script_hash_script(&redeem),
                VAULT_BLOCK_DAA,
                false,
                None,
            ),
            In::Foreign(v) => UtxoEntry::new(v, attacker_spk.clone(), VAULT_BLOCK_DAA, false, None),
        })
        .collect();
    let tx_inputs = (0..inputs.len())
        .map(|i| {
            TransactionInput::new(
                TransactionOutpoint::new(TransactionId::from_bytes([7u8 + i as u8; 32]), 0),
                vec![],
                sequence,
                1,
            )
        })
        .collect();
    let vault_idx: Vec<usize> = inputs
        .iter()
        .enumerate()
        .filter(|(_, i)| matches!(i, In::Vault(_)))
        .map(|(n, _)| n)
        .collect();
    assert!(
        !vault_idx.is_empty(),
        "a spend needs at least one vault input"
    );
    let outputs = outputs
        .iter()
        .map(|&(addr, value)| {
            TransactionOutput::new(
                value,
                pay_to_address_script(&Address::try_from(addr).unwrap()),
            )
        })
        .collect();
    let tx = Transaction::new(0, tx_inputs, outputs, 0, SUBNETWORK_ID_NATIVE, 0, vec![]);
    let mut tx = MutableTransaction::with_entries(tx, utxos.clone());
    let reused = SigHashReusedValuesUnsync::new();

    // The Kaspa sighash does not cover signature scripts, so every vault
    // input's signature can be made on the unsigned tx.
    let mut proof = None;
    for &idx in &vault_idx {
        let mut sigscript = match branch {
            Branch::Clawback(secret) => {
                let sig_hash =
                    calc_schnorr_signature_hash(&tx.as_verifiable(), idx, SIG_HASH_ALL, &reused);
                let msg = Message::from_digest_slice(sig_hash.as_bytes().as_slice()).unwrap();
                let keypair = Keypair::from_seckey_slice(&Secp256k1::new(), &secret).unwrap();
                let sig = keypair.sign_schnorr(msg);
                let mut bytes = sig.as_ref().to_vec();
                bytes.push(SIG_HASH_ALL.to_u8());
                proof.get_or_insert((sig, msg));
                compiled
                    .build_sig_script("clawback", vec![bytes.into()])
                    .expect("sigscript builds")
            }
            Branch::Withdraw => compiled
                .build_sig_script("withdraw", vec![])
                .expect("sigscript builds"),
            Branch::Selector(n) => {
                assert!(
                    compiled.build_sig_script("nonexistent", vec![]).is_err(),
                    "the ABI must refuse an unknown entrypoint"
                );
                ScriptBuilder::new().add_i64(n).unwrap().drain()
            }
        };
        sigscript.extend(ScriptBuilder::new().add_data(&redeem).unwrap().drain());
        tx.tx.inputs[idx].signature_script = sigscript;
    }

    let tx = tx.as_verifiable();
    let sig_cache = Cache::new(10_000);
    let verdict = vault_idx.iter().try_for_each(|&idx| {
        TxScriptEngine::from_transaction_input(
            &tx,
            &tx.inputs()[idx],
            idx,
            &utxos[idx],
            EngineCtx::new(&sig_cache).with_reused(&reused),
            EngineFlags {
                covenants_enabled: true,
                ..Default::default()
            },
        )
        .execute()
    });
    (verdict, proof)
}

fn owner_secret() -> [u8; 32] {
    derive_owner_privkey(OWNER_SEED, 0, 0).unwrap()
}

/// A failed `require(...)` in the redeem script.
fn is_require_failure(err: &TxScriptError) -> bool {
    matches!(err, TxScriptError::VerifyError | TxScriptError::EvalFalse)
}

/// Seed-only discovery: from the seed alone (owner at index 0, destination at
/// index 1) plus the fixed delay enum, a cold scan rebuilds exactly ONE P2SH, and
/// it equals the vault address the creator funded.
#[test]
fn v3_seed_only_discovery_rebuilds_same_p2sh() {
    let vault_p2sh = p2sh_address(&build_redeem_script_v3(&params()));

    let matches: Vec<Delay> = enumerate_delays()
        .into_iter()
        .filter(|&delay| {
            let cold = VaultParamsV3 {
                owner_pubkey: derive_owner_pubkey(OWNER_SEED, 0, 0).unwrap(),
                destination_address: derive_recovery_address(OWNER_SEED, 0, 1).unwrap(),
                delay,
            };
            p2sh_address(&build_redeem_script_v3(&cold)) == vault_p2sh
        })
        .collect();
    assert_eq!(
        matches,
        vec![DELAY],
        "exactly one delay must rebuild the vault"
    );
}

/// Seed theft, clawback branch: the attacker has the owner key and signs a
/// clawback to a foreign address. The signature is VALID (checked with secp256k1
/// outside the script), yet the engine REJECTS the spend. The control spend is
/// identical except for output[0]: it pays the committed destination and is
/// ACCEPTED. So the destination constraint is the only cause of the rejection.
#[test]
fn v3_attacker_clawback_to_foreign_address_rejected() {
    assert_ne!(destination(), attacker());
    let (verdict, proof) = spend(Branch::Clawback(owner_secret()), &attacker(), 0);
    let err = verdict.expect_err("clawback to a foreign address must be rejected");
    assert!(
        is_require_failure(&err),
        "expected require failure, got {err:?}"
    );

    // The attacker signature verifies against the owner key on its own.
    let (sig, msg) = proof.unwrap();
    let owner = derive_owner_pubkey(OWNER_SEED, 0, 0).unwrap();
    let owner = XOnlyPublicKey::from_slice(&owner).unwrap();
    assert_eq!(
        Secp256k1::verification_only().verify_schnorr(&sig, &msg, &owner),
        Ok(()),
        "attacker holds a VALID owner signature over the spend"
    );

    let (control, _) = spend(Branch::Clawback(owner_secret()), &destination(), 0);
    assert_eq!(
        control,
        Ok(()),
        "same sig path to the committed destination"
    );
}

/// Pre-delay withdraw: the input sequence is one unit short of `delay`. The
/// script's `this.age >= delay` (OpCheckSequenceVerify) REJECTS it.
///
/// Boundary: the engine checks `sequence >= delay`; consensus
/// (`check_sequence_lock`, kaspa-consensus) checks that the UTXO age covers the
/// sequence. Together they force age >= delay. The consensus half is not in
/// kaspa-txscript; it was proven on-chain in V4.2 (V2_SEEDTHEFT_FINDINGS.md).
#[test]
fn v3_pre_delay_withdraw_rejected() {
    let short = DELAY.relative_units() as u64 - 1;
    let (verdict, _) = spend(Branch::Withdraw, &destination(), short);
    let err = verdict.expect_err("pre-delay withdraw must be rejected");
    assert!(
        matches!(err, TxScriptError::UnsatisfiedLockTime(_)),
        "expected relative-timelock failure, got {err:?}"
    );
}

/// Legitimate withdraw after the delay to the committed destination: ACCEPTED.
/// Negative control on the same branch and sequence: a foreign output is
/// REJECTED, so withdraw carries the same destination constraint as clawback.
#[test]
fn v3_withdraw_to_destination_after_delay_accepted() {
    let full = DELAY.relative_units() as u64;
    let (verdict, _) = spend(Branch::Withdraw, &destination(), full);
    assert_eq!(verdict, Ok(()), "withdraw after delay must be accepted");

    let (foreign, _) = spend(Branch::Withdraw, &attacker(), full);
    let err = foreign.expect_err("withdraw to a foreign address must be rejected");
    assert!(
        is_require_failure(&err),
        "expected require failure, got {err:?}"
    );
}

/// Legitimate clawback before the delay (sequence 0) to the committed
/// destination: ACCEPTED. A wrong key on the same tx is REJECTED, so the owner
/// signature check is still live.
#[test]
fn v3_clawback_to_destination_before_delay_accepted() {
    let (verdict, _) = spend(Branch::Clawback(owner_secret()), &destination(), 0);
    assert_eq!(
        verdict,
        Ok(()),
        "owner clawback to destination must be accepted"
    );

    let wrong_key = derive_owner_privkey(ATTACKER_SEED, 0, 0).unwrap();
    let (verdict, _) = spend(Branch::Clawback(wrong_key), &destination(), 0);
    assert!(
        verdict.is_err(),
        "clawback signed by a non-owner key must fail"
    );
}

/// Dust paid to the destination: small enough to be worthless, valid as an
/// output to the local engine (the engine does not apply standardness rules).
const DUST: u64 = 1_000;

/// Value diversion, clawback branch: a thief with the owner key signs a tx whose
/// output[0] pays the committed destination a dust amount and whose output[1]
/// pays the thief the rest. output[0] passes the destination check and the
/// signature is VALID, so before the output-count binding this was ACCEPTED.
/// Now REJECTED by `tx.outputs.length == 1`.
#[test]
fn v3_clawback_dust_to_destination_plus_thief_rejected() {
    let (dest, thief) = (destination(), attacker());
    let (verdict, proof) = spend_outputs(
        Branch::Clawback(owner_secret()),
        &[(&dest, DUST), (&thief, VAULT_AMOUNT - FEE - DUST)],
        0,
    );
    let err = verdict.expect_err("dust-to-destination + thief output must be rejected");
    assert!(
        is_require_failure(&err),
        "expected require failure, got {err:?}"
    );

    let (sig, msg) = proof.unwrap();
    let owner = derive_owner_pubkey(OWNER_SEED, 0, 0).unwrap();
    let owner = XOnlyPublicKey::from_slice(&owner).unwrap();
    assert_eq!(
        Secp256k1::verification_only().verify_schnorr(&sig, &msg, &owner),
        Ok(()),
        "the thief holds a VALID owner signature over the two-output spend"
    );
}

/// Value diversion, withdraw branch: after the delay, anyone holding the redeem
/// script (published by the first legitimate withdraw) builds the same
/// dust + thief split. REJECTED. Control on the same branch and sequence: the
/// single full output to the destination is ACCEPTED, so the rejection comes
/// from the second output and not from the delay.
///
/// The binding is a COUNT, not an address rule: a split into two outputs that
/// BOTH pay the destination is also REJECTED. One vault UTXO, one output.
#[test]
fn v3_withdraw_after_delay_with_second_output_rejected() {
    let full = DELAY.relative_units() as u64;
    let dest = destination();
    let thief = attacker();

    let (verdict, _) = spend_outputs(
        Branch::Withdraw,
        &[(&dest, DUST), (&thief, VAULT_AMOUNT - FEE - DUST)],
        full,
    );
    let err = verdict.expect_err("withdraw with a thief output must be rejected");
    assert!(
        is_require_failure(&err),
        "expected require failure, got {err:?}"
    );

    let half = (VAULT_AMOUNT - FEE) / 2;
    let (verdict, _) = spend_outputs(Branch::Withdraw, &[(&dest, half), (&dest, half)], full);
    let err = verdict.expect_err("two outputs, even both to the destination, are rejected");
    assert!(
        is_require_failure(&err),
        "expected require failure, got {err:?}"
    );

    let (control, _) = spend(Branch::Withdraw, &dest, full);
    assert_eq!(control, Ok(()), "single full output after the delay");
}

/// The contract has two entrypoints, selector 0 (clawback) and 1 (withdraw).
/// Any other selector falls through to the compiler's `OpDrop OpFalse OpVerify`
/// default arm: REJECTED, even with the delay met and a valid output.
#[test]
fn v3_unknown_selector_rejected() {
    let full = DELAY.relative_units() as u64;
    for n in [2, 3, -1] {
        let (verdict, _) = spend(Branch::Selector(n), &destination(), full);
        let err = verdict.expect_err("unknown selector must be rejected");
        assert!(
            is_require_failure(&err),
            "selector {n}: expected require failure, got {err:?}"
        );
    }
    // Same tx with the real withdraw selector is accepted: only the selector
    // differs.
    let (control, _) = spend(Branch::Withdraw, &destination(), full);
    assert_eq!(control, Ok(()));
}

/// `MAX_FEE_SOMPI` as a u64 amount.
const CAP: u64 = MAX_FEE_SOMPI as u64;

/// Fee drain, withdraw branch. After the delay the branch needs no signature,
/// only the redeem script, which any earlier spend has published. A miner pays
/// the committed destination 1 sompi and keeps the rest as the fee. Before the
/// fee cap this was ACCEPTED. Now REJECTED by
/// `output[0].value >= <vault input>.value - maxFeeSompi`.
/// Control on the same branch and sequence: the normal fee is ACCEPTED.
#[test]
fn fee_drain_withdraw_rejected() {
    let full = DELAY.relative_units() as u64;
    let (verdict, _) = spend_outputs(Branch::Withdraw, &[(&destination(), 1)], full);
    let err = verdict.expect_err("1 sompi to destination + rest as fee must be rejected");
    assert!(
        is_require_failure(&err),
        "expected require failure, got {err:?}"
    );

    let (control, _) = spend(Branch::Withdraw, &destination(), full);
    assert_eq!(control, Ok(()), "same branch, normal fee");
}

/// Fee drain, clawback branch: the same shape, signed with the owner key. The
/// signature is VALID, yet the spend is REJECTED. Before the fee cap this was
/// the pinned residual `v3_residual_fee_channel_not_bound` (ACCEPTED).
#[test]
fn fee_drain_clawback_rejected() {
    let (verdict, proof) =
        spend_outputs(Branch::Clawback(owner_secret()), &[(&destination(), 1)], 0);
    let err = verdict.expect_err("1 sompi to destination + rest as fee must be rejected");
    assert!(
        is_require_failure(&err),
        "expected require failure, got {err:?}"
    );

    let (sig, msg) = proof.unwrap();
    let owner = derive_owner_pubkey(OWNER_SEED, 0, 0).unwrap();
    let owner = XOnlyPublicKey::from_slice(&owner).unwrap();
    assert_eq!(
        Secp256k1::verification_only().verify_schnorr(&sig, &msg, &owner),
        Ok(()),
        "the drain carries a VALID owner signature"
    );

    let (control, _) = spend(Branch::Clawback(owner_secret()), &destination(), 0);
    assert_eq!(control, Ok(()), "same branch, normal fee");
}

/// Boundary: fee of exactly `MAX_FEE_SOMPI` is ACCEPTED on both branches. The
/// cap is inclusive (`>=`), not off by one.
#[test]
fn fee_at_cap_accepted() {
    let full = DELAY.relative_units() as u64;
    let dest = destination();
    let at_cap = [(dest.as_str(), VAULT_AMOUNT - CAP)];

    let (verdict, _) = spend_outputs(Branch::Withdraw, &at_cap, full);
    assert_eq!(verdict, Ok(()), "withdraw with fee == cap");

    let (verdict, _) = spend_outputs(Branch::Clawback(owner_secret()), &at_cap, 0);
    assert_eq!(verdict, Ok(()), "clawback with fee == cap");
}

/// Boundary: fee of `MAX_FEE_SOMPI + 1` is REJECTED on both branches.
#[test]
fn fee_one_over_cap_rejected() {
    let full = DELAY.relative_units() as u64;
    let dest = destination();
    let over = [(dest.as_str(), VAULT_AMOUNT - CAP - 1)];

    let (verdict, _) = spend_outputs(Branch::Withdraw, &over, full);
    let err = verdict.expect_err("withdraw with fee == cap + 1 must be rejected");
    assert!(
        is_require_failure(&err),
        "withdraw: expected require failure, got {err:?}"
    );

    let (verdict, _) = spend_outputs(Branch::Clawback(owner_secret()), &over, 0);
    let err = verdict.expect_err("clawback with fee == cap + 1 must be rejected");
    assert!(
        is_require_failure(&err),
        "clawback: expected require failure, got {err:?}"
    );
}

/// Input ordering. The attacker puts one of their own UTXOs (worth exactly the
/// cap) at input 0 and the vault at input 1, then pays the destination 1 sompi.
/// A floor read from input 0 would be `cap - cap = 0` and ACCEPT. REJECTED.
///
/// Since `tx.inputs.length == 1`, a foreign input in front of the vault is no
/// longer a legal shape at all: the second half, the same two inputs with the
/// vault value forwarded, was the ACCEPTED control before the input count and
/// is now REJECTED too. So this test no longer isolates the
/// `this.activeInputIndex` floor (with one input the index is always 0); the
/// input count rejects both spends first.
#[test]
fn fee_drain_vault_not_first_input_rejected() {
    let full = DELAY.relative_units() as u64;
    let dest = destination();
    let inputs = [In::Foreign(CAP), In::Vault(VAULT_AMOUNT)];

    let (verdict, _) = spend_inputs(Branch::Withdraw, &inputs, &[(&dest, 1)], full);
    let err = verdict.expect_err("drain with the vault at input 1 must be rejected");
    assert!(
        is_require_failure(&err),
        "expected require failure, got {err:?}"
    );

    let (forwarded, _) = spend_inputs(
        Branch::Withdraw,
        &inputs,
        &[(&dest, VAULT_AMOUNT + CAP - FEE)],
        full,
    );
    assert_eq!(
        forwarded,
        Err(TxScriptError::VerifyError),
        "vault at input 1, value forwarded: rejected by the input count"
    );
}

/// The count check still rejects a second output on its own, before the amount
/// check runs. Here output[0] keeps all but `FEE + DUST` (well under the cap),
/// so the amount floor alone would pass; only `tx.outputs.length == 1` can
/// reject. Byte order (count check before amount check in each branch) is
/// pinned in `v3_is_v2_plus_count_and_fee_checks`.
#[test]
fn second_output_rejected_by_count_even_under_fee_cap() {
    const _: () = assert!(FEE + DUST < CAP, "the split must stay under the cap");
    let full = DELAY.relative_units() as u64;
    let (dest, thief) = (destination(), attacker());
    let split = [
        (dest.as_str(), VAULT_AMOUNT - FEE - DUST),
        (thief.as_str(), DUST),
    ];

    let (verdict, _) = spend_outputs(Branch::Withdraw, &split, full);
    let err = verdict.expect_err("withdraw: second output must be rejected");
    assert!(
        is_require_failure(&err),
        "withdraw: expected require failure, got {err:?}"
    );

    let (verdict, _) = spend_outputs(Branch::Clawback(owner_secret()), &split, 0);
    let err = verdict.expect_err("clawback: second output must be rejected");
    assert!(
        is_require_failure(&err),
        "clawback: expected require failure, got {err:?}"
    );
}

/// Ordering probe: the count check runs BEFORE any amount is read. Both checks
/// fail with a plain require failure on a normal two-output tx, so a normal tx
/// cannot tell their order apart. This one can: output[0] holds 2^63 sompi,
/// which `OpTxOutputAmount` cannot push as an i64 (`NumberTooBig`). Count first
/// gives `VerifyError`; amount first would give `NumberTooBig`. The tx is
/// engine-only (consensus caps amounts far below 2^63); it exists to observe
/// which opcode fires first, on both branches.
#[test]
fn count_check_runs_before_amount_read() {
    let full = DELAY.relative_units() as u64;
    let (dest, thief) = (destination(), attacker());
    let outputs = [(dest.as_str(), 1u64 << 63), (thief.as_str(), 1)];
    let inputs = [In::Vault(u64::MAX)];

    for (what, branch, seq) in [
        ("withdraw", Branch::Withdraw, full),
        ("clawback", Branch::Clawback(owner_secret()), 0),
    ] {
        let (verdict, _) = spend_inputs(branch, &inputs, &outputs, seq);
        assert_eq!(
            verdict,
            Err(TxScriptError::VerifyError),
            "{what}: the count check must reject before the amount is read"
        );
    }
}

/// Two vault UTXOs in one tx: REJECTED by `tx.inputs.length == 1`.
///
/// The fee floor is per input: each vault input checks
/// `output[0] >= its own value - cap`. Without the input count, two vault UTXOs
/// (two deposits to the same vault address) needed only
/// `output[0] >= max(value) - cap`, and the whole other UTXO went to the fee.
/// Here: two 5 KAS vault UTXOs, one 4.9 KAS output, fee 5.1 KAS, no signature
/// (withdraw after the delay). Before the input count this exact tx was the
/// pinned residual `v3_residual_two_vault_inputs_fee_channel_not_bound`
/// (ACCEPTED), so the fee floor alone passes it; only the input count rejects.
///
/// Ordering probe: the input count runs BEFORE any amount is read. The vault
/// inputs and output[0] hold 2^63 sompi, which `OpTxInputAmount` /
/// `OpTxOutputAmount` cannot push as an i64 (`NumberTooBig`). Count first gives
/// `VerifyError`; amount first would give `NumberTooBig`. The one-input control
/// with the same amounts DOES reach the amount read and returns
/// `NumberTooBig`, so the probe tx is live. Engine-only amounts, as in
/// `count_check_runs_before_amount_read`.
///
/// Control: the one-input withdraw at the same sequence is ACCEPTED.
#[test]
fn two_vault_inputs_rejected() {
    let full = DELAY.relative_units() as u64;
    let dest = destination();

    let (verdict, _) = spend_inputs(
        Branch::Withdraw,
        &[In::Vault(VAULT_AMOUNT), In::Vault(VAULT_AMOUNT)],
        &[(&dest, VAULT_AMOUNT - CAP)],
        full,
    );
    assert_eq!(
        verdict,
        Err(TxScriptError::VerifyError),
        "two vault inputs must be rejected by the input count"
    );

    const HUGE: u64 = 1 << 63;
    let probe_out = [(dest.as_str(), HUGE)];
    for (what, branch, seq) in [
        ("withdraw", Branch::Withdraw, full),
        ("clawback", Branch::Clawback(owner_secret()), 0),
    ] {
        let (verdict, _) = spend_inputs(
            branch,
            &[In::Vault(HUGE), In::Vault(HUGE - 1)],
            &probe_out,
            seq,
        );
        assert_eq!(
            verdict,
            Err(TxScriptError::VerifyError),
            "{what}: the input count must reject before any amount is read"
        );
    }
    let (live, _) = spend_inputs(Branch::Withdraw, &[In::Vault(HUGE)], &probe_out, full);
    assert!(
        matches!(live, Err(TxScriptError::NumberTooBig(_))),
        "one input: the probe must reach the amount read, got {live:?}"
    );

    let (control, _) = spend(Branch::Withdraw, &dest, full);
    assert_eq!(control, Ok(()), "one-input withdraw after the delay");
}

/// The cost of the input count, pinned: an owner cannot add a separate,
/// non-vault input to pay the fee. Here the vault forwards its WHOLE value to the
/// destination and a foreign UTXO (worth `FEE`) pays the fee; the fee floor
/// alone passes (`output[0] == vault value`). REJECTED on both branches, with a
/// valid owner signature on clawback, by `tx.inputs.length == 1`. The fee must
/// come out of the vault UTXO itself.
///
/// Control: the one-input clawback (fee taken from the vault) is ACCEPTED.
#[test]
fn non_vault_fee_input_rejected() {
    let full = DELAY.relative_units() as u64;
    let dest = destination();
    let inputs = [In::Vault(VAULT_AMOUNT), In::Foreign(FEE)];
    let whole = [(dest.as_str(), VAULT_AMOUNT)];

    for (what, branch, seq) in [
        ("clawback", Branch::Clawback(owner_secret()), 0),
        ("withdraw", Branch::Withdraw, full),
    ] {
        let (verdict, _) = spend_inputs(branch, &inputs, &whole, seq);
        assert_eq!(
            verdict,
            Err(TxScriptError::VerifyError),
            "{what}: a separate fee input must be rejected by the input count"
        );
    }

    let (control, _) = spend(Branch::Clawback(owner_secret()), &dest, 0);
    assert_eq!(control, Ok(()), "one-input clawback, fee from the vault");
}

/// Determinism: same inputs give identical script bytes and P2SH address; each
/// of the three inputs is committed (changing one changes the script).
#[test]
fn v3_determinism_identical_script_bytes() {
    let s1 = build_redeem_script_v3(&params());
    let s2 = build_redeem_script_v3(&params());
    assert_eq!(s1, s2, "v3 redeem script must be byte-identical");
    assert_eq!(p2sh_address(&s1), p2sh_address(&s2));
    // Change detector: any template or compiler-pin change that moves a byte
    // moves this address. Re-recorded on feat/vault-v3-fee-cap (input count
    // added); before it: kaspatest:pq07h4km…ushjz (fee cap), kaspatest:pqzjruhz…ujqg4
    // (output count, feat/vault-v3-bind-value), and kaspatest:pq48d3as…0we8g.
    assert_eq!(
        p2sh_address(&s1),
        "kaspatest:pq7w0cygwxmw3v4xqjrp6s7tmavzspy3nvaa03plvsgn2fjnq0yjsfvyz4h9f"
    );

    let other_owner = VaultParamsV3 {
        owner_pubkey: derive_owner_pubkey(ATTACKER_SEED, 0, 0).unwrap(),
        ..params()
    };
    let other_dest = VaultParamsV3 {
        destination_address: attacker(),
        ..params()
    };
    let other_delay = VaultParamsV3 {
        delay: Delay::D7,
        ..params()
    };
    for (what, p) in [
        ("owner", other_owner),
        ("destination", other_dest),
        ("delay", other_delay),
    ] {
        assert_ne!(
            s1,
            build_redeem_script_v3(&p),
            "{what} must change the script"
        );
    }
}

/// The count and fee checks are the ONLY opcode changes from the v2 sequence.
/// Before them, v3 compiled to the same bytes as v2 with both destinations equal
/// (the opcode sequence V4 validated on-chain). Now v3 is that v2 script with
/// exactly one 20-byte insertion after each branch's destination check, both
/// count checks FIRST (output count, then input count):
///
///   OpTxOutputCount OP_1 OpNumEqual OpVerify        (= `require(tx.outputs.length == 1)`)
///   OpTxInputCount  OP_1 OpNumEqual OpVerify        (= `require(tx.inputs.length == 1)`)
///   OP_0 OpTxOutputAmount                           (= `tx.outputs[0].value`)
///   OpTxInputIndex OpTxInputAmount                  (= `tx.inputs[this.activeInputIndex].value`)
///   <10_000_000> OpSub OpGreaterThanOrEqual OpVerify (= `>= ... - maxFeeSompi`)
///
/// Order matters: OpVerify aborts on the first false, so a two-output or
/// two-input tx fails a count check and never reaches the amount opcodes.
///
/// Every other byte — selector dispatch, checkSig, destination push, the
/// `this.age >= delay` sequence check — is unchanged and in the same order.
/// The bytes DO change, so the P2SH address changes and the v2 TN10 receipts do
/// NOT carry over to v3 (re-validation needed; see V3_TEMPLATE.md).
#[test]
fn v3_is_v2_plus_count_and_fee_checks() {
    let p = params();
    let v3 = build_redeem_script_v3(&p);
    let v2 = build_redeem_script_v2(&VaultParamsV2 {
        owner_pubkey: p.owner_pubkey.clone(),
        recovery_address: p.destination_address.clone(),
        clawback_address: p.destination_address.clone(),
        delay: p.delay,
    });
    assert_ne!(v3, v2, "the count and fee checks must change the bytes");

    // `<destSpk> OpEqual OpVerify` closes the destination check in each branch.
    const OP_EQUAL: u8 = 0x87;
    const OP_VERIFY: u8 = 0x69;
    const COUNT_CHECK: [u8; 4] = [0xb4, 0x51, 0x9c, 0x69];
    const INPUT_COUNT_CHECK: [u8; 4] = [0xb3, 0x51, 0x9c, 0x69];
    // OP_0 OpTxOutputAmount OpTxInputIndex OpTxInputAmount
    // OP_DATA_4 <10_000_000 as script num: 80 96 98 00> OpSub
    // OpGreaterThanOrEqual OpVerify
    const FEE_CHECK: [u8; 12] = [
        0x00, 0xc2, 0xb9, 0xbe, 0x04, 0x80, 0x96, 0x98, 0x00, 0x94, 0xa2, 0x69,
    ];
    assert_eq!(MAX_FEE_SOMPI, 0x98_96_80, "FEE_CHECK pushes 10_000_000");
    let insert: Vec<u8> = COUNT_CHECK
        .iter()
        .chain(&INPUT_COUNT_CHECK)
        .chain(&FEE_CHECK)
        .copied()
        .collect();
    assert_eq!(insert.len(), 20);

    let mut dest_check = spk_bytes(&p.destination_address);
    dest_check.extend([OP_EQUAL, OP_VERIFY]);
    let ends: Vec<usize> = v2
        .windows(dest_check.len())
        .enumerate()
        .filter(|(_, w)| *w == dest_check.as_slice())
        .map(|(i, _)| i + dest_check.len())
        .collect();
    assert_eq!(ends.len(), 2, "one destination check per branch");

    let mut expected = v2.clone();
    for &at in ends.iter().rev() {
        expected.splice(at..at, insert.iter().copied());
    }
    assert_eq!(
        v3, expected,
        "v3 == v2 + (output count, input count, fee check) after each dest check"
    );
    assert_eq!(v3.len(), v2.len() + 2 * insert.len());
}

/// v1 and v2 output is unchanged by the v3 work. Literal oracles, recorded on
/// main (3f532a7) BEFORE this branch touched template.rs. The `cross-process!00`
/// address is the v2 receipt in V2_SEEDTHEFT_FINDINGS.md.
#[test]
fn v1_v2_outputs_unchanged() {
    let owner = derive_owner_pubkey(b"golden-owner-s!0", 0, 0).unwrap();
    let rec = derive_recovery_address(b"golden-recov-s!0", 0, 0).unwrap();
    let claw = derive_recovery_address(b"golden-clawb-s!0", 0, 0).unwrap();
    let v1 = build_redeem_script(&VaultParams {
        owner_pubkey: owner.clone(),
        recovery_address: rec.clone(),
        delay: Delay::D7,
    });
    let v2 = build_redeem_script_v2(&VaultParamsV2 {
        owner_pubkey: owner,
        recovery_address: rec,
        clawback_address: claw,
        delay: Delay::D7,
    });
    assert_eq!(
        p2sh_address(&v1),
        "kaspatest:pqy3wf35fa4jpcgewpmmrx2crzussg6fu67zwvt6xzgft2y7m6n9vjcxkq2uh"
    );
    assert_eq!(
        p2sh_address(&v2),
        "kaspatest:pqkjjldt89lrr3u7whwzxqakj03fplljuznxckgpwmlqce98qemuuhlvfz7u0"
    );

    let seed = b"cross-process!00";
    let receipt = build_redeem_script_v2(&VaultParamsV2 {
        owner_pubkey: derive_owner_pubkey(seed, 0, 0).unwrap(),
        recovery_address: derive_recovery_address(seed, 0, 0).unwrap(),
        clawback_address: derive_recovery_address(seed, 0, 1).unwrap(),
        delay: Delay::D7,
    });
    assert_eq!(
        p2sh_address(&receipt),
        "kaspatest:pzf3tct0jkx06j4xqw986e8yetvz28ynwhd3lsujryc4g7u9pnrtcft3kzvc6"
    );
}
