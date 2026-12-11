# kastle-vault-v3 template (ADR-007)

**Naming:** this is the PRODUCT template `kastle-vault-v3`
(`fixtures/kastle-vault-v3.sil`). It is NOT the "V3" row of the README findings
table — that row is an on-chain validation run of the **v2** template.

## What v3 changes

v2 committed TWO external destinations: withdraw paid `recoverySpk`, clawback
paid `clawbackSpk`. v3 commits ONE, `destinationSpk`. BOTH branches assert
`tx.outputs[0].scriptPubKey == destinationSpk`, exactly one output, exactly one
input, and a fee of at most `maxFeeSompi`:

| Branch | v2 | v3 |
|--------|----|----|
| clawback | owner sig + output[0] == `clawbackSpk` | owner sig + output[0] == `destinationSpk` + exactly one output + exactly one input + fee ≤ cap |
| withdraw | `this.age >= delay` + output[0] == `recoverySpk` | `this.age >= delay` + output[0] == `destinationSpk` + exactly one output + exactly one input + fee ≤ cap |

```
contract KastleVaultV3(pubkey owner, byte[] destinationSpk, int delay, int maxFeeSompi) {
    entrypoint function clawback(sig ownerSig) {
        require(checkSig(ownerSig, owner));
        require(tx.outputs[0].scriptPubKey == destinationSpk);
        require(tx.outputs.length == 1);
        require(tx.inputs.length == 1);
        require(tx.outputs[0].value >= tx.inputs[this.activeInputIndex].value - maxFeeSompi);
    }

    entrypoint function withdraw() {
        require(this.age >= delay);
        require(tx.outputs[0].scriptPubKey == destinationSpk);
        require(tx.outputs.length == 1);
        require(tx.inputs.length == 1);
        require(tx.outputs[0].value >= tx.inputs[this.activeInputIndex].value - maxFeeSompi);
    }
}
```

Constructor: `KastleVaultV3(pubkey owner, byte[] destinationSpk, int delay, int maxFeeSompi)`.
Rust: `template::build_redeem_script_v3(&VaultParamsV3 { owner_pubkey,
destination_address, delay })`. The builder always binds `maxFeeSompi` to
`template::MAX_FEE_SOMPI`; it is not a per-vault input. v1 and v2 builders are
unchanged.

## Why one destination

**Invariant:** a stolen owner key cannot move vault funds to any address the
creator did not commit. With one committed destination there is no second
address to choose, no arbitrary withdraw, and no input slot where a caller can
put a different address for one branch.

## Why exactly one output and exactly one input (the count checks)

The two count checks sit together, after the destination check and before the
fee cap. Together they make every spend **one vault UTXO → one output**, so the
fee is exactly `input.value - output[0].value`, and the fee cap bounds all of
it.

- **Output count** (`tx.outputs.length == 1`, `OpTxOutputCount` 0xb4). The
  destination check reads `output[0]` only. Without the count, a key thief
  signs `output[0]` = destination at a dust amount and `output[1]` = the thief
  with the rest; signature and destination check both pass. After the delay,
  anyone with the redeem script (published by the first withdraw) can do the
  same without a key.
- **Input count** (`tx.inputs.length == 1`, `OpTxInputCount` 0xb3). The fee cap
  is per input: each vault input checks only its own value. Without the input
  count, a no-signature withdraw spending two aged vault UTXOs could pay
  `output[0]` one input minus the cap and leave the whole other input as miner
  fee. With it, a second input cannot exist, whether it is a vault UTXO or a
  foreign one.

**Cost:** a vault holding several UTXOs must be spent one UTXO per transaction,
and an owner cannot add a separate input to pay the fee. The fee always comes
out of the vault UTXO being spent.

SilverScript at the pinned rev (`faaa074`) lowers both directly:
`tx.outputs.length` → `OpTxOutputCount`, `tx.inputs.length` → `OpTxInputCount`
(`silverscript-lang/src/compiler/compile.rs`, `NullaryOp::TxInputsLength` /
`TxOutputsLength`). Both opcodes have the same byte and semantics in the
compiler's rusty-kaspa pin (tn12) and in the v2.0.1 engine the tests run
(`crypto/txscript/src/opcodes/mod.rs`: `OpTxInputCount<0xb3, 1>` pushes
`tx.inputs().len()`).

## Fee cap

```
require(tx.outputs[0].value >= tx.inputs[this.activeInputIndex].value - maxFeeSompi);
```

`maxFeeSompi` is bound to `template::MAX_FEE_SOMPI = 10_000_000` sompi
(0.1 KAS). It is a template constant: not in `VaultParamsV3`, not in the
payload, and seed-only recovery does not enumerate it. Changing it changes every
v3 P2SH address, the same as a template edit.

Without the cap, a spend could pay the destination 1 sompi and leave the rest as
the miner fee. After the delay, withdraw needs no signature, so whoever mines
the block would take the vault. With the cap and both count checks, the single
output keeps all but at most 0.1 KAS of the single input. The cap is inclusive
(fee == cap is accepted, cap + 1 is rejected).

The fee cap runs AFTER both count checks, so a second output or a second input
is rejected before any amount is read (`OpVerify` aborts on the first false).
Because only one input can exist, `this.activeInputIndex` is always 0. It stays
in the script so the floor remains correct if the input count check is ever
removed, but no spend can now tell it apart from `tx.inputs[0]`.

**Remaining exposure (bounded):** each spend can still pay up to
`MAX_FEE_SOMPI` to the miner. After the delay, anyone holding the redeem script
can trigger a withdraw to the committed destination and choose that fee. A vault
UTXO worth less than the cap has a floor ≤ 0, so all of it can go to fee.

## Bytes vs v2 — the bytes CHANGED

Before the count and fee checks, v3 compiled to the same bytes as v2 with
`recoverySpk == clawbackSpk == destinationSpk`. It no longer does. v3 is now that
v2 script with one 20-byte insertion after each branch's destination check:

```
b4 51 9c 69                       OpTxOutputCount OP_1 OpNumEqual OpVerify   (tx.outputs.length == 1)
b3 51 9c 69                       OpTxInputCount  OP_1 OpNumEqual OpVerify   (tx.inputs.length == 1)
00 c2 b9 be 04 80 96 98 00 94 a2 69
                                  OP_0 OpTxOutputAmount OpTxInputIndex OpTxInputAmount
                                  <10_000_000> OpSub OpGreaterThanOrEqual OpVerify   (fee cap)
```

Every other byte is unchanged and in the same order. Redeem script length and
P2SH address with the test params (`v3-owner-seed!00`, owner at index 0,
destination at index 1, D1). Each row was compiled from that commit's fixture:

| Fixture at | bytes | testnet P2SH |
|-|-------|------|
| `eb1b0ff` (= v2 bytes) | 145 | `kaspatest:pq48d3asmp9ysdr3r7kscwdusmhznkvtu8ak5gar9nhkxlhtc6sd5qju0we8g` |
| `c1dbaf5` (+ output count) | 153 | `kaspatest:pqzjruhzezpq8wmnjtvas2dy6tes9csa90pzlx5lw9zqx3466dmej8ykujqg4` |
| `3b26df5` (+ fee cap) | 177 | `kaspatest:pq07h4kmr6g2cz7sf4k38cmp7dzmdhtp3pa73nnnpfj0uf3apktsw9v6ushjz` |
| **current** (+ input count) | **185** | **`kaspatest:pq7w0cygwxmw3v4xqjrp6s7tmavzspy3nvaa03plvsgn2fjnq0yjsfvyz4h9f`** |

Current mainnet P2SH for the same redeem script (same script hash, `kaspa:`
prefix): `kaspa:pq7w0cygwxmw3v4xqjrp6s7tmavzspy3nvaa03plvsgn2fjnq0yjsg2ze6f5d`.

The length depends on the delay push: D1, D3 and D7 give 185 bytes, D30 and D90
give 186 (the delay constant needs one more byte).

Guarded by `v3_is_v2_plus_count_and_fee_checks` (exact byte construction) and
the pinned testnet address in `v3_determinism_identical_script_bytes`. The
mainnet address is not pinned by a test.

**Consequence:** every v3 address computed before this change is void, and the
v2 TN10 receipts no longer stand in for v3. The count-check and fee-cap opcodes
have NOT run on-chain; TN10 re-validation of v3 is required (ADR-007 §6).

## v2 receipts stay valid for v2

v3 adds a fixture and a builder. It does not edit `kastle-vault-v2.sil` or the
v1/v2 builders. The V3/V4 TN10 receipts in
[`V2_SEEDTHEFT_FINDINGS.md`](V2_SEEDTHEFT_FINDINGS.md) are for v2 and stay
valid. `v1_v2_outputs_unchanged` pins v1/v2 P2SH literals recorded on main,
including the `cross-process!00` v2 receipt.

## Validation (local engine, no network)

`tests/vault_v3.rs` runs real P2SH spends through the rusty-kaspa v2.0.1
`TxScriptEngine`, with real schnorr signatures:

| Test | Result |
|------|--------|
| `v3_seed_only_discovery_rebuilds_same_p2sh` | seed + delay enum rebuild exactly one P2SH == vault |
| `v3_attacker_clawback_to_foreign_address_rejected` | valid owner sig, foreign output: REJECTED |
| `v3_pre_delay_withdraw_rejected` | sequence = delay − 1: REJECTED (`UnsatisfiedLockTime`) |
| `v3_withdraw_to_destination_after_delay_accepted` | sequence = delay, committed output: ACCEPTED; foreign output: REJECTED |
| `v3_clawback_to_destination_before_delay_accepted` | owner sig, sequence 0, to destination: ACCEPTED; wrong key: REJECTED |
| `v3_clawback_dust_to_destination_plus_thief_rejected` | valid owner sig, dust to destination + rest to thief: REJECTED |
| `v3_withdraw_after_delay_with_second_output_rejected` | sequence = delay, dust + thief: REJECTED; two outputs both to destination: REJECTED |
| `v3_unknown_selector_rejected` | selectors 2, 3, −1: REJECTED |
| `fee_drain_withdraw_rejected` | withdraw, 1 sompi to destination, rest as fee: REJECTED |
| `fee_drain_clawback_rejected` | valid owner sig, 1 sompi to destination, rest as fee: REJECTED |
| `fee_at_cap_accepted` | fee == `MAX_FEE_SOMPI`, both branches: ACCEPTED |
| `fee_one_over_cap_rejected` | fee == `MAX_FEE_SOMPI` + 1, both branches: REJECTED |
| `fee_drain_vault_not_first_input_rejected` | foreign input at 0, vault at 1: drain REJECTED; value forwarded also REJECTED (input count) |
| `second_output_rejected_by_count_even_under_fee_cap` | second output under the cap: REJECTED by the output count |
| `count_check_runs_before_amount_read` | output count fires before any amount opcode (`VerifyError`, not `NumberTooBig`) |
| `two_vault_inputs_rejected` | two aged vault UTXOs, one output (the old residual): REJECTED by the input count before any amount is read; one-input withdraw: ACCEPTED |
| `non_vault_fee_input_rejected` | vault + separate fee input, both branches: REJECTED; one-input clawback: ACCEPTED |
| `v3_determinism_identical_script_bytes` | same inputs, same bytes; each input committed; address pinned |
| `v3_is_v2_plus_count_and_fee_checks` | v3 == v2 + (output count, input count, fee cap) after each destination check |
| `v1_v2_outputs_unchanged` | v1/v2 P2SH literals from main unchanged |

Mutation check (input count): deleting `require(tx.inputs.length == 1)` from
both branches turns `two_vault_inputs_rejected`, `non_vault_fee_input_rejected`
and `fee_drain_vault_not_first_input_rejected` red (the spends are ACCEPTED),
plus the two byte detectors.

**Timelock boundary:** the engine checks `input.sequence >= delay`. Consensus
(`check_sequence_lock`) checks that the UTXO age covers the sequence. The
consensus half is not in `kaspa-txscript`; V4.2 proved it on-chain for the same
opcodes.

## Out of scope

- Sealed creation-tx payload and the backup file (separate ticket).
- Marker-chain address derivation.
- Client, mobile and extension code.
