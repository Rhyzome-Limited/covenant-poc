# kastle-vault-v3 template (ADR-007)

**Naming:** this is the PRODUCT template `kastle-vault-v3`
(`fixtures/kastle-vault-v3.sil`). It is NOT the "V3" row of the README findings
table — that row is an on-chain validation run of the **v2** template.

## What v3 changes

v2 committed TWO external destinations: withdraw paid `recoverySpk`, clawback
paid `clawbackSpk`. v3 commits ONE, `destinationSpk`. BOTH branches assert
`tx.outputs[0].scriptPubKey == destinationSpk` AND `tx.outputs.length == 1`:

| Branch | v2 | v3 |
|--------|----|----|
| clawback | owner sig + output[0] == `clawbackSpk` | owner sig + output[0] == `destinationSpk` + exactly one output |
| withdraw | `this.age >= delay` + output[0] == `recoverySpk` | `this.age >= delay` + output[0] == `destinationSpk` + exactly one output |

```
contract KastleVaultV3(pubkey owner, byte[] destinationSpk, int delay) {
    entrypoint function clawback(sig ownerSig) {
        require(checkSig(ownerSig, owner));
        require(tx.outputs[0].scriptPubKey == destinationSpk);
        require(tx.outputs.length == 1);
    }
    entrypoint function withdraw() {
        require(this.age >= delay);
        require(tx.outputs[0].scriptPubKey == destinationSpk);
        require(tx.outputs.length == 1);
    }
}
```

Constructor: `KastleVaultV3(pubkey owner, byte[] destinationSpk, int delay)`.
Rust: `template::build_redeem_script_v3(&VaultParamsV3 { owner_pubkey,
destination_address, delay })`. v1 and v2 builders are unchanged.

## Why one destination

**Invariant:** a stolen owner key cannot move vault funds to any address the
creator did not commit. With one committed destination there is no second
address to choose, no arbitrary withdraw, and no input slot where a caller can
put a different address for one branch.

## Why exactly one output (value binding)

The destination check reads `output[0]` only. Without a count check, a key
thief signs `output[0]` = destination at a dust amount and `output[1]` = the
thief with the rest; signature and destination check both pass. After the
delay, anyone with the redeem script (published by the first withdraw) can do
the same without a key. `require(tx.outputs.length == 1)` removes the second
output, so the destination is the only output.

SilverScript at the pinned rev (`faaa074`) supports this directly:
`tx.outputs.length` lowers to `OpTxOutputCount` (0xb4), and `tx.outputs[i].value`
/ `tx.inputs[i].value` lower to `OpTxOutputAmount` / `OpTxInputAmount`. The
ticket's first preference (count == 1 + destination script) is expressible, so
the sum and amount variants were not needed.

**Residual (not closed):** the count binding does not bind the amount. A thief
can pay the destination dust and leave the rest as fee. That value is burned to
the miner, not paid to the thief, unless the thief mines the block or colludes
with a miner. Closing it needs an amount floor
(`tx.outputs[0].value >= tx.inputs[this.activeInputIndex].value - MAX_FEE`) and a
fee cap nobody has chosen yet. Pinned by `v3_residual_fee_channel_not_bound`.

## Bytes vs v2 — the bytes CHANGED

Before this fix, v3 compiled to the same bytes as v2 with
`recoverySpk == clawbackSpk == destinationSpk`. It no longer does. v3 is now that
v2 script with one 4-byte insertion after each branch's destination check:

```
b4 51 9c 69   OpTxOutputCount OP_1 OpNumEqual OpVerify   (tx.outputs.length == 1)
```

Every other byte is unchanged and in the same order. The redeem script grows
from 145 to 153 bytes (test params), and **the P2SH address changes**:

| | bytes | P2SH (test params: `v3-owner-seed!00`, D1) |
|-|-------|------|
| before | 145 | `kaspatest:pq48d3asmp9ysdr3r7kscwdusmhznkvtu8ak5gar9nhkxlhtc6sd5qju0we8g` |
| after  | 153 | `kaspatest:pqzjruhzezpq8wmnjtvas2dy6tes9csa90pzlx5lw9zqx3466dmej8ykujqg4` |

Guarded by `v3_is_v2_plus_output_count_check` (exact byte construction) and
the pinned address in `v3_determinism_identical_script_bytes`.

**Consequence:** every v3 address computed before this change is void, and the
v2 TN10 receipts no longer stand in for v3. The count-check opcodes have NOT
run on-chain; TN10 re-validation of v3 is required (ADR-007 §6).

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
| `v3_clawback_to_destination_before_delay_accepted` | owner sig, sequence 0, full amount to destination: ACCEPTED |
| `v3_clawback_dust_to_destination_plus_thief_rejected` | valid owner sig, dust to destination + rest to thief: REJECTED |
| `v3_pre_delay_withdraw_rejected` | sequence = delay − 1: REJECTED (`UnsatisfiedLockTime`) |
| `v3_withdraw_to_destination_after_delay_accepted` | sequence = delay, committed output: ACCEPTED |
| `v3_withdraw_after_delay_with_second_output_rejected` | sequence = delay, dust + thief: REJECTED; two outputs both to destination: REJECTED |
| `v3_unknown_selector_rejected` | selectors 2, 3, −1: REJECTED |
| `v3_residual_fee_channel_not_bound` | RESIDUAL: dust to destination, rest as fee: ACCEPTED (pinned, not desired) |
| `v3_determinism_identical_script_bytes` | same inputs, same bytes; each input committed; address pinned |
| `v3_is_v2_plus_output_count_check` | v3 == v2 + `b4 51 9c 69` after each destination check |

Mutation check: deleting the count check from clawback only, withdraw only, or
both turns the matching diversion test red (the spend is ACCEPTED).

**Timelock boundary:** the engine checks `input.sequence >= delay`. Consensus
(`check_sequence_lock`) checks that the UTXO age covers the sequence. The
consensus half is not in `kaspa-txscript`; V4.2 proved it on-chain for the same
opcodes.

## Out of scope

- Sealed creation-tx payload and the backup file (separate ticket).
- Marker-chain address derivation.
- Client, mobile and extension code.
