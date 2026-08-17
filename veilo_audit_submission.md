# Veilo `privacy-program` Security Review

**Reviewer:** Ferz (@ferz_erz00)
**Repo:** `VeiloSolana/privacy-program`, `main` as of Aug 2026
**Scope reviewed:** Every instruction handler in `lib.rs`, `positions.rs` (open/close/close-to-SOL/merge), `perps.rs` (all Jupiter-perp instructions including reissue/recover), `phoenix.rs` (all Phoenix/EMBER instructions including the conditional-order/TP-SL family), `predictions.rs`, and the swap solvency + ZK public-input logic in `swap.rs` / `zk.rs`.
**Methodology:** Manual line-by-line review of every fund-touching instruction, cross-checked against `AUDIT.md`'s documented threat model and historical fixed-bug classes, with particular attention to: CPI account trust boundaries, claimant/relayer authority separation, nullifier double-spend protection, and arithmetic bounds on every value that moves tokens.

---

## Summary

No critical fund-loss or theft vulnerability was found across the reviewed scope. The codebase is consistently defensive: every external CPI (Jupiter, Phoenix, EMBER) validates the target program ID against a hardcoded constant before invoking; every note-reissue or fund-recovery path binds the minted/returned amount to a real, measured on-chain balance rather than a caller-supplied number; nullifier double-spend protection is uniform across every instruction family that touches private notes; and claimant co-signing is enforced everywhere a relayer could otherwise act unilaterally on a user's funds.

One low-severity accounting issue was found and confirmed with a concrete, cited code path (below). It causes value to become permanently unattributed rather than enabling theft.

---

## Finding: Favorable swap slippage in `open_position` is not credited to the position ledger

**Severity:** Low / Informational
**Location:** `programs/privacy-pool/src/positions.rs`, lines 904–973 (`open_position`)

When a position is opened, the program correctly measures the real amount of `dest_mint` tokens that landed in the shared `position_vault_ata`:

```rust
let vault_received = read_token_amount_unchecked(&ctx.accounts.position_vault_ata.to_account_info())?
    .checked_sub(vault_balance_before)?;
require!(vault_received >= swap_params.dest_amount, PrivacyError::InsufficientFundsForWithdrawal);
```

The vault's aggregate ledger is credited with this real amount (`vault_record.total_balance += vault_received`), but the individual position's own ledger entry — what the depositor can actually reclaim — is set to the *proven minimum* instead:

```rust
pos_pda.balance = swap_params.dest_amount;
```

Both `close_position` (line 1179) and `close_position_to_sol` (line 1497) require `swap_amount == pos_pda.balance` for a full close, and there is no partial-close or top-up instruction to recover the gap.

**Impact:** any time a swap executes better than the proven minimum (positive slippage, favorable routing), the surplus is absorbed into the shared per-mint vault but never attributed to any specific position. It becomes indistinguishable from other users' principal — unclaimed, unattributable, with no sweep path. This leaks value out of individual users' reach over time. It is **not** exploitable as theft (no attacker can redirect the surplus to themselves) and does not create insolvency (the vault is always over- rather than under-collateralized relative to ledger claims) — hence Low/Informational rather than Critical.

**Suggested fix:** credit `pos_pda.balance = vault_received` instead of `swap_params.dest_amount`, or add an explicit per-mint surplus sweep/attribution instruction.

---

## Verified sound (no issue found)

The following mechanisms were specifically checked and confirmed correctly implemented:

| Area | What was verified |
|---|---|
| Nullifier double-spend protection | Consistent `is_spent` + `mark_nullifier_spent`/`emit_position_nullifier_spent` across every module that spends private notes |
| Claimant co-signing | Every relayer-drivable, fund-adjacent instruction (Phoenix transfer/close/queue-withdraw/conditional orders, `merge_positions`, reissue/recover paths) requires `claimant_signer.key() == claimant` |
| External CPI trust boundary | Every Jupiter/Phoenix/EMBER CPI validates `remaining[0].key() == <PROGRAM_ID>` before invoking |
| `jperp_recover_native` | Three chained `checked_sub`s correctly bound the relayer's sweep below the user's `recover_amount` plus a hard-capped rent allowance |
| `phoenix_ember_unwrap` → `phoenix_reissue_notes` | Reissued value capped by `pending_reissue.amount`, itself only credited by real EMBER burn proceeds and capped against `slot.withdrawn` to prevent cross-slot contamination |
| `max_slot_amount` (queue_withdraw) | Looked like an uncapped inflation vector; actually requires claimant co-sign and is still bounded by Phoenix's own CPI against real position value |
| `swap_data_hash` (flagged in `AUDIT.md` as not proof-bound) | Confirmed non-issue — post-swap solvency is enforced against the *measured* vault balance, independent of proof-binding on the instruction bytes |
| `merge_positions` | Proper `has_one = claimant` on both input PDAs — cannot merge another user's position |
| `close_position` / `close_position_to_sol` | Both require exact ledger-balance match and pre-transfer solvency check; can never under-collateralize given the vault is always over-collateralized (see Finding above) |
| ZK public-input construction (`zk.rs`) | `require_canonical()` runs on every nullifier/commitment/root *before* field-reduction, guaranteeing no field-wraparound collision — a known bug class in ZK nullifier systems |

## Out of scope for this review

The Groth16 pairing implementation and the hardcoded verification-key constants in `vk_constants.rs` were not independently re-derived against the original circuit — that requires the circuit source and trusted-setup artifacts, which sit outside this repository. This review covers how the program *consumes* proof outputs, not the cryptographic soundness of the proof system itself.
