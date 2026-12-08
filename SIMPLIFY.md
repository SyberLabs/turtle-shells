# Simplification pass (2026-12-06)

Goal from the owner: question every big abstraction, cut branches and lines 2-4x, strict types,
discriminated unions, agent lint rules. **Result: 1.12x on lines, not 2x.** The crate was
already small. Most of what remains is fail-closed rules the AGENTS.md invariants require
(strict YAML, strict ids and paths, one check per manifest rule, one denial per evaluation
gate), an independent reference evaluator that must stay separate, and tests. The cuts here
removed duplication and dead state; none of them drops a check.

## Before / after

Code LOC = every `*.rs` and `*.toml` file outside `target/`, minus `Cargo.lock` and
`clippy.toml`, piped to `cat | wc -l`. YAML/JSON fixtures and docs are data and are not counted.
Decision points = sum of (CCN - 1) over `lizard -l rust -x './target/*' --csv .`.

| | Before (559e66b) | After |
|---|---:|---:|
| Code LOC | 4,235 | 3,770 (-465, 1.12x) |
| of which product code (not tests) | 3,087 | 2,608 (1.18x) |
| Files counted | 43 | 43 |
| Functions | 193 | 198 |
| Decision points | 442 | 343 (-22%) |
| Functions over CC 10 (lizard) | 14 | 8 (2 are the ratcheted reference oracle) |
| Tests | 54 pass | 54 pass (none removed or weakened) |

## Abstractions questioned

- **Wire structs mirroring internal structs** (`WireRuntime`, `WireMcp`, `WireAudit`,
  `WireLimits`/`WireDomain`/`WireLocal` and the field-by-field copy): **collapsed**. The
  internal types now read the manifest's camelCase names and still write snake_case, so the
  canonical JSON and the policy digest are unchanged. Wire structs stay only where parsing
  checks something (paths, ids, expiry, grants).
- **`canonical_policy` (11 args) and `TurtlePolicy::new` (13 args)**: **deleted**. The canonical
  JSON is built inline; the policy is a struct literal.
- **`TurtlePolicy` fields and getters never read** (`network`, `credentials`, `mcp`, `runtime`,
  `audit`), **`NetworkSpec`, `CredentialSpec`, `RevisionVector`** (always default, never read):
  **deleted**. They only fed the canonical JSON, which still has them.
- **`BudgetLedger.spent`**: **deleted**. Nothing in P0 ever settles a reservation, so it was
  always 0. Add it back with a settle step when the design spec's ledger lands.
- **Dead API**: `digest_bytes`, `PolicyError::Identity`/`identity()`, `ConstraintSet::is_empty`,
  `is_registered_action_str` (merged into `is_registered_action(&str)`), `ReasonCode::as_str`
  (Display and `FromStr` now use the serde spelling the test already pins; -45 lines of
  duplicated tables).
- **Sequential `if … return Err` ladders** in manifest checks, evaluation gates and attenuation:
  **became rule tables** (`Denial::first_broken`, `first_failure`) that keep the same order.
- **Approval parsing** (written twice): **merged** into `ApprovalObligation::parse`.
- **`diff.rs`** (three copies of the subset check, `widening`/`narrowing` passed everywhere):
  **collapsed** into methods on `AuthorityDiff`.
- **`plan.rs`**: eight `req(...)` calls became one table.
- **`turtle-cli` crate**: **kept**. AGENTS.md lists it, and merging it would add `clap` to the
  trusted core's dependencies.
- **`turtle-policy-ref`**: **kept as written**. It is the independent oracle (ADR 0005); reshaping
  it to match production would weaken the differential test. It is on the lint ratchet.
- **`schema.rs` + serde `deny_unknown_fields`** check the same top-level keys twice. **Kept**,
  because dropping `schema.rs` changes the error text users see (`missing required field` vs
  serde's wording). See remaining work.

## Complexity hotspots (lizard CCN)

| Function | Before | After |
|---|---:|---:|
| `compile_wire` | 30 (172 lines) | 9 + `check_header` 1 + `check_spec` 1 |
| `compile_grant` | 24 | 18 |
| `ReasonCode::from_str` / `as_str` | 21 / 20 | 1 / deleted |
| `constraint_denial` | 17 | `check_constraint` 14 + `check_max` 7 |
| `parse_constraint` | 17 | 14 |
| `check_attenuation` | 16 | 4 + `widening_rules` 6 |
| `clause_diff` | 15 | `AuthorityDiff::clause` 8 + `clauses` 7 |
| `evaluate_layers` | 14 | `decide` 8 + `permitting_clause` 6 |
| `write_canonical` (jcs) | 15 | 12 (object writer folded in) |
| `parse_node` (yaml) | 14 | 14 (sequence loop moved in, `at_end` shared with mappings) |

## Lint rules added

- `Cargo.toml [workspace.lints]`, opted into by all three crates: `clippy::pedantic` (warn),
  `cognitive_complexity`, `unsafe_code = forbid`. Allowed: `must_use_candidate`,
  `missing_errors_doc` (noise), `struct_excessive_bools` (`TrustedContext` and `McpSpec` mirror
  yes/no facts from the trusted context and the manifest schema).
- `clippy.toml`: cognitive complexity 10, function length 50, arguments 4.
- Wired into the repo's existing command `cargo clippy --workspace --all-targets -- -D warnings`
  (there is no CI file).
- Ratchet: `tests/reference/turtle-policy-ref/src/lib.rs` allows `cognitive_complexity` and
  `too_many_lines` for the oracle's `decide` (71 lines, CC 19). Its size may only go down.

## Verified

- `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace` (54 pass): all pass.
- Old and new `turtle` binaries diffed byte for byte (stdout, stderr, exit code): `policy
  check` and `policy explain` on every fixture, `policy diff --format text|json` on 102 fixture
  pairs, 83 mutated manifests (one manifest rule broken each: wrong kind, bad ids, overlapping
  paths, unknown fields, bad constraints, duplicate grants, ...) with check, explain and diff
  both ways, and 26 YAML edge cases (`-0`, `007`, `+1`, 2^53, tags, anchors, merge keys,
  duplicate keys, deep nesting). All identical, including every policy digest (the one pinned in
  `docs/evidence/p0-semantic-kernel.md` is unchanged).
- **Behaviour changes (none user-visible in the checks above):** `turtle policy check` now
  reports a digest failure as an `E_SCHEMA` error instead of panicking (unreachable: non-integer
  numbers are rejected earlier). `DomainBudgets`/`LocalBudgets` occupancy fields are `u64`, not
  `Option<u64>` (they were always `Some`). Internal types now deserialize from camelCase, so
  serializing an `EffectiveGrant` to JSON and reading it back no longer round-trips; nothing did.

## Remaining work

- To reach 2x would take product decisions, not refactors: replace `schema.rs` with serde's own
  unknown/missing-field errors (-49 lines, changes error wording); move the long inline YAML in
  `tests/adversarial/cross_product.rs` and `tests/manifest.rs` into `tests/fixtures/` (-120
  lines of test data); share request/context builders across the five test files that each
  build them (~-80 lines).
- Hotspots still over CC 10: `compile_grant` 18, `check_constraint` 14, `parse_constraint` 14,
  `parse_node` 14, `write_canonical` 12, `RelPath::parse` 11. Each is a flat list of fail-closed
  checks; clippy's cognitive complexity limit (10) passes for all of them.

## Round 2 (2026-12-07)

No feature cuts were listed for this repo, so only a deletion sweep was done.

- Removed three dependency lines that did nothing: `proptest` from `turtle-policy-ref`'s dev-dependencies (no test
  there uses it), and dev-dependency entries that repeated a regular dependency (`serde_json` in `turtle-policy`,
  `turtle-policy` in `turtle-cli`). `Cargo.lock` drops one edge. Code LOC 3,770 -> 3,763 (1.13x vs. 4,235).
- Checked and left alone: every `pub fn` in `turtle-policy` has a caller (`clippy -D warnings` already rejects dead
  private code); the reference oracle is unchanged.
- Not done (they are product or test-layout choices, not dead code): replacing `schema.rs` with serde errors,
  moving inline YAML to fixtures, sharing test builders.
- Verified: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace` (54 pass).

## Round 3 (2026-12-08)

Collapse structure only; no feature removed, no check dropped.

- `tests/budgets.rs`: four copies of a five-line `try_reserve(ProviderAttempts, 1, &OperationKey::new(..))`
  became one `attempt(&ledger, "op-a")` helper (-14 lines). Same keys, same assertions. The retry test still
  reuses one key object on purpose.
- Duplicate scan (`jscpd --min-lines 5`): no Rust clone outside the reference oracle, which stays
  independent (ADR 0005). The other hits are YAML fixtures (data, not counted).
- Code LOC (same command): 3,763 -> 3,749 this round; 4,235 -> 3,749 vs. the original (**1.13x**).
- Verified: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
  `cargo test --workspace` (54 pass).

**This crate can't reach 2x (2,118 lines) without dropping checks or tests.** Product code is
`turtle-policy/src` is 2,392 lines of fail-closed rules AGENTS.md requires. Candidates for the owner, with sizes:

| Candidate | Lines | Note |
| --- | ---: | --- |
| `schema.rs` (top-level key check that serde `deny_unknown_fields` repeats) | 49 | Users see serde's error text instead. |
| `turtle-cli` crate (`check`, `explain`, `diff` commands + its test) | 256 | AGENTS.md lists it. |
| Reference oracle `tests/reference/turtle-policy-ref` | 276 | Drops the differential test (ADR 0005). |
