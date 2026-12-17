<!-- currency: current 2026-12-17 -->
# formal-verification patterns

Lean proof-completeness and trust-policy signals; not theorem verification

**3 patterns** in this category. Return to the
[pattern index](../README.md) for the other categories and scoring
reference.

## Summary

| Pattern | Severity | Confidence | Description |
|----------|----------|------------|-------------|
| [`lean-explicit-axiom`](#lean-explicit-axiom) | info | high | Lean source declares an explicit axiom; review it against the project's accepted assumptions |
| [`lean-incomplete-proof`](#lean-incomplete-proof) | high | high | Lean source contains `sorry`, `admit`, or a direct `sorryAx` marker; this may leave a declaration unproved |
| [`lean-native-decide`](#lean-native-decide) | info | high | Lean proof uses `native_decide`; review whether the project's trust policy accepts compiler-backed evaluation |

## Pattern details

### lean-explicit-axiom

Lean source declares an explicit axiom; review it against the project's accepted assumptions

| Field | Value |
|-------|-------|
| Severity | `info` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | `.lean` |
| Binary files | skipped |
| Tags | `lean`, `axiom-policy` |

**Match pattern** (Rust `regex` syntax):

```regex
(?m)^\s*(?:(?:private|protected|noncomputable|unsafe|partial|opaque)\s+)*axiom\b
```

**Reference**: <https://github.com/leanprover/reference-manual/blob/main/Manual/Axioms.lean>

**Input that fires** (verified by the liveness test):

```text
axiom
```

### lean-incomplete-proof

Lean source contains `sorry`, `admit`, or a direct `sorryAx` marker; this may leave a declaration unproved

| Field | Value |
|-------|-------|
| Severity | `high` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | `.lean` |
| Binary files | skipped |
| Tags | `lean`, `incomplete-proof` |

**Match pattern** (Rust `regex` syntax):

```regex
\b(?:sorry|admit|sorryAx)\b
```

**Reference**: <https://github.com/leanprover/reference-manual/blob/main/Manual/ValidatingProofs.lean>

**Input that fires** (verified by the liveness test):

```text
sorry
```

### lean-native-decide

Lean proof uses `native_decide`; review whether the project's trust policy accepts compiler-backed evaluation

| Field | Value |
|-------|-------|
| Severity | `info` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | `.lean` |
| Binary files | skipped |
| Tags | `lean`, `trust-policy` |

**Match pattern** (Rust `regex` syntax):

```regex
\bnative_decide\b
```

**Reference**: <https://github.com/leanprover/reference-manual/blob/main/Manual/Axioms.lean>

**Input that fires** (verified by the liveness test; long
token-shaped runs are elided here — the exact input is compiled into
`crates/aegis-patterns/src/examples.rs`):

```text
native_d…de
```
