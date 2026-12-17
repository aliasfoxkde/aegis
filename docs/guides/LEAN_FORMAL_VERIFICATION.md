# Lean formal-verification signals

<!-- currency: current 2026-12-14 -->

Aegis can scan Lean 4 source for a small set of proof-completeness and trust-policy markers. These are static source signals. They are useful during repository review, but they do **not** prove that a theorem is valid, that a project builds, or that a theorem statement expresses the intended requirement.

## Scan a Lean project

Directory scans recurse through the project and these rules only apply to `.lean` files:

```bash
aegis scan . --categories formal-verification
```

For machine-readable output:

```bash
aegis --format json scan . --categories formal-verification
```

Rule names and meanings:

| Rule | Severity | Meaning |
|---|---|---|
| `lean-incomplete-proof` | High | A code-level `sorry`, `admit`, or direct `sorryAx` marker was found. It may indicate an incomplete declaration. |
| `lean-explicit-axiom` | Informational | An explicit `axiom` declaration was found. Review it against the project's accepted assumptions. |
| `lean-native-decide` | Informational | `native_decide` was found. Review whether the project's trust policy accepts its compiler-backed evaluation boundary. |

The informational rules are not automatic failures. Lean's standard axioms such as `propext`, `Classical.choice`, and `Quot.sound` are common and should not be treated as defects by default. An explicit axiom may be a deliberate assumption. `native_decide` can be a valid proof technique under a policy that accepts its additional trust assumptions.

## What Aegis checks

For this category, Aegis masks ordinary Lean line comments, nested block comments (including doc comments), ordinary quoted strings, and escaped identifiers such as `«sorry»` before matching the markers. The mask preserves byte offsets and newlines so findings still point to the source. If a comment, string, or escaped identifier is unclosed, Aegis scans the original text conservatively instead of masking the rest of the file. Other categories continue to scan the original file content; a credential or dangerous example in a comment can still matter.

The masker is not Lean's parser. Syntax quotations, macros, custom parser extensions, nonstandard string forms, and partial staged/diff context can change how a token should be interpreted. Treat a finding as a review lead, not a Lean elaborator result.

## What requires Lean

Aegis does not install or run Lean, Lake, Mathlib, tactics, project plugins, or remote dependency resolution. It does not inspect elaborated declarations or resolve transitive proof dependencies. In particular, source scanning cannot establish that a theorem depends on `sorryAx` through an imported declaration or classify all axioms used by a proof.

Use the project's pinned Lean toolchain for the authoritative checks:

1. Build the relevant project or module with its documented Lake command.
2. For claims where assumptions matter, inspect the declaration with Lean's `#print axioms` and compare the result with the project's explicit axiom policy.
3. Keep standard Lean axioms distinct from `sorryAx`, custom axioms, and `native_decide`-generated trust dependencies.
4. Review whether the formal proposition actually represents the requirement it is meant to establish.

Lean references: [Axioms](https://github.com/leanprover/reference-manual/blob/main/Manual/Axioms.lean) and [Validating a Proof](https://github.com/leanprover/reference-manual/blob/main/Manual/ValidatingProofs.lean).

## Safe use in CI

The category can be selected as a static scan gate. High-severity `sorry` findings can fail the scan under the usual Aegis exit-code policy; informational axiom and native-evaluation signals remain visible without failing it. Do not describe a clean Aegis result as proof certification. If CI executes Lean over pull-request source, use the project's own trust and isolation policy, bound resource use, and avoid exposing credentials to untrusted code.
