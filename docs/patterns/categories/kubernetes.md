<!-- currency: current 2026-12-18 -->
# kubernetes patterns

Kubernetes manifest hardening

**12 patterns** in this category. Return to the
[pattern index](../README.md) for the other categories and scoring
reference.

## Summary

| Pattern | Severity | Confidence | Description |
|----------|----------|------------|-------------|
| [`hostnetwork`](#hostnetwork) | high | high | Pod enables host networking; disable it unless the workload requires node network access |
| [`hostpid`](#hostpid) | high | high | Pod enables the host PID namespace; disable it unless the workload requires node process visibility |
| [`k8s-allow-privilege-escalation`](#k8s-allow-privilege-escalation) | high | high | Container allows privilege escalation |
| [`k8s-empty-dir-memory-backed`](#k8s-empty-dir-memory-backed) | medium | high | EmptyDir volume uses memory-backed storage |
| [`k8s-hostpath-volume`](#k8s-hostpath-volume) | high | high | Pod mounts a path from the node filesystem; avoid hostPath unless node access is required |
| [`k8s-no-network-policy`](#k8s-no-network-policy) | medium | high | No network policy defined for namespace |
| [`k8s-run-as-non-root`](#k8s-run-as-non-root) | high | high | Manifest explicitly sets runAsNonRoot: false (container runs as root) |
| [`k8s-seccomp-unconfined`](#k8s-seccomp-unconfined) | high | high | Pod or container explicitly disables seccomp syscall filtering with Unconfined |
| [`kubernetes-latest-tag`](#kubernetes-latest-tag) | medium | high | Container image uses latest tag |
| [`kubernetes-privileged-container`](#kubernetes-privileged-container) | critical | high | Container runs in privileged mode |
| [`no-resource-limits`](#no-resource-limits) | medium | high | Container has no resource limits defined |
| [`secrets-in-manifest`](#secrets-in-manifest) | high | high | Secrets may be exposed in Kubernetes manifests |

## Pattern details

### hostnetwork

Pod enables host networking; disable it unless the workload requires node network access

| Field | Value |
|-------|-------|
| Severity | `high` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | `.yaml`, `.yml` |
| Binary files | skipped |
| Tags | `kubernetes`, `security`, `network` |

**Match pattern** (Rust `regex` syntax):

```regex
(?m)^\s*hostNetwork:\s*true\b
```

**Reference**: <https://kubernetes.io/docs/concepts/security/pod-security-standards/>

**Input that fires** (verified by the liveness test):

```text
hostNetwork: true
```

### hostpid

Pod enables the host PID namespace; disable it unless the workload requires node process visibility

| Field | Value |
|-------|-------|
| Severity | `high` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | `.yaml`, `.yml` |
| Binary files | skipped |
| Tags | `kubernetes`, `security`, `process` |

**Match pattern** (Rust `regex` syntax):

```regex
(?m)^\s*hostPID:\s*true\b
```

**Reference**: <https://kubernetes.io/docs/concepts/security/pod-security-standards/>

**Input that fires** (verified by the liveness test):

```text
hostPID: true
```

### k8s-allow-privilege-escalation

Container allows privilege escalation

| Field | Value |
|-------|-------|
| Severity | `high` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | every text file |
| Binary files | skipped |
| Tags | `kubernetes`, `security` |

**Match pattern** (Rust `regex` syntax):

```regex
allowPrivilegeEscalation:\s*(true|null)
```

**Input that fires** (verified by the liveness test; long
token-shaped runs are elided here — the exact input is compiled into
`crates/aegis-patterns/src/examples.rs`):

```text
allowPri…on: true
```

### k8s-empty-dir-memory-backed

EmptyDir volume uses memory-backed storage

| Field | Value |
|-------|-------|
| Severity | `medium` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | every text file |
| Binary files | skipped |
| Tags | `kubernetes`, `security`, `resource` |

**Match pattern** (Rust `regex` syntax):

```regex
emptyDir:\s*\n\s*medium:\s*Memory
```

**Input that fires** (verified by the liveness test):

```text
emptyDir: 
 medium: Memory
```

### k8s-hostpath-volume

Pod mounts a path from the node filesystem; avoid hostPath unless node access is required

| Field | Value |
|-------|-------|
| Severity | `high` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | `.yaml`, `.yml` |
| Binary files | skipped |
| Tags | `kubernetes`, `security`, `filesystem` |

**Match pattern** (Rust `regex` syntax):

```regex
(?m)^\s*hostPath\s*:
```

**Reference**: <https://kubernetes.io/docs/reference/storage/volume-types/#hostpath>

**Input that fires** (verified by the liveness test):

```text
hostPath:
```

### k8s-no-network-policy

No network policy defined for namespace

| Field | Value |
|-------|-------|
| Severity | `medium` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | every text file |
| Binary files | skipped |
| Tags | `kubernetes`, `security`, `network` |

**Match pattern** (Rust `regex` syntax):

```regex
(NetworkPolicy|networkPolicy).*:\s*\|?\s*-\s*\{
```

**Input that fires** (verified by the liveness test; long
token-shaped runs are elided here — the exact input is compiled into
`crates/aegis-patterns/src/examples.rs`):

```text
NetworkP…X3: | - {
```

### k8s-run-as-non-root

Manifest explicitly sets runAsNonRoot: false (container runs as root)

| Field | Value |
|-------|-------|
| Severity | `high` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | every text file |
| Binary files | skipped |
| Tags | `kubernetes`, `security`, `root` |

**Match pattern** (Rust `regex` syntax):

```regex
runAsNonRoot:\s*false
```

**Input that fires** (verified by the liveness test):

```text
runAsNonRoot: false
```

### k8s-seccomp-unconfined

Pod or container explicitly disables seccomp syscall filtering with Unconfined

| Field | Value |
|-------|-------|
| Severity | `high` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | `.yaml`, `.yml` |
| Binary files | skipped |
| Tags | `kubernetes`, `security`, `seccomp` |

**Match pattern** (Rust `regex` syntax):

```regex
(?m)^\s*seccompProfile:\s*(?:#.*)?(?:\n\s*type:\s*Unconfined\b|\{\s*type:\s*Unconfined\b)
```

**Reference**: <https://kubernetes.io/docs/concepts/security/pod-security-standards/#seccomp>

**Input that fires** (verified by the liveness test; long
token-shaped runs are elided here — the exact input is compiled into
`crates/aegis-patterns/src/examples.rs`):

```text
seccompP…le:
  type: Unconfined
```

### kubernetes-latest-tag

Container image uses latest tag

| Field | Value |
|-------|-------|
| Severity | `medium` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | every text file |
| Binary files | skipped |
| Tags | `kubernetes`, `security`, `image` |

**Match pattern** (Rust `regex` syntax):

```regex
(?i)image:\s*[^:\n]+:latest
```

**Input that fires** (verified by the liveness test):

```text
image: 7b:latest
```

### kubernetes-privileged-container

Container runs in privileged mode

| Field | Value |
|-------|-------|
| Severity | `critical` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | every text file |
| Binary files | skipped |
| Tags | `kubernetes`, `security`, `privileged` |

**Match pattern** (Rust `regex` syntax):

```regex
(?i)securityContext:\s*\n\s*privileged:\s*true
```

**Input that fires** (verified by the liveness test; long
token-shaped runs are elided here — the exact input is compiled into
`crates/aegis-patterns/src/examples.rs`):

```text
security…xt: 
 privileged: true
```

### no-resource-limits

Container has no resource limits defined

| Field | Value |
|-------|-------|
| Severity | `medium` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | every text file |
| Binary files | skipped |
| Tags | `kubernetes`, `security`, `resource` |

**Match pattern** (Rust `regex` syntax):

```regex
(?i)(containers:|-\s+name:).*?(image:|containers:)|resources:\s*\n\s*limits:
```

**Input that fires** (verified by the liveness test; long
token-shaped runs are elided here — the exact input is compiled into
`crates/aegis-patterns/src/examples.rs`):

```text
containers:_.EARp-6ja…ge:
```

### secrets-in-manifest

Secrets may be exposed in Kubernetes manifests

| Field | Value |
|-------|-------|
| Severity | `high` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | every text file |
| Binary files | skipped |
| Tags | `kubernetes`, `security`, `secrets` |

**Match pattern** (Rust `regex` syntax):

```regex
(?i)(apiVersion:\s*v1\s*\n\s*kind:\s*Secret|secretKeyRef|data:\s*\n\s*  [a-zA-Z_]+:\s*['\"][^'\"]+['\"])
```

**Input that fires** (verified by the liveness test):

```text
apiVersion: v1 
 kind: Secret
```
