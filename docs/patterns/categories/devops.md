<!-- currency: current 2026-12-17 -->
# devops patterns

CI/CD pipeline and deployment checks

**17 patterns** in this category. Return to the
[pattern index](../README.md) for the other categories and scoring
reference.

## Summary

| Pattern | Severity | Confidence | Description |
|----------|----------|------------|-------------|
| [`ansible-vault`](#ansible-vault) | medium | high | Ansible vault encrypted content detected |
| [`ci-bypass`](#ci-bypass) | high | high | CI/CD bypass marker detected |
| [`ci-secret-hardcoded`](#ci-secret-hardcoded) | critical | high | Hardcoded CI/CD secret detected |
| [`debug-endpoint`](#debug-endpoint) | low | medium | Debug/test endpoint detected |
| [`docker-socket`](#docker-socket) | high | high | Docker socket reference detected |
| [`dockerignore-missing`](#dockerignore-missing) | low | medium | Dockerignore file reference detected |
| [`env-file-in-git`](#env-file-in-git) | high | high | Sensitive environment-file path detected |
| [`exposed-port`](#exposed-port) | low | high | Exposed port in Dockerfile detected |
| [`github-actions-mutable-ref`](#github-actions-mutable-ref) | medium | high | GitHub Actions dependency uses a tag or branch ref instead of a full commit SHA |
| [`github-actions-write-all-permissions`](#github-actions-write-all-permissions) | high | high | GitHub Actions grants write access across all GITHUB_TOKEN permission scopes |
| [`hardcoded-ip`](#hardcoded-ip) | medium | medium | Hardcoded IP address detected |
| [`kubeconfig-reference`](#kubeconfig-reference) | medium | high | Kubernetes config reference detected |
| [`latest-tag`](#latest-tag) | medium | high | Using latest tag in Dockerfile |
| [`privileged-container`](#privileged-container) | high | high | Privileged container configuration detected |
| [`root-user`](#root-user) | medium | high | Root user in Dockerfile detected |
| [`secrets-in-dockerfile`](#secrets-in-dockerfile) | high | medium | Potential secret in Dockerfile detected |
| [`terraform-state`](#terraform-state) | high | high | Terraform state file detected |

## Pattern details

### ansible-vault

Ansible vault encrypted content detected

| Field | Value |
|-------|-------|
| Severity | `medium` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | every text file |
| Binary files | skipped |
| Tags | `ansible`, `secrets` |

**Match pattern** (Rust `regex` syntax):

```regex
\$ANSIBLE_VAULT
```

**Input that fires** (verified by the liveness test; long
token-shaped runs are elided here — the exact input is compiled into
`crates/aegis-patterns/src/examples.rs`):

```text
$ANSIBLE_…LT
```

### ci-bypass

CI/CD bypass marker detected

| Field | Value |
|-------|-------|
| Severity | `high` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | `.yml`, `.yaml`, `.json`, `.toml`, `.sh`, `.bash`, `.ps1`, `.cmd`, `.bat` |
| Binary files | skipped |
| Tags | `ci-cd`, `security` |

**Match pattern** (Rust `regex` syntax):

```regex
(?i)(?:--no-verify|continue-on-error\s*:\s*true|(?:bypass|skip|disable|ignore)[\s_-]*(?:ci|pipeline|checks?|tests?|lint)|(?:ci|pipeline|checks?|tests?|lint)[\s_-]*(?:bypass|skip|disable|ignore))
```

**Input that fires** (verified by the liveness test):

```text
--no-verify
```

### ci-secret-hardcoded

Hardcoded CI/CD secret detected

| Field | Value |
|-------|-------|
| Severity | `critical` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | every text file |
| Binary files | skipped |
| Entropy floor | `3.5` |
| Tags | `ci-cd`, `secrets` |

**Match pattern** (Rust `regex` syntax):

```regex
(?i)(gh_token|github_token|circle_token|jenkins_api).*['"][a-zA-Z0-9]{10,}
```

**Input that fires** (verified by the liveness test; long
token-shaped runs are elided here — the exact input is compiled into
`crates/aegis-patterns/src/examples.rs`):

```text
gh_token…hD'j7KUu4iwZL
```

### debug-endpoint

Debug/test endpoint detected

| Field | Value |
|-------|-------|
| Severity | `low` |
| Confidence | `medium` |
| Scope | `file content` |
| Applies to | every text file |
| Binary files | skipped |
| Tags | `endpoint`, `debug` |

**Match pattern** (Rust `regex` syntax):

```regex
(?i)(debug|test|dev|staging).*(endpoint|api|route)
```

**Input that fires** (verified by the liveness test):

```text
debug6c 9 HxBendpoint
```

### docker-socket

Docker socket reference detected

| Field | Value |
|-------|-------|
| Severity | `high` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | every text file |
| Binary files | skipped |
| Tags | `docker`, `security` |

**Match pattern** (Rust `regex` syntax):

```regex
(/var/run/docker\.sock|/run/docker\.sock)
```

**Input that fires** (verified by the liveness test):

```text
/var/run/docker.sock
```

### dockerignore-missing

Dockerignore file reference detected

| Field | Value |
|-------|-------|
| Severity | `low` |
| Confidence | `medium` |
| Scope | `file content` |
| Applies to | every text file |
| Binary files | skipped |
| Tags | `docker`, `best-practice` |

**Match pattern** (Rust `regex` syntax):

```regex
^\.dockerignore
```

**Input that fires** (verified by the liveness test):

```text
.dockerignore
```

### env-file-in-git

Sensitive environment-file path detected

| Field | Value |
|-------|-------|
| Severity | `high` |
| Confidence | `high` |
| Scope | `source path` — runs when filesystem, Git-index, or diff evidence establishes the path |
| Applies to | all established source paths |
| Binary files | skipped |
| Tags | `git`, `secrets`, `devops` |

**Match pattern** (Rust `regex` syntax):

```regex
(?i)(?:^|[/\\])\.env(?:\.[^/\\]+)?$
```

**Exclude pattern** — a match span that also matches this
regex is suppressed:

```regex
(?i)(?:^|[/\\])\.env\.(?:example|sample|template)$
```
**Source path that fires** (verified by the liveness test):

```text
config/.env.production
```

### exposed-port

Exposed port in Dockerfile detected

| Field | Value |
|-------|-------|
| Severity | `low` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | every text file |
| Binary files | skipped |
| Tags | `docker`, `network` |

**Match pattern** (Rust `regex` syntax):

```regex
EXPOSE\s+\d{2,5}
```

**Input that fires** (verified by the liveness test):

```text
EXPOSE 75645
```

### github-actions-mutable-ref

GitHub Actions dependency uses a tag or branch ref instead of a full commit SHA

| Field | Value |
|-------|-------|
| Severity | `medium` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | `.yaml`, `.yml` |
| Binary files | skipped |
| Tags | `github-actions`, `ci-cd`, `supply-chain` |

**Match pattern** (Rust `regex` syntax):

```regex
(?m)^\s*uses:\s*[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[^\s@]+)?@(?:[A-Fa-f0-9]{0,39}[G-Zg-z][A-Za-z0-9._/-]*|[A-Fa-f0-9]*[._/-][A-Za-z0-9._/-]*|[A-Fa-f0-9]{1,39}(?:[ \t]|#|$))
```

**Reference**: <https://docs.github.com/en/actions/reference/security/secure-use>

**Input that fires** (verified by the liveness test; long
token-shaped runs are elided here — the exact input is compiled into
`crates/aegis-patterns/src/examples.rs`):

```text
 uses: dDSDNdg6…ah/3o4d7PqF/Y9UZ-+hRKEbJ39@FbFd235d…7w
```

### github-actions-write-all-permissions

GitHub Actions grants write access across all GITHUB_TOKEN permission scopes

| Field | Value |
|-------|-------|
| Severity | `high` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | `.yaml`, `.yml` |
| Binary files | skipped |
| Tags | `github-actions`, `ci-cd`, `security`, `permissions` |

**Match pattern** (Rust `regex` syntax):

```regex
(?m)^\s*permissions:\s*write-all\b
```

**Reference**: <https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#permissions>

**Input that fires** (verified by the liveness test):

```text
permissions: write-all
```

### hardcoded-ip

Hardcoded IP address detected

| Field | Value |
|-------|-------|
| Severity | `medium` |
| Confidence | `medium` |
| Scope | `file content` |
| Applies to | every text file |
| Binary files | skipped |
| Tags | `ip`, `hardcoded`, `devops` |

**Match pattern** (Rust `regex` syntax):

```regex
(?i)\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b
```

**Input that fires** (verified by the liveness test):

```text
279.273.375.553
```

### kubeconfig-reference

Kubernetes config reference detected

| Field | Value |
|-------|-------|
| Severity | `medium` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | every text file |
| Binary files | skipped |
| Tags | `kubernetes`, `config` |

**Match pattern** (Rust `regex` syntax):

```regex
(\.kube/config|kubeconfig)
```

**Input that fires** (verified by the liveness test):

```text
.kube/config
```

### latest-tag

Using latest tag in Dockerfile

| Field | Value |
|-------|-------|
| Severity | `medium` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | every text file |
| Binary files | skipped |
| Tags | `docker`, `best-practice` |

**Match pattern** (Rust `regex` syntax):

```regex
:latest
```

**Input that fires** (verified by the liveness test):

```text
:latest
```

### privileged-container

Privileged container configuration detected

| Field | Value |
|-------|-------|
| Severity | `high` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | every text file |
| Binary files | skipped |
| Tags | `docker`, `security`, `container` |

**Match pattern** (Rust `regex` syntax):

```regex
(?i)(privileged|--privileged)
```

**Input that fires** (verified by the liveness test):

```text
privileged
```

### root-user

Root user in Dockerfile detected

| Field | Value |
|-------|-------|
| Severity | `medium` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | every text file |
| Binary files | skipped |
| Tags | `docker`, `security` |

**Match pattern** (Rust `regex` syntax):

```regex
(?i)(USER\s+root|RUN\s+.*chmod.*0777)
```

**Input that fires** (verified by the liveness test):

```text
USER root
```

### secrets-in-dockerfile

Potential secret in Dockerfile detected

| Field | Value |
|-------|-------|
| Severity | `high` |
| Confidence | `medium` |
| Scope | `file content` |
| Applies to | every text file |
| Binary files | skipped |
| Tags | `docker`, `secrets` |

**Match pattern** (Rust `regex` syntax):

```regex
(?im)^[ \t]*(?:ARG|ENV)[ \t]+[^\r\n]*(?:SECRET|KEY|TOKEN|PASSWORD)
```

**Input that fires** (verified by the liveness test):

```text
	 	ARG 	 MSECRET
```

### terraform-state

Terraform state file detected

| Field | Value |
|-------|-------|
| Severity | `high` |
| Confidence | `high` |
| Scope | `file content` |
| Applies to | every text file |
| Binary files | skipped |
| Tags | `terraform`, `infrastructure` |

**Match pattern** (Rust `regex` syntax):

```regex
terraform\.tfstate
```

**Input that fires** (verified by the liveness test):

```text
terraform.tfstate
```
