# Kubernetes

| | |
|---|---|
| **Version** | 2026.11.0 |
| **Issued** | 2026-12-20 |
| **Last reviewed** | 2026-12-20 |
| **Status** | Active |

---

Quantum Mechanic treats Kubernetes as a first-class provider alongside the
clouds. You import access to a cluster the same way you import a cloud
credential, then run discovery techniques against the API server through
`ctx.session` — no `kubectl` required.

The current release covers **in-cluster discovery**: given a kubeconfig or a
service-account token, map what you can do, what is reachable, and where the
escalation surface is. Cloud-side cluster brokering (EKS/AKS/GKE) and the
service-account → cloud-IAM pivot are planned follow-ups.

---

## Importing cluster access

### From a kubeconfig

```
qm[ws]> import kubernetes --kubeconfig /path/to/kubeconfig
qm[ws]> import kubernetes --kubeconfig /path/to/kubeconfig --context prod-admin
```

The kubeconfig is read and stored **inline** in the workspace, so the
credential is self-contained and isolated from later edits to the file on
disk (the same capture-once model the Azure/GCP `--default` flows use).

### From a raw service-account token

The stolen-token path — e.g. a token lifted from a compromised pod's
`/var/run/secrets/kubernetes.io/serviceaccount/` mount:

```
qm[ws]> import kubernetes --server https://10.0.0.1:6443 --token <jwt> --ca-cert /path/to/ca.crt
qm[ws]> import kubernetes --server https://10.0.0.1:6443 --token <jwt> --insecure
```

TLS verification cannot be silently skipped: you must supply either
`--ca-cert <path>` (the cluster CA, also commonly found in the pod mount) or
the explicit `--insecure` flag.

### Identity

On `use`, QM resolves your identity with the API server's own
**SelfSubjectReview** (the call behind `kubectl auth whoami`), classifying
the principal as a user or a `service_account` and recording the cluster and
your group memberships.

---

## Techniques

All four are read-only (`discovery` tactic) and run against the active
Kubernetes credential.

| ID | What it does | MITRE |
|----|--------------|-------|
| `discovery/enum_k8s_permissions` | Your effective permissions in a namespace (`SelfSubjectRulesReview` / `kubectl auth can-i --list`); flags wildcard, secret, and create/impersonate/escalate/bind grants. | T1069 |
| `discovery/enum_k8s_pods` | Pod inventory with bound service accounts; flags node-escape candidates (privileged, hostPID/hostNetwork/hostIPC, hostPath). | T1613 |
| `discovery/enum_k8s_secrets` | Readable Secrets; flags high-value types (SA tokens, dockerconfig, TLS keys). `--param read=true` decodes values. | T1552 |
| `discovery/enum_k8s_rbac` | Roles/ClusterRoles and bindings; flags dangerous definitions (wildcards, secret access, pod/exec, impersonate/escalate/bind). | T1069.003 |

### Examples

```
qm[ws][kubernetes:1]> run discovery/enum_k8s_permissions --param namespace=kube-system
qm[ws][kubernetes:1]> run discovery/enum_k8s_pods
qm[ws][kubernetes:1]> run discovery/enum_k8s_secrets --param namespace=default
qm[ws][kubernetes:1]> run discovery/enum_k8s_secrets --param read=true
qm[ws][kubernetes:1]> run discovery/enum_k8s_rbac
```

A typical first pass after landing a token: `enum_k8s_permissions` to learn
your reach, then `enum_k8s_secrets` and `enum_k8s_pods` where that reach
allows, and `enum_k8s_rbac` to map the cluster-wide escalation surface.

---

## Detection (Blue Team)

Every technique leaves a signature in the Kubernetes API audit log:

- **SelfSubjectReview / SelfSubjectRulesReview** — the `whoami` and
  `enum_k8s_permissions` calls. Rare for workloads; a burst from a
  service-account token outside its normal workload is a strong enumeration
  signal.
- **list/watch on pods, secrets, and RBAC objects at cluster scope** — the
  enumeration techniques. Alert on cluster-wide `list secrets` or
  `list clusterroles` from a service account, and on secret reads outside a
  service account's owning namespace.

Pod Security Standards admission policy should already forbid the
privileged / hostPath pods that `enum_k8s_pods` surfaces — their presence is
itself a finding.

---

## Change Log

| Rev | Date | Change |
|-----|------|--------|
| 2026.11.0 | 2026-12-20 | Initial Kubernetes provider: kubeconfig + SA-token import, SelfSubjectReview identity, and in-cluster discovery (permissions, pods, secrets, RBAC). |
