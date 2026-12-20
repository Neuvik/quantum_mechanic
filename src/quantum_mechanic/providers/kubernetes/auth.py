# ================================================================
# MODULE: quantum_mechanic.providers.kubernetes.auth
# ----------------------------------------------------------------
# PURPOSE:   Kubernetes authentication and identity resolution.
#
#            Supports:
#              - Inline kubeconfig  (YAML captured as secret_data)
#              - Kubeconfig file     (path; read + stored inline)
#              - Raw bearer token    (server URL + service-account
#                                     token, e.g. lifted from a
#                                     compromised pod's
#                                     /var/run/secrets/... mount)
#
#            ctx.session is a dict:
#              {
#                "api_client": kubernetes.client.ApiClient,
#                "context":    <selected kubeconfig context or None>,
#                "cluster":    <cluster name or server host>,
#                "server":     <API server URL>,
#                "namespace":  <default namespace for the context>,
#              }
#            Techniques build typed API clients from
#            session["api_client"] — they never load auth themselves.
#
# DETECTION (Blue Team):
#   Kubernetes API audit log: the first call after import is a
#   SelfSubjectReview (authentication.k8s.io). Look for
#   SelfSubjectReview / SelfSubjectRulesReview from unexpected
#   user agents or source IPs — kubectl's `auth whoami` and
#   `auth can-i --list` use the same endpoints, so a burst of them
#   from a service-account token outside its normal workload is a
#   strong enumeration signal.
# ================================================================

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import os
import tempfile
from typing import Any

import yaml
from kubernetes import client, config
from kubernetes.client.rest import ApiException

from quantum_mechanic.providers.base import AuthProvider, WhoAmIResult

logger = logging.getLogger(__name__)

# Prefix of the username a Kubernetes API server returns for a
# service-account identity: "system:serviceaccount:<namespace>:<name>".
_SA_USERNAME_PREFIX = "system:serviceaccount:"


class KubernetesAuthProvider(AuthProvider):
    """Kubernetes authentication provider.

    Builds an authenticated API client from a kubeconfig or a raw
    bearer token and resolves the active principal via the
    SelfSubjectReview API (the same endpoint `kubectl auth whoami`
    uses).
    """

    @property
    def provider_name(self) -> str:
        return "kubernetes"

    # ------------------------------------------------------------
    # Authentication
    # ------------------------------------------------------------
    def authenticate(self, secret_data: dict[str, Any]) -> dict[str, Any]:
        """Create an authenticated Kubernetes API client.

        Args:
            secret_data: Must contain one of:
                - {"method": "kubeconfig", "kubeconfig": "<YAML>",
                   "context": "<name>"?}  — inline kubeconfig
                - {"method": "token", "server": "https://...",
                   "token": "<bearer>", "ca_cert": "<PEM>"?,
                   "ca_cert_file": "/path"?,
                   "insecure_skip_tls_verify": bool?,
                   "namespace": "<ns>"?}  — raw service-account token

        Returns:
            Session dict (see module header).

        Raises:
            ValueError: If required fields are missing or malformed.
        """
        method = secret_data.get("method", "kubeconfig")

        if method == "kubeconfig":
            return self._authenticate_kubeconfig(secret_data)
        if method == "token":
            return self._authenticate_token(secret_data)

        raise ValueError(
            f"Unsupported Kubernetes auth method: {method!r}. Use 'kubeconfig' or 'token'."
        )

    def _authenticate_kubeconfig(self, secret_data: dict[str, Any]) -> dict[str, Any]:
        """Build an API client from an inline kubeconfig document."""
        raw = secret_data.get("kubeconfig")
        if not raw:
            raise ValueError("kubeconfig auth requires a 'kubeconfig' YAML document.")

        try:
            cfg_dict = yaml.safe_load(raw)
        except yaml.YAMLError as e:
            raise ValueError(f"kubeconfig is not valid YAML: {e}") from e

        if not isinstance(cfg_dict, dict):
            raise ValueError("kubeconfig did not parse to a mapping.")

        context_name = secret_data.get("context") or cfg_dict.get("current-context")
        if not context_name:
            raise ValueError(
                "kubeconfig has no current-context and no --context was provided."
            )

        try:
            api_client = config.new_client_from_config_dict(
                cfg_dict,
                context=context_name,
                persist_config=False,
            )
        except config.ConfigException as e:
            raise ValueError(f"Failed to load kubeconfig context {context_name!r}: {e}") from e

        cluster_name, namespace = _context_details(cfg_dict, context_name)
        server = api_client.configuration.host

        return {
            "api_client": api_client,
            "context": context_name,
            "cluster": cluster_name or server,
            "server": server,
            "namespace": namespace or "default",
        }

    def _authenticate_token(self, secret_data: dict[str, Any]) -> dict[str, Any]:
        """Build an API client from a raw bearer token + server URL."""
        server = secret_data.get("server")
        token = secret_data.get("token")
        missing = [k for k in ("server", "token") if not secret_data.get(k)]
        if missing:
            raise ValueError(f"token auth requires: {', '.join(missing)}")

        # Strip a leading "Bearer " if the operator pasted a prefixed token,
        # so the client doesn't emit "Bearer Bearer <jwt>".
        if token.lower().startswith("bearer "):
            token = token[len("bearer ") :].strip()

        configuration = client.Configuration()
        configuration.host = server
        configuration.api_key["authorization"] = token
        configuration.api_key_prefix["authorization"] = "Bearer"

        ca_cert_file = secret_data.get("ca_cert_file")
        ca_cert = secret_data.get("ca_cert")
        insecure = bool(secret_data.get("insecure_skip_tls_verify", False))

        if ca_cert_file:
            configuration.ssl_ca_cert = ca_cert_file
            configuration.verify_ssl = True
        elif ca_cert:
            # Inline PEM — the client wants a filesystem path, so persist
            # it to a temp file that lives for the client's lifetime.
            ca_path = _write_temp_ca(ca_cert)
            configuration.ssl_ca_cert = ca_path
            configuration.verify_ssl = True
        elif insecure:
            # Explicit operator opt-in only. Common for stolen-token work
            # against a cluster whose CA you don't have, but it exposes the
            # session to interception — never the default.
            configuration.verify_ssl = False
            logger.warning(
                "Kubernetes TLS verification disabled (insecure_skip_tls_verify). "
                "API traffic to %s is not authenticated against a CA.",
                server,
            )
        else:
            raise ValueError(
                "token auth requires one of --ca-cert, --ca-cert-file, or --insecure "
                "(TLS verification cannot be silently skipped)."
            )

        api_client = client.ApiClient(configuration)
        namespace = secret_data.get("namespace") or _namespace_from_token(token) or "default"

        return {
            "api_client": api_client,
            "context": None,
            "cluster": server,
            "server": server,
            "namespace": namespace,
        }

    # ------------------------------------------------------------
    # Identity
    # ------------------------------------------------------------
    def whoami(self, session: Any) -> WhoAmIResult:
        """Identify the active Kubernetes principal.

        Primary path: SelfSubjectReview (authentication.k8s.io/v1,
        GA since Kubernetes 1.28) — returns the server's own view of
        the caller's username and groups. Falls back to the kubeconfig
        context user / token subject on older clusters.

        Args:
            session: Session dict from authenticate().

        Returns:
            Normalized identity information.
        """
        api_client = session["api_client"]
        server = session.get("server", "unknown")
        cluster = session.get("cluster") or server

        username: str | None = None
        groups: list[str] = []
        uid: str | None = None
        raw_response: dict[str, Any] = {}
        resolved_via = "self_subject_review"

        try:
            auth_api = client.AuthenticationV1Api(api_client)
            review = auth_api.create_self_subject_review(body=client.V1SelfSubjectReview())
            user_info = review.status.user_info
            username = getattr(user_info, "username", None)
            groups = list(getattr(user_info, "groups", None) or [])
            uid = getattr(user_info, "uid", None)
            raw_response["user_info"] = {
                "username": username,
                "groups": groups,
                "uid": uid,
                "extra": getattr(user_info, "extra", None),
            }
        except (ApiException, AttributeError, ValueError) as e:
            # SelfSubjectReview unavailable (pre-1.28, RBAC-blocked, or an
            # older client model). Fall back to the identity we imported
            # with rather than failing the whole credential.
            logger.debug("SelfSubjectReview failed, falling back: %s", e)
            resolved_via = "fallback"
            username = _fallback_identity(session)

        if not username:
            return WhoAmIResult(
                provider="kubernetes",
                principal_id="unknown",
                principal_type="unknown",
                friendly_name="unknown",
                account_id=cluster,
                account_name=cluster,
                extra={"server": server, "resolved_via": resolved_via, "groups": groups},
                raw_response=raw_response or None,
            )

        principal_type, friendly_name = _classify_principal(username)

        return WhoAmIResult(
            provider="kubernetes",
            principal_id=username,
            principal_type=principal_type,
            friendly_name=friendly_name,
            account_id=cluster,
            account_name=cluster,
            extra={
                "server": server,
                "groups": groups,
                "uid": uid,
                "context": session.get("context"),
                "resolved_via": resolved_via,
            },
            raw_response=raw_response or None,
        )


# ================================================================
# Module helpers
# ================================================================
def _context_details(cfg_dict: dict[str, Any], context_name: str) -> tuple[str | None, str | None]:
    """Return (cluster_name, namespace) for a named kubeconfig context."""
    for entry in cfg_dict.get("contexts", []) or []:
        if entry.get("name") == context_name:
            ctx = entry.get("context", {}) or {}
            return ctx.get("cluster"), ctx.get("namespace")
    return None, None


def _write_temp_ca(ca_cert: str) -> str:
    """Persist an inline CA PEM to a temp file and return its path.

    The kubernetes client reads ssl_ca_cert as a filesystem path on every
    request, so the file must outlive authenticate() — it cannot be cleaned
    up here. To bound the footprint, the path is derived from a hash of the
    CA content: re-importing the same CA (e.g. repeatedly in qmd) reuses one
    file instead of leaking a new one each time.
    """
    digest = hashlib.sha256(ca_cert.encode()).hexdigest()[:16]
    path = os.path.join(tempfile.gettempdir(), f"qm-k8s-ca-{digest}.crt")
    if not os.path.exists(path):
        # Write via a temp file + atomic rename so concurrent writers don't
        # observe a half-written CA.
        fd, tmp = tempfile.mkstemp(prefix="qm-k8s-ca-", suffix=".tmp")
        with os.fdopen(fd, "w") as fh:
            fh.write(ca_cert)
        os.replace(tmp, path)
    return path


def _namespace_from_token(token: str) -> str | None:
    """Best-effort namespace from a service-account JWT's claims.

    Kubernetes SA tokens carry the namespace either in a legacy
    'kubernetes.io/serviceaccount/namespace' claim or under the
    bound-token 'kubernetes.io' claim. Decode without verifying —
    this is only a display/default hint, never a trust decision.
    """
    claims = _decode_jwt_claims(token)
    if not claims:
        return None
    legacy = claims.get("kubernetes.io/serviceaccount/namespace")
    if legacy:
        return legacy
    k8s_claim = claims.get("kubernetes.io")
    if isinstance(k8s_claim, dict):
        ns = k8s_claim.get("namespace")
        if isinstance(ns, str):
            return ns
    return None


def _fallback_identity(session: dict[str, Any]) -> str | None:
    """Derive a username when SelfSubjectReview is unavailable."""
    context = session.get("context")
    if context:
        return f"context:{context}"
    return None


def _classify_principal(username: str) -> tuple[str, str]:
    """Map a Kubernetes username to (principal_type, friendly_name)."""
    if username.startswith(_SA_USERNAME_PREFIX):
        # system:serviceaccount:<namespace>:<name>
        remainder = username[len(_SA_USERNAME_PREFIX) :]
        parts = remainder.split(":", 1)
        friendly = f"{parts[0]}/{parts[1]}" if len(parts) == 2 else remainder
        return "service_account", friendly
    return "user", username


def _decode_jwt_claims(token: str) -> dict[str, Any]:
    """Decode a JWT payload without signature verification."""
    try:
        parts = token.split(".")
        if len(parts) < 2:
            return {}
        payload = parts[1]
        payload += "=" * (-len(payload) % 4)
        decoded = base64.urlsafe_b64decode(payload.encode())
        claims = json.loads(decoded.decode())
        return claims if isinstance(claims, dict) else {}
    except (ValueError, binascii.Error, json.JSONDecodeError):
        return {}
