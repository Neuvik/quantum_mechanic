# ================================================================
# PACKAGE: quantum_mechanic.providers.kubernetes
# ----------------------------------------------------------------
# PURPOSE:   Kubernetes provider — authenticate to a cluster's API
#            server (via kubeconfig or a raw service-account bearer
#            token) and resolve the active principal. Techniques
#            consume the resulting API client through ctx.session.
# ================================================================
