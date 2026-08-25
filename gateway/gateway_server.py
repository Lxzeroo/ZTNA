"""
Gateway -- the Policy Enforcement Point (PEP) of the ZTNA system.

This is the ONLY component a client is ever allowed to talk to over the
network. Protected resources (resources/finance_app.py, resources/docs_app.py)
bind exclusively to 127.0.0.1 and are fronted by this gateway, which:

  1. Requires a valid, non-expired, correctly-signed (RS256) JWT on every
     request (Authorization: Bearer <token>).
  2. Checks the token hasn't been explicitly revoked (this hardening
     revision -- common/revocation.py; see docs/HARDENING.md).
  3. Re-evaluates the request against the Policy Decision Point
     (pdp/policy_engine.py) using the token's role + device_trust_score +
     attested claims -- NOT just at login, on every single call.
  4. Proxies the request to the real backend over mutual TLS (this
     hardening revision -- only the Gateway holds a client cert signed by
     the internal CA, so this is what actually enforces "only the Gateway
     may reach these resources" at the TLS layer, not just firewall
     isolation) only after both checks pass.
  5. Writes a structured, hash-chained audit line for every allow AND deny
     decision.

Run:
    python -m gateway.gateway_server
"""
import http.client
import json
import os
import ssl
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from common.http_utils import JSONRequestHandler, serve
from common.config import (GATEWAY_HOST, GATEWAY_PORT, GATEWAY_BIND_HOST, RESOURCES,
                            MTLS_ENABLED, GATEWAY_CLIENT_CERT_CN, CORRELATION_HEADER)
from common.jwt_utils import verify_token, TokenError
from common.audit_log import log_event
from common.tls_utils import build_client_ssl_context
from common import revocation, obs, token_binding
from common.token_binding import ProofError
from pdp.policy_engine import evaluate
from common import network_context, risk_engine
from common.config import AUTO_REVOKE_ON_CRITICAL_RISK
from idp import device_registry

# Built once at import time: the Gateway's own mTLS client identity for
# calling docs-app/finance-app, and a no-client-cert context for any
# resource that has require_mtls disabled.
_MTLS_CLIENT_CTX = build_client_ssl_context(GATEWAY_CLIENT_CERT_CN) if MTLS_ENABLED else None
_PLAIN_TLS_CLIENT_CTX = build_client_ssl_context()


def _proxy_to_backend(resource: dict, method: str = "GET"):
    require_mtls = MTLS_ENABLED and resource.get("require_mtls", False)
    ctx = _MTLS_CLIENT_CTX if require_mtls else _PLAIN_TLS_CLIENT_CTX
    conn = http.client.HTTPSConnection(resource["host"], resource["port"], timeout=5, context=ctx)
    try:
        # Forward the correlation id so the backend's logs join up with ours.
        # Without this the trail dies at the Gateway and the final hop -- the
        # one that actually touched the data -- is unattributable.
        conn.request(method, "/data",
                     headers={CORRELATION_HEADER: obs.get_correlation_id()})
        resp = conn.getresponse()
        raw = resp.read()
        try:
            payload = json.loads(raw.decode("utf-8"))
        except Exception:
            payload = {"raw": raw.decode("utf-8", errors="replace")}
        return resp.status, payload
    finally:
        conn.close()


class GatewayHandler(JSONRequestHandler):
    routes = {
        ("GET", "/access/{resource}"): "handle_access",
        ("POST", "/context"): "handle_context_report",
        ("GET", "/health"): "handle_health",
    }

    def handle_health(self, params, body):
        return 200, {"status": "ok", "service": "gateway"}

    def handle_context_report(self, params, body):
        """Context-awareness revision (see docs/CONTROL_PLANE.md).

        A device/agent posts its current network context here, bearing the
        same access token it uses against /access -- this is authenticated
        the identical way (verify_token + revocation check), just without a
        policy-engine call, since reporting context is not "accessing a
        resource". Requiring a valid token, rather than leaving this open,
        keeps an unauthenticated caller from writing arbitrary rows into
        another device's network-context history.
        """
        client_ip = self.client_address[0]
        auth_header = self.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return 401, {"error": "missing_bearer_token"}
        token = auth_header[len("Bearer "):].strip()
        try:
            claims = verify_token(token)
        except TokenError as e:
            return 401, {"error": str(e)}
        if revocation.is_revoked(claims.get("jti")):
            return 401, {"error": "token_revoked"}

        device_id = claims.get("device_id") or body.get("device_id")
        if not device_id:
            return 400, {"error": "device_id_required"}

        network_type = body.get("network_type", "unknown")
        record = network_context.record_context(
            device_id=device_id, network_type=network_type,
            interface=body.get("interface"), ip_address=body.get("ip_address") or client_ip,
            username=claims.get("sub"),
        )
        device_registry.touch_device_activity(
            device_id, ip_address=record["ip_address"], network_type=network_type,
            username=claims.get("sub"), device_name=body.get("device_name"),
            os_name=body.get("os"),
        )
        return 200, {"status": "recorded", "context": record}

    def handle_access(self, params, body):
        resource_name = params["resource"]
        client_ip = self.client_address[0]
        auth_header = self.headers.get("Authorization", "")

        if not auth_header.startswith("Bearer "):
            log_event(event="access", resource=resource_name, source_ip=client_ip,
                      decision="deny", reason="missing_bearer_token")
            return 401, {"error": "missing_bearer_token"}

        token = auth_header[len("Bearer "):].strip()

        try:
            claims = verify_token(token)
        except TokenError as e:
            log_event(event="access", resource=resource_name, source_ip=client_ip,
                      decision="deny", reason=str(e))
            return 401, {"error": str(e)}

        if revocation.is_revoked(claims.get("jti")):
            log_event(event="access", resource=resource_name, source_ip=client_ip,
                      decision="deny", reason="token_revoked",
                      username=claims.get("sub"), device_id=claims.get("device_id"),
                      correlation_id=obs.get_correlation_id())
            return 401, {"error": "token_revoked"}

        # Token binding: a token carrying a `cnf` claim may only be used by
        # something that can prove possession of the matching device key.
        # Checked BEFORE policy evaluation, because "who is really calling"
        # logically precedes "may they do this" -- and evaluating policy for
        # a caller we have not authenticated wastes work and muddies the log.
        if token_binding.token_requires_proof(claims):
            try:
                token_binding.verify_proof(
                    claims,
                    method="GET",
                    path=self.path.split("?", 1)[0],
                    proof_b64=self.headers.get(token_binding.PROOF_HEADER, ""),
                    proof_data_b64=self.headers.get(token_binding.PROOF_DATA_HEADER, ""),
                )
            except ProofError as e:
                log_event(event="access", resource=resource_name, source_ip=client_ip,
                          decision="deny", reason=str(e),
                          username=claims.get("sub"), device_id=claims.get("device_id"),
                          correlation_id=obs.get_correlation_id())
                return 401, {"error": str(e),
                             "detail": "This token is bound to a device key; a valid "
                                       "X-Device-Proof header is required."}

        # Context-aware continuous verification (control-plane pass): compute
        # a composite risk score from device trust + this device's most
        # recently reported network context + recent auth trouble +
        # resource sensitivity, and hand it to evaluate() as one more
        # policy dimension (pdp/policies.json's optional max_risk_score).
        # A resource with no max_risk_score set is completely unaffected --
        # this is additive, not a parallel authorization system.
        from pdp.policy_engine import describe_policy
        resource_policy = describe_policy(resource_name)
        assessment = risk_engine.compute_risk(claims, resource_name, resource_policy)
        device_registry.touch_device_activity(
            claims.get("device_id"), ip_address=client_ip, username=claims.get("sub"))

        allow, reason = evaluate(claims, resource_name, risk_score=assessment["score"])

        log_event(
            event="access", resource=resource_name, source_ip=client_ip,
            decision="allow" if allow else "deny", reason=reason,
            username=claims.get("sub"), role=claims.get("role"),
            device_id=claims.get("device_id"),
            device_trust_score=claims.get("device_trust_score"),
            boot_integrity=claims.get("boot_integrity"),
            posture_verified=claims.get("posture_verified"),
            risk_score=assessment["score"], risk_level=assessment["level"],
            correlation_id=obs.get_correlation_id(),
        )

        # Continuous verification's per-request half: a CRITICAL score kills
        # the token immediately, not just this one request -- so a caller
        # that somehow got past this decision (e.g. a resource with no
        # max_risk_score configured) still can't keep using a token whose
        # risk has crossed the hard ceiling. Toggle:
        # ZTNA_AUTO_REVOKE_ON_CRITICAL_RISK.
        if AUTO_REVOKE_ON_CRITICAL_RISK and assessment["level"] == risk_engine.LEVEL_CRITICAL:
            revocation.revoke(claims.get("jti"), reason="risk_threshold_exceeded")
            log_event(event="admin_action", action="auto_revoke", decision="allow",
                      actor="gateway_continuous_verification", target_jti=claims.get("jti"),
                      username=claims.get("sub"), device_id=claims.get("device_id"),
                      reason="risk_threshold_exceeded", risk_score=assessment["score"])

        if not allow:
            # Step-up is a denial the client can actually DO something about,
            # so it gets its own status and a machine-readable marker rather
            # than being flattened into a generic 403. 401 (not 403) because
            # the correct client response is to re-authenticate.
            if reason.startswith("step_up_required"):
                return 401, {
                    "error": "step_up_required",
                    "reason": reason,
                    "detail": ("This resource requires a recent authentication. "
                               "Re-authenticate with MFA and retry."),
                }
            return 403, {"error": "access_denied", "reason": reason}

        resource = RESOURCES[resource_name]
        try:
            status, payload = _proxy_to_backend(resource, "GET")
        except (ConnectionRefusedError, OSError, ssl.SSLError) as e:
            log_event(event="access", resource=resource_name, source_ip=client_ip,
                      decision="error", reason=f"backend_unreachable:{e}",
                      username=claims.get("sub"))
            return 502, {"error": "backend_unreachable", "detail": str(e)}

        return status, payload


if __name__ == "__main__":
    serve(GatewayHandler, GATEWAY_BIND_HOST, GATEWAY_PORT, use_tls=True,
          service_name="gateway", cert_sans=[GATEWAY_HOST])
