#!/usr/bin/env python3
"""Canonical-JSON RSA-PKCS1v15-SHA256 signing/verification for EndpointOps
Conform desired-state policies: the server issues a signed policy and the broker
independently re-verifies it.

This uses its own key and trust domain, separate from the release-signing
key and EndpointOpsServer.py's update-signing key. A policy-signing key is an
operational key, invoked far more often than an offline release key, so it has its
own storage and custody.

Canonicalization and algorithm match the release manifests ("json-sort-keys-no-whitespace-v1"
/ "rsa-pkcs1v15-sha256", same cryptography-library primitives) so there is one signing
convention, even though the keys are separate.

The module is DB- and key-storage-agnostic: it operates on plain dicts and
already-loaded `cryptography` key objects, reads no key files and touches no network.
Sign-ConformPolicy.py (the offline CLI) and EndpointOpsServer.py (server-side
re-verification before serving /api/agent/reconcile) are thin callers around it.
"""
from __future__ import annotations

import datetime as _dt
import json
from typing import Any, Dict, Iterable

SIGNATURE_ALGORITHM = "rsa-pkcs1v15-sha256"
CANONICALIZATION = "json-sort-keys-no-whitespace-v1"

# Fixed allowlist of fields that participate in the signature, rather than every key
# in the dict, so a newly added column is never covered by accident. `exclude` and `schema_version`
# are added to the payload by signing_payload() only for a policy that has exclusions.
#
# `enabled` is not signed: suspending/resuming a policy is a local, immediate safety
# action and does not change what the policy authorizes.
SIGNED_POLICY_FIELDS = (
    "id",
    "version",
    "scope_type",
    "scope_value",
    "capability",
    "desired_args_json",
    "risk_tier",
    "maintenance_window_id",
    "signed_by_key_id",
    "created_at",
    "expires_at",
)

# Optional signed fields. Present in the signed payload only when a policy has exclusions, so a policy without them
# signs to exactly the bytes it always did. `schema_version` travels with `exclude` so a verifier that does not know
# exclusions fails to verify the policy (its payload lacks both) and a newer verifier can refuse a version it does not know.
EXCLUSION_SCHEMA_VERSION = 2
SUPPORTED_POLICY_SCHEMA_VERSIONS = (EXCLUSION_SCHEMA_VERSION,)
EXCLUSION_SCOPE_TYPES = ("tag", "group")
MAX_POLICY_EXCLUSIONS = 20
MAX_EXCLUSION_VALUE_LENGTH = 200


def parse_exclusions(raw: Any):
    """Reads a policy's exclusion list. Returns (entries, problem). `entries` is a list of
    {"scope_type", "scope_value"} dicts, empty when the policy has none; `problem` is None, or a plain sentence
    saying what is wrong, in which case `entries` is empty and the list must be treated as malformed.

    `raw` is the list itself, its JSON text (the stored column), or None. An absent, empty or blank value is
    "no exclusions", never malformed."""
    if raw is None:
        return [], None
    if isinstance(raw, (bytes, bytearray)):
        try:
            raw = bytes(raw).decode("utf-8")
        except UnicodeDecodeError:
            return [], "the exclusion list is not readable text"
    if isinstance(raw, str):
        if not raw.strip():
            return [], None
        try:
            raw = json.loads(raw)
        except ValueError:
            return [], "the exclusion list is not valid JSON"
    if raw is None:
        return [], None
    if not isinstance(raw, list):
        return [], "the exclusion list must be a list of {scope_type, scope_value} entries"
    if not raw:
        return [], None
    if len(raw) > MAX_POLICY_EXCLUSIONS:
        return [], f"a policy can have at most {MAX_POLICY_EXCLUSIONS} exclusions, this one has {len(raw)}"
    out = []
    seen = set()
    for index, entry in enumerate(raw, start=1):
        label = f"exclusion {index}"
        if not isinstance(entry, dict):
            return [], f"{label} is not a {{scope_type, scope_value}} entry"
        if set(entry) != {"scope_type", "scope_value"}:
            return [], f"{label} must have exactly scope_type and scope_value"
        scope_type = entry["scope_type"]
        scope_value = entry["scope_value"]
        if not isinstance(scope_type, str) or scope_type not in EXCLUSION_SCOPE_TYPES:
            return [], f"{label} has scope_type {scope_type!r}; use 'tag' or 'group'"
        if not isinstance(scope_value, str) or not scope_value.strip():
            return [], f"{label} has no name; pick a {scope_type}"
        if scope_value != scope_value.strip():
            return [], f"{label} has spaces before or after the name; remove them"
        if len(scope_value) > MAX_EXCLUSION_VALUE_LENGTH:
            return [], f"{label} is longer than {MAX_EXCLUSION_VALUE_LENGTH} characters"
        key = (scope_type, scope_value)
        if key in seen:
            return [], f"{label} repeats {scope_type} '{scope_value}'; list each exception once"
        seen.add(key)
        out.append({"scope_type": scope_type, "scope_value": scope_value})
    return out, None


def policy_exclusion_source(policy: Dict[str, Any]) -> Any:
    if "exclude" in policy:
        return policy.get("exclude")
    return policy.get("exclude_json")


def validate_policy_exclusions(policy: Dict[str, Any]) -> None:
    """Raises ValueError when the exclusion list is malformed, names something other than a tag or group, or would cancel the
    whole scope. Called from sign_policy() and again when a signed policy is stored."""
    entries, problem = parse_exclusions(policy_exclusion_source(policy))
    if problem:
        raise ValueError(f"invalid exclusions: {problem}")
    version = policy.get("schema_version")
    if version is not None and version not in SUPPORTED_POLICY_SCHEMA_VERSIONS:
        raise ValueError(f"policy schema_version {version!r} is newer than this software understands; update before signing or storing it")
    if not entries:
        return
    scope_type = str(policy.get("scope_type") or "").strip()
    scope_value = str(policy.get("scope_value") or "").strip()
    if scope_type not in ("*", "tag", "group"):
        raise ValueError("exclusions can only be used on a policy for all endpoints, a tag or a group")
    for entry in entries:
        if scope_type == entry["scope_type"] and scope_value == entry["scope_value"]:
            raise ValueError(
                f"the exclusion '{scope_value}' is the same {scope_type} the policy applies to, so the policy would reach no endpoint. "
                "Remove the exclusion, or choose a different scope."
            )


# Kept in sync by hand with Server/endpointops_datastore.py's
# CAPABILITY_CATALOG_SEED_ROWS and endpointops-broker/src/capabilities/mod.rs's match
# arms; this module is DB- and network-agnostic and the Rust broker cannot import it.
# A static table rather than a DB lookup, since Sign-ConformPolicy.py signs offline.
# Maps capability -> default_risk_tier; a policy's risk_tier is cross-checked against it.
CAPABILITY_DEFAULT_RISK_TIERS: Dict[str, str] = {
    "Package.Ensure": "low",
    "Service.Ensure": "low",
    "BitLocker.Ensure": "medium",
    "SecureBoot.Verify": "low",
    "Script.Run": "high",
    "Firmware.Update": "high",
    "Setting.Ensure": "medium",
    "Firewall.Ensure": "medium",
    "LocalAdmin.Audit": "low",
}

# Ordering only: a policy's risk_tier may overstate a capability's default but never
# understate it. "high" is the ceiling, so escape-hatch capabilities like Script.Run
# can only be signed as "high".
RISK_TIER_RANK = {"low": 0, "medium": 1, "high": 2}


def risk_tier_meets_floor(risk_tier: str, floor_risk_tier: str) -> bool:
    """True if `risk_tier` is at least as strict as `floor_risk_tier` (never
    understates it). Shared by validate_policy_risk_tier below (checked
    against the static CAPABILITY_DEFAULT_RISK_TIERS at signing time) and
    EndpointOpsServer.handle_agent_reconcile (checked against the live
    capability_catalog table before ever serving an already-stored policy --
    defense in depth, since there is currently no admin ingestion path that
    guarantees every stored row went through sign_policy() in the first
    place). False for either value not being a recognized tier."""
    return (
        risk_tier in RISK_TIER_RANK
        and floor_risk_tier in RISK_TIER_RANK
        and RISK_TIER_RANK[risk_tier] >= RISK_TIER_RANK[floor_risk_tier]
    )


def validate_policy_risk_tier(capability: str, risk_tier: str) -> None:
    """Raises ValueError if `risk_tier` understates the given capability's
    catalog-declared minimum, or if `capability`/`risk_tier` aren't
    recognized at all. Called from sign_policy() below so this can never be
    bypassed by a caller forgetting a separate validation step -- refusing
    to sign is the only enforcement point the fully-offline signer has."""
    default_risk_tier = CAPABILITY_DEFAULT_RISK_TIERS.get(capability)
    if default_risk_tier is None:
        raise ValueError(
            f"unknown capability '{capability}' -- not in CAPABILITY_DEFAULT_RISK_TIERS, "
            "refusing to sign a policy for a capability this signer cannot classify"
        )
    if risk_tier not in RISK_TIER_RANK:
        raise ValueError(f"unrecognized risk_tier '{risk_tier}' -- must be one of {sorted(RISK_TIER_RANK)}")
    if not risk_tier_meets_floor(risk_tier, default_risk_tier):
        raise ValueError(
            f"policy understates risk: capability '{capability}' has a catalog default_risk_tier "
            f"of '{default_risk_tier}', but this policy is tagged '{risk_tier}' -- refusing to sign"
        )


# Capabilities whose failure cannot be undone from the console, so a policy for them may never be fleet-wide. Scope is a
# signed field, so this is a rule the offline signer can enforce (and the server re-checks on submit). The effect is a forced
# canary: the first policy must name a tag, a group or one agent, and widening it later is a new, separately signed policy.
NO_FLEET_WIDE_SCOPE = {
    "Firmware.Update": "a bad flash can leave hardware that will not boot",
}


def validate_policy_scope(capability: str, scope_type: str) -> None:
    """Raises ValueError for a fleet-wide scope ('*') on a capability in NO_FLEET_WIDE_SCOPE."""
    why = NO_FLEET_WIDE_SCOPE.get(capability)
    if why and str(scope_type or "").strip() in ("*", ""):
        raise ValueError(
            f"{capability} may not be scoped to the whole fleet ({why}). Scope it to a tag, a group or one agent, "
            "run it on a canary first, then sign a separate policy for the next ring."
        )


POLICY_TIMESTAMP_FORMAT = "%Y-%m-%dT%H:%M:%S%z"
POLICY_TIMESTAMP_EXAMPLE = "2026-12-13T00:00:00+00:00"
POLICY_TIMESTAMP_FIELDS = ("created_at", "expires_at")


def validate_policy_timestamp_format(policy: Dict[str, Any]) -> None:
    """Raises ValueError unless created_at and expires_at are both in the
    exact canonical form `YYYY-MM-DDTHH:MM:SS+00:00` -- 25 characters, UTC,
    whole seconds, no fractional part, no `Z` shorthand, no other offset.

    Deliberately narrower than datetime.fromisoformat() accepts. These two
    fields live inside the signed payload, so nothing downstream can
    normalize them without invalidating the signature, and the component
    that ultimately has to act on them -- endpointops-broker's
    src/expiry.rs -- parses exactly this one 25-byte shape on purpose,
    because a general ISO-8601 parser sitting on a security-critical expiry
    gate is its own attack surface. Accepting a wider form here than the
    broker accepts there would mean a policy that signs and stores cleanly
    and is then refused as unparseable by every endpoint at once, at apply
    time -- the worst place to discover a format disagreement.

    Called from sign_policy() rather than left to each caller to remember,
    for the same reason validate_policy_risk_tier is: refusing to produce
    the signature is the only enforcement point the fully offline signer
    has. The server re-checks on submit, since a policy can be produced by
    any tool that holds the private key.
    """
    for field in POLICY_TIMESTAMP_FIELDS:
        value = policy.get(field)
        if not isinstance(value, str) or not value:
            raise ValueError(
                f"policy {field} must be a non-empty string in the form {POLICY_TIMESTAMP_EXAMPLE}"
            )
        # %z alone would also accept "+0000", "Z" and non-UTC offsets, and
        # omitting %f means a fractional part fails outright. The explicit
        # round-trip comparison below is what narrows the remaining
        # spellings down to the single canonical one.
        try:
            parsed = _dt.datetime.strptime(value, POLICY_TIMESTAMP_FORMAT)
        except ValueError as exc:
            raise ValueError(
                f"policy {field} {value!r} is not a valid timestamp ({exc}) -- "
                f"required form is {POLICY_TIMESTAMP_EXAMPLE}"
            ) from exc
        if parsed.utcoffset() != _dt.timedelta(0):
            raise ValueError(
                f"policy {field} {value!r} must be UTC (+00:00) -- the broker's expiry parser "
                "accepts only the UTC form, so a policy carrying any other offset would be "
                "refused at apply time on every endpoint"
            )
        canonical = parsed.strftime("%Y-%m-%dT%H:%M:%S") + "+00:00"
        if value != canonical:
            raise ValueError(
                f"policy {field} {value!r} is not in the required canonical form -- write it as "
                f"{canonical!r} (UTC, whole seconds, no fractional part, no Z shorthand)"
            )


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def signing_payload(policy: Dict[str, Any]) -> Dict[str, Any]:
    """The exact dict that gets signed/verified: only SIGNED_POLICY_FIELDS,
    in a stable, explicit shape, regardless of what other bookkeeping keys
    (e.g. `enabled`, a SQL rowid) the caller's dict happens to carry."""
    missing = [field for field in SIGNED_POLICY_FIELDS if field not in policy]
    if missing:
        raise ValueError(f"Policy is missing required signed field(s): {missing}")
    payload = {field: policy[field] for field in SIGNED_POLICY_FIELDS}
    version = policy.get("schema_version")
    if version is not None and version not in SUPPORTED_POLICY_SCHEMA_VERSIONS:
        raise ValueError(f"policy schema_version {version!r} is newer than this software understands; update before signing or storing it")
    entries, problem = parse_exclusions(policy_exclusion_source(policy))
    if problem:
        raise ValueError(f"invalid exclusions: {problem}")
    if entries:
        payload["exclude"] = entries
        payload["schema_version"] = EXCLUSION_SCHEMA_VERSION
    return payload


def signed_extras(policy: Dict[str, Any]) -> Dict[str, Any]:
    """The optional signed fields (`exclude`, `schema_version`) a signed policy file must carry beside the required ones so a
    verifier can rebuild the exact payload. Empty for a policy with no exclusions."""
    payload = signing_payload(policy)
    return {k: payload[k] for k in ("exclude", "schema_version") if k in payload}


def describe_exclusions(policy: Dict[str, Any]) -> str:
    """Plain-words list of a policy's exceptions for a confirmation prompt, or '' when it has none."""
    entries, problem = parse_exclusions(policy_exclusion_source(policy))
    if problem:
        return f"(unreadable: {problem})"
    return ", ".join(f"{e['scope_type']} {e['scope_value']}" for e in entries)


def sign_policy(policy: Dict[str, Any], private_key) -> bytes:
    """Sign with an already-loaded `cryptography` RSA private key object.
    Callers own key loading/custody (see Sign-ConformPolicy.py) -- this
    function has no opinion on where or how the private key is stored.

    Validates risk_tier against CAPABILITY_DEFAULT_RISK_TIERS before
    signing (see validate_policy_risk_tier) -- deliberately inside this
    function, not left to each caller to remember, since a signature this
    function refuses to produce is the only enforcement point the fully
    offline signer has."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    payload = signing_payload(policy)
    validate_policy_risk_tier(payload["capability"], payload["risk_tier"])
    validate_policy_scope(payload["capability"], payload["scope_type"])
    validate_policy_exclusions(policy)
    validate_policy_timestamp_format(payload)
    return private_key.sign(canonical_json_bytes(payload), padding.PKCS1v15(), hashes.SHA256())


def verify_policy_signature(policy: Dict[str, Any], signature: bytes, public_key) -> bool:
    """Verify with a single already-loaded `cryptography` RSA public key
    object (e.g. extracted from one of the server's pinned trusted
    certificates). Returns False rather than raising on a bad or malformed
    signature/policy -- "did not verify" is an ordinary, expected outcome
    here (an untrusted or tampered policy), not an exceptional one that
    should propagate as an unhandled error."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    try:
        payload = canonical_json_bytes(signing_payload(policy))
    except (ValueError, TypeError):
        # signing_payload() raises ValueError for a missing required field, but
        # canonical_json_bytes() raises TypeError for values that are not JSON-serializable
        # or mutually sortable; either way the result is "did not verify".
        return False
    try:
        public_key.verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def _materialize_trusted_keys(trusted_public_keys: Any) -> list:
    """The trusted-key list, or an empty list if it is not usable at all.

    Both multi-key verifiers below iterate this argument, and both are
    documented as returning False rather than raising, because "did not
    verify" is an ordinary outcome here -- an untrusted or tampered policy
    -- not an exceptional one. A `None` or non-iterable argument broke that
    contract: `for key in None` raises TypeError out of a function whose
    callers are written to treat the return value as the whole answer.

    No current caller can reach it -- all three go through
    load_trusted_conform_policy_public_keys() or
    load_trusted_licensing_authority_public_keys(), which always return a
    list, and two of them additionally guard on it being non-empty. This is
    the function contract being made true rather than a live defect being
    closed, so that a future caller reading the docstring gets what it
    promises. No trusted keys means deny, which is what an empty list
    already produced.
    """
    if trusted_public_keys is None:
        return []
    try:
        return list(trusted_public_keys)
    except TypeError:
        return []


def verify_policy_against_trusted_keys(policy: Dict[str, Any], signature: bytes, trusted_public_keys: Iterable) -> bool:
    """A policy is valid if ANY currently-trusted key verifies it -- mirrors
    the multi-certificate trust-list pattern already used for agent-update
    signing (EndpointOpsServer.py's TrustedUpdateSigningCertificates), so key
    rotation can add a new trusted key before removing the old one rather
    than needing an atomic cutover.

    Canonicalizes ONCE and then checks that one payload against each key,
    rather than calling verify_policy_signature per key and re-deriving the
    same bytes every time. The saving is real but modest, and worth stating
    accurately: measured with six trusted keys and the signing key last (the
    worst ordering), verification took 173.3us, of which the six
    canonicalizations were 5.2us each, about 31us. The RSA verifications
    dominate and are irreducible -- every key genuinely has to be tried.
    The bigger win is that this now routes through
    verify_raw_payload_against_trusted_keys instead of duplicating the same
    per-key try/except loop a second time.

    Semantics are deliberately unchanged: canonicalization failure still
    denies rather than raising (BETA-READINESS-REVIEW-2026-09-27.md f13's
    TypeError case included), and the per-key exception set is the same one
    verify_policy_signature catches, because it is literally the same loop.
    """
    keys = _materialize_trusted_keys(trusted_public_keys)
    if not keys:
        return False
    try:
        payload = canonical_json_bytes(signing_payload(policy))
    except (ValueError, TypeError):
        return False
    return verify_raw_payload_against_trusted_keys(payload, signature, keys)



def verify_raw_payload_against_trusted_keys(payload_bytes: bytes, signature: bytes, trusted_public_keys: Iterable) -> bool:
    """Same "any trusted key" verification as verify_policy_against_trusted_
    keys above, but against already-decoded raw bytes rather than a policy
    dict re-derived via signing_payload() -- for signed responses whose
    field shape isn't a Conform policy at all (e.g. the standalone
    Licensing Authority's entitlement responses, migration plan Sec 3/5/24E,
    which sign ENTITLEMENT_SIGNED_FIELDS, not SIGNED_POLICY_FIELDS). The
    caller must pass the EXACT transmitted SignedPayloadBase64 bytes,
    decoded once and never re-serialized -- same "verify the literal bytes,
    not a reconstructed struct" doctrine as endpointops-broker/src/signing.rs's
    verify_raw_payload_against_trusted_keys and this server's own
    verification of PolicyBase64 in handle_agent_reconcile."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    for key in _materialize_trusted_keys(trusted_public_keys):
        try:
            key.verify(signature, payload_bytes, padding.PKCS1v15(), hashes.SHA256())
            return True
        except (InvalidSignature, ValueError, TypeError):
            continue
    return False
