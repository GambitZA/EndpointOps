#!/usr/bin/env python3
"""Creates a root-approval file for a privileged broker request, matching
exactly what endpointops-privileged-helper.py's verify_root_approval()
expects.

Some broker operations (currently: agent-fleet-job -- a fleet-wide
AgentUpdate rollout or an AgentLifecycle uninstall) always require an
out-of-band root approval, regardless of Security.RequireStepUpForDestructive
-- see queue_agent_fleet_job_request()'s docstring in EndpointOpsServer.py.
Before this script, creating that approval meant a root operator hand-writing
JSON directly into the approval directory, with no tooling to compute the
Sha256 the way the server does (SECURITY-REVIEW-2026-09-11.md's own "adjacent
operational observation": against this product's documented no-shell SOHO
north star, that made the gated path effectively a deny). This script is the
missing other half.

Run this manually, as root, on the server that runs the privileged broker
(endpointops-privileged-helper.py). It is NEVER invoked by the web app, has
no HTTP-reachable equivalent, and must stay that way -- a compromised web
app being able to create its own approvals would defeat the entire point of
requiring one. This is the human half of the gate.

Schema this writes (must stay in sync with verify_root_approval() in
endpointops-privileged-helper.py):
    {
      "Approved": true,
      "ApprovalId": "<the id the requester -- e.g. the Core admin UI's API
                      response for a queued agent-fleet-job -- already has>",
      "CreatedAt": "<ISO 8601 UTC, informational only>",
      "Operation": "<if set, the approval only matches a request whose
                     Operation field is exactly this. Mandatory for
                     agent-update-trust-change and agent-fleet-job.>",
      "Sha256": "<if set, the approval only matches a request whose content
                  hashes to exactly this. Mandatory for
                  agent-update-trust-change and agent-fleet-job, where the
                  broker recomputes it from the trust bundle / Jobs list it is
                  about to act on (canonical sorted-keys, no-whitespace JSON)
                  and never trusts the request's own Sha256 field. For those
                  two operations this script only computes it from content it
                  has displayed; it refuses a bare --sha256.>",
      "ApprovedBy": "<the approver's console username. Mandatory for the two
                      operations above; the broker refuses an approval whose
                      approver is the requester on an install with 2 or more
                      admins.>",
      "ApprovedBySudoUser": "<SUDO_USER of the account that ran this script,
                              when run through sudo; compared the same way.>",
      "ExpiresAt": "<optional ISO 8601 UTC -- absent means no expiry>"
    }
For every other operation, leaving both Operation and Sha256 unset makes the
approval match ANY request that supplies this exact ApprovalId -- an escape
hatch for operations with no content to bind to, not the recommended default.

The approval is single-use: endpointops-privileged-helper.py marks it
consumed (Approved=false) the first time a request successfully matches it,
so this script must be re-run for each subsequent approval even for the
identical operation.

Usage (approve a queued trust change or fleet job -- the normal case). The
console's response names the RequestFile. The broker parks a request whose
approval does not exist yet as <RequestFile>.awaiting-approval; either name
works. The request is displayed, approved only after you type APPROVE, and
then handed back to the broker. Requests expire 1 hour after they were queued.
    sudo python3 Create-RootApproval.py \
        --request-file /var/lib/endpointops-app/dependency-requests/agent-fleet-job-<id>.json \
        --approved-by <your console username>

A conform-policy-trust-pin request (from the Core setup wizard's "Signing key" step) is approved the same way. The
fingerprint it prints must match the one the Conform Signer shows on the administrator's own computer.

Usage (approve a trust bundle before it is submitted, under an ApprovalId the
requester will then submit with):
    sudo python3 Create-RootApproval.py \
        --approval-id trust-2026-11-05-01 \
        --trust-bundle-file /root/new-trust-bundle.json \
        --approved-by <your console username>

Usage (no content to bind -- e.g. restore-backup; shown only for completeness
of what an unbound approval looks like):
    sudo python3 Create-RootApproval.py --approval-id 3f9c2b1a-... --operation restore-backup
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import stat
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_ROOT_APPROVAL_DIR = Path("/etc/endpointops-privileged/approved-requests")
# Same pattern verify_root_approval() enforces on ApprovalId; this script is standalone and does not import the privileged helper or the server module.
APPROVAL_ID_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
# The following mirror endpointops-privileged-helper.py by hand, for the same reason.
CONTENT_BOUND_OPERATIONS = ("agent-update-trust-change", "agent-fleet-job", "conform-policy-trust-pin")
DEFAULT_CONFORM_POLICY_TRUST_FILE = Path("/etc/endpointops-privileged/conform-policy-trust.json")
CONFORM_TRUST_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
CONFORM_TRUST_PEM_RE = re.compile(r"^-----BEGIN CERTIFICATE-----\n([A-Za-z0-9+/=\n]+)\n-----END CERTIFICATE-----$")
CONFORM_TRUST_FINGERPRINT_RE = re.compile(r"^(?:[0-9A-F]{2}:){31}[0-9A-F]{2}$")
AWAITING_ROOT_APPROVAL_SUFFIX = ".awaiting-approval"
MAX_REQUEST_AGE_SECONDS = 3600
MAKER_CHECKER_MIN_ADMINS = 2
TRUST_LIST_KEYS = ("TrustedUpdateSigningKeyIds", "TrustedUpdateSigningCertificates", "TrustedUpdateSigningCertificateFiles", "TrustedAuthenticodeThumbprints")
# A queued request is capped far lower by the broker; this only bounds what a
# root process reads from a web-writable directory.
MAX_CONTENT_FILE_BYTES = 4 * 1024 * 1024
PEM_CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", re.S)


def approval_content_sha256(value: Any) -> str:
    """Canonical SHA-256 an approval binds to (sorted keys, no whitespace,
    ASCII-escaped). Byte-identical to approval_content_sha256() in both
    EndpointOpsServer.py and endpointops-privileged-helper.py."""
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def canonical_jobs_sha256(jobs: object) -> str:
    """Identical to queue_agent_fleet_job_request()'s own hash
    (EndpointOpsServer.py): canonical (sorted-keys, no whitespace) JSON of
    the Jobs list. Must match byte-for-byte or the binding never activates."""
    return approval_content_sha256(jobs)


def _coerce_str_list(value: Any, limit: int = 32) -> List[str]:
    """Copy of the broker's _coerce_str_list(): a bare string is one element."""
    if value is None:
        return []
    if isinstance(value, (str, bytes)):
        items = [value]
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        items = [value]
    out: List[str] = []
    for item in items:
        if isinstance(item, bytes):
            item = item.decode("utf-8", "replace")
        text = str(item)
        if text.strip():
            out.append(text)
    return out[:limit] if limit and limit > 0 else out


def agent_update_trust_bundle(requested: Dict[str, Any]) -> Dict[str, Any]:
    """Copy of the broker's agent_update_trust_bundle(): the exact bundle the
    broker writes, and therefore the exact value the approval is bound to."""
    return {
        "RequireSignedAgentUpdates": bool(requested.get("RequireSignedAgentUpdates", True)),
        "TrustedUpdateSigningKeyIds": _coerce_str_list(requested.get("TrustedUpdateSigningKeyIds")),
        "TrustedUpdateSigningCertificates": _coerce_str_list(requested.get("TrustedUpdateSigningCertificates")),
        "TrustedUpdateSigningCertificateFiles": _coerce_str_list(requested.get("TrustedUpdateSigningCertificateFiles")),
        "RequireInstalledArtifactSignature": bool(requested.get("RequireInstalledArtifactSignature", False)),
        "TrustedAuthenticodeThumbprints": _coerce_str_list(requested.get("TrustedAuthenticodeThumbprints")),
        "MaxManifestAgeDays": max(0, int(requested.get("MaxManifestAgeDays") or 0)),
    }


def validate_trust_bundle_shape(requested: Dict[str, Any]) -> None:
    """The broker's structural bounds, applied before anything is shown, so an
    approver is never asked to approve a bundle the broker would refuse."""
    for name in TRUST_LIST_KEYS:
        value = requested.get(name) or []
        if not isinstance(value, list) or len(value) > 32 or any(not isinstance(x, str) or len(x) > 16384 for x in value):
            raise ValueError(f"{name} must be a list of at most 32 strings, each at most 16384 characters.")
    max_age = requested.get("MaxManifestAgeDays", 0)
    if not isinstance(max_age, int) or isinstance(max_age, bool) or max_age < 0 or max_age > 36500:
        raise ValueError("MaxManifestAgeDays must be an integer between 0 and 36500.")


def conform_certificate_fingerprint(pem: str) -> str:
    """Copy of the broker's conform_certificate_fingerprint(): SHA-256 of the DER bytes, upper-case colon-separated hex."""
    text = str(pem or "").strip().replace("\r\n", "\n")
    match = CONFORM_TRUST_PEM_RE.match(text)
    if not match:
        raise ValueError("The signing certificate is not a single PEM certificate block.")
    try:
        der = base64.b64decode("".join(match.group(1).split()), validate=True)
    except Exception:
        raise ValueError("The signing certificate block is not valid base64.")
    return ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest())


def conform_trust_pin_content(requested: Dict[str, Any]) -> Dict[str, Any]:
    """Copy of the broker's conform_trust_pin_content(): the exact content the approval is bound to, with the fingerprint
    computed from the certificate rather than read from the request."""
    key_id = requested.get("KeyId")
    pem = requested.get("CertificatePem")
    if not isinstance(key_id, str) or not CONFORM_TRUST_KEY_ID_RE.match(key_id):
        raise ValueError("KeyId must be 1-128 characters of letters, digits and . _ : - only.")
    if not isinstance(pem, str) or not pem.strip() or len(pem) > 16384 or "PRIVATE KEY" in pem:
        raise ValueError("CertificatePem must be one public certificate of at most 16384 characters, never a private key.")
    confirmed = requested.get("ConfirmedFingerprint")
    if not isinstance(confirmed, str) or not CONFORM_TRUST_FINGERPRINT_RE.match(confirmed):
        raise ValueError("ConfirmedFingerprint must be a SHA-256 fingerprint as upper-case colon-separated hex.")
    if not isinstance(requested.get("ReplaceExisting", False), bool):
        raise ValueError("ReplaceExisting must be true or false.")
    replaces = requested.get("ReplacesFingerprints", [])
    if not isinstance(replaces, list) or len(replaces) > 32 or any(not isinstance(x, str) or len(x) > 256 for x in replaces):
        raise ValueError("ReplacesFingerprints must be a list of at most 32 strings.")
    clean = pem.strip().replace("\r\n", "\n") + "\n"
    return {
        "KeyId": key_id,
        "CertificatePem": clean,
        "Fingerprint": conform_certificate_fingerprint(clean),
        "ReplaceExisting": bool(requested.get("ReplaceExisting", False)),
        "ReplacesFingerprints": sorted(str(x) for x in (replaces or [])),
    }


def currently_trusted_conform_fingerprints(trust_file: Path) -> List[str]:
    """What the server trusts right now, shown next to the key being approved so a replacement is visible as one."""
    if not os.path.lexists(trust_file):
        return []
    try:
        existing, _ = read_json_no_follow(trust_file)
    except Exception as exc:
        return [f"could not be read ({exc})"]
    if not isinstance(existing, dict):
        return ["not a JSON object"]
    out: List[str] = []
    for entry in _coerce_str_list(existing.get("TrustedPolicySigningCertificates")):
        try:
            out.append(conform_certificate_fingerprint(entry))
        except ValueError:
            out.append("unreadable certificate")
    out += [f"certificate file {entry}" for entry in _coerce_str_list(existing.get("TrustedPolicySigningCertificateFiles"))]
    return sorted(set(out))


def describe_conform_trust_pin(content: Dict[str, Any], current: List[str]) -> List[str]:
    lines = [
        "  This lets the server's Conform feature accept policies signed by the key below. Compare the fingerprint with the one",
        "  shown in the Conform Signer on the administrator's own computer. If they differ, do not approve.",
        f"  Key id:      {content['KeyId']}",
        f"  Fingerprint: SHA-256 {content['Fingerprint']}",
    ]
    if content["ReplaceExisting"]:
        lines.append("  REPLACES the key(s) trusted now. Policies signed with them stop being accepted:")
        lines += [f"    - {fp}" for fp in current] or ["    - (nothing is trusted now)"]
        if content["ReplacesFingerprints"] != current:
            lines.append("  WARNING: the keys trusted now are not the keys this request says it replaces. The broker will refuse it.")
    elif current and current != [content["Fingerprint"]]:
        lines.append("  WARNING: a different key is trusted now and this request does not ask to replace it. The broker will refuse it:")
        lines += [f"    - {fp}" for fp in current]
    elif current:
        lines.append("  This key is already the one trusted; approving it changes nothing.")
    else:
        lines.append("  No key is trusted now.")
    return lines


def validate_jobs_shape(jobs: Any) -> List[Dict[str, Any]]:
    if not isinstance(jobs, list) or not jobs or len(jobs) > 500:
        raise ValueError("The Jobs list must be a non-empty list of at most 500 entries.")
    for job in jobs:
        if not isinstance(job, dict) or not str(job.get("Id") or "").strip() or not str(job.get("Type") or "").strip() or not str(job.get("Action") or "").strip():
            raise ValueError("A Jobs entry is missing Id/Type/Action.")
    return jobs


def read_json_no_follow(path: Path) -> Tuple[Any, os.stat_result]:
    """Reads a JSON file that may sit in a directory the web account can
    write: refuses symlinks and non-regular files and bounds the size, so a
    root process is never pointed at a file it did not mean to read."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{path} is not a regular file.")
        if st.st_size > MAX_CONTENT_FILE_BYTES:
            raise ValueError(f"{path} is larger than {MAX_CONTENT_FILE_BYTES} bytes.")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            raw = fh.read(MAX_CONTENT_FILE_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)
    return json.loads(raw.decode("utf-8")), st


def resolve_request_file(raw: str) -> Path:
    """Accepts the RequestFile the console reported, or its parked name."""
    path = Path(raw)
    if path.name.endswith(AWAITING_ROOT_APPROVAL_SUFFIX):
        return path
    parked = path.with_name(path.name + AWAITING_ROOT_APPROVAL_SUFFIX)
    if not os.path.lexists(path) and os.path.lexists(parked):
        return parked
    return path


def certificate_fingerprints(pem: str) -> List[str]:
    blocks = PEM_CERT_RE.findall(pem)
    if not blocks:
        return ["no PEM certificate block found"]
    out = []
    for block in blocks:
        try:
            der = base64.b64decode("".join(block.split()), validate=True)
        except Exception:
            out.append("certificate block is not valid base64")
            continue
        out.append("SHA-256 " + ":".join(f"{b:02X}" for b in hashlib.sha256(der).digest()))
    return out


def describe_trust_bundle(bundle: Dict[str, Any]) -> List[str]:
    lines = [
        f"  RequireSignedAgentUpdates:         {bundle['RequireSignedAgentUpdates']}",
        f"  RequireInstalledArtifactSignature: {bundle['RequireInstalledArtifactSignature']}",
        f"  MaxManifestAgeDays:                {bundle['MaxManifestAgeDays']}",
        f"  TrustedUpdateSigningKeyIds ({len(bundle['TrustedUpdateSigningKeyIds'])}):",
    ]
    lines += [f"    - {key_id}" for key_id in bundle["TrustedUpdateSigningKeyIds"]]
    lines.append(f"  TrustedUpdateSigningCertificates ({len(bundle['TrustedUpdateSigningCertificates'])}), compare each fingerprint with the release certificate you expect:")
    for index, pem in enumerate(bundle["TrustedUpdateSigningCertificates"], 1):
        for fingerprint in certificate_fingerprints(pem):
            lines.append(f"    [{index}] {fingerprint}")
    lines.append(f"  TrustedUpdateSigningCertificateFiles ({len(bundle['TrustedUpdateSigningCertificateFiles'])}):")
    lines += [f"    - {path}" for path in bundle["TrustedUpdateSigningCertificateFiles"]]
    lines.append(f"  TrustedAuthenticodeThumbprints ({len(bundle['TrustedAuthenticodeThumbprints'])}):")
    lines += [f"    - {thumb}" for thumb in bundle["TrustedAuthenticodeThumbprints"]]
    return lines


def describe_jobs(jobs: List[Dict[str, Any]]) -> List[str]:
    lines = [f"  {len(jobs)} job(s):"]
    for index, job in enumerate(jobs, 1):
        target = job.get("AgentId") or (f"group {job['Group']}" if job.get("Group") else "") or (f"tag {job['Tag']}" if job.get("Tag") else "") or "(no target)"
        if job.get("Group") == "*":
            target = "EVERY endpoint"
        lines.append(f"    [{index}] {job.get('Type')}/{job.get('Action')} -> {target}")
        lines.append(f"        {json.dumps(job, sort_keys=True)}")
    return lines


def self_approval_refusal(requested_by: str, admin_count: Any, approved_by: str, sudo_user: str) -> str:
    """Mirror of the broker's distinct-approver rule, so the approver learns
    before writing anything that the broker will refuse it."""
    requester = str(requested_by or "").strip().casefold()
    if not requester:
        return ""
    count = admin_count if isinstance(admin_count, int) and not isinstance(admin_count, bool) and admin_count >= 0 else MAKER_CHECKER_MIN_ADMINS
    if count < MAKER_CHECKER_MIN_ADMINS:
        return ""
    approvers = {str(approved_by or "").strip().casefold(), str(sudo_user or "").strip().casefold()} - {""}
    if requester in approvers:
        return f"The request was made by {requested_by!r} and this install has {count if isinstance(admin_count, int) else 'an unknown number of'} admins; a different person must approve it."
    return ""


def main() -> int:
    ap = argparse.ArgumentParser(description="Create a root-approval file for a privileged broker request.")
    ap.add_argument("--approval-id", default="", help="The exact ApprovalId the requester already has. Taken from the request when --request-file is used. Must match ^[A-Za-z0-9_.:-]{1,128}$.")
    ap.add_argument("--operation", default="", help="If set, the approval only matches a request with this exact Operation. Inferred from --request-file/--jobs-file/--trust-bundle-file.")
    ap.add_argument("--request-file", default="", help="The queued request to approve (the console's RequestFile, or its .awaiting-approval name). Its content is displayed and hashed here; its own Sha256 field is ignored.")
    ap.add_argument("--jobs-file", default="", help="A JSON Jobs array (or an object with a Jobs array) to approve for agent-fleet-job. Displayed and hashed the same way the broker does.")
    ap.add_argument("--trust-bundle-file", default="", help="A JSON object with the agent update trust fields to approve for agent-update-trust-change. Displayed and hashed the same way the broker does.")
    ap.add_argument("--conform-trust-file", default=str(DEFAULT_CONFORM_POLICY_TRUST_FILE), help="The Conform policy trust file, read only to show what is trusted now beside a conform-policy-trust-pin request.")
    ap.add_argument("--sha256", default="", help="Bind to this Sha256 directly. Refused for agent-update-trust-change and agent-fleet-job, whose content must be displayed before it is approved.")
    ap.add_argument("--approved-by", default="", help="Your console username. Defaults to the account running this script (the sudo user, else the logged-in user). Required for agent-update-trust-change and agent-fleet-job; on an install with 2 or more admins it must differ from the requester.")
    ap.add_argument("--yes", action="store_true", help="Skip the typed APPROVE confirmation (for automation that has already shown the content to a person).")
    ap.add_argument("--expires-in-hours", type=float, default=0.0, help="If set (>0), the approval expires this many hours from now. 0 (default) means no expiry.")
    ap.add_argument("--approval-dir", default=str(DEFAULT_ROOT_APPROVAL_DIR), help=f"Default: {DEFAULT_ROOT_APPROVAL_DIR} (must match the broker's own --approval-dir).")
    ap.add_argument("--force", action="store_true", help="Overwrite an existing approval file for this ApprovalId (e.g. to re-approve after a rejected or expired attempt).")
    args = ap.parse_args()

    if os.name == "posix" and hasattr(os, "geteuid") and os.geteuid() != 0:
        print("Create-RootApproval.py must be run as root -- the approval file it writes must be root-owned, mode 0600, unreadable by any other account including the webapp's own service account.", file=sys.stderr)
        return 1

    sources = [name for name, value in (("--sha256", args.sha256), ("--jobs-file", args.jobs_file), ("--trust-bundle-file", args.trust_bundle_file), ("--request-file", args.request_file)) if value]
    if len(sources) > 1:
        print(f"{' and '.join(sources)} are mutually exclusive -- pass one of them, not several.", file=sys.stderr)
        return 1

    operation = args.operation.strip()
    approval_id = args.approval_id.strip()
    content_kind = ""
    content: Any = None
    request_path: Optional[Path] = None
    requested_by = ""
    requested_at = ""
    admin_count: Any = None
    try:
        if args.request_file:
            request_path = resolve_request_file(args.request_file)
            request, st = read_json_no_follow(request_path)
            if not isinstance(request, dict):
                raise ValueError("the request file is not a JSON object.")
            age = time.time() - st.st_mtime
            if age > MAX_REQUEST_AGE_SECONDS:
                raise ValueError(f"the request was queued {int(age // 60)} minutes ago and the broker refuses requests older than {MAX_REQUEST_AGE_SECONDS // 60} minutes. Ask the requester to queue it again, then approve the new request.")
            request_operation = str(request.get("Operation") or "")
            if request_operation not in CONTENT_BOUND_OPERATIONS:
                raise ValueError(f"--request-file approves only {', '.join(CONTENT_BOUND_OPERATIONS)}; this request is {request_operation or 'missing an Operation'}.")
            if operation and operation != request_operation:
                raise ValueError(f"--operation {operation} does not match the request's Operation {request_operation}.")
            operation = request_operation
            request_approval_id = str(request.get("ApprovalId") or "").strip()
            if approval_id and request_approval_id and approval_id != request_approval_id:
                raise ValueError(f"--approval-id {approval_id} does not match the request's ApprovalId {request_approval_id}.")
            approval_id = approval_id or request_approval_id
            requested_by = str(request.get("RequestedBy") or "")
            requested_at = str(request.get("RequestedAt") or "")
            admin_count = request.get("AdminCount")
            if operation == "agent-fleet-job":
                content_kind, content = "jobs", validate_jobs_shape(request.get("Jobs"))
            elif operation == "conform-policy-trust-pin":
                content_kind, content = "conform", conform_trust_pin_content(request)
            else:
                validate_trust_bundle_shape(request)
                content_kind, content = "trust", agent_update_trust_bundle(request)
        elif args.jobs_file:
            loaded, _ = read_json_no_follow(Path(args.jobs_file))
            if isinstance(loaded, dict) and "Jobs" in loaded:
                loaded = loaded["Jobs"]
            if operation and operation != "agent-fleet-job":
                raise ValueError("--jobs-file is only for --operation agent-fleet-job.")
            operation = "agent-fleet-job"
            content_kind, content = "jobs", validate_jobs_shape(loaded)
        elif args.trust_bundle_file:
            loaded, _ = read_json_no_follow(Path(args.trust_bundle_file))
            if not isinstance(loaded, dict):
                raise ValueError("--trust-bundle-file must contain a JSON object.")
            if operation and operation != "agent-update-trust-change":
                raise ValueError("--trust-bundle-file is only for --operation agent-update-trust-change.")
            operation = "agent-update-trust-change"
            validate_trust_bundle_shape(loaded)
            content_kind, content = "trust", agent_update_trust_bundle(loaded)
    except Exception as exc:
        source = args.request_file or args.jobs_file or args.trust_bundle_file
        print(f"Could not use {source!r}: {exc}", file=sys.stderr)
        return 1

    if not approval_id or not APPROVAL_ID_RE.match(approval_id):
        print(f"ApprovalId {approval_id!r} is missing or does not match the required pattern {APPROVAL_ID_RE.pattern} -- pass --approval-id with the exact value the requester has, or use --request-file.", file=sys.stderr)
        return 1

    content_bound = operation in CONTENT_BOUND_OPERATIONS
    if content_bound and content is None:
        print(f"{operation} approvals must be bound to content you have seen. Use --request-file (or --jobs-file / --trust-bundle-file); a bare --sha256 or no content is refused, and the broker would refuse such an approval anyway.", file=sys.stderr)
        return 1

    sudo_user = os.environ.get("SUDO_USER", "").strip()
    approved_by = args.approved_by.strip() or sudo_user or os.environ.get("USER", "").strip() or os.environ.get("LOGNAME", "").strip()
    if content_bound and (not approved_by or approved_by.casefold() == "unknown" or len(approved_by) > 128 or any(ord(ch) < 32 for ch in approved_by)):
        print(f"{operation} approvals must name the approver: pass --approved-by with your console username.", file=sys.stderr)
        return 1
    refusal = self_approval_refusal(requested_by, admin_count, approved_by, sudo_user) if content_bound else ""
    if refusal:
        print(refusal, file=sys.stderr)
        return 1

    if (Path(args.approval_dir) / f"{approval_id}.json").exists() and not args.force:
        print(f"An approval for ApprovalId {approval_id} already exists in {args.approval_dir} -- pass --force to overwrite (e.g. to re-approve after a rejected or expired attempt).", file=sys.stderr)
        return 1

    sha256 = args.sha256.strip().lower()
    if content is not None:
        sha256 = approval_content_sha256(content)
        print(f"You are approving {operation} under ApprovalId {approval_id}:")
        if requested_by:
            print(f"  Requested by: {requested_by}" + (f" at {requested_at}" if requested_at else "") + (f" (install reports {admin_count} admin(s))" if admin_count is not None else ""))
        if content_kind == "conform":
            described = describe_conform_trust_pin(content, currently_trusted_conform_fingerprints(Path(args.conform_trust_file)))
        else:
            described = describe_trust_bundle(content) if content_kind == "trust" else describe_jobs(content)
        for line in described:
            print(line)
        print(f"  Content Sha256: {sha256}")
        if not args.yes:
            if not sys.stdin.isatty():
                print("Refusing to write an approval nobody confirmed: run this interactively and type APPROVE, or pass --yes after the content above has been reviewed.", file=sys.stderr)
                return 1
            if input("Type APPROVE to write this approval: ").strip() != "APPROVE":
                print("Not approved; nothing was written.", file=sys.stderr)
                return 1

    approval_dir = Path(args.approval_dir)
    approval_dir.mkdir(parents=True, exist_ok=True)
    try:
        approval_dir.chmod(0o700)
    except PermissionError:
        pass

    approval_path = approval_dir / f"{approval_id}.json"
    if approval_path.exists() and not args.force:
        print(f"{approval_path} already exists -- pass --force to overwrite (e.g. to re-approve after a rejected or expired attempt).", file=sys.stderr)
        return 1

    approval: dict = {
        "Approved": True,
        "ApprovalId": approval_id,
        "CreatedAt": datetime.now(timezone.utc).isoformat(),
    }
    if operation:
        approval["Operation"] = operation
    if sha256:
        approval["Sha256"] = sha256
    if approved_by:
        approval["ApprovedBy"] = approved_by
    if sudo_user:
        approval["ApprovedBySudoUser"] = sudo_user
    if args.expires_in_hours > 0:
        approval["ExpiresAt"] = (datetime.now(timezone.utc) + timedelta(hours=args.expires_in_hours)).isoformat()

    # Atomic write, mode 0600; written directly rather than imported, so the script stays standalone.
    tmp = approval_path.with_suffix(approval_path.suffix + ".tmp")
    tmp.write_text(json.dumps(approval, indent=2) + "\n", encoding="utf-8")
    try:
        os.chmod(tmp, 0o600)
    except PermissionError:
        pass
    os.replace(tmp, approval_path)
    try:
        os.chmod(approval_path, 0o600)
    except PermissionError:
        pass

    print(f"Wrote root approval: {approval_path}")
    print(json.dumps(approval, indent=2))
    if not approval.get("Operation") and not approval.get("Sha256"):
        print(
            "\nWARNING: neither --operation nor --sha256/--jobs-file was set. This approval will "
            "authorize ANY request that supplies ApprovalId="
            f"{approval_id!r}, regardless of what operation it performs or what content it carries. "
            "Set at least --operation, and --sha256/--jobs-file whenever the request has content "
            "(like a fleet job list) that can be bound to.",
            file=sys.stderr,
        )
    if request_path is not None:
        # The broker may have parked the request while it was being reviewed.
        request_path = resolve_request_file(str(request_path))
    if request_path is not None and request_path.name.endswith(AWAITING_ROOT_APPROVAL_SUFFIX):
        # Moving the parked request back under its *.json name is what makes
        # endpointops-dependency-update.path start the broker again. The
        # broker re-verifies the signature, policy and this approval from
        # scratch; nothing here vouches for the request.
        rearmed = request_path.with_name(request_path.name[: -len(AWAITING_ROOT_APPROVAL_SUFFIX)])
        try:
            st = os.lstat(request_path)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError("the parked request is no longer a regular file")
            if os.path.lexists(rearmed):
                raise ValueError(f"{rearmed} already exists")
            os.replace(request_path, rearmed)
            print(f"Handed the request back to the broker: {rearmed}")
        except Exception as exc:
            print(f"The approval is written, but the parked request could not be handed back to the broker ({exc}). Move {request_path} to {rearmed} so the broker processes it; it expires 1 hour after it was queued.", file=sys.stderr)
            return 1
    elif request_path is not None:
        print("The broker will use this approval when it next processes the request.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
