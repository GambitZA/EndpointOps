"""Loader for the dated end-of-life data file that ships with a release.

The file (``eol-data.json``) extends the built-in table in ``endpointops_eol_data``
with more products. It is only used when its detached manifest and RSA signature
verify; otherwise the built-in table answers alone and ``load`` says why, so the
operator can see the fallback instead of guessing. Nothing here fetches anything:
the file arrives inside the release, like every other shipped artifact.

Verification is the scheme the agent-update manifests already use
(the release signing process writes it, ``build_signed_artifact_trust`` in the server and
the agents read it):

  * ``<file>.manifest.json`` carries ArtifactType, FileName, Sha256, Version,
    SignatureAlgorithm, Canonicalization and KeyId;
  * ``<file>.manifest.sig`` is the base64 RSA-PKCS1v15-SHA256 signature over the
    canonical JSON of that manifest (sorted keys, no whitespace);
  * the KeyId must be one the operator has trusted, and the signature must verify
    under one of the trusted update-signing certificates.

This module reads keys the operator already trusts and never creates, stores or
signs anything.
"""
from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

ARTIFACT_TYPE = "eol-data"
SIGNATURE_ALGORITHM = "rsa-pkcs1v15-sha256"
CANONICALIZATION = "json-sort-keys-no-whitespace-v1"
SCHEMA_VERSION = 1
MAX_FILE_BYTES = 512 * 1024
MAX_PRODUCTS = 500
MAX_PATTERN_LEN = 200
_PRECISIONS = ("day", "month")


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _state(source: str, reason: str = "", action: str = "", **extra: Any) -> Dict[str, Any]:
    out: Dict[str, Any] = {"Source": source, "Active": source == "signed-file", "Reason": reason, "Action": action,
                           "AsOf": "", "ProductCount": 0, "Products": [], "KeyId": "", "Rejected": False}
    out.update(extra)
    return out


def _fallback(reason: str, action: str, rejected: bool = True) -> Dict[str, Any]:
    return _state("built-in", reason, action, Rejected=rejected)


def _public_keys(certificates: Iterable[str]) -> List[Any]:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    keys: List[Any] = []
    for pem in certificates:
        raw = str(pem or "").strip().encode("utf-8")
        if not raw:
            continue
        try:
            keys.append(x509.load_pem_x509_certificate(raw).public_key())
            continue
        except Exception:
            pass
        try:
            keys.append(serialization.load_pem_public_key(raw))
        except Exception:
            continue
    return keys


def verify_signature(manifest: Dict[str, Any], signature: bytes, public_keys: Iterable[Any]) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    payload = canonical_json_bytes(manifest)
    for key in public_keys:
        try:
            key.verify(signature, payload, padding.PKCS1v15(), hashes.SHA256())
            return True
        except (InvalidSignature, ValueError, TypeError, AttributeError):
            continue
    return False


def parse_products(data: Any) -> Dict[str, Any]:
    """Validate the data document. Returns {AsOf, Products} with each product's
    pattern compiled, or raises ValueError naming the first problem."""
    if not isinstance(data, dict):
        raise ValueError("the data file is not a JSON object")
    if data.get("SchemaVersion") != SCHEMA_VERSION:
        raise ValueError(f"the data file's SchemaVersion is not {SCHEMA_VERSION}")
    as_of = str(data.get("AsOf") or "")
    try:
        _dt.date.fromisoformat(as_of)
    except ValueError:
        raise ValueError("the data file has no valid AsOf date")
    rows = data.get("Products")
    if not isinstance(rows, list) or not rows:
        raise ValueError("the data file lists no products")
    if len(rows) > MAX_PRODUCTS:
        raise ValueError(f"the data file lists more than {MAX_PRODUCTS} products")
    products: List[Dict[str, Any]] = []
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            raise ValueError(f"product {index + 1} is not an object")
        name = str(row.get("Name") or "").strip()
        source = str(row.get("Source") or "").strip()
        precision = str(row.get("Precision") or "day")
        pattern = str(row.get("Pattern") or "")
        if not name or not source:
            raise ValueError(f"product {index + 1} needs a Name and a Source")
        if precision not in _PRECISIONS:
            raise ValueError(f"product {name} has an unknown Precision")
        if not pattern or len(pattern) > MAX_PATTERN_LEN:
            raise ValueError(f"product {name} has no usable Pattern")
        try:
            end = _dt.date.fromisoformat(str(row.get("EndOfLife") or ""))
            compiled = re.compile(pattern, re.I)
        except (ValueError, re.error):
            raise ValueError(f"product {name} has an invalid EndOfLife date or Pattern")
        products.append({"Name": name, "Pattern": compiled, "EndOfLife": end.isoformat(), "Precision": precision, "Source": source})
    return {"AsOf": as_of, "Products": products}


def load(data_path: Path, manifest_path: Path, signature_path: Path, trusted_key_ids: Iterable[str],
         trusted_certificates: Iterable[str]) -> Dict[str, Any]:
    """The state of the signed data: ``Source`` is ``signed-file`` (Products holds
    the verified entries) or ``built-in`` (Reason and Action say why). Never raises."""
    try:
        return _load(Path(data_path), Path(manifest_path), Path(signature_path), list(trusted_key_ids), list(trusted_certificates))
    except Exception as exc:
        return _fallback(f"The end-of-life data file could not be checked ({exc.__class__.__name__}).",
                         "Check the server log, or reinstall the release to restore the shipped file.")


def _load(data_path: Path, manifest_path: Path, signature_path: Path, key_ids: List[str], certs: List[str]) -> Dict[str, Any]:
    if not data_path.is_file():
        return _fallback("This release ships no end-of-life data file, so only the built-in table is used.", "", rejected=False)
    raw = data_path.read_bytes()
    if len(raw) > MAX_FILE_BYTES:
        return _fallback("The end-of-life data file is larger than any release ships, so it was not read.", "Reinstall the release to restore the shipped file.")
    if not manifest_path.is_file() or not signature_path.is_file():
        return _fallback("The end-of-life data file is not signed yet (its manifest or signature is missing), so only the built-in table is used.",
                         "The release owner signs it in the release signing pass; until then nothing needs doing.")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        signature = base64.b64decode("".join(signature_path.read_text(encoding="ascii").split()), validate=True)
    except Exception:
        return _fallback("The end-of-life data file's manifest or signature cannot be read, so only the built-in table is used.", "Reinstall the release to restore the signed files.")
    if not isinstance(manifest, dict):
        return _fallback("The end-of-life data file's manifest is not valid, so only the built-in table is used.", "Reinstall the release to restore the signed files.")
    checks = {"ArtifactType": ARTIFACT_TYPE, "FileName": data_path.name, "Sha256": hashlib.sha256(raw).hexdigest(),
              "SignatureAlgorithm": SIGNATURE_ALGORITHM, "Canonicalization": CANONICALIZATION}
    for key, expected in checks.items():
        if str(manifest.get(key) or "") != expected:
            what = "has been changed since it was signed" if key == "Sha256" else f"does not match on {key}"
            return _fallback(f"The end-of-life data file {what}, so it was refused and only the built-in table is used.",
                             "Reinstall the release to restore the shipped file. If it keeps happening, treat it as tampering.")
    key_id = str(manifest.get("KeyId") or "").strip()
    if not key_ids:
        return _fallback("No update-signing key is trusted on this server yet, so the signed end-of-life data cannot be checked and only the built-in table is used.",
                         "Pin the release signing key in the agent update trust file (TrustedUpdateSigningKeyIds and TrustedUpdateSigningCertificates).")
    if key_id not in key_ids:
        return _fallback(f"The end-of-life data file is signed by a key ({key_id or 'none named'}) this server does not trust, so it was refused.",
                         "Pin that key in the agent update trust file if it is yours, otherwise reinstall the release.")
    keys = _public_keys(certs)
    if not keys:
        return _fallback("The trusted signing certificates on this server could not be read, so the signed end-of-life data cannot be checked.",
                         "Check TrustedUpdateSigningCertificates in the agent update trust file.")
    if not verify_signature(manifest, signature, keys):
        return _fallback("The end-of-life data file's signature does not verify, so it was refused and only the built-in table is used.",
                         "Reinstall the release to restore the shipped file. If it keeps happening, treat it as tampering.")
    try:
        parsed = parse_products(json.loads(raw.decode("utf-8")))
    except (ValueError, UnicodeDecodeError) as exc:
        return _fallback(f"The signed end-of-life data file is not usable ({exc}), so only the built-in table is used.", "Report this to the release owner; the file was signed with an error.")
    if str(manifest.get("Version") or "") != parsed["AsOf"]:
        return _fallback("The signed manifest's version does not match the data file's AsOf date, so it was refused.", "Reinstall the release to restore the shipped file.")
    return _state("signed-file", "", "", AsOf=parsed["AsOf"], ProductCount=len(parsed["Products"]), Products=parsed["Products"], KeyId=key_id)


def public_state(state: Dict[str, Any]) -> Dict[str, Any]:
    """The state without compiled patterns, safe to return from the API."""
    return {k: v for k, v in state.items() if k != "Products"}
