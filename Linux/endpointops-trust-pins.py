#!/usr/bin/env python3
"""Provision the trust pins the Linux Enterprise agent verifies its own files against.

The pins live in the agent's LOCAL config (IntegrityCheck in
/etc/endpointops/linux-endpointops.json), never in anything a share can supply.
The installer pins the signing key only when it creates that config for the
first time and never edits an existing one, so an endpoint installed earlier has
no way to receive or rotate a pin. This tool is that way. It is run by the
operator, as root, on the endpoint; nothing schedules it and nothing reads a pin
from the update share.

Only PUBLIC certificates are handled: a file holding private key material is
refused, never read further. The bundle format is the one
Install-EndpointOpsTrustPins.ps1 writes, so one bundle serves both platforms.

  bundle   --certificate FILE --key-id ID --out FILE   (no root needed)
  apply    --bundle FILE [--expected-thumbprint HEX] [--replace]
  revoke   [--key-id ID] [--thumbprint HEX]
  verify   [--bundle FILE] [--expected-thumbprint HEX]

apply is idempotent and adds beside existing pins (that is how a key is rotated:
apply the new bundle, publish releases signed by the new key, then revoke the
old one). A bundle is trusted only if you confirm the certificate's thumbprint
with --expected-thumbprint (read it from the certificate yourself, not from the
bundle) or if it sits where only root can write. verify exits 1 on any error.
"""

import argparse
import base64
import binascii
import datetime
import hashlib
import json
import os
import re
import stat
import sys
import tempfile

DEFAULT_CONFIG = "/etc/endpointops/linux-endpointops.json"
BUNDLE_TYPE = "endpointops-trust-pins"
BUNDLE_VERSION = 1
KEY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
MAX_CERT_BYTES = 64 * 1024
MAX_BUNDLE_BYTES = 256 * 1024
RSA_OID = bytes.fromhex("2a864886f70d010101")
CN_OID = bytes.fromhex("550403")
ID_KEY = "TrustedUpdateSigningKeyIds"
CERT_KEY = "TrustedUpdateSigningCertificates"
FILE_KEY = "TrustedUpdateSigningCertificateFiles"


class PinError(Exception):
    pass


# ------------------------------------------------------------ certificate DER

def _tlv(buf, pos):
    if pos + 2 > len(buf):
        raise PinError("certificate is truncated")
    tag = buf[pos]
    first = buf[pos + 1]
    if first < 0x80:
        length, header = first, 2
    else:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + 2 + count > len(buf):
            raise PinError("certificate has an invalid length field")
        length, header = int.from_bytes(buf[pos + 2:pos + 2 + count], "big"), 2 + count
    start = pos + header
    end = start + length
    if end > len(buf):
        raise PinError("certificate is truncated")
    return tag, start, end


def _children(buf, start, end):
    pos = start
    while pos < end:
        tag, cstart, cend = _tlv(buf, pos)
        yield tag, cstart, cend
        pos = cend


def _parse_time(buf, tag, start, end):
    text = buf[start:end].decode("ascii", "replace")
    if tag == 0x17 and re.fullmatch(r"\d{12}Z", text):
        year = int(text[:2])
        year += 2000 if year < 50 else 1900
        text = f"{year}{text[2:]}"
    elif not (tag == 0x18 and re.fullmatch(r"\d{14}Z", text)):
        raise PinError("certificate has an unreadable validity period")
    return datetime.datetime.strptime(text, "%Y%m%d%H%M%SZ").replace(tzinfo=datetime.timezone.utc)


def parse_certificate_der(der, label):
    """Return facts about a single X.509 certificate, or raise PinError."""
    try:
        tag, start, end = _tlv(der, 0)
        if tag != 0x30 or end != len(der):
            raise PinError("not a single DER certificate")
        parts = list(_children(der, start, end))
        if len(parts) != 3 or parts[0][0] != 0x30:
            raise PinError("not an X.509 certificate")
        fields = list(_children(der, parts[0][1], parts[0][2]))
        if fields and fields[0][0] == 0xA0:
            fields = fields[1:]
        # serial, signature algorithm, issuer, validity, subject, public key
        if len(fields) < 6:
            raise PinError("certificate body is incomplete")
        validity = list(_children(der, fields[3][1], fields[3][2]))
        if len(validity) != 2:
            raise PinError("certificate has an unreadable validity period")
        not_before = _parse_time(der, *validity[0])
        not_after = _parse_time(der, *validity[1])
        subject = der[fields[4][1]:fields[4][2]]
        cn = ""
        at = subject.find(CN_OID)
        if at >= 0 and at + 5 < len(subject):
            n = subject[at + 4]
            cn = subject[at + 5:at + 5 + n].decode("utf-8", "replace")
        spki = list(_children(der, fields[5][1], fields[5][2]))
        alg = list(_children(der, spki[0][1], spki[0][2]))
        is_rsa = der[alg[0][1]:alg[0][2]] == RSA_OID
        key_bits = 0
        if is_rsa and spki[1][0] == 0x03:
            inner = der[spki[1][1] + 1:spki[1][2]]
            itag, istart, iend = _tlv(inner, 0)
            mtag, mstart, mend = _tlv(inner, istart)
            if itag == 0x30 and mtag == 0x02:
                modulus = int.from_bytes(inner[mstart:mend], "big")
                key_bits = modulus.bit_length()
    except PinError as exc:
        raise PinError(f"{label} is not a usable certificate: {exc}") from None
    except (IndexError, ValueError) as exc:
        raise PinError(f"{label} could not be parsed as a certificate ({exc})") from None
    return {
        "sha1": hashlib.sha1(der).hexdigest().upper(),
        "sha256": hashlib.sha256(der).hexdigest().upper(),
        "subject": f"CN={cn}" if cn else "(no common name)",
        "not_before": not_before,
        "not_after": not_after,
        "is_rsa": is_rsa,
        "key_bits": key_bits,
        "pem": _to_pem(der),
    }


def _to_pem(der):
    body = base64.b64encode(der).decode("ascii")
    lines = [body[i:i + 64] for i in range(0, len(body), 64)]
    return "-----BEGIN CERTIFICATE-----\n" + "\n".join(lines) + "\n-----END CERTIFICATE-----\n"


def certificate_from_bytes(data, label):
    """A certificate FILE the operator named: exactly one PEM or DER certificate."""
    text = data.decode("latin-1")
    if "PRIVATE KEY" in text:
        raise PinError(f"{label} contains private key material; refusing to read it. Only a public certificate may be used here.")
    if "-----BEGIN CERTIFICATE-----" in text:
        found = re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", text, re.S)
        if len(found) != 1:
            raise PinError(f"{label} must hold exactly one certificate (found {len(found)})")
        try:
            der = base64.b64decode(re.sub(r"\s", "", found[0]), validate=True)
        except (binascii.Error, ValueError):
            raise PinError(f"{label} has a certificate body that is not valid base64") from None
    else:
        der = data
    return parse_certificate_der(der, label)


def certificate_from_pinned_text(text):
    """Read a pinned entry the way the agent does: headers stripped, base64 DER."""
    clean = text.replace("-----BEGIN CERTIFICATE-----", "").replace("-----END CERTIFICATE-----", "")
    try:
        der = base64.b64decode(re.sub(r"\s", "", clean), validate=True)
    except (binascii.Error, ValueError):
        raise PinError("not base64") from None
    return parse_certificate_der(der, "pinned certificate")


def read_certificate_file(path):
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        raise PinError(f"certificate file cannot be read: {exc}") from None
    if size == 0:
        raise PinError(f"certificate file is empty: {path}")
    if size > MAX_CERT_BYTES:
        raise PinError(f"certificate file is larger than {MAX_CERT_BYTES} bytes: {path}")
    with open(path, "rb") as handle:
        return certificate_from_bytes(handle.read(), path)


def certificate_problems(info, allow_expired=False, now=None):
    now = now or datetime.datetime.now(datetime.timezone.utc)
    problems = []
    if not info["is_rsa"]:
        problems.append("is not an RSA certificate, and the agent verifies RSA signatures only")
    elif info["key_bits"] < 2048:
        problems.append(f"has a {info['key_bits']}-bit RSA key; 2048 bits is the minimum")
    if info["not_before"] > now:
        problems.append(f"is not valid until {info['not_before']:%Y-%m-%d}")
    if info["not_after"] < now and not allow_expired:
        problems.append(f"expired on {info['not_after']:%Y-%m-%d}")
    return problems


def normalize_thumbprint(value):
    text = re.sub(r"[\s:\u200e\u200f\u202a-\u202e]", "", str(value))
    if not re.fullmatch(r"[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64}", text):
        raise PinError(f"'{value}' is not a SHA-1 (40 hex) or SHA-256 (64 hex) thumbprint")
    return text.upper()


# -------------------------------------------------------------------- bundles

def make_bundle(cert_path, key_id, allow_expired=False):
    key_id = key_id.strip()
    if not KEY_ID_RE.match(key_id):
        raise PinError(f"key id '{key_id}' is not valid (letters, digits, '.', '_' and '-', starting with a letter or digit)")
    info = read_certificate_file(cert_path)
    problems = certificate_problems(info, allow_expired)
    if problems:
        raise PinError("the signing certificate " + "; ".join(problems))
    return {
        "BundleType": BUNDLE_TYPE,
        "BundleVersion": BUNDLE_VERSION,
        "KeyId": key_id,
        "CertificatePem": info["pem"],
        "CertificateSha1": info["sha1"],
        "CertificateSha256": info["sha256"],
        "CertificateSubject": info["subject"],
        "CertificateNotAfter": info["not_after"].strftime("%Y-%m-%dT%H:%M:%SZ"),
        "AuthenticodeThumbprints": [],
    }


def read_bundle(path):
    """Strict reader. The declared thumbprints are only a corruption check; what
    makes a bundle trusted is assert_bundle_trusted."""
    try:
        size = os.path.getsize(path)
        if size > MAX_BUNDLE_BYTES:
            raise PinError(f"bundle is larger than {MAX_BUNDLE_BYTES} bytes: {path}")
        with open(path, "r", encoding="utf-8-sig") as handle:
            raw = json.load(handle)
    except OSError as exc:
        raise PinError(f"bundle cannot be read: {exc}") from None
    except ValueError as exc:
        raise PinError(f"bundle is not valid JSON: {exc}") from None
    if not isinstance(raw, dict) or raw.get("BundleType") != BUNDLE_TYPE:
        raise PinError("not an EndpointOps trust-pin bundle (BundleType)")
    if str(raw.get("BundleVersion")) != str(BUNDLE_VERSION):
        raise PinError(f"unsupported bundle version '{raw.get('BundleVersion')}'")
    key_id = str(raw.get("KeyId") or "").strip()
    if not KEY_ID_RE.match(key_id):
        raise PinError(f"bundle key id '{key_id}' is not valid")
    pem = raw.get("CertificatePem")
    if not isinstance(pem, str) or not pem.strip():
        raise PinError("bundle carries no certificate")
    info = certificate_from_bytes(pem.encode("ascii", "replace"), "the bundle certificate")
    for field, actual in (("CertificateSha1", info["sha1"]), ("CertificateSha256", info["sha256"])):
        declared = re.sub(r"[\s:]", "", str(raw.get(field) or "")).upper()
        if declared != actual:
            raise PinError(f"bundle is damaged: the certificate does not match its declared {field}")
    return {"key_id": key_id, "cert": info}


def only_root_can_write(path):
    """Findings for a path that someone other than root could change."""
    findings = []
    try:
        st = os.lstat(path)
    except OSError as exc:
        return [f"'{path}' cannot be examined: {exc}"]
    if stat.S_ISLNK(st.st_mode):
        return [f"'{path}' is a link, which is not followed"]
    if st.st_uid != 0:
        findings.append(f"'{path}' is owned by uid {st.st_uid}, not root")
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        findings.append(f"'{path}' is writable by group or others (mode {stat.S_IMODE(st.st_mode):04o})")
    return findings


def assert_bundle_trusted(path, bundle, expected):
    if expected:
        want = normalize_thumbprint(expected)
        if want not in (bundle["cert"]["sha1"], bundle["cert"]["sha256"]):
            raise PinError(f"the bundle's certificate (SHA-1 {bundle['cert']['sha1']}) is not the one you named; refusing to pin it")
        return "thumbprint confirmed by the operator"
    full = os.path.realpath(path)
    findings = only_root_can_write(full) + only_root_can_write(os.path.dirname(full))
    if findings:
        raise PinError("the bundle is not where only root can change it, and no --expected-thumbprint was given:\n  "
                       + "\n  ".join(findings)
                       + "\nRead the certificate's thumbprint yourself and pass it as --expected-thumbprint, or move the bundle somewhere root-only.")
    return "bundle location is root-only"


# --------------------------------------------------------------------- config

def load_config(path, force=False):
    if not os.path.exists(path):
        raise PinError(f"{path} does not exist; install the agent first (the installer creates it)")
    try:
        with open(path, "r", encoding="utf-8-sig") as handle:
            config = json.load(handle)
        if not isinstance(config, dict):
            raise ValueError("the file is not a JSON object")
        return config
    except (OSError, ValueError) as exc:
        raise PinError(f"the config at '{path}' is unreadable ({exc}); repair it by hand, this tool will not rewrite a file it cannot read") from None


def integrity_block(config, create=True):
    block = config.get("IntegrityCheck")
    if block is None:
        if not create:
            return {}
        block = {}
        config["IntegrityCheck"] = block
    if not isinstance(block, dict):
        raise PinError("IntegrityCheck in the config is not an object; fix it before pins can be managed")
    for name in (ID_KEY, CERT_KEY, FILE_KEY):
        value = block.get(name)
        if value is None:
            block[name] = [] if create else []
        elif isinstance(value, str):
            block[name] = [value]
        elif isinstance(value, list):
            block[name] = [str(x) for x in value if x is not None]
        else:
            raise PinError(f"IntegrityCheck.{name} is a {type(value).__name__}, not a list; fix it before pins can be managed")
    return block


def _snapshot(config):
    return json.dumps(config, sort_keys=False, indent=2)


def merge_pins(config, bundle, replace=False):
    before = _snapshot(config)
    block = integrity_block(config)
    notes = []
    if replace:
        if block[FILE_KEY]:
            notes.append(f"--replace cleared {FILE_KEY}")
        block[ID_KEY] = [bundle["key_id"]]
        block[CERT_KEY] = [bundle["cert"]["pem"]]
        block[FILE_KEY] = []
    else:
        ids = [x.strip() for x in block[ID_KEY] if x.strip()]
        if bundle["key_id"] not in ids:
            ids.append(bundle["key_id"])
        block[ID_KEY] = ids
        present = False
        for text in block[CERT_KEY]:
            try:
                if certificate_from_pinned_text(text)["sha1"] == bundle["cert"]["sha1"]:
                    present = True
            except PinError:
                notes.append("an existing inline certificate pin is unreadable and was kept; verify will report it, revoke or --replace removes it")
        if not present:
            block[CERT_KEY].append(bundle["cert"]["pem"])
    return _snapshot(config) != before, notes


def revoke_pins(config, key_id=None, thumbprint=None):
    if not key_id and not thumbprint:
        raise PinError("revoke needs --key-id or --thumbprint")
    before = _snapshot(config)
    block = integrity_block(config)
    notes = []
    if key_id:
        wanted = key_id.strip()
        kept = [x for x in block[ID_KEY] if x.strip() != wanted]
        if len(kept) == len(block[ID_KEY]):
            notes.append(f"key id '{wanted}' was not pinned")
        block[ID_KEY] = kept
    if thumbprint:
        target = normalize_thumbprint(thumbprint)
        removed = 0
        kept_certs = []
        for text in block[CERT_KEY]:
            try:
                info = certificate_from_pinned_text(text)
            except PinError:
                notes.append("an unreadable inline certificate pin was kept")
                kept_certs.append(text)
                continue
            if target in (info["sha1"], info["sha256"]):
                removed += 1
            else:
                kept_certs.append(text)
        block[CERT_KEY] = kept_certs
        kept_files = []
        for file_path in block[FILE_KEY]:
            try:
                with open(file_path, "r", encoding="utf-8") as handle:
                    info = certificate_from_pinned_text(handle.read())
            except (OSError, PinError):
                notes.append(f"the certificate file '{file_path}' could not be read, so it was kept")
                kept_files.append(file_path)
                continue
            if target in (info["sha1"], info["sha256"]):
                removed += 1
            else:
                kept_files.append(file_path)
        block[FILE_KEY] = kept_files
        if removed == 0:
            notes.append(f"no pinned certificate matched {target}")
    if not block[ID_KEY] or not (block[CERT_KEY] or block[FILE_KEY]):
        notes.append("this endpoint now has no complete signing pin, so the installed-artifact self-check cannot verify until a new bundle is applied")
    return _snapshot(config) != before, notes


def check_pins(config, bundle=None, expected=None):
    """List of (LEVEL, message) judged the way the agent reads the pins."""
    out = []
    try:
        block = integrity_block(config, create=False)
    except PinError as exc:
        return [("ERROR", str(exc))]
    ids = [x.strip() for x in block.get(ID_KEY, []) if x.strip()]
    if not ids:
        out.append(("ERROR", "no signing key id is pinned"))
    for key_id in ids:
        out.append(("OK", f"key id pinned: {key_id}") if KEY_ID_RE.match(key_id) else ("ERROR", f"pinned key id '{key_id}' is not a valid key id"))
    sources = [("inline certificate", text) for text in block.get(CERT_KEY, [])]
    for file_path in block.get(FILE_KEY, []):
        try:
            with open(file_path, "r", encoding="utf-8") as handle:
                sources.append((f"certificate file '{file_path}'", handle.read()))
        except OSError as exc:
            out.append(("ERROR", f"certificate file '{file_path}' cannot be read: {exc}"))
    usable = []
    soon = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30)
    for label, text in sources:
        try:
            info = certificate_from_pinned_text(text)
        except PinError as exc:
            out.append(("ERROR", f"{label} is not a readable certificate and the agent will skip it: {exc}"))
            continue
        problems = certificate_problems(info)
        if problems:
            out.append(("ERROR", f"{label} {info['sha1']} " + "; ".join(problems)))
            continue
        out.append(("OK", f"{label} {info['sha1']} ({info['subject']}), valid until {info['not_after']:%Y-%m-%d}"))
        usable.append(info)
        if info["not_after"] < soon:
            out.append(("WARN", f"{label} {info['sha1']} expires within 30 days"))
    if not sources:
        out.append(("ERROR", "no signing certificate is pinned"))
    elif not usable:
        out.append(("ERROR", "no pinned signing certificate is usable"))
    if expected:
        try:
            want = normalize_thumbprint(expected)
            hit = any(want in (i["sha1"], i["sha256"]) for i in usable)
            out.append(("OK", f"the certificate {want} is pinned") if hit else ("ERROR", f"the certificate {want} is NOT pinned"))
        except PinError as exc:
            out.append(("ERROR", str(exc)))
    if bundle:
        out.append(("OK", f"the bundle's key id '{bundle['key_id']}' is pinned") if bundle["key_id"] in ids
                   else ("ERROR", f"the bundle's key id '{bundle['key_id']}' is not pinned"))
        out.append(("OK", "the bundle's certificate is pinned") if any(i["sha1"] == bundle["cert"]["sha1"] for i in usable)
                   else ("ERROR", f"the bundle's certificate {bundle['cert']['sha1']} is not pinned"))
    return out


def write_config(path, config):
    """Swap the new config in atomically, keep the old one as .previous, and keep
    the file root-only (it can hold the agent's AuthToken)."""
    directory = os.path.dirname(os.path.abspath(path))
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode) & 0o600
    except OSError:
        mode = 0o600
    mode = mode or 0o600
    handle, temp = tempfile.mkstemp(prefix=".linux-endpointops.", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(handle, "w", encoding="utf-8") as out:
            json.dump(config, out, indent=2)
            out.write("\n")
        os.chmod(temp, mode)
        if os.path.exists(path):
            previous = path + ".previous"
            # Created owner-only by the open itself: the config can hold the agent's AuthToken, and a copy made under
            # the default umask and tightened afterwards is readable in between.
            with open(path, "rb") as src, os.fdopen(os.open(previous, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as dst:
                dst.write(src.read())
            os.chmod(previous, 0o600)
        os.replace(temp, path)
    except OSError as exc:
        raise PinError(f"could not write {path}: {exc}") from None
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def config_permission_findings(path):
    findings = only_root_can_write(path) + only_root_can_write(os.path.dirname(os.path.abspath(path)))
    return findings


def summary(config):
    block = integrity_block(config, create=False)
    lines = ["  key ids:        " + (", ".join(block.get(ID_KEY, [])) or "(none)")]
    for text in block.get(CERT_KEY, []):
        try:
            info = certificate_from_pinned_text(text)
            lines.append(f"  certificate:    SHA-1 {info['sha1']}  SHA-256 {info['sha256']}")
        except PinError:
            lines.append("  certificate:    (unreadable entry)")
    for file_path in block.get(FILE_KEY, []):
        lines.append(f"  certificate file: {file_path}")
    return "\n".join(lines)


# ----------------------------------------------------------------------- main

def run(argv, stdout=None):
    out = stdout or sys.stdout

    def say(text=""):
        print(text, file=out)

    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=("bundle", "apply", "revoke", "verify"))
    parser.add_argument("--config", default=DEFAULT_CONFIG)
    parser.add_argument("--certificate")
    parser.add_argument("--key-id")
    parser.add_argument("--out")
    parser.add_argument("--bundle")
    parser.add_argument("--expected-thumbprint")
    parser.add_argument("--thumbprint")
    parser.add_argument("--replace", action="store_true")
    parser.add_argument("--allow-expired", action="store_true")
    args = parser.parse_args(argv)
    try:
        explicit = args.config != DEFAULT_CONFIG
        if args.action == "bundle":
            if not (args.certificate and args.key_id and args.out):
                raise PinError("bundle needs --certificate, --key-id and --out")
            bundle = make_bundle(args.certificate, args.key_id, args.allow_expired)
            with open(args.out, "w", encoding="utf-8") as handle:
                json.dump(bundle, handle, indent=2)
                handle.write("\n")
            say(f"Wrote {args.out}")
            say(f"  key id:          {bundle['KeyId']}")
            say(f"  SHA-1:           {bundle['CertificateSha1']}")
            say(f"  SHA-256:         {bundle['CertificateSha256']}")
            say("Give the thumbprint to whoever runs apply, by a channel other than the bundle itself, as --expected-thumbprint.")
            return 0
        if args.action in ("apply", "revoke") and not explicit and os.geteuid() != 0:
            raise PinError(f"{args.action} changes {DEFAULT_CONFIG}; run it as root")
        if args.action == "apply":
            if not args.bundle:
                raise PinError("apply needs --bundle")
            bundle = read_bundle(args.bundle)
            problems = certificate_problems(bundle["cert"], args.allow_expired)
            if problems:
                raise PinError("the bundle's certificate " + "; ".join(problems))
            why = assert_bundle_trusted(args.bundle, bundle, args.expected_thumbprint)
            config = load_config(args.config)
            changed, notes = merge_pins(config, bundle, args.replace)
            if changed:
                write_config(args.config, config)
                say(f"Pinned key '{bundle['key_id']}' in {args.config} ({why}).")
            else:
                say(f"Already up to date: key '{bundle['key_id']}' is pinned in {args.config} and nothing was changed.")
            for note in notes:
                say(f"WARNING: {note}")
            say(summary(config))
            return 0
        if args.action == "revoke":
            config = load_config(args.config)
            changed, notes = revoke_pins(config, args.key_id, args.thumbprint)
            if changed:
                write_config(args.config, config)
                say(f"Revoked in {args.config}.")
            else:
                say("Nothing matched; the config is unchanged.")
            for note in notes:
                say(f"WARNING: {note}")
            say(summary(config))
            return 0
        bundle = read_bundle(args.bundle) if args.bundle else None
        config = load_config(args.config)
        results = check_pins(config, bundle, args.expected_thumbprint)
        results += [("ERROR", finding) for finding in config_permission_findings(args.config)]
        for level, message in results:
            say(f"{level:<5} {message}")
        errors = sum(1 for level, _ in results if level == "ERROR")
        say(f"{errors} error(s) in {args.config}" if errors else f"No errors in {args.config}")
        return 1 if errors else 0
    except PinError as exc:
        say(f"ERROR: {exc}")
        return 1


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
