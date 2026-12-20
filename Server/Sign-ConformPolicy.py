#!/usr/bin/env python3
"""Offline signer for EndpointOps Conform desired-state policies.

Uses its own key and its own config file (Sign-ConformPolicy.config.json),
separate from the release-signing key.
Key. Run this on the machine that holds the policy-signing private key.
Never on the server: the server only ever verifies, it never signs.

Usage:
    python3 Sign-ConformPolicy.py --policy my-policy.json --out my-policy.signed.json

Script.Run policies are analysed first: the script's risk score and findings are printed,
a script containing never-permitted behaviour is refused, and signing proceeds only with
--accept-script-risk N where N is the score printed for that exact script. The accepted
assessment is embedded in the policy before it is signed.

First-time setup: copy Sign-ConformPolicy.example.json to
Sign-ConformPolicy.config.json (gitignored) and fill in PrivateKeyPath/KeyId.
Command-line flags always override the config file.

Input JSON shape (unsigned; see endpointops_policy_signing.SIGNED_POLICY_FIELDS):
    {
      "id": "policy-win-7zip-latest",
      "version": 1,
      "scope_type": "tag",
      "scope_value": "standard-windows",
      "capability": "Package.Ensure",
      "desired_args_json": "{\\"PackageId\\":\\"7zip.7zip\\",\\"State\\":\\"Present\\"}",
      "risk_tier": "low",
      "maintenance_window_id": null,
      "signed_by_key_id": "endpointops-conform-policy-signing-v1",
      "created_at": "2026-09-13T00:00:00+00:00",
      "expires_at": "2026-12-13T00:00:00+00:00"
    }

`created_at` and `expires_at` must be written in exactly that form --
`YYYY-MM-DDTHH:MM:SS+00:00`, UTC, whole seconds. Not `Z`, not a local
offset, no fractional part. Both are signed fields, so nothing downstream
can correct them without invalidating the signature, and the capability
broker that ultimately enforces them parses only this one shape, which keeps
the expiry check narrow. Signing refuses anything else rather than
producing a policy that would verify, store, and then be refused on every
endpoint at apply time -- see validate_policy_timestamp_format() in
endpointops_policy_signing.py.

Exclusions: add `"exclude": [{"scope_type": "tag", "scope_value": "engineering"}, {"scope_type": "group", "scope_value": "Lab"}]`
to apply the policy to its scope except the named tags and groups. The list is signed with the policy; the signer refuses a
malformed list, an entry that is not a tag or group, a repeated entry, and an exception equal to the policy's own scope (the policy
would reach nothing). A policy with exclusions is written with `"schema_version": 2`, which this signer adds. A policy without
exclusions signs to exactly the bytes it always did.

Output adds `signature` (base64), `signature_algorithm`, and `canonicalization`
alongside the input fields, ready for insertion into the desired_state_policies
table (or for a server-side admin API to accept and re-verify before storing).

Pinning installer bytes (Package.Ensure, Windows): an endpoint with no direct
internet route cannot resolve an installer for itself, so the policy may name
one. Add to `desired_args_json`:

    {"PackageId":"7zip.7zip","State":"Present",
     "InstallerUrl":"https://www.7-zip.org/a/7z2604-x64.exe",
     "InstallerSha256":"<64 hex characters>",
     "InstallerType":"exe",
     "InstallerSilentArgs":["/S"],
     "PackageVersion":"26.04",
     "InstallerArchitecture":"x64"}

`InstallerSha256` is what turns pinning on; `InstallerType` and
`PackageVersion` are then required, and `InstallerArchitecture` is optional
(the broker uses the endpoint's own otherwise). `InstallerUrl` is read by the
agent, not the broker: it is the upstream URL the agent asks its LAN cache
node to mirror.

`InstallerSilentArgs` is the argument list the broker runs the verified file
with. It may be omitted for `msi`, `wix`, `inno`, `burn` and `nullsoft`, which
have built-in defaults. **It is required for `exe`**: a bare exe has no silent
switch that holds across vendors, and the broker refuses one rather than start
an installer with no way to answer it. Take the value from the package's own
WinGet manifest (`InstallerSwitches: Silent:` in winget-pkgs) -- `winget show`
does not print it.

Resolve the URL, SHA-256 and type on any internet-connected Windows machine
with `winget show --id <id> --version <v> --exact`.

**Pinning is a stronger promise than it looks, in both directions.** It means
*install exactly these bytes, or do not install*: the broker verifies the
staged file against this hash and a missing, unreadable or mismatched stage is
a refusal, never a quiet fall back to an ordinary `winget install`. So a hash
that is right for the wrong architecture, or a version the endpoint cannot
reach through its cache, is a policy that refuses rather than one that installs
something close. Omit these fields entirely and the policy behaves exactly as
policies did before they existed.

Why this is signed here rather than supplied by the server: a URL and a hash
*from Core* are forbidden -- a compromised Core could name an attacker's
installer and the hash to expect -- while a pair signed with this key is the
authorization itself.

What this does NOT do: it never touches the network, never
talks to a running server, and never reads or transmits the private key
anywhere except to sign locally.
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import endpointops_policy_signing as signing  # noqa: E402
import endpointops_script_scan as script_scan  # noqa: E402
import endpointops_script_library as script_library  # noqa: E402

CONFIG_PATH = Path(__file__).resolve().with_name("Sign-ConformPolicy.config.json")


def load_config_defaults() -> dict:
    if CONFIG_PATH.is_file():
        try:
            return json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        except Exception as exc:
            print(f"Warning: could not read {CONFIG_PATH.name}: {exc}", file=sys.stderr)
    return {}


def prepare_script_run_policy(policy: dict, accepted_score, allow_new_script: bool = False) -> int:
    """For a Script.Run policy: analyse the script, refuse a prohibited one,
    verify or attach the risk assessment, and only then let signing proceed.
    Returns 0 to continue, 1 to stop. Mutates `policy` to embed the assessment.

    The operator states the score they reviewed (--accept-script-risk N). That is
    the command-line equivalent of ticking the box in the Core wizard: it cannot
    be satisfied by guessing, because it must equal the score recomputed from the
    exact bytes about to be signed."""
    decoded = script_scan.decode_script_bytes_from_args(policy.get("desired_args_json"))
    if decoded is None:
        print("Script.Run policy has no readable ScriptBase64 payload.", file=sys.stderr)
        return 1
    data, interpreter, script_args = decoded
    limits_problem = script_scan.validate_limits(script_args)
    if limits_problem:
        print(f"REFUSED: {limits_problem}", file=sys.stderr)
        return 1
    limits_line = script_scan.describe_limits(script_args)
    if limits_line:
        print(limits_line)
    existing = script_args.get("RiskAssessment")
    reference = script_args.get("Library")
    if reference is not None:
        ok, reason = script_library.check_reference_consistency(data, reference)
        if not ok:
            print(f"REFUSED: {reason}", file=sys.stderr)
            return 1
        print(f"Source: library script {reference.get('Id')} version {reference.get('Version')}")
    elif not allow_new_script:
        print("REFUSED: This signer is set to sign script-library scripts only. To sign a new script, set \"AllowNewScripts\": true in Sign-ConformPolicy.config.json on this machine, sign it, then set it back to false. Or pass --allow-new-script for this run.", file=sys.stderr)
        return 1
    else:
        print("Source: a NEW script that is not in the library")
    fresh = script_scan.scan_script(data, interpreter)
    if fresh["prohibited"]:
        print(f"REFUSED: this script can never be signed. {', '.join(fresh['prohibited_rules'])}", file=sys.stderr)
        for rec in fresh["recommendations"]:
            if rec["prohibited"]:
                print(f"  [{rec['rule']}] line {', '.join(map(str, rec['lines']))}: {rec['title']}", file=sys.stderr)
        return 1
    print(f"Script risk score: {fresh['score']} / 100 ({fresh['band']})")
    print("How the score is derived:")
    for step in fresh["breakdown"]["method"]:
        print(f"  - {step}")
    for con in fresh["breakdown"]["contributions"]:
        print(f"  {con['points']:g} pts = {con['rule']} (weight {con['weight']}, {con['count']} hit{'s' if con['count'] != 1 else ''})")
    print(f"  Total {fresh['breakdown']['raw_total']:g}" + (" (capped at 100)" if fresh["breakdown"]["capped"] else "") + f" = score {fresh['score']}")
    for rec in fresh["recommendations"]:
        print(f"  [{rec['severity']}] {rec['rule']} line {', '.join(map(str, rec['lines']))}: {rec['title']}")
        print(f"      Fix: {rec['fix']}")
    if existing:
        ok, reason, _ = script_scan.verify_assessment(data, interpreter, existing)
        if not ok:
            print(f"REFUSED: {reason}", file=sys.stderr)
            return 1
        return 0
    if accepted_score is None or int(accepted_score) != fresh["score"]:
        print(f"REFUSED: review the findings above, then re-run with --accept-script-risk {fresh['score']} to accept this exact score.",
              file=sys.stderr)
        return 1
    new_args = dict(script_args)
    new_args["RiskAssessment"] = fresh["assessment"]
    policy["desired_args_json"] = json.dumps(new_args, separators=(",", ":"))
    return 0


def load_private_key(key_path: Path):
    """Loads the PEM private key, prompting for a passphrase only if the key
    is actually encrypted. Same prompt behaviour as the release signer,
    with a distinct key file."""
    import getpass
    from cryptography.hazmat.primitives import serialization

    key_bytes = key_path.read_bytes()
    try:
        return serialization.load_pem_private_key(key_bytes, password=None)
    except TypeError:
        passphrase = getpass.getpass(f"Passphrase for {key_path.name}: ").encode("utf-8")
        return serialization.load_pem_private_key(key_bytes, password=passphrase)


def main(argv) -> int:
    defaults = load_config_defaults()
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--policy", required=True, help="Path to the unsigned policy JSON file")
    parser.add_argument("--out", help="Path to write the signed policy JSON (default: <policy>.signed.json)")
    parser.add_argument("--private-key", default=defaults.get("PrivateKeyPath"), help="PEM-encoded RSA private key (offline only, never on the server). Falls back to Sign-ConformPolicy.config.json.")
    parser.add_argument("--key-id", default=defaults.get("KeyId"), help="Key identifier pinned server-side/broker-side as a trusted policy-signing key. Falls back to Sign-ConformPolicy.config.json. Must match the policy's own signed_by_key_id field.")
    parser.add_argument("--accept-script-risk", type=int, default=None, metavar="SCORE",
                        help="Script.Run only: the risk score you have reviewed and accept. Must equal the score recomputed from the script.")
    parser.add_argument("--allow-new-script", action="store_true", default=bool(defaults.get("AllowNewScripts")),
                        help="Script.Run only: allow signing a script that is not a script-library entry. Off by default; also settable as AllowNewScripts in the config file.")
    args = parser.parse_args(argv)

    if not args.private_key:
        print("No private key given (use --private-key or set PrivateKeyPath in Sign-ConformPolicy.config.json)", file=sys.stderr)
        return 1
    if not args.key_id:
        print("No key id given (use --key-id or set KeyId in Sign-ConformPolicy.config.json)", file=sys.stderr)
        return 1

    key_path = Path(args.private_key).expanduser()
    if not key_path.is_file():
        print(f"Private key not found: {key_path}", file=sys.stderr)
        return 1

    policy_path = Path(args.policy).expanduser()
    if not policy_path.is_file():
        print(f"Policy file not found: {policy_path}", file=sys.stderr)
        return 1

    policy = json.loads(policy_path.read_text(encoding="utf-8"))
    if str(policy.get("signed_by_key_id") or "") != args.key_id:
        print(
            f"Policy's signed_by_key_id ({policy.get('signed_by_key_id')!r}) does not match --key-id ({args.key_id!r}). "
            "A verifier keys off signed_by_key_id to pick which trusted public key to check against, so these must match.",
            file=sys.stderr,
        )
        return 1

    if policy.get("capability") == "Script.Run":
        if prepare_script_run_policy(policy, args.accept_script_risk, args.allow_new_script) != 0:
            return 1

    try:
        payload = signing.signing_payload(policy)
    except ValueError as exc:
        print(f"Invalid policy: {exc}", file=sys.stderr)
        return 1

    private_key = load_private_key(key_path)
    signature = signing.sign_policy(policy, private_key)

    signed_policy = dict(policy)
    signed_policy.update(signing.signed_extras(policy))
    signed_policy["signature"] = base64.b64encode(signature).decode("ascii")
    signed_policy["signature_algorithm"] = signing.SIGNATURE_ALGORITHM
    signed_policy["canonicalization"] = signing.CANONICALIZATION

    out_path = Path(args.out).expanduser() if args.out else policy_path.with_suffix(".signed.json")
    out_path.write_text(json.dumps(signed_policy, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print(f"Signed policy '{payload['id']}' (v{payload['version']}) with key '{args.key_id}' -> {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
