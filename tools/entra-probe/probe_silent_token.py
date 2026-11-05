"""Probe: silent token for a PKI API in a customer tenant, through the station client.

The provisioning station signs its operators in once, for the backend scope,
with its multi-tenant public client. Its in-station PKI client then needs a
delegated token for a second resource, the PKI API registered in the
operator's own tenant, and must obtain it silently: a job worker has no
operator watching and cannot open a browser.

This script reproduces exactly that sequence and reports whether it works:

1. Device code sign-in for the login scope (the station's backend scope).
   The station's registered redirect URIs carry a fixed path, so an MSAL
   loopback login would not match them. The device code flow does not use a
   redirect URI and is a flow the station supports.
2. `acquire_token_silent` for the PKI scope on the same account, with no
   user interaction. This is the station's `acquire_silent`.
3. The claims the PKI checks are compared with the expected values. The PKI
   validates the issuer (the instance's tenant), the audience, the calling
   application (`azp`, or `appid` in a v1 token) and the role claim.
4. Optionally, the token is presented to a PKI instance with a sign request
   that has no profile and no CSR. The service authenticates the caller,
   resolves its client entry and checks its scope before it looks at the
   body, so `422` proves the token is accepted while nothing is issued or
   recorded.

The access token is never printed, logged or written to disk. Only the
claims named in CLAIMS_SHOWN are printed, and personal claims are not.

Exit codes: 0 pass, 1 fail, 2 usage error.
"""

import argparse
import base64
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

import msal

# The station signs in through the "organizations" endpoint, so the token is
# issued by the operator's home tenant.
DEFAULT_AUTHORITY = "https://login.microsoftonline.com/organizations"

DEFAULT_SCOPE_NAME = "access_as_user"
DEFAULT_ROLE = "pki.sign"

CLAIMS_SHOWN = ("ver", "iss", "tid", "aud", "azp", "appid", "scp", "roles", "exp")

HTTP_TIMEOUT_SECONDS = 30


def decode_claims(token):
    """The payload of a JWT, decoded without validation (inspection only)."""
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("the access token is not a JWT")
    payload = parts[1] + "=" * (-len(parts[1]) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))


def evaluate(claims, tenant_id, audiences, client_id, scope_name, role):
    """The list of failed checks, empty when the token is what the PKI expects."""
    failures = []
    tenant = tenant_id.lower()

    if str(claims.get("tid", "")).lower() != tenant:
        failures.append(f"tid is not the expected tenant {tenant_id}")

    valid_issuers = {
        f"https://login.microsoftonline.com/{tenant}/v2.0",
        f"https://sts.windows.net/{tenant}/",
    }
    if str(claims.get("iss", "")).lower() not in valid_issuers:
        failures.append("iss is not an issuer of the expected tenant")

    if str(claims.get("aud", "")).lower() not in {a.lower() for a in audiences}:
        failures.append("aud is not the PKI API")

    caller = claims.get("azp") or claims.get("appid") or ""
    if caller.lower() != client_id.lower():
        failures.append("azp/appid is not the station client")

    if role not in (claims.get("roles") or []):
        failures.append(f"roles does not contain {role}")

    # The PKI does not check scp. The station requests this scope, so a token
    # without it would mean the probe did not ask for what the station asks.
    if scope_name not in str(claims.get("scp", "")).split():
        failures.append(f"scp does not contain {scope_name}")

    return failures


def show_claims(claims):
    for name in CLAIMS_SHOWN:
        if name not in claims:
            continue
        value = claims[name]
        if name == "exp":
            value = datetime.fromtimestamp(value, tz=timezone.utc).isoformat()
        print(f"  {name:6} {value}")


def first_line(result):
    """The error code and the first line of its description, without trace ids."""
    description = (result.get("error_description") or "").splitlines()
    return f"{result.get('error')}: {description[0] if description else ''}"


def check_pki(base_url, token):
    """Presents the token to a PKI instance with an empty sign request.

    `422` with code `intake_violation` means the token was authenticated, the
    caller resolved to a client entry holding the `sign` scope, and the empty
    body was then refused: nothing was issued and nothing was recorded.
    """
    url = base_url.rstrip("/") + "/api/v1/certificates/sign"
    request = urllib.request.Request(
        url,
        data=b"{}",
        method="POST",
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=HTTP_TIMEOUT_SECONDS) as response:
            status, body = response.status, response.read()
    except urllib.error.HTTPError as error:
        status, body = error.code, error.read()
    except (urllib.error.URLError, TimeoutError) as error:
        return [f"PKI unreachable at {url}: {getattr(error, 'reason', error)}"]

    try:
        code = json.loads(body).get("code") if body else None
    except ValueError:
        code = None

    answer = f"{status} {code}" if code else str(status)
    print(f"  POST {url} -> {answer}")
    if status == 422 and code == "intake_violation":
        return []
    meaning = {
        401: "the PKI rejected the token (issuer or audience)",
        403: "the token is valid but matches no client entry with the sign scope",
        429: "rate limited, retry in a minute",
    }.get(status, "unexpected answer")
    return [f"PKI answered {answer}: {meaning}"]


def is_allowed_base_url(base_url):
    """https anywhere, plain http only on the local machine (local instance)."""
    parsed = urllib.parse.urlparse(base_url)
    if parsed.scheme == "https":
        return True
    return parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1")


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Prove that the station client obtains a silent PKI token in a customer tenant.")
    parser.add_argument("--tenant", required=True,
                        help="Directory (tenant) id of the tenant that hosts the PKI API registration.")
    parser.add_argument("--pki-app-id", required=True,
                        help="Application (client) id of the PKI API registration in that tenant.")
    parser.add_argument("--pki-app-id-uri",
                        help="Application ID URI of the PKI API (default api://<pki-app-id>).")
    parser.add_argument("--scope-name", default=DEFAULT_SCOPE_NAME,
                        help=f"Delegated scope exposed by the PKI API (default {DEFAULT_SCOPE_NAME}).")
    parser.add_argument("--role", default=DEFAULT_ROLE,
                        help=f"App role value the PKI client entry requires (default {DEFAULT_ROLE}).")
    parser.add_argument("--client-id", required=True,
                        help="Public client id of the station: 'client_id' in the 'entra' block of its configuration.")
    parser.add_argument("--authority", default=DEFAULT_AUTHORITY,
                        help="Sign-in authority (default: organizations, as the station).")
    parser.add_argument("--login-scope", required=True,
                        help="Scope the station requests at sign-in: 'backend_scope' in the 'entra' block of its configuration.")
    parser.add_argument("--pki-base-url",
                        help="Optional: a PKI instance to present the token to (https, or http on localhost).")
    args = parser.parse_args(argv)
    if args.pki_base_url and not is_allowed_base_url(args.pki_base_url):
        parser.error("--pki-base-url must be https, or http on localhost")
    return args


def main(argv=None):
    args = parse_args(argv)
    app_id_uri = args.pki_app_id_uri or f"api://{args.pki_app_id}"
    pki_scope = f"{app_id_uri}/{args.scope_name}"
    audiences = {args.pki_app_id, app_id_uri}

    app = msal.PublicClientApplication(args.client_id, authority=args.authority)

    print(f"[1/3] Sign-in for {args.login_scope} (device code)")
    flow = app.initiate_device_flow(scopes=[args.login_scope])
    if "user_code" not in flow:
        print(f"FAIL sign-in could not start: {first_line(flow)}")
        return 1
    print(flow["message"])
    login = app.acquire_token_by_device_flow(flow)
    if "access_token" not in login:
        print(f"FAIL sign-in: {first_line(login)}")
        return 1

    login_tenant = str((login.get("id_token_claims") or {}).get("tid", ""))
    if login_tenant.lower() != args.tenant.lower():
        print(f"FAIL the account signed in to tenant {login_tenant}, not {args.tenant}.")
        print("     Sign in with an account of the tenant that hosts the PKI API.")
        return 1

    accounts = app.get_accounts()
    if len(accounts) != 1:
        print(f"FAIL expected one cached account after sign-in, found {len(accounts)}")
        return 1

    print(f"[2/3] Silent token for {pki_scope}")
    silent = app.acquire_token_silent_with_error([pki_scope], account=accounts[0])
    if not silent or "access_token" not in silent:
        print(f"FAIL silent acquisition: {first_line(silent) if silent else 'no token in the cache'}")
        return 1

    claims = decode_claims(silent["access_token"])
    print("[3/3] Claims the PKI checks")
    show_claims(claims)
    failures = evaluate(claims, args.tenant, audiences, args.client_id, args.scope_name, args.role)

    if args.pki_base_url:
        print(f"[+] Token presented to {args.pki_base_url}")
        failures += check_pki(args.pki_base_url, silent["access_token"])

    if failures:
        for failure in failures:
            print(f"FAIL {failure}")
        return 1

    print("PASS silent token for the PKI scope, with the expected tenant, audience, client and role.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
