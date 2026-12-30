"""
auth.py
Methods for authenticating to Falcon and Zscaler APIs

ZIA is signed in to one of two ways, chosen with [ZSCALER] auth_method:
- legacy (the default): a ZIA admin's username, password and API key open a
  session at [ZSCALER] hostname; its JSESSIONID cookie authenticates each request.
- zidentity: a ZIdentity API client's ID and secret get an OAuth2 access token
  (client credentials) from the ZIdentity tenant ([ZIDENTITY] vanity_domain); the
  token authenticates each request to the OneAPI gateway. There is no session,
  so nothing to log out of. (The client's saved changes still go live on their
  own after about 30 minutes without a request from it: scripts/FINDINGS.md,
  "OneAPI and activation scope", on the tooling branch.)
"""
import logging
import configparser
import re
import requests
import time
import json
from urllib.parse import urlsplit
from util.util import ConfigError, load_http_settings, log_http_error, masked, retry_after_seconds, wait_before_retry
from util.version import USER_AGENT
from falconpy import APIHarness


config = configparser.ConfigParser(interpolation=None)
config.read('config.ini')
cs_config = config['CROWDSTRIKE']
cs_client = str(cs_config['client'])
cs_secret = str(cs_config['secret'])
cs_base_url = str(cs_config['base_url'])
zs_config = config['ZSCALER']
# Timeouts from the optional [HTTP] section of config.ini.
http_settings = load_http_settings(config)

AUTH_METHODS = ("legacy", "zidentity")
ZIDENTITY_SECTION = "ZIDENTITY"
# The audience a ZIdentity token needs for the OneAPI gateway.
ONEAPI_AUDIENCE = "https://api.zscaler.com"
# A vanity domain is one DNS label: it goes into a host name.
_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$", re.IGNORECASE | re.ASCII)
# ZIdentity clouds whose addresses the bridge derives from the vanity domain. For
# any other cloud, set token_url and api_base. Only production was tested; beta's
# addresses (zsloginbeta.net, api.beta.zsapi.net) follow the same pattern, untested.
ZIDENTITY_CLOUDS = ("production", "beta")


def keep_headers(request):
    """auth= for every ZIA and ZIdentity request: authenticate with the headers as set.

    Without an auth argument, requests takes credentials from ~/.netrc when it has
    an entry for the host (or a default one) and sends them as Basic auth in place
    of the Authorization header: the bearer token would be replaced, and the netrc
    credentials sent to Zscaler.
    """
    return request


def _auth_method(section):
    """[ZSCALER] auth_method: legacy (the default, also when blank) or zidentity."""
    raw = section.get('auth_method')
    if raw is None or not raw.strip():
        return "legacy"
    value = raw.strip().lower()
    if value not in AUTH_METHODS:
        raise ConfigError("config.ini [ZSCALER] auth_method must be legacy or zidentity")
    return value


def _required(section, name, keys, why):
    """The values of keys that must be set; a missing or blank one stops startup, naming it."""
    missing = [k for k in keys if not str(section.get(k) or '').strip()]
    if missing:
        raise ConfigError(f"config.ini [{name}] {', '.join(missing)} must be set {why}")
    return [str(section[k]) for k in keys]


def _https_url(section, key, path_allowed):
    """An optional https:// URL override, without a trailing slash; None when unset.

    No query, fragment or user name and password (requests would send those as
    Basic auth in place of the token); with path_allowed False, nothing after the host.
    """
    raw = str(section.get(key) or '').strip()
    if not raw:
        return None
    shape = "an https:// URL" if path_allowed else "an https:// address with nothing after the host"
    error = ConfigError(f"config.ini [{ZIDENTITY_SECTION}] {key} must be {shape} (no query, fragment or "
                        "credentials)")
    try:
        parts = urlsplit(raw)
    except ValueError:
        # urlsplit's own message quotes the address, user name and password included.
        raise error from None
    if (parts.scheme != "https" or not parts.hostname or parts.query or parts.fragment
            or parts.username is not None or parts.password is not None
            or (not path_allowed and parts.path.strip('/'))):
        raise error
    return raw.rstrip('/')


def _oneapi_settings(config):
    """(client ID, client secret, token URL, OneAPI base URL) from [ZIDENTITY].

    The token URL is https://<vanity_domain>.zslogin.net/oauth2/v1/token and the
    API base https://api.zsapi.net; with cloud = beta (untested),
    https://<vanity_domain>.zsloginbeta.net/oauth2/v1/token and
    https://api.beta.zsapi.net. token_url and api_base override them. cloud is the
    ZIdentity cloud, not the ZIA one (zscalertwo, for example).
    """
    if not config.has_section(ZIDENTITY_SECTION):
        raise ConfigError(f"config.ini needs a [{ZIDENTITY_SECTION}] section when [ZSCALER] auth_method = zidentity")
    section = config[ZIDENTITY_SECTION]
    vanity, client_id, client_secret = _required(section, ZIDENTITY_SECTION,
                                                 ("vanity_domain", "client_id", "client_secret"),
                                                 "when [ZSCALER] auth_method = zidentity")
    vanity = vanity.strip()
    if not _LABEL.match(vanity):
        raise ConfigError(f"config.ini [{ZIDENTITY_SECTION}] vanity_domain must be the first part of your "
                          "ZIdentity sign-in address (for https://acme.zslogin.net, acme)")
    cloud = str(section.get('cloud') or '').strip().lower() or "production"
    token_url, api_base = _https_url(section, 'token_url', True), _https_url(section, 'api_base', False)
    if cloud not in ZIDENTITY_CLOUDS and not (token_url and api_base):
        raise ConfigError(f"config.ini [{ZIDENTITY_SECTION}] cloud must be production (the default) or beta: it "
                          "is the ZIdentity cloud, not your ZIA cloud. For another one, set token_url and api_base")
    production = cloud == "production"
    token_url = token_url or f"https://{vanity}.zslogin{'' if production else cloud}.net/oauth2/v1/token"
    api_base = api_base or ("https://api.zsapi.net" if production else f"https://api.{cloud}.zsapi.net")
    return client_id.strip(), client_secret, token_url, api_base


def configure(cfg):
    """Read the ZIA sign-in settings from a parsed config.ini into this module.

    Sets auth_method; HAS_SESSION (True for legacy sign-in, whose sessions end on
    logout or expiry; OneAPI tokens have no session); the legacy credentials or the
    API client's; zia_api_base, which every ZIA API path is relative to; and
    zia_host, for log messages. Run once at import; tests call it with their own
    config.

    Raises:
        ConfigError: naming the setting, if one the chosen method needs is missing
            or invalid.
    """
    global auth_method, HAS_SESSION, zs_hostname, zs_username, zs_password, zs_api_key
    global zid_client_id, zid_client_secret, zid_token_url, zia_api_base, zia_host
    method = _auth_method(cfg['ZSCALER'])
    hostname = username = password = api_key = client_id = client_secret = token_url = None
    if method == "legacy":
        hint = (" (or, to sign in with the [ZIDENTITY] API client, set [ZSCALER] auth_method = zidentity)"
                if cfg.has_section(ZIDENTITY_SECTION) else "")
        hostname, username, password, api_key = _required(
            cfg['ZSCALER'], "ZSCALER", ("hostname", "username", "password", "token"), "for legacy sign-in" + hint)
        hostname = hostname.strip().rstrip('/')
        api_base = f"{hostname}/api/v1"
    else:
        client_id, client_secret, token_url, oneapi_base = _oneapi_settings(cfg)
        api_base = f"{oneapi_base}/zia/api/v1"
    auth_method, HAS_SESSION = method, method == "legacy"
    zs_hostname, zs_username, zs_password, zs_api_key = hostname, username, password, api_key
    zid_client_id, zid_client_secret, zid_token_url = client_id, client_secret, token_url
    zia_api_base, zia_host = api_base, urlsplit(api_base).hostname or hostname


configure(config)


def auth_header(token):
    """The header that authenticates a ZIA request with token (a JSESSIONID, or a OneAPI access token)."""
    if HAS_SESSION:
        return {'cookie': "JSESSIONID=" + str(token)}
    return {'Authorization': "Bearer " + str(token)}


def signed_in_as():
    """Who signs in to ZIA, for log messages, with the identifier masked."""
    if HAS_SESSION:
        return masked(zs_username)
    return f"API client {masked(zid_client_id)} (token from {urlsplit(zid_token_url).hostname})"


def cs_auth():
    """Returns a new Falcon API Auth Token, hot off the press
    returns: Falcon API Auth token
    """
    logging.info(f"Authenticating client {masked(cs_client)} to Falcon API")
    # url = f"{cs_base_url}/oauth2/token"
    # data = f"client_id={cs_client}&client_secret={cs_secret}"
    # headers = {'content-type': 'application/x-www-form-urlencoded'}
    # response = requests.post(url=url, data=data, headers=headers)
    # try:
    #     response.raise_for_status()
    # except requests.exceptions.HTTPError as err:
    #     logging.info(f"Error authenticating to Falcon API: {err}")
    #     log_http_error(response)
    #     raise
    # token = response.json()["access_token"]

    falcon = APIHarness(client_id=cs_client, client_secret=cs_secret,
                        base_url=cs_base_url, user_agent=USER_AGENT,
                        timeout=http_settings.timeout)

    return falcon

def obfuscateApiKey(now):
    """Helper function for Zscaler's fancy auth method
    now - current datetime
    retuns: Zscaler API Auth key (for generating token)
    """
    seed = zs_api_key
    n = str(now)[-6:]
    r = str(int(n) >> 1).zfill(6)
    key = ''
    for i in range(0, len(str(n)), 1):
        key += seed[int(str(n)[i])]
    for j in range(0, len(str(r)), 1):
        key += seed[int(str(r)[j])+2]
    return key

# Total seconds a sign-in may wait on 429 Retry-After before giving up.
MAX_AUTH_RATE_LIMIT_WAIT_SECONDS = 600


def zs_auth():
    """Signs in to ZIA with the configured auth_method.

    Legacy: a new session. Retried with the [HTTP] backoff: connection failures
    (including connect timeouts) and 5xx. A 429 waits for Retry-After. A read
    timeout is NOT retried. The request may have reached ZIA and created a
    session, and a second sign-in would leave that session orphaned; when an
    orphaned session expires it can activate pending changes. Other errors
    (wrong credentials, for example) fail at once.

    zidentity: a new OneAPI access token (_oneapi_token).

    returns: the token for auth_header(): a JSESSIONID, or an access token
    """
    if not HAS_SESSION:
        return _oneapi_token()
    logging.info(f"Authenticating user {masked(zs_username)} to Zscaler API")
    url = f"{zia_api_base}/authenticatedSession"
    headers = {'Content-Type': 'application/json','cache-control': "no-cache"}
    failures = 0
    rate_limited_for = 0
    while True:
        # The obfuscated key embeds the timestamp, so it is rebuilt for every attempt.
        now = int(time.time() * 1000)
        obfuscated_api_key = obfuscateApiKey(now)
        payload = {"username": zs_username, "password": zs_password,
                   "apiKey": obfuscated_api_key, "timestamp": now}
        try:
            response = requests.request("POST", url, headers=headers, data=json.dumps(payload),
                                        auth=keep_headers, timeout=http_settings.timeout)
        except requests.exceptions.ConnectionError as err:
            failures += 1
            logging.info(f"Error authenticating to Zscaler API: {err}")
            wait_before_retry(failures, http_settings, err)
            continue
        if response.status_code == 429:
            r = retry_after_seconds(response) + 1
            rate_limited_for += r
            if rate_limited_for > MAX_AUTH_RATE_LIMIT_WAIT_SECONDS:
                break
            logging.info(f"Zscaler API sign-in rate limited: sleeping for {r} seconds.")
            time.sleep(r)
            continue
        if response.status_code >= 500:
            failures += 1
            logging.info(f"Error authenticating to Zscaler API: HTTP {response.status_code}")
            wait_before_retry(failures, http_settings,
                              requests.exceptions.HTTPError(f"{response.status_code}", response=response))
            continue
        break
    try:
        response.raise_for_status()
    except requests.exceptions.HTTPError as err:
        logging.info(f"Error authenticating to Zscaler API: {err}")
        log_http_error(response)
        raise
    token = response.cookies['JSESSIONID']
    return token


def _oneapi_token():
    """A new OneAPI access token, from the ZIdentity token endpoint (OAuth2 client credentials).

    Retried with the [HTTP] backoff: connection failures, timeouts and 5xx. A read
    timeout is retried too, unlike a legacy sign-in: a token opened no session in
    the probes, so a request that reached ZIdentity leaves nothing that could
    activate changes (scripts/FINDINGS.md, "OneAPI and activation scope": tokens
    showed no session behaviour within 12 minutes, and a new one didn't invalidate
    older ones). A 429 waits for Retry-After. Anything else (an unknown client or a
    wrong secret: an OAuth2 error such as 401 invalid_client) fails at once.

    returns: the access token (valid for 24 hours on the tenant tested)
    """
    logging.info(f"Requesting a ZIA OneAPI token for API client {masked(zid_client_id)} "
                 f"from {urlsplit(zid_token_url).hostname}")
    data = {"grant_type": "client_credentials", "client_id": zid_client_id,
            "client_secret": zid_client_secret, "audience": ONEAPI_AUDIENCE}
    headers = {'Content-Type': 'application/x-www-form-urlencoded', 'cache-control': "no-cache",
               'User-Agent': USER_AGENT}
    failures = 0
    rate_limited_for = 0
    while True:
        try:
            response = requests.request("POST", zid_token_url, headers=headers, data=data,
                                        allow_redirects=False, auth=keep_headers, timeout=http_settings.timeout)
        except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as err:
            failures += 1
            logging.info(f"Error requesting a OneAPI token: {err}")
            wait_before_retry(failures, http_settings, err)
            continue
        if response.status_code == 429:
            r = retry_after_seconds(response) + 1
            rate_limited_for += r
            if rate_limited_for > MAX_AUTH_RATE_LIMIT_WAIT_SECONDS:
                break
            logging.info(f"OneAPI token requests rate limited: sleeping for {r} seconds.")
            time.sleep(r)
            continue
        if response.status_code >= 500:
            failures += 1
            logging.info(f"Error requesting a OneAPI token: HTTP {response.status_code}")
            wait_before_retry(failures, http_settings,
                              requests.exceptions.HTTPError(f"{response.status_code}", response=response))
            continue
        break
    try:
        response.raise_for_status()
    except requests.exceptions.HTTPError as err:
        logging.info(f"Error requesting a OneAPI token: {err}")
        log_http_error(response)
        raise
    try:
        token = response.json()['access_token']
    except (ValueError, KeyError, TypeError):
        log_http_error(response)
        raise RuntimeError("The ZIdentity token endpoint answered without an access_token") from None
    if not isinstance(token, str) or not token:
        raise RuntimeError("The ZIdentity token endpoint answered with an empty access_token")
    return token


def zs_logout(token):
    """Deletes the authenticated session to cleanup resources (legacy sign-in only)

    A logout activates this admin's pending changes (callers check /status
    first). OneAPI has no session, so with auth_method = zidentity nothing is sent.
    token: Zscaler API Auth token
    returns: HTTP response status, or None when there is no session to end
    """
    if not HAS_SESSION:
        return None
    logging.info(f"Logging out user {masked(zs_username)} from Zscaler API")
    url = f"{zia_api_base}/authenticatedSession"
    headers = {'Content-Type': 'application/json',
               'cache-control': "no-cache",
               'cookie': "JSESSIONID=" + str(token)}
    response = requests.delete(url=url, headers=headers, auth=keep_headers, timeout=http_settings.timeout)
    try:
        response.raise_for_status()
        logging.info("Successfully logged out from Zscaler API")
    except requests.exceptions.HTTPError as err:
        logging.info(f"Error logging out from Zscaler API: {err}")
        log_http_error(response)
        raise
    return response.status_code

