"""
zscaler.py
Methods for working with relevant Zscaler API endpoints
"""
import collections
import logging
import configparser
import re
import requests
import time
import json
import math
from urllib.parse import urlsplit
import auth.auth as auth
from auth.auth import auth_header, keep_headers, zs_auth, zs_logout
from zscaler import lookup_cache, run_state
from util.util import (ConfigError, config_flag, increment, load_http_settings, log_http_error,
                       retry_after_seconds, wait_before_retry, whole_number, write_data, write_rejected)


config = configparser.ConfigParser(interpolation=None)
config.read('config.ini')
zs_config = config['ZSCALER']
DEFAULT_CATEGORY_NAME = "CrowdStrike"


def _category_name(section):
    """Read the optional [ZSCALER] category_name; blank means the default."""
    raw = section.get('category_name')
    return raw.strip() if raw and raw.strip() else DEFAULT_CATEGORY_NAME


# [ZSCALER] category_name (default CrowdStrike): the custom URL category the bridge
# keeps. A changed name means a new category; the old one is left as it is.
zs_url_category = _category_name(zs_config)
# The URL the category is created with. It stays in the category and is never
# part of the content that a run removes.
SEED_URL = run_state.SEED_URL
log_config = config['LOG']
data_log = whole_number(log_config, 'log_indicators', 'LOG')
# Timeouts and retry limits from the optional [HTTP] section of config.ini.
http_settings = load_http_settings(config)
# Failures that are retried with backoff up to http_settings.max_retries. A
# response cut off mid-body (ChunkedEncodingError) is retried too: ADD_TO_LIST
# and REMOVE_FROM_LIST are idempotent, and every PUT echoes the whole category.
TRANSIENT_ERRORS = (requests.exceptions.ConnectionError, requests.exceptions.Timeout,
                    requests.exceptions.ChunkedEncodingError)
# New sessions to try for one request before giving up. If ZIA still refuses a
# fresh session, retrying won't help (role revoked, IP allowlist changed, ...).
MAX_AUTH_RETRIES = 3
# 409 (a conflicting edit, per ZIA's API docs; not seen in probes) clears on its
# own. It is retried every 10 s, independent of the [HTTP] retry settings: with
# max_retries=0 a single 409 would otherwise stop a run halfway through a push.
# (It used to be retried every 10 s with no limit.)
CONFLICT_RETRY_SECONDS = 10
MAX_CONFLICT_RETRIES = 30
# Total seconds one request may wait on 429 Retry-After before the run stops.
MAX_RATE_LIMIT_WAIT_SECONDS = 3600
# Seconds between /urlLookup calls: 360 calls an hour, under the 400 per hour
# that ZIA documents for this endpoint, with room for retries. A 429 is still
# honored. The fixed 60 s used before made 1,000 URLs take 10 minutes and the
# 275,000 maximum about 46 hours.
DEFAULT_LOOKUP_INTERVAL_SECONDS = 10.0


def _lookup_interval(section):
    """Read the optional [ZSCALER] lookup_interval (seconds, 0 or more)."""
    raw = section.get('lookup_interval')
    if raw is None or not raw.strip():
        return DEFAULT_LOOKUP_INTERVAL_SECONDS
    try:
        value = float(raw)
    except ValueError:
        value = -1.0
    if not math.isfinite(value) or value < 0:
        raise ConfigError("config.ini [ZSCALER] lookup_interval must be a number of seconds, 0 or more")
    return value


LOOKUP_INTERVAL_SECONDS = _lookup_interval(zs_config)
# [ZSCALER] skip_zscaler_flagged (default true): skip URLs that /urlLookup says
# Zscaler already flags, since Zscaler's own threat categories cover them when
# the tenant's policy blocks those categories. false pushes every indicator and
# makes no lookups.
SKIP_ZSCALER_FLAGGED = config_flag(zs_config, 'skip_zscaler_flagged', True, 'ZSCALER')
# [ZSCALER] lookup_cache_days (default 7; 0 disables): see lookup_cache.py.
LOOKUP_CACHE_DAYS = lookup_cache.ttl_days(zs_config)
# URLs per PUT /urlCategories (unchanged from before). Every PUT echoes the whole
# category back, so fewer, larger PUTs also mean less data. A 400 that names
# its offenders costs one extra PUT; one that doesn't is found by halving, in
# about 13 steps per offender at this size.
PUT_CHUNK_SIZE = 5000
# Budget, per push_indicators call, for PUTs that ZIA refuses without naming the
# URL (400 "URLs must not contain HTML content", any unrecognized 400, or a 406
# from the API firewall). Past it, a failing chunk is set aside whole and counted
# as "unisolated", and the run is degraded. 406s have a smaller budget because
# each one resends script-like content to the firewall; it still isolates two
# offenders in a full chunk (about 14 refusals each).
MAX_UNNAMED_REJECTIONS = 400
MAX_WAF_REJECTIONS = 2 * (math.ceil(math.log2(PUT_CHUNK_SIZE)) + 1)
# ZIA allows about one urlCategories write per second per admin.
PUT_INTERVAL_SECONDS = 1
# The largest category replace_without() replaces (URLs it holds afterwards). A
# full replace sends the whole list in one PUT, which can't be split up and is
# sent once. This one was tested live at the cap: replace_without() on a
# 10,002-URL category took 22.7 s (the default read timeout is 120 s), and ZIA
# kept every other field (scripts/probe_replace.py). Above it, refused stale
# entries stay, as before.
MAX_REPLACE_URLS = 10000
INVALID_URLS_RE = re.compile(r"^Invalid urls \[(.*)\]$", re.DOTALL)
# Writes in this process that ZIA may have applied: accepted ones, and ones whose
# outcome is unknown (timeout, 5xx, a 2xx without a JSON body). A run that fails
# can then tell whether it may have left changes pending (see intelbridge).
writes_maybe_applied = 0
# True while a run must not change anything in ZIA (--dry-run, --preflight): _send
# then refuses every request but reads (GETs and URL lookups) before it is sent.
# Signing in and out (auth.py) still work.
READ_ONLY = False
QUOTA_FULL_RE = re.compile(r"url limit of (\d+)\. With the addition of (\d+) new urls, "
                           r"the url count would become (\d+)")


def _note_write():
    global writes_maybe_applied
    writes_maybe_applied += 1


def _send_write(method, url, headers, token, idempotent=True, **kwargs):
    """_send for a request that changes the configuration, counting it if it may have applied.

    Every attempt that ends in a connection error, a timeout or a 5xx may have been
    applied, even when a retry is then refused; _send counts those. A 2xx counts
    here. A request that is not idempotent (creating the category) is not retried
    after such an attempt, so it can't be applied twice.
    """
    response, token = _send(method, url, headers, token, write=True, idempotent=idempotent, **kwargs)
    if 200 <= response.status_code < 300:
        _note_write()
    return response, token


def _path(url):
    """The path of a request URL, for log messages."""
    return urlsplit(url).path


def _refuse_writes_if_read_only(method, url):
    """Raise, before anything is sent, for a request that isn't a read while READ_ONLY is set."""
    if READ_ONLY and method != "GET" and not (method == "POST" and _path(url).endswith("/urlLookup")):
        raise RuntimeError(f"[Zscaler API] Not sending {method} {_path(url)}: this run must not change "
                           f"anything in ZIA.")


def _send_once(method, path, token, write=False, **kwargs):
    """One ZIA request, sent once: no retries, and no new session on a 401.

    For --preflight's checks, and the full replace (replace_without). A check
    that the admin may not make must not open more sessions: each one left behind
    expires, and its expiry can activate pending changes.
    write - True for a request that changes the configuration: an attempt that may
            have applied (a 2xx, a 5xx, no reply) is counted in writes_maybe_applied
    returns: the response
    """
    url = f"{auth.zia_api_base}{path}"
    _refuse_writes_if_read_only(method, url)
    headers = {'content-type': 'application/json', 'cache-control': 'no-cache',
               'User-Agent': 'Zscaler-FalconX-Intel-Bridge-v2', **auth_header(token)}
    try:
        response = requests.request(method, url, headers=headers, allow_redirects=False, auth=keep_headers,
                                    timeout=http_settings.timeout, **kwargs)
    except TRANSIENT_ERRORS:
        if write:
            _note_write()
        raise
    if write and (200 <= response.status_code < 300 or response.status_code >= 500):
        _note_write()
    return response


def check_lookup(token):
    """For --preflight: the HTTP status /urlLookup answers for one URL (the seed)."""
    return _send_once("POST", "/urlLookup", token, data=json.dumps([SEED_URL])).status_code


def read_admin_role(token, login_name):
    """For --preflight: this admin's role, where the admin may read administrator management.

    The admin is found in GET /adminUsers by its login name (matched here, so the
    name isn't sent in a query string), and its role in GET /adminRoles/lite.
    On the tenant tested, /adminRoles/lite returned each role's id and name but
    no permission fields, so preflight reports the role as not checked (SKIP).

    returns: (the role's fields, with the admin's own isAuditor as 'adminIsAuditor', None)
             or (None, why the role couldn't be read)
    """
    users = _send_once("GET", "/adminUsers?includeAuditorUsers=true&includeAdminUsers=true&pageSize=1000", token)
    if users.status_code != 200:
        return None, f"GET /adminUsers answered HTTP {users.status_code}"
    try:
        me = [u for u in users.json() or [] if isinstance(u, dict)
              and str(u.get('loginName', '')).lower() == login_name.lower()]
    except (ValueError, TypeError):
        return None, "GET /adminUsers answered with something other than a list"
    if not me or not isinstance(me[0].get('role'), dict):
        return None, "this admin, or its role, isn't in the GET /adminUsers reply"
    roles = _send_once("GET", "/adminRoles/lite", token)
    if roles.status_code != 200:
        return None, f"GET /adminRoles/lite answered HTTP {roles.status_code}"
    try:
        role = next((r for r in roles.json() or [] if isinstance(r, dict) and r.get('id') == me[0]['role'].get('id')),
                    None)
    except (ValueError, TypeError):
        return None, "GET /adminRoles/lite answered with something other than a list"
    if role is None:
        return None, "this admin's role isn't in the GET /adminRoles/lite reply"
    return {**role, 'adminIsAuditor': me[0].get('isAuditor')}, None


def _send(method, url, headers, token, write=False, idempotent=True, **kwargs):
    """Send one ZIA API request, retrying the responses that a retry can fix.

    - Connection errors, timeouts, truncated bodies and 5xx: the [HTTP] backoff.
    - 409 (edit lock): every 10 s, up to MAX_CONFLICT_RETRIES times.
    - 429: wait for Retry-After, up to MAX_RATE_LIMIT_WAIT_SECONDS in total.
    - 401 and 412: sign in again, at most MAX_AUTH_RETRIES times. A legacy API
      session ends after the tenant's API session timeout (300 s of inactivity
      on the tested tenant) and then answers 401 SESSION_NOT_VALID. A refused
      OneAPI token answers 401 (an expired one, after 24 hours, wasn't seen).
    Redirects are not followed; a 3xx is returned like any other status.

    Args:
        method: HTTP method.
        url: Absolute request URL.
        headers: Request headers; the auth header is updated in place on re-auth.
        token: The current token (a JSESSIONID, or a OneAPI access token).
        write: True for a request that changes the configuration: attempts that
            may have been applied are counted (see _send_write).
        idempotent: False to raise instead of retrying after a connection error,
            timeout or 5xx, which the request may have survived.
        **kwargs: Passed through to requests.request (for example data=).

    Returns:
        (response, token): the first response that is not retried, and the
        token that is valid now.

    Raises:
        requests.exceptions.RequestException: When retries are used up.
        RuntimeError: When fresh sessions keep being refused or a rate limit
            does not clear.
    """
    _refuse_writes_if_read_only(method, url)
    failures = 0
    conflicts = 0
    auth_retries = 0
    rate_limited_for = 0
    while True:
        try:
            response = requests.request(method, url, headers=headers, allow_redirects=False, auth=keep_headers,
                                        timeout=http_settings.timeout, **kwargs)
        except TRANSIENT_ERRORS as err:
            if write:
                _note_write()
            if not idempotent:
                raise
            failures += 1
            logging.info(f"[Zscaler API] {method} {_path(url)} connection error: {err}")
            wait_before_retry(failures, http_settings, err)
            continue
        status = response.status_code
        if status == 429:
            r = retry_after_seconds(response) + 1
            rate_limited_for += r
            if rate_limited_for > MAX_RATE_LIMIT_WAIT_SECONDS:
                log_http_error(response)
                raise RuntimeError(f"[Zscaler API] {_path(url)} still rate limited after "
                                   f"{MAX_RATE_LIMIT_WAIT_SECONDS} s; giving up.")
            logging.info(f"[Zscaler API] Rate limit reached: Sleeping for {r} seconds.")
            time.sleep(r)
            continue
        if status == 409:
            conflicts += 1
            if conflicts > MAX_CONFLICT_RETRIES:
                log_http_error(response)
                raise requests.exceptions.HTTPError(f"409 from {_path(url)} after "
                                                    f"{MAX_CONFLICT_RETRIES} retries", response=response)
            logging.info(f"[Zscaler API] 409 (edit lock) from {_path(url)}: retrying in "
                         f"{CONFLICT_RETRY_SECONDS} seconds ({conflicts}/{MAX_CONFLICT_RETRIES}).")
            time.sleep(CONFLICT_RETRY_SECONDS)
            continue
        if status >= 500:
            if write:
                _note_write()
            error = requests.exceptions.HTTPError(f"{status} from {_path(url)}", response=response)
            if not idempotent:
                log_http_error(response)
                raise error
            failures += 1
            logging.info(f"[Zscaler API] {method} {_path(url)} returned {status}; retrying.")
            wait_before_retry(failures, http_settings, error)
            continue
        if status in (401, 412):
            auth_retries += 1
            if auth_retries > MAX_AUTH_RETRIES:
                log_http_error(response)
                raise RuntimeError(f"[Zscaler API] {status} from {_path(url)} after "
                                   f"{MAX_AUTH_RETRIES} new {'sessions' if auth.HAS_SESSION else 'tokens'}; "
                                   f"giving up.")
            logging.info(f"[Zscaler API] {status} ({'session ended' if auth.HAS_SESSION else 'token refused'}): "
                         f"signing in again "
                         f"({auth_retries}/{MAX_AUTH_RETRIES}).")
            token = zs_auth()
            headers.update(auth_header(token))
            continue
        return response, token

def _without_seed(urls):
    """The category's URLs except the seed. ZIA does not keep insertion order, so
    the seed is not necessarily first (urls[1:] used to drop an arbitrary URL)."""
    return [u for u in urls if u != SEED_URL]


def refresh_token():
    """Refreshes Zscaler API Auth token
    returns: Zscaler API Auth token
    """
    return zs_auth()

def category_content(c):
    """The parts of a category object that the sync uses."""
    urls = c.get('urls') or []
    return {'urls': _without_seed(urls), 'dbCategorizedUrls': c.get('dbCategorizedUrls') or [],
            'has_seed': SEED_URL in urls}


def validate_category(token, create=True):
    """Finds the configured URL category, creating it if it doesn't exist.

    The category's ID comes from GET /urlCategories/lite, then its URLs from
    GET /urlCategories/{id}. The previous GET /urlCategories?customOnly=true
    downloaded every custom category with all of its URLs: 800 KB and 4.3 s
    measured for one 20,000-URL category.

    token - Zscaler API Auth token
    create - False to return (None, token) instead of creating a missing category
    returns: ({'id', 'content': {'urls', 'dbCategorizedUrls', 'has_seed', 'created'?}},
              current token)
    """
    logging.info(f"Confirming URL category {zs_url_category} exists")
    headers = {'content-type': 'application/json',
               'cache-control': 'no-cache',
               'User-Agent' :'Zscaler-FalconX-Intel-Bridge-v2',
               **auth_header(token)}
    response, token = _send("GET", f"{auth.zia_api_base}/urlCategories/lite", headers, token)
    try:
        response.raise_for_status()
    except requests.exceptions.HTTPError as err:
        logging.info(f"[Zscaler API] URL Category validation error: {err}")
        log_http_error(response)
        raise
    match = [c for c in response.json() or [] if c.get('configuredName') == zs_url_category]
    if not match:
        return create_catagory(token) if create else (None, token)
    category_id = match[0]['id']
    content, token = read_category(token, category_id)
    if zs_url_category != DEFAULT_CATEGORY_NAME and not content['has_seed']:
        # The bridge replaces a category's URLs with the feed: pointed at a category
        # made for something else (even an empty one: its rules would apply to the
        # feed), its first trusted pull would remove every entry. Categories the
        # bridge creates hold the seed URL, and it never removes it. (Under the
        # default name, older versions' categories, which can have lost the seed,
        # are adopted.)
        raise RuntimeError(f"config.ini [ZSCALER] category_name = {zs_url_category}: that category exists "
                           f"and the bridge didn't create it (it doesn't hold the seed URL {SEED_URL}, which "
                           f"every category the bridge creates holds). The bridge replaces a category's URLs "
                           f"with the Falcon feed, so it won't use one made for something else: choose a name "
                           f"no other category has. If the category is meant for the bridge, add {SEED_URL} "
                           f"to it in the ZIA Admin Portal.")
    logging.info(f"Validated URL category {zs_url_category}")
    return {'id': category_id, 'content': content}, token


def read_category(token, category_id):
    """The category's current content ({'urls', 'dbCategorizedUrls', 'has_seed'}) and the current token."""
    headers = {'content-type': 'application/json', 'cache-control': 'no-cache',
               'User-Agent' :'Zscaler-FalconX-Intel-Bridge-v2',
               **auth_header(token)}
    response, token = _send("GET", f"{auth.zia_api_base}/urlCategories/{category_id}", headers, token)
    try:
        response.raise_for_status()
    except requests.exceptions.HTTPError as err:
        logging.info(f"[Zscaler API] URL Category read error: {err}")
        log_http_error(response)
        raise
    return category_content(response.json()), token


# Fields of a category that change with every write or count its URLs: not
# compared after a full replace (fields_changed).
VOLATILE_FIELDS = frozenset({'urls', 'lastUpdated', 'editedBy', 'customUrlsCount', 'urlsRetainingParentCategoryCount',
                             'customIpRangesCount', 'ipRangesRetainingParentCategoryCount'})


def read_category_object(token, category_id):
    """The category as GET /urlCategories/{id} returns it, every field, and the current token."""
    headers = {'content-type': 'application/json', 'cache-control': 'no-cache',
               'User-Agent' :'Zscaler-FalconX-Intel-Bridge-v2',
               **auth_header(token)}
    response, token = _send("GET", f"{auth.zia_api_base}/urlCategories/{category_id}", headers, token)
    response.raise_for_status()
    body = response.json()
    if not isinstance(body, dict):
        raise RuntimeError(f"[Zscaler API] GET /urlCategories/{category_id} answered without a category")
    return body, token


def fields_changed(before, after):
    """The fields of `before` (a category as read before a full replace) that `after` doesn't have as they were.

    Lists compare in any order. Empty fields of `before` aren't compared, since ZIA
    may leave them out of a reply.
    """
    def norm(value):
        return sorted(json.dumps(v, sort_keys=True) for v in value) if isinstance(value, list) else value
    return sorted(k for k, v in before.items()
                  if k not in VOLATILE_FIELDS and v not in (None, "", [], {}) and norm(after.get(k)) != norm(v))


def replace_without(token, category_id, drop):
    """Take `drop` out of the category with one PUT of its whole list, without an `action`.

    For stale entries that REMOVE_FROM_LIST refuses: it validates them like an ADD,
    so entries an older version stored in forms ZIA now refuses (HTML entities,
    backslashes, schemes) can't be removed with it. A PUT without an action
    replaces the category's URLs with the list it sends (scripts/FINDINGS.md,
    probe_batch2). The body is the category as read just before, every field as it
    is, with only the URLs in `drop` taken out of `urls`. Nothing is sent if the
    seed URL is missing, or if the list would hold more than MAX_REPLACE_URLS.

    The GET and the PUT are each sent once (_send_once): no retries and no new
    session. The body is a snapshot: sent again after a wait (429, 409, 5xx) it
    would undo whatever was written to the category meanwhile, since concurrent
    writers were seen to get no conflict. Whatever fails leaves the entries for a
    later run. An edit that lands between the GET and the PUT is still lost.

    token - Zscaler API Auth token (not renewed here)
    category_id - the category's ID
    drop - URLs to take out (the seed URL never is)
    returns: {'taken': the URLs the reply shows gone, 'why': why fewer or none were
              taken (None if all were), 'before': the category as read, once the PUT is sent}
    """
    result = {'taken': [], 'why': None, 'before': None}
    path = f"/urlCategories/{category_id}"
    try:
        response = _send_once("GET", path, token)
        category = response.json() if response.status_code == 200 else None
    except (requests.exceptions.RequestException, ValueError) as err:
        result['why'] = f"reading the category failed ({type(err).__name__}: {err})"
        return result
    if not isinstance(category, dict):
        result['why'] = f"reading the category answered HTTP {response.status_code} without a category"
        return result
    current = category.get('urls') or []
    gone = set(drop) - {SEED_URL}
    removing = [u for u in current if u in gone]
    if not removing:
        return result
    if SEED_URL not in current:
        result['why'] = "the category's seed URL is missing"
        return result
    keep = [u for u in current if u not in gone]
    if len(keep) > MAX_REPLACE_URLS:
        result['why'] = (f"the category holds {len(keep)} URLs without them, more than the {MAX_REPLACE_URLS} a "
                         f"full replace is used for")
        return result
    logging.info(f"[Zscaler API] Replacing the category's list of {len(current)} URLs with the same list "
                 f"without {len(removing)} stale entries that ZIA refused to remove.")
    result['before'] = category
    try:
        response = _send_once("PUT", path, token, write=True, data=json.dumps({**category, 'urls': keep}))
    except requests.exceptions.RequestException as err:
        result['why'] = f"the replace got no reply ({type(err).__name__}: {err})"
        return result
    finally:
        time.sleep(PUT_INTERVAL_SECONDS)
    if not 200 <= response.status_code < 300:
        log_http_error(response)
        result['why'] = f"ZIA answered HTTP {response.status_code} {_error_message(response)[:200]}"
        return result
    try:
        echo = response.json()
    except ValueError:
        echo = None
    if not isinstance(echo, dict) or not isinstance(echo.get('urls'), list):
        result['why'] = f"ZIA answered HTTP {response.status_code} without the category's URL list"
        return result
    still = set(echo['urls']) & set(removing)
    result['taken'] = [u for u in removing if u not in still]
    if still:
        result['why'] = f"{len(still)} of them were still in the category afterwards"
    return result


def get_status(token):
    """The activation status /status reports ("ACTIVE", "PENDING", ...) and the current token.

    It is tenant-wide: on the test tenant it showed another identity's pending
    changes (an API client's to the legacy admin, and the other way round).
    """
    headers = {'content-type': 'application/json', 'cache-control': 'no-cache',
               'User-Agent': 'Zscaler-FalconX-Intel-Bridge-v2', **auth_header(token)}
    response, token = _send("GET", f"{auth.zia_api_base}/status", headers, token)
    response.raise_for_status()
    return (response.json() or {}).get('status'), token


def get_remaining_quota(token):
    """How many more custom URLs the tenant can hold, and the current token.

    None when ZIA answers but the quota can't be read (an error status or an
    unreadable body). Connection errors and 5xx that outlast the retries raise,
    like any other call.
    """
    headers = {'content-type': 'application/json', 'cache-control': 'no-cache',
               'User-Agent': 'Zscaler-FalconX-Intel-Bridge-v2', **auth_header(token)}
    response, token = _send("GET", f"{auth.zia_api_base}/urlCategories/urlQuota", headers, token)
    if not response.ok:
        logging.warning(f"[Zscaler API] Could not read the URL quota (HTTP {response.status_code}).")
        return None, token
    try:
        remaining = (response.json() or {}).get('remainingUrlsQuota')
        return (int(remaining) if remaining is not None else None), token
    except (ValueError, TypeError, AttributeError):
        logging.warning("[Zscaler API] Unreadable URL quota response; continuing without a quota budget.")
        return None, token


def create_catagory(token):
    """Posts to Zscaler API to create a new URL category with the configured name
    token - Zscaler API Auth token
    returns: (new category id and content, current Zscaler API Auth token)
    """
    logging.info(f"Creating URL category {zs_url_category}")
    url = f"{auth.zia_api_base}/urlCategories"
    headers = {'content-type': "application/json",
               'cache-control': "no-cache",
               'User-Agent' :'Zscaler-FalconX-Intel-Bridge-v2',
               **auth_header(token)}
    # No "id": ZIA assigns it, and rejects an integer id with
    # 400 "Request body is invalid." (issue #40).
    payload = {
            "configuredName": zs_url_category,
            "customCategory": "true",
            "superCategory": "USER_DEFINED",
            "urls": [SEED_URL]
        }
    # The new category is a pending change: if the run stops before activating it,
    # the next run must recognize it as this bridge's own (run_state). The record is
    # dropped again when the create certainly didn't apply.
    writes_before = writes_maybe_applied
    run_state.mark_started(None)
    try:
        response, token = _send_write("POST", url, headers, token, idempotent=False, data=json.dumps(payload))
        response.raise_for_status()
    except Exception as err:
        logging.info(f"[Zscaler API] URL Category creation error: {err}")
        if isinstance(err, requests.exceptions.HTTPError) and err.response is not None:
            log_http_error(err.response)
        if writes_maybe_applied == writes_before:
            run_state.mark_finished()  # refused or never sent: nothing was created
        raise
    c = response.json()
    run_state.mark_started(c['id'], created=True)
    return {'id': c['id'], 'content': {**category_content(c), 'created': True}}, token

def split_indicators(indicators):
    """Splits a large list of indicators into chunks of 100 for URL lookup
    indicators: list of indicators
    returns: list of lists of indicators
    """
    chunks = [indicators[i:i + 100] for i in range(0, len(indicators), 100)]
    return chunks

def _lookup_key(url):
    """How /urlLookup echoes a URL back: lower-cased, without a trailing "/"
    (observed live: technoseal.co/ comes back as technoseal.co)."""
    return url.lower().rstrip("/")


def lookup_verdicts(items, sent):
    """Whether each sent URL is flagged, from one /urlLookup response.

    A URL is flagged when Zscaler returns a non-empty
    urlClassificationsWithSecurityAlert for it. Response items are matched to the
    sent URLs by _lookup_key, because /urlLookup echoes URLs lower-cased and
    without a trailing "/". A sent URL with no usable item is not flagged, so a
    short or malformed response never makes an indicator disappear. (The old bare
    except dropped items without the alert key, logging only the exception type.)

    items - /urlLookup response (a list of dicts)
    sent - the URLs that were looked up
    returns: {sent URL: flagged}
    """
    flagged_keys = set()
    seen_keys = set()
    if type(items) is list:
        for item in items:
            url = item.get('url') if isinstance(item, dict) else None
            if not url:
                continue
            seen_keys.add(_lookup_key(url))
            if item.get('urlClassificationsWithSecurityAlert'):
                flagged_keys.add(_lookup_key(url))
    else:
        logging.warning("[Zscaler API] /urlLookup returned a non-list body; treating the chunk as not flagged.")
    verdicts = {u: _lookup_key(u) in flagged_keys for u in sent}
    missing = sum(1 for u in sent if _lookup_key(u) not in seen_keys)
    if missing and type(items) is list:
        logging.info(f"[Zscaler API] {missing} URL(s) missing from the /urlLookup response; treating them as not flagged.")
    return verdicts


def look_up_indicators(indicators, token):
    """Drops the indicators that Zscaler already flags (see SKIP_ZSCALER_FLAGGED).

    Verdicts younger than LOOKUP_CACHE_DAYS come from the lookup cache; the rest
    are looked up in chunks of 100, paced by LOOKUP_INTERVAL_SECONDS. A chunk that
    the lookup refuses (400) counts as not flagged: it is pushed anyway, and
    put_chunks sets aside any URL that ZIA really refuses. (It used to be dropped,
    losing up to 100 indicators.)

    indicators: list of canonical URLs
    token - Zscaler Auth token
    returns: (indicators to push in the same order, number skipped as flagged, current token)
    """
    if not SKIP_ZSCALER_FLAGGED:
        logging.info("[Zscaler API] skip_zscaler_flagged = false: pushing every indicator, no lookups.")
        return {'urls': list(indicators)}, 0, token
    cache = lookup_cache.load(LOOKUP_CACHE_DAYS)
    to_check = [u for u in dict.fromkeys(indicators) if u not in cache]
    logging.info(f"[Zscaler API] Beginning URL look up loop: {len(to_check)} to look up, "
                 f"{len(indicators) - len(to_check)} from the lookup cache")
    url =  f"{auth.zia_api_base}/urlLookup"
    headers = {'content-type': "application/json",
               'cache-control': "no-cache",
               'User-Agent': 'Zscaler-FalconX-Intel-Bridge-v2',
               **auth_header(token)}
    chunks = split_indicators(to_check)
    print(f"{'='*20}Zscaler API URL Lookup{'='*20}")
    progress = [0, 0, len(chunks), "Looking up URLs in indicator chunk"]
    now = int(time.time())
    try:
        for n, chunk in enumerate(chunks):
            if n:
                time.sleep(LOOKUP_INTERVAL_SECONDS)
            response, token = _send("POST", url, headers, token, data=json.dumps(chunk))
            if response.status_code == 400:
                logging.info("[Zscaler API] 400 Bad Request: One or more indicators in this chunk are incompatible with the URL look-up API. Pushing the chunk without a lookup.")
                progress = increment(progress, len(chunk))
                continue  # not cached: looked up again next run
            try:
                response.raise_for_status()
            except requests.exceptions.HTTPError as err:
                logging.info(f"[Zscaler API] URL Lookup Error: {err}")
                log_http_error(response)
                raise
            try:
                items = response.json()
            except ValueError:
                items = None
            for u, flagged in lookup_verdicts(items, chunk).items():
                cache[u] = {'flagged': flagged, 'checked': now}
            progress = increment(progress, len(chunk))
    finally:
        # Keep what was learned even if the run stops part way.
        lookup_cache.save(cache, LOOKUP_CACHE_DAYS)
    print(f"{'='*29}DONE{'='*29}")
    flagged = [u for u in indicators if cache.get(u, {}).get('flagged')]
    logging.info(f"urlClassificationsWithSecurityAlert qty:{len(flagged)} ")
    if flagged:
        write_rejected("urlClassificationsWithSecurityAlert known by zscaler", flagged)
    flagged = set(flagged)
    return {'urls': [u for u in indicators if u not in flagged]}, len(flagged), token

def push_indicators(token, category, indicators, deleted):
    """Pushes new indicators to the Zscaler API
    token - Zscaler API Auth token
    category - Entity ID of Zscaler URL Category
    indicators - list of indicators to be pushed
    deleted - boolean for new or deleted indicators
    returns: (counts from put_chunks, current Zscaler API Auth token)
    """
    action = "ADD_TO_LIST" if not deleted else "REMOVE_FROM_LIST"
    url = f"{auth.zia_api_base}/urlCategories/{category}?action={action}"
    headers = {'content-type': "application/json",
               'cache-control': "no-cache",
               'User-Agent' :'Zscaler-FalconX-Intel-Bridge-v2',
               **auth_header(token)}
    progress = [0, 0, math.ceil(len(indicators['urls']) / PUT_CHUNK_SIZE), "Posting URLs in indicator chunk"]
    print(f"{'='*22 if deleted else '='*22}"
          f"{'Removing Old' if deleted else 'Posting New'}* URL's"
          f"{'='*21 if deleted else '='*22}")
    counts, token = put_chunks(indicators, url, headers, progress, token)
    print(f"{'='*29}DONE{'='*29}")
    if data_log == 1:
        write_data(indicators, deleted)
    return counts, token

def _error_message(response):
    """The "message" of a ZIA JSON error body, or the raw body text."""
    try:
        body = response.json()
    except ValueError:
        return response.text or ""
    if isinstance(body, dict):
        return str(body.get("message", ""))
    return response.text or ""


def _named_invalid_urls(message, chunk):
    """The URLs of `chunk` that a 400 "Invalid urls [a, b, ...]" message names.

    ZIA lists the offenders comma-separated inside the brackets. A URL counts as
    named only if it appears there whole, between separators. Longer URLs are
    matched first and their text removed, so a URL that itself contains ", "
    can't make a shorter URL look named. If nothing matches, the caller falls
    back to halving the chunk.
    """
    match = INVALID_URLS_RE.match(message.strip())
    if not match:
        return []
    remaining = ", " + match.group(1) + ", "
    named = []
    for u in sorted(set(chunk), key=len, reverse=True):
        token = ", " + u + ", "
        if token in remaining:
            named.append(u)
            remaining = remaining.replace(token, ", ", 1)
    return named


def _quota_room(message):
    """How many more URLs fit, from a 403 "Exceeded the overall url limit" message, or None."""
    match = QUOTA_FULL_RE.search(message)
    if not match:
        return None
    limit, adding, would_be = (int(g) for g in match.groups())
    return max(0, limit - (would_be - adding))


def empty_counts():
    """The counts put_chunks returns, all zero."""
    return {'pushed': 0, 'rejected': 0, 'unisolated': 0, 'quota_skipped': 0,
            'rejected_urls': [], 'skipped_urls': []}


def put_chunks(indicators, url, headers, progress, token):
    """Helper function for push_indicators that makes requests and tracks progress

    One URL that ZIA refuses fails the whole PUT, so a refused chunk is narrowed
    down instead of dropped:
    - 400 "Invalid urls [...]" names the offenders. They are set aside and the
      rest of the chunk is sent again.
    - 400 "URLs must not contain HTML content", any other 400, or a 406 from
      the API firewall names nothing. The chunk is split in half and each half
      sent, down to single URLs. Past this call's budget (MAX_UNNAMED_REJECTIONS,
      MAX_WAF_REJECTIONS), a failing chunk is set aside whole and counted as
      "unisolated".
    - 403 "Exceeded the overall url limit": the custom URL quota is full. The
      URLs that still fit are sent; the rest are skipped and counted.
    A PUT counts as accepted only with a 2xx and a JSON object body. Set-aside and
    skipped URLs are written to the rejected log and returned, so the caller can
    retry the skipped ones once removals have made room.

    indicators - {'urls': [...]}
    url - Zscaler API URL (with ?action=ADD_TO_LIST or ?action=REMOVE_FROM_LIST)
    headers - headers for HTTP request
    progress - progress object
    token - Zscaler API Auth token
    returns: ({'pushed', 'rejected', 'unisolated', 'quota_skipped': counts,
               'rejected_urls', 'skipped_urls': lists}, current token)
    """
    removing = "REMOVE_FROM_LIST" in url
    urls = indicators['urls']
    queue = collections.deque(urls[i:i + PUT_CHUNK_SIZE] for i in range(0, len(urls), PUT_CHUNK_SIZE))
    counts = empty_counts()
    unnamed_rejections = 0
    waf_rejections = 0

    def set_aside(rejected, why, unisolated=False):
        counts['rejected'] += len(rejected)
        counts['rejected_urls'] += rejected
        if unisolated:
            counts['unisolated'] += len(rejected)
        verb = "could not remove (still in the category)" if removing else "rejected by ZIA"
        if unisolated:
            verb += " as part of a chunk (the offending URL was not isolated)"
        logging.warning(f"[Zscaler API] Set aside {len(rejected)} URL(s), {verb}: {why}")
        write_rejected(f"{verb}: {why}", rejected)

    while queue:
        chunk = queue.popleft()
        payload = {"customCategory": "true",
                   "superCategory": "USER_DEFINED",
                   "urls": chunk,
                   "configuredName": zs_url_category
        }
        response, token = _send_write("PUT", url, headers, token, data=json.dumps(payload))
        time.sleep(PUT_INTERVAL_SECONDS)
        status = response.status_code
        if 200 <= status < 300:
            try:
                accepted = isinstance(response.json(), dict)
            except ValueError:
                accepted = False
            if not accepted:
                log_http_error(response)
                raise RuntimeError(f"[Zscaler API] HTTP {status} from {_path(url)} without a JSON body; "
                                   f"not counting it as accepted.")
            counts['pushed'] += len(chunk)
            progress = increment(progress, len(chunk))
            continue
        message = _error_message(response)
        if status == 403 and not removing and _quota_room(message) is not None:
            room = _quota_room(message)
            if 0 < room < len(chunk):
                logging.warning(f"[Zscaler API] The custom URL quota has room for {room} more URLs; "
                                f"sending those and skipping the rest.")
                rest = chunk[room:] + [u for c in queue for u in c]
                queue.clear()
                queue.append(chunk[:room])
            else:
                rest = chunk + [u for c in queue for u in c]
                queue.clear()
            counts['quota_skipped'] += len(rest)
            counts['skipped_urls'] += rest
            logging.error(f"[Zscaler API] The custom URL quota is full ({message}). "
                          f"Skipping {len(rest)} URLs.")
            write_rejected("custom URL quota full", rest)
            continue
        if status == 400:
            named = _named_invalid_urls(message, chunk)
            if named:
                set_aside(named, message[:200])
                named = set(named)
                rest = [u for u in chunk if u not in named]
                if rest:
                    queue.appendleft(rest)
                continue
        if status in (400, 406):
            unnamed_rejections += 1
            if status == 406:
                waf_rejections += 1
            exhausted = (unnamed_rejections > MAX_UNNAMED_REJECTIONS
                         or (status == 406 and waf_rejections > MAX_WAF_REJECTIONS))
            if len(chunk) == 1 or exhausted:
                set_aside(chunk, f"HTTP {status} {message[:200]}", unisolated=len(chunk) > 1)
                continue
            half = len(chunk) // 2
            queue.appendleft(chunk[half:])
            queue.appendleft(chunk[:half])
            continue
        logging.info(f"[Zscaler API] Push URLs error: HTTP {status}")
        log_http_error(response)
        response.raise_for_status()
        raise RuntimeError(f"[Zscaler API] Unexpected HTTP {status} from {_path(url)}")
    return counts, token


# An activation that ZIA answers with anything but ACTIVE is followed on /status,
# every ACTIVATION_POLL_SECONDS for up to ACTIVATION_WAIT_SECONDS. INPROGRESS is
# ZIA's "Activation queued" (activation-scope probe, 2026-12-08; Zscaler's "Saving
# and Activating Changes"): while another admin or API client has saved changes it
# hasn't activated, the caller's changes are held, not live, until every admin
# with saved changes activates. That is done by hand, or automatically when that
# admin logs out or goes idle: about 330 s after a legacy API session's last
# request in the probe; Zscaler documents 30 minutes for portal admins. The answer
# came in 0.2 s; an activation that isn't queued answered ACTIVE after 2-4 s. The
# first read waits too: /status can still show ACTIVE a few seconds after a write.
ACTIVATION_WAIT_SECONDS = 30
ACTIVATION_POLL_SECONDS = 5


def save_changes(token, logout=True):
    """Posts to Zscaler API to activate changes made in current etl_loop

    The activation counts only once ZIA shows ACTIVE, in its answer or on /status
    within ACTIVATION_WAIT_SECONDS. Only then is the run record dropped; otherwise
    a warning is logged and the record is kept for the next run.

    token - Zscaler API Auth token of the session that made the changes
    logout - False to keep the session for more calls
    returns: (activation response, current token, "ACTIVE" if ZIA showed it, else
              the last status /status showed)
    """
    logging.info("[Zscaler API] Activating changes")
    status_url = f"{auth.zia_api_base}/status"
    save_url = f"{auth.zia_api_base}/status/activate"
    headers = {'content-type': "application/json",
               'cache-control': "no-cache",
               'User-Agent' :'Zscaler-FalconX-Intel-Bridge-v2',
               **auth_header(token)}
    status_response, token = _send("GET", status_url, headers, token)
    try:
        status_response.raise_for_status()
    except requests.exceptions.HTTPError as err:
        logging.info(f"[Zscaler API] Get change status error: {err}")
        log_http_error(status_response)
        raise
    status = status_response.json()
    logging.info(f"[Zscaler API] New change status: {json.dumps(status)}")
    activate_response, token = _send("POST", save_url, headers, token)
    try:
        activate_response.raise_for_status()
    except requests.exceptions.HTTPError as err:
        logging.info(f"[Zscaler API] Activate Changes error: {err}")
        log_http_error(activate_response)
        raise
    activate = activate_response.json()
    answer = activate.get('status') if isinstance(activate, dict) else None
    status, waited = answer, 0
    if answer != "ACTIVE":
        logging.info(f"[Zscaler API] Activation answered {json.dumps(activate)}; waiting up to "
                     f"{ACTIVATION_WAIT_SECONDS} s for /status to show ACTIVE.")
        while waited < ACTIVATION_WAIT_SECONDS:
            time.sleep(ACTIVATION_POLL_SECONDS)
            waited += ACTIVATION_POLL_SECONDS
            status, token = get_status(token)
            if status == "ACTIVE":
                break
    if status == "ACTIVE":
        logging.info(f"[Zscaler API] Changes activated: {json.dumps(activate)}"
                     + (f"; /status shows ACTIVE after {waited} s" if answer != "ACTIVE" else ""))
        # Nothing of this run is pending any more: a record of it would later pass
        # someone else's changes off as the bridge's own.
        run_state.mark_finished()
    else:
        logging.warning(f"[Zscaler API] ZIA answered the activation with {answer or json.dumps(activate)}, and "
                        f"/status still shows {status or 'nothing readable'} after {waited} s: ZIA queues an "
                        f"activation behind other admins' pending changes, so the bridge's changes aren't live "
                        f"yet. They go live when those admins activate or their sessions end. Any run record "
                        f"(state/run_state.json) is kept.")
    # A logout after a queued activation is harmless (activation-scope probe,
    # 2026-12-08): the queued activation survived it, and it pushed nothing live.
    # So it logs out whatever the activation answered.
    if logout:
        try:
            zs_logout(token)
        except Exception as err:
            logging.warning(f"[Zscaler API] Session cleanup failed: {err}")
    return activate, token, status
