"""Hand-written mutants of PR 2's logic (sign-in with a ZIdentity API client through OneAPI), for mutate.py.

Same format as mutants.py: (id and description, file, exact text, replacement).
Applies to main; see mutate.py for how to run it.
"""
AU = 'intelbridge/auth/auth.py'
ZS = 'intelbridge/zscaler/zscaler.py'
IB = 'intelbridge/intelbridge.py'
UT = 'intelbridge/util/util.py'

MUTANTS = [
 # --- which header, which address -------------------------------------------------------------
 ('O01 OneAPI sends a cookie', AU, """    return {'Authorization': "Bearer " + str(token)}""",
  """    return {'cookie': "JSESSIONID=" + str(token)}"""),
 ('O02 legacy also sends a bearer', AU, """        return {'cookie': "JSESSIONID=" + str(token)}""",
  """        return {'cookie': "JSESSIONID=" + str(token), 'Authorization': "Bearer " + str(token)}"""),
 ('O03 OneAPI signs in the legacy way', AU, "    if not HAS_SESSION:\n        return _oneapi_token()\n", ""),
 ('O04 OneAPI sends a logout', AU, "    if not HAS_SESSION:\n        return None\n    logging.info(f\"Logging out", "    logging.info(f\"Logging out"),
 # Anchored on the line before: the same headers line opens get_status and get_remaining_quota too.
 ('O05 _send_once sends a cookie', ZS,
  "    _refuse_writes_if_read_only(method, url)\n    headers = {'content-type': 'application/json', 'cache-control': 'no-cache',\n               'User-Agent': USER_AGENT, **auth_header(token)}",
  "    _refuse_writes_if_read_only(method, url)\n    headers = {'content-type': 'application/json', 'cache-control': 'no-cache',\n               'User-Agent': USER_AGENT, 'cookie': \"JSESSIONID=\" + str(token)}"),
 ('O06 category list sends a cookie', ZS,
  "               **auth_header(token)}\n    response, token = _send(\"GET\", f\"{auth.zia_api_base}/urlCategories/lite\"",
  "               'cookie': \"JSESSIONID=\" + str(token)}\n    response, token = _send(\"GET\", f\"{auth.zia_api_base}/urlCategories/lite\""),
 ('O07 create goes to the legacy host', ZS, '    url = f"{auth.zia_api_base}/urlCategories"\n',
  '    url = f"{auth.zs_hostname}/api/v1/urlCategories"\n'),
 ('O08 create sends a cookie', ZS,
  "    url = f\"{auth.zia_api_base}/urlCategories\"\n    headers = {'content-type': \"application/json\",\n               'cache-control': \"no-cache\",\n               'User-Agent': USER_AGENT,\n               **auth_header(token)}",
  "    url = f\"{auth.zia_api_base}/urlCategories\"\n    headers = {'content-type': \"application/json\",\n               'cache-control': \"no-cache\",\n               'User-Agent': USER_AGENT,\n               'cookie': \"JSESSIONID=\" + str(token)}"),
 ('O09 re-auth keeps the old token', ZS, '            headers.update(auth_header(token))', '            pass'),
 # --- ~/.netrc must not replace the bearer -------------------------------------------------------
 ('O10 _send lets netrc in', ZS,
  "            response = requests.request(method, url, headers=headers, allow_redirects=False, auth=keep_headers,",
  "            response = requests.request(method, url, headers=headers, allow_redirects=False,"),
 ('O11 _send_once lets netrc in', ZS,
  "    try:\n        response = requests.request(method, url, headers=headers, allow_redirects=False, auth=keep_headers,",
  "    try:\n        response = requests.request(method, url, headers=headers, allow_redirects=False,"),
 ('O12 token request lets netrc in', AU, "allow_redirects=False, auth=keep_headers, timeout=http_settings.timeout)",
  "allow_redirects=False, timeout=http_settings.timeout)"),
 # --- the token request ---------------------------------------------------------------------------
 ('O13 wrong audience', AU, 'ONEAPI_AUDIENCE = "https://api.zscaler.com"', 'ONEAPI_AUDIENCE = "https://api.zscaler.net"'),
 ('O14 token request without a timeout', AU, "allow_redirects=False, auth=keep_headers, timeout=http_settings.timeout)",
  "allow_redirects=False, auth=keep_headers)"),
 ('O15 token request follows redirects', AU, "allow_redirects=False, auth=keep_headers, timeout=http_settings.timeout)",
  "allow_redirects=True, auth=keep_headers, timeout=http_settings.timeout)"),
 ('O16 token read timeout not retried', AU,
  "except (requests.exceptions.ConnectionError, requests.exceptions.Timeout) as err:",
  "except requests.exceptions.ConnectionError as err:"),
 ('O17 one more token retry', AU,
  "logging.info(f\"Error requesting a OneAPI token: {err}\")\n            wait_before_retry(failures, http_settings, err)",
  "logging.info(f\"Error requesting a OneAPI token: {err}\")\n            wait_before_retry(failures - 1, http_settings, err)"),
 ('O18 token 429 waits twice as long', AU,
  "            if rate_limited_for > MAX_AUTH_RATE_LIMIT_WAIT_SECONDS:\n                break\n            logging.info(f\"OneAPI token",
  "            if rate_limited_for > 2 * MAX_AUTH_RATE_LIMIT_WAIT_SECONDS:\n                break\n            logging.info(f\"OneAPI token"),
 ('O19 token 500 not retried', AU,
  "        if response.status_code >= 500:\n            failures += 1\n            logging.info(f\"Error requesting a OneAPI token: HTTP",
  "        if response.status_code > 500:\n            failures += 1\n            logging.info(f\"Error requesting a OneAPI token: HTTP"),
 ('O20 empty token accepted', AU, "    if not isinstance(token, str) or not token:", "    if False:"),
 # --- config ----------------------------------------------------------------------------------------
 ('O21 production derived wrongly', AU, '    production = cloud == "production"', '    production = cloud == ""'),
 ('O22 any cloud name accepted', AU, "    if cloud not in ZIDENTITY_CLOUDS and not (token_url and api_base):", "    if False:"),
 ('O23 api_base path accepted', AU, "            or (not path_allowed and parts.path.strip('/'))):", "            or False):"),
 ('O24 credentials in an override accepted', AU,
  "            or parts.username is not None or parts.password is not None", "            or False"),
 ('O25 non-ASCII vanity accepted', AU, "re.IGNORECASE | re.ASCII)", "re.IGNORECASE)"),
 ('O26 any vanity accepted', AU, "    if not _LABEL.match(vanity):", "    if False:"),
 ('O27 no hint about auth_method', AU, "if cfg.has_section(ZIDENTITY_SECTION) else \"\")", "if False else \"\")"),
 ('O28 trailing slash kept', AU, "        hostname = hostname.strip().rstrip('/')", "        hostname = hostname.strip()"),
 ('O29 no host for a schemeless hostname', AU, "urlsplit(api_base).hostname or hostname", "urlsplit(api_base).hostname"),
 # --- mode-dependent behaviour ----------------------------------------------------------------------
 ('O30 no-change run reads /status for a logout', IB, "            if auth.HAS_SESSION:\n                status, token = self._status_before_logout",
  "            if True:\n                status, token = self._status_before_logout"),
 ('O31 preflight reads /status for a logout', IB, "        if auth.HAS_SESSION:\n            status, token = self._status_before_logout",
  "        if True:\n            status, token = self._status_before_logout"),
 ('O32 OneAPI dry run skips its re-check', IB,
  "        status_now, token = (None, token) if pending else self._status_before_logout(token)",
  "        status_now, token = (None, token) if pending or not auth.HAS_SESSION else self._status_before_logout(token)"),
 ('O33 OneAPI preflight reads the admin role', IB, "        if not auth.HAS_SESSION:\n            # The check finds the admin",
  "        if False:\n            # The check finds the admin"),
 ('O34 stop messages swapped', IB, "               if auth.HAS_SESSION else\n               \"With OneAPI",
  "               if not auth.HAS_SESSION else\n               \"With OneAPI"),
 ('O35 401 wording swapped', ZS, "({'session ended' if auth.HAS_SESSION else 'token refused'})",
  "({'token refused' if auth.HAS_SESSION else 'session ended'})"),
 # --- log redaction ------------------------------------------------------------------------------------
 ('O36 Authorization header logged', UT, '    "authorization", "proxy-authorization",', '    "proxy-authorization",'),
 ('O37 client_id logged', UT, '"client_secret", "client_id", "jsessionid"', '"client_secret", "jsessionid"'),
]
