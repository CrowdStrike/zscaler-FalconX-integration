"""The Falcon pull through the real falconpy client, with Falcon's HTTP API mocked.

test_falcon_pull.py fakes the client, so it can't catch a falconpy release that
changes what the bridge relies on: the APIHarness keywords cs_auth passes, how
command() sends "parameters", and the reply it returns (status_code, the
Next-Page header, body.meta.pagination.total, body.resources, body.errors).
"""
import urllib.parse

import pytest
import requests
import responses

import auth.auth as auth
import indicators.indicators as ind

TOKEN_URL = f"{auth.cs_base_url}/oauth2/token"
QUERY_URL = f"{auth.cs_base_url}/intel/queries/indicators/v1"
NEXT_PAGE = ("/intel/queries/indicators/v1?filter=_marker%3A%3C%3D%271700000000.5%27%2Btype%3A%27url%27"
             "&limit=1000&sort=_marker.desc")


@pytest.fixture
def falcon_api():
    with responses.RequestsMock() as rsps:
        rsps.add(responses.POST, TOKEN_URL, json={"access_token": "tok", "expires_in": 1799}, status=201)
        yield rsps


def add_page(rsps, ids, total, next_page=None):
    headers = {"Next-Page": next_page} if next_page else {}
    rsps.add(responses.GET, QUERY_URL, status=200, headers=headers,
             json={"meta": {"pagination": {"total": total}}, "resources": ids, "errors": []})


def params(url):
    return dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))


def indicator_calls(rsps):
    return [c for c in rsps.calls if c.request.method == "GET"]


def test_follows_next_page(falcon_api):
    add_page(falcon_api, ["url_a", "url_b"], 3, NEXT_PAGE)
    add_page(falcon_api, ["url_c"], 1)
    assert ind.get_all_indicators(auth.cs_auth()) == (["url_a", "url_b", "url_c"], True)
    first, second = indicator_calls(falcon_api)
    assert params(first.request.url)["sort"] == "_marker.desc"
    assert "+malicious_confidence:'high'" in params(first.request.url)["filter"]
    assert params(second.request.url) == params(NEXT_PAGE)  # sent as the API returned it
    for call in (first, second):
        assert call.request.headers["Authorization"] == "Bearer tok"
        assert call.request.headers["User-Agent"] == auth.USER_AGENT
        assert call.request.req_kwargs["timeout"] == auth.http_settings.timeout


@pytest.mark.parametrize("failure", [
    dict(status=429, headers={"Retry-After": "0"}, json={"errors": [{"code": 429, "message": "slow down"}]}),
    dict(status=500, json={"errors": [{"code": 500, "message": "internal error"}]}),
    # A proxy's HTML error page: falconpy 1.2.6 returned it as bytes, which the bridge couldn't read.
    dict(status=502, body="<html>bad gateway</html>", content_type="text/html"),
    dict(body=requests.exceptions.ConnectionError("connection refused")),
    dict(body=requests.exceptions.ReadTimeout("read timed out")),
], ids=["429", "500", "502-html", "connection-error", "read-timeout"])
def test_retries_transient_failures(falcon_api, failure):
    falcon_api.add(responses.GET, QUERY_URL, **failure)
    add_page(falcon_api, ["url_a"], 1)
    assert ind.get_all_indicators(auth.cs_auth()) == (["url_a"], True)
    assert len(indicator_calls(falcon_api)) == 2


def test_client_error_stops_the_pull(falcon_api):
    falcon_api.add(responses.GET, QUERY_URL, status=400,
                   json={"errors": [{"code": 400, "message": "invalid filter"}], "resources": []})
    with pytest.raises(RuntimeError, match="HTTP 400.*invalid filter"):
        ind.get_all_indicators(auth.cs_auth())
    assert len(indicator_calls(falcon_api)) == 1


def test_rejected_credentials_stop_the_pull():
    with responses.RequestsMock() as rsps:
        rsps.add(responses.POST, TOKEN_URL, status=401,
                 json={"errors": [{"code": 401, "message": "access denied, invalid client"}]})
        with pytest.raises(RuntimeError, match="HTTP 401"):
            ind.get_all_indicators(auth.cs_auth())
        assert indicator_calls(rsps) == []
