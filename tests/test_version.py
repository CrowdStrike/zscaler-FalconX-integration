"""One version number, one User-Agent for both APIs, and a log that names them."""
import re

import auth.auth as auth
import util.util as util
import zscaler.zscaler as zscaler
from util.version import USER_AGENT, __version__


def test_the_version_is_three_numbers():
    assert re.fullmatch(r"\d+\.\d+\.\d+", __version__)


def test_one_user_agent_names_the_bridge_and_its_version():
    assert USER_AGENT == f"Zscaler-FalconX-Intel-Bridge/{__version__}"
    # The Falcon client (auth) and every ZIA call (zscaler) send this one string.
    assert auth.USER_AGENT is USER_AGENT
    assert zscaler.USER_AGENT is USER_AGENT


def test_the_logs_first_line_names_the_version(caplog):
    caplog.set_level("INFO")
    util.start_log()
    assert f"Intel Bridge {__version__}." in caplog.records[0].getMessage()
