"""The bridge's version, and the User-Agent every API call carries.

One string for Zscaler and Falcon alike, so either side's logs can be filtered
by it; a log file's first line names the version that wrote it.
"""
__version__ = "3.0.0"
USER_AGENT = f"Zscaler-FalconX-Intel-Bridge/{__version__}"
