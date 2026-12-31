"""Web Audit Studio — Advanced Web Security Intelligence Platform.

A modular, locally-hosted web security assessment platform. All engines share a
centralized endpoint inventory and a findings database (see :mod:`audit_studio.state`).

The public entry point is the :mod:`web_audit_studio` launcher module, which is
kept compatible with the original single-file launch workflow.
"""

__version__ = "2.0.0"
__product__ = "Web Audit Studio"

ENGINES = (
    "discovery",
    "data_leak",
    "xss",
    "sqli",
    "http_response",
    "access_control",
    "security_config",
)

__all__ = ["__version__", "__product__", "ENGINES"]
