# Copyright (c) 2026 Salman Nasir. All rights reserved. No AI use without written permission. See LICENSE.txt.
"""WebGuard Investigation Engine. Importing the package registers all ten modules in priority order."""
from .core import (Context, Target, TargetError, REGISTRY, investigate, list_modules, parse_target)   # noqa: F401
from . import (m01_search, m02_dns, m03_whois, m04_ip_asn, m05_geo, m06_subdomains,                   # noqa: F401
               m07_tls, m08_email, m09_threat, m10_reports)
