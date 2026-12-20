"""Passive threat-intelligence lookups of a report's important IOCs.

* :mod:`.select` - which indicators are important enough to look up;
* :mod:`.providers` - VirusTotal, MalwareBazaar, URLhaus, ThreatFox and
  AbuseIPDB requests and answer parsing (no network code here);
* :mod:`.cache` - TTL answer cache (quota protection);
* :mod:`.service` - gates, rate limits, budget and the ``ThreatIntel`` result.

The network call itself lives in ``malscope.scoring.providers.intel_http``
(SEC-65: network modules only under ``scoring/providers``).
"""
