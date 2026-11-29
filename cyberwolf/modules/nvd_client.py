"""
Cyberwolf NVD API client.

Retrieves public CVE metadata from NIST NVD API 2.0.
Retrieved records are intelligence data, not proof of
vulnerability on a scanned target.
"""

import json
import math
import urllib.parse
import urllib.request
import urllib.error
from cyberwolf.modules.cve_intelligence import extract_cpe_matches


NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

DEFAULT_TIMEOUT = 10
MAX_RESPONSE_BYTES = 2_000_000
MAX_RESULTS = 20


class NVDClientError(Exception):
    """Raised when the NVD API request cannot be completed."""


def _extract_description(cve):
    descriptions = cve.get("descriptions", [])

    if not isinstance(descriptions, list):
        return ""

    for item in descriptions:
        if (
            isinstance(item, dict)
            and item.get("lang") == "en"
            and isinstance(item.get("value"), str)
        ):
            return item["value"][:4000]

    return ""


def _extract_cvss(cve):
    metrics = cve.get("metrics", {})

    if not isinstance(metrics, dict):
        return None

    for metric_name in (
        "cvssMetricV40",
        "cvssMetricV31",
        "cvssMetricV30",
        "cvssMetricV2",
    ):
        entries = metrics.get(metric_name)

        if not isinstance(entries, list) or not entries:
            continue

        for entry in entries:
            if not isinstance(entry, dict):
                continue

            cvss_data = entry.get("cvssData")

            if not isinstance(cvss_data, dict):
                continue

            score = cvss_data.get("baseScore")
            severity = cvss_data.get("baseSeverity")

            if (
                isinstance(score, (int, float))
                and not isinstance(score, bool)
                and math.isfinite(score)
                and 0 <= score <= 10
            ):
                return {
                    "version": cvss_data.get("version", "UNKNOWN"),
                    "score": score,
                    "severity": (
                        severity
                        if isinstance(severity, str)
                        else "UNKNOWN"
                    ),
                }

    return None


def normalize_cve_item(item):
    if not isinstance(item, dict):
        raise ValueError("Invalid NVD CVE item")

    cve = item.get("cve")

    if not isinstance(cve, dict):
        raise ValueError("Missing CVE object")

    cve_id = cve.get("id")

    if (
        not isinstance(cve_id, str)
        or not cve_id.startswith("CVE-")
        or len(cve_id) > 32
    ):
        raise ValueError("Invalid CVE identifier")

    configurations = cve.get("configurations", [])
    if not isinstance(configurations, list):
        configurations = []

    return {
        "cve_id": cve_id,
        "description": _extract_description(cve),
        "configurations": configurations,
        "cpe_matches": extract_cpe_matches(configurations),
        "cvss": _extract_cvss(cve),
        "published": cve.get("published"),
        "last_modified": cve.get("lastModified"),
        "source": "NVD",
        "validation_status": "UNVERIFIED",
    }


def search_cves(keyword, limit=10, timeout=DEFAULT_TIMEOUT):
    if not isinstance(keyword, str) or not keyword.strip():
        raise ValueError("Search keyword is required")

    if len(keyword) > 100:
        raise ValueError("Search keyword is too long")

    if (
        isinstance(limit, bool)
        or not isinstance(limit, int)
        or not 1 <= limit <= MAX_RESULTS
    ):
        raise ValueError("Limit must be between 1 and 20")

    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not 1 <= timeout <= 30
    ):
        raise ValueError("Timeout must be between 1 and 30 seconds")

    query = urllib.parse.urlencode({
        "keywordSearch": keyword.strip(),
        "resultsPerPage": limit,
    })

    request = urllib.request.Request(
        f"{NVD_API_URL}?{query}",
        headers={
            "User-Agent": "Cyberwolf-CVE-Intelligence/0.1",
            "Accept": "application/json",
        },
        method="GET",
    )

    try:
        with urllib.request.urlopen(
            request,
            timeout=timeout,
        ) as response:
            content_length = response.headers.get("Content-Length")

            if content_length:
                try:
                    if int(content_length) > MAX_RESPONSE_BYTES:
                        raise NVDClientError("NVD response is too large")
                except ValueError:
                    raise NVDClientError("Invalid response length")

            raw_data = response.read(MAX_RESPONSE_BYTES + 1)

            if len(raw_data) > MAX_RESPONSE_BYTES:
                raise NVDClientError("NVD response is too large")

    except urllib.error.HTTPError as error:
        raise NVDClientError(
            f"NVD API returned HTTP {error.code}"
        ) from error

    except (urllib.error.URLError, TimeoutError, OSError) as error:
        raise NVDClientError(
            "Unable to connect to NVD API"
        ) from error

    try:
        payload = json.loads(raw_data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise NVDClientError("Invalid NVD JSON response") from error

    if not isinstance(payload, dict):
        raise NVDClientError("Unexpected NVD response format")

    vulnerabilities = payload.get("vulnerabilities", [])

    if not isinstance(vulnerabilities, list):
        raise NVDClientError("Invalid vulnerability list")

    total_results = payload.get("totalResults", 0)
    if (
        isinstance(total_results, bool)
        or not isinstance(total_results, int)
        or total_results < 0
    ):
        raise NVDClientError("Invalid totalResults value")

    results = []

    for item in vulnerabilities[:limit]:
        try:
            results.append(normalize_cve_item(item))
        except ValueError:
            continue

    return {
        "status": "COMPLETED",
        "source": "NVD",
        "keyword": keyword.strip(),
        "total_results": total_results,
        "returned_results": len(results),
        "results": results,
        "validation_status": "UNVERIFIED",
    }
