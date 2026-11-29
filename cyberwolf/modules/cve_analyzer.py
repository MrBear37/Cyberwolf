from cyberwolf.modules.nvd_client import search_cves, NVDClientError
from cyberwolf.modules.cve_intelligence import analyze_cve_configuration


MAX_SERVICES_TO_ANALYZE = 10
MAX_CVES_PER_SERVICE = 10


def analyze_detected_services(open_ports):
    """Find potential NVD CVE matches and preserve CPE evidence."""

    if not isinstance(open_ports, list):
        return {
            "status": "INDETERMINATE",
            "analyzed_services": 0,
            "results": [],
            "validation_status": "UNVERIFIED",
        }

    results = []
    analyzed = 0
    cache = {}

    for service in open_ports:
        if analyzed >= MAX_SERVICES_TO_ANALYZE:
            break

        if not isinstance(service, dict):
            continue

        product = service.get("detected_product")
        version = service.get("detected_version")

        if (
            not isinstance(product, str)
            or not product.strip()
            or product.upper() == "UNKNOWN"
            or not isinstance(version, str)
            or version.upper() == "UNKNOWN"
            or service.get("version_source") != "SERVICE_BANNER"
        ):
            continue

        analyzed += 1

        entry = {
            "port": service.get("port"),
            "service": service.get("detected_service"),
            "product": product,
            "vendor": service.get("detected_vendor"),
            "version": version,
            "version_source": "SERVICE_BANNER",
            "version_confidence": service.get("version_confidence", "NONE"),
            "version_verified": False,
            "status": "INDETERMINATE",
            "potential_matches": [],
        }

        try:
            if product not in cache:
                cache[product] = search_cves(
                    product,
                    limit=MAX_CVES_PER_SERVICE,
                )

            nvd_result = cache[product]

            for cve in nvd_result.get("results", []):
                configuration_result = analyze_cve_configuration(
                    cve.get("configurations", []),
                    product,
                    version,
                    vendor=service.get("detected_vendor"),
                )

                if configuration_result.get("status") != "MATCH":
                    continue

                evidence = configuration_result.get(
                    "potential_vulnerable_matches", []
                )

                entry["potential_matches"].append({
                    "cve_id": cve.get("cve_id"),
                    "description": cve.get("description"),
                    "cvss": cve.get("cvss"),
                    "published": cve.get("published"),
                    "configuration_status": "MATCH",
                    "validation_status": "UNVERIFIED",
                    "version_verified": False,
                    "evidence": evidence,
                })

            entry["status"] = "COMPLETED"

        except NVDClientError:
            entry["status"] = "NVD_UNAVAILABLE"

        results.append(entry)

    return {
        "status": "COMPLETED",
        "analyzed_services": analyzed,
        "results": results,
        "validation_status": "UNVERIFIED",
    }
