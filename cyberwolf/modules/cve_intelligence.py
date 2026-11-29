"""
Cyberwolf CVE Intelligence

Matches identified software products and versions against
structured vulnerability records.

A CVE match is an investigation lead, not proof that a
target is vulnerable.
"""

import re


UNKNOWN = "UNKNOWN"

VALID_CONFIDENCE = {
    "NONE",
    "LOW",
    "MEDIUM",
    "HIGH",
}


def normalize_version(version):
    """
    Normalize a simple software version.

    Returns a tuple of integers or None when the version
    cannot be safely interpreted.
    """
    if not isinstance(version, str):
        return None

    value = version.strip()

    if not value or value.upper() == UNKNOWN:
        return None

    if not re.fullmatch(r"\d+(?:\.\d+){0,5}", value):
        return None

    try:
        return tuple(int(part) for part in value.split("."))
    except ValueError:
        return None


def compare_versions(left, right):
    """
    Compare numeric software versions.

    Returns:
        -1 when left < right
         0 when left == right
         1 when left > right
    """
    left_version = normalize_version(left)
    right_version = normalize_version(right)

    if left_version is None or right_version is None:
        raise ValueError("Invalid version")

    length = max(len(left_version), len(right_version))

    left_version += (0,) * (length - len(left_version))
    right_version += (0,) * (length - len(right_version))

    if left_version < right_version:
        return -1

    if left_version > right_version:
        return 1

    return 0


def version_in_range(
    version,
    start_including=None,
    start_excluding=None,
    end_including=None,
    end_excluding=None,
):
    """
    Check whether a numeric version falls inside a valid range.

    Returns None when the range is undefined or invalid.
    """
    current = normalize_version(version)

    if current is None:
        return None

    boundaries = (
        start_including,
        start_excluding,
        end_including,
        end_excluding,
    )

    if not any(boundary is not None for boundary in boundaries):
        return None

    for boundary in boundaries:
        if boundary is not None and normalize_version(boundary) is None:
            return None

    if start_including is not None:
        if compare_versions(version, start_including) < 0:
            return False

    if start_excluding is not None:
        if compare_versions(version, start_excluding) <= 0:
            return False

    if end_including is not None:
        if compare_versions(version, end_including) > 0:
            return False

    if end_excluding is not None:
        if compare_versions(version, end_excluding) >= 0:
            return False

    return True


def match_cve_record(product, version, record):
    """
    Evaluate a structured CVE record against product/version data.

    The caller must supply an explicitly identified product.
    """
    if not isinstance(record, dict):
        raise TypeError("CVE record must be a dictionary")

    if not isinstance(product, str) or not product.strip():
        return {
            "matched": False,
            "reason": "INVALID_PRODUCT",
        }

    if normalize_version(version) is None:
        return {
            "matched": False,
            "reason": "UNKNOWN_OR_UNSUPPORTED_VERSION",
        }

    record_product = record.get("product")
    if not isinstance(record_product, str):
        return {
            "matched": False,
            "reason": "PRODUCT_NOT_DEFINED",
        }

    if product.casefold() != record_product.casefold():
        return {
            "matched": False,
            "reason": "PRODUCT_MISMATCH",
        }

    matched = version_in_range(
        version,
        start_including=record.get("start_including"),
        start_excluding=record.get("start_excluding"),
        end_including=record.get("end_including"),
        end_excluding=record.get("end_excluding"),
    )

    return {
        "matched": matched,
        "reason": (
            "VERSION_RANGE_MATCH"
            if matched
            else "VERSION_RANGE_MISMATCH"
        ),
        "cve_id": record.get("cve_id", UNKNOWN),
        "product": record_product,
        "detected_version": version,
        "version_verified": False,
        "validation_status": "UNVERIFIED",
    }


def parse_cpe23(criteria):
    """Parse a CPE 2.3 formatted string into its 11 components."""
    if not isinstance(criteria, str):
        return None

    parts = criteria.split(":")

    if len(parts) != 13 or parts[0] != "cpe" or parts[1] != "2.3":
        return None

    names = (
        "part", "vendor", "product", "version",
        "update", "edition", "language",
        "sw_edition", "target_sw", "target_hw",
        "other",
    )

    values = parts[2:]

    if len(values) != len(names):
        return None

    return dict(zip(names, values))


def extract_cpe_matches(configurations):
    """Extract CPE matches recursively without evaluating logical conditions."""
    matches = []

    def walk(node):
        if not isinstance(node, dict):
            return

        for item in node.get("cpeMatch", []):
            if not isinstance(item, dict):
                continue

            parsed = parse_cpe23(item.get("criteria"))

            if parsed is None:
                continue

            matches.append({
                "criteria": item["criteria"],
                "cpe": parsed,
                "vulnerable": item.get("vulnerable") is True,
                "version_start_including": item.get("versionStartIncluding"),
                "version_start_excluding": item.get("versionStartExcluding"),
                "version_end_including": item.get("versionEndIncluding"),
                "version_end_excluding": item.get("versionEndExcluding"),
                "match_criteria_id": item.get("matchCriteriaId"),
            })

        for child in node.get("nodes", []):
            walk(child)

        for child in node.get("children", []):
            walk(child)

    if isinstance(configurations, list):
        for configuration in configurations:
            walk(configuration)

    return matches


def evaluate_cpe_configuration(node, evaluator):
    """
    Evaluate one NVD configuration node.

    evaluator(cpe_match) must return True, False, or None.
    None means the match cannot be determined safely.

    Returns MATCH, NO_MATCH, or INDETERMINATE.
    """
    if not isinstance(node, dict) or not callable(evaluator):
        return "INDETERMINATE"

    operator = node.get("operator", "OR")

    if operator not in ("AND", "OR"):
        return "INDETERMINATE"

    results = []

    cpe_matches = node.get("cpeMatch", [])
    children = node.get("nodes", [])
    children += node.get("children", [])

    if not isinstance(cpe_matches, list):
        return "INDETERMINATE"

    if not isinstance(children, list):
        return "INDETERMINATE"

    for item in cpe_matches:
        if not isinstance(item, dict):
            return "INDETERMINATE"

        try:
            result = evaluator(item)
        except Exception:
            return "INDETERMINATE"

        if result not in (True, False, None):
            return "INDETERMINATE"

        results.append(result)

    for child in children:
        result = evaluate_cpe_configuration(child, evaluator)

        if result == "INDETERMINATE":
            results.append(None)
        else:
            results.append(result == "MATCH")

    if not results:
        return "INDETERMINATE"

    if operator == "AND":
        if False in results:
            matched = False
        elif None in results:
            return "INDETERMINATE"
        else:
            matched = True
    else:
        if True in results:
            matched = True
        elif None in results:
            return "INDETERMINATE"
        else:
            matched = False

    if node.get("negate") is True:
        matched = not matched
    elif node.get("negate", False) not in (False, None):
        return "INDETERMINATE"

    return "MATCH" if matched else "NO_MATCH"


def match_cpe_record(
    product,
    version,
    record,
    vendor=None,
    part="a",
):
    """
    Match detected software against one extracted NVD CPE record.

    Returns a dictionary with matched=True/False/None.
    A match is intelligence evidence, not proof of vulnerability.
    """
    if not isinstance(record, dict):
        return {
            "matched": None,
            "reason": "INVALID_CPE_RECORD",
        }

    cpe = record.get("cpe")

    if not isinstance(cpe, dict):
        return {
            "matched": None,
            "reason": "INVALID_CPE_DATA",
        }

    detected_product = (
        product.strip().casefold()
        if isinstance(product, str) and product.strip()
        else None
    )

    detected_vendor = (
        vendor.strip().casefold()
        if isinstance(vendor, str) and vendor.strip()
        else None
    )

    cpe_product = cpe.get("product")
    cpe_vendor = cpe.get("vendor")
    cpe_part = cpe.get("part")

    if detected_product is None:
        return {
            "matched": None,
            "reason": "INVALID_PRODUCT",
        }

    if not isinstance(cpe_product, str) or not isinstance(cpe_vendor, str):
        return {
            "matched": None,
            "reason": "INVALID_CPE_IDENTITY",
        }

    if cpe_product.casefold() != detected_product:
        return {
            "matched": False,
            "reason": "PRODUCT_MISMATCH",
        }

    if detected_vendor is not None and cpe_vendor.casefold() != detected_vendor:
        return {
            "matched": False,
            "reason": "VENDOR_MISMATCH",
        }

    if part is not None:
        if not isinstance(part, str) or not isinstance(cpe_part, str):
            return {
                "matched": None,
                "reason": "PART_UNDETERMINED",
            }

        if cpe_part != part:
            return {
                "matched": False,
                "reason": "PART_MISMATCH",
            }

    cpe_version = cpe.get("version")

    if not isinstance(cpe_version, str):
        return {
            "matched": None,
            "reason": "CPE_VERSION_UNAVAILABLE",
        }

    if cpe_version == "-":
        return {
            "matched": None,
            "reason": "CPE_VERSION_NOT_APPLICABLE",
        }

    if cpe_version not in ("*", "-"):
        if normalize_version(cpe_version) is None:
            return {
                "matched": None,
                "reason": "UNSUPPORTED_CPE_VERSION",
            }

        if normalize_version(version) is None:
            return {
                "matched": None,
                "reason": "UNKNOWN_OR_UNSUPPORTED_VERSION",
            }

        matched = compare_versions(version, cpe_version) == 0
        reason = "EXACT_VERSION_MATCH" if matched else "VERSION_MISMATCH"

    else:
        if normalize_version(version) is None:
            matched = None
            reason = "UNKNOWN_OR_UNSUPPORTED_VERSION"
        else:
            matched = version_in_range(
                version,
                start_including=record.get("version_start_including"),
                start_excluding=record.get("version_start_excluding"),
                end_including=record.get("version_end_including"),
                end_excluding=record.get("version_end_excluding"),
            )

            if matched is None:
                reason = "VERSION_RANGE_UNDEFINED_OR_INVALID"
            elif matched:
                reason = "VERSION_RANGE_MATCH"
            else:
                reason = "VERSION_RANGE_MISMATCH"

    return {
        "matched": matched,
        "reason": reason,
        "product": cpe_product,
        "vendor": cpe_vendor,
        "part": cpe_part,
        "detected_version": version,
        "vulnerable": record.get("vulnerable") is True,
        "validation_status": "UNVERIFIED",
        "version_verified": False,
    }



def analyze_cve_configuration(
    configurations,
    product,
    version,
    vendor=None,
    part="a",
):
    """
    Evaluate NVD configuration trees.
    A match is intelligence only, not proof of exploitability.
    """
    if not isinstance(configurations, list):
        return {
            "status": "INDETERMINATE",
            "potential_vulnerable_matches": [],
            "validation_status": "UNVERIFIED",
            "version_verified": False,
        }

    confirmed_tree_matches = []
    tree_results = []

    for configuration in configurations:
        configuration_matches = []

        def evaluate_record(item):
            if not isinstance(item, dict):
                return None

            criteria = item.get("criteria")
            parsed = parse_cpe23(criteria)

            if parsed is None:
                return None

            record = {
                "cpe": parsed,
                "version_start_including": item.get("versionStartIncluding"),
                "version_start_excluding": item.get("versionStartExcluding"),
                "version_end_including": item.get("versionEndIncluding"),
                "version_end_excluding": item.get("versionEndExcluding"),
                "vulnerable": item.get("vulnerable") is True,
            }

            result = match_cpe_record(
                product,
                version,
                record,
                vendor=vendor,
                part=part,
            )

            if result["matched"] is True and result["vulnerable"]:
                configuration_matches.append({
                    **result,
                    "criteria": criteria,
                })

            return result["matched"]

        tree_status = evaluate_cpe_configuration(
            configuration,
            evaluate_record,
        )
        tree_results.append(tree_status)

        if tree_status == "MATCH":
            confirmed_tree_matches.extend(configuration_matches)

    if "MATCH" in tree_results:
        status = "MATCH"
    elif "INDETERMINATE" in tree_results:
        status = "INDETERMINATE"
    elif tree_results:
        status = "NO_MATCH"
    else:
        status = "INDETERMINATE"

    return {
        "status": status,
        "potential_vulnerable_matches": confirmed_tree_matches,
        "validation_status": "UNVERIFIED",
        "version_verified": False,
    }
