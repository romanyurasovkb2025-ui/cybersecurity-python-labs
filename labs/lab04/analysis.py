"""Перевірка відповіді NVD і застосування правила варіанта.

Функції модуля працюють лише з переданими аргументами: не читають файлів,
змінних середовища, поточного часу, не виконують HTTP-запитів і нічого не друкують.
"""

import math
from typing import Any

ALLOWED_VALUES: dict[str, frozenset[str]] = {
    "attackVector": frozenset({"NETWORK", "ADJACENT_NETWORK", "LOCAL", "PHYSICAL"}),
    "attackComplexity": frozenset({"LOW", "HIGH"}),
    "privilegesRequired": frozenset({"NONE", "LOW", "HIGH"}),
    "userInteraction": frozenset({"NONE", "REQUIRED"}),
    "scope": frozenset({"UNCHANGED", "CHANGED"}),
    "confidentialityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "integrityImpact": frozenset({"NONE", "LOW", "HIGH"}),
    "availabilityImpact": frozenset({"NONE", "LOW", "HIGH"}),
}

# Номер варіанта -> (поріг T, поле cvssData, очікуване значення)
VARIANT_RULES: dict[int, tuple[float, str, str]] = {
    1: (7.0, "attackVector", "NETWORK"),
    2: (8.0, "attackComplexity", "LOW"),
    3: (7.0, "privilegesRequired", "NONE"),
    4: (8.0, "userInteraction", "NONE"),
    5: (7.0, "confidentialityImpact", "HIGH"),
    6: (7.0, "integrityImpact", "HIGH"),
    7: (7.0, "availabilityImpact", "HIGH"),
    8: (9.0, "scope", "CHANGED"),
    9: (5.0, "attackVector", "LOCAL"),
    10: (6.0, "privilegesRequired", "LOW"),
    11: (6.0, "userInteraction", "REQUIRED"),
    12: (6.0, "confidentialityImpact", "LOW"),
    13: (6.0, "integrityImpact", "LOW"),
    14: (6.0, "availabilityImpact", "LOW"),
    15: (8.0, "attackComplexity", "HIGH"),
}

REJECTED_STATUS = "Rejected"


def _require(condition: bool, message: str) -> None:
    """Піднімає ValueError, якщо умова контракту даних не виконується."""
    if not condition:
        raise ValueError(message)


def is_valid_variant(variant: object) -> bool:
    """Перевіряє, що variant — ціле число 1–15, яке не є bool."""
    return (
        isinstance(variant, int)
        and not isinstance(variant, bool)
        and variant in VARIANT_RULES
    )


def _optional_str(container: dict[str, Any], key: str, where: str) -> str | None:
    """Повертає None для відсутнього поля або непорожній рядок; інакше ValueError."""
    if key not in container:
        return None
    value = container[key]
    _require(
        isinstance(value, str) and bool(value.strip()),
        f"{where}.{key} must be a non-empty string",
    )
    return value


def _validate_score(value: object) -> float:
    """baseScore: скінченне число 0–10, не bool і не рядок."""
    _require(
        isinstance(value, (int, float)) and not isinstance(value, bool),
        "cvssData.baseScore must be a number",
    )
    if not math.isfinite(value) or not 0 <= value <= 10:
        raise ValueError("cvssData.baseScore must be a finite number from 0 to 10")
    return float(value)


def _pick_description(cve: dict[str, Any]) -> str | None:
    """Перший непорожній англійський опис або None."""
    if "descriptions" not in cve:
        return None
    descriptions = cve["descriptions"]
    _require(isinstance(descriptions, list), "cve.descriptions must be a list")
    result = None
    for item in descriptions:
        _require(isinstance(item, dict), "cve.descriptions items must be objects")
        lang, value = item.get("lang"), item.get("value")
        _require(
            isinstance(lang, str) and isinstance(value, str),
            "description lang and value must be strings",
        )
        if result is None and lang == "en" and value.strip():
            result = value
    return result


def _pick_metric(cve: dict[str, Any]) -> dict[str, Any] | None:
    """Вибирає оцінку CVSS v3.1: перша Primary, інакше перша в списку; None — оцінки немає."""
    if "metrics" not in cve:
        return None
    metrics = cve["metrics"]
    _require(isinstance(metrics, dict), "cve.metrics must be an object")
    if "cvssMetricV31" not in metrics:
        return None
    items = metrics["cvssMetricV31"]
    _require(isinstance(items, list), "metrics.cvssMetricV31 must be a list")
    if not items:
        return None
    _require(
        all(isinstance(item, dict) for item in items),
        "metrics.cvssMetricV31 items must be objects",
    )
    chosen = next((item for item in items if item.get("type") == "Primary"), items[0])

    cvss_data = chosen.get("cvssData")
    _require(isinstance(cvss_data, dict), "cvssMetricV31[].cvssData must be an object")
    if "baseScore" not in cvss_data:
        raise ValueError("cvssData.baseScore is missing")
    score = _validate_score(cvss_data["baseScore"])
    version = _optional_str(cvss_data, "version", "cvssData")
    if version is not None and version != "3.1":
        raise ValueError("cvssData.version must be '3.1'")
    return {
        "score": score,
        "source": _optional_str(chosen, "source", "cvssMetricV31[]"),
        "version": version,
        "vector": _optional_str(cvss_data, "vectorString", "cvssData"),
        "cvss_data": dict(cvss_data),
    }


def extract_record(payload: Any, cve_id: str) -> dict[str, Any] | None:
    """Перевіряє відповідь NVD і повертає внутрішній запис або None, якщо запису немає.

    Формат запису (словник):
        "vuln_status": str | None — статус NVD (None, якщо поле відсутнє);
        "description": str | None — перший непорожній англійський опис;
        "metric": dict | None — вибрана оцінка CVSS v3.1 або None, якщо її немає
            чи її не аналізували (статус Rejected або відсутній). Ключі metric:
            "score" (float), "source", "version", "vector" (str | None),
            "cvss_data" (копія словника cvssData для перевірки поля варіанта).

    Піднімає ValueError, якщо структура відповіді порушує контракт.
    payload не змінюється.
    """
    _require(isinstance(payload, dict), "response must be a JSON object")
    vulnerabilities = payload.get("vulnerabilities")
    _require(isinstance(vulnerabilities, list), "'vulnerabilities' must be a list")
    if not vulnerabilities:
        return None
    if len(vulnerabilities) > 1:
        raise ValueError("expected zero or one vulnerability for an exact CVE id")
    item = vulnerabilities[0]
    _require(
        isinstance(item, dict) and isinstance(item.get("cve"), dict),
        "vulnerabilities[0].cve must be an object",
    )
    cve = item["cve"]
    if cve.get("id") != cve_id:
        raise ValueError("cve.id does not match the requested identifier")

    status = _optional_str(cve, "vulnStatus", "cve")
    record: dict[str, Any] = {
        "vuln_status": status,
        "description": _pick_description(cve),
        "metric": None,
    }
    if status is None or status == REJECTED_STATUS:
        return record
    record["metric"] = _pick_metric(cve)
    return record


def build_report(
    record: dict[str, Any] | None, cve_id: str, variant: int
) -> dict[str, Any]:
    """Застосовує правило варіанта до запису й повертає словник звіту.

    Стани: not_found, rejected, insufficient_data, review, other.
    Піднімає ValueError для неправильного варіанта або некоректного значення поля варіанта.
    """
    if not is_valid_variant(variant):
        raise ValueError("variant must be an integer from 1 to 15")
    threshold, field, expected = VARIANT_RULES[variant]
    report: dict[str, Any] = {
        "cve_id": cve_id,
        "variant": variant,
        "description": None,
        "vuln_status": None,
        "cvss_version": None,
        "score": None,
        "score_source": None,
        "vector": None,
        "rule": {"threshold": threshold, "field": field, "expected": expected},
        "observed": None,
        "decision": "not_found",
    }
    if record is None:
        return report
    _require(isinstance(record, dict), "record must be a dict or None")

    status = record.get("vuln_status")
    report["vuln_status"] = status
    report["description"] = record.get("description")
    if status == REJECTED_STATUS:
        report["decision"] = "rejected"
        return report
    metric = record.get("metric")
    if status is None or metric is None:
        report["decision"] = "insufficient_data"
        return report

    report["cvss_version"] = metric["version"]
    report["score"] = metric["score"]
    report["score_source"] = metric["source"]
    report["vector"] = metric["vector"]

    cvss_data = metric["cvss_data"]
    if field not in cvss_data:
        report["decision"] = "insufficient_data"
        return report
    observed = cvss_data[field]
    _require(
        isinstance(observed, str) and observed in ALLOWED_VALUES[field],
        f"cvssData.{field} has an invalid value",
    )
    report["observed"] = observed
    if metric["score"] >= threshold and observed == expected:
        report["decision"] = "review"
    else:
        report["decision"] = "other"
    return report
