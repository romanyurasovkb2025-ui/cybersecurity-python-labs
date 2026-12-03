"""Модульні тести перевірки даних і правила варіанта 9: score >= 5.0 і attackVector == LOCAL."""

import copy

import pytest

from labs.lab04 import analysis

CVE_ID = "CVE-2099-10001"
VARIANT = 9


def run(payload, variant=VARIANT):
    record = analysis.extract_record(payload, CVE_ID)
    return analysis.build_report(record, CVE_ID, variant)


# --- Правило варіанта: межа порога -----------------------------------------


@pytest.mark.parametrize(
    "score, vector, expected",
    [
        (4.9, "LOCAL", "other"),  # нижче порога
        (5.0, "LOCAL", "review"),  # рівно на порозі
        (5.1, "LOCAL", "review"),  # вище порога
        (10.0, "LOCAL", "review"),  # максимальна оцінка
        (10.0, "NETWORK", "other"),  # висока оцінка, але невідповідна ознака
        (0, "LOCAL", "other"),  # ціле 0 — допустима оцінка
    ],
)
def test_threshold_and_attack_vector(sample, cvss, score, vector, expected):
    cvss["baseScore"] = score
    cvss["attackVector"] = vector
    report = run(sample)
    assert report["decision"] == expected
    assert report["observed"] == vector


def test_sample_file_gives_other_for_variant_9(sample):
    report = run(sample)
    assert report == {
        "cve_id": CVE_ID,
        "variant": 9,
        "description": "Synthetic vulnerability for offline API testing.",
        "vuln_status": "Analyzed",
        "cvss_version": "3.1",
        "score": 9.8,
        "score_source": "nvd@nist.gov",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "rule": {"threshold": 5.0, "field": "attackVector", "expected": "LOCAL"},
        "observed": "NETWORK",
        "decision": "other",
    }


def test_sample_file_gives_review_for_variant_1(sample):
    assert run(sample, variant=1)["decision"] == "review"


# --- Стани not_found / rejected / insufficient_data -------------------------


def test_not_found(sample):
    sample["vulnerabilities"] = []
    report = run(sample)
    assert report["decision"] == "not_found"
    assert report["rule"] == {
        "threshold": 5.0,
        "field": "attackVector",
        "expected": "LOCAL",
    }
    for key in (
        "description",
        "vuln_status",
        "cvss_version",
        "score",
        "score_source",
        "vector",
        "observed",
    ):
        assert report[key] is None


def test_rejected_ignores_high_score(sample, cve, cvss):
    cve["vulnStatus"] = "Rejected"
    cvss["attackVector"] = "LOCAL"
    report = run(sample)
    assert report["decision"] == "rejected"
    assert report["vuln_status"] == "Rejected"
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["score"] is None
    assert report["observed"] is None


def test_rejected_does_not_validate_scores(sample, cve):
    cve["vulnStatus"] = "Rejected"
    cve["metrics"] = None  # некоректно, але оцінки для Rejected не аналізуються
    assert run(sample)["decision"] == "rejected"


def test_missing_status_is_insufficient(sample, cve):
    del cve["vulnStatus"]
    report = run(sample)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] is None
    assert report["description"] == "Synthetic vulnerability for offline API testing."
    assert report["score"] is None


@pytest.mark.parametrize(
    "mutate",
    [
        lambda cve: cve.pop("metrics"),
        lambda cve: cve["metrics"].pop("cvssMetricV31"),
        lambda cve: cve["metrics"].update(cvssMetricV31=[]),
    ],
    ids=["no-metrics", "no-cvssMetricV31", "empty-list"],
)
def test_missing_score_is_insufficient(sample, cve, mutate):
    mutate(cve)
    report = run(sample)
    assert report["decision"] == "insufficient_data"
    assert report["vuln_status"] == "Analyzed"
    assert report["score"] is None


def test_missing_variant_field_is_insufficient(sample, cvss):
    del cvss["attackVector"]
    report = run(sample)
    assert report["decision"] == "insufficient_data"
    assert report["score"] == 9.8
    assert report["observed"] is None


# --- Некоректні дані → ValueError -------------------------------------------


@pytest.mark.parametrize("value", [None, "local", "REMOTE", 1, True])
def test_invalid_variant_field_raises(sample, cvss, value):
    cvss["attackVector"] = value
    with pytest.raises(ValueError):
        run(sample)


@pytest.mark.parametrize(
    "value", ["9.8", True, None, float("nan"), float("inf"), -0.1, 10.1]
)
def test_invalid_score_raises(sample, cvss, value):
    cvss["baseScore"] = value
    with pytest.raises(ValueError):
        run(sample)


def test_missing_score_value_raises(sample, cvss):
    del cvss["baseScore"]
    with pytest.raises(ValueError):
        run(sample)


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p.clear(),
        lambda p: p.update(vulnerabilities={}),
        lambda p: p["vulnerabilities"].append(p["vulnerabilities"][0]),
        lambda p: p["vulnerabilities"][0].pop("cve"),
        lambda p: p["vulnerabilities"][0]["cve"].update(id="CVE-2099-99999"),
        lambda p: p["vulnerabilities"][0]["cve"].update(vulnStatus=""),
        lambda p: p["vulnerabilities"][0]["cve"].update(vulnStatus=5),
        lambda p: p["vulnerabilities"][0]["cve"].update(descriptions="text"),
        lambda p: p["vulnerabilities"][0]["cve"].update(descriptions=[{"lang": "en"}]),
        lambda p: p["vulnerabilities"][0]["cve"].update(metrics=None),
        lambda p: p["vulnerabilities"][0]["cve"]["metrics"].update(cvssMetricV31=None),
        lambda p: p["vulnerabilities"][0]["cve"]["metrics"].update(cvssMetricV31=["x"]),
        lambda p: p["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0].update(
            cvssData=None
        ),
        lambda p: p["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0].update(
            source=""
        ),
        lambda p: p["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
            "cvssData"
        ].update(version="3.0"),
        lambda p: p["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0][
            "cvssData"
        ].update(vectorString=42),
    ],
    ids=[
        "no-vulnerabilities",
        "vulnerabilities-not-list",
        "two-items",
        "no-cve",
        "id-mismatch",
        "empty-status",
        "status-not-str",
        "descriptions-not-list",
        "description-without-value",
        "metrics-null",
        "cvssMetricV31-null",
        "metric-not-object",
        "cvssData-null",
        "empty-source",
        "wrong-version",
        "vector-not-str",
    ],
)
def test_invalid_structure_raises(sample, mutate):
    mutate(sample)
    with pytest.raises(ValueError):
        run(sample)


def test_payload_not_dict_raises():
    with pytest.raises(ValueError):
        analysis.extract_record([], CVE_ID)


@pytest.mark.parametrize("variant", [0, 16, True, "8", 8.0])
def test_invalid_variant_raises(variant):
    with pytest.raises(ValueError):
        analysis.build_report(None, CVE_ID, variant)


# --- Необов'язкові поля -----------------------------------------------------


def test_optional_fields_absent_become_none(sample, cve, cvss):
    del cve["descriptions"]
    metric = cve["metrics"]["cvssMetricV31"][0]
    del metric["source"]
    del cvss["version"]
    del cvss["vectorString"]
    report = run(sample)
    assert report["description"] is None
    assert report["score_source"] is None
    assert report["cvss_version"] is None
    assert report["vector"] is None
    assert report["decision"] == "other"


def test_first_non_empty_english_description(sample, cve):
    cve["descriptions"] = [
        {"lang": "es", "value": "Descripción"},
        {"lang": "en", "value": "   "},
        {"lang": "en", "value": "First English"},
        {"lang": "en", "value": "Second English"},
    ]
    assert run(sample)["description"] == "First English"


def test_no_english_description(sample, cve):
    cve["descriptions"] = [{"lang": "es", "value": "Descripción"}]
    assert run(sample)["description"] is None


# --- Вибір оцінки ---------------------------------------------------------


def make_metric(source, metric_type, score, vector):
    return {
        "source": source,
        "type": metric_type,
        "cvssData": {"version": "3.1", "baseScore": score, "attackVector": vector},
    }


def test_primary_has_priority_over_earlier_secondary(sample, cve):
    cve["metrics"]["cvssMetricV31"] = [
        make_metric("secondary@example.invalid", "Secondary", 3.0, "NETWORK"),
        make_metric("primary@example.invalid", "Primary", 9.5, "LOCAL"),
        make_metric("primary2@example.invalid", "Primary", 1.0, "NETWORK"),
    ]
    report = run(sample)
    assert report["score_source"] == "primary@example.invalid"
    assert report["score"] == 9.5
    assert report["decision"] == "review"


def test_first_metric_used_without_primary(sample, cve):
    cve["metrics"]["cvssMetricV31"] = [
        make_metric("first@example.invalid", "Secondary", 9.2, "LOCAL"),
        make_metric("second@example.invalid", "Secondary", 3.0, "NETWORK"),
    ]
    report = run(sample)
    assert report["score_source"] == "first@example.invalid"
    assert report["decision"] == "review"


def test_score_and_field_from_same_metric(sample, cve):
    # Висока оцінка Primary без LOCAL і LOCAL у Secondary не поєднуються.
    cve["metrics"]["cvssMetricV31"] = [
        make_metric("secondary@example.invalid", "Secondary", 8.0, "LOCAL"),
        make_metric("primary@example.invalid", "Primary", 9.9, "NETWORK"),
    ]
    assert run(sample)["decision"] == "other"


def test_payload_is_not_modified(sample):
    before = copy.deepcopy(sample)
    run(sample)
    assert sample == before
