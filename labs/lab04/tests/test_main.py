"""Тести CLI: локальний режим, коди завершення, stdout/stderr, взаємодія модулів."""

import json
from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client, main

CVE_ID = "CVE-2099-10001"


@pytest.fixture
def sample_file(tmp_path, sample):
    path = tmp_path / "response.json"
    path.write_text(json.dumps(sample), encoding="utf-8")
    return path


@pytest.fixture
def no_network(monkeypatch):
    """Будь-який виклик fetch_response у локальному режимі — помилка тесту."""
    fake = Mock(side_effect=AssertionError("network must not be used"))
    monkeypatch.setattr(api_client, "fetch_response", fake)
    return fake


def test_local_run_prints_report(sample_file, no_network, capsys):
    code = main.main(["--cve", CVE_ID, "--input", str(sample_file)])
    out, err = capsys.readouterr()

    assert code == 0
    assert err == ""
    report = json.loads(out)
    assert report["cve_id"] == CVE_ID
    assert report["variant"] == 9
    assert report["observed"] == "NETWORK"
    assert report["decision"] == "other"
    no_network.assert_not_called()


def test_local_run_review_for_local_vector(tmp_path, sample, no_network, capsys):
    cvss = sample["vulnerabilities"][0]["cve"]["metrics"]["cvssMetricV31"][0]
    cvss["cvssData"]["attackVector"] = "LOCAL"
    path = tmp_path / "local.json"
    path.write_text(json.dumps(sample), encoding="utf-8")

    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "review"


def test_bundled_sample_file(no_network, capsys):
    path = main.Path(__file__).resolve().parents[1] / "data" / "nvd_sample.json"
    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "other"


def test_not_found_exit_code_0(tmp_path, no_network, capsys):
    path = tmp_path / "empty.json"
    path.write_text('{"vulnerabilities": []}', encoding="utf-8")
    assert main.main(["--cve", CVE_ID, "--input", str(path)]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "not_found"


def test_missing_file(tmp_path, no_network, capsys):
    path = tmp_path / "absent.json"
    code = main.main(["--cve", CVE_ID, "--input", str(path)])
    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "файл не знайдено" in err
    assert "Traceback" not in err


def test_invalid_json_file(tmp_path, no_network, capsys):
    path = tmp_path / "broken.json"
    path.write_text("{not json", encoding="utf-8")
    code = main.main(["--cve", CVE_ID, "--input", str(path)])
    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "некоректний JSON" in err


def test_invalid_structure_exit_code_1(tmp_path, no_network, capsys):
    path = tmp_path / "bad.json"
    path.write_text('{"vulnerabilities": "oops"}', encoding="utf-8")
    code = main.main(["--cve", CVE_ID, "--input", str(path)])
    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert "некоректні дані" in err


def test_id_mismatch_exit_code_1(sample_file, no_network, capsys):
    assert main.main(["--cve", "CVE-2099-20002", "--input", str(sample_file)]) == 1


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--cve", "cve-2099-10001"],
        ["--cve", "CVE-2099-123"],
        ["--cve", "CVE-99-10001"],
        ["--cve", "CVE-2099-10001 "],
        ["--cve", "CVE-2099-10001", "--unknown"],
    ],
)
def test_bad_arguments_exit_2(argv, capsys):
    with pytest.raises(SystemExit) as exc_info:
        main.main(argv)
    assert exc_info.value.code == 2
    assert capsys.readouterr().err != ""


@pytest.mark.parametrize("variant", [0, 16, True, "9", None])
def test_bad_variant_exit_2(monkeypatch, sample_file, capsys, variant):
    monkeypatch.setattr(main, "VARIANT_NUMBER", variant)
    code = main.main(["--cve", CVE_ID, "--input", str(sample_file)])
    out, err = capsys.readouterr()
    assert code == 2
    assert out == ""
    assert "VARIANT_NUMBER" in err


def test_other_variant_via_monkeypatch(monkeypatch, sample_file, capsys):
    monkeypatch.setattr(main, "VARIANT_NUMBER", 1)
    assert main.main(["--cve", CVE_ID, "--input", str(sample_file)]) == 0
    assert json.loads(capsys.readouterr().out)["decision"] == "review"


# --- Мережевий режим (підміна fetch_response) ------------------------------


def test_network_mode_uses_fetch(monkeypatch, sample, capsys):
    fake = Mock(return_value=sample)
    monkeypatch.setattr(api_client, "fetch_response", fake)
    assert main.main(["--cve", CVE_ID]) == 0
    fake.assert_called_once_with(CVE_ID)
    assert json.loads(capsys.readouterr().out)["decision"] == "other"


def _http_error(status):
    response = Mock(spec=requests.Response)
    response.status_code = status
    return requests.exceptions.HTTPError("boom secret body", response=response)


@pytest.mark.parametrize(
    "error, message",
    [
        (requests.exceptions.ReadTimeout("secret details"), "час очікування"),
        (requests.exceptions.ConnectionError("secret details"), "з'єднатися"),
        (_http_error(404), "статус 404"),
        (_http_error(503), "статус 503"),
        (api_client.UnexpectedStatusError(302), "302"),
        (requests.exceptions.JSONDecodeError("bad", "{", 1), "не є коректним JSON"),
        (requests.exceptions.TooManyRedirects("secret details"), "помилка HTTP-запиту"),
    ],
)
def test_network_errors_exit_1(monkeypatch, capsys, error, message):
    monkeypatch.setattr(api_client, "fetch_response", Mock(side_effect=error))
    code = main.main(["--cve", CVE_ID])
    out, err = capsys.readouterr()
    assert code == 1
    assert out == ""
    assert message in err
    assert "secret" not in err
    assert "Traceback" not in err


def test_api_key_never_printed(monkeypatch, sample, capsys):
    monkeypatch.setenv("NVD_API_KEY", "fake-test-key")
    monkeypatch.setattr(api_client, "fetch_response", Mock(return_value=sample))
    main.main(["--cve", CVE_ID])
    out, err = capsys.readouterr()
    assert "fake-test-key" not in out + err


def test_full_chain_with_mocked_requests(monkeypatch, sample, capsys):
    """Інтеграція main → api_client → analysis з підміною лише requests.get."""
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.return_value = sample
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert main.main(["--cve", CVE_ID]) == 0
    assert fake_get.call_args.kwargs["params"] == {"cveId": CVE_ID}
    assert fake_get.call_args.kwargs["timeout"] == (3.05, 10)
    assert json.loads(capsys.readouterr().out)["score"] == 9.8
