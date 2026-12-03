"""Клієнт NVD CVE API 2.0: формування заголовків і один GET-запит."""

import os
from typing import Any

import requests

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
REQUEST_TIMEOUT = (3.05, 10)
API_KEY_ENV = "NVD_API_KEY"


class UnexpectedStatusError(Exception):
    """Сервіс повернув статус, відмінний від 200, без HTTP-помилки (наприклад, 3xx)."""

    def __init__(self, status_code: int) -> None:
        super().__init__(f"unexpected HTTP status {status_code}")
        self.status_code = status_code


def build_headers() -> dict[str, str]:
    """Повертає заголовки запиту; ключ apiKey додається, лише якщо NVD_API_KEY непорожній.

    Змінна середовища читається під час кожного виклику, а не під час імпорту модуля.
    """
    headers = {"Accept": "application/json"}
    api_key = os.getenv(API_KEY_ENV)
    if api_key is not None and api_key.strip():
        headers["apiKey"] = api_key.strip()
    return headers


def fetch_response(cve_id: str) -> Any:
    """Виконує один GET-запит до NVD для cve_id і повертає декодований JSON.

    Винятки:
        requests.exceptions.Timeout, requests.exceptions.ConnectionError — мережа;
        requests.exceptions.HTTPError — статус 4xx/5xx;
        UnexpectedStatusError — інший статус, відмінний від 200 (перенаправлення не приймаються);
        requests.exceptions.JSONDecodeError — тіло не є коректним JSON.
    Семантичну перевірку даних виконує analysis.extract_record().
    """
    response = requests.get(
        NVD_API_URL,
        params={"cveId": cve_id},
        headers=build_headers(),
        timeout=REQUEST_TIMEOUT,
        allow_redirects=False,
    )
    response.raise_for_status()
    if response.status_code != 200:
        raise UnexpectedStatusError(response.status_code)
    return response.json()
