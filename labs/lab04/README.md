# ЛР №4. Інтеграція з NVD API та автоматизоване тестування

Консольна утиліта шукає запис CVE у National Vulnerability Database (NVD CVE API 2.0)
або в локальному JSON-файлі, перевіряє структуру відповіді, вибирає оцінку CVSS v3.1
і формує JSON-звіт за правилом варіанта.

## Варіант і правило

Варіант **9** (`shared/student.py`, `VARIANT_NUMBER = 9`) — «Локальний вектор атаки»:

```
score >= 5.0 і cvssData.attackVector == "LOCAL" → decision = "review"
```

Оцінка та поле `attackVector` беруться з однієї вибраної оцінки: перша з `type="Primary"`,
а якщо такої немає — перша в `metrics.cvssMetricV31`.

## Встановлення

З кореня репозиторію, в активованому віртуальному середовищі (Python 3.12+):

```bash
pip install -r requirements.txt
```

## Запуск

Локальний режим (без мережі):

```bash
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Запит до NVD (один ручний запит; ключ необов'язковий):

```bash
python -m labs.lab04.main --cve CVE-2021-44228
```

Якщо задано змінну середовища `NVD_API_KEY` (непорожню), ключ передається в заголовку
`apiKey`. Не записуйте справжній ключ у файли проєкту.

## Формат звіту

У stdout виводиться один JSON-об'єкт із ключами `cve_id`, `variant`, `description`,
`vuln_status`, `cvss_version`, `score`, `score_source`, `vector`, `rule`
(`threshold`, `field`, `expected`), `observed`, `decision`. Відсутні значення — `null`.

Стани `decision` (у порядку застосування): `not_found`, `rejected`,
`insufficient_data`, `review`, `other`.

Коди завершення: `0` — звіт сформовано; `1` — помилка отримання, читання чи перевірки
даних; `2` — неправильні аргументи або номер варіанта. Повідомлення про помилки — у stderr.

## Структура

| Файл | Призначення |
|------|-------------|
| `main.py` | аргументи CLI, `load_response()`, обробка помилок, виведення звіту |
| `api_client.py` | `build_headers()`, `fetch_response()` — один GET до NVD |
| `analysis.py` | `extract_record()`, `build_report()` — перевірка даних і правило |
| `data/nvd_sample.json` | синтетична відповідь `CVE-2099-10001` |
| `tests/` | тести аналізу, HTTP-клієнта та CLI |

## Перевірка

```bash
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```

Тести не звертаються до мережі: фікстура `isolated_environment` у `tests/conftest.py`
вимикає `requests.Session.request` і видаляє `NVD_API_KEY` перед кожним тестом.
