"""CLI: пошук запису CVE у NVD (або в локальному файлі) і JSON-звіт за правилом варіанта."""

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import requests

from labs.lab04 import analysis, api_client
from shared.student import VARIANT_NUMBER

CVE_PATTERN = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")

EXIT_OK = 0
EXIT_DATA_ERROR = 1
EXIT_USAGE_ERROR = 2


def load_response(path: Path) -> Any:
    """Читає локальну відповідь NVD із UTF-8 JSON-файла."""
    with path.open(encoding="utf-8") as file:
        return json.load(file)


def _cve_id(value: str) -> str:
    """Тип аргументу --cve: повний збіг із шаблоном, з урахуванням регістру."""
    if not CVE_PATTERN.fullmatch(value):
        raise argparse.ArgumentTypeError(
            "очікується ідентифікатор у форматі CVE-РРРР-NNNN (наприклад, CVE-2021-44228)"
        )
    return value


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m labs.lab04.main",
        description="Перегляд запису CVE у NVD і перевірка правила варіанта.",
    )
    parser.add_argument("--cve", required=True, type=_cve_id, help="ідентифікатор CVE")
    parser.add_argument(
        "--input",
        type=Path,
        help="шлях до локальної відповіді NVD (JSON); мережа не використовується",
    )
    return parser


def _error(message: str) -> None:
    print(f"Помилка: {message}", file=sys.stderr)


def _get_payload(cve_id: str, input_path: Path | None) -> Any:
    """Отримує відповідь із файла або з NVD; помилки перетворює на RuntimeError з повідомленням."""
    if input_path is not None:
        try:
            return load_response(input_path)
        except FileNotFoundError:
            raise RuntimeError(f"файл не знайдено: {input_path}") from None
        except UnicodeDecodeError:
            raise RuntimeError(f"файл не є текстом UTF-8: {input_path}") from None
        except json.JSONDecodeError as exc:
            raise RuntimeError(
                f"некоректний JSON у файлі {input_path} (рядок {exc.lineno})"
            ) from None
        except OSError as exc:
            raise RuntimeError(
                f"не вдалося прочитати файл {input_path}: {exc.strerror}"
            ) from None

    try:
        return api_client.fetch_response(cve_id)
    except requests.exceptions.Timeout:
        raise RuntimeError("перевищено час очікування відповіді NVD") from None
    except requests.exceptions.ConnectionError:
        raise RuntimeError("не вдалося з'єднатися з NVD") from None
    except requests.exceptions.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else "невідомий"
        raise RuntimeError(f"NVD повернув HTTP-помилку, статус {status}") from None
    except api_client.UnexpectedStatusError as exc:
        raise RuntimeError(
            f"неочікуваний статус відповіді NVD: {exc.status_code}"
        ) from None
    except requests.exceptions.JSONDecodeError:
        raise RuntimeError("відповідь NVD не є коректним JSON") from None
    except requests.exceptions.RequestException:
        raise RuntimeError("помилка HTTP-запиту до NVD") from None


def main(argv: list[str] | None = None) -> int:
    """Точка входу CLI. Повертає код завершення 0, 1 або 2."""
    if not analysis.is_valid_variant(VARIANT_NUMBER):
        _error("VARIANT_NUMBER у shared/student.py має бути цілим числом від 1 до 15")
        return EXIT_USAGE_ERROR

    args = _build_parser().parse_args(argv)

    try:
        payload = _get_payload(args.cve, args.input)
    except RuntimeError as exc:
        _error(str(exc))
        return EXIT_DATA_ERROR

    try:
        record = analysis.extract_record(payload, args.cve)
        report = analysis.build_report(record, args.cve, VARIANT_NUMBER)
    except ValueError as exc:
        _error(f"некоректні дані відповіді: {exc}")
        return EXIT_DATA_ERROR

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
