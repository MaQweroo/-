#!/usr/bin/env python3
"""LinkCheck: URL heuristics and optional Google Safe Browsing lookup. MIT."""
from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import getpass
import hashlib
import http.client
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import ssl
import sys
import time
import unicodedata
from urllib.parse import (
    parse_qsl, quote, unquote, urlencode, urlsplit, urlunsplit
)


NOTICE = (
    "Возможны ложные срабатывания и пропуски угроз. "
    "Отсутствие совпадений не гарантирует безопасность."
)
ONLINE_NOTICE = (
    "Онлайн-режим передаёт полный URL Google. "
    "Google может использовать и передавать эти данные. "
    "Safe Browsing предназначен для некоммерческого использования. "
    + NOTICE
)
ADVISORY = "https://developers.google.com/safe-browsing/v4/advisory"
CONTEXT = "https://developers.google.com/search/docs/monitor-debug/security/"
SHORTENERS = {
    "bit.ly", "t.co", "tinyurl.com", "is.gd",
    "cutt.ly", "rb.gy", "goo.gl"
}


@dataclass
class Target:
    url: str
    host: str
    unicode_host: str
    scheme: str
    assumed_scheme: bool
    credentials: bool
    non_public: bool


@dataclass
class Finding:
    id: str
    level: str
    message: str


class ProviderError(Exception):
    pass


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.print_usage(sys.stderr)
        self.exit(
            2,
            "Ошибка аргументов. Используйте --help и проверьте "
            "параметры; исходный ввод скрыт.\n"
        )


def defang(host: str) -> str:
    """Обезвреживает адрес для вывода в терминале."""
    return (
        host.encode("unicode_escape")
        .decode("ascii")
        .replace(".", "[.]")
        .replace(":", "[:]")
    )


def parse_url(raw: str) -> Target:
    if not raw or len(raw) > 8192 or any(
        ch.isspace()
        or unicodedata.category(ch).startswith("C")
        or ch == "\\"
        for ch in raw
    ):
        raise ValueError(
            "Пустой, слишком длинный или неоднозначный URL; "
            "проверьте пробелы и скрытые символы."
        )

    assumed = "://" not in raw

    if assumed and re.match(
        r"^(?:https?|ftp|file|javascript|data|mailto):",
        raw,
        re.IGNORECASE
    ):
        raise ValueError(
            "Проверьте схему: ссылка должна начинаться "
            "с http:// или https://."
        )

    candidate = "https://" + raw if assumed else raw

    try:
        parts = urlsplit(candidate)

        if parts.scheme not in {"http", "https"} or not parts.hostname:
            raise ValueError

        host = parts.hostname.lower().rstrip(".")

        if not host or parts.port == 0 or "%" in host:
            raise ValueError

        _ = parts.port

        if any(not (ch.isalnum() or ch in ".-:") for ch in host):
            raise ValueError

        if ":" in host:
            ipaddress.IPv6Address(host)
        elif any(
            not label
            or len(label) > 63
            or label.startswith("-")
            or label.endswith("-")
            for label in host.split(".")
        ):
            raise ValueError

        labels = [
            label[4:].encode("ascii").decode("punycode")
            if label.startswith("xn--")
            else label
            for label in host.split(".")
        ]
        decoded = ".".join(labels)

        if any(
            unicodedata.category(ch).startswith("C")
            for ch in decoded
        ):
            raise ValueError

    except (ValueError, UnicodeError):
        raise ValueError(
            "Нужна корректная HTTP/HTTPS-ссылка "
            "с допустимым доменом и портом."
        ) from None

    try:
        private = not ipaddress.ip_address(host).is_global
    except ValueError:
        private = (
            "." not in host
            or host.endswith((
                ".local", ".localhost", ".internal",
                ".invalid", ".test"
            ))
            or host == "localhost"
            or bool(re.fullmatch(
                r"(?:0x[0-9a-f]+|[0-9]+)(?:\.[0-9]+){0,3}",
                host
            ))
        )

    path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
    query = quote(parts.query, safe="/%?:@!$&'()*+,;=-._~[]")
    normalized = urlunsplit((
        parts.scheme, parts.netloc, path, query, ""
    ))

    return Target(
        normalized,
        host,
        decoded,
        parts.scheme,
        assumed,
        parts.username is not None or parts.password is not None,
        private
    )


def check_heuristics(target: Target) -> list[Finding]:
    findings: list[Finding] = []

    def add(rule: str, level: str, message: str) -> None:
        findings.append(Finding(rule, level, message))

    if target.assumed_scheme:
        add(
            "assumed_scheme", "note",
            "Схема отсутствовала; для разбора принято https://."
        )

    if target.credentials:
        add(
            "credentials", "warn",
            "Перед настоящим доменом есть userinfo и @; "
            "это может маскировать адрес."
        )

    if target.scheme == "http":
        add(
            "http", "warn",
            "Используется HTTP без шифрования; "
            "само по себе это не доказывает фишинг."
        )

    if target.non_public:
        add(
            "non_public", "note",
            "Адрес похож на внутренний или специальный. "
            "DNS не проверялся."
        )

    try:
        ipaddress.ip_address(target.host)
        add(
            "ip_literal", "note",
            "В адресе указан IP вместо домена; "
            "это не признак заражения само по себе."
        )
    except ValueError:
        pass

    if (
        any(ord(ch) > 127 for ch in target.unicode_host)
        or "xn--" in target.host
    ):
        add(
            "idn", "note",
            "Международный домен: сравните символы "
            "с ожидаемым адресом. IDN часто легитимны."
        )

    for label in target.unicode_host.split("."):
        scripts = {
            script
            for ch in label
            for script in ("LATIN", "CYRILLIC", "GREEK")
            if script in unicodedata.name(ch, "")
        }

        if (
            "LATIN" in scripts
            and scripts.intersection({"CYRILLIC", "GREEK"})
        ):
            add(
                "mixed_scripts", "warn",
                "В одной части домена смешаны похожие "
                "символы разных алфавитов."
            )
            break

    if target.host in SHORTENERS:
        add(
            "shortener", "note",
            "Известный сокращатель скрывает конечный адрес; "
            "переход не выполнялся."
        )

    parts = urlsplit(target.url)
    path = parts.path

    for _ in range(2):
        path = unquote(path)

    filename = path.rsplit("/", 1)[-1].lower()

    if re.search(
        r"\.(exe|scr|msi|bat|cmd|ps1|vbs|js|jar|apk|dmg|pkg|com)$",
        filename
    ):
        add(
            "executable", "warn",
            "Путь похож на установщик или исполняемый файл; "
            "содержимое не загружалось."
        )

    for _, value in parse_qsl(parts.query, keep_blank_values=True):
        value = unquote(value)

        if value.strip().lower().startswith((
            "http://", "https://", "//"
        )):
            add(
                "nested_url", "note",
                "В параметре есть вложенный адрес; он не "
                "открывался и отдельно не проверялся."
            )
            break

    return findings


class SafeBrowsing:
    """Обращается только к фиксированному API Google."""

    def __init__(self, key: str, timeout: float = 8):
        if (
            not key.strip()
            or not math.isfinite(timeout)
            or not 0 < timeout <= 60
        ):
            raise ProviderError(
                "Нужны API-ключ и таймаут от 0 до 60 секунд."
            )

        self.key = key.strip()
        self.timeout = timeout
        self.cache: dict[str, tuple[float, list[str]]] = {}

    def _request(self, url: str) -> dict:
        connection = None

        try:
            connection = http.client.HTTPSConnection(
                "safebrowsing.googleapis.com",
                timeout=self.timeout,
                context=ssl.create_default_context()
            )

            path = "/v5/urls:search?" + urlencode({
                "urls": url,
                "key": self.key
            })

            connection.request(
                "GET",
                path,
                headers={
                    "Accept": "application/json",
                    "User-Agent": "LinkCheck/1.0"
                }
            )

            reply = connection.getresponse()

            if reply.status != 200:
                raise ProviderError(
                    f"Google API: HTTP {reply.status}. "
                    "Проверьте ключ, включение API и квоту."
                )

            body = reply.read(1_048_577)

            if len(body) > 1_048_576:
                raise ProviderError(
                    "Ответ Google API превышает допустимый размер."
                )

            return json.loads(body)

        except (
            OSError, http.client.HTTPException,
            ValueError, RecursionError
        ):
            # Исходное исключение может содержать ключ или URL.
            raise ProviderError(
                "Не удалось получить корректный ответ "
                "Google API; репутация неизвестна."
            ) from None

        finally:
            if connection is not None:
                connection.close()

    def lookup(self, target: Target) -> dict:
        if target.credentials or target.non_public:
            raise ProviderError(
                "URL с userinfo или внутренним адресом "
                "не отправляется внешнему сервису."
            )

        identity = hashlib.sha256(
            target.url.encode()
        ).hexdigest()

        now = time.monotonic()
        cached = self.cache.get(identity)

        if cached and cached[0] > now:
            types = list(cached[1])

            return {
                "status": "match" if types else "no_match",
                "threat_types": types,
                "cached": True
            }

        data = self._request(target.url)

        if (
            not isinstance(data, dict)
            or "error" in data
            or not isinstance(data.get("threats", []), list)
        ):
            raise ProviderError(
                "Google API вернул неожиданную структуру ответа."
            )

        duration = data.get("cacheDuration")

        if (
            not isinstance(duration, str)
            or not re.fullmatch(
                r"[0-9]{1,12}(?:\.[0-9]{1,9})?s",
                duration
            )
        ):
            raise ProviderError(
                "Google API не указал корректный срок "
                "актуальности ответа."
            )

        types: set[str] = set()

        for match in data.get("threats", []):
            if (
                not isinstance(match, dict)
                or not isinstance(match.get("url"), str)
            ):
                raise ProviderError(
                    "Google API вернул некорректное совпадение."
                )

            values = match.get("threatTypes")

            if (
                not isinstance(values, list)
                or not values
                or any(
                    not isinstance(value, str)
                    or not re.fullmatch(r"[A-Z_]{1,80}", value)
                    for value in values
                )
            ):
                raise ProviderError(
                    "Google API вернул некорректные типы угроз."
                )

            # Совпадения префиксов тоже относятся к проверяемому URL.
            types.update(values)

        ordered = sorted(types)
        ttl = float(duration[:-1])
        received = time.monotonic()

        expires = received + (
            min(ttl, 1800) if types else ttl
        )
        self.cache[identity] = (expires, ordered)

        return {
            "status": "match" if types else "no_match",
            "threat_types": ordered,
            "cached": False
        }


def analyze(
    raw: str,
    online: bool = False,
    client: SafeBrowsing | None = None
) -> dict:
    target = parse_url(raw)
    findings = check_heuristics(target)

    reputation = {
        "status": "not_checked",
        "threat_types": [],
        "cached": False
    }

    if online:
        try:
            if client is None:
                raise ProviderError(
                    "Для проверки базы нужен API-ключ "
                    "Google Safe Browsing."
                )

            reputation = client.lookup(target)

        except ProviderError as exc:
            reputation = {
                "status": "error",
                "threat_types": [],
                "cached": False,
                "message": str(exc)
            }

    if reputation["status"] == "match":
        reputation = {
            **reputation,
            "attribution": "Advisory provided by Google",
            "advisory_url": ADVISORY,
            "context_urls": [
                CONTEXT + "social-engineering",
                CONTEXT + "malware"
            ]
        }
        verdict = "known_threat"

    elif any(f.level == "warn" for f in findings):
        verdict = "attention"

    elif reputation["status"] == "no_match":
        verdict = "no_known_matches"

    else:
        verdict = "unknown"

    return {
        "tool": "LinkCheck",
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "url_identity": hashlib.sha256(
            target.url.encode()
        ).hexdigest(),
        "display_host": defang(target.host),
        "scheme": target.scheme,
        "verdict": verdict,
        "findings": [asdict(f) for f in findings],
        "reputation": reputation,
        "notice": NOTICE
    }


def render_text(report: dict) -> str:
    verdicts = {
        "known_threat":
            "В базе есть совпадение: ссылка может быть опасной.",
        "attention":
            "В адресе есть признаки, требующие внимания.",
        "no_known_matches":
            "В базе Google совпадений не найдено.",
        "unknown":
            "Репутация ссылки неизвестна."
    }

    lines = [
        "LinkCheck — " + report["display_host"],
        verdicts[report["verdict"]]
    ]

    for finding in report["findings"]:
        label = (
            "[ВНИМАНИЕ] "
            if finding["level"] == "warn"
            else "[ИНФО] "
        )
        lines.append(label + finding["message"])

    reputation = report["reputation"]

    if reputation["status"] == "not_checked":
        lines.append(
            "База угроз не проверялась. "
            "Для неё нужен --online и API-ключ."
        )

    elif reputation["status"] == "error":
        lines.append("[СБОЙ] " + reputation["message"])

    elif (
        reputation["status"] == "no_match"
        and report["verdict"] != "no_known_matches"
    ):
        lines.append("В базе Google совпадений не найдено.")

    elif reputation["status"] == "match":
        lines += [
            "Типы угроз: " + ", ".join(
                reputation["threat_types"]
            ),
            "Advisory provided by Google: " + ADVISORY,
            "О фишинге: " + CONTEXT + "social-engineering",
            "О вредоносном ПО: " + CONTEXT + "malware"
        ]

    lines += [
        "Проверяемый сайт не открывался. "
        "Значения пути и параметров скрыты.",
        NOTICE
    ]

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = SafeArgumentParser(
        description=(
            "Проверка признаков опасных ссылок "
            "без их открытия."
        )
    )

    parser.add_argument(
        "url",
        nargs="?",
        help="HTTP/HTTPS-ссылка; без аргумента программа спросит её"
    )
    parser.add_argument(
        "--online",
        action="store_true",
        help=ONLINE_NOTICE
    )
    parser.add_argument(
        "--json",
        dest="json_path",
        metavar="FILE",
        help="Сохранить JSON; '-' для stdout"
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=8,
        metavar="SECONDS",
        help="Больше 0, не больше 60 секунд"
    )

    args = parser.parse_args(argv)

    if not math.isfinite(args.timeout) or not 0 < args.timeout <= 60:
        parser.error(
            "--timeout должен быть больше 0 "
            "и не больше 60 секунд."
        )

    try:
        if args.url is None and args.json_path == "-":
            print("Вставьте ссылку:", file=sys.stderr)
            raw = input()
        else:
            raw = (
                args.url
                if args.url is not None
                else input("Вставьте ссылку: ")
            )

        parse_url(raw)
        client = None

        if args.online:
            print(ONLINE_NOTICE, file=sys.stderr)

            key = os.environ.get(
                "GOOGLE_SAFE_BROWSING_API_KEY", ""
            )

            if not key and sys.stdin.isatty():
                key = getpass.getpass(
                    "API-ключ Google Safe Browsing "
                    "(ввод скрыт): "
                )

            if key:
                client = SafeBrowsing(key, args.timeout)

        report = analyze(raw, args.online, client)

        if args.json_path:
            serialized = json.dumps(
                report, ensure_ascii=False, indent=2
            ) + "\n"

            if args.json_path == "-":
                print(serialized, end="")
            else:
                Path(args.json_path).write_text(
                    serialized, encoding="utf-8"
                )

        if args.json_path != "-":
            print(render_text(report))

    except (ValueError, ProviderError) as exc:
        print("Ошибка: " + str(exc), file=sys.stderr)
        return 2

    except OSError:
        print(
            "Не удалось прочитать ввод или сохранить отчёт. "
            "Проверьте путь и права.",
            file=sys.stderr
        )
        return 2

    except EOFError:
        print("Ссылка не введена.", file=sys.stderr)
        return 2

    except KeyboardInterrupt:
        print("\nОстановлено.", file=sys.stderr)
        return 130

    if report["reputation"]["status"] == "error":
        return 2

    return (
        1
        if report["verdict"] in {"known_threat", "attention"}
        else 0
    )


if __name__ == "__main__":
    sys.exit(main())