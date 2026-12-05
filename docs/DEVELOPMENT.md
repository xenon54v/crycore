# Разработка и проверка

Рабочая база спринта 8 — коммит `c63f33bc8544cf520acf733973ea241178faf349`.
Пакет называется `cryptocore`, CLI регистрируется через
`cryptocore.cli:main`. Реализация размещена в `src/cryptocore`.

## Окружение и зависимости

С Python 3.10+ создайте виртуальное окружение и выполните команды
из корня проекта. Параметр `-c requirements.txt` фиксирует версии
прямых и транзитивных зависимостей без установки неактивных платформенных
зависимостей. Необязательные внешние утилиты не устанавливаются через pip.

```bash
python -m pip install -c requirements.txt -e ".[dev]"
python -m pip check
python -m pytest -q -rs
```

| Зависимость | Зафиксированная версия | Использование |
|---|---|---|
| setuptools | 80.9.0 | Изолированная сборка через PEP 517 |
| pycryptodome | 3.23.0 | Блочный AES и AES-CMAC |
| pytest | 8.4.2 | Исполнение тестов |
| cryptography | 46.0.7 | Независимая сверка AES-GCM с OpenSSL |
| coverage | 7.13.5 | Измерение строк и ветвей, включая подпроцессы CLI |

Транзитивные версии указаны в [requirements.txt](../requirements.txt)
с маркерами Python и ОС. Проверенный стенд — Linux, Python 3.12.16.
Системные команды `sha256sum`, `shasum` и `openssl` задействуются при
наличии в PATH. Для `openssl kdf` требуется OpenSSL 3.x.
В проверенном окружении системный OpenSSL — 3.5.9, библиотека
в wheel cryptography — OpenSSL 3.5.6.

Для сборки и проверки пакета выполните

```bash
python -m pip wheel --no-deps . -w dist
python -m zipfile -l dist/cryptocore-0.2.0-py3-none-any.whl
```

## Структура тестов

| Каталог | Область |
|---|---|
| `tests/unit/` | AES, режимы, SHA-2/SHA-3, HMAC, KDF, случайность, IV и файловый ввод-вывод |
| `tests/integration/` | CLI, аутентификация, OpenSSL, системные хеши, файловые форматы и большие файлы |
| `tests/vectors/` | Фиксированные AES, GCM, CMAC, HMAC и PBKDF2 KAT |

Один запуск `python -m pytest -q -rs` проверяет весь набор с условиями
платформы и настройками по умолчанию. SHA-256 и SHA3-256 проверяются также
на фиксированных дайджестах в модульных тестах.

```bash
python -m coverage erase
python -m coverage run -m pytest -q -rs
python -m coverage combine
python -m coverage report --fail-under=90
python -m coverage json
```

Coverage собирает ветви исходного пакета и данные Python-подпроцессов.
В `coverage.json` поле totals содержит долю покрытых строк и ветвей
по отдельности. Для быстрого прогона без долгих тестов используйте
`python -m pytest -q -m "not slow"`.

Дополнительные ресурсоёмкие сценарии включаются явно. Для Linux
выберите нужную команду и учтите время работы чистой Python-реализации.

```bash
RUN_LARGE_HASH_TEST=1 python -m pytest -q tests/integration/test_hash_large_file.py -k larger_than_1gb
RUN_LARGE_HMAC_TEST=1 python -m pytest -q tests/integration/test_hmac_large_file.py
RUN_LARGE_HMAC_TEST=1 python -m pytest -q tests/unit/test_hmac.py -k process_memory
RUN_LARGE_AAD_TEST=1 python -m pytest -q tests/integration/test_gcm.py -k memory_headroom
```

В PowerShell переменную задайте отдельно, например
`$env:RUN_LARGE_HASH_TEST='1'`. Быстрый Linux-тест
`test_hash_io_above_one_gib_under_memory_limit` читает разреженный файл
1 ГиБ + 1 байт через реальный потоковый слой с лимитом 16 МиБ сверх
уже отображённой памяти процесса. Для этого теста подставляется
нативный SHA-256. Чистая Python-реализация на таком объёме проверяется
отдельным opt-in тестом. Шифрование загружает весь файл в память.

## Эталонные данные

| Алгоритм | Источник и проверка |
|---|---|
| AES-128, ECB, CBC, CFB128, OFB, CTR | [FIPS 197](https://csrc.nist.gov/pubs/fips/197/final), [NIST SP 800-38A, приложение F](https://csrc.nist.gov/pubs/sp/800/38/a/final). В ECB/CBC сверяются блоки из стандарта и отдельно проверяется хвост PKCS#7. |
| AES-GCM, CMAC | [Примеры NIST](https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values) для SP 800-38D и SP 800-38B. |
| SHA-256, SHA3-256 | [NIST Secure Hashing Examples](https://csrc.nist.gov/projects/cryptographic-standards-and-guidelines/example-values), [FIPS 180-4](https://csrc.nist.gov/pubs/fips/180-4/upd1/final), [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final). |
| HMAC-SHA256 | [RFC 4231](https://www.rfc-editor.org/rfc/rfc4231). |
| PBKDF2-HMAC-SHA256 | [RFC 7914, §11](https://www.rfc-editor.org/rfc/rfc7914#section-11). В учебном задании указан [RFC 6070](https://www.rfc-editor.org/rfc/rfc6070), который задаёт HMAC-SHA1. |

## Производительность и демонстрация

```bash
python scripts/benchmark_aes.py --kib 64 --runs 3
python scripts/benchmark_hashes.py
python scripts/benchmark_pbkdf2.py
python docs/examples/demo.py
```

AES измеряет медианную пропускную способность по открытому тексту отдельно
для шифрования и расшифрования. SHA измеряет время на нескольких размерах,
сравнивая учебные реализации с hashlib. PBKDF2 измеряет медиану для 10 000,
100 000 и 1 000 000 итераций. Демонстрация проверяет получение ключа, GCM
с AAD, отказ при изменённой AAD, совпадение SHA-256 и проверку HMAC.
Временные файлы удаляются при выходе.

## Перед изменениями криптографического кода

Проверьте совместимость публичных сигнатур и существующих бинарных
контейнеров. Проверьте отрицательные случаи наряду с эталонными
векторами. Подробности ревизии и границы работы приведены в
[SECURITY.md](../SECURITY.md). Правила изменений — в
[CONTRIBUTING.md](../CONTRIBUTING.md).
