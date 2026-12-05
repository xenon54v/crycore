# Руководство пользователя

CryptoCore 0.2.0 — учебная CLI-утилита для AES-128, SHA-256, SHA3-256,
HMAC-SHA256 и получения ключей из паролей. Здесь приведены команды с учебными
данными. Тестовые ключи из примеров нельзя применять к реальным файлам.

## Установка

Распакуйте проект и откройте терминал в папке с `pyproject.toml`.
Понадобится Python 3.10 или новее. Для проверок совместимости установите
OpenSSL 3.x и убедитесь, что `openssl version` выполняется из терминала.

**Windows PowerShell**

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\cryptocore.exe --help
```

Команды ниже используют имя `cryptocore`. В PowerShell активируйте окружение
командой `.\.venv\Scripts\Activate.ps1` или подставьте полный путь к
`cryptocore.exe`, если запуск сценариев отключён.

**Linux и macOS**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
cryptocore --help
```

Для установки только приложения используйте `python -m pip install .`.
Редактируемая установка с `[dev]` добавляет тестовые зависимости. Пути с
пробелами заключайте в кавычки.

## Шифрование с аутентификацией

В примере `plain.bin` — любой учебный файл. При расшифровании нужны тот же
ключ, режим и AAD. AAD участвует в проверке целостности и не входит
в зашифрованные данные.

```powershell
$key = '00112233445566778899aabbccddeeff'
cryptocore --algorithm aes --mode gcm --encrypt --key $key --input plain.bin --output sealed.bin --aad 64656d6f
cryptocore --algorithm aes --mode gcm --decrypt --key $key --input sealed.bin --output restored.bin --aad 64656d6f
```

`64656d6f` — hex для байтов текста `demo`. Для передачи большого заголовка
замените `--aad 64656d6f` на `--aad-file metadata.bin` в обеих командах.
Они взаимоисключающие. Для EtM используйте те же команды с `--mode etm`.
Для внешнего GCM-контейнера `CIPHERTEXT || TAG` можно передать
`--nonce HEX` при расшифровании. Для обычного файла CryptoCore nonce уже
в первых 12 байтах. Сохраняйте его вместе с шифртекстом.

| Режим | Формат, который пишет CLI |
|---|---|
| GCM | NONCE (12 байт) + CIPHERTEXT + TAG (16 байт) |
| ETM | IV (16 байт) + CIPHERTEXT + HMAC (32 байта) |
| ECB | CIPHERTEXT с PKCS#7 |
| CBC | IV (16 байт) + CIPHERTEXT с PKCS#7 |
| CFB, OFB, CTR | IV (16 байт) + CIPHERTEXT без дополнения |

Некорректный ключ, тег или AAD дают код 1. CLI создаёт или перезаписывает
файл результата после успешного вычисления и проверки тега. Передавайте
отдельный путь для `--output`, поскольку существующий файл при успехе будет
перезаписан. Значения по умолчанию — `encrypted.bin` и `decrypted.bin`.

## Классические режимы

Следующий пример PowerShell выполняет шифрование и обратное преобразование
для всех пяти учебных режимов. ECB демонстрирует блочное преобразование,
CBC использует PKCS#7, CFB представлен с сегментом 128 бит.

```powershell
$key = '00112233445566778899aabbccddeeff'
foreach ($mode in 'ecb','cbc','cfb','ofb','ctr') {
    cryptocore --algorithm aes --mode $mode --encrypt --key $key --input plain.bin --output "$mode.enc"
    if ($LASTEXITCODE -ne 0) { throw "Encryption failed for $mode" }
    cryptocore --algorithm aes --mode $mode --decrypt --key $key --input "$mode.enc" --output "$mode.dec"
    if ($LASTEXITCODE -ne 0) { throw "Decryption failed for $mode" }
}
```

В Bash/zsh те же команды работают с `for mode in ecb cbc cfb ofb ctr; do …; done`.
При импорте внешнего шифртекста без IV-префикса укажите `--iv HEX` при
расшифровании, кроме ECB. При шифровании IV создаётся автоматически.
Без `--key` утилита создаёт AES-ключ и выводит его для последующего
расшифрования. Для дешифрования ключ обязателен.

## Хеширование и HMAC

```powershell
cryptocore dgst --algorithm sha256 --input plain.bin --output sha256.txt
cryptocore dgst --algorithm sha3-256 --input plain.bin
$expected = (((Get-Content sha256.txt -Raw).Trim()) -split '\s+')[0]
$actual = (Get-FileHash plain.bin -Algorithm SHA256).Hash
if ($actual -ne $expected) { throw 'SHA-256 mismatch' }
```

Для проверки SHA-256 вместо сохранённого локального значения можно взять
эталон из доверенного источника. В Linux доступны `sha256sum plain.bin`
или `openssl dgst -sha256 plain.bin`, на macOS — `shasum -a 256 plain.bin`.
`--input -` включает чтение байтов из stdin.

```powershell
$macKey = '3b55e01d51a57d289be3cd65922baa2e85107ec32df177656919cb600fdad097'
cryptocore dgst --hmac --key $macKey --input plain.bin --output plain.hmac
cryptocore dgst --hmac --key $macKey --input plain.bin --verify plain.hmac
```

HMAC работает с SHA-256 и непустым ключом, передаваемым в hex. `--verify`
читает первый тег из текстового файла, сверяет его и возвращает код 1 при
несовпадении. Флаг `dgst --verify` предназначен для HMAC. Для CMAC
используйте функции Python из [API.md](API.md).

## Получение ключа из пароля

```powershell
cryptocore derive --password 'Учебный пароль!' --iterations 600000 --length 16
cryptocore derive --password-file password.bin --length 32 --output master.bin
cryptocore derive --password-env CRYPTOCORE_PASSWORD --salt 00112233445566778899aabbccddeeff --length 16
```

Подготовьте `password.bin` или переменную `CRYPTOCORE_PASSWORD` для двух
последних примеров. `--password-file` читает байты буквально, включая
перевод строки и BOM при их наличии. `--password-env` и `--password`
кодируют текст в UTF-8. Укажите один источник пароля.

По умолчанию PBKDF2-HMAC-SHA256 использует 100 000 итераций и 32 байта
выхода. Соль задаётся в hex, иначе генерируются 16 случайных байт.
Вывод — `KEY_HEX SALT_HEX`. При `--output` печать сохраняется, а файл
содержит только бинарный ключ. Для восстановления ключа понадобятся пароль,
соль, число итераций, алгоритм и длина. Для AES-128 установите длину 16.
Для иерархии ключей используйте `cryptocore.kdf.derive_key` из Python.

## Быстрая памятка

| Задача | Параметры |
|---|---|
| Зашифровать или открыть AES-файл | `--algorithm aes --mode MODE --encrypt/--decrypt --key HEX --input FILE --output FILE` |
| Передать AAD | `--aad HEX` или `--aad-file FILE` с gcm или etm |
| Получить хеш | `dgst --algorithm sha256/sha3-256 --input FILE` |
| Сохранить HMAC | `dgst --hmac --key HEX --input FILE --output TAGFILE` |
| Проверить HMAC | `dgst --hmac --key HEX --input FILE --verify TAGFILE` |
| Получить ключ из пароля | `derive --password-file FILE --iterations N --length BYTES --output KEYFILE` |
| Подсказка | `cryptocore --help`, `cryptocore dgst --help`, `cryptocore derive --help` |

## Если команда завершилась ошибкой

| Сообщение или симптом | Что проверить |
|---|---|
| Команда не найдена | Активируйте то окружение, в которое установили проект, или запустите `python -m cryptocore.cli`. |
| AES-128 key must be exactly 16 bytes | Для AES нужны 32 цифры hex, то есть 16 байт. |
| IV must be exactly 16 bytes | Для классических режимов передайте 32 цифры hex либо используйте встроенный IV. |
| Authentication failed | Сверьте ключ, режим, AAD и формат контейнера. Проверьте, не усечён ли файл. |
| Could not read/write | Проверьте, что путь ведёт к файлу, родительская папка существует и доступна. |
| Неверный результат с OpenSSL | Сверьте алгоритм, размер ключа, PKCS#7, hex-представление соли и наличие IV-префикса CryptoCore. |

Код 0 означает успех, 1 — ошибку операции или проверки, 2 — неверные
аргументы CLI.

## Ключи и совместимость

Для новых шаблонов работы используйте аутентифицированное шифрование.
Храните ключ отдельно от файла, ограничивайте права доступа и не
сохраняйте stdout команды derive или автогенерации ключа в открытом логе.
Для реального пароля используйте защищённый файл или переменную окружения
с учётом правил доступа ОС. Для новых ключей используйте случайную соль
и подбирайте число итераций по допустимой задержке. Для PBKDF2-HMAC-SHA256
OWASP приводит ориентир 600 000 итераций в контексте хранения паролей.
[OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#pbkdf2).

OpenSSL `enc` обрабатывает классические режимы с явно заданными ключом и
IV. Для CryptoCore-формата отделите префикс IV. OpenSSL `enc` не
поддерживает GCM, поэтому в тестах его проверяет OpenSSL-бэкенд
`cryptography` через `AESGCM`. Системный OpenSSL также применяется
для `dgst` и `kdf`.
[Документация OpenSSL enc](https://docs.openssl.org/3.5/man1/openssl-enc/).

GnuPG работает с OpenPGP, включая ключи получателей и подписи. Форматы
файлов CryptoCore к OpenPGP не относятся.
[Руководство GnuPG](https://gnupg.org/documentation/manuals/gnupg/).
