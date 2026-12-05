# CryptoCore 0.2.0

Учебный криптографический проект. Итоговый Sprint 8 включает документацию,
тесты, бенчмарки и демонстрацию.

- [Руководство пользователя](docs/USERGUIDE.md)
- [Справочник Python API](docs/API.md)
- [Руководство разработчика](docs/DEVELOPMENT.md)
- [Проверки безопасности](SECURITY.md)
- [История спринтов](CHANGELOG.md)

Установка и быстрый запуск из корня проекта в активном окружении Python

```text
python -m pip install -c requirements.txt -e ".[dev]"
python -m pytest -q -rs
python docs/examples/demo.py
```

## Sprint 1 — AES-128 ECB

В Sprint 1 была реализована базовая версия CryptoCore для шифрования и расшифрования файлов с использованием AES-128 в режиме ECB.

## Возможности Sprint 1

- шифрование файлов алгоритмом AES-128;
- расшифрование файлов;
- режим ECB;
- дополнение данных по стандарту PKCS#7;
- работа с текстовыми и бинарными файлами;
- проверка корректности AES-128 ключа;
- обработка ошибок командной строки;
- автоматические тесты;
- проверка совместимости ECB с OpenSSL.

## Build and installation

Создать виртуальное окружение:

```powershell
python -m venv .venv
```

Активировать его:

```powershell
.venv\Scripts\Activate.ps1
```

Установить зависимости:

```powershell
pip install -r requirements.txt
```

Установить проект:

```powershell
pip install -e .
```

После установки становится доступна команда:

```powershell
cryptocore
```

## Dependencies

Проект использует:

- Python 3.10 или новее;
- `pycryptodome` — реализация AES;
- `pytest` — автоматические тесты;
- OpenSSL — проверка совместимости реализации.

## Использование ECB

Шифрование с явно указанным выходным файлом:

```powershell
cryptocore --algorithm aes --mode ecb --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output encrypted.bin
```

Расшифрование:

```powershell
cryptocore --algorithm aes --mode ecb --decrypt --key 000102030405060708090a0b0c0d0e0f --input encrypted.bin --output decrypted.bin
```

Ключ AES-128 должен содержать ровно 16 байт и передаваться в шестнадцатеричном формате.

Пример:

```text
000102030405060708090a0b0c0d0e0f
```

## Выходной файл по умолчанию

Параметр `--output` можно не указывать.

При шифровании результат будет записан в:

```text
encrypted.bin
```

Пример:

```powershell
cryptocore --algorithm aes --mode ecb --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt
```

При расшифровании результат будет записан в:

```text
decrypted.bin
```

Пример:

```powershell
cryptocore --algorithm aes --mode ecb --decrypt --key 000102030405060708090a0b0c0d0e0f --input encrypted.bin
```

## Реализация

Основные файлы Sprint 1:

```text
src/cryptocore/
├── cli.py
├── file_io.py
├── crypto/
│   └── aes.py
└── modes/
    └── ecb.py
```

`aes.py` содержит работу с AES-примитивом из `pycryptodome`.

`ecb.py` реализует:

- PKCS#7 padding;
- PKCS#7 unpadding;
- разбиение данных на блоки по 16 байт;
- последовательное шифрование и расшифрование блоков в режиме ECB.

`file_io.py` отвечает за чтение и запись файлов в бинарном режиме.

`cli.py` реализует интерфейс командной строки, проверку аргументов, ключа и выбор операции шифрования или расшифрования.

## Тестирование Sprint 1

Автоматические тесты находятся в:

```text
tests/integration/test_cli.py
tests/unit/test_ecb.py
tests/unit/test_padding.py
```

Проверяется:

- PKCS#7 padding;
- PKCS#7 unpadding;
- шифрование и расшифрование;
- работа с несколькими блоками;
- данные размером ровно один блок;
- пустые данные;
- бинарные данные;
- неправильная длина ключа;
- некорректный ciphertext;
- повреждённый padding;
- ошибки командной строки;
- выходные файлы по умолчанию;
- полный цикл шифрования и расшифрования файла.

Запуск тестов:

```powershell
pytest -v
```

## Проверка полного цикла

Создать тестовый файл:

```powershell
"Hello CryptoCore!" | Set-Content -Encoding UTF8 plaintext.txt
```

Зашифровать:

```powershell
cryptocore --algorithm aes --mode ecb --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output encrypted.bin
```

Расшифровать:

```powershell
cryptocore --algorithm aes --mode ecb --decrypt --key 000102030405060708090a0b0c0d0e0f --input encrypted.bin --output decrypted.txt
```

Проверить совпадение файлов:

```powershell
(Get-FileHash plaintext.txt -Algorithm SHA256).Hash
(Get-FileHash decrypted.txt -Algorithm SHA256).Hash
```

Хэши должны совпадать.

## Проверка ECB через OpenSSL

Для проверки совместимости используется одинаковый AES-128 ключ.

Пример команды OpenSSL:

```powershell
openssl enc -aes-128-ecb -K 000102030405060708090a0b0c0d0e0f -nosalt -in plaintext.txt -out openssl_ecb.bin
```

Результат OpenSSL сравнивается с результатом CryptoCore побайтово.

Автоматическая проверка находится в:

```text
tests/integration/test_openssl_interop.py
```

Она проверяет, что ciphertext, полученный CryptoCore в режиме ECB, совпадает с результатом OpenSSL при одинаковом ключе и исходных данных.


## Sprint 2

Во втором спринте в CryptoCore была добавлена поддержка новых режимов работы AES:

- CBC;
- CFB-128;
- OFB;
- CTR.

Режимы CBC, CFB, OFB и CTR используют 16-байтовый IV.

При шифровании IV генерируется автоматически с помощью `os.urandom(16)` и записывается в начало выходного файла:

```text
<16-byte IV><ciphertext>
```

При расшифровании IV можно получить двумя способами:

1. автоматически из первых 16 байт входного файла;
2. явно передать через параметр `--iv`.

## Использование CBC

Шифрование:

```powershell
cryptocore --algorithm aes --mode cbc --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output encrypted.bin
```

Расшифрование с IV из файла:

```powershell
cryptocore --algorithm aes --mode cbc --decrypt --key 000102030405060708090a0b0c0d0e0f --input encrypted.bin --output decrypted.txt
```

Расшифрование с явно указанным IV:

```powershell
cryptocore --algorithm aes --mode cbc --decrypt --key 000102030405060708090a0b0c0d0e0f --iv AABBCCDDEEFF00112233445566778899 --input ciphertext.bin --output decrypted.txt
```

## Использование CFB

Шифрование:

```powershell
cryptocore --algorithm aes --mode cfb --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output encrypted.bin
```

Расшифрование:

```powershell
cryptocore --algorithm aes --mode cfb --decrypt --key 000102030405060708090a0b0c0d0e0f --input encrypted.bin --output decrypted.txt
```

## Использование OFB

Шифрование:

```powershell
cryptocore --algorithm aes --mode ofb --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output encrypted.bin
```

Расшифрование:

```powershell
cryptocore --algorithm aes --mode ofb --decrypt --key 000102030405060708090a0b0c0d0e0f --input encrypted.bin --output decrypted.txt
```

## Использование CTR

Шифрование:

```powershell
cryptocore --algorithm aes --mode ctr --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output encrypted.bin
```

Расшифрование:

```powershell
cryptocore --algorithm aes --mode ctr --decrypt --key 000102030405060708090a0b0c0d0e0f --input encrypted.bin --output decrypted.txt
```

## Особенности режимов

ECB и CBC используют дополнение PKCS#7.

CFB, OFB и CTR работают как потоковые режимы и не используют padding. Поэтому размер зашифрованных данных в этих режимах совпадает с размером исходных данных.

## Структура проекта после Sprint 2

```text
src/
└── cryptocore/
    ├── cli.py
    ├── file_io.py
    ├── iv.py
    ├── crypto/
    │   └── aes.py
    └── modes/
        ├── ecb.py
        ├── cbc.py
        ├── cfb.py
        ├── ofb.py
        └── ctr.py

tests/
├── test_cli.py
├── test_ecb.py
├── test_cbc.py
├── test_cfb.py
├── test_ofb.py
├── test_ctr.py
├── test_iv.py
└── test_padding.py
```

## Тестирование Sprint 2

Для запуска всех тестов используется команда:

```powershell
pytest -v
```

Во втором спринте дополнительно проверяются:

- генерация IV;
- проверка длины IV;
- режим CBC;
- режим CFB-128;
- режим OFB;
- режим CTR;
- работа с частичными блоками;
- отсутствие padding в потоковых режимах;
- автоматическое чтение IV из начала файла;
- работа с явно переданным параметром `--iv`;
- полный цикл шифрования и расшифрования файлов.

## Совместимость с OpenSSL

В Sprint 2 необходимо проверить совместимость CryptoCore с OpenSSL в двух направлениях:

```text
CryptoCore -> OpenSSL
OpenSSL -> CryptoCore
```

Для проверки должен использоваться одинаковый AES-128 ключ и одинаковый IV.

Пример расшифрования файла через OpenSSL:

```powershell
openssl enc -aes-128-cbc -d -K 000102030405060708090a0b0c0d0e0f -iv AABBCCDDEEFF00112233445566778899 -in ciphertext.bin -out decrypted.txt
```

Пример шифрования через OpenSSL:

```powershell
openssl enc -aes-128-cbc -K 000102030405060708090a0b0c0d0e0f -iv AABBCCDDEEFF00112233445566778899 -in plaintext.txt -out ciphertext.bin
```

## OpenSSL interoperability tests

Для проверки совместимости CryptoCore с OpenSSL используется один и тот же AES-128 ключ и одинаковый IV.

Ключ:

```text
000102030405060708090a0b0c0d0e0f
```

Пример IV:

```text
AABBCCDDEEFF00112233445566778899
```

### CryptoCore -> OpenSSL

Сначала файл шифруется через CryptoCore:

```powershell
cryptocore --algorithm aes --mode cbc --encrypt --key 000102030405060708090a0b0c0d0e0f --input plain.txt --output crypto_cbc.bin
```

Первые 16 байт файла содержат IV. Его нужно отделить от ciphertext.

Пример для PowerShell:

```powershell
$bytes = [System.IO.File]::ReadAllBytes("crypto_cbc.bin")

$iv = $bytes[0..15]
$ciphertext = $bytes[16..($bytes.Length - 1)]

[System.IO.File]::WriteAllBytes("cbc_cipher_only.bin", $ciphertext)

$ivHex = ($iv | ForEach-Object { $_.ToString("x2") }) -join ""
```

После этого ciphertext можно расшифровать через OpenSSL:

```powershell
openssl enc -aes-128-cbc -d -K 000102030405060708090a0b0c0d0e0f -iv $ivHex -in cbc_cipher_only.bin -out openssl_decrypted.txt
```

Аналогично можно проверить остальные режимы:

```powershell
openssl enc -aes-128-cfb -d -K 000102030405060708090a0b0c0d0e0f -iv $ivHex -in cfb_cipher_only.bin -out openssl_cfb_decrypted.txt
```

```powershell
openssl enc -aes-128-ofb -d -K 000102030405060708090a0b0c0d0e0f -iv $ivHex -in ofb_cipher_only.bin -out openssl_ofb_decrypted.txt
```

```powershell
openssl enc -aes-128-ctr -d -K 000102030405060708090a0b0c0d0e0f -iv $ivHex -in ctr_cipher_only.bin -out openssl_ctr_decrypted.txt
```

### OpenSSL -> CryptoCore

Сначала файл шифруется через OpenSSL.

CBC:

```powershell
openssl enc -aes-128-cbc -K 000102030405060708090a0b0c0d0e0f -iv AABBCCDDEEFF00112233445566778899 -in plain.txt -out openssl_cbc.bin
```

После этого файл расшифровывается через CryptoCore:

```powershell
cryptocore --algorithm aes --mode cbc --decrypt --key 000102030405060708090a0b0c0d0e0f --iv AABBCCDDEEFF00112233445566778899 --input openssl_cbc.bin --output decrypted_cbc.txt
```

CFB:

```powershell
openssl enc -aes-128-cfb -K 000102030405060708090a0b0c0d0e0f -iv AABBCCDDEEFF00112233445566778899 -in plain.txt -out openssl_cfb.bin
```

```powershell
cryptocore --algorithm aes --mode cfb --decrypt --key 000102030405060708090a0b0c0d0e0f --iv AABBCCDDEEFF00112233445566778899 --input openssl_cfb.bin --output decrypted_cfb.txt
```

OFB:

```powershell
openssl enc -aes-128-ofb -K 000102030405060708090a0b0c0d0e0f -iv AABBCCDDEEFF00112233445566778899 -in plain.txt -out openssl_ofb.bin
```

```powershell
cryptocore --algorithm aes --mode ofb --decrypt --key 000102030405060708090a0b0c0d0e0f --iv AABBCCDDEEFF00112233445566778899 --input openssl_ofb.bin --output decrypted_ofb.txt
```

CTR:

```powershell
openssl enc -aes-128-ctr -K 000102030405060708090a0b0c0d0e0f -iv AABBCCDDEEFF00112233445566778899 -in plain.txt -out openssl_ctr.bin
```

```powershell
cryptocore --algorithm aes --mode ctr --decrypt --key 000102030405060708090a0b0c0d0e0f --iv AABBCCDDEEFF00112233445566778899 --input openssl_ctr.bin --output decrypted_ctr.txt
```

### Автоматическая проверка

Для автоматической проверки совместимости используется файл:

```text
tests/integration/test_openssl_interop.py
```

Запуск:

```powershell
pytest tests/integration/test_openssl_interop.py -v
```

Тесты проверяют оба направления для всех режимов CBC, CFB, OFB и CTR:

```text
CryptoCore -> OpenSSL
OpenSSL -> CryptoCore
```

## Build and installation

Создать виртуальное окружение:

```powershell
python -m venv .venv
```

Активировать его:

```powershell
.venv\Scripts\Activate.ps1
```

Установить зависимости:

```powershell
pip install -r requirements.txt
```

Установить проект:

```powershell
pip install -e .
```

После установки становится доступна команда:

```powershell
cryptocore
```

## Dependencies

Проект использует:

- Python 3.10 или новее;
- `pycryptodome` — реализация AES;
- `pytest` — автоматические тесты;
- OpenSSL — проверка совместимости реализации с внешним инструментом.


## Sprint 3 — secure random key generation

В Sprint 3 в CryptoCore был добавлен отдельный модуль CSPRNG для генерации криптографически стойких случайных данных.

Для генерации используется функция:

```python
generate_random_bytes(num_bytes: int) -> bytes
```

Она реализована в файле:

```text
src/cryptocore/csprng.py
```

В качестве источника случайности используется `os.urandom()`, который получает криптографически стойкие случайные данные от операционной системы.

Обычный модуль `random` для генерации ключей и IV не используется.

## Автоматическая генерация ключа

При шифровании параметр `--key` теперь можно не указывать.

В этом случае CryptoCore автоматически создаёт случайный 16-байтовый ключ AES-128 и выводит его в терминал.

Пример:

```powershell
cryptocore --algorithm aes --mode ctr --encrypt --input plaintext.txt --output ciphertext.bin
```

Пример вывода:

```text
[INFO] Generated random key: 1a2b3c4d5e6f7890fedcba9876543210
```

Сгенерированный ключ необходимо сохранить самостоятельно, так как он не записывается в зашифрованный файл.

Для расшифрования параметр `--key` остаётся обязательным:

```powershell
cryptocore --algorithm aes --mode ctr --decrypt --key 1a2b3c4d5e6f7890fedcba9876543210 --input ciphertext.bin --output decrypted.txt
```

Если при расшифровании ключ не указан, программа завершает работу с ошибкой.

## Пользовательский ключ

При передаче собственного ключа поведение программы остаётся таким же, как в предыдущих спринтах:

```powershell
cryptocore --algorithm aes --mode cbc --encrypt --key 000102030405060708090a0b0c0d0e0f --input plaintext.txt --output ciphertext.bin
```

Если переданный пользователем ключ имеет очевидно слабый шаблон, программа выводит предупреждение в `stderr`.

Например:

```text
[WARNING] The provided key appears to be weak
```

## Генерация IV

Для режимов:

- CBC;
- CFB;
- OFB;
- CTR;

IV также создаётся через общий CSPRNG-модуль:

```python
generate_random_bytes(16)
```

Длина IV составляет 16 байт.

Формат зашифрованного файла остаётся таким же, как в Sprint 2:

```text
<16-byte IV><ciphertext>
```

## Тестирование CSPRNG

Автоматические тесты находятся в:

```text
tests/unit/test_csprng.py
```

Проверяется:

- корректная длина случайных данных;
- обработка неправильного размера;
- отсутствие совпадений среди 1000 сгенерированных AES-128 ключей;
- базовое распределение единичных и нулевых битов;
- автоматическая генерация ключа при шифровании;
- успешное расшифрование с автоматически созданным ключом.

Все тесты проекта можно запустить командой:

```powershell
pytest -v
```

## NIST Statistical Test Suite

Для дополнительной статистической проверки CSPRNG используется NIST Statistical Test Suite 2.1.2.

Тестовые данные создаются скриптом:

```text
scripts/generate_nist_data.py
```

Запуск:

```powershell
python scripts/generate_nist_data.py
```

Скрипт создаёт файл:

```text
nist_test_data.bin
```

размером 10 000 000 байт.

Для запуска NIST STS использовалась команда:

```bash
./assess 1000000
```

Параметры проверки:

```text
Длина последовательности: 1 000 000 бит
Количество последовательностей: 80
Формат: Binary
Количество тестов: 15
```

Были использованы стандартные параметры NIST STS.

Итоговый отчёт сохранён в:

```text
docs/nist/finalAnalysisReport.txt
```

Подробная процедура тестирования и результаты описаны в:

```text
TESTING.md
```

По итогам проверки критических статистических отклонений обнаружено не было.


## Sprint 4 — Cryptographic Hash Functions

В Sprint 4 в CryptoCore добавлена поддержка криптографических хеш-функций для проверки целостности данных.

Реализованы:

- SHA-256 — полностью с нуля на Python по структуре NIST FIPS 180-4;
- SHA3-256 — полностью с нуля на Python с использованием конструкции Keccak Sponge;
- потоковая обработка файлов по частям;
- отдельная команда `dgst`;
- чтение данных из файла и стандартного ввода;
- вывод результата в stdout или файл;
- interoperability-тесты со стандартными инструментами;
- тест лавинного эффекта;
- тестирование больших файлов;
- сравнительное тестирование производительности.

### SHA-256

SHA-256 реализован самостоятельно без использования `hashlib` в основном коде.

Реализация включает:

- обработку 512-битных блоков;
- padding сообщения;
- добавление 64-битной длины сообщения;
- расширение message schedule до 64 слов;
- 64 раунда преобразований;
- функции `Ch`, `Maj`, Σ0, Σ1, σ0 и σ1;
- константы SHA-256;
- получение 256-битного digest.

### SHA3-256

SHA3-256 также реализован самостоятельно.

Реализация включает:

- Keccak-f[1600];
- 1600-битное внутреннее состояние;
- sponge construction;
- этапы absorb и squeeze;
- 24 раунда Keccak;
- преобразования Theta, Rho, Pi, Chi и Iota;
- SHA-3 padding;
- 256-битный digest.

### Команда `dgst`

Для вычисления хеша используется отдельная команда:

```powershell
cryptocore dgst --algorithm sha256 --input FILE
```

Поддерживаемые алгоритмы:

```text
sha256
sha3-256
```

Пример SHA-256:

```powershell
cryptocore dgst --algorithm sha256 --input document.pdf
```

Формат результата:

```text
HASH_VALUE  INPUT_FILE
```

Пример SHA3-256:

```powershell
cryptocore dgst --algorithm sha3-256 --input document.pdf
```

### Запись результата в файл

Параметр `--output` позволяет записать результат вместо stdout:

```powershell
cryptocore dgst --algorithm sha256 --input document.pdf --output document.sha256
```

В файл записывается строка в том же формате:

```text
HASH_VALUE  INPUT_FILE
```

### Чтение из stdin

В качестве входного файла можно передать `-`.

Пример:

```powershell
python -c "import sys; sys.stdout.write('abc')" | cryptocore dgst --algorithm sha256 --input -
```

Результат:

```text
ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  -
```

Для SHA3-256:

```powershell
python -c "import sys; sys.stdout.write('abc')" | cryptocore dgst --algorithm sha3-256 --input -
```

### Потоковая обработка

Файлы не загружаются целиком в оперативную память.

CryptoCore читает данные блоками:

```text
8192 bytes
```

и последовательно передаёт их хеш-функции через `update()`.

Благодаря этому объём используемой памяти практически не зависит от размера входного файла.

### Безопасность алгоритмов

SHA-256 создаёт 256-битное значение хеша и применяется для контроля целостности данных.

SHA3-256 также создаёт 256-битный digest, но основан на другой конструкции — Keccak Sponge.

Наличие двух независимо устроенных алгоритмов позволяет CryptoCore поддерживать классическую SHA-2 и современную SHA-3 конструкции.

Хеш-функции не предназначены для шифрования данных и не требуют ключа или IV.

Поэтому команда `dgst` не принимает:

```text
--key
--mode
--encrypt
--decrypt
--iv
```

### Структура реализации

```text
src/cryptocore/hash/
├── __init__.py
├── sha256.py
├── sha3_256.py
└── file_hash.py
```

`sha256.py` содержит самописную реализацию SHA-256.

`sha3_256.py` содержит самописную реализацию SHA3-256 и Keccak-f[1600].

`file_hash.py` реализует потоковое хеширование файлов и входных потоков.

### Тестирование

Для Sprint 4 реализованы:

- Known-Answer Tests;
- проверка пустого ввода;
- стандартные NIST-векторы;
- сравнение с `hashlib`;
- interoperability с `sha256sum`;
- interoperability SHA3-256 с OpenSSL;
- проверка файлов, состоящих из нескольких chunks;
- тест большого файла;
- Avalanche Effect Test;
- CLI-тесты;
- stdin-тесты;
- performance benchmark.

Основные тесты запускаются командой:

```powershell
pytest -v
```

Подробности тестирования и результаты benchmark находятся в:

```text
TESTING.md
```

## Sprint 5 — HMAC-SHA-256

HMAC формирует 32-байтовый тег из содержимого файла и общего секретного
ключа. Проверяющая сторона вычисляет тег заново с тем же ключом и сверяет
его с ожидаемым. Изменение содержимого или использование другого ключа
приводит к несовпадению. HMAC обеспечивает целостность и аутентичность
данных при сохранении ключа в секрете. Содержимое файла остаётся читаемым.

### Команда `dgst`

- `--hmac` включает HMAC-SHA-256. В этом режиме `--algorithm sha256`
  можно указать явно или опустить. Для простого хеша алгоритм по-прежнему
  обязателен.
- `--key KEY` обязателен с `--hmac`. Укажите непустой hex-ключ без пробелов,
  с двумя цифрами на байт. Ограничения AES-128 на длину здесь не применяются.
  Для использования вне примеров выбирайте случайный секретный ключ
  длиной 32 байта и учитывайте, что аргументы команды видны в истории
  оболочки и могут быть доступны через список процессов.
- `--verify FILE` сверяет тег со значением из текстового файла. Команда
  читает первое непустое поле, проверяет 64 hex-цифры и пропускает
  имя файла. Поддерживаются оба регистра букв. При совпадении код
  завершения равен 0, при несовпадении — 1. Ошибки аргументов дают код 2.
- `--output FILE` записывает строку вида `HMAC_VALUE  INPUT_FILE_PATH`.
  Если выходной файл не задан, при генерации строка выводится на экран.
  При совместном использовании с `--verify` запись происходит после
  успешной проверки.
- `--input -` читает двоичные данные из стандартного ввода.

Генерация с сохранением в файл

```text
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input message.txt --output expected_hmac.txt
```

Проверка с тем же ключом

```text
cryptocore dgst --hmac --key 00112233445566778899aabbccddeeff --input message.txt --verify expected_hmac.txt
```

До изменения файла команда выводит `[OK] HMAC verification successful`.
Если изменить байт файла или использовать другой ключ, команда выведет
`[ERROR] HMAC verification failed`.

### Устройство HMAC

По [RFC 2104](https://www.rfc-editor.org/rfc/rfc2104) ключ длиннее
64 байт сначала хешируется SHA-256. Более короткий ключ дополняется нулями
справа до 64 байт. Полученный блок `K₀` участвует в двух вычислениях SHA-256.

```text
inner = SHA256((K₀ XOR ipad) || message)
tag   = SHA256((K₀ XOR opad) || inner)
```

`ipad` состоит из 64 байт `0x36`, а `opad` — из 64 байт `0x5C`.
Во внешнее хеширование передаются 32 байта внутреннего хеша. Реализация
использует собственную SHA-256 из спринта 4. Файл передаётся во внутренний
хеш частями по 8192 байта, поэтому память для чтения не зависит от размера
файла. При проверке два 32-байтовых тега сравниваются через
`secrets.compare_digest`, чтобы сравнение не останавливалось на первом
различающемся байте.

Сценарии проверки описаны в [TESTING.md](TESTING.md#sprint-5--hmac-sha-256).


## Sprint 6 — Аутентифицированное шифрование

AEAD одновременно шифрует содержимое и позволяет проверить его целостность
и подлинность. AAD (associated data) — дополнительные байты, которые
участвуют в проверке тега и передаются отдельно от зашифрованного файла.
Например, AAD может содержать версию формата или идентификатор записи.
Расшифрование требует побайтового совпадения AAD на обеих сторонах.

| Режим | Алгоритмы | Формат выходного файла |
| --- | --- | --- |
| `gcm` | AES-128, GCTR и GHASH | 12 байт nonce, шифротекст, 16 байт тега |
| `etm` | AES-128-CTR и HMAC-SHA-256 | 16 байт IV, шифротекст, 32 байта тега |

### Шифрование и расшифрование с AAD

```text
cryptocore --algorithm aes --mode gcm --encrypt --key 00112233445566778899aabbccddeeff --input plaintext.txt --output sealed.bin --aad aabbcc
cryptocore --algorithm aes --mode gcm --decrypt --key 00112233445566778899aabbccddeeff --input sealed.bin --output restored.txt --aad aabbcc
```

Эти же команды подходят для Encrypt-then-MAC с `--mode etm`.
Для пустого AAD можно опустить `--aad`. Для большого двоичного AAD
используйте `--aad-file metadata.bin` в обеих командах. Этот вариант читает AAD
порциями по 8192 байта. Сам входной файл шифрования или расшифрования
по-прежнему читается целиком, как в предыдущих режимах.

При неверном AAD либо изменении nonce, IV, шифротекста или тега команда
завершится с кодом 1 и сообщением `[ERROR] Authentication failed`.
Шифротекст проверяется до расшифрования. Новый выходной файл при отказе
отсутствует, а содержимое уже существующего файла сохраняется.

### Реализация GCM

Режим реализован по [NIST SP 800-38D](https://doi.org/10.6028/NIST.SP.800-38D)
на базе операции шифрования блока AES из предыдущих спринтов. GCTR увеличивает
только младшие 32 бита блока счётчика. GHASH использует таблицы произведений
в GF(2¹²⁸) по многочлену x¹²⁸ + x⁷ + x² + x + 1 и учитывает длины AAD и
шифротекста в битах. Тег образуется из результата GHASH и AES(J0).

При каждом CLI-шифровании генерируется случайный 12-байтовый nonce.
Повтор nonce с тем же ключом нарушает конфиденциальность и подлинность
сразу нескольких сообщений. Для расшифрования данных из внешней системы
с отдельным nonce используйте `--nonce HEX` или совместимый псевдоним
`--iv HEX`. В этом случае вход содержит только шифротекст и тег.
Для nonce другой длины начальный счётчик рассчитывается через GHASH.
Файл, созданный самим CryptoCore, расшифровывайте без `--nonce`
и `--iv`, чтобы nonce был прочитан из его первых 12 байт.

### Реализация Encrypt-then-MAC

Для AES-128-CTR и HMAC-SHA-256 выводятся разные ключи из одного
16-байтового мастер-ключа. Вывод использует HMAC-SHA-256 с различными
фиксированными метками CryptoCore EtM v1. Для AES берутся первые
16 байт результата, для HMAC используются все 32 байта.
Тег защищает IV, шифротекст и AAD. В конец входа HMAC добавляется
8-байтовая длина AAD в байтах (big-endian), чтобы зафиксировать
границу между шифротекстом и AAD. В выходном файле записаны
только IV, шифротекст и тег.

Сценарии проверки описаны в [TESTING.md](TESTING.md#sprint-6--aead).

## Sprint 7 — получение ключей

`cryptocore derive` получает ключ из пароля с помощью PBKDF2-HMAC-SHA256.
PBKDF2 многократно применяет HMAC, чтобы увеличить стоимость каждой попытки
перебора пароля. Число итераций задаёт стоимость одного блока в 32 байта.
Соль позволяет получать разные ключи из одного пароля. Для нового ключа
утилита по умолчанию создаёт 16 случайных байт через системный CSPRNG.

| Параметр | Назначение |
|---|---|
| `--password PASSWORD` | Пароль в UTF-8. Используйте кавычки для пробелов и учитывайте правила оболочки для спецсимволов. |
| `--password-file FILE` | Прочитать исходные байты, включая перевод строки, если он присутствует в файле. |
| `--password-env NAME` | Прочитать пароль из заданной переменной окружения и закодировать его в UTF-8. |
| `--salt HEX` | Соль в hex. При отсутствии параметра генерируются 16 случайных байт. |
| `--iterations COUNT` | Положительное число итераций. Учебное значение по умолчанию — 100 000. |
| `--length LENGTH` | Длина ключа в байтах. По умолчанию — 32. Для шифрования AES-128 в этом проекте укажите 16. |
| `--algorithm pbkdf2` | Алгоритм получения ключа. Значение по умолчанию — `pbkdf2`. |
| `--output FILE` | Записать бинарные байты ключа без соли, заменив существующий файл. |

Укажите ровно один источник пароля. Вывод команды — строка `KEY_HEX SALT_HEX`,
в том числе при указании `--output`.

```powershell
cryptocore derive --password 'Учебный пароль!' --iterations 600000 --length 16
cryptocore derive --password-file password.bin --salt 00112233445566778899aabbccddeeff --iterations 600000 --length 32 --output master.bin
```

Первая команда генерирует соль. Во второй команде соль фиксирована для
воспроизведения примера. Для повторного получения ключа сохраните соль, число
итераций, алгоритм и длину. Соль можно хранить открыто, а ключ и пароль требуют
защиты. Избегайте вывода ключа в журналы и передачи реального пароля в аргументах
процесса. Python не гарантирует стирание пароля из памяти.

Минимум для выполнения алгоритма — одна итерация. Малые значения нужны для
эталонных тестов. При использовании PBKDF2-HMAC-SHA256 для хранения паролей
OWASP рекомендует 600 000 итераций. Для нового ключа используйте уникальную
случайную соль длиной 16 байт или больше и оценивайте задержку на целевой машине.
[Рекомендации OWASP по PBKDF2](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html#pbkdf2).

### Иерархия ключей в Python

```python
from pathlib import Path
from cryptocore.kdf import derive_key

master_key = Path("master.bin").read_bytes()
aes_key = derive_key(master_key, "encryption", 16)
mac_key = derive_key(master_key, "authentication", 32)
```

У каждой роли должен быть свой постоянный контекст. Схема спринта формирует
блоки как `HMAC(master_key, UTF8(context) || BE32(counter))`, начиная со счётчика
1. Функция соединяет блоки и обрезает результат до заданной длины. Это
предписанная в задании схема со счётчиком. Стандарт HKDF из RFC 5869 задаёт
другую конструкцию.
