# API CryptoCore 0.2.0

Python 3.10+, интерфейс принимает двоичные данные `bytes`, если не указано
иное. Все размеры указаны в байтах. AES работает с ключами ровно 16 байт.
Контейнеры CLI описаны в [руководстве](USERGUIDE.md). Пакет сохраняет импорты
и форматы спринтов 1–7.

```mermaid
flowchart TD
    CLI["cryptocore.cli"] --> Modes["modes и aead"]
    CLI --> Hash["hash и mac"]
    CLI --> KDF["kdf"]
    Modes --> AES["crypto.aes"]
    Modes --> Hash
    KDF --> Hash
```

## Блочный AES — `cryptocore.crypto.aes`

| Сигнатура | Назначение, результат и ошибки |
|---|---|
| `validate_key(key: bytes) -> None` | Проверяет длину ключа. `ValueError` при длине, отличной от 16. |
| `encrypt_block(block: bytes, key: bytes) -> bytes` | Шифрует ровно 16 байт. Возвращает один блок. `ValueError` при неверной длине блока или ключа. |
| `decrypt_block(block: bytes, key: bytes) -> bytes` | Расшифровывает ровно 16 байт. Те же условия и исключения. |

`BLOCK_SIZE` и `KEY_SIZE` равны 16. Для шифрования сообщений нужен режим
работы, а для защиты целостности — аутентифицированный режим.

```python
from cryptocore.crypto.aes import decrypt_block, encrypt_block, validate_key

key = bytes(range(16))  # Учебный ключ.
validate_key(key)
block = b"example block!!!"
assert decrypt_block(encrypt_block(block, key), key) == block
```

## Классические режимы — `cryptocore.modes`

| Модуль | Сигнатуры | Формат и ошибки |
|---|---|---|
| `ecb` | `encrypt(data: bytes, key: bytes) -> bytes`, `decrypt(data: bytes, key: bytes) -> bytes` | PKCS#7. Дешифрование требует ненулевой длины, кратной 16, и корректного дополнения. Нарушение формата или длины ключа вызывает `ValueError`. |
| `cbc` | `encrypt(data: bytes, key: bytes, iv: bytes) -> bytes`, `decrypt(data: bytes, key: bytes, iv: bytes) -> bytes` | Те же требования, плюс IV длиной 16 байт. Возвращается только шифртекст или исходные байты, IV передаётся отдельно. |
| `cfb`, `ofb`, `ctr` | `encrypt(data: bytes, key: bytes, iv: bytes) -> bytes`, `decrypt(data: bytes, key: bytes, iv: bytes) -> bytes` | Без дополнения, результат той же длины, что и вход. CFB использует сегмент 128 бит, CTR — начальный 128-битный счётчик big-endian. `ValueError` при неверной длине ключа или IV. |

`ecb.pad(data: bytes) -> bytes` добавляет PKCS#7 для блока 16 байт,
включая полный блок дополнения при кратной длине.
`ecb.unpad(data: bytes) -> bytes` удаляет дополнение и вызывает `ValueError`
при пустом, некратном или неверно дополненном входе.
`xor_bytes(first: bytes, second: bytes) -> bytes` в CBC, CFB, OFB и CTR
возвращает XOR пар байтов до конца более короткого аргумента.
`ctr.increment_counter(counter: bytes) -> bytes` интерпретирует вход как
big-endian и возвращает 16-байтовый результат после прибавления единицы
по модулю 2¹²⁸. В CTR передавайте исходный 16-байтовый счётчик.

```python
from cryptocore.iv import generate_iv
from cryptocore.modes import cbc, cfb, ctr, ecb, ofb

key = bytes(range(16))  # Учебный ключ.
assert ecb.unpad(ecb.pad(b"data")) == b"data"
assert ecb.decrypt(ecb.encrypt(b"data", key), key) == b"data"
for mode in (cbc, cfb, ofb, ctr):
    iv = generate_iv()
    assert mode.decrypt(mode.encrypt(b"data", key, iv), key, iv) == b"data"
assert ctr.increment_counter(bytes(16)) == bytes(15) + b"\x01"
assert ctr.xor_bytes(b"\x01", b"\x03") == b"\x02"
```

ECB раскрывает повторяющиеся блоки. CBC, CFB, OFB и CTR не проверяют
целостность. Для CBC и CFB нужен непредсказуемый IV, для OFB и CTR —
уникальный IV или диапазон счётчиков под данным ключом.

## Аутентифицированное шифрование — `modes.gcm`, `aead.etm` и `aead.common`

`AAD = bytes | Iterable[bytes]`. Вызов потребляет итератор. При повторном
вычислении передайте свежий итератор или `bytes`.
`aad_chunks(aad: AAD) -> Iterator[bytes]` выдаёт исходные байты одним
фрагментом либо проверяет и отдаёт фрагменты итератора. При фрагменте другого
типа возникает `TypeError`. `AuthenticationError(ValueError)` обозначает
несовпадение тега или повреждение формата.

| Сигнатура | Назначение и формат |
|---|---|
| `gcm.encrypt(plaintext: bytes, key: bytes, aad: AAD = b"") -> bytes` | 12 случайных байт nonce, затем шифртекст и 16 байт тега. |
| `gcm.decrypt(data: bytes, key: bytes, aad: AAD = b"", *, nonce: bytes \| None = None) -> bytes` | Возвращает исходные байты после проверки тега. При явном nonce вход состоит из шифртекста и тега без префикса. |
| `gcm.encrypt_detached(plaintext: bytes, key: bytes, nonce: bytes, aad: AAD = b"") -> tuple[bytes, bytes]` | Возвращает пару (шифртекст, тег). Уникальность nonce обеспечивает вызывающая сторона. |
| `gcm.decrypt_detached(ciphertext: bytes, tag: bytes, key: bytes, nonce: bytes, aad: AAD = b"") -> bytes` | Проверяет ровно 16 байт тега и расшифровывает шифртекст. |
| `etm.encrypt(plaintext: bytes, master_key: bytes, aad: AAD = b"") -> bytes` | 16 байт IV, затем шифртекст AES-128-CTR и 32 байта HMAC-SHA256. Ключи CTR и HMAC выводятся из 16-байтового мастер-ключа по отдельным меткам. |
| `etm.decrypt(data: bytes, master_key: bytes, aad: AAD = b"") -> bytes` | Проверяет HMAC до расшифрования CTR. |

Для обеих схем нарушение длины ключа вызывает `ValueError`, ошибка
тега или усечённый контейнер — `AuthenticationError`. В GCM пустой
nonce или превышение предела длины поля вызывает `ValueError`.
Стандартный nonce GCM равен 12 байтам. Максимум открытого текста GCM
равен (2³² − 2) × 16 байтам, AAD — 2⁶¹ − 1 байтам. При входе из файла
возможны `OSError`, а при отказе системного RNG — `RuntimeError`.

```python
from cryptocore.aead import etm
from cryptocore.aead.common import aad_chunks
from cryptocore.csprng import generate_random_bytes
from cryptocore.modes import gcm

key = generate_random_bytes(16)
aad = b"revision=2"
assert b"".join(aad_chunks([b"revision=", b"2"])) == aad
for mode in (gcm, etm):
    assert mode.decrypt(mode.encrypt(b"data", key, aad), key, aad) == b"data"
nonce = generate_random_bytes(12)
ciphertext, tag = gcm.encrypt_detached(b"data", key, nonce, aad)
assert gcm.decrypt_detached(ciphertext, tag, key, nonce, aad) == b"data"
```

## Хеши — `hash.sha256`, `hash.sha3_256`, `hash.file_hash`

`SHA256() -> SHA256` и `SHA3_256() -> SHA3_256` создают пустое накопительное
состояние. Оба класса имеют одинаковый интерфейс.

| Сигнатура | Результат и ошибки |
|---|---|
| `update(data: bytes) -> None` | Обновляет состояние. Поддерживаются bytes и bytearray. `TypeError` для неподходящего типа. |
| `digest() -> bytes` | 32 байта текущего дайджеста. Состояние остаётся доступным для последующих update. |
| `hexdigest() -> str` | 64 шестнадцатеричных символа в нижнем регистре. |
| `hash(data: bytes) -> str` (метод класса) | Хеширует вход одним вызовом. Те же требования типов, что у update. |

`create_hasher(algorithm: str, *, key: bytes | None = None) -> SHA256 | SHA3_256 | HMACSHA256`
принимает `sha256` и `sha3-256`. При переданном ключе разрешён только
`sha256` и создаётся HMAC. Для неизвестной комбинации — `ValueError`.
`hash_stream(stream: BinaryIO, algorithm: str, *, key: bytes | None = None) -> str`
читает от текущей позиции до EOF, возвращает hex и оставляет поток открытым.
`hash_file(file_path: str, algorithm: str, *, key: bytes | None = None) -> str`
открывает файл, читает блоками и закрывает свой дескриптор. Отсутствие файла
даёт `FileNotFoundError`, каталог — `ValueError`, сбой чтения — `OSError`.
Обычный хеш сверяйте с доверенным эталоном.

```python
from io import BytesIO
from cryptocore.hash.file_hash import create_hasher, hash_file, hash_stream
from cryptocore.hash.sha256 import SHA256
from cryptocore.hash.sha3_256 import SHA3_256

for name, cls in (("sha256", SHA256), ("sha3-256", SHA3_256)):
    state = create_hasher(name)
    state.update(b"a")
    state.update(b"bc")
    assert state.digest().hex() == state.hexdigest() == cls.hash(b"abc")
    assert hash_stream(BytesIO(b"abc"), name) == cls.hash(b"abc")
# hash_file("message.bin", "sha256")
```

## MAC — `mac.hmac`, `mac.file_mac` и `mac.cmac`

`HMACSHA256(key: bytes)` создаёт потоковый HMAC. `HMAC` — псевдоним класса.
Ключи произвольной длины нормализуются по HMAC, принимаются bytes и
bytearray. Выбирайте независимый случайный ключ, например 32 байта.

| Сигнатура | Результат и ошибки |
|---|---|
| `update(data: bytes) -> None` | Добавляет bytes или bytearray. `TypeError` для остальных типов. |
| `digest() -> bytes`, `hexdigest() -> str` | Снимок состояния в виде 32 байт или 64 hex-символов. |
| `compute(message: bytes) -> str`, `hash(key: bytes, message: bytes) -> str` (метод класса) | Независимый HMAC в hex. `TypeError` для неверного типа ключа или сообщения. |
| `prepare_digest() -> Callable[[bytes], bytes]` | Создаёт повторно используемый MAC для независимых сообщений с этим ключом. Порождаемый объект содержит эквивалент ключевого состояния. |

`hmac_stream(stream: BinaryIO, key: bytes) -> str` читает поток до EOF,
оставляет его открытым и возвращает hex. `hmac_file(file_path: str, key: bytes) -> str`
возвращает hex для файла и закрывает свой дескриптор. Ошибки файлов
такие же, как у `hash_file`, ошибочный тип ключа даёт `TypeError`.

`cmac_aes128(key: bytes, data: bytes) -> bytes` возвращает тег длиной
16 байт через PyCryptodome. `verify_cmac_aes128(key: bytes, data: bytes, tag: bytes) -> bool`
проверяет полный тег с `compare_digest`, несовпадение или неверная длина
тега дают `False`. Неверная длина ключа вызывает `ValueError`, неверный
тип данных может вызвать `TypeError`. CMAC доступен через Python.

```python
from hmac import compare_digest
from io import BytesIO
from cryptocore.csprng import generate_random_bytes
from cryptocore.mac import cmac_aes128, verify_cmac_aes128
from cryptocore.mac.file_mac import hmac_stream
from cryptocore.mac.hmac import HMACSHA256

key = generate_random_bytes(32)
mac = HMACSHA256(key)
mac.update(b"data")
assert compare_digest(mac.digest(), mac.prepare_digest()(b"data"))
assert mac.hexdigest() == mac.compute(b"data") == HMACSHA256.hash(key, b"data")
assert mac.hexdigest() == hmac_stream(BytesIO(b"data"), key)
cmac_key = generate_random_bytes(16)
tag = cmac_aes128(cmac_key, b"data")
assert verify_cmac_aes128(cmac_key, b"data", tag)
```

## KDF — `cryptocore.kdf`

- `pbkdf2_hmac_sha256(password: bytes | str, salt: bytes, iterations: int = 100_000, dklen: int = 32) -> bytes`
  получает ровно dklen байт. Для str используется UTF-8. Число итераций
  положительное, длина от 1 до (2³² − 1) × 32. Некорректный диапазон —
  `ValueError`, неподходящий тип пароля или соли — `TypeError`. Для новой
  записи создавайте случайную соль длиной минимум 16 байт. Результат
  определяется паролем, солью, итерациями, длиной и алгоритмом.
- `derive_key(master_key: bytes, context: str, length: int = 32) -> bytes`
  получает length байт через HMAC над UTF-8-контекстом и 32-битным
  big-endian счётчиком. Мастер-ключ и контекст непустые, предел длины
  тот же. Пустое значение или неверный диапазон дают `ValueError`, тип —
  `TypeError`. Для каждой роли нужен свой контекст. Схема со счётчиком
  задана спринтом 7. Стандарт RFC 5869 использует другой формат.

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.kdf import derive_key, pbkdf2_hmac_sha256

salt = generate_random_bytes(16)
master = pbkdf2_hmac_sha256(b"example only", salt, 600_000, 32)
aes_key = derive_key(master, "encryption", 16)
mac_key = derive_key(master, "authentication", 32)
```

## Системные функции — `csprng`, `iv`, `file_io`

| Сигнатура | Результат и ошибки |
|---|---|
| `generate_random_bytes(num_bytes: int) -> bytes` | Столько случайных байтов из os.urandom. `ValueError` для неположительной длины, `RuntimeError` при системном отказе. |
| `generate_iv() -> bytes` | 16 случайных байт с тем же поведением при отказе RNG. |
| `validate_iv(iv: bytes) -> None`, `parse_iv(iv_hex: str) -> bytes` | Проверяют длину 16 байт. Парсер принимает текст для bytes.fromhex. Ошибочная длина или hex дают `ValueError`. |
| `read_file(file_path: str) -> bytes` | Читает весь файл. `FileNotFoundError` при отсутствии, `ValueError` для каталога, `OSError` при сбое чтения. |
| `write_file(file_path: str, data: bytes) -> None` | Записывает все bytes в файл, при наличии перезаписывает. `OSError` при сбое записи. |

```python
from cryptocore.file_io import read_file, write_file
from cryptocore.iv import generate_iv, parse_iv, validate_iv

iv = generate_iv()
validate_iv(iv)
assert parse_iv(iv.hex()) == iv
write_file("iv.bin", iv)
assert read_file("iv.bin") == iv
```

## Командные адаптеры — `cryptocore.cli`, `kdf.cli`

Эти функции обслуживают сценарии CLI, параметры и коды возврата описаны
в [руководстве](USERGUIDE.md). Списки args содержат токены без имени программы.

| Сигнатура | Назначение, результат и ошибки |
|---|---|
| `build_parser() -> argparse.ArgumentParser` | Создаёт парсер режима шифрования. Ошибки аргументов при parse_args дают `SystemExit(2)`. |
| `parse_key(key_hex: str) -> bytes` | 16 байт из hex или `ValueError`. |
| `get_key(key_hex: str \| None, encrypting: bool) -> bytes` | При отсутствии ключа генерирует и выводит его для шифрования, для дешифрования — `ValueError`. Ошибку RNG передаёт как `RuntimeError`. |
| `is_weak_key(key: bytes) -> bool` | Чёрный список очевидных шаблонов. Значение False не измеряет энтропию. |
| `encrypt_data(mode: str, data: bytes, key: bytes, iv_hex: str \| None) -> bytes` | Классические режимы. Требует iv_hex=None. Добавляет IV перед шифртекстом, кроме ECB. Неизвестный режим вызывает `ValueError`. |
| `decrypt_data(mode: str, data: bytes, key: bytes, iv_hex: str \| None) -> bytes` | При отсутствии явного IV читает встроенный префикс, кроме ECB. При ошибке формата или режима — `ValueError`. |
| `parse_aead_hex(value: str, option: str) -> bytes` | Декодирует строгий hex чётной длины или вызывает `ValueError` с именем опции. |
| `process_aead(args: argparse.Namespace, data: bytes, key: bytes) -> bytes` | GCM и EtM, ожидает результат build_parser. Возможны `AuthenticationError`, `ValueError`, `OSError`, `RuntimeError`. |
| `read_expected_hmac(file_path: str) -> bytes` | Первый 64-символьный тег из текстового файла UTF-8, возможен BOM. Формат — `ValueError`, ввод-вывод — `OSError`. |
| `handle_dgst(args: list[str]) -> None` | Хеширование и HMAC. Ошибка проверки — `SystemExit(1)`, синтаксиса — `SystemExit(2)`, ошибки файлов и формата могут подниматься до main. |
| `kdf.cli.handle_derive(args: list[str]) -> None` | Вывод KEY_HEX SALT_HEX и опциональная запись бинарного ключа. Синтаксис — `SystemExit(2)`, ошибки вычисления или файлов поднимаются до main. |
| `main() -> None` | Берёт аргументы из sys.argv. Ошибки выводятся в stderr, код 1 или 2 через `SystemExit`. |

```python
from cryptocore.cli import build_parser, parse_key, encrypt_data, decrypt_data

key = parse_key("00112233445566778899aabbccddeeff")
assert build_parser().prog == "cryptocore"
sealed = encrypt_data("ctr", b"demo", key, None)
assert decrypt_data("ctr", sealed, key, None) == b"demo"
```

Полные сценарии запуска и использования адаптеров приведены в
[USERGUIDE.md](USERGUIDE.md). Сведения о границах реализации — в
[SECURITY.md](../SECURITY.md).
