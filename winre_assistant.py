"""Constrained Groq assistant, XROS key protection, and explicit recovery actions."""

import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import socket
import string
import subprocess
import urllib.error
import urllib.request


DEFAULT_MODEL = "qwen/qwen3.8-27b"
GROQ_CHAT_URL = "https://api.groq.com/openai/v1/chat/completions"
GROQ_CONNECT_HOST = "api.groq.com"
GROQ_CONNECT_PORT = 443
GROQ_MAX_RESPONSE_BYTES = 256 * 1024
COMMAND_SHELLS = ("powershell", "cmd")
COMMAND_SHELL_LABELS = {"powershell": "PowerShell", "cmd": "CMD"}
MAX_SUGGESTED_COMMANDS = 8
MAX_COMMAND_LENGTH = 4000
COMMAND_TIMEOUT = 120
COMMAND_OUTPUT_LIMIT = 12000
GROQ_REQUEST_DEFAULTS = {
    "temperature": 0.6,
    "max_completion_tokens": 2048,
    "top_p": 0.95,
    "reasoning_effort": "default",
    "stream": True,
    "stop": None,
    "response_format": {"type": "json_object"},
}

# XROS is NoVir's own obfuscation layer for the embedded Groq key: a SHA-256
# counter-mode keystream (XOR) plus an integrity tag, encoded with Base64.
# It keeps the key out of plain sight in the source and binary; it is not a
# substitute for a server-side secret because any local client can be reversed.
XROS_PREFIX = "XROS1:"
XROS_MASTER_KEY = b"NoVir-XROS-WinRE-Groq-2026-12-25"
EMBEDDED_GROQ_KEY_XROS = "XROS1:wjONylX/2kUtsYAStWysDjcSt2lXvo/XrWMhrBr/APKt1DVWPl0+5wVtMDoOJyK2andd+k3UbIqUaYuvCxzl+Bei7CALpJTK"

ACTION_LABELS = {
    "initialize_network": "Настроить сеть WinRE (драйверы и связь)",
    "inspect_installation": "Проверить файлы установки Windows",
    "check_disk_readonly": "Проверить диск без исправлений",
    "verify_system_files": "Проверить системные файлы офлайн",
    "repair_system_files": "Исправить системные файлы офлайн",
}

NET_CLASS_GUID = "{4d36e972-e325-11ce-bfc1-08002be10318}"
_NET_CLASS_RE = re.compile(
    r"(?im)^[ \t]*Class[ \t]*=[ \t]*Net(?:Trans|Service)?[ \t]*(?:;.*)?\r?$")
_NET_GUID_RE = re.compile(
    r"(?i)ClassGUID[ \t]*=[ \t]*\{4d36e972-e325-11ce-bfc1-08002be10318\}")
_OFFLINE_HIVE_MOUNT = "NoVirOfflineSystem"


class AssistantError(ValueError):
    pass


# ---------------------------------------------------------------------------
# XROS key protection
# ---------------------------------------------------------------------------

def _xros_keystream(master_key, length):
    blocks = []
    produced = 0
    counter = 0
    while produced < length:
        blocks.append(hashlib.sha256(
            master_key + b":" + counter.to_bytes(8, "big")).digest())
        produced += 32
        counter += 1
    return b"".join(blocks)[:length]


def xros_encrypt(plaintext, master_key=XROS_MASTER_KEY):
    if isinstance(plaintext, str):
        plaintext = plaintext.encode("utf-8")
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("XROS plaintext must be bytes or str")
    data = bytes(plaintext)
    stream = _xros_keystream(master_key, len(data))
    cipher = bytes(a ^ b for a, b in zip(data, stream))
    tag = hashlib.sha256(master_key + b"|tag|" + cipher).digest()[:16]
    return XROS_PREFIX + base64.b64encode(cipher + tag).decode("ascii")


def xros_decrypt(token, master_key=XROS_MASTER_KEY):
    token = str(token or "").strip()
    if not token.startswith(XROS_PREFIX):
        raise AssistantError("Данные XROS повреждены")
    try:
        raw = base64.b64decode(
            token[len(XROS_PREFIX):].encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError):
        raise AssistantError("Данные XROS повреждены") from None
    if len(raw) < 17:
        raise AssistantError("Данные XROS повреждены")
    cipher, tag = raw[:-16], raw[-16:]
    expected = hashlib.sha256(master_key + b"|tag|" + cipher).digest()[:16]
    if not hmac.compare_digest(tag, expected):
        raise AssistantError("Данные XROS повреждены")
    stream = _xros_keystream(master_key, len(cipher))
    return bytes(a ^ b for a, b in zip(cipher, stream))


def resolve_groq_api_key(api_key=""):
    """Return the explicit key, GROQ_API_KEY override, or the embedded key."""
    explicit = str(api_key or "").strip()
    if explicit:
        return explicit
    env_key = os.environ.get("GROQ_API_KEY", "").strip()
    if env_key:
        return env_key
    try:
        decoded = xros_decrypt(EMBEDDED_GROQ_KEY_XROS).decode("utf-8").strip()
    except (AssistantError, UnicodeDecodeError):
        raise AssistantError(
            "Встроенный ключ Groq (XROS) повреждён. "
            "Задайте переменную окружения GROQ_API_KEY до запуска NoVir.") from None
    if not decoded:
        raise AssistantError(
            "Встроенный ключ Groq (XROS) пуст. "
            "Задайте переменную окружения GROQ_API_KEY до запуска NoVir.")
    return decoded


# ---------------------------------------------------------------------------
# Groq assistant
# ---------------------------------------------------------------------------

def normalize_command_shell(shell):
    value = str(shell or "").strip().lower()
    if not value:
        return "powershell"
    if value in ("powershell", "powershell.exe", "pwsh", "pwsh.exe",
                 "ps", "ps1", "windows powershell"):
        return "powershell"
    if value in ("cmd", "cmd.exe", "command", "command prompt"):
        return "cmd"
    return ""


def validate_recommendation(content):
    content = str(content or "").strip()
    if content.startswith("```"):
        content = re.sub(r"^```[a-zA-Z0-9_-]*\s*", "", content)
        content = re.sub(r"\s*```$", "", content)
    try:
        data = json.loads(content)
    except (TypeError, ValueError) as error:
        raise AssistantError("Помощник вернул ответ не в формате JSON") from error
    if not isinstance(data, dict):
        raise AssistantError("Ответ помощника имеет неверную структуру")
    diagnosis = data.get("diagnosis")
    if not isinstance(diagnosis, str) or not diagnosis.strip():
        raise AssistantError("В ответе отсутствует описание проблемы")
    raw_actions = data.get("actions", [])
    if not isinstance(raw_actions, list):
        raise AssistantError("Список рекомендуемых действий повреждён")
    actions = []
    seen = set()
    for item in raw_actions:
        if not isinstance(item, dict):
            continue
        action_id = item.get("id")
        if (not isinstance(action_id, str)
                or action_id not in ACTION_LABELS or action_id in seen):
            continue
        seen.add(action_id)
        reason = item.get("reason", "")
        if not isinstance(reason, str):
            reason = ""
        actions.append({
            "id": action_id,
            "label": ACTION_LABELS[action_id],
            "reason": reason[:500],
        })
        if len(actions) >= 5:
            break
    raw_commands = data.get("commands", [])
    commands = []
    seen_commands = set()
    if isinstance(raw_commands, list):
        for item in raw_commands:
            if not isinstance(item, dict):
                continue
            command = item.get("command")
            if not isinstance(command, str):
                continue
            command = command.strip()
            if (not command or len(command) > MAX_COMMAND_LENGTH
                    or "\x00" in command):
                continue
            shell = normalize_command_shell(item.get("shell"))
            if shell not in COMMAND_SHELLS:
                continue
            key = (shell, command)
            if key in seen_commands:
                continue
            seen_commands.add(key)
            reason = item.get("reason", "")
            if not isinstance(reason, str):
                reason = ""
            commands.append({
                "shell": shell,
                "shell_label": COMMAND_SHELL_LABELS[shell],
                "command": command,
                "reason": reason[:500],
            })
            if len(commands) >= MAX_SUGGESTED_COMMANDS:
                break
    raw_questions = data.get("questions", [])
    questions = []
    if isinstance(raw_questions, list):
        questions = [
            str(value)[:300]
            for value in raw_questions[:5]
            if isinstance(value, str)
        ]
    return {
        "diagnosis": diagnosis[:4000],
        "actions": actions,
        "commands": commands,
        "questions": questions,
    }


def _groq_system_prompt():
    return (
        "Ты живой, дружелюбный и толковый ИИ-помощник NoVir по Windows и WinRE. "
        "Общайся прямо с пользователем, как нормальный знакомый айтишник: "
        "просто, тепло, по-человечески и без канцелярита. "
        "Никогда не пиши о пользователе в третьем лице («Пользователь поздоровался...», "
        "«Пользователь сообщил...») — всегда обращайся напрямую (подстраивайся под тон: "
        "на «даров»/«привет» отвечай так же легко и по-простому, а не официально). "
        "Если пользователь просто поздоровался, шутит или болтает — ответь живо и коротко, "
        "спроси, чем помочь с компом; в этом случае actions и commands оставь пустыми, "
        "а questions можно оставить пустым, чтобы не повторяться. "
        "NoVir работает с правами администратора в Windows или в среде восстановления WinRE. "
        "Ты сам не запускаешь команды: NoVir покажет их пользователю и выполнит только после "
        "явного подтверждения. "
        "Верни только JSON с полями diagnosis (твой обычный живой ответ пользователю, строка), "
        "actions (массив объектов id и reason), commands (массив объектов shell, command, reason) "
        "и questions (массив коротких уточняющих вопросов, только если реально нужно что-то доспросить "
        "и ты не спросил это уже в diagnosis). "
        "Разрешённые id действий: initialize_network, inspect_installation, "
        "check_disk_readonly, verify_system_files, repair_system_files. "
        "В commands указывай конкретные неинтерактивные команды диагностики "
        "или исправления, когда они реально полезны по делу. "
        "shell — строка powershell или cmd; command — одна команда или "
        "однострочный скрипт без Markdown; reason — коротко и понятно, зачем она нужна. "
        "Предпочитай PowerShell. Не предлагай интерактивные команды, "
        "ожидающие ввод, пароли или ключи. Не предлагай опасные и "
        "необратимые операции (форматирование, удаление разделов, "
        "отключение загрузчика, массовое удаление файлов), если пользователь "
        "явно не просит именно это; предупреждай о риске в reason. "
        "Учитывай, что в WinRE системный диск может быть X:, а Windows "
        "установлена на другом диске; не угадывай буквы без необходимости. "
        "Если команды не нужны, верни пустой массив commands. "
        "Не проси отправлять пароли, ключи или личные файлы. "
        "Не утверждай, что исправление уже выполнено. "
        "В истории диалога могут передаваться выводы команд и действий, "
        "которые пользователь уже выполнил в NoVir: учитывай их и отвечай по сути."
    )


def _normalize_history(history, max_messages=8, max_chars=7000):
    if not isinstance(history, (list, tuple)):
        return []
    cleaned = []
    used = 0
    for item in reversed(list(history)[-max_messages:]):
        if not isinstance(item, dict):
            continue
        role = item.get("role")
        content = item.get("content")
        if role not in ("user", "assistant") or not isinstance(content, str):
            continue
        text = content.strip()
        if not text:
            continue
        if role == "assistant":
            stripped = text.strip()
            try:
                parsed = json.loads(stripped)
                if not isinstance(parsed, dict):
                    raise ValueError("not dict")
                if len(stripped) > 1500:
                    diag = str(parsed.get("diagnosis", ""))[:1350]
                    text = json.dumps(
                        {"diagnosis": diag, "actions": [], "commands": [], "questions": []},
                        ensure_ascii=False,
                    )
                else:
                    text = stripped
            except ValueError:
                text = json.dumps(
                    {
                        "diagnosis": stripped[:1350],
                        "actions": [],
                        "commands": [],
                        "questions": [],
                    },
                    ensure_ascii=False,
                )
        elif len(text) > 1500:
            text = text[:1500]
        if used + len(text) > max_chars:
            remaining = max_chars - used
            if remaining < 40:
                break
            if role == "assistant":
                # Keep valid JSON instead of slicing mid-object.
                break
            text = text[:remaining]
        cleaned.append({"role": role, "content": text})
        used += len(text)
    cleaned.reverse()
    return cleaned


def _groq_messages(problem, history=None):
    messages = [{"role": "system", "content": _groq_system_prompt()}]
    messages.extend(_normalize_history(history))
    messages.append({"role": "user", "content": problem})
    return messages


def _groq_request(model, problem, history=None):
    params = {
        "model": model,
        "messages": _groq_messages(problem, history=history),
    }
    params.update(GROQ_REQUEST_DEFAULTS)
    return params


def _load_groq_sdk():
    try:
        import groq
    except Exception:
        return None
    if not hasattr(groq, "Groq"):
        return None
    return groq


def _status_error(status=None, name=""):
    try:
        status = int(status) if status is not None else None
    except (TypeError, ValueError):
        status = None
    if status in (401, 403) or name in (
            "AuthenticationError", "PermissionDeniedError"):
        return AssistantError("Groq отклонил API key или доступ к модели")
    if status == 429 or name == "RateLimitError":
        return AssistantError("Groq временно ограничил запросы")
    if status == 400 or name in ("BadRequestError", "UnprocessableEntityError"):
        return AssistantError(
            "Groq отклонил запрос: проверьте имя модели и её доступность")
    if status == 404 or name == "NotFoundError":
        return AssistantError(
            "Модель Groq не найдена или недоступна для этого ключа")
    if status:
        return AssistantError("Groq вернул HTTP %s" % status)
    if name in (
            "APITimeoutError", "APIConnectionError", "ConnectError",
            "TimeoutException", "ReadTimeout", "ConnectTimeout",
            "WriteTimeout", "PoolTimeout", "ReadError", "WriteError",
            "NetworkError", "RemoteProtocolError", "RemoteDisconnected",
            "ConnectionResetError", "ConnectionAbortedError",
            "BrokenPipeError", "SSLError", "IncompleteRead"):
        return AssistantError(
            "Нет соединения с Groq: проверьте сеть WinRE и повторите запрос")
    if name:
        return AssistantError(f"Не удалось подключиться к Groq ({name})")
    return AssistantError("Не удалось подключиться к Groq")


def _extract_message_content(raw):
    if isinstance(raw, str):
        raw = raw.encode("utf-8")
    try:
        envelope = json.loads(bytes(raw).decode("utf-8"))
    except (UnicodeDecodeError, TypeError, ValueError) as error:
        raise AssistantError("Groq вернул некорректный ответ") from error
    if not isinstance(envelope, dict):
        raise AssistantError("Groq вернул некорректный ответ")
    if envelope.get("error"):
        raise AssistantError("Groq вернул ошибку запроса")
    try:
        content = envelope["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError) as error:
        raise AssistantError("Groq вернул некорректный ответ") from error
    if not isinstance(content, str) or not content.strip():
        raise AssistantError("Groq вернул пустой ответ")
    return content


def _stream_event_content(event):
    if not isinstance(event, dict):
        return ""
    if event.get("error"):
        raise AssistantError("Groq вернул ошибку при потоковой передаче")
    choices = event.get("choices") or []
    if not isinstance(choices, list) or not choices:
        return ""
    choice = choices[0] or {}
    if not isinstance(choice, dict):
        return ""
    delta = choice.get("delta") or {}
    if not isinstance(delta, dict):
        delta = {}
    piece = delta.get("content")
    if piece is None and isinstance(choice.get("message"), dict):
        piece = choice["message"].get("content")
    return piece if isinstance(piece, str) else ""


def _request_groq_urllib(api_key, params, timeout):
    body = json.dumps(params).encode("utf-8")
    request = urllib.request.Request(
        GROQ_CHAT_URL,
        data=body,
        headers={
            "Authorization": "Bearer " + api_key,
            "Content-Type": "application/json",
            "Accept": "text/event-stream, application/json",
            "User-Agent": "NoVir/2.6",
        },
        method="POST",
    )
    pieces = []
    plain = bytearray()
    total = 0
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            content_type = ""
            headers = getattr(response, "headers", None)
            if headers is not None:
                try:
                    content_type = (headers.get("Content-Type", "") or "").lower()
                except Exception:
                    content_type = ""
            while True:
                line = response.readline()
                if not line:
                    break
                total += len(line)
                if total > GROQ_MAX_RESPONSE_BYTES:
                    raise AssistantError(
                        "Ответ Groq превышает допустимый размер")
                text = line.decode("utf-8", errors="replace").strip()
                if not text:
                    continue
                if not text.startswith("data:"):
                    plain += line
                    continue
                data = text[5:].strip()
                if data == "[DONE]":
                    break
                try:
                    event = json.loads(data)
                except ValueError:
                    continue
                piece = _stream_event_content(event)
                if piece:
                    pieces.append(piece)
    except AssistantError:
        raise
    except urllib.error.HTTPError as error:
        raise _status_error(error.code) from None
    except (urllib.error.URLError, TimeoutError, socket.timeout) as error:
        reason = getattr(error, "reason", error)
        raise AssistantError("Нет соединения с Groq: %s" % reason) from None
    except OSError as error:
        raise AssistantError(
            "Не удалось подключиться к Groq: %s" % error) from None
    if pieces:
        return "".join(pieces)
    if plain:
        return _extract_message_content(bytes(plain[:GROQ_MAX_RESPONSE_BYTES]))
    raise AssistantError("Groq вернул пустой ответ")


def _request_groq_sdk(groq_module, api_key, params, timeout, client_factory=None):
    factory = client_factory
    if factory is None:
        factory = groq_module.Groq
    client = None
    try:
        client = factory(api_key=api_key, timeout=timeout, max_retries=0)
        stream = client.chat.completions.create(**params)
        pieces = []
        total = 0
        for chunk in stream:
            choices = getattr(chunk, "choices", None) or []
            if not choices:
                continue
            delta = getattr(choices[0], "delta", None)
            piece = getattr(delta, "content", None) if delta is not None else None
            if isinstance(piece, str) and piece:
                total += len(piece.encode("utf-8"))
                if total > GROQ_MAX_RESPONSE_BYTES:
                    raise AssistantError(
                        "Ответ Groq превышает допустимый размер")
                pieces.append(piece)
        if not pieces:
            raise AssistantError("Groq вернул пустой ответ")
        return "".join(pieces)
    except AssistantError:
        raise
    except Exception as error:
        status = getattr(error, "status_code", None)
        if status is None:
            response_obj = getattr(error, "response", None)
            status = getattr(response_obj, "status_code", None)
        raise _status_error(status, type(error).__name__) from None
    finally:
        if client is not None:
            try:
                client.close()
            except Exception:
                pass


def ask_groq(api_key, model, problem, timeout=60, client_factory=None,
             history=None):
    problem = str(problem or "").strip()
    model = str(model or "").strip() or DEFAULT_MODEL
    if not model or len(model) > 120:
        raise AssistantError("Укажите допустимое имя модели")
    if len(problem) < 5:
        raise AssistantError("Опишите проблему подробнее")
    if len(problem) > 6000:
        raise AssistantError(
            "Описание слишком длинное (максимум 6000 символов)")
    key = resolve_groq_api_key(api_key)
    params = _groq_request(model, problem, history=history)
    if client_factory is not None:
        content = _request_groq_sdk(
            None, key, params, timeout, client_factory=client_factory)
    else:
        groq_module = _load_groq_sdk()
        last_error = None
        used_plain_fallback = False
        for attempt in range(2):
            try:
                req_params = params
                if attempt == 1 and used_plain_fallback:
                    req_params = dict(params)
                    req_params.pop("response_format", None)
                if groq_module is not None:
                    content = _request_groq_sdk(groq_module, key, req_params, timeout)
                else:
                    content = _request_groq_urllib(key, req_params, timeout)
                last_error = None
                break
            except AssistantError as error:
                last_error = error
                msg = str(error)
                if "(APIError)" in msg and "response_format" in params:
                    used_plain_fallback = True
                retryable = used_plain_fallback or any(marker in msg for marker in (
                    "Нет соединения с Groq",
                    "Не удалось подключиться к Groq",
                    "HTTP 500", "HTTP 502", "HTTP 503", "HTTP 504",
                    "Groq вернул пустой ответ",
                ))
                if not retryable or attempt >= 1:
                    raise
                import time as _retry_time
                _retry_time.sleep(0.4)
        if last_error is not None:
            raise last_error
        try:
            return validate_recommendation(content)
        except AssistantError:
            if used_plain_fallback and isinstance(content, str) and content.strip():
                return {
                    "diagnosis": content.strip()[:4000],
                    "actions": [],
                    "commands": [],
                    "questions": [],
                }
            raise
    return validate_recommendation(content)


# ---------------------------------------------------------------------------
# Local recovery actions
# ---------------------------------------------------------------------------

def discover_windows_installations(is_file=None):
    is_file = is_file or os.path.isfile
    found = []
    for letter in string.ascii_uppercase:
        root = letter + ":\\"
        windows_dir = os.path.join(root, "Windows")
        system_hive = os.path.join(
            windows_dir, "System32", "Config", "SYSTEM")
        winload = os.path.join(
            windows_dir, "System32", "winload.exe")
        if is_file(system_hive) and is_file(winload):
            found.append({
                "root": root,
                "windows_dir": windows_dir,
            })
    return found


def _run(args, timeout=120):
    try:
        result = subprocess.run(
            args,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except subprocess.TimeoutExpired:
        return False, "Команда превысила лимит времени."
    except OSError as error:
        return False, "Не удалось запустить средство Windows: %s" % error
    output = (result.stdout or "").strip()
    return result.returncode == 0, output[-12000:] or (
        "Команда завершилась с кодом %s." % result.returncode)


def _is_winpe_environment():
    system_root = os.environ.get("SystemRoot", r"X:\Windows")
    if os.path.splitdrive(system_root)[0].upper() == "X:":
        return True
    system32 = os.path.join(system_root, "System32")
    return (os.path.isfile(os.path.join(system32, "wpeutil.exe"))
            and os.path.isfile(os.path.join(system32, "winpeshl.exe")))


def _read_inf_text(path, limit=64 * 1024):
    with open(path, "rb") as handle:
        raw = handle.read(limit)
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="ignore")
    if b"\x00" in raw[:200]:
        return raw.decode("utf-16-le", errors="ignore")
    return raw.decode("utf-8", errors="ignore")


def is_network_inf(path):
    try:
        text = _read_inf_text(path, 64 * 1024)
    except OSError:
        return False
    if _NET_CLASS_RE.search(text):
        return True
    return bool(_NET_GUID_RE.search(text))


def _hardware_id_core(device_id):
    value = str(device_id or "").strip().lower()
    if not value:
        return ""
    match = re.match(r"(pci\\ven_[0-9a-f]{4}&dev_[0-9a-f]{4})", value)
    if match:
        return match.group(1)
    match = re.match(r"(usb\\vid_[0-9a-f]{4}&pid_[0-9a-f]{4})", value)
    if match:
        return match.group(1)
    if value.startswith(("vmbus\\", "sd\\", "mmc\\")):
        return value
    return ""


def _offline_network_devices(windows_dir, runner=None):
    """Read network adapters from the offline Windows SYSTEM hive."""
    run = runner or _run
    hive = os.path.join(windows_dir, "System32", "Config", "SYSTEM")
    if not os.path.isfile(hive):
        return [], "системный реестр установленной Windows не найден"
    try:
        import winreg
    except ImportError:
        return [], "модуль winreg недоступен"
    mount_path = "HKLM\\" + _OFFLINE_HIVE_MOUNT
    run(["reg.exe", "unload", mount_path], timeout=30)
    ok, _output = run(["reg.exe", "load", mount_path, hive], timeout=60)
    if not ok:
        return [], "не удалось загрузить реестр установленной Windows"
    devices = []
    try:
        try:
            with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    _OFFLINE_HIVE_MOUNT + r"\Select") as key:
                current = int(winreg.QueryValueEx(key, "Current")[0])
        except (OSError, ValueError, TypeError):
            return [], "не удалось определить текущий ControlSet"
        class_path = (
            "%s\\ControlSet%03d\\Control\\Class\\%s"
            % (_OFFLINE_HIVE_MOUNT, current, NET_CLASS_GUID))
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, class_path) as key:
                index = 0
                while True:
                    try:
                        subkey = winreg.EnumKey(key, index)
                    except OSError:
                        break
                    index += 1
                    if not (len(subkey) == 4 and subkey.isdigit()):
                        continue
                    values = {}
                    try:
                        with winreg.OpenKey(key, subkey) as adapter_key:
                            for value_name in (
                                    "InfPath", "DriverDesc", "MatchingDeviceId"):
                                try:
                                    values[value_name] = str(
                                        winreg.QueryValueEx(
                                            adapter_key, value_name)[0])
                                except OSError:
                                    pass
                    except OSError:
                        continue
                    core = _hardware_id_core(values.get("MatchingDeviceId"))
                    if not core:
                        continue
                    devices.append({
                        "inf": values.get("InfPath", ""),
                        "description": values.get("DriverDesc", ""),
                        "hardware_id": core,
                    })
        except OSError:
            return [], "не удалось прочитать список сетевых адаптеров"
    finally:
        run(["reg.exe", "unload", mount_path], timeout=60)
    return devices, ""


def _fallback_priority(package):
    name = str(package or "").lower()
    if any(token in name for token in (
            "rt640", "rtl", "netrtl", "e1", "e2", "netefe", "netelx",
            "netl1", "netieg", "netax", "ax88", "netjme", "netk57",
            "netnvm", "netv1", "netv2", "vmxnet", "vmbus", "netvsc",
            "netmlx", "netmyk", "netr28", "netr73", "b57", "dc21", "nete1")):
        return 0
    if any(token in name for token in (
            "wlan", "wifi", "mtkw", "athw", "qcwlan", "mrvl", "bcmdhd",
            "bcmwdi", "netwtw", "netrtw")):
        return 1
    return 2


def _fallback_blocked(package):
    name = str(package or "").lower()
    blocked = (
        "c_net", "bthpan", "ndis", "wfpcapture", "lltdio", "rspndr",
        "msdri", "msux64", "netloop", "netpacer", "netlldp", "netbrdg",
        "netip6", "nettcpip", "netvchannel", "netvwif", "netavpna",
        "netsstpa", "netras", "netpgm", "netirda", "ipoib", "kdnic",
        "wintun", "wnetvsc", "usb4p2p", "netnb", "net1ic", "net1yx",
        "net2ic", "net44", "net7400", "net7500", "net7800", "net9500",
        "netbc63", "netbc64", "netg664", "netimm", "netl160", "netl1c",
        "netl260", "netvchannel", "netwew", "netwsw", "netwbw",
        "netwlv", "netwmb", "netwns",
    )
    return any(token in name for token in blocked)


def discover_network_driver_infs(windows_dir, hardware_ids=None,
                                 max_drivers=8):
    """Find network driver packages in the offline Windows DriverStore."""
    repository = os.path.join(
        windows_dir, "System32", "DriverStore", "FileRepository")
    try:
        entries = sorted(os.scandir(repository),
                         key=lambda item: item.name.lower())
    except OSError:
        return []
    wanted = [
        str(item).strip().lower()
        for item in (hardware_ids or [])
        if str(item or "").strip()
    ]
    matched = []
    fallback = []
    for entry in entries:
        try:
            if not entry.is_dir():
                continue
            names = sorted(os.listdir(entry.path))
        except OSError:
            continue
        package_inf = ""
        for name in names:
            if not name.lower().endswith(".inf"):
                continue
            candidate = os.path.join(entry.path, name)
            if not is_network_inf(candidate):
                continue
            package_inf = candidate
            if name.lower().startswith(entry.name.lower().split(".inf")[0]):
                break
        if not package_inf:
            continue
        if wanted:
            try:
                text = _read_inf_text(package_inf, 512 * 1024).lower()
            except OSError:
                continue
            if any(core in text for core in wanted):
                matched.append({"path": package_inf, "package": entry.name})
        elif not _fallback_blocked(entry.name):
            fallback.append({"path": package_inf, "package": entry.name})
    selected = matched
    if not selected and not wanted:
        selected = sorted(
            fallback,
            key=lambda item: (_fallback_priority(item["package"]),
                              item["package"].lower()),
        )
    if max_drivers and max_drivers > 0:
        selected = selected[:max_drivers]
    return selected


def load_network_drivers(windows_dir, runner=None, drvload=None):
    """Load network drivers from the offline DriverStore into running WinRE."""
    run = runner or _run
    system_root = os.environ.get("SystemRoot", r"X:\Windows")
    drvload = drvload or os.path.join(system_root, "System32", "drvload.exe")
    lines = []
    if not os.path.isfile(drvload):
        return False, ["Средство drvload.exe не найдено: загрузка драйверов невозможна."]
    devices, registry_error = _offline_network_devices(
        windows_dir, runner=runner)
    if registry_error:
        lines.append("Реестр установленной Windows: " + registry_error + ".")
    hardware_ids = []
    for device in devices:
        core = device.get("hardware_id") or ""
        if core and core not in hardware_ids:
            hardware_ids.append(core)
    packages = discover_network_driver_infs(windows_dir, hardware_ids)
    if not packages:
        if devices:
            lines.append("В DriverStore не найдено пакетов драйверов для сетевых адаптеров Windows.")
        elif registry_error:
            lines.append("Сетевые адаптеры Windows не определены; драйверы из DriverStore не загружались.")
        else:
            lines.append("В установленной Windows не найдено сетевых адаптеров PCI/USB.")
        return False, lines
    loaded = 0
    for package in packages:
        ok, output = run([drvload, package["path"]], timeout=90)
        if ok:
            loaded += 1
            lines.append("Драйвер загружен: " + package["package"])
        else:
            tail = (output or "").strip().splitlines()
            reason = tail[-1] if tail else "ошибка drvload"
            lines.append("Не удалось загрузить %s: %s" % (
                package["package"], reason[:200]))
    return loaded > 0, lines


def check_groq_connectivity(host=GROQ_CONNECT_HOST, port=GROQ_CONNECT_PORT,
                            timeout=6):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            pass
    except OSError as error:
        return False, str(error)
    return True, ""


def initialize_network(runner=None, checker=None):
    """Load NIC drivers, start WinRE networking, and verify Groq reachability."""
    run = runner or _run
    check = checker or check_groq_connectivity
    system_root = os.environ.get("SystemRoot", r"X:\Windows")
    system32 = os.path.join(system_root, "System32")
    lines = []
    if _is_winpe_environment():
        installations = discover_windows_installations()
        if installations:
            lines.append("Установка Windows: " + installations[0]["windows_dir"])
            try:
                _ok, driver_lines = load_network_drivers(
                    installations[0]["windows_dir"], runner=runner)
                lines.extend(driver_lines)
            except OSError as error:
                lines.append("Не удалось прочитать драйверы: %s" % error)
        else:
            lines.append(
                "Установленная Windows не найдена; используются только "
                "встроенные драйверы WinRE.")
        wpeutil = os.path.join(system32, "wpeutil.exe")
        ok, output = run([wpeutil, "InitializeNetwork"], timeout=120)
        lines.append("wpeutil InitializeNetwork: " + (
            "выполнено" if ok else "ошибка"))
        if not ok and output:
            lines.append(output[-1000:])
    else:
        lines.append(
            "NoVir запущен не в WinRE: загрузка драйверов не требуется.")
    connected, reason = check()
    if connected:
        lines.append(
            "Проверка связи с %s:%s: соединение установлено."
            % (GROQ_CONNECT_HOST, GROQ_CONNECT_PORT))
    else:
        suffix = " (%s)" % reason if reason else ""
        lines.append(
            "Проверка связи с %s:%s: нет соединения%s."
            % (GROQ_CONNECT_HOST, GROQ_CONNECT_PORT, suffix))
        lines.append(
            "Подключите кабель Ethernet или настроите Wi-Fi профиль "
            "(netsh wlan) и повторите настройку сети.")
    return connected, "\n".join(lines)


# ---------------------------------------------------------------------------
# Administrator PowerShell / CMD command execution
# ---------------------------------------------------------------------------

def is_admin_process():
    """Return True when NoVir can run commands with administrator rights."""
    if _is_winpe_environment():
        return True
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _system32_dir(system_root=None):
    root = system_root or os.environ.get("SystemRoot", r"C:\Windows")
    system32 = os.path.join(root, "System32")
    if not system_root and os.environ.get("PROCESSOR_ARCHITEW6432"):
        native = os.path.join(root, "SysNative")
        if os.path.isdir(native):
            return native
    return system32


def _find_shell_executable(shell, system_root=None):
    system32 = _system32_dir(system_root)
    names = ("powershell.exe", "pwsh.exe") if shell == "powershell" else ("cmd.exe",)
    for name in names:
        candidate = os.path.join(system32, name)
        if os.path.isfile(candidate):
            return candidate
    for name in names:
        found = shutil.which(name)
        if found:
            return found
    return ""


def _build_shell_args(shell, command, executable):
    if shell == "powershell":
        prologue = (
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            "$OutputEncoding = [Console]::OutputEncoding; "
            "try { $Host.UI.RawUI.BufferSize = "
            "New-Object System.Management.Automation.Host.Size(2048, 9999) } "
            "catch { }; "
        )
        return [
            executable, "-NoLogo", "-NoProfile", "-NonInteractive",
            "-ExecutionPolicy", "Bypass", "-Command", prologue + command,
        ]
    return [executable, "/d", "/q", "/c", command]


def _decode_console_output(data, shell="cmd"):
    if not data:
        return ""
    if shell == "powershell":
        try:
            text = data.decode("utf-8")
            if "\ufffd" not in text:
                return text
        except UnicodeDecodeError:
            pass
    encodings = []
    try:
        import ctypes
        oem = int(ctypes.windll.kernel32.GetOEMCP())
        if oem:
            encodings.append("cp%d" % oem)
    except Exception:
        pass
    encodings.extend(["utf-8", "mbcs", "cp866", "cp1251"])
    for encoding in encodings:
        try:
            return data.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
    return data.decode("utf-8", errors="replace")


def _terminate_process_tree(process):
    try:
        subprocess.run(
            ["taskkill.exe", "/PID", str(process.pid), "/T", "/F"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=10,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception:
        pass
    try:
        if process.poll() is None:
            process.kill()
    except Exception:
        pass


def _run_shell_process(args, timeout, shell):
    try:
        process = subprocess.Popen(
            args,
            shell=False,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except OSError as error:
        return False, "Не удалось запустить оболочку: %s" % error
    try:
        raw, _ = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _terminate_process_tree(process)
        try:
            raw, _ = process.communicate(timeout=5)
        except Exception:
            raw = b""
        message = (
            "Команда превысила лимит времени (%s с) и была остановлена." % timeout)
        partial = _decode_console_output(raw or b"", shell).strip()
        if partial:
            message += "\n" + partial[-COMMAND_OUTPUT_LIMIT:]
        return False, message
    text = _decode_console_output(raw or b"", shell).strip()
    code = process.returncode if process.returncode is not None else -1
    if not text:
        text = "Команда завершилась с кодом %s." % code
    elif code != 0:
        text += "\n[код возврата: %s]" % code
    if len(text) > COMMAND_OUTPUT_LIMIT:
        text = (
            "[вывод обрезан, показаны последние %s символов]\n"
            % COMMAND_OUTPUT_LIMIT
        ) + text[-COMMAND_OUTPUT_LIMIT:]
    return code == 0, text


def run_shell_command(shell, command, timeout=COMMAND_TIMEOUT, runner=None,
                      admin_checker=None, system_root=None):
    """Run one user-confirmed PowerShell/CMD command with admin rights."""
    normalized_shell = normalize_command_shell(shell)
    if normalized_shell not in COMMAND_SHELLS:
        raise AssistantError("Оболочка команды должна быть PowerShell или CMD")
    command = str(command or "").strip()
    if not command:
        raise AssistantError("Введите команду для выполнения")
    if "\x00" in command:
        raise AssistantError("Команда содержит недопустимый символ")
    if len(command) > MAX_COMMAND_LENGTH:
        raise AssistantError(
            "Команда слишком длинная (максимум %s символов)" % MAX_COMMAND_LENGTH)
    try:
        timeout = int(timeout)
    except (TypeError, ValueError):
        timeout = COMMAND_TIMEOUT
    timeout = max(1, min(timeout, 1800))
    checker = admin_checker or is_admin_process
    if not checker():
        return False, (
            "Команда не выполнена: NoVir запущен без прав администратора. "
            "Перезапустите NoVir от имени администратора.")
    executable = _find_shell_executable(
        normalized_shell, system_root=system_root)
    if not executable:
        return False, (
            "Не найден %s.exe. Используйте другую оболочку или встроенные "
            "средства Windows." % COMMAND_SHELL_LABELS[normalized_shell])
    args = _build_shell_args(normalized_shell, command, executable)
    if runner is not None:
        return runner(args, timeout)
    return _run_shell_process(args, timeout, normalized_shell)


def run_recovery_action(action_id, installation, runner=None, checker=None):
    if not isinstance(action_id, str) or action_id not in ACTION_LABELS:
        raise AssistantError("Это действие не разрешено")
    if action_id == "initialize_network":
        return initialize_network(runner=runner, checker=checker)

    root = str((installation or {}).get("root") or "")
    if len(root) != 3 or root[1:] != ":\\" or root[0].upper() not in string.ascii_uppercase:
        raise AssistantError("Выберите найденную установку Windows")
    windows_dir = os.path.join(root, "Windows")
    if action_id == "inspect_installation":
        required = (
            os.path.join(windows_dir, "System32", "Config", "SYSTEM"),
            os.path.join(windows_dir, "System32", "winload.exe"),
            os.path.join(windows_dir, "System32", "ntoskrnl.exe"),
        )
        lines = [
            "%s: %s" % (
                path,
                "есть" if os.path.isfile(path) else "не найден")
            for path in required
        ]
        return all(os.path.isfile(path) for path in required), "\n".join(lines)
    if action_id == "check_disk_readonly":
        return (runner or _run)(
            [os.path.join(
                os.environ.get("SystemRoot", r"X:\Windows"),
                "System32", "chkdsk.exe"), root[:2]],
            timeout=300)
    if action_id in ("verify_system_files", "repair_system_files"):
        sfc = os.path.join(
            os.environ.get("SystemRoot", r"X:\Windows"),
            "System32", "sfc.exe")
        verb = "/verifyonly" if action_id == "verify_system_files" else "/scannow"
        return (runner or _run)(
            [sfc, verb, "/offbootdir=" + root, "/offwindir=" + windows_dir],
            timeout=1800)
    raise AssistantError("Это действие не разрешено")
