import os
import sys
import shutil
import string
import subprocess
import time

# Регистрация каталогов DLL для PySide6 и Shiboken6 (WinRE / WinPE / PyInstaller)
if getattr(sys, 'frozen', False):
    _basedir = getattr(sys, '_MEIPASS', os.path.dirname(sys.executable))
    for _subdir in ('', 'PySide6', 'shiboken6'):
        _p = os.path.join(_basedir, _subdir) if _subdir else _basedir
        if os.path.isdir(_p):
            if hasattr(os, 'add_dll_directory'):
                try:
                    os.add_dll_directory(_p)
                except Exception:
                    pass
            os.environ['PATH'] = _p + os.pathsep + os.environ.get('PATH', '')
else:
    try:
        import PySide6
        _pyside_dir = os.path.dirname(PySide6.__file__)
        if hasattr(os, 'add_dll_directory') and os.path.isdir(_pyside_dir):
            os.add_dll_directory(_pyside_dir)
        os.environ['PATH'] = _pyside_dir + os.pathsep + os.environ.get('PATH', '')
    except Exception:
        pass

# Безопасный импорт PySide6
try:
    from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QLineEdit, 
                                 QPushButton, QTableWidget, QTableWidgetItem, 
                                 QHeaderView, QMessageBox, QMenu, QAbstractItemView, QStyle,
                                 QFileIconProvider, QFileDialog, QProgressDialog,
                                 QDialog, QInputDialog, QApplication, QLabel)
    from PySide6.QtCore import (QFile, QFileInfo, Qt, QSize, QThread, Signal, QTimer,
                                QMimeData, QUrl, QEvent)
    from PySide6.QtGui import QIcon, QKeySequence, QShortcut
    PYSIDE_AVAILABLE = True
except Exception as _pyside_err:
    PYSIDE_AVAILABLE = False
    class QWidget: pass
    class QVBoxLayout: pass
    class QHBoxLayout: pass
    class QLineEdit: pass
    class QPushButton: pass
    class QTableWidget: pass
    class QTableWidgetItem: pass
    class QHeaderView: pass
    class QMessageBox: pass
    class QMenu: pass
    class QAbstractItemView: pass
    class QStyle: pass
    class QFileIconProvider: pass
    class QFileDialog: pass
    class QProgressDialog: pass
    class QDialog: pass
    class QInputDialog: pass
    class QApplication: pass
    class QLabel: pass
    class QFile: pass
    class QFileInfo: pass
    class QThread: pass
    class Signal: pass
    class QTimer: pass
    class QMimeData: pass
    class QUrl: pass
    class QEvent:
        Type = None
    class Qt:
        CustomContextMenu = None
        AlignCenter = None
        AlignLeft = None
        AlignVCenter = None
        ElideRight = None
        NoEditTriggers = None
        SelectRows = None
        Key_F5 = None
        Key_Back = None
        Key_Delete = None
        UserRole = None
        WidgetWithChildrenShortcut = None
        WindowModal = None
        WaitCursor = None
        Key_C = None
        Key_X = None
        Key_V = None
        Key_A = None
        Key_F2 = None
        Key_Return = None
        Key_Enter = None
        ControlModifier = None
        ShiftModifier = None
    class QSize: pass
    class QIcon: pass
    class QKeySequence: pass
    class QShortcut: pass


def tr(text):
    """Read the active NoVir language lazily to avoid an import cycle."""
    try:
        from virus_recovery import language_manager
        return language_manager.translate(text)
    except (ImportError, AttributeError):
        return text



def is_protected_system_folder(path):
    r"""
    Проверяет, является ли путь защищённой системной папкой Windows.
    Защищены: корни дисков (C:\, D:\), папка Windows и её системные компоненты (System32, SysWOW64, WinSxS),
    корневые системные каталоги Program Files, Users, ProgramData, корзина и загрузочные файлы.
    Все остальные файлы и каталоги разрешено удалять.
    """
    if not path or not isinstance(path, str):
        return True
    try:
        norm = os.path.normcase(os.path.abspath(path)).rstrip("\\")
    except Exception:
        return True

    # Корни дисков (C:, D:, E: и т.д.)
    if len(norm) <= 3 and (norm.endswith(":") or norm.endswith(":\\")):
        return True
    if len(norm) == 2 and norm[1] == ":":
        return True

    win_dir = os.environ.get("WINDIR", r"C:\Windows").lower().rstrip("\\")
    sys32 = os.path.join(win_dir, "system32").lower()
    syswow = os.path.join(win_dir, "syswow64").lower()
    winsxs = os.path.join(win_dir, "winsxs").lower()
    prog_files = os.environ.get("ProgramFiles", r"C:\Program Files").lower().rstrip("\\")
    prog_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)").lower().rstrip("\\")
    prog_data = os.environ.get("ProgramData", r"C:\ProgramData").lower().rstrip("\\")
    users_root = os.path.dirname(os.environ.get("USERPROFILE", r"C:\Users\Default")).lower().rstrip("\\")
    cur_profile = os.environ.get("USERPROFILE", "").lower().rstrip("\\")

    strictly_protected = {
        win_dir, sys32, syswow, winsxs,
        prog_files, prog_files_x86, prog_data, users_root, cur_profile,
        r"c:\boot", r"c:\recovery", r"c:\system volume information", r"c:\$recycle.bin"
    }

    if norm in strictly_protected:
        return True

    critical_files = {
        r"c:\bootmgr", r"c:\ntldr", r"c:\pagefile.sys", r"c:\hiberfil.sys", r"c:\swapfile.sys"
    }
    if norm in critical_files:
        return True

    return False


def _log_action(action, status, message):
    """Пишет действие проводника в общий журнал аудита NoVir."""
    try:
        from virus_recovery import logger
        logger.log(action, status, message)
    except Exception:
        pass


def _run_system_tool(args, timeout=300):
    """Запускает системную утилиту без окна. Возвращает (ok, stdout, stderr)."""
    try:
        completed = subprocess.run(
            args,
            capture_output=True,
            text=True,
            errors="replace",
            creationflags=0x08000000 if os.name == "nt" else 0,
            timeout=timeout)
        return completed.returncode == 0, completed.stdout or "", completed.stderr or ""
    except Exception as error:
        return False, "", str(error)


def take_ownership_path(path, timeout=300):
    """Забирает владение файлом/папкой (группа администраторов) и выдаёт полный доступ.

    Возвращает (ok, message). Для папок операции выполняются рекурсивно.
    """
    if not path or not isinstance(path, str):
        return False, "Путь не указан"
    try:
        normalized = os.path.abspath(path)
    except Exception:
        normalized = path
    if not os.path.exists(normalized) and not os.path.islink(normalized):
        return False, "Объект не существует"
    is_folder = os.path.isdir(normalized) and not os.path.islink(normalized)
    if is_folder:
        takeover_cmd = ["takeown", "/f", normalized, "/r", "/d", "y", "/a"]
        grant_cmd = ["icacls", normalized, "/grant", "*S-1-5-32-544:F", "/t", "/c", "/q"]
    else:
        takeover_cmd = ["takeown", "/f", normalized, "/a"]
        grant_cmd = ["icacls", normalized, "/grant", "*S-1-5-32-544:F", "/c", "/q"]
    ok_owner, out_owner, err_owner = _run_system_tool(takeover_cmd, timeout=timeout)
    ok_grant, out_grant, err_grant = _run_system_tool(grant_cmd, timeout=timeout)
    ok = bool(ok_owner and ok_grant)
    parts = []
    for label, ok_part, out_part, err_part in (
            ("takeown", ok_owner, out_owner, err_owner),
            ("icacls", ok_grant, out_grant, err_grant)):
        if ok_part:
            continue
        detail = (err_part or out_part or "").strip()
        if detail:
            parts.append(f"{label}: {detail[:800]}")
        else:
            parts.append(f"{label}: код возврата != 0")
    if ok:
        message = "Владелец изменён, полный доступ выдан"
    elif ok_owner or ok_grant:
        message = "Частично выполнено: " + "; ".join(parts)
    else:
        message = "; ".join(parts) or "Не удалось изменить владельца или выдать права"
    return ok, message


def unlock_path_detailed(target_path):
    """
    Находит и завершает процессы, удерживающие дескриптор файла или папки.
    Возвращает словарь со статусом:
    protected | missing | clean | unlocked | partial | failed | cancelled.
    """
    if not target_path or not os.path.exists(target_path):
        return {
            "status": "missing", "killed": [], "failed": [], "skipped": [],
            "message": "Объект не существует",
        }
    is_folder = os.path.isdir(target_path) and not os.path.islink(target_path)
    if is_folder and is_protected_system_folder(target_path):
        return {
            "status": "protected", "killed": [], "failed": [], "skipped": [],
            "message": "Защищённая системная папка: разблокировка заблокирована",
        }
    try:
        from virus_recovery import (
            scan_locking_processes_detailed, terminate_locking_processes)
    except Exception as error:
        return {
            "status": "failed", "killed": [], "failed": [], "skipped": [],
            "message": f"Модуль разблокировки недоступен: {error}",
        }
    try:
        details = scan_locking_processes_detailed(target_path)
    except Exception as error:
        return {
            "status": "failed", "killed": [], "failed": [], "skipped": [],
            "message": str(error),
        }
    if not isinstance(details, dict) or details.get("cancelled"):
        return {
            "status": "cancelled", "killed": [], "failed": [], "skipped": [],
            "message": "Сканирование отменено",
        }
    all_processes = [
        entry for entry in (details.get("processes") or [])
        if isinstance(entry, dict)
    ]
    if not all_processes:
        return {
            "status": "clean", "killed": [], "failed": [], "skipped": [],
            "message": "Блокирующих процессов не найдено",
        }
    killable = [entry for entry in all_processes if not entry.get("protected")]
    protected_skipped = [
        {
            "pid": entry.get("pid"),
            "name": entry.get("name", ""),
            "status": "protected",
            "reason": "системный или собственный процесс защищён",
        }
        for entry in all_processes if entry.get("protected")
    ]
    if not killable:
        return {
            "status": "failed", "killed": [], "failed": [], "skipped": protected_skipped,
            "message": "Найдены только защищённые системные процессы",
        }
    try:
        outcome = terminate_locking_processes(killable)
    except Exception as error:
        return {
            "status": "failed", "killed": [],
            "failed": [{"pid": e.get("pid"), "name": e.get("name", ""), "reason": str(error)} for e in killable],
            "skipped": protected_skipped,
            "message": str(error),
        }
    killed = list(outcome.get("killed", []) or [])
    failed = list(outcome.get("failed", []) or [])
    skipped = list(outcome.get("skipped", []) or []) + protected_skipped
    if killed and not failed:
        status = "unlocked"
        message = f"Завершено процессов: {len(killed)}"
    elif killed and failed:
        status = "partial"
        message = f"Завершено: {len(killed)}, не удалось: {len(failed)}"
    else:
        status = "failed"
        message = f"Не удалось завершить процессов: {len(failed)}"
    if killed:
        killed_pids = []
        for item in killed:
            try:
                pid = int(item.get("pid"))
                if pid not in killed_pids:
                    killed_pids.append(pid)
            except Exception:
                continue
        _log_action(
            "Explorer", "success" if not failed else "warning",
            f"Разблокировано: {target_path}; завершено процессов: {killed_pids}; ошибок: {len(failed)}")
    return {
        "status": status,
        "killed": killed,
        "failed": failed,
        "skipped": skipped,
        "message": message,
    }


def unlock_and_kill_locking_processes(target_path):
    """
    Находит и завершает процессы, удерживающие дескриптор файла или папки.
    Для папок проверяются все вложенные файлы, а также процессы, запущенные из неё.
    Возвращает список PID реально завершённых процессов.
    """
    result = unlock_path_detailed(target_path)
    killed_pids = []
    for item in result.get("killed", []) or []:
        try:
            pid = int(item.get("pid"))
        except Exception:
            continue
        if pid not in killed_pids:
            killed_pids.append(pid)
    return killed_pids


def force_delete_file_or_dir(target_path):
    """
    Принудительное удаление файла или папки с разблокировкой процессов,
    снятием прав (рекурсивно для папок) и планированием удаления на перезагрузку
    при необходимости.
    """
    import ctypes
    from ctypes import wintypes

    if not target_path:
        return False, "Путь не указан"
    if not os.path.exists(target_path) and not os.path.islink(target_path):
        return True, "Объект уже отсутствует"

    is_folder = os.path.isdir(target_path) and not os.path.islink(target_path)
    object_word = "Папка" if is_folder else "Файл"

    # 1. Снимаем атрибуты Read-Only / System / Hidden
    try:
        ctypes.windll.kernel32.SetFileAttributesW(target_path, 0x80)  # FILE_ATTRIBUTE_NORMAL
    except Exception:
        pass

    # 2. Забираем владение и выдаём полный доступ (рекурсивно для папок)
    try:
        take_ownership_path(target_path)
    except Exception:
        pass

    # Функция удаления атрибутов только для чтения для rmtree onerror
    def _handle_remove_readonly(func, path, exc):
        try:
            ctypes.windll.kernel32.SetFileAttributesW(path, 0x80)
            try:
                os.chmod(path, 0o777)
            except Exception:
                pass
            func(path)
        except Exception:
            pass

    def _remove_once():
        if os.path.isdir(target_path) and not os.path.islink(target_path):
            shutil.rmtree(target_path, onerror=_handle_remove_readonly)
        else:
            os.remove(target_path)

    # 3. Первая попытка обычного удаления
    try:
        _remove_once()
        return True, ("Папка удалена" if is_folder else "Файл удалён")
    except (PermissionError, OSError):
        pass

    # 4. Объект заблокирован процессом: завершаем удерживающие процессы
    killed = unlock_and_kill_locking_processes(target_path)
    if killed:
        time.sleep(0.2)

    # 5. Вторая попытка после разблокировки процессов
    try:
        _remove_once()
        msg = f"Удалено (завершено удерживающих процессов: {len(killed)})" if killed else "Успешно удалено"
        return True, msg
    except Exception:
        pass

    # 6. Если объект всё ещё заблокирован ядром — переименование и отложенное удаление
    try:
        temp_dir = os.environ.get("TEMP", os.path.dirname(os.path.abspath(target_path)))
        try:
            os.makedirs(temp_dir, exist_ok=True)
        except Exception:
            pass
        base_name = os.path.basename(target_path.rstrip("\\/")) or "object"
        temp_name = os.path.join(temp_dir, f"del_{base_name}_{int(time.time())}.tmp")
        moved_to_temp = False
        try:
            os.rename(target_path, temp_name)
            target_to_schedule = temp_name
            moved_to_temp = True
        except Exception:
            target_to_schedule = target_path

        # MOVEFILE_DELAY_UNTIL_REBOOT = 4
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.MoveFileExW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
        k.MoveFileExW.restype = wintypes.BOOL
        res = k.MoveFileExW(target_to_schedule, None, 4)
        if res != 0:
            if moved_to_temp:
                return True, (
                    f"{object_word} ещё на диске (перемещён{'а' if is_folder else ''} в {target_to_schedule}); "
                    "возможно, удерживается драйвером ядра или правами ACL. "
                    "Запланировано удаление при перезагрузке")
            return True, (
                f"{object_word} всё ещё на месте и не удалён{'а' if is_folder else ''} "
                "(возможно, блокировка драйвером ядра или правами ACL). "
                "Запланировано удаление при перезагрузке")
    except Exception as error:
        return False, f"Ошибка удаления: {error}"

    return False, (
        f"Не удалось удалить заблокированную папку" if is_folder
        else "Не удалось удалить заблокированный файл")


def _collect_tree_entries(path):
    """Возвращает (dirs, files, total_bytes) для файла или папки."""
    if os.path.isdir(path) and not os.path.islink(path):
        dirs = []
        files = []
        total = 0
        stack = [path]
        while stack:
            current = stack.pop()
            try:
                with os.scandir(current) as it:
                    for entry in it:
                        try:
                            if entry.is_symlink():
                                if entry.is_dir(follow_symlinks=False):
                                    dirs.append(entry.path)
                                else:
                                    files.append((entry.path, 0))
                            elif entry.is_dir(follow_symlinks=False):
                                dirs.append(entry.path)
                                stack.append(entry.path)
                            elif entry.is_file(follow_symlinks=False):
                                try:
                                    size = entry.stat(follow_symlinks=False).st_size
                                except Exception:
                                    size = 0
                                files.append((entry.path, size))
                                total += size
                        except Exception:
                            continue
            except Exception:
                continue
        return dirs, files, total
    size = 0
    try:
        size = os.path.getsize(path)
    except Exception:
        pass
    return [], [(path, size)], size


def _copy_file_chunked(src, dst, chunk_size=1024 * 1024, progress_cb=None, cancel_cb=None):
    """Копирует файл частями с обновлением прогресса и проверкой отмены."""
    try:
        with open(src, "rb") as fsrc, open(dst, "wb") as fdst:
            while True:
                if cancel_cb is not None and cancel_cb():
                    return False
                chunk = fsrc.read(chunk_size)
                if not chunk:
                    break
                fdst.write(chunk)
                if progress_cb is not None:
                    progress_cb(len(chunk))
    except Exception:
        return False
    try:
        shutil.copystat(src, dst)
    except Exception:
        pass
    return True


class _FileOpThread(QThread):
    """Фоновое копирование/перемещение/удаление с прогрессом и отменой."""

    progress_signal = Signal(int, str)
    done_signal = Signal(object)

    def __init__(self, operation, paths, dest_dir=None, parent=None):
        super().__init__(parent)
        self.operation = operation
        self.paths = list(paths or [])
        self.dest_dir = dest_dir
        self._cancel_requested = False

    def request_cancel(self):
        self._cancel_requested = True

    def _cancelled(self):
        try:
            return bool(self._cancel_requested) or self.isInterruptionRequested()
        except Exception:
            return bool(self._cancel_requested)

    def _emit_progress(self, percent, name):
        try:
            self.progress_signal.emit(max(0, min(100, int(percent))), str(name))
        except Exception:
            pass

    def run(self):
        try:
            if self.operation in ("copy", "move"):
                result = self._run_transfer()
            else:
                result = self._run_delete()
        except Exception as error:
            result = {
                "operation": self.operation,
                "errors": [(None, str(error))],
                "cancelled": self._cancelled(),
            }
        self.done_signal.emit(result)

    def _run_transfer(self):
        is_move = self.operation == "move"
        total_objects = max(1, len(self.paths))
        succeeded = []
        errors = []
        cancelled = False
        for index, src in enumerate(self.paths):
            name = os.path.basename(src.rstrip("\\/")) or src
            if self._cancelled():
                cancelled = True
                errors.append((name, "отменено"))
                break
            base_percent = (index / float(total_objects)) * 100.0
            span = 100.0 / float(total_objects)
            self._emit_progress(base_percent, name)
            target = os.path.join(self.dest_dir, name)
            try:
                if (os.path.normcase(os.path.abspath(src)) ==
                        os.path.normcase(os.path.abspath(target))):
                    raise FileExistsError(tr("Источник и назначение совпадают"))
                if os.path.exists(target):
                    raise FileExistsError(tr("Уже существует"))
                ok, err_text = self._transfer_one(
                    src, target, is_move, base_percent, span, name)
                if ok:
                    succeeded.append(name)
                elif err_text == "__cancelled__":
                    cancelled = True
                    errors.append((name, "отменено"))
                    break
                else:
                    errors.append((name, err_text or "ошибка"))
            except Exception as error:
                errors.append((name, str(error)))
        self._emit_progress(100, "")
        return {
            "operation": self.operation,
            "succeeded": succeeded,
            "errors": errors,
            "cancelled": cancelled,
            "dest_dir": self.dest_dir,
        }

    def _transfer_one(self, src, target, is_move, base_percent, span, name):
        if not os.path.exists(src) and not os.path.islink(src):
            return False, "источник не существует"
        is_dir = os.path.isdir(src) and not os.path.islink(src)
        # Перемещение в пределах одного тома выполняется мгновенным rename.
        if is_move:
            try:
                os.rename(src, target)
                self._emit_progress(base_percent + span, name)
                return True, ""
            except OSError:
                pass
        dirs, files, total_bytes = _collect_tree_entries(src)
        if self._cancelled():
            return False, "__cancelled__"
        processed = [0]
        last_percent = [-1]

        def on_chunk(count):
            processed[0] += count
            if total_bytes > 0:
                fraction = min(1.0, processed[0] / float(total_bytes))
            else:
                fraction = 1.0
            percent = base_percent + span * fraction
            if int(percent) != last_percent[0]:
                last_percent[0] = int(percent)
                self._emit_progress(percent, name)

        created = False
        try:
            if is_dir:
                os.makedirs(target, exist_ok=False)
                created = True
                for directory in dirs:
                    rel = os.path.relpath(directory, src)
                    try:
                        os.makedirs(os.path.join(target, rel), exist_ok=True)
                    except Exception:
                        pass
            else:
                parent = os.path.dirname(target)
                if parent:
                    os.makedirs(parent, exist_ok=True)
            for file_src, _size in files:
                if self._cancelled():
                    raise _OperationCancelled()
                if is_dir:
                    rel = os.path.relpath(file_src, src)
                    file_dst = os.path.join(target, rel)
                else:
                    file_dst = target
                parent = os.path.dirname(file_dst)
                if parent:
                    os.makedirs(parent, exist_ok=True)
                ok = _copy_file_chunked(
                    file_src, file_dst, progress_cb=on_chunk,
                    cancel_cb=self._cancelled)
                if not ok:
                    if self._cancelled():
                        raise _OperationCancelled()
                    raise OSError(f"не удалось скопировать {os.path.basename(file_src)}")
            if is_dir:
                for directory in reversed(dirs):
                    rel = os.path.relpath(directory, src)
                    try:
                        shutil.copystat(directory, os.path.join(target, rel))
                    except Exception:
                        pass
            self._emit_progress(base_percent + span, name)
        except _OperationCancelled:
            try:
                if created and os.path.isdir(target):
                    shutil.rmtree(target, ignore_errors=True)
                elif os.path.exists(target):
                    os.remove(target)
            except Exception:
                pass
            return False, "__cancelled__"
        except Exception as error:
            try:
                if created and os.path.isdir(target):
                    shutil.rmtree(target, ignore_errors=True)
                elif os.path.exists(target):
                    os.remove(target)
            except Exception:
                pass
            return False, str(error)
        if is_move:
            try:
                if is_dir:
                    shutil.rmtree(src)
                else:
                    os.remove(src)
            except Exception as error:
                return False, f"скопировано, но не удалён источник: {error}"
        return True, ""

    def _run_delete(self):
        total_objects = max(1, len(self.paths))
        deleted = []
        deferred = []
        skipped = []
        errors = []
        cancelled = False
        results = []
        for index, path in enumerate(self.paths):
            name = os.path.basename(path.rstrip("\\/")) or path
            if self._cancelled():
                cancelled = True
                skipped.append(name)
                results.append({"path": path, "ok": False, "skipped": True})
                continue
            self._emit_progress((index / float(total_objects)) * 100.0, name)
            try:
                ok, message = force_delete_file_or_dir(path)
            except Exception as error:
                ok, message = False, str(error)
            still_exists = os.path.exists(path) or os.path.islink(path)
            is_deferred = bool(ok and (
                "перезагрузк" in str(message).lower() or still_exists))
            results.append({
                "path": path, "ok": bool(ok), "deferred": is_deferred, "message": message,
            })
            if ok and is_deferred:
                deferred.append((name, message))
            elif ok:
                deleted.append(name)
            else:
                errors.append((name, message))
        self._emit_progress(100, "")
        return {
            "operation": "delete",
            "deleted": deleted,
            "deferred": deferred,
            "errors": errors,
            "skipped": skipped,
            "cancelled": cancelled,
            "results": results,
        }


class _OperationCancelled(Exception):
    pass


class _SearchThread(QThread):
    done_signal = Signal(object)

    def __init__(self, root_path, query, generation, limit=2000, parent=None):
        super().__init__(parent)
        self.root_path = root_path
        self.query = query
        self.generation = generation
        self.limit = limit
        self._cancel_requested = False

    def request_cancel(self):
        self._cancel_requested = True

    def _cancelled(self):
        try:
            return bool(self._cancel_requested) or self.isInterruptionRequested()
        except Exception:
            return bool(self._cancel_requested)

    def run(self):
        results = []
        cancelled = False
        query_low = self.query.lower()
        stack = [self.root_path]
        while stack and not cancelled and len(results) < self.limit:
            current = stack.pop()
            if self._cancelled():
                cancelled = True
                break
            try:
                with os.scandir(current) as it:
                    for entry in it:
                        if self._cancelled():
                            cancelled = True
                            break
                        try:
                            if query_low in entry.name.lower():
                                results.append(entry.path)
                                if len(results) >= self.limit:
                                    break
                            if entry.is_dir(follow_symlinks=False) and not entry.is_symlink():
                                stack.append(entry.path)
                        except Exception:
                            continue
            except Exception:
                continue
        self.done_signal.emit({
            "root": self.root_path,
            "query": self.query,
            "generation": self.generation,
            "results": results,
            "cancelled": cancelled,
            "limit": self.limit,
        })


class _UnlockScanThread(QThread):
    """Фоновое сканирование блокирующих процессов для контекстного меню проводника."""

    progress_signal = Signal(int, str)
    done_signal = Signal(object)

    def __init__(self, paths, parent=None):
        super().__init__(parent)
        self.paths = list(paths or [])
        self._cancel_requested = False

    def request_cancel(self):
        self._cancel_requested = True

    def _cancelled(self):
        try:
            return bool(self._cancel_requested) or self.isInterruptionRequested()
        except Exception:
            return bool(self._cancel_requested)

    def _emit_progress(self, percent, text):
        try:
            self.progress_signal.emit(max(0, min(100, int(percent))), str(text))
        except Exception:
            pass

    def run(self):
        protected_targets = []
        clean_targets = []
        scan_errors = []
        pending = []
        cancelled = False
        try:
            from virus_recovery import scan_locking_processes_detailed
        except Exception as error:
            self.done_signal.emit({
                "import_error": str(error),
                "paths": self.paths,
                "pending": [],
                "clean_targets": [],
                "protected_targets": [],
                "scan_errors": [],
                "cancelled": False,
            })
            return

        total = max(1, len(self.paths))
        for index, path in enumerate(self.paths):
            if self._cancelled():
                cancelled = True
                break
            name = os.path.basename(path.rstrip("\\/")) or path
            base = (index / float(total)) * 100.0
            span = 100.0 / float(total)
            self._emit_progress(base, name)
            if not os.path.exists(path):
                scan_errors.append(f"{name}: {tr('объект не существует')}")
                continue
            is_folder = os.path.isdir(path) and not os.path.islink(path)
            if is_folder and is_protected_system_folder(path):
                protected_targets.append(name)
                continue
            try:
                details = scan_locking_processes_detailed(
                    path,
                    progress=lambda pct, msg, _b=base, _s=span, _n=name: self._emit_progress(
                        _b + (_s * (float(pct) / 100.0)),
                        f"{_n}: {msg}" if msg else _n),
                    cancel=self._cancelled)
            except Exception as error:
                scan_errors.append(f"{name}: {error}")
                continue
            if not isinstance(details, dict) or details.get("cancelled") or self._cancelled():
                cancelled = True
                break
            procs = [p for p in (details.get("processes") or []) if isinstance(p, dict)]
            if not procs:
                clean_targets.append(name)
                continue
            killable = [p for p in procs if not p.get("protected")]
            prot = [p for p in procs if p.get("protected")]
            pending.append((path, killable, prot))

        self._emit_progress(100, "")
        self.done_signal.emit({
            "import_error": "",
            "paths": self.paths,
            "pending": pending,
            "clean_targets": clean_targets,
            "protected_targets": protected_targets,
            "scan_errors": scan_errors,
            "cancelled": cancelled,
        })


class ExplorerTab(QWidget):
    ROOT_PATH = "__novir_this_pc__"

    def __init__(self, parent=None):
        super().__init__(parent)
        self.current_path = self.ROOT_PATH
        self.history = []
        self._search_mode = False
        self._search_generation = 0
        self._search_worker = None
        self._search_progress = None
        self._clipboard_mode = None
        self._file_op_worker = None
        self._file_op_progress = None
        self._file_op_pending_refresh = False
        self._unlock_worker = None
        self._unlock_progress = None
        # Icon cache and provider for real Windows shell icons
        self._icon_provider = QFileIconProvider()
        self._icon_cache = {}  # extension -> QIcon
        self._init_icon_cache()
        self.init_ui()
        self.refresh_files()

    def init_ui(self):
        self.setAcceptDrops(True)
        self.layout = QVBoxLayout(self)
        self.layout.setContentsMargins(0, 0, 0, 0)
        self.layout.setSpacing(0)

        # Top bar
        top_bar = QWidget()
        top_bar.setStyleSheet("background-color: #000000; border-bottom: 1px solid #000000;")
        top_layout = QHBoxLayout(top_bar)
        top_layout.setContentsMargins(10, 10, 10, 10)
        top_layout.setSpacing(10)

        self.btn_back = QPushButton()
        self.btn_back.setFixedSize(34, 32)
        self.btn_back.setIcon(self.style().standardIcon(QStyle.SP_ArrowBack))
        self.btn_back.setIconSize(QSize(16, 16))
        self.btn_back.setStyleSheet("QPushButton { background-color: transparent; border: 1px solid transparent; } QPushButton:hover, QPushButton:focus { background-color: #111111; border-color: #ffffff; }")
        self.btn_back.setToolTip(tr("Назад"))
        self.btn_back.clicked.connect(self.go_back)
        top_layout.addWidget(self.btn_back)

        self.btn_refresh = QPushButton()
        self.btn_refresh.setFixedSize(34, 32)
        self.btn_refresh.setIcon(self.style().standardIcon(QStyle.SP_BrowserReload))
        self.btn_refresh.setIconSize(QSize(16, 16))
        self.btn_refresh.setStyleSheet("QPushButton { background-color: transparent; border: 1px solid transparent; } QPushButton:hover, QPushButton:focus { background-color: #111111; border-color: #ffffff; }")
        self.btn_refresh.setToolTip(tr("Обновить список"))
        self.btn_refresh.clicked.connect(self.refresh_files)
        top_layout.addWidget(self.btn_refresh)

        self.path_edit = QLineEdit()
        self.path_edit.setFixedHeight(30)
        self.path_edit.setStyleSheet("QLineEdit { background-color: #080808; border: 1px solid #333333; border-radius: 0px; padding: 0 10px; color: #ffffff; } QLineEdit:focus { border-color: #ffffff; }")
        self.path_edit.returnPressed.connect(self.navigate_to_path)
        top_layout.addWidget(self.path_edit)

        self.layout.addWidget(top_bar)

        # Table
        self.file_table = QTableWidget()
        self.file_table.setColumnCount(4)
        self.file_table.setHorizontalHeaderLabels([tr("Имя"), tr("Тип"), tr("Размер"), tr("Атрибуты")])
        self.file_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.file_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.file_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeToContents)
        self.file_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeToContents)
        
        self.file_table.verticalHeader().setVisible(False)
        self.file_table.setShowGrid(False)
        self.file_table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.file_table.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.file_table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.file_table.setAlternatingRowColors(True)
        self.file_table.verticalHeader().setDefaultSectionSize(30)

        self.file_table.setStyleSheet("""
            QTableWidget {
                background-color: #000000;
                color: #ffffff;
                border: 1px solid #222222;
                alternate-background-color: #090909;
            }
            QHeaderView::section {
                background-color: #000000;
                color: #ffffff;
                padding: 7px 8px;
                border: none;
                font-weight: bold;
                border-bottom: 1px solid #333333;
            }
            QTableWidget::item:selected {
                background-color: #181818;
                color: #ffffff;
            }
        """)

        self.file_table.itemDoubleClicked.connect(self.on_item_double_clicked)
        self.file_table.setContextMenuPolicy(Qt.CustomContextMenu)
        self.file_table.customContextMenuRequested.connect(self.show_context_menu)
        self._delete_shortcut = QShortcut(QKeySequence("Delete"), self.file_table)
        self._delete_shortcut.setContext(Qt.WidgetWithChildrenShortcut)
        self._delete_shortcut.activated.connect(self._delete_selected_rows)

        self._copy_shortcut = QShortcut(QKeySequence("Ctrl+C"), self.file_table)
        self._copy_shortcut.setContext(Qt.WidgetWithChildrenShortcut)
        self._copy_shortcut.activated.connect(lambda: self._copy_selection(cut=False))
        self._cut_shortcut = QShortcut(QKeySequence("Ctrl+X"), self.file_table)
        self._cut_shortcut.setContext(Qt.WidgetWithChildrenShortcut)
        self._cut_shortcut.activated.connect(lambda: self._copy_selection(cut=True))
        self._paste_shortcut = QShortcut(QKeySequence("Ctrl+V"), self.file_table)
        self._paste_shortcut.setContext(Qt.WidgetWithChildrenShortcut)
        self._paste_shortcut.activated.connect(self._paste_from_clipboard)
        self._rename_shortcut = QShortcut(QKeySequence("F2"), self.file_table)
        self._rename_shortcut.setContext(Qt.WidgetWithChildrenShortcut)
        self._rename_shortcut.activated.connect(self._rename_current_selection)

        self.file_table.viewport().installEventFilter(self)
        self.file_table.viewport().setAcceptDrops(True)

        self._search_timer = QTimer(self)
        self._search_timer.setSingleShot(True)
        self._search_timer.setInterval(250)
        self._search_timer.timeout.connect(self._start_recursive_search)

        # Search bar
        search_layout = QHBoxLayout()
        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText(tr("Поиск файлов..."))
        self.search_edit.setStyleSheet("QLineEdit { background-color: #080808; color: #fff; border: 1px solid #333; padding: 7px 9px; } QLineEdit:focus { border-color: #fff; }")
        self.search_edit.textChanged.connect(self.filter_files)
        
        self.btn_recursive = QPushButton(tr("В подпапках"))
        self.btn_recursive.setCheckable(True)
        self.btn_recursive.setFixedHeight(28)
        self.btn_recursive.setToolTip(tr("Искать во вложенных папках"))
        self.btn_recursive.setStyleSheet("QPushButton { background-color: #080808; color: #aaa; border: 1px solid #333; padding: 4px 8px; } QPushButton:hover, QPushButton:focus { color: #fff; border-color: #aaa; } QPushButton:checked { color: #fff; border-color: #fff; background-color: #181818; }")
        self.btn_recursive.clicked.connect(self._on_recursive_toggled)

        self.btn_hidden = QPushButton(tr("Скрытые"))
        self.btn_hidden.setCheckable(True)
        self.btn_hidden.setFixedSize(80, 28)
        self.btn_hidden.setStyleSheet("QPushButton { background-color: #080808; color: #aaa; border: 1px solid #333; padding: 4px 8px; } QPushButton:hover, QPushButton:focus { color: #fff; border-color: #aaa; } QPushButton:checked { color: #fff; border-color: #fff; background-color: #181818; }")
        self.btn_hidden.clicked.connect(self.refresh_files)

        compact_btn_style = (
            "QPushButton { background-color: #080808; color: #ccc; border: 1px solid #333;"
            " padding: 4px 10px; }"
            "QPushButton:hover, QPushButton:focus { color: #fff; border-color: #fff; }"
            "QPushButton:disabled { color: #555; border-color: #222; }")
        self.btn_new_folder = QPushButton(tr("Новая папка"))
        self.btn_new_folder.setFixedHeight(28)
        self.btn_new_folder.setToolTip(tr("Создать папку в текущем каталоге"))
        self.btn_new_folder.setStyleSheet(compact_btn_style)
        self.btn_new_folder.clicked.connect(self.create_new_folder)

        self.btn_cmd = QPushButton("CMD")
        self.btn_cmd.setFixedHeight(28)
        self.btn_cmd.setToolTip(tr("Открыть CMD здесь"))
        self.btn_cmd.setStyleSheet(compact_btn_style)
        self.btn_cmd.clicked.connect(lambda: self.open_terminal_here("cmd"))

        self.btn_powershell = QPushButton("PowerShell")
        self.btn_powershell.setFixedHeight(28)
        self.btn_powershell.setToolTip(tr("Открыть PowerShell здесь"))
        self.btn_powershell.setStyleSheet(compact_btn_style)
        self.btn_powershell.clicked.connect(lambda: self.open_terminal_here("powershell"))
        
        search_layout.addWidget(self.search_edit)
        search_layout.addWidget(self.btn_recursive)
        search_layout.addWidget(self.btn_hidden)
        search_layout.addWidget(self.btn_new_folder)
        search_layout.addWidget(self.btn_cmd)
        search_layout.addWidget(self.btn_powershell)
        self.layout.addLayout(search_layout)
        self.layout.addWidget(self.file_table)

    def retranslate_ui(self):
        """Refresh display-only text after an in-app language switch."""
        self.btn_back.setToolTip(tr("Назад"))
        self.btn_refresh.setToolTip(tr("Обновить список"))
        self.search_edit.setPlaceholderText(tr("Поиск файлов..."))
        self.btn_recursive.setText(tr("В подпапках"))
        self.btn_recursive.setToolTip(tr("Искать во вложенных папках"))
        self.btn_hidden.setText(tr("Скрытые"))
        self.btn_new_folder.setText(tr("Новая папка"))
        self.btn_new_folder.setToolTip(tr("Создать папку в текущем каталоге"))
        self.btn_cmd.setToolTip(tr("Открыть CMD здесь"))
        self.btn_powershell.setToolTip(tr("Открыть PowerShell здесь"))
        self.file_table.setHorizontalHeaderLabels([tr("Имя"), tr("Тип"), tr("Размер"), tr("Атрибуты")])
        self.refresh_files()

    def _recursive_enabled(self):
        try:
            return bool(self.btn_recursive.isChecked())
        except Exception:
            return False

    def _update_controls(self):
        at_root = self.current_path == self.ROOT_PATH
        for name in ("btn_new_folder", "btn_cmd", "btn_powershell", "search_edit",
                     "btn_recursive", "btn_hidden"):
            widget = getattr(self, name, None)
            if widget is not None:
                try:
                    widget.setEnabled(not at_root)
                except Exception:
                    pass

    def _on_recursive_toggled(self):
        text = self.search_edit.text() if hasattr(self, "search_edit") else ""
        if self._recursive_enabled() and text.strip() and self.current_path != self.ROOT_PATH:
            self._schedule_recursive_search()
        else:
            if self._search_mode:
                self.refresh_files()
            else:
                self.filter_files(text)

    def get_logical_drives(self):
        drives = []
        try:
            import ctypes
            bitmask = ctypes.windll.kernel32.GetLogicalDrives()
            for letter in string.ascii_uppercase:
                if bitmask & 1:
                    drives.append(f"{letter}:\\")
                bitmask >>= 1
            if drives:
                return drives
        except Exception:
            pass
        return ["C:\\"]

    def _init_icon_cache(self):
        """Pre-populate icon cache for common extensions."""
        common_exts = [
            ".exe", ".dll", ".sys", ".lnk", ".bat", ".cmd", ".reg", ".inf",
            ".ps1", ".vbs", ".scr", ".ani", ".ico", ".bmp", ".jpg", ".jpeg",
            ".png", ".gif", ".tiff", ".webp", ".mp3", ".wav", ".mp4", ".avi",
            ".mkv", ".mov", ".wmv", ".flv", ".pdf", ".doc", ".docx", ".xls",
            ".xlsx", ".ppt", ".pptx", ".zip", ".rar", ".tar", ".gz", ".7z",
            ".nfo", ".txt", ".csv", ".html", ".htm", ".json", ".py", ".rb",
            ".java", ".cpp", ".h", ".pas", ".asm",
        ]
        for ext in common_exts:
            # QFileIconProvider returns icon for file type; we use a dummy QFileInfo
            try:
                info = QFileInfo(f"dummy{ext}")
                icon = self._icon_provider.icon(info)
                if icon.isNull():
                    icon = self.style().standardIcon(QStyle.SP_FileIcon)
                self._icon_cache[ext.lower()] = icon
            except Exception:
                self._icon_cache[ext.lower()] = self.style().standardIcon(QStyle.SP_FileIcon)

    def _get_cached_icon(self, ext):
        """Return cached icon for extension, or default file icon."""
        key = ext.lower() if ext else ".file"
        if key in self._icon_cache:
            return self._icon_cache[key]
        # Default fallback
        return self.style().standardIcon(QStyle.SP_FileIcon)

    def refresh_files(self):
        self._search_mode = False
        if hasattr(self, "_search_timer"):
            try:
                self._search_timer.stop()
            except Exception:
                pass
        self._update_controls()
        try:
            self.file_table.setHorizontalHeaderLabels([
                tr("Имя"), tr("Тип"), tr("Размер"), tr("Атрибуты")])
        except Exception:
            pass
        self.file_table.setRowCount(0)
        self.path_edit.setText(tr("Компьютер") if self.current_path == self.ROOT_PATH else self.current_path)

        if self.current_path == self.ROOT_PATH:
            drives = self.get_logical_drives()
            for row, drive in enumerate(drives):
                self.file_table.insertRow(row)
                item = QTableWidgetItem(drive)
                try:
                    drive_icon = self._icon_provider.icon(QFileInfo(drive))
                except Exception:
                    drive_icon = QIcon()
                if drive_icon.isNull():
                    drive_icon = self.style().standardIcon(QStyle.SP_DriveHDIcon)
                item.setIcon(drive_icon)
                self.file_table.setItem(row, 0, item)
                self.file_table.setItem(row, 1, QTableWidgetItem(tr("Локальный диск")))
                self.file_table.setItem(row, 2, QTableWidgetItem(""))
                self.file_table.setItem(row, 3, QTableWidgetItem(""))
            return

        if not os.path.exists(self.current_path):
            self.current_path = self.ROOT_PATH
            self.refresh_files()
            return

        try:
            with os.scandir(self.current_path) as it:
                dirs = []
                files = []
                for entry in it:
                    try:
                        if entry.is_dir():
                            try:
                                import ctypes
                                attrs = ctypes.windll.kernel32.GetFileAttributesW(entry.path)
                                if attrs != -1 and (attrs & 2) and (not getattr(self, "btn_hidden", None) or not self.btn_hidden.isChecked()):
                                    pass  # skip hidden
                                else:
                                    dirs.append(entry.name)
                            except:
                                dirs.append(entry.name)
                        else:
                            try:
                                stat = entry.stat()
                                size = stat.st_size
                            except:
                                size = -1
                            files.append((entry.name, size))
                    except:
                        pass
        except Exception as e:
            QMessageBox.warning(self, tr("Ошибка"), f"{tr('Нет доступа:')}\n{e}")
            self.go_back()
            return

        dirs.sort(key=str.lower)
        files.sort(key=lambda x: str.lower(x[0]))

        row = 0
        for d in dirs:
            self.file_table.insertRow(row)
            item = QTableWidgetItem(d)
            full_dir = os.path.join(self.current_path, d)
            try:
                dir_icon = self._icon_provider.icon(QFileInfo(full_dir))
            except Exception:
                dir_icon = QIcon()
            if dir_icon.isNull():
                dir_icon = self.style().standardIcon(QStyle.SP_DirIcon)
            item.setIcon(dir_icon)
            item.setData(Qt.UserRole, full_dir)
            self.file_table.setItem(row, 0, item)
            self.file_table.setItem(row, 1, QTableWidgetItem(tr("Папка")))
            self.file_table.setItem(row, 2, QTableWidgetItem(""))
            self.file_table.setItem(row, 3, QTableWidgetItem(""))
            row += 1

        for f_tuple in files:
            f, size = f_tuple
            self.file_table.insertRow(row)
            full_path = os.path.join(self.current_path, f)
            ext = os.path.splitext(f)[1].lower()
            try:
                icon = self._icon_provider.icon(QFileInfo(full_path))
            except Exception:
                icon = QIcon()
            if icon.isNull():
                icon = self._get_cached_icon(ext) if ext else self.style().standardIcon(QStyle.SP_FileIcon)
            item = QTableWidgetItem(f)
            item.setIcon(icon)
            item.setData(Qt.UserRole, full_path)
            self.file_table.setItem(row, 0, item)
            
            ext = os.path.splitext(f)[1].upper()
            self.file_table.setItem(row, 1, QTableWidgetItem(f"{tr('Файл')} {ext}" if ext else tr("Файл")))
            
            if size >= 0:
                size_str = f"{size / 1024:.1f} KB"
            else:
                size_str = ""
            self.file_table.setItem(row, 2, QTableWidgetItem(size_str))
            self.file_table.setItem(row, 3, QTableWidgetItem(""))
            row += 1

        if (hasattr(self, "btn_recursive") and self._recursive_enabled() and
                self.search_edit.text().strip()):
            self._schedule_recursive_search()
        elif hasattr(self, "search_edit") and self.search_edit.text():
            self.filter_files(self.search_edit.text())

    def _clear_search_text(self):
        try:
            self.search_edit.blockSignals(True)
            self.search_edit.clear()
            self.search_edit.blockSignals(False)
        except Exception:
            pass

    def filter_files(self, text=""):
        text = text or ""
        if self.current_path == self.ROOT_PATH:
            return
        if hasattr(self, "btn_recursive") and self._recursive_enabled() and text.strip():
            self._schedule_recursive_search()
            return
        if self._search_mode:
            self.refresh_files()
            text = self.search_edit.text() if hasattr(self, "search_edit") else ""
            if self._search_mode:
                return
        for row in range(self.file_table.rowCount()):
            item = self.file_table.item(row, 0)
            if item:
                name = item.text().lower()
                parent = ""
                try:
                    parent_item = self.file_table.item(row, 1)
                    if parent_item is not None:
                        parent = parent_item.text().lower()
                except Exception:
                    parent = ""
                visible = (not text) or (text.lower() in name) or (
                    self._search_mode and text.lower() in parent)
                self.file_table.setRowHidden(row, not visible)

    def go_back(self):
        if self.current_path == self.ROOT_PATH:
            return
        self._cancel_search()
        self._clear_search_text()
        self._search_mode = False
        parent_dir = os.path.dirname(self.current_path)
        if parent_dir == self.current_path:
            self.current_path = self.ROOT_PATH
        else:
            self.current_path = parent_dir
        self.refresh_files()

    def navigate_to_path(self):
        new_path = self.path_edit.text().strip()
        root_names = {"", "компьютер", "this pc", "цей комп'ютер"}
        if new_path.lower() in root_names:
            self._cancel_search()
            self._clear_search_text()
            self._search_mode = False
            self.current_path = self.ROOT_PATH
        elif os.path.isdir(new_path):
            self.current_path = os.path.normpath(new_path)
        else:
            QMessageBox.warning(self, tr("Ошибка"), tr("Неверный путь"))
            self.path_edit.setText(tr("Компьютер") if self.current_path == self.ROOT_PATH else self.current_path)
            return
        self.refresh_files()

    def on_item_double_clicked(self, item):
        row = item.row()
        name_item = self.file_table.item(row, 0)
        if self.current_path == self.ROOT_PATH:
            self._cancel_search()
            self.current_path = name_item.text()
            self.refresh_files()
            return
        
        path = name_item.data(Qt.UserRole)
        if os.path.isdir(path) and not os.path.islink(path):
            self._cancel_search()
            self._clear_search_text()
            self._search_mode = False
            self.current_path = path
            self.refresh_files()
        else:
            try:
                os.startfile(path)
            except Exception as e:
                QMessageBox.warning(self, tr("Ошибка"), str(e))

    def _selected_paths(self):
        """Return unique paths for all selected rows in the current view."""
        try:
            selection = self.file_table.selectionModel()
            if selection is None:
                return []
            rows = sorted({index.row() for index in selection.selectedRows()})
        except Exception:
            rows = []
        paths = []
        for row in rows:
            name_item = self.file_table.item(row, 0)
            if not name_item:
                continue
            if self.current_path == self.ROOT_PATH:
                path = name_item.text()
            else:
                path = name_item.data(Qt.UserRole) or os.path.join(
                    self.current_path, name_item.text())
            if path and path not in paths:
                paths.append(path)
        return paths

    def _notify(self, title, message="", error=False):
        """Use the main-window toast when available, otherwise fall back to a dialog."""
        window = self.window()
        if window is not None and window is not self and hasattr(window, "show_toast"):
            try:
                window.show_toast(title, message, "error" if error else "success")
                return
            except Exception:
                pass
        if error:
            QMessageBox.critical(self, title, message)
        elif message:
            QMessageBox.information(self, title, message)

    # --- Рекурсивный поиск -------------------------------------------------

    def _schedule_recursive_search(self):
        if hasattr(self, "_search_timer"):
            self._search_timer.stop()
            self._search_timer.start()

    def _cancel_search(self):
        worker = getattr(self, "_search_worker", None)
        if worker is not None:
            try:
                worker.request_cancel()
            except Exception:
                pass
        self._search_worker = None
        progress = getattr(self, "_search_progress", None)
        if progress is not None:
            try:
                progress.close()
            except Exception:
                pass
        self._search_progress = None
        self._search_generation = getattr(self, "_search_generation", 0) + 1

    def _start_recursive_search(self):
        query = self.search_edit.text().strip() if hasattr(self, "search_edit") else ""
        if (not query or not self._recursive_enabled() or
                self.current_path == self.ROOT_PATH or
                not os.path.isdir(self.current_path)):
            return
        self._cancel_search()
        self._search_generation += 1
        generation = self._search_generation
        root = self.current_path
        worker = _SearchThread(root, query, generation, parent=self)
        progress = QProgressDialog(
            f"{tr('Поиск файлов...')} {query}", tr("Отмена"), 0, 0, self)
        progress.setWindowTitle(tr("Поиск файлов"))
        progress.setWindowModality(Qt.WindowModal)
        progress.setMinimumDuration(300)
        progress.setAutoClose(False)
        progress.setAutoReset(False)
        progress.setValue(0)
        self._search_worker = worker
        self._search_progress = progress

        def on_cancel():
            try:
                worker.request_cancel()
                progress.setLabelText(tr("Отмена..."))
            except Exception:
                pass

        def on_done(payload):
            if generation != self._search_generation:
                return
            try:
                progress.close()
            except Exception:
                pass
            self._search_worker = None
            self._search_progress = None
            self._on_search_finished(payload)

        progress.canceled.connect(on_cancel)
        worker.done_signal.connect(on_done)
        worker.finished.connect(worker.deleteLater)
        worker.start()

    def _on_search_finished(self, payload):
        if not isinstance(payload, dict):
            return
        if payload.get("generation") != self._search_generation:
            return
        if payload.get("cancelled"):
            return
        if (payload.get("root") != self.current_path or
                payload.get("query") != (self.search_edit.text().strip()
                                         if hasattr(self, "search_edit") else "")):
            return
        self._apply_search_results(
            payload.get("results") or [], payload.get("limit", 2000))

    def _apply_search_results(self, results, limit=2000):
        self._search_mode = True
        self.file_table.setRowCount(0)
        try:
            self.file_table.setHorizontalHeaderLabels([
                tr("Имя"), tr("Расположение"), tr("Размер"), tr("Тип")])
        except Exception:
            pass
        row = 0
        for path in results:
            try:
                name = os.path.basename(path.rstrip("\\/")) or path
                is_dir = os.path.isdir(path)
                self.file_table.insertRow(row)
                try:
                    icon = self._icon_provider.icon(QFileInfo(path))
                except Exception:
                    icon = QIcon()
                if icon.isNull():
                    icon = (self.style().standardIcon(QStyle.SP_DirIcon) if is_dir
                            else self._get_cached_icon(os.path.splitext(name)[1]))
                item = QTableWidgetItem(name)
                item.setIcon(icon)
                item.setData(Qt.UserRole, path)
                self.file_table.setItem(row, 0, item)
                self.file_table.setItem(row, 1, QTableWidgetItem(os.path.dirname(path)))
                size_str = ""
                if not is_dir:
                    try:
                        size = os.path.getsize(path)
                        size_str = f"{size / 1024:.1f} KB"
                    except Exception:
                        size_str = ""
                self.file_table.setItem(row, 2, QTableWidgetItem(size_str))
                if is_dir:
                    kind = tr("Папка")
                else:
                    ext = os.path.splitext(name)[1].upper()
                    kind = f"{tr('Файл')} {ext}" if ext else tr("Файл")
                self.file_table.setItem(row, 3, QTableWidgetItem(kind))
                row += 1
            except Exception:
                continue
        message = f"{tr('Найдено:')} {len(results)}"
        if len(results) >= limit:
            message += f" ({tr('показаны первые')} {limit})"
        self._notify(tr("Поиск"), message)

    # --- Свойства, терминал, создание папок -------------------------------

    def show_properties(self, path):
        if not path:
            return
        try:
            st = os.stat(path)
        except Exception as error:
            QMessageBox.warning(self, tr("Ошибка"), f"{tr('Нет доступа:')}\n{error}")
            return
        is_dir = os.path.isdir(path) and not os.path.islink(path)

        def fmt_time(timestamp):
            try:
                return time.strftime("%d.%m.%Y %H:%M:%S", time.localtime(timestamp))
            except Exception:
                return ""

        def fmt_size(value):
            if value < 1024:
                return f"{value} B"
            if value < 1024 * 1024:
                return f"{value / 1024:.1f} KB"
            if value < 1024 * 1024 * 1024:
                return f"{value / 1024 / 1024:.1f} MB"
            return f"{value / 1024 / 1024 / 1024:.2f} GB"

        attributes = []
        try:
            import ctypes
            raw = ctypes.windll.kernel32.GetFileAttributesW(path)
            if raw != -1:
                if raw & 1:
                    attributes.append(tr("Только чтение"))
                if raw & 2:
                    attributes.append(tr("Скрытый"))
                if raw & 4:
                    attributes.append(tr("Системный"))
                if raw & 0x10:
                    attributes.append(tr("Папка"))
                if raw & 0x20:
                    attributes.append(tr("Архивный"))
                if raw & 0x400:
                    attributes.append(tr("Точка повторного разбора"))
        except Exception:
            pass
        ext = os.path.splitext(path)[1].upper()
        kind = tr("Папка") if is_dir else (f"{tr('Файл')} {ext}" if ext else tr("Файл"))
        lines = [
            f"{tr('Имя:')} {os.path.basename(path.rstrip('\\/')) or path}",
            f"{tr('Путь:')} {path}",
            f"{tr('Тип:')} {kind}",
            f"{tr('Размер:')} {fmt_size(st.st_size)}" + (
                "" if is_dir else f" ({st.st_size} {tr('байт')})"),
            f"{tr('Создан:')} {fmt_time(st.st_ctime)}",
            f"{tr('Изменён:')} {fmt_time(st.st_mtime)}",
            f"{tr('Атрибуты:')} {', '.join(attributes) if attributes else tr('Нет')}",
        ]
        if is_dir:
            try:
                with os.scandir(path) as it:
                    count = sum(1 for _ in it)
                lines.append(f"{tr('Объектов в папке:')} {count}")
            except Exception:
                pass
        QMessageBox.information(self, tr("Свойства"), "\n".join(lines))

    def open_terminal_here(self, kind="cmd", directory=None):
        target = directory or self.current_path
        if not target or target == self.ROOT_PATH:
            target = os.environ.get("SystemDrive", "C:") + "\\"
        if not os.path.isdir(target):
            QMessageBox.warning(self, tr("Ошибка"), tr("Папка назначения не существует."))
            return False
        try:
            flags = getattr(subprocess, "CREATE_NEW_CONSOLE", 0x00000010)
            if kind == "powershell":
                exe = shutil.which("powershell.exe") or shutil.which("pwsh.exe") or "powershell.exe"
                subprocess.Popen([exe, "-NoExit"], cwd=target, creationflags=flags)
            else:
                exe = os.environ.get("COMSPEC") or "cmd.exe"
                subprocess.Popen([exe, "/K"], cwd=target, creationflags=flags)
            _log_action("Explorer", "info", f"Открыт терминал ({kind}) в {target}")
            return True
        except Exception as error:
            QMessageBox.warning(self, tr("Ошибка"), str(error))
            _log_action("Explorer", "error", f"Не удалось открыть терминал в {target}: {error}")
            return False

    def create_new_folder(self):
        if self.current_path == self.ROOT_PATH or not os.path.isdir(self.current_path):
            return
        name, ok = QInputDialog.getText(
            self, tr("Новая папка"), tr("Имя папки:"),
            QLineEdit.Normal, tr("Новая папка"))
        if not ok:
            return
        name = (name or "").strip()
        if not name:
            return
        if any(ch in name for ch in '<>:"/\\|?*') or name in (".", ".."):
            QMessageBox.warning(self, tr("Ошибка"), tr("Недопустимое имя папки."))
            return
        target = os.path.join(self.current_path, name)
        if os.path.exists(target):
            QMessageBox.warning(self, tr("Ошибка"), f"{tr('Уже существует:')} {target}")
            return
        try:
            os.mkdir(target)
            _log_action("Explorer", "success", f"Создана папка: {target}")
            self.refresh_files()
            self._notify(tr("ГОТОВО"), f"{tr('Создано:')} {name}")
        except Exception as error:
            _log_action("Explorer", "error", f"Не удалось создать папку {target}: {error}")
            QMessageBox.warning(self, tr("Ошибка"), f"{tr('Не удалось создать папку:')} {error}")

    # --- Буфер обмена и drag&drop -----------------------------------------

    def _copy_selection(self, cut=False):
        paths = self._selected_paths()
        if not paths:
            return
        mime = QMimeData()
        mime.setUrls([QUrl.fromLocalFile(path) for path in paths])
        if cut:
            mime.setData("application/x-novir-cut", b"1")
        try:
            QApplication.clipboard().setMimeData(mime)
        except Exception as error:
            QMessageBox.warning(self, tr("Ошибка"), str(error))
            return
        self._clipboard_mode = "cut" if cut else "copy"
        mode_text = tr("Вырезано:") if cut else tr("Скопировано:")
        self._notify(tr("Буфер обмена"), f"{mode_text} {len(paths)}")

    def _rename_current_selection(self):
        if self.current_path == self.ROOT_PATH:
            return
        paths = self._selected_paths()
        if len(paths) == 1:
            self._rename_selected_path(paths[0])

    def _clipboard_paths(self):
        try:
            mime = QApplication.clipboard().mimeData()
        except Exception:
            mime = None
        paths = []
        cut = False
        if mime is not None:
            try:
                if mime.hasFormat("application/x-novir-cut"):
                    cut = True
            except Exception:
                pass
            try:
                if mime.hasUrls():
                    for url in mime.urls():
                        local = url.toLocalFile()
                        if local:
                            paths.append(os.path.normpath(local))
            except Exception:
                pass
        if not paths and self._clipboard_mode == "cut":
            cut = True
        return paths, cut

    def _paste_from_clipboard(self, dest_dir=None):
        if dest_dir is None:
            if self.current_path == self.ROOT_PATH:
                return
            dest_dir = self.current_path
        if not dest_dir or not os.path.isdir(dest_dir):
            return
        paths, cut = self._clipboard_paths()
        if not paths:
            self._notify(tr("Вставка"), tr("Буфер обмена пуст или не содержит файлов."))
            return
        self._start_file_operation("move" if cut else "copy", paths, dest_dir)

    @staticmethod
    def _mime_local_paths(mime):
        paths = []
        if mime is None:
            return paths
        try:
            if mime.hasUrls():
                for url in mime.urls():
                    local = url.toLocalFile()
                    if local:
                        paths.append(os.path.normpath(local))
        except Exception:
            return []
        return paths

    def _drop_destination_at(self, pos):
        if pos is not None and self.current_path != self.ROOT_PATH:
            try:
                item = self.file_table.itemAt(pos)
                if item is not None:
                    name_item = self.file_table.item(item.row(), 0)
                    if name_item is not None:
                        path = name_item.data(Qt.UserRole)
                        if path and os.path.isdir(path) and not os.path.islink(path):
                            return path
            except Exception:
                pass
        if self.current_path != self.ROOT_PATH and os.path.isdir(self.current_path):
            return self.current_path
        return None

    def _handle_dropped_paths(self, paths, dest_dir=None):
        if not paths:
            return
        if dest_dir is None:
            if self.current_path == self.ROOT_PATH:
                return
            dest_dir = self.current_path
        if not dest_dir or not os.path.isdir(dest_dir):
            return
        dest_abs = os.path.abspath(dest_dir)
        filtered = []
        for path in dict.fromkeys(paths):
            try:
                src_abs = os.path.abspath(path)
                if not os.path.exists(src_abs):
                    continue
                if os.path.normcase(os.path.dirname(src_abs)) == os.path.normcase(dest_abs):
                    continue
                if os.path.isdir(src_abs) and (
                        os.path.normcase(dest_abs) == os.path.normcase(src_abs) or
                        os.path.normcase(dest_abs).startswith(
                            os.path.normcase(src_abs).rstrip("\\/") + os.sep)):
                    continue
                filtered.append(src_abs)
            except Exception:
                continue
        if filtered:
            self._start_file_operation("copy", filtered, dest_abs)

    def eventFilter(self, obj, event):
        try:
            if hasattr(self, "file_table") and obj is self.file_table.viewport():
                etype = event.type()
                drag_types = []
                try:
                    drag_types = [QEvent.Type.DragEnter, QEvent.Type.DragMove]
                except Exception:
                    drag_types = []
                if etype in drag_types:
                    if self._mime_local_paths(event.mimeData()):
                        event.acceptProposedAction()
                        return True
                    return False
                try:
                    drop_type = QEvent.Type.Drop
                except Exception:
                    drop_type = None
                if etype == drop_type:
                    paths = self._mime_local_paths(event.mimeData())
                    if paths:
                        pos = event.position().toPoint() if hasattr(event, "position") else event.pos()
                        dest = self._drop_destination_at(pos)
                        self._handle_dropped_paths(paths, dest)
                        event.acceptProposedAction()
                        return True
        except Exception:
            pass
        return super().eventFilter(obj, event)

    def dragEnterEvent(self, event):
        if self._mime_local_paths(event.mimeData()):
            event.acceptProposedAction()
        else:
            super().dragEnterEvent(event)

    def dragMoveEvent(self, event):
        if self._mime_local_paths(event.mimeData()):
            event.acceptProposedAction()
        else:
            super().dragMoveEvent(event)

    def dropEvent(self, event):
        paths = self._mime_local_paths(event.mimeData())
        if paths:
            self._handle_dropped_paths(paths)
            event.acceptProposedAction()
        else:
            super().dropEvent(event)

    # --- Асинхронные файловые операции ------------------------------------

    def _busy_file_operation(self):
        worker = getattr(self, "_file_op_worker", None)
        if worker is not None:
            try:
                if worker.isRunning():
                    QMessageBox.information(
                        self, tr("Операция"),
                        tr("Дождитесь завершения текущей операции."))
                    return True
            except Exception:
                pass
        return False

    def _start_file_operation(self, operation, paths, dest_dir=None):
        if self._busy_file_operation():
            return
        paths = [path for path in dict.fromkeys(paths or []) if path]
        if not paths:
            return
        if operation in ("copy", "move"):
            if not dest_dir or not os.path.isdir(dest_dir):
                QMessageBox.warning(self, tr("Ошибка"), tr("Папка назначения не существует."))
                return
        titles = {
            "copy": tr("Копирование"),
            "move": tr("Перемещение"),
            "delete": tr("Удаление"),
        }
        title = titles.get(operation, tr("Операция"))
        progress = QProgressDialog(title, tr("Отмена"), 0, 100, self)
        progress.setWindowTitle(title)
        progress.setWindowModality(Qt.WindowModal)
        progress.setMinimumDuration(200)
        progress.setAutoClose(False)
        progress.setAutoReset(False)
        progress.setValue(0)
        worker = _FileOpThread(operation, paths, dest_dir, self)
        self._file_op_worker = worker
        self._file_op_progress = progress
        self._file_op_title = title
        worker.progress_signal.connect(self._on_file_op_progress)
        progress.canceled.connect(worker.request_cancel)
        worker.done_signal.connect(self._on_file_op_finished)
        worker.finished.connect(worker.deleteLater)
        worker.start()

    def _on_file_op_progress(self, percent, name):
        progress = getattr(self, "_file_op_progress", None)
        if progress is None:
            return
        try:
            progress.setValue(max(0, min(100, int(percent))))
            title = getattr(self, "_file_op_title", tr("Операция"))
            progress.setLabelText(f"{title}: {name}" if name else title)
        except Exception:
            pass

    def _on_file_op_finished(self, result):
        progress = getattr(self, "_file_op_progress", None)
        if progress is not None:
            try:
                progress.close()
            except Exception:
                pass
        self._file_op_worker = None
        self._file_op_progress = None
        if not isinstance(result, dict):
            return
        operation = result.get("operation")
        errors = result.get("errors") or []
        cancelled = bool(result.get("cancelled"))
        if operation in ("copy", "move"):
            succeeded = result.get("succeeded") or []
            dest_dir = result.get("dest_dir") or ""
            status = "success" if succeeded and not errors else ("warning" if succeeded else "error")
            _log_action(
                "Explorer", status,
                f"{operation}: {len(succeeded)} -> {dest_dir}" +
                (f"; ошибки: {errors[:5]}" if errors else "") +
                ("; отменено" if cancelled else ""))
            if operation == "copy":
                title = tr("Копирование")
                done_fmt = tr("Скопировано объектов:")
            else:
                title = tr("Перемещение")
                done_fmt = tr("Перемещено объектов:")
            if errors:
                lines = [f"{done_fmt} {len(succeeded)}"]
                if cancelled:
                    lines.append(tr("Операция отменена."))
                for name, error in errors[:12]:
                    lines.append(f"{name or ''}: {error}")
                QMessageBox.warning(self, title, "\n".join(lines))
            else:
                suffix = f" ({tr('отменено')})" if cancelled else ""
                self._notify(title, f"{done_fmt} {len(succeeded)}{suffix}")
            self.refresh_files()
            return
        deleted = result.get("deleted") or []
        deferred = result.get("deferred") or []
        skipped = result.get("skipped") or []
        if deleted and not errors and not deferred:
            status = "success"
        elif deleted or deferred:
            status = "warning"
        else:
            status = "error"
        _log_action(
            "Explorer", status,
            f"delete: удалено {len(deleted)}; отложено {len(deferred)}; "
            f"ошибок {len(errors)}; пропущено {len(skipped)}" +
            ("; отменено" if cancelled else ""))
        self.refresh_files()
        if errors or deferred:
            lines = [f"{tr('Удалено:')} {len(deleted)}"]
            if deferred:
                lines.append(f"{tr('Отложено до перезагрузки:')} {len(deferred)}")
                for name, msg in deferred[:8]:
                    lines.append(f"  • {name}: {msg}")
            if skipped:
                lines.append(f"{tr('Пропущено (отмена):')} {len(skipped)}")
            if errors:
                lines.append(tr("Ошибки:"))
                for name, error in errors[:12]:
                    lines.append(f"{name or ''}: {error}")
            QMessageBox.warning(self, tr("Удаление завершено"), "\n".join(lines))
        elif cancelled and skipped:
            self._notify(
                tr("Удаление"),
                f"{tr('Удалено:')} {len(deleted)}; {tr('отменено:')} {len(skipped)}")
        elif deleted:
            self._notify(tr("ГОТОВО"), f"{tr('Удалено объектов:')} {len(deleted)}")

    def _open_selected_paths(self, paths):
        if not paths:
            return
        if len(paths) == 1:
            path = paths[0]
            if self.current_path == self.ROOT_PATH:
                self.current_path = path
                self.refresh_files()
                return
            if os.path.isdir(path) and not os.path.islink(path):
                self.current_path = path
                self.refresh_files()
                return
            try:
                os.startfile(path)
            except Exception as error:
                QMessageBox.warning(self, tr("Ошибка"), str(error))
            return
        errors = []
        for path in paths:
            try:
                os.startfile(path)
            except Exception as error:
                errors.append(f"{os.path.basename(path.rstrip(chr(92) + '/')) or path}: {error}")
        if errors:
            QMessageBox.warning(self, tr("Ошибка"), "\n".join(errors[:12]))

    def _rename_selected_path(self, path):
        from PySide6.QtWidgets import QInputDialog
        new_name, ok = QInputDialog.getText(
            self, tr("Переименование"), tr("Новое имя:"),
            QLineEdit.Normal, os.path.basename(path))
        if not ok or not new_name or new_name == os.path.basename(path):
            return
        new_path = os.path.join(os.path.dirname(path), new_name)
        if os.path.exists(new_path):
            QMessageBox.warning(self, tr("Ошибка"), f"{tr('Уже существует:')} {new_path}")
            return
        try:
            os.rename(path, new_path)
            _log_action("Explorer", "success", f"Переименовано: {path} -> {new_path}")
            self.refresh_files()
            self._notify(tr("ГОТОВО"), f"{tr('Переименовано:')} {new_name}")
        except Exception as error:
            _log_action("Explorer", "error", f"Ошибка переименования {path} -> {new_path}: {error}")
            QMessageBox.warning(self, tr("Ошибка"), f"{tr('Не удалось переименовать:')} {error}")

    def _copy_selected_paths(self, paths):
        if not paths:
            return
        dest_dir = QFileDialog.getExistingDirectory(self, tr("Выберите папку назначения"))
        if not dest_dir:
            return
        self._start_file_operation("copy", paths, dest_dir)

    def _move_selected_paths(self, paths):
        if not paths:
            return
        dest_dir = QFileDialog.getExistingDirectory(self, tr("Выберите папку назначения"))
        if not dest_dir:
            return
        self._start_file_operation("move", paths, dest_dir)

    def _unlock_selected_paths(self, paths):
        paths = [path for path in dict.fromkeys(paths or []) if path]
        if not paths:
            return
        existing_worker = getattr(self, "_unlock_worker", None)
        if existing_worker is not None:
            try:
                if existing_worker.isRunning():
                    QMessageBox.information(
                        self, tr("Операция"),
                        tr("Дождитесь завершения текущей операции."))
                    return
            except Exception:
                pass

        progress = QProgressDialog(
            tr("Сканирование блокировок..."), tr("Отмена"), 0, 100, self)
        progress.setWindowTitle(tr("Разблокировка"))
        progress.setWindowModality(Qt.WindowModal)
        progress.setMinimumDuration(0)
        progress.setAutoClose(False)
        progress.setAutoReset(False)
        progress.setValue(0)
        progress.setStyleSheet(
            "QProgressDialog { background-color: #111; color: #fff; }"
            " QLabel { color: #fff; }"
            " QProgressBar { border: 1px solid #333; text-align: center; color: #fff; }"
            " QProgressBar::chunk { background: #ffffff; }")

        worker = _UnlockScanThread(paths, self)
        self._unlock_worker = worker
        self._unlock_progress = progress

        def on_progress(pct, message):
            try:
                progress.setValue(max(0, min(100, int(pct))))
                if message:
                    progress.setLabelText(message)
            except Exception:
                pass

        def on_cancel():
            try:
                worker.request_cancel()
                progress.setLabelText(tr("Отмена..."))
            except Exception:
                pass

        def on_done(payload):
            try:
                progress.close()
            except Exception:
                pass
            self._unlock_worker = None
            self._unlock_progress = None
            self._on_unlock_scan_finished(payload)

        worker.progress_signal.connect(on_progress)
        progress.canceled.connect(on_cancel)
        worker.done_signal.connect(on_done)
        worker.finished.connect(worker.deleteLater)
        worker.start()

    def _on_unlock_scan_finished(self, payload):
        if not isinstance(payload, dict):
            return
        paths = payload.get("paths") or []
        import_error = payload.get("import_error") or ""
        if import_error:
            _log_action("Explorer", "error", f"Модуль разблокировки недоступен: {import_error}")
            QMessageBox.warning(
                self, tr("Разблокировка"),
                f"{tr('Модуль разблокировки недоступен:')} {import_error}")
            return
        if payload.get("cancelled"):
            _log_action("Explorer", "warning", f"Разблокировка отменена при сканировании ({len(paths)})")
            self._notify(tr("Разблокировка"), tr("Сканирование отменено."))
            return

        pending = payload.get("pending") or []
        clean_targets = payload.get("clean_targets") or []
        protected_targets = payload.get("protected_targets") or []
        scan_errors = payload.get("scan_errors") or []

        try:
            from virus_recovery import terminate_locking_processes
        except Exception as error:
            _log_action("Explorer", "error", f"Модуль разблокировки недоступен: {error}")
            QMessageBox.warning(
                self, tr("Разблокировка"),
                f"{tr('Модуль разблокировки недоступен:')} {error}")
            return

        if not pending:
            lines = []
            if clean_targets:
                lines.append(
                    f"{tr('Блокирующих процессов не найдено:')} {len(clean_targets)} "
                    f"({', '.join(clean_targets[:6])}).\n"
                    f"{tr('Если объект всё равно недоступен, попробуйте «Стать владельцем».')}")
            if protected_targets:
                lines.append(
                    f"{tr('Защищённые системные папки пропущены:')} "
                    f"{', '.join(protected_targets[:6])}")
            if scan_errors:
                lines.append(f"{tr('Ошибки проверки:')}\n" + "\n".join(scan_errors[:8]))
            msg = "\n\n".join(lines) or tr("Блокирующих процессов не найдено.")
            _log_action(
                "Explorer", "warning" if (protected_targets or scan_errors) else "info",
                f"Разблокировка ({len(paths)}): без блокировок={len(clean_targets)}, "
                f"защищённых={len(protected_targets)}, ошибок={len(scan_errors)}")
            if protected_targets or scan_errors:
                QMessageBox.warning(self, tr("Разблокировка"), msg)
            else:
                QMessageBox.information(self, tr("Разблокировка"), msg)
            return

        confirm_lines = [tr("Завершить процессы, блокирующие выбранные объекты?"), ""]
        all_killable = []
        seen_pids = set()
        for path, killable, prot in pending[:10]:
            confirm_lines.append(f"{path}:")
            if killable:
                for entry in killable[:10]:
                    pid = entry.get("pid")
                    confirm_lines.append(f"  • PID {pid} — {entry.get('name') or tr('Неизвестно')}")
                    if pid not in seen_pids:
                        seen_pids.add(pid)
                        all_killable.append(entry)
                if len(killable) > 10:
                    confirm_lines.append(f"  • ... +{len(killable) - 10}")
            if prot:
                prot_desc = ", ".join(f"{e.get('pid')} ({e.get('name') or '?'})" for e in prot[:5])
                confirm_lines.append(f"  • [{tr('защищены, будут пропущены')}] {prot_desc}")
        for path, killable, _prot in pending[10:]:
            for entry in killable:
                pid = entry.get("pid")
                if pid not in seen_pids:
                    seen_pids.add(pid)
                    all_killable.append(entry)
        if len(pending) > 10:
            confirm_lines.append(f"... +{len(pending) - 10} {tr('объектов')}")
        if protected_targets:
            confirm_lines.append("")
            confirm_lines.append(
                f"{tr('Защищённые системные папки пропущены:')} {', '.join(protected_targets[:6])}")

        if not all_killable:
            QMessageBox.warning(
                self, tr("Разблокировка"),
                tr("Все найденные блокирующие процессы являются защищёнными системными процессами."))
            _log_action("Explorer", "warning", f"Разблокировка отменена: только защищённые процессы ({len(pending)})")
            return

        reply = QMessageBox.question(
            self, tr("Подтверждение разблокировки"), "\n".join(confirm_lines),
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if reply != QMessageBox.Yes:
            _log_action("Explorer", "warning", f"Разблокировка отменена пользователем ({len(pending)} объектов)")
            return

        outcome = terminate_locking_processes(all_killable)
        killed = outcome.get("killed", []) or []
        failed = outcome.get("failed", []) or []
        skipped = outcome.get("skipped", []) or []
        summary_lines = [f"{tr('Завершено процессов:')} {len(killed)}"]
        if clean_targets:
            summary_lines.append(f"{tr('Без блокирующих процессов:')} {len(clean_targets)}")
        if skipped:
            summary_lines.append(f"{tr('Пропущено:')} {len(skipped)}")
        if protected_targets:
            summary_lines.append(
                f"{tr('Защищённые папки пропущены:')} {', '.join(protected_targets[:6])}")
        if failed:
            failed_desc = "; ".join(
                f"PID {item.get('pid')} {item.get('name') or ''}: {item.get('reason') or tr('ошибка')}".strip()
                for item in failed[:8])
            summary_lines.append(f"{tr('Не удалось завершить:')} {len(failed)}: {failed_desc}")
        if scan_errors:
            summary_lines.append(f"{tr('Ошибки проверки:')}\n" + "\n".join(scan_errors[:8]))

        status = "success" if (killed or clean_targets) and not failed and not scan_errors else (
            "warning" if killed or clean_targets else "error")
        _log_action(
            "Explorer", status,
            f"Разблокировка ({len(paths)}): убито={len(killed)}, пропущено={len(skipped)}, "
            f"чистых={len(clean_targets)}, защищённых={len(protected_targets)}, ошибок={len(failed) + len(scan_errors)}")
        self.refresh_files()
        if failed or scan_errors or protected_targets:
            QMessageBox.warning(self, tr("Разблокировка"), "\n".join(summary_lines))
        else:
            self._notify(tr("Разблокировка"), "\n".join(summary_lines))

    def _own_selected_paths(self, paths):
        paths = [path for path in dict.fromkeys(paths or []) if path]
        if not paths:
            return
        protected_items = [p for p in paths if is_protected_system_folder(p)]
        if protected_items:
            reply = QMessageBox.warning(
                self, tr("Защита системы"),
                tr("Вы пытаетесь сменить владельца у защищённого системного объекта:\n")
                + "\n".join(protected_items[:6])
                + "\n\n" + tr("Продолжить?"),
                QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if reply != QMessageBox.Yes:
                _log_action("Explorer", "warning", f"Смена владельца отменена (защищённый объект): {protected_items[:3]}")
                return
        owned = 0
        failed = []
        for path in paths:
            name = os.path.basename(path.rstrip("\\/")) or path
            try:
                ok, message = take_ownership_path(path)
            except Exception as error:
                ok = False
                message = str(error)
            if ok:
                owned += 1
                _log_action("Explorer", "success", f"Смена владельца и полный доступ: {path}")
            else:
                failed.append(f"{name}: {message}" if message else name)
                _log_action("Explorer", "error", f"Не удалось сменить владельца: {path}: {message}")
        self.refresh_files()
        if failed:
            QMessageBox.warning(
                self, tr("Владелец"),
                f"{tr('Права получены:')} {owned}\n" + "\n".join(failed[:12]))
        else:
            self._notify(tr("Владелец"), f"{tr('Права получены:')} {owned}")

    def show_context_menu(self, pos):
        item = self.file_table.itemAt(pos)
        menu = QMenu(self)
        menu.setStyleSheet("QMenu { background-color: #000000; color: white; border: 1px solid #333333; } QMenu::item:selected { background-color: #4a4a5a; }")

        if not item:
            if self.current_path == self.ROOT_PATH:
                return
            clip_paths, _cut = self._clipboard_paths()
            action_paste = menu.addAction(tr("Вставить") + " (Ctrl+V)")
            action_paste.setEnabled(bool(clip_paths))
            action_new_folder = menu.addAction(tr("Новая папка"))
            menu.addSeparator()
            action_cmd = menu.addAction(tr("Открыть CMD здесь"))
            action_ps = menu.addAction(tr("Открыть PowerShell здесь"))
            menu.addSeparator()
            action_refresh = menu.addAction(tr("Обновить"))
            action = menu.exec(self.file_table.viewport().mapToGlobal(pos))
            if action == action_paste:
                self._paste_from_clipboard(self.current_path)
            elif action == action_new_folder:
                self.create_new_folder()
            elif action == action_cmd:
                self.open_terminal_here("cmd", self.current_path)
            elif action == action_ps:
                self.open_terminal_here("powershell", self.current_path)
            elif action == action_refresh:
                self.refresh_files()
            return

        row = item.row()
        selected_rows = set()
        try:
            selected_rows = {index.row() for index in self.file_table.selectionModel().selectedRows()}
        except Exception:
            pass
        if row not in selected_rows:
            self.file_table.clearSelection()
            self.file_table.selectRow(row)

        paths = self._selected_paths()
        if not paths:
            return
        multiple = len(paths) > 1
        suffix = f" ({len(paths)})" if multiple else ""
        single_dir = (
            paths[0] if (not multiple and os.path.isdir(paths[0]) and not os.path.islink(paths[0]))
            else self.current_path
        )

        action_open = menu.addAction(tr("Открыть") + suffix)
        menu.addSeparator()

        if self.current_path != self.ROOT_PATH:
            clip_paths, _cut = self._clipboard_paths()
            action_copy_clip = menu.addAction(tr("Копировать") + " (Ctrl+C)" + suffix)
            action_cut_clip = menu.addAction(tr("Вырезать") + " (Ctrl+X)" + suffix)
            action_paste = menu.addAction(tr("Вставить") + " (Ctrl+V)")
            action_paste.setEnabled(bool(clip_paths))
            menu.addSeparator()
            action_rename = menu.addAction(tr("Переименовать") + " (F2)")
            action_rename.setEnabled(not multiple)
            action_copy_file = menu.addAction(tr("Копировать в папку...") + suffix)
            action_move_file = menu.addAction(tr("Переместить в папку...") + suffix)
            action_copy_path = menu.addAction(tr("Копировать путь") + suffix)
            action_new_folder = menu.addAction(tr("Новая папка"))
            menu.addSeparator()
            action_cmd = menu.addAction(tr("Открыть CMD здесь"))
            action_ps = menu.addAction(tr("Открыть PowerShell здесь"))
            menu.addSeparator()
            action_unlock = menu.addAction(tr("Разблокировать (Unlocker)") + suffix)
            action_own = menu.addAction(tr("Стать владельцем (Take Ownership)") + suffix)
            action_del = menu.addAction(tr("Удалить безвозвратно (Force Delete)") + suffix)
            menu.addSeparator()
            action_props = menu.addAction(tr("Свойства"))
            action_props.setEnabled(not multiple)

            action = menu.exec(self.file_table.viewport().mapToGlobal(pos))

            if action == action_open:
                self._open_selected_paths(paths)
            elif action == action_copy_clip:
                self._copy_selection(cut=False)
            elif action == action_cut_clip:
                self._copy_selection(cut=True)
            elif action == action_paste:
                self._paste_from_clipboard(single_dir)
            elif action == action_copy_file:
                self._copy_selected_paths(paths)
            elif action == action_move_file:
                self._move_selected_paths(paths)
            elif action == action_rename and not multiple:
                self._rename_selected_path(paths[0])
            elif action == action_copy_path:
                QApplication.clipboard().setText("\n".join(paths))
            elif action == action_new_folder:
                self.create_new_folder()
            elif action == action_cmd:
                self.open_terminal_here("cmd", single_dir)
            elif action == action_ps:
                self.open_terminal_here("powershell", single_dir)
            elif action == action_unlock:
                self._unlock_selected_paths(paths)
            elif action == action_own:
                self._own_selected_paths(paths)
            elif action == action_del:
                self.force_delete_selected_paths(paths)
            elif action == action_props and not multiple:
                self.show_properties(paths[0])
        else:
            action_cmd = menu.addAction(tr("Открыть CMD здесь"))
            action_ps = menu.addAction(tr("Открыть PowerShell здесь"))
            action_props = menu.addAction(tr("Свойства"))
            action_props.setEnabled(not multiple)
            action = menu.exec(self.file_table.viewport().mapToGlobal(pos))
            if action == action_open:
                self._open_selected_paths(paths)
            elif action == action_cmd:
                self.open_terminal_here("cmd", paths[0])
            elif action == action_ps:
                self.open_terminal_here("powershell", paths[0])
            elif action == action_props and not multiple:
                self.show_properties(paths[0])

    def _delete_selected_rows(self):
        if self.current_path == self.ROOT_PATH:
            return
        paths = self._selected_paths()
        if paths:
            self.force_delete_selected_paths(paths)

    def keyPressEvent(self, event):
        if event.key() == Qt.Key_Delete:
            self._delete_selected_rows()
            return
        super().keyPressEvent(event)

    def force_delete_selected_paths(self, paths):
        """Delete every selected object with one confirmation and one result summary."""
        paths = [path for path in dict.fromkeys(paths) if path]
        if not paths:
            return

        allowed = []
        protected = []
        for path in paths:
            if is_protected_system_folder(path):
                protected.append(path)
            else:
                allowed.append(path)

        if not allowed:
            shown = "\n".join(paths[:12])
            QMessageBox.warning(
                self, tr("Защита системы"),
                tr("Данный объект является защищённой системной папкой или критическим файлом Windows. Удаление заблокировано во избежание краха системы.")
                + ("\n\n" + shown if shown else ""))
            return

        if len(allowed) == 1:
            prompt = tr("Удалить безвозвратно (включая разблокировку и закрытие удерживающих процессов)?")
            details = allowed[0]
        else:
            names = []
            for path in allowed[:12]:
                names.append("- " + (os.path.basename(path.rstrip("\\/")) or path))
            if len(allowed) > 12:
                names.append(f"- ... +{len(allowed) - 12}")
            prompt = f"{tr('Удалить безвозвратно?')} {len(allowed)}"
            details = "\n".join(names)
        if protected:
            details += "\n\n" + f"{tr('Защищённые системные объекты пропущены:')} {len(protected)}"

        reply = QMessageBox.question(
            self, tr("Принудительное удаление"),
            f"{prompt}\n\n{details}",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No)
        if reply != QMessageBox.Yes:
            _log_action("Explorer", "warning", f"Удаление отменено пользователем ({len(allowed)} объектов)")
            return

        self._start_file_operation("delete", allowed)

    def force_delete_selected_path(self, path):
        self.force_delete_selected_paths([path])
