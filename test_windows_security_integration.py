import hashlib
import importlib
import json
import os
import shutil
import subprocess
import sys
import ctypes
import re
import uuid

import pytest


pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows-only NoVir tests")


@pytest.fixture
def recovery_module(monkeypatch, tmp_path):
    monkeypatch.setenv("APPDATA", str(tmp_path / "appdata"))
    old_exception_hook = sys.excepthook
    module = importlib.import_module("virus_recovery")
    yield module
    sys.excepthook = old_exception_hook


def test_restore_from_backup_reports_missing_artifacts(recovery_module, monkeypatch, tmp_path):
    backup_dir = tmp_path / "empty-backups"
    backup_dir.mkdir()
    monkeypatch.setattr(recovery_module, "BACKUP_DIR", str(backup_dir))
    monkeypatch.setattr(recovery_module, "DRY_RUN", False)
    monkeypatch.setattr(recovery_module, "print_hacker_message", lambda _message: None)

    assert recovery_module.Restore_From_Backup() is False


def test_emergency_recovery_aborts_when_backup_cannot_be_created(
    recovery_module, monkeypatch
):
    monkeypatch.setattr(recovery_module, "DRY_RUN", False)
    monkeypatch.setattr(recovery_module, "print_hacker_message", lambda _message: None)

    def fail_backup():
        raise OSError("disk full")

    monkeypatch.setattr(recovery_module, "_emergency_backup_dir", fail_backup)

    assert recovery_module.Emergency_Recovery() is False


def test_emergency_registry_write_reports_failed_fallback(recovery_module, monkeypatch):
    monkeypatch.setattr(
        recovery_module.winreg,
        "CreateKeyEx",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(PermissionError("denied")),
    )
    monkeypatch.setattr(recovery_module, "reg_set_value", lambda *_args, **_kwargs: False)

    assert recovery_module._emergency_set_value(
        recovery_module.winreg.HKEY_LOCAL_MACHINE,
        "HKLM",
        r"SOFTWARE\NoVirTest",
        "Value",
        1,
        recovery_module.winreg.REG_DWORD,
    ) is False


def test_emergency_registry_cleanup_records_access_denied(recovery_module, monkeypatch):
    def denied_open(*_args, **_kwargs):
        raise PermissionError("access denied")

    monkeypatch.setattr(recovery_module.winreg, "OpenKey", denied_open)
    failures = []

    deleted = recovery_module._emergency_clear_registry_values(
        recovery_module.winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\NoVirTest",
        [],
        "HKLM",
        False,
        failures,
    )

    assert deleted == 0
    assert failures
    assert all("access denied" in failure for failure in failures)


def test_update_cache_check_does_not_report_missing_path_as_ok(
    recovery_module, monkeypatch, tmp_path
):
    monkeypatch.setenv("WINDIR", str(tmp_path))

    status, _details, needs_fix = recovery_module.NoVirGUI.check_update_cache(object())

    assert status == "i INFO"
    assert needs_fix is False


def test_update_service_check_reports_command_failure_as_unavailable(
    recovery_module, monkeypatch
):
    def failed_query(command, **_kwargs):
        return subprocess.CompletedProcess(command, 1, stdout="", stderr="access denied")

    monkeypatch.setattr(recovery_module.subprocess, "run", failed_query)

    status, _details, needs_fix = recovery_module.NoVirGUI.check_windows_update(object())

    assert status == "i INFO"
    assert needs_fix is False


def test_proxy_check_does_not_report_access_denied_as_disabled(
    recovery_module, monkeypatch
):
    def denied_open(*_args, **_kwargs):
        raise PermissionError("access denied")

    monkeypatch.setattr(recovery_module.winreg, "OpenKey", denied_open)

    status, _details, needs_fix = recovery_module.NoVirGUI.check_proxy(object())

    assert status == "i INFO"
    assert needs_fix is False


def test_boot_sector_check_does_not_claim_scan_or_clean_result(
    recovery_module, monkeypatch, capsys
):
    monkeypatch.setattr(recovery_module, "DRY_RUN", False)
    monkeypatch.setattr(recovery_module, "print_hacker_message", lambda _message: None)
    commands = []

    def enumerate_firmware(command, **_kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 0, stdout="Windows Boot Manager", stderr="")

    monkeypatch.setattr(recovery_module.subprocess, "run", enumerate_firmware)

    assert recovery_module.Boot_Sector_Check() is False
    output = capsys.readouterr().out.lower()
    assert "не проверялись" in output
    assert "чист" not in output
    assert commands == [["bcdedit", "/enum", "firmware"]]


def test_boot_sector_check_reports_firmware_query_failure(recovery_module, monkeypatch):
    monkeypatch.setattr(recovery_module, "DRY_RUN", False)
    monkeypatch.setattr(recovery_module, "print_hacker_message", lambda _message: None)

    def failed_query(command, **_kwargs):
        return subprocess.CompletedProcess(command, 1, stdout="", stderr="access denied")

    monkeypatch.setattr(recovery_module.subprocess, "run", failed_query)

    assert recovery_module.Boot_Sector_Check() is False


def test_chrome_extension_inventory_does_not_flag_ids_as_malware(
    recovery_module, monkeypatch, tmp_path, capsys
):
    profile_root = tmp_path / "Google" / "Chrome" / "User Data"
    extension_id = "abcdefghijklmnopabcdefghijklmnop"
    extension_path = profile_root / "Default" / "Extensions" / extension_id / "1.0"
    extension_path.mkdir(parents=True)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(recovery_module, "DRY_RUN", False)
    monkeypatch.setattr(recovery_module, "print_hacker_message", lambda _message: None)

    assert recovery_module.Chrome_Extensions_Clean() is True
    output = capsys.readouterr().out
    assert extension_id in output
    assert "вредоносность по id не определяется" in output.lower()
    assert "подозрительное расширение" not in output.lower()


def test_chrome_extension_inventory_does_not_report_missing_profiles_as_clean(
    recovery_module, monkeypatch, tmp_path, capsys
):
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    monkeypatch.setattr(recovery_module, "DRY_RUN", False)
    monkeypatch.setattr(recovery_module, "print_hacker_message", lambda _message: None)

    assert recovery_module.Chrome_Extensions_Clean() is False
    assert "проверка не выполнена" in capsys.readouterr().out.lower()


def test_startup_scan_reports_access_denied_as_incomplete(
    recovery_module, monkeypatch, capsys
):
    monkeypatch.setattr(recovery_module, "DRY_RUN", False)
    monkeypatch.setattr(recovery_module, "print_hacker_message", lambda _message: None)

    def denied_open(*_args, **_kwargs):
        raise PermissionError("access denied")

    monkeypatch.setattr(recovery_module.winreg, "OpenKey", denied_open)

    assert recovery_module.Startup_Registry_Scan() is False
    output = capsys.readouterr().out.lower()
    assert "проверка автозагрузки неполная" in output
    assert "автозагрузка чиста" not in output


def test_event_log_clear_reports_nonzero_exit_as_failure(
    recovery_module, monkeypatch, capsys
):
    monkeypatch.setattr(recovery_module, "DRY_RUN", False)
    monkeypatch.setattr(recovery_module, "print_hacker_message", lambda _message: None)

    def failed_clear(command, **_kwargs):
        return subprocess.CompletedProcess(command, 1, stdout="", stderr="access denied")

    monkeypatch.setattr(recovery_module.subprocess, "run", failed_clear)

    assert recovery_module.Event_Viewer_Clean() is False
    output = capsys.readouterr().out.lower()
    assert "не удалось очистить часть журналов" in output
    assert "журналы событий очищены" not in output


def test_manifest_directory_acl_is_hardened(tmp_path, monkeypatch, request):
    if not ctypes.windll.shell32.IsUserAnAdmin():
        if os.environ.get("CI"):
            pytest.fail("Windows ACL integration test requires an elevated CI runner")
        pytest.skip("Windows ACL integration test requires an elevated process")

    import virus_recovery

    backup_dir = tmp_path / "NoVir_Backups"
    security_dir = tmp_path / "Security"
    backup_dir.mkdir()
    security_dir.mkdir()
    request.addfinalizer(
        lambda: _cleanup_test_directory(security_dir)
    )
    backup_path = backup_dir / "hosts_backup_20260916_120000.txt"
    backup_path.write_text("127.0.0.1 localhost\n", encoding="utf-8")

    manifest_path = security_dir / "backup_manifest.json"
    monkeypatch.setattr(virus_recovery, "BACKUP_DIR", str(backup_dir))
    monkeypatch.setattr(virus_recovery, "BACKUP_SECURITY_DIR", str(security_dir))
    monkeypatch.setattr(virus_recovery, "BACKUP_MANIFEST", str(manifest_path))

    acl_diagnostics = []
    assert virus_recovery._harden_backup_security_dir(acl_diagnostics), acl_diagnostics
    register_diagnostics = []
    assert virus_recovery._register_backup(str(backup_path), register_diagnostics), register_diagnostics
    assert json.loads(manifest_path.read_text(encoding="utf-8"))[backup_path.name]

    acl_sddl = subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$acl = Get-Acl -LiteralPath $args[0]; $acl.Sddl",
            str(security_dir),
        ],
        capture_output=True,
        text=True,
        check=True,
    ).stdout

    owner_match = re.search(r"(?:^|;)O:(S-[^GDS]+)(?=G|D|S|$)", acl_sddl.strip())
    assert owner_match and owner_match.group(1) == "S-1-5-18"
    assert "A;" in acl_sddl
    assert "S-1-5-32-544" in acl_sddl
    assert "S-1-1-0" not in acl_sddl
    assert "S-1-5-11" not in acl_sddl
    assert "S-1-5-32-545" not in acl_sddl

    username = f"NoVirAcl{uuid.uuid4().hex[:12]}"
    password = f"NoVir-{uuid.uuid4().hex}-Aa9!"
    target = security_dir / "standard-user-write-test.txt"
    subprocess.run(
        ["net", "user", username, password, "/add", "/expires:never"],
        capture_output=True,
        text=True,
        check=True,
    )
    try:
        child_script = (
            "$target = $env:NOVIR_ACL_TARGET; "
            "try { [IO.File]::WriteAllText($target, 'tampered'); exit 0 } "
            "catch [UnauthorizedAccessException] { exit 5 } "
            "catch { exit 7 }"
        )
        env = os.environ.copy()
        env["NOVIR_ACL_TARGET"] = str(target)
        env["NOVIR_ACL_PASSWORD"] = password
        env["NOVIR_ACL_USERNAME"] = username
        access_attempt = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "$secure = ConvertTo-SecureString $env:NOVIR_ACL_PASSWORD -AsPlainText -Force; "
                "$credential = [PSCredential]::new($env:NOVIR_ACL_USERNAME, $secure); "
                "$p = Start-Process powershell.exe -Credential $credential -WindowStyle Hidden "
                "-ArgumentList '-NoProfile','-NonInteractive','-Command', $args[0] -Wait -PassThru; "
                "exit $p.ExitCode",
                child_script,
            ],
            capture_output=True,
            text=True,
            env=env,
        )
        assert access_attempt.returncode == 5, access_attempt.stderr
        assert not target.exists()
    finally:
        subprocess.run(
            ["net", "user", username, "/delete"],
            capture_output=True,
            text=True,
            check=False,
        )

    assert hashlib.sha256(backup_path.read_bytes()).hexdigest() in manifest_path.read_text(encoding="utf-8")


def _cleanup_test_directory(security_dir):
    """Restore temporary ACLs and fail teardown if cleanup was incomplete."""
    if not security_dir.exists():
        return
    take_ownership = subprocess.run(
        ["takeown", "/f", str(security_dir), "/a"],
        capture_output=True,
        text=True,
        check=False,
    )
    if take_ownership.returncode != 0:
        pytest.fail(
            "takeown failed during teardown: "
            f"{take_ownership.stdout}\n{take_ownership.stderr}"
        )
    grant_admin = subprocess.run(
        ["icacls", str(security_dir), "/grant:r", "Administrators:(OI)(CI)(F)"],
        capture_output=True,
        text=True,
        check=False,
    )
    grant_output = f"{grant_admin.stdout}\n{grant_admin.stderr}".lower()
    grant_failed = re.search(r"failed processing\s+([1-9]\d*)", grant_output)
    if grant_admin.returncode != 0 or grant_failed or "access is denied" in grant_output:
        pytest.fail(
            "icacls administrator grant failed during teardown: "
            f"{grant_admin.stdout}\n{grant_admin.stderr}"
        )
    reset = subprocess.run(
        ["icacls", str(security_dir), "/reset"],
        capture_output=True,
        text=True,
        check=False,
    )
    reset_output = f"{reset.stdout}\n{reset.stderr}".lower()
    reset_failed = re.search(r"failed processing\s+([1-9]\d*)", reset_output)
    if reset.returncode != 0 or reset_failed or "access is denied" in reset_output:
        pytest.fail(
            "icacls reset failed during teardown: "
            f"{reset.stdout}\n{reset.stderr}"
        )
    try:
        shutil.rmtree(security_dir)
    except OSError as error:
        pytest.fail(f"temporary ACL directory removal failed: {error}")
    if security_dir.exists():
        pytest.fail(f"temporary ACL directory still exists: {security_dir}")
