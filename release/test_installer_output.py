"""Hermetic checks for the rendered inner POSIX installer's status output."""
from __future__ import annotations

import os
import json
from pathlib import Path
import pty
import select
import sqlite3
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent
TEMPLATE = ROOT / "release" / "install.sh.in"
VERSION = "1.2.3"
TEAM_ID = "TESTTEAM"
ROOT_PIN = "a" * 64
REAL_UPDATER = os.environ.get("LOMI_TEST_MAINTENANCE_UPDATER")
MAINTENANCE_RESPONSE = {
    "version": {"major": 1, "minor": 0},
    "requestId": "33333333333333333333333333333333",
    "result": {"Ok": {"type": "maintenanceStatus", "value": {
        "hostId": "11111111-1111-4111-8111-111111111111",
        "runtimeId": "22222222-2222-4222-8222-222222222222",
        "profileSchema": "14",
        "activeTerminals": "0",
    }}},
}


@unittest.skipUnless(os.name == "posix", "the inner installer test requires POSIX")
class InstallerOutputTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="lomi-inner-installer-output-")
        self.directory = Path(self.temporary.name)
        self.bundle = self.directory / "bundle"
        self.bundle.mkdir()
        self.bin_directory = self.directory / "bin"
        self.bin_directory.mkdir()

        self.support_base = self.directory / "Application Support"
        self.support_base.mkdir()
        self.profile_dir = self.directory / "selected-account-profile"
        self.profile_dir.mkdir()
        self.install_dir = self.support_base / "LomiRemote" / "Install" / "selected-account"
        self.cli_path = self.install_dir / "lomiremote"
        self.actual_cli_path = self.cli_path.resolve()
        self.cli_log = self.directory / "cli-arguments.log"
        self.updater_log = self.directory / "updater-arguments.log"

        rendered = TEMPLATE.read_text(encoding="utf-8")
        replacements = {
            "@@RELEASE_ORIGIN_SHELL@@": "'https://example.test/releases'",
            "@@VERSION_SHELL@@": f"'{VERSION}'",
            "@@TARGET_NAME_SHELL@@": "'lomi-macos-arm64.tar.zst'",
            "@@PLATFORM_SHELL@@": "'macos-aarch64'",
            "@@ROOT_SHA256_SHELL@@": f"'{ROOT_PIN}'",
            "@@TEAM_ID_SHELL@@": f"'{TEAM_ID}'",
            "base='/Library/Application Support'": f"base='{self.support_base}'",
            "/usr/bin/sudo": str(self.bin_directory / "sudo"),
            "GRACE_SECONDS=20": "GRACE_SECONDS=0",
            "PATH=/usr/bin:/bin:/usr/sbin:/sbin; export PATH": f'PATH="{self.bin_directory}:$PATH"; export PATH',
        }
        for placeholder, value in replacements.items():
            self.assertIn(placeholder, rendered)
            rendered = rendered.replace(placeholder, value)
        self.installer_path = self.bundle / "install.sh"
        self.installer_path.write_text(rendered, encoding="utf-8")
        self.installer_path.chmod(0o700)

        updater = self.bundle / "lomi-update-trust"
        cli_source = """#!/usr/bin/env python3
import os
import sys

args = sys.argv[1:]
with open(os.environ["FIXTURE_CLI_LOG"], "a", encoding="utf-8") as log:
    log.write(" ".join(args) + "\\n")
if "service" in args:
    operation = args[args.index("service") + 1]
    exit_code = int(os.environ.get("SERVICE_" + operation.upper() + "_EXIT", "0"))
    if exit_code:
        print("native service " + operation + " failure", file=sys.stderr)
        raise SystemExit(exit_code)
if "maintenance" in args:
    print(os.environ["FIXTURE_MAINTENANCE_RESPONSE"])
    raise SystemExit(0)
"""
        self.cli_source = cli_source
        updater_source = """#!/usr/bin/env python3
import os
import pathlib
import sys

args = sys.argv[1:]
command = args[0] if args else ""
with open(os.environ["FIXTURE_UPDATER_LOG"], "a", encoding="utf-8") as log:
    log.write(" ".join(args) + "\\n")
root_pin = %r
cli_source = %r
if command == "root-pin":
    print(root_pin)
elif command == "admin-macos-install-dir":
    print(os.environ["FIXTURE_INSTALL_DIR"])
elif command == "admin-macos-profile":
    print(os.environ["FIXTURE_PROFILE_DIR"])
elif command == "admin-boot-recovery-needed":
    print("clear")
elif command == "admin-host-status":
    repaired = pathlib.Path(os.environ["FIXTURE_INSTALL_DIR"]) / 'fixture-volume-repaired'
    if os.environ.get("ADMIN_STATUS_EXIT") and not repaired.exists():
        print("native service inspection failure", file=sys.stderr)
        raise SystemExit(int(os.environ["ADMIN_STATUS_EXIT"]))
    host_mode = os.environ.get("FIXTURE_HOST_MODE", "boot")
    registration = 'absent' if host_mode == 'manual' else 'registered'
    autostart = 'none' if host_mode == 'manual' else 'enabled'
    print("Account: fixture-account\\nMode: " + host_mode + "\\nRegistration: " + registration + "\\nActive: " + os.environ.get("SERVICE_ACTIVE", "inactive") + "\\nAutostart: " + autostart + "\\nCustodian ready: yes")
elif command == "admin-volume-repair-needed":
    repaired = pathlib.Path(os.environ["FIXTURE_INSTALL_DIR"]) / 'fixture-volume-repaired'
    if os.environ.get("FIXTURE_RUNTIME_VOLUME_UPGRADE") == '1':
        print('upgrade-required')
    else:
        print('needed' if os.environ.get("FIXTURE_REPAIR_LEGACY_VOLUME") == '1' and not repaired.exists() else 'clear')
elif command == "repair-admin-volume-binding":
    if os.environ.get("FIXTURE_REPAIR_LEGACY_VOLUME") != '1' and os.environ.get("FIXTURE_RUNTIME_VOLUME_UPGRADE") != '1':
        print('status failure is not a recoverable legacy volume binding', file=sys.stderr)
        raise SystemExit(3)
    if os.environ.get("FIXTURE_REPAIR_LEGACY_VOLUME") == '1':
        (pathlib.Path(os.environ["FIXTURE_INSTALL_DIR"]) / 'fixture-volume-repaired').touch()
    print('repaired')
elif command == "maintenance-schema":
    real_updater = os.environ["LOMI_TEST_MAINTENANCE_UPDATER"]
    os.execv(real_updater, [real_updater, "maintenance-schema"])
elif command == "initialize-release":
    pathlib.Path(args[1]).mkdir(parents=True, exist_ok=True)
elif command == "install-release-admin-boot":
    install_dir = pathlib.Path(args[5])
    cli = install_dir / "lomiremote"
    cli.write_text(cli_source, encoding="utf-8")
    cli.chmod(0o755)
    print('{"activeObject":{"version":"1.2.3"}}')
elif command == "uninstall-admin-host":
    raise SystemExit(int(os.environ.get("ADMIN_UNINSTALL_EXIT", "0")))
elif command in ("validate-admin-boot-install-dir", "bind-admin-boot-profile", "status-release", "uninstall-release-admin-boot", "verify-admin-installed-maintenance-cli"):
    pass
else:
    print("unexpected updater command: " + command, file=sys.stderr)
    raise SystemExit(2)
""" % (ROOT_PIN, cli_source)
        updater.write_text(updater_source, encoding="utf-8")
        updater.chmod(0o700)

        self._write_executable(
            self.bin_directory / "codesign",
            "#!/bin/sh\n"
            "for file do :; done\n"
            "[ -f \"$file\" ] || exit 1\n"
            "case $1 in\n"
            "  -dv) printf 'TeamIdentifier=TESTTEAM\\n' >&2 ;;\n"
            "  --verify) exit 0 ;;\n"
            "  *) exit 2 ;;\n"
            "esac\n",
        )
        self._write_executable(
            self.bin_directory / "sudo",
            "#!/bin/sh\n"
            "[ \"$1 $2 $3 $4 $5\" = '-n -H -u fixture-account --' ] || exit 2\n"
            "shift 5\nexec \"$@\"\n",
        )
        self._write_executable(
            self.bin_directory / "id",
            "#!/bin/sh\n[ \"$1\" = -u ] || exit 2\nprintf '0\\n'\n",
        )

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def _write_executable(self, path: Path, content: str) -> None:
        path.write_text(content, encoding="utf-8")
        path.chmod(0o700)

    def run_installer(
        self,
        *,
        tty: bool = False,
        no_color: bool = False,
        service_install_exit: int = 0,
        service_start_exit: int = 0,
        admin_status_exit: int = 0,
        repair_legacy_volume: bool = False,
        runtime_volume_upgrade: bool = False,
        host_mode: str = "boot",
        service_active: bool = False,
        maintenance_response: dict | None = None,
        mode: str = "admin-install",
        purge: bool = False,
        admin_uninstall_exit: int = 0,
        relative_script: bool = False,
    ) -> tuple[int, bytes, bytes]:
        environment = os.environ.copy()
        environment.update({
            "PATH": str(self.bin_directory) + os.pathsep + environment.get("PATH", ""),
            "HOME": str(self.directory),
            "TERM": "xterm" if tty else "dumb",
            "FIXTURE_INSTALL_DIR": str(self.install_dir),
            "FIXTURE_PROFILE_DIR": str(self.profile_dir),
            "FIXTURE_CLI_LOG": str(self.cli_log),
            "FIXTURE_UPDATER_LOG": str(self.updater_log),
            "SERVICE_INSTALL_EXIT": str(service_install_exit),
            "SERVICE_START_EXIT": str(service_start_exit),
            "SERVICE_ACTIVE": "active" if service_active else "inactive",
            "ADMIN_UNINSTALL_EXIT": str(admin_uninstall_exit),
            "FIXTURE_REPAIR_LEGACY_VOLUME": "1" if repair_legacy_volume else "0",
            "FIXTURE_RUNTIME_VOLUME_UPGRADE": "1" if runtime_volume_upgrade else "0",
            "FIXTURE_HOST_MODE": host_mode,
            "FIXTURE_MAINTENANCE_RESPONSE": json.dumps(
                MAINTENANCE_RESPONSE if maintenance_response is None else maintenance_response
            ),
        })
        environment.pop("ADMIN_STATUS_EXIT", None)
        if admin_status_exit:
            environment["ADMIN_STATUS_EXIT"] = str(admin_status_exit)
        environment.pop("NO_COLOR", None)
        if no_color:
            environment["NO_COLOR"] = "1"

        installer_args = [
            "/bin/sh",
            "./install.sh" if relative_script else str(self.installer_path),
            mode,
            "fixture-account",
            host_mode,
        ]
        if purge:
            installer_args.append("--purge")

        if not tty:
            result = subprocess.run(
                installer_args,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=environment,
                cwd=self.bundle,
                check=False,
            )
            return result.returncode, result.stdout, result.stderr

        master, slave = pty.openpty()
        try:
            process = subprocess.Popen(
                installer_args,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=slave,
                env=environment,
                cwd=self.bundle,
            )
        finally:
            os.close(slave)

        terminal_output = bytearray()
        try:
            while process.poll() is None:
                readable, _, _ = select.select([master], [], [], 0.1)
                if readable:
                    try:
                        chunk = os.read(master, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    terminal_output.extend(chunk)
            while True:
                readable, _, _ = select.select([master], [], [], 0)
                if not readable:
                    break
                try:
                    chunk = os.read(master, 4096)
                except OSError:
                    break
                if not chunk:
                    break
                terminal_output.extend(chunk)
            returncode = process.wait(timeout=10)
            stdout = process.stdout.read() if process.stdout is not None else b""
            if process.stdout is not None:
                process.stdout.close()
        finally:
            os.close(master)
        return returncode, stdout, bytes(terminal_output)

    def assert_no_activation_json_on_stdout(self, stdout: bytes) -> None:
        self.assertNotIn(b"activeObject", stdout)

    def test_boot_success_reports_actual_cli_path_and_progress(self) -> None:
        returncode, stdout, stderr = self.run_installer()

        self.assertEqual(returncode, 0, stderr.decode(errors="replace"))
        self.assert_no_activation_json_on_stdout(stdout)
        self.assertIn(b"Verifying and installing Lomi Remote v1.2.3", stderr)
        self.assertIn(b"Configuring the macOS boot service", stderr)
        self.assertIn(b"Starting Lomi Remote...", stderr)
        self.assertIn(f"Installed Lomi Remote v{VERSION} to {self.actual_cli_path}.".encode(), stderr)
        self.assertIn(str(self.actual_cli_path).encode(), stdout)
        self.assertNotIn(b"\x1b", stderr)

    def test_relative_script_verifies_signature_before_changing_directory(self) -> None:
        returncode, _stdout, stderr = self.run_installer(relative_script=True)

        self.assertEqual(returncode, 0, stderr.decode(errors="replace"))
        self.assertIn(b"Installed Lomi Remote v1.2.3", stderr)

    def test_no_color_tty_success_keeps_completion_message_plain(self) -> None:
        returncode, _stdout, stderr = self.run_installer(tty=True, no_color=True)

        self.assertEqual(returncode, 0, stderr.decode(errors="replace"))
        self.assertIn(f"Installed Lomi Remote v{VERSION} to {self.actual_cli_path}.".encode(), stderr)
        self.assertNotIn(b"\x1b", stderr)

    def test_service_install_failure_keeps_native_error_and_program_path(self) -> None:
        returncode, stdout, stderr = self.run_installer(service_install_exit=27)

        self.assertNotEqual(returncode, 0)
        self.assert_no_activation_json_on_stdout(stdout)
        self.assertIn(b"native service install failure", stderr)
        self.assertIn(str(self.actual_cli_path).encode(), stderr)
        self.assertNotIn(b"Installed Lomi Remote", stderr)
        self.assertNotIn(b"\x1b", stderr)

    def test_service_start_failure_keeps_native_error_and_never_reports_success(self) -> None:
        returncode, stdout, stderr = self.run_installer(service_start_exit=29)

        self.assertNotEqual(returncode, 0)
        self.assert_no_activation_json_on_stdout(stdout)
        self.assertIn(b"native service start failure", stderr)
        self.assertNotIn(b"Installed Lomi Remote", stderr)
        self.assertNotIn(b"Host is running (boot mode)", stderr)
        self.assertNotIn(b"\x1b", stderr)

    def prepare_admin_uninstall_install(self) -> None:
        self.install_dir.mkdir(parents=True)
        self._write_executable(self.cli_path, self.cli_source)

    def test_admin_uninstall_routes_to_updater_and_propagates_exit_7(self) -> None:
        self.prepare_admin_uninstall_install()
        returncode, _stdout, stderr = self.run_installer(
            mode="admin-uninstall", purge=True, admin_uninstall_exit=7,
        )

        self.assertEqual(returncode, 7, stderr.decode(errors="replace"))
        self.assertIn(
            f"uninstall-admin-host {self.profile_dir} {self.install_dir.resolve()} "
            "macos-aarch64 fixture-account boot 1",
            self.updater_log.read_text(),
        )
        self.assertFalse(self.cli_log.exists(), "uninstall must use the updater handoff")

    def test_admin_uninstall_passes_purge_zero_by_default(self) -> None:
        self.prepare_admin_uninstall_install()
        returncode, _stdout, stderr = self.run_installer(mode="admin-uninstall")

        self.assertEqual(returncode, 0, stderr.decode(errors="replace"))
        self.assertIn(
            f"uninstall-admin-host {self.profile_dir} {self.install_dir.resolve()} "
            "macos-aarch64 fixture-account boot 0",
            self.updater_log.read_text(),
        )
        self.assertFalse(self.cli_log.exists(), "uninstall must use the updater handoff")


    def prepare_old_service_install(self) -> None:
        self.install_dir.mkdir(parents=True)
        # The signed old CLI may have a broken observer. It must not control
        # the verified installer's service inspection before activation.
        self._write_executable(
            self.cli_path,
            self.cli_source + '\nprint("SERVICE_OWNERSHIP_CONFLICT", file=sys.stderr)\nraise SystemExit(3)\n',
        )
        (self.profile_dir / "service-registration-macos.json").write_text("{}")

    def test_retry_observes_old_service_with_bundled_updater(self) -> None:
        self.prepare_old_service_install()
        returncode, stdout, stderr = self.run_installer()

        self.assertEqual(returncode, 0, stderr.decode(errors="replace"))
        self.assertIn(b"Installed Lomi Remote v1.2.3", stderr)
        commands = self.updater_log.read_text().splitlines()
        status = next(i for i, command in enumerate(commands) if command.startswith("admin-host-status "))
        install = next(i for i, command in enumerate(commands) if command.startswith("install-release-admin-boot "))
        self.assertLess(status, install)
        self.assertIn(str(self.actual_cli_path.parent), commands[status])
        self.assertIn("macos-aarch64 fixture-account boot", commands[status])
        self.assertFalse(self.cli_log.exists(), "old CLI service status must not run")

    def test_retry_rejects_unverifiable_service_before_activation(self) -> None:
        self.prepare_old_service_install()
        returncode, _stdout, stderr = self.run_installer(admin_status_exit=3)

        self.assertNotEqual(returncode, 0)
        self.assertIn(b"native service inspection failure", stderr)
        self.assertNotIn("install-release-admin-boot ", self.updater_log.read_text())
        self.assertNotIn(b"Installed Lomi Remote", stderr)
        self.assertIn("SERVICE_OWNERSHIP_CONFLICT", self.cli_path.read_text())

    def test_retry_repairs_only_confirmed_legacy_volume_before_activation(self) -> None:
        self.prepare_old_service_install()
        returncode, _stdout, stderr = self.run_installer(
            admin_status_exit=3, repair_legacy_volume=True,
        )
        self.assertEqual(returncode, 0, stderr.decode(errors="replace"))
        self.assertIn(b"Repaired the legacy macOS volume binding", stderr)
        self.assertIn(b"Host is running (boot mode)", stderr)
        self.assertNotIn(b"native service inspection failure", stderr)
        commands = self.updater_log.read_text().splitlines()
        repair = next(i for i, command in enumerate(commands)
                      if command.startswith('repair-admin-volume-binding '))
        activation = next(i for i, command in enumerate(commands)
                          if command.startswith('install-release-admin-boot '))
        self.assertLess(repair, activation)
        self.assertEqual(sum(command.startswith('admin-host-status ') for command in commands), 1)
        cli_commands = self.cli_log.read_text()
        self.assertIn('service install', cli_commands)
        self.assertIn('service start', cli_commands)

    def test_retry_finishes_host_receipt_repair_even_when_custody_status_is_valid(self) -> None:
        self.prepare_old_service_install()
        returncode, _stdout, stderr = self.run_installer(repair_legacy_volume=True)
        self.assertEqual(returncode, 0, stderr.decode(errors='replace'))
        commands = self.updater_log.read_text().splitlines()
        repair = next(i for i, command in enumerate(commands)
                      if command.startswith('repair-admin-volume-binding '))
        status = next(i for i, command in enumerate(commands)
                      if command.startswith('admin-host-status '))
        self.assertLess(repair, status)

    def test_retry_starts_boot_after_completed_receipt_migration_without_reenrollment(self) -> None:
        self.prepare_old_service_install()
        returncode, _stdout, stderr = self.run_installer(runtime_volume_upgrade=True)
        self.assertEqual(returncode, 0, stderr.decode(errors='replace'))
        self.assertIn(b'Completing the interrupted macOS volume binding upgrade', stderr)
        self.assertIn(b'Host is running (boot mode)', stderr)
        self.assertEqual(self.updater_log.read_text().count('repair-admin-volume-binding '), 1)
        self.assertFalse((self.install_dir / 'fixture-volume-repaired').exists())
        self.assertIn('service install', self.cli_log.read_text())
        self.assertIn('service start', self.cli_log.read_text())

    @unittest.skipUnless(REAL_UPDATER, "requires the compiled release-root updater")
    def test_initialized_manual_install_repairs_before_activation_without_starting_host(self) -> None:
        self.prepare_old_service_install()
        (self.profile_dir / 'service-registration-macos.json').unlink()
        (self.profile_dir / 'host-init.json').write_text('{}')
        (self.install_dir / 'host-identity.json').write_text('{}')
        returncode, _stdout, stderr = self.run_installer(
            repair_legacy_volume=True, host_mode='manual',
        )
        self.assertEqual(returncode, 0, stderr.decode(errors='replace'))
        commands = self.updater_log.read_text().splitlines()
        repair = next(i for i, command in enumerate(commands)
                      if command.startswith('repair-admin-volume-binding '))
        activation = next(i for i, command in enumerate(commands)
                          if command.startswith('install-release-admin-boot '))
        self.assertLess(repair, activation)
        self.assertIn('macos-aarch64 fixture-account manual', commands[repair])
        self.assertNotIn('service start', self.cli_log.read_text())

    @unittest.skipUnless(REAL_UPDATER, "requires the compiled release-root updater")
    def test_retry_of_active_service_retains_authenticated_maintenance(self) -> None:
        self.prepare_old_service_install()
        returncode, _stdout, stderr = self.run_installer(service_active=True)

        self.assertEqual(returncode, 0, stderr.decode(errors="replace"))
        self.assertIn(b"Active terminals: 0", stderr + _stdout)
        self.assertIn("maintenance prepare --json", self.cli_log.read_text())
        self.assertNotIn("service status", self.cli_log.read_text())
        install = next(command for command in self.updater_log.read_text().splitlines()
                       if command.startswith("install-release-admin-boot "))
        self.assertIn("macos-aarch64 14 fixture-account boot 1.2.3", install)

    @unittest.skipUnless(REAL_UPDATER, "requires the compiled release-root updater")
    def test_invalid_active_maintenance_response_aborts_before_activation(self) -> None:
        self.prepare_old_service_install()
        response = {**MAINTENANCE_RESPONSE, "requestId": "invalid request id"}
        returncode, _stdout, stderr = self.run_installer(
            service_active=True, maintenance_response=response,
        )

        self.assertNotEqual(returncode, 0)
        self.assertIn(b"selected account host returned malformed maintenance status", stderr)
        self.assertNotIn("install-release-admin-boot ", self.updater_log.read_text())
        self.assertNotIn(b"Installed Lomi Remote", stderr)


class UnixRetainedProfileInstallerTests(unittest.TestCase):
    """Exercise Unix installer schema selection without an installed CLI."""

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="lomi-retained-profile-install-")
        self.directory = Path(self.temporary.name)
        self.bundle = self.directory / "bundle"
        self.bundle.mkdir()
        self.profile_dir = self.directory / "retained-profile"
        self.profile_dir.mkdir(mode=0o700)
        os.chmod(self.profile_dir, 0o700)
        (self.profile_dir / "host.sqlite3").write_bytes(b"retained SQLite fixture")
        os.chmod(self.profile_dir / "host.sqlite3", 0o600)
        self.install_dir = self.directory / "install"
        self.updater_log = self.directory / "updater-arguments.jsonl"
        self.cli_log = self.directory / "cli-arguments.jsonl"

        cli_source = """#!/usr/bin/env python3
import json
import os
import sys

args = sys.argv[1:]
with open(os.environ['FIXTURE_CLI_LOG'], 'a', encoding='utf-8') as log:
    log.write(json.dumps(args) + '\\n')
if 'maintenance' in args:
    print(os.environ['FIXTURE_MAINTENANCE_RESPONSE'])
elif 'daemon' in args:
    operation = args[args.index('daemon') + 1]
    if operation not in ('start', 'stop'):
        raise SystemExit(2)
else:
    raise SystemExit(2)
"""
        updater_source = """#!/usr/bin/env python3
import json
import os
import pathlib
import sys

args = sys.argv[1:]
command = args[0] if args else ''
with open(os.environ['FIXTURE_UPDATER_LOG'], 'a', encoding='utf-8') as log:
    log.write(json.dumps(args) + '\\n')
if command == 'root-pin':
    print(%r)
elif command == 'release-recovery-needed':
    print(os.environ.get('FIXTURE_RECOVERY_STATE', 'clear'))
elif command == 'recover-release':
    print(os.environ.get('FIXTURE_RECOVERY_SCHEMA', '14'))
elif command == 'initialize-release':
    pathlib.Path(args[1]).mkdir(parents=True, exist_ok=True)
elif command == 'status-release' or command == 'validate-install-dir':
    pass
elif command == 'maintenance-schema':
    response = json.load(sys.stdin)
    value = response['result']['Ok']['value']
    print(value['profileSchema'] + '\\n' + value['activeTerminals'])
elif command == 'install-release':
    install = pathlib.Path(args[5])
    install.mkdir(parents=True, exist_ok=True)
    cli = install / 'lomiremote'
    cli.write_text(%r, encoding='utf-8')
    cli.chmod(0o700)
else:
    print('unexpected updater command: ' + command, file=sys.stderr)
    raise SystemExit(2)
""" % (ROOT_PIN, cli_source)
        updater = self.bundle / "lomi-update-trust"
        updater.write_text(updater_source, encoding="utf-8")
        updater.chmod(0o700)

        rendered = TEMPLATE.read_text(encoding="utf-8")
        replacements = {
            "@@RELEASE_ORIGIN_SHELL@@": "'https://example.test/releases/'",
            "@@VERSION_SHELL@@": "'1.2.3'",
            "@@TARGET_NAME_SHELL@@": "'linux/x86_64/lomiremote'",
            "@@PLATFORM_SHELL@@": "'linux-x86_64'",
            "@@ROOT_SHA256_SHELL@@": f"'{ROOT_PIN}'",
            "@@TEAM_ID_SHELL@@": "'TESTTEAM'",
            "GRACE_SECONDS=20": "GRACE_SECONDS=0",
        }
        for placeholder, value in replacements.items():
            self.assertIn(placeholder, rendered)
            rendered = rendered.replace(placeholder, value)
        self.installer_path = self.bundle / "install.sh"
        self.installer_path.write_text(rendered, encoding="utf-8")
        self.installer_path.chmod(0o700)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def run_installer(self, *, recovery_state: str = "clear", extra_env: dict[str, str] | None = None) -> tuple[int, bytes, bytes]:
        environment = os.environ.copy()
        environment.update({
            "HOME": str(self.directory),
            "LOMI_PROFILE_DIR": str(self.profile_dir),
            "LOMI_INSTALL_DIR": str(self.install_dir),
            "FIXTURE_UPDATER_LOG": str(self.updater_log),
            "FIXTURE_CLI_LOG": str(self.cli_log),
            "FIXTURE_RECOVERY_STATE": recovery_state,
            "FIXTURE_RECOVERY_SCHEMA": "14",
            "FIXTURE_MAINTENANCE_RESPONSE": json.dumps(MAINTENANCE_RESPONSE),
            "TERM": "dumb",
            **(extra_env or {}),
        })
        result = subprocess.run(
            ["/bin/sh", str(self.installer_path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
            check=False,
            timeout=15,
        )
        return result.returncode, result.stdout, result.stderr

    def updater_calls(self) -> list[list[str]]:
        return [json.loads(line) for line in self.updater_log.read_text().splitlines()]

    def install_call(self) -> list[str]:
        return next(call for call in self.updater_calls() if call[0] == "install-release")

    def test_retained_profile_without_cli_uses_auto_schema_argument(self) -> None:
        self.assertFalse((self.install_dir / "lomiremote").exists())
        self.assertFalse((self.profile_dir / "service-registration.json").exists())

        returncode, stdout, stderr = self.run_installer()

        self.assertEqual(returncode, 0, stderr.decode(errors="replace"))
        self.assertIn(
            b"The updater will read any retained SQLite schema under the native owner lock",
            stderr,
        )
        self.assertIn(b"Open Lomi Remote to sign in and create a workspace", stdout)
        install = self.install_call()
        self.assertEqual(install[7], "-")
        self.assertEqual(install[8], "1.2.3")
        self.assertFalse(self.cli_log.exists(), "offline install must not invoke a missing CLI")

    def assert_setup_not_opened(self, extra_env: dict[str, str] | None) -> None:
        returncode, stdout, stderr = self.run_installer(extra_env=extra_env)
        self.assertEqual(returncode, 0, stderr.decode(errors="replace"))
        self.assertIn(b"Open Lomi Remote to sign in and create a workspace", stdout)
        self.assertNotIn(b"Opening Lomi Remote...", stderr)
        self.assertFalse(self.cli_log.exists())

    def test_setup_is_not_opened_without_a_terminal(self) -> None:
        self.assert_setup_not_opened(None)

    def test_setup_is_not_opened_when_skipped(self) -> None:
        self.assert_setup_not_opened({"LOMI_REMOTE_SKIP_SETUP": "1"})

    def test_authenticated_schema_hint_remains_numeric(self) -> None:
        self.install_dir.mkdir(mode=0o700)
        cli = self.install_dir / "lomiremote"
        cli.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, sys\n"
            "args=sys.argv[1:]\n"
            "with open(os.environ['FIXTURE_CLI_LOG'],'a') as log: log.write(json.dumps(args)+'\\n')\n"
            "if 'maintenance' in args: print(os.environ['FIXTURE_MAINTENANCE_RESPONSE'])\n",
            encoding="utf-8",
        )
        cli.chmod(0o700)

        returncode, _stdout, stderr = self.run_installer()

        self.assertEqual(returncode, 0, stderr.decode(errors="replace"))
        self.assertEqual(self.install_call()[7], "14")
        cli_calls = [json.loads(line) for line in self.cli_log.read_text().splitlines()]
        self.assertTrue(any("maintenance" in call for call in cli_calls))
        self.assertTrue(any("daemon" in call and "stop" in call for call in cli_calls))
        self.assertTrue(any("daemon" in call and "start" in call for call in cli_calls))

    def test_recovery_schema_remains_numeric_without_an_installed_cli(self) -> None:
        returncode, _stdout, stderr = self.run_installer(recovery_state="pending")

        self.assertEqual(returncode, 0, stderr.decode(errors="replace"))
        self.assertEqual(self.install_call()[7], "14")
        self.assertTrue(any(call[0] == "recover-release" for call in self.updater_calls()))


@unittest.skipUnless(REAL_UPDATER, "requires the compiled release-root updater")
class RetainedProfileUpdaterTests(unittest.TestCase):
    """Drive install-release through the compiled Unix updater CLI."""

    @classmethod
    def setUpClass(cls) -> None:
        cls.updater = Path(REAL_UPDATER or "")
        if not cls.updater.is_file():
            raise unittest.SkipTest("compiled release-root updater is not available")
        try:
            result = subprocess.run(
                [str(cls.updater), "root-pin"], capture_output=True, timeout=10, check=False,
            )
        except OSError as error:
            raise unittest.SkipTest(f"compiled updater cannot run on this build host: {error}")
        if result.returncode != 0:
            raise AssertionError(result.stderr.decode(errors="replace"))

    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="lomi-retained-profile-updater-")
        self.directory = Path(self.temporary.name).resolve()
        self.profile_dir = self.directory / "profile"
        self.profile_dir.mkdir(mode=0o700)
        os.chmod(self.profile_dir, 0o700)
        database = self.profile_dir / "host.sqlite3"
        connection = sqlite3.connect(database)
        connection.execute("PRAGMA user_version = 14")
        connection.commit()
        connection.close()
        os.chmod(database, 0o600)
        self.install_dir = self.directory / "install"
        self.install_dir.mkdir(mode=0o700)
        self.trust_dir = self.directory / "trust"
        initialized = subprocess.run(
            [str(self.updater), "initialize-release", str(self.trust_dir)],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(initialized.returncode, 0, initialized.stderr)
        self.assertFalse((self.profile_dir / "service-registration.json").exists())
        self.assertFalse((self.install_dir / "lomiremote").exists())

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def install_attempt(self, schema: str) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [
                str(self.updater), "install-release", str(self.trust_dir),
                "http://example.test/releases/", "linux/x86_64/lomiremote",
                str(self.profile_dir), str(self.install_dir), "linux-x86_64",
                schema, "0.1.4",
            ],
            capture_output=True,
            timeout=20,
            check=False,
        )

    def test_auto_schema_reads_retained_database_without_installed_cli(self) -> None:
        result = self.install_attempt("-")
        output = result.stdout + result.stderr

        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            b"release origin must be a credential-free HTTPS directory URL",
            output,
        )
        self.assertNotIn(b"maintenance profile schema does not match", output)
        self.assertNotIn(b"InvalidDigit", output)
        self.assertFalse((self.install_dir / "active").exists())

    def test_numeric_schema_hint_mismatch_still_fails_before_transport(self) -> None:
        result = self.install_attempt("13")
        output = result.stdout + result.stderr

        self.assertNotEqual(result.returncode, 0)
        self.assertIn(
            b"maintenance profile schema does not match the owner-locked database",
            output,
        )
        self.assertNotIn(b"release origin must be a credential-free HTTPS directory URL", output)
        self.assertFalse((self.install_dir / "active").exists())


if __name__ == "__main__":
    unittest.main()
