from PyQt6.QtCore import Qt, QThread, QTimer
from PyQt6.QtGui import QFont, QIcon, QCloseEvent
from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QHBoxLayout, QVBoxLayout, QStackedWidget,
    QMessageBox, QSizeGrip,
)
import os

from config import (
    APP_TITLE, WINDOW_DEFAULT_WIDTH, WINDOW_DEFAULT_HEIGHT,
    WINDOW_MIN_WIDTH, WINDOW_MIN_HEIGHT, load_settings, BUNDLE_DIR
)
from engine.scanner import Scanner, FileScanWorker
from engine.realtime_watcher import RealtimeWatcher
from engine.updater import FullUpdaterThread
from ui.tray_manager import TrayManager
from memory.memory_manager import load_memory, save_memory, update_scan_stats

from ui.sidebar import Sidebar
from ui.widgets.title_bar import CustomTitleBar
from ui.styles import get_theme, DARK_THEME, LIGHT_THEME
from ui.widgets.toast import Toast
from ui.pages.dashboard import DashboardPage
from ui.pages.scan_file import ScanFilePage
from ui.pages.scan_folder import ScanFolderPage
from ui.pages.system_scan import SystemScanPage
from ui.pages.sandbox_view import SandboxViewPage
from ui.pages.quarantine_view import QuarantineViewPage
from ui.pages.logs_view import LogsViewPage
from ui.pages.settings import SettingsPage


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(APP_TITLE)
        self.resize(WINDOW_DEFAULT_WIDTH, WINDOW_DEFAULT_HEIGHT)
        self.setMinimumSize(WINDOW_MIN_WIDTH, WINDOW_MIN_HEIGHT)
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint)
        self.setAttribute(Qt.WidgetAttribute.WA_TranslucentBackground)

        self._tm = get_theme()
        self._settings = load_settings()
        self._dark_mode = self._settings.get("dark_mode", True)
        self._auto_quarantine = self._settings.get("auto_quarantine", False)
        self._real_time_protection = self._settings.get("real_time_protection", True)
        self._auto_update = self._settings.get("auto_update", False)
        self._bg_workers = []

        # Scanner is created lazily — None until _deferred_init runs
        self._scanner = None
        self._watcher = None
        self._updater_thread = None

        self._setup_ui()
        self._apply_theme()

        # Defer heavy engine init so the UI renders before blocking on
        # MLModel loading, ClamAV subprocess calls, YARA compilation, etc.
        QTimer.singleShot(0, self._deferred_init)

    def _deferred_init(self) -> None:
        """Runs after the first paint — loads engines and starts services."""
        try:
            print("[deferred_init] Starting Scanner initialization...")
            self._scanner = Scanner()
            print("[deferred_init] Scanner initialized.")

            # Now that scanner exists, pass it to pages that need it
            self._scan_quick.set_scanner(self._scanner)
            self._scan_custom.set_scanner(self._scanner)
            self._scan_system.set_scanner(self._scanner)
            self._quarantine_view.set_quarantine(self._scanner.quarantine)
            print("[deferred_init] Page scanners injected.")

            self._setup_tray()
            print("[deferred_init] Tray setup completed.")
            self._setup_watcher()
            print("[deferred_init] Watcher setup completed.")
            self._setup_updater()
            print("[deferred_init] Updater setup completed.")
            self._connect_signals()
            print("[deferred_init] Signals connected.")
            self._refresh_dashboard()
            print("[deferred_init] Dashboard refreshed. Deferred initialization done.")
        except Exception as e:
            import traceback
            print("CRITICAL ERROR DURING DEFERRED INITIALIZATION:")
            traceback.print_exc()
            from PyQt6.QtWidgets import QApplication
            QApplication.quit()

    def _setup_ui(self) -> None:
        central = QWidget()
        central.setObjectName("main_window_bg")
        central.setStyleSheet("QWidget#main_window_bg { border-radius: 12px; }")
        self.setCentralWidget(central)

        root_layout = QVBoxLayout(central)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        self._title_bar = CustomTitleBar(self)
        root_layout.addWidget(self._title_bar)

        content_widget = QWidget()
        main_layout = QHBoxLayout(content_widget)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)
        
        root_layout.addWidget(content_widget, 1)

        self._sidebar = Sidebar()
        main_layout.addWidget(self._sidebar)

        self._stack = QStackedWidget()

        self._dashboard = DashboardPage()
        self._stack.addWidget(self._dashboard)  # Index 0

        # 1: Scan File (ScanFilePage) — scanner injected later via set_scanner()
        self._scan_quick = ScanFilePage(None)
        self._stack.addWidget(self._scan_quick)  # Index 1

        # 2: Scan Folder (ScanFolderPage)
        self._scan_custom = ScanFolderPage(None)
        self._stack.addWidget(self._scan_custom)  # Index 2

        # 3: System Scan (SystemScanPage)
        self._scan_system = SystemScanPage(None)
        self._stack.addWidget(self._scan_system)  # Index 3

        self._sandbox_view = SandboxViewPage()
        self._stack.addWidget(self._sandbox_view)  # Index 4

        self._quarantine_view = QuarantineViewPage(None)
        self._stack.addWidget(self._quarantine_view)  # Index 5

        self._logs_view = LogsViewPage()
        self._stack.addWidget(self._logs_view)  # Index 6

        self._settings_page = SettingsPage()
        self._stack.addWidget(self._settings_page)  # Index 7

        stack_container = QWidget()
        stack_layout = QVBoxLayout(stack_container)
        stack_layout.setContentsMargins(0, 0, 0, 0)
        stack_layout.setSpacing(0)
        stack_layout.addWidget(self._stack, 1)

        bottom_layout = QHBoxLayout()
        bottom_layout.setContentsMargins(0, 0, 0, 0)
        bottom_layout.addStretch()
        grip = QSizeGrip(stack_container)
        bottom_layout.addWidget(grip)
        stack_layout.addLayout(bottom_layout)

        main_layout.addWidget(stack_container, 1)

    def _connect_signals(self) -> None:
        self._sidebar.page_changed.connect(self._on_page_changed)
        self._dashboard.scan_file_requested.connect(lambda: self._navigate_to(1))
        self._dashboard.scan_folder_requested.connect(lambda: self._navigate_to(2))
        
        self._scan_quick.quarantine_requested.connect(self._handle_quarantine)
        self._scan_quick.scan_completed.connect(self._on_file_scan_done)
        
        self._scan_custom.quarantine_requested.connect(self._handle_quarantine)
        self._scan_custom.scan_batch_completed.connect(self._on_folder_scan_done)
        
        self._scan_system.quarantine_requested.connect(self._handle_quarantine)
        self._scan_system.scan_batch_completed.connect(self._on_system_scan_done)
        
        self._quarantine_view.items_changed.connect(self._refresh_dashboard)
        
        self._settings_page.theme_changed.connect(self._on_theme_changed)
        self._settings_page.mode_changed.connect(self._on_mode_changed)
        self._settings_page.realtime_changed.connect(self._apply_realtime_state)
        self._settings_page.auto_update_changed.connect(self._on_update_changed)

    def _on_page_changed(self, index: int) -> None:
        self._stack.setCurrentIndex(index)

    def _navigate_to(self, index: int) -> None:
        self._stack.setCurrentIndex(index)
        self._sidebar.set_page(index)

    def _apply_theme(self) -> None:
        self._tm.set_theme(self._dark_mode)
        qss = DARK_THEME if self._dark_mode else LIGHT_THEME
        self.setStyleSheet(qss)

    def _on_theme_changed(self, dark: bool) -> None:
        self._dark_mode = dark
        self._apply_theme()

    def _on_mode_changed(self, auto: bool) -> None:
        self._auto_quarantine = auto

    def _on_file_scan_done(self, result) -> None:
        malware = 1 if result.status == "MALWARE" else 0
        update_scan_stats(total_delta=1, malware_delta=malware)

        if result.status == "MALWARE":
            self._dashboard.set_threat_status(True)
            if self._auto_quarantine:
                self._do_quarantine(result)
        else:
            self._dashboard.set_threat_status(False)

        self._refresh_dashboard()
        self._show_toast(result)

    def _on_folder_scan_done(self, results: list) -> None:
        malware_count = sum(1 for r in results if r.status == "MALWARE")
        update_scan_stats(
            total_delta=len(results),
            malware_delta=malware_count,
        )

        if malware_count > 0:
            self._dashboard.set_threat_status(True)
            if self._auto_quarantine:
                for r in results:
                    if r.status == "MALWARE":
                        self._do_quarantine(r)
        else:
            self._dashboard.set_threat_status(False)

        self._refresh_dashboard()

    def _on_system_scan_done(self, results: list) -> None:
        self._on_folder_scan_done(results)

    def _handle_quarantine(self, result) -> None:
        if self._auto_quarantine:
            self._do_quarantine(result)
        else:
            reply = QMessageBox.question(
                self,
                "Quarantine File",
                f"Quarantine the file?\n\n"
                f"File: {result.file_name}\n"
                f"Status: {result.status}\n"
                f"Risk: {result.risk:.0%}\n"
                f"Source: {result.source}",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if reply == QMessageBox.StandardButton.Yes:
                self._do_quarantine(result)

    def _do_quarantine(self, result) -> None:
        q_id = self._scanner.quarantine.quarantine(
            result.file_path,
            reason=result.details,
            source=result.source,
            risk=result.risk,
        )
        if q_id:
            update_scan_stats(quarantine_delta=1)
            self._refresh_dashboard()
            toast = Toast("File quarantined successfully", "success", 3000, self)
            toast.show_toast(self)
        else:
            toast = Toast("Failed to quarantine file", "error", 3000, self)
            toast.show_toast(self)

    def _refresh_dashboard(self) -> None:
        if self._scanner is None:
            return
        engine_status = self._scanner.engine_status()
        self._dashboard.update_engine_status(engine_status)
        mem = load_memory()
        stats = mem.get("scan_stats", {})
        self._dashboard.update_stats(stats)

    def _show_toast(self, result) -> None:
        type_map = {
            "SAFE": "success",
            "WARNING": "warning",
            "MALWARE": "error",
            "SUSPICIOUS": "warning",
            "ERROR": "info",
        }
        msg_map = {
            "SAFE": f"{result.file_name} is clean",
            "WARNING": f"{result.file_name} - review recommended",
            "MALWARE": f"MALWARE: {result.file_name}",
            "SUSPICIOUS": f"Suspicious: {result.file_name}",
            "ERROR": f"Error scanning {result.file_name}",
        }
        toast = Toast(
            msg_map.get(result.status, "Scan complete"),
            type_map.get(result.status, "info"),
            3500,
            self,
        )
        toast.show_toast(self)

    def _setup_tray(self) -> None:
        icon_path = os.path.join(BUNDLE_DIR, "logo.png")
        if not os.path.exists(icon_path):
            icon = QIcon()
        else:
            icon = QIcon(icon_path)

        self._tray_manager = TrayManager(icon, self)
        self._tray_manager.show_ui_requested.connect(self.showNormal)
        self._tray_manager.show_ui_requested.connect(self.activateWindow)
        self._tray_manager.quick_scan_requested.connect(lambda: self._navigate_to(1))
        self._tray_manager.toggle_protection_requested.connect(self._toggle_real_time_protection)
        self._tray_manager.exit_requested.connect(self._force_exit)
        self._tray_manager.update_protection_action(self._real_time_protection)

    def _setup_watcher(self) -> None:
        self._watcher = RealtimeWatcher()
        self._watcher.file_detected.connect(self._on_realtime_file_detected)

        if self._real_time_protection:
            self._watcher.start()

    def _setup_updater(self) -> None:
        self._updater_thread = None
        if self._auto_update:
            self._run_full_update()

    def _run_full_update(self) -> None:
        if self._updater_thread is not None and self._updater_thread.isRunning():
            return

        self._updater_thread = FullUpdaterThread(self)
        self._updater_thread.clamav_done.connect(self._on_clamav_update_done)
        self._updater_thread.yara_done.connect(self._on_yara_update_done)
        self._updater_thread.all_done.connect(self._on_all_updates_done)
        self._updater_thread.start()

    def _on_clamav_update_done(self, success: bool, message: str) -> None:
        if success:
            print(f"[main_window] ClamAV update: {message}")
            self._store_update_timestamp("clamav_last_updated")
        else:
            print(f"[main_window] ClamAV update failed: {message}")

    def _on_yara_update_done(self, success: bool, message: str) -> None:
        if success:
            print(f"[main_window] YARA update: {message}")
            self._store_update_timestamp("yara_last_updated")
            reloaded = self._scanner.yara.reload_rules()
            if reloaded:
                print("[main_window] YARA rules reloaded in memory.")
        else:
            print(f"[main_window] YARA update failed: {message}")

    def _on_all_updates_done(self, success: bool, summary: str) -> None:
        if success:
            toast = Toast("Definitions updated successfully", "success", 4000, self)
        else:
            toast = Toast(f"Update partial: {summary}", "warning", 4000, self)
        toast.show_toast(self)
        self._refresh_dashboard()

    def _store_update_timestamp(self, key: str) -> None:
        import time
        mem = load_memory()
        mem[key] = time.strftime("%Y-%m-%d %H:%M:%S")
        save_memory(mem)

    def _toggle_real_time_protection(self):
        new_state = not self._real_time_protection
        self._settings_page._realtime_row.toggle.setChecked(new_state)

    def _apply_realtime_state(self, enabled: bool):
        self._real_time_protection = enabled
        self._tray_manager.update_protection_action(enabled)
        if enabled:
            self._watcher.start()
        else:
            self._watcher.stop()

    def _on_update_changed(self, enabled: bool):
        self._auto_update = enabled

    def _on_realtime_file_detected(self, file_path: str):
        thread = QThread()
        worker = FileScanWorker(self._scanner, file_path)
        worker.moveToThread(thread)

        thread.started.connect(worker.run)
        worker.finished.connect(self._on_realtime_scan_done)
        worker.finished.connect(thread.quit)
        worker.finished.connect(worker.deleteLater)
        thread.finished.connect(thread.deleteLater)

        self._bg_workers.append(thread)
        thread.finished.connect(lambda: self._remove_bg_worker(thread))
        thread.start()

    def _remove_bg_worker(self, thread):
        if thread in self._bg_workers:
            self._bg_workers.remove(thread)

    def _on_realtime_scan_done(self, result):
        self._on_file_scan_done(result)
        if result.status == "MALWARE":
            self._tray_manager.show_notification(
                "Threat Detected!",
                f"Livware blocked a threat: {result.file_name}",
                is_threat=True
            )
        elif result.status == "WARNING" or result.status == "SUSPICIOUS":
            self._tray_manager.show_notification(
                "Suspicious File",
                f"Livware flagged a file for review: {result.file_name}",
                is_threat=True
            )

    def closeEvent(self, event: QCloseEvent) -> None:
        event.ignore()
        self.hide()
        if hasattr(self, '_tray_manager') and self._tray_manager:
            self._tray_manager.show_notification(
                "Livware is running in the background",
                "The antivirus continues to protect your system."
            )

    def _force_exit(self) -> None:
        _WAIT_MS = 2000  # Max wait per thread to prevent hanging

        # Stop real-time watcher
        if self._watcher:
            self._watcher.stop()

        # Stop updater thread if running
        if self._updater_thread and self._updater_thread.isRunning():
            self._updater_thread.quit()
            if not self._updater_thread.wait(_WAIT_MS):
                self._updater_thread.terminate()
                self._updater_thread.wait(500)

        # Stop active file scan page thread
        if hasattr(self, '_scan_quick') and self._scan_quick._thread and self._scan_quick._thread.isRunning():
            self._scan_quick._thread.quit()
            if not self._scan_quick._thread.wait(_WAIT_MS):
                self._scan_quick._thread.terminate()
                self._scan_quick._thread.wait(500)

        # Stop active folder scan page thread
        if hasattr(self, '_scan_custom') and self._scan_custom._thread and self._scan_custom._thread.isRunning():
            if self._scan_custom._worker:
                self._scan_custom._worker.cancel()
            self._scan_custom._thread.quit()
            if not self._scan_custom._thread.wait(_WAIT_MS):
                self._scan_custom._thread.terminate()
                self._scan_custom._thread.wait(500)

        # Stop active system scan page thread
        if hasattr(self, '_scan_system') and self._scan_system._thread and self._scan_system._thread.isRunning():
            if self._scan_system._worker:
                self._scan_system._worker.cancel()
            self._scan_system._thread.quit()
            if not self._scan_system._thread.wait(_WAIT_MS):
                self._scan_system._thread.terminate()
                self._scan_system._thread.wait(500)

        # Stop active sandbox scan thread
        if hasattr(self, '_sandbox_view') and self._sandbox_view._thread and self._sandbox_view._thread.isRunning():
            self._sandbox_view._thread.quit()
            if not self._sandbox_view._thread.wait(_WAIT_MS):
                self._sandbox_view._thread.terminate()
                self._sandbox_view._thread.wait(500)

        # Stop other background scan threads
        for worker in list(self._bg_workers):
            if worker.isRunning():
                worker.quit()
                if not worker.wait(_WAIT_MS):
                    worker.terminate()
                    worker.wait(500)

        from PyQt6.QtWidgets import QApplication
        QApplication.quit()
