from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame, QScrollArea, QGridLayout, QSizePolicy
)

from config import APP_NAME, APP_VERSION, load_settings, save_settings
from ui.styles import get_theme
from ui.widgets.toggle_switch import ToggleSwitch
from ui.widgets.glass_cards import GlassCard

class SettingCardRow(GlassCard):
    def __init__(self, title: str, description: str, checked: bool = False, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("card")
        self.setStyleSheet("background-color: rgba(20, 30, 60, 0.45); border-radius: 12px; border: 1px solid rgba(79, 140, 255, 0.12);")
        tm = get_theme()

        layout = QHBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        layout.setSpacing(16)

        text_layout = QVBoxLayout()
        text_layout.setSpacing(2)

        title_label = QLabel(title)
        title_label.setFont(QFont("Inter", 12, QFont.Weight.Bold))
        title_label.setStyleSheet("background: transparent; color: white;")
        text_layout.addWidget(title_label)

        desc_label = QLabel(description)
        desc_label.setFont(QFont("Inter", 11))
        desc_label.setStyleSheet(f"color: {tm.c('text_secondary')}; background: transparent;")
        desc_label.setWordWrap(True)
        text_layout.addWidget(desc_label)

        layout.addLayout(text_layout, 1)

        self.toggle = ToggleSwitch(checked)
        layout.addWidget(self.toggle)


class SettingsPage(QWidget):
    theme_changed = pyqtSignal(bool)
    mode_changed = pyqtSignal(bool)
    realtime_changed = pyqtSignal(bool)
    auto_update_changed = pyqtSignal(bool)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._tm = get_theme()
        self._settings = load_settings()
        self._setup_ui()

    def _setup_ui(self) -> None:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(30, 26, 30, 40)
        layout.setSpacing(28)

        # Header
        title = QLabel("System Configuration")
        title.setProperty("class", "heading")
        layout.addWidget(title)

        subtitle = QLabel("Manage system shields, database options, UI optimization layers, and hardware profiles.")
        subtitle.setProperty("class", "caption")
        layout.addWidget(subtitle)

        # Settings Grid Layout (organized into categorized panels)
        grid = QGridLayout()
        grid.setSpacing(20)

        # 1. Protection Group Card
        prot_panel = GlassCard()
        prot_panel.setObjectName("hero_panel")
        prot_panel.setStyleSheet("background-color: rgba(13, 23, 48, 0.4); border-radius: 16px; border: 1px solid rgba(79, 140, 255, 0.2);")
        prot_layout = QVBoxLayout(prot_panel)
        prot_layout.setContentsMargins(20, 16, 20, 16)
        prot_layout.setSpacing(12)

        prot_title = QLabel("🛡️ SHIELDS & PROTECTION")
        prot_title.setFont(QFont("Inter", 11, QFont.Weight.Bold))
        prot_title.setStyleSheet("color: #00D4FF; letter-spacing: 1px;")
        prot_layout.addWidget(prot_title)

        self._realtime_row = SettingCardRow(
            "Real-Time File System Shield",
            "Passively analyze newly initialized or modified resources in the background.",
            checked=self._settings.get("real_time_protection", True)
        )
        self._realtime_row.toggle.toggled.connect(self._on_realtime_toggle)
        prot_layout.addWidget(self._realtime_row)

        self._auto_row = SettingCardRow(
            "Automated Threat Isolation",
            "Immediately encapsulate and quarantine malicious artifacts without manual prompt.",
            checked=self._settings.get("auto_quarantine", False)
        )
        self._auto_row.toggle.toggled.connect(self._on_mode_toggle)
        prot_layout.addWidget(self._auto_row)

        grid.addWidget(prot_panel, 0, 0)

        # 2. Performance & Hardware Group
        perf_panel = GlassCard()
        perf_panel.setObjectName("hero_panel")
        perf_panel.setStyleSheet("background-color: rgba(13, 23, 48, 0.4); border-radius: 16px; border: 1px solid rgba(79, 140, 255, 0.2);")
        perf_layout = QVBoxLayout(perf_panel)
        perf_layout.setContentsMargins(20, 16, 20, 16)
        perf_layout.setSpacing(12)

        perf_title = QLabel("⚙️ SYSTEM OPTIMIZATION")
        perf_title.setFont(QFont("Inter", 11, QFont.Weight.Bold))
        perf_title.setStyleSheet("color: #00D4FF; letter-spacing: 1px;")
        perf_layout.addWidget(perf_title)

        self._low_hardware_row = SettingCardRow(
            "Eco Layout Overhead",
            "Reduce layout visual complexity and suppress background thread rendering.",
            checked=self._settings.get("low_hardware", False)
        )
        perf_layout.addWidget(self._low_hardware_row)

        self._cloud_scan_row = SettingCardRow(
            "Cloud Sandbox Query",
            "Submit heuristic metadata signatures to offsite servers for higher fidelity lookup.",
            checked=self._settings.get("cloud_sandbox", True)
        )
        perf_layout.addWidget(self._cloud_scan_row)

        grid.addWidget(perf_panel, 0, 1)

        # 3. Database Updates Group
        update_panel = GlassCard()
        update_panel.setObjectName("hero_panel")
        update_panel.setStyleSheet("background-color: rgba(13, 23, 48, 0.4); border-radius: 16px; border: 1px solid rgba(79, 140, 255, 0.2);")
        update_layout = QVBoxLayout(update_panel)
        update_layout.setContentsMargins(20, 16, 20, 16)
        update_layout.setSpacing(12)

        update_title = QLabel("🔄 VAULT DATABASE UPDATES")
        update_title.setFont(QFont("Inter", 11, QFont.Weight.Bold))
        update_title.setStyleSheet("color: #00D4FF; letter-spacing: 1px;")
        update_layout.addWidget(update_title)

        self._update_row = SettingCardRow(
            "Automatic Definition Sync",
            "Query and update local threat database signatures upon application boot sequence.",
            checked=self._settings.get("auto_update", False)
        )
        self._update_row.toggle.toggled.connect(self._on_update_toggle)
        update_layout.addWidget(self._update_row)

        grid.addWidget(update_panel, 1, 0)

        # 4. Appearance Preferences
        app_panel = GlassCard()
        app_panel.setObjectName("hero_panel")
        app_panel.setStyleSheet("background-color: rgba(13, 23, 48, 0.4); border-radius: 16px; border: 1px solid rgba(79, 140, 255, 0.2);")
        app_layout = QVBoxLayout(app_panel)
        app_layout.setContentsMargins(20, 16, 20, 16)
        app_layout.setSpacing(12)

        app_title = QLabel("🎨 VISUAL STYLING")
        app_title.setFont(QFont("Inter", 11, QFont.Weight.Bold))
        app_title.setStyleSheet("color: #00D4FF; letter-spacing: 1px;")
        app_layout.addWidget(app_title)

        self._theme_row = SettingCardRow(
            "Cyber Darkness Theme",
            "Toggle deep neon visuals or standard light palette formatting.",
            checked=self._settings.get("dark_mode", True)
        )
        self._theme_row.toggle.toggled.connect(self._on_theme_toggle)
        app_layout.addWidget(self._theme_row)

        grid.addWidget(app_panel, 1, 1)

        layout.addLayout(grid)

        # 5. Futuristic About Section Card
        about_card = GlassCard()
        about_card.setObjectName("card")
        about_card.setStyleSheet("background-color: rgba(20, 30, 60, 0.65); border-radius: 20px; border: 1px solid rgba(79, 140, 255, 0.25);")
        about_layout = QVBoxLayout(about_card)
        about_layout.setContentsMargins(24, 20, 24, 20)
        about_layout.setSpacing(10)

        logo_title_row = QHBoxLayout()
        logo_title_row.setSpacing(12)
        
        logo_indicator = QLabel("💻")
        logo_indicator.setFont(QFont("Inter", 24))
        logo_indicator.setStyleSheet("background: transparent;")
        logo_title_row.addWidget(logo_indicator)

        about_name = QLabel(APP_NAME)
        about_name.setFont(QFont("Inter", 18, QFont.Weight.Bold))
        about_name.setStyleSheet("background: transparent; color: white;")
        logo_title_row.addWidget(about_name)
        logo_title_row.addStretch()

        about_ver = QLabel(f"VAULT PROTOCOL V{APP_VERSION}")
        about_ver.setFont(QFont("Inter", 10, QFont.Weight.Bold))
        about_ver.setStyleSheet("background: transparent; color: #00D4FF; border: 1px solid #00D4FF; border-radius: 6px; padding: 2px 10px;")
        logo_title_row.addWidget(about_ver)
        about_layout.addLayout(logo_title_row)

        about_desc = QLabel(
            "Livware is a premium AI-hybrid threat mitigation platform. The application orchestrates "
            "LightGBM behavioral machine learning nodes, YARA diagnostic rules, and ClamAV binary signature engines "
            "to offer top-tier real-time network and file security."
        )
        about_desc.setWordWrap(True)
        about_desc.setFont(QFont("Inter", 11))
        about_desc.setStyleSheet(f"color: {self._tm.c('text_secondary')}; background: transparent; line-height: 16px;")
        about_layout.addWidget(about_desc)

        tech_row = QLabel("ARCHITECTURAL STACK: Python / PyQt6 / LightGBM Heuristics / YARA Engine / ClamAV Daemon / Windows API hooks")
        tech_row.setFont(QFont("Cascadia Code", 10))
        tech_row.setStyleSheet(f"color: {self._tm.c('text_muted')}; background: transparent;")
        about_layout.addWidget(tech_row)

        layout.addWidget(about_card)

        layout.addStretch()
        scroll.setWidget(content)

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

    def _on_theme_toggle(self, checked: bool) -> None:
        self._settings["dark_mode"] = checked
        save_settings(self._settings)
        self.theme_changed.emit(checked)

    def _on_mode_toggle(self, checked: bool) -> None:
        self._settings["auto_quarantine"] = checked
        save_settings(self._settings)
        self.mode_changed.emit(checked)

    def _on_realtime_toggle(self, checked: bool) -> None:
        self._settings["real_time_protection"] = checked
        save_settings(self._settings)
        self.realtime_changed.emit(checked)

    def _on_update_toggle(self, checked: bool) -> None:
        self._settings["auto_update"] = checked
        save_settings(self._settings)
        self.auto_update_changed.emit(checked)

    def is_dark_mode(self) -> bool:
        return self._settings.get("dark_mode", True)

    def is_auto_quarantine(self) -> bool:
        return self._settings.get("auto_quarantine", False)

    def is_realtime_enabled(self) -> bool:
        return self._settings.get("real_time_protection", True)

    def is_auto_update_enabled(self) -> bool:
        return self._settings.get("auto_update", False)
