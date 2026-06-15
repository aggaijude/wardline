from PyQt6.QtCore import Qt, pyqtSignal, QTimer, QPropertyAnimation
from PyQt6.QtGui import QFont, QColor
from PyQt6.QtWidgets import (
    QFrame, QHBoxLayout, QVBoxLayout, QLabel, QPushButton,
    QScrollArea, QWidget, QGraphicsDropShadowEffect
)

from ui.styles import get_theme

class EngineModule(QFrame):
    def __init__(self, name: str, icon: str, available: bool, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("engine_row")
        self.setFixedHeight(64)
        tm = get_theme()
        
        # Frosted glass styling from spec colors
        border_color = tm.c("border")
        self.setStyleSheet(f"background-color: {tm.c('bg_tertiary')}; border: 1px solid {border_color}; border-radius: 16px;")

        layout = QHBoxLayout(self)
        layout.setContentsMargins(20, 0, 20, 0)
        layout.setSpacing(14)

        # Shield badge on left with colored background glow
        shield_badge = QLabel("🛡️")
        shield_badge.setFont(QFont("Inter", 15))
        shield_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        shield_badge.setFixedSize(36, 36)
        
        badge_color = tm.c("safe") if available else tm.c("danger")
        bg_alpha = "rgba(34, 227, 138, 0.15)" if available else "rgba(255, 90, 90, 0.15)"
        shield_badge.setStyleSheet(f"background-color: {bg_alpha}; border-radius: 18px; color: {badge_color};")
        layout.addWidget(shield_badge)
        
        # Engine Name
        name_lbl = QLabel(name)
        name_lbl.setFont(QFont("Inter", 13, QFont.Weight.Bold))
        name_lbl.setStyleSheet(f"background: transparent; color: {tm.c('text_primary')};")
        layout.addWidget(name_lbl)
        
        # Status Label (e.g. Active in green next to title)
        status_text = "Active" if available else "Offline"
        status_lbl = QLabel(status_text)
        status_lbl.setFont(QFont("Inter", 11, QFont.Weight.Bold))
        status_lbl.setStyleSheet(f"color: {tm.c('safe')};" if available else f"color: {tm.c('danger')};")
        layout.addWidget(status_lbl)

        layout.addStretch()

        # Far right indicator dot
        dot = QLabel()
        dot.setFixedSize(8, 8)
        dot_color = tm.c("safe") if available else tm.c("danger")
        dot.setStyleSheet(f"background-color: {dot_color}; border-radius: 4px;")
        layout.addWidget(dot)


class StatCard(QFrame):
    def __init__(self, icon: str, value: str, label: str, circle_color: str, text_color: str, parent=None):
        super().__init__(parent)
        self.setObjectName("metric_card")
        tm = get_theme()
        border_color = tm.c("border")
        self.setStyleSheet(f"background-color: {tm.c('bg_tertiary')}; border: 1px solid {border_color}; border-radius: 20px;")

        layout = QVBoxLayout(self)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.setContentsMargins(14, 20, 14, 20)
        layout.setSpacing(10)

        # Centered Icon inside a circular background badge
        icon_container = QHBoxLayout()
        icon_container.setAlignment(Qt.AlignmentFlag.AlignCenter)
        
        icon_lbl = QLabel(icon)
        icon_lbl.setFont(QFont("Inter", 16))
        icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon_lbl.setFixedSize(42, 42)
        icon_lbl.setStyleSheet(f"background-color: {circle_color}; border-radius: 21px; color: {text_color}; border: none;")
        icon_container.addWidget(icon_lbl)
        layout.addLayout(icon_container)

        # Centered Value (Large)
        self._val_label = QLabel(value)
        self._val_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self._val_label.setFont(QFont("Inter", 20, QFont.Weight.Bold))
        self._val_label.setStyleSheet(f"color: {text_color}; background: transparent; border: none;")
        layout.addWidget(self._val_label)

        # Centered Label
        txt_label = QLabel(label)
        txt_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        txt_label.setFont(QFont("Inter", 11, QFont.Weight.DemiBold))
        txt_label.setStyleSheet(f"color: {tm.c('text_secondary')}; background: transparent; border: none;")
        layout.addWidget(txt_label)

    def set_value(self, value: str) -> None:
        self._val_label.setText(value)

    def enterEvent(self, event):
        super().enterEvent(event)

    def leaveEvent(self, event):
        super().leaveEvent(event)


class QuickActionButton(QPushButton):
    def __init__(self, icon: str, title: str, parent=None):
        super().__init__(parent)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumHeight(60)

        # Layout inside the button for exact alignment matching reference
        btn_layout = QHBoxLayout(self)
        btn_layout.setContentsMargins(20, 0, 20, 0)
        btn_layout.setSpacing(12)

        # Document/Folder Icon
        icon_lbl = QLabel(icon)
        icon_lbl.setFont(QFont("Inter", 20))
        icon_lbl.setStyleSheet("background: transparent;")
        btn_layout.addWidget(icon_lbl)

        # Text Label
        title_lbl = QLabel(title)
        title_lbl.setFont(QFont("Inter", 13, QFont.Weight.Bold))
        title_lbl.setStyleSheet("background: transparent; color: white;")
        btn_layout.addWidget(title_lbl)

        btn_layout.addStretch()

        # Chevron > on far right
        chevron_lbl = QLabel(" > ")
        chevron_lbl.setFont(QFont("Inter", 14, QFont.Weight.Bold))
        chevron_lbl.setStyleSheet("background: transparent; color: rgba(255, 255, 255, 0.6);")
        btn_layout.addWidget(chevron_lbl)

        # Blue gradient glass styling
        self.setStyleSheet("""
            QPushButton {
                background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 rgba(79, 140, 255, 0.15), stop:1 rgba(0, 212, 255, 0.1));
                border: 1px solid rgba(79, 140, 255, 0.25);
                border-radius: 16px;
            }
            QPushButton:hover {
                background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 rgba(79, 140, 255, 0.35), stop:1 rgba(0, 212, 255, 0.25));
                border-color: #00D4FF;
            }
        """)

    def enterEvent(self, event):
        super().enterEvent(event)

    def leaveEvent(self, event):
        super().leaveEvent(event)


class DashboardPage(QWidget):
    scan_file_requested = pyqtSignal()
    scan_folder_requested = pyqtSignal()
    full_scan_requested = pyqtSignal()
    sandbox_requested = pyqtSignal()

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._tm = get_theme()
        self._setup_ui()

    def _setup_ui(self) -> None:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(30, 26, 30, 40)
        layout.setSpacing(24)

        # Title: "Dashboard"
        dashboard_title = QLabel("Dashboard")
        dashboard_title.setProperty("class", "heading")
        dashboard_title.setFont(QFont("Inter", 24, QFont.Weight.Bold))
        layout.addWidget(dashboard_title)

        # ── HERO SECURITY CARD ──
        self._status_card = QFrame()
        self._status_card.setObjectName("status_card_safe")
        self._status_card.setMinimumHeight(128)
        
        # Frosted glass background + linear glow gradient on the right side mimicking reference wave
        self._status_card.setStyleSheet(f"""
            QFrame#status_card_safe {{
                background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {self._tm.c('bg_tertiary')}, stop:0.75 {self._tm.c('bg_tertiary')}, stop:1 rgba(34, 227, 138, 0.08));
                border: 1px solid {self._tm.c('border')};
                border-radius: 20px;
            }}
            QFrame#status_card_danger {{
                background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 {self._tm.c('bg_tertiary')}, stop:0.75 {self._tm.c('bg_tertiary')}, stop:1 rgba(255, 90, 90, 0.08));
                border: 1px solid {self._tm.c('border')};
                border-radius: 20px;
            }}
        """)
        
        status_layout = QHBoxLayout(self._status_card)
        status_layout.setContentsMargins(24, 24, 24, 24)
        status_layout.setSpacing(20)

        self.shield_icon = QLabel("🛡️")
        self.shield_icon.setFont(QFont("Inter", 48))
        self.shield_icon.setStyleSheet("background: transparent;")
        status_layout.addWidget(self.shield_icon)

        status_copy = QVBoxLayout()
        status_copy.setSpacing(6)
        status_copy.setAlignment(Qt.AlignmentFlag.AlignVCenter)

        self._status_title = QLabel("System Protected")
        self._status_title.setFont(QFont("Inter", 20, QFont.Weight.Bold))
        self._status_title.setStyleSheet(f"color: {self._tm.c('safe')}; background: transparent;")
        status_copy.addWidget(self._status_title)

        self._status_sub = QLabel("All engines are running. No threats detected.")
        self._status_sub.setProperty("class", "caption")
        self._status_sub.setStyleSheet("background: transparent;")
        status_copy.addWidget(self._status_sub)

        status_layout.addLayout(status_copy, 1)

        layout.addWidget(self._status_card)

        # ── STATISTICS CARDS (Horizontal Layout - 4 columns in 1 row) ──
        stats_layout = QHBoxLayout()
        stats_layout.setSpacing(16)

        # Set circle backgrounds and colors matching reference screenshot
        self._stat_total = StatCard("🔍", "0", "Total Scans", "rgba(79, 140, 255, 0.15)", self._tm.c("accent"))
        self._stat_malware = StatCard("🛡️", "0", "Threats Found", "rgba(79, 140, 255, 0.15)", self._tm.c("accent"))
        self._stat_quarantined = StatCard("🔒", "0", "Quarantined", "rgba(255, 176, 32, 0.15)", self._tm.c("warning"))
        self._stat_last_scan = StatCard("📅", "N/A", "Last Scan", "rgba(34, 227, 138, 0.15)", self._tm.c("safe"))

        stats_layout.addWidget(self._stat_total)
        stats_layout.addWidget(self._stat_malware)
        stats_layout.addWidget(self._stat_quarantined)
        stats_layout.addWidget(self._stat_last_scan)
        layout.addLayout(stats_layout)

        # ── QUICK ACTIONS (Horizontal Layout side-by-side) ──
        qa_label = QLabel("Quick Actions")
        qa_label.setProperty("class", "subheading")
        qa_label.setFont(QFont("Inter", 14, QFont.Weight.Bold))
        layout.addWidget(qa_label)

        qa_layout = QHBoxLayout()
        qa_layout.setSpacing(16)

        btn_scan_file = QuickActionButton("📄", "Scan File")
        btn_scan_file.clicked.connect(self.scan_file_requested.emit)
        qa_layout.addWidget(btn_scan_file)

        btn_scan_folder = QuickActionButton("📂", "Scan Folder")
        btn_scan_folder.clicked.connect(self.scan_folder_requested.emit)
        qa_layout.addWidget(btn_scan_folder)

        layout.addLayout(qa_layout)

        # ── DETECTION ENGINES (Stacked Rows) ──
        eng_label = QLabel("Detection Engines")
        eng_label.setProperty("class", "subheading")
        eng_label.setFont(QFont("Inter", 14, QFont.Weight.Bold))
        layout.addWidget(eng_label)

        self._engines_layout = QVBoxLayout()
        self._engines_layout.setSpacing(10)
        layout.addLayout(self._engines_layout)

        layout.addStretch()
        scroll.setWidget(content)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

    def update_engine_status(self, status: dict) -> None:
        # Clear existing items
        while self._engines_layout.count():
            child = self._engines_layout.takeAt(0)
            if child.widget():
                child.widget().deleteLater()

        # Engine list named exactly as in the reference screenshot
        engine_rows = [
            ("Machine Learning Engine", "🧬", status.get("ml", False)),
            ("ClamAV Signature Scanner", "📝", status.get("clamav", False)),
            ("YARA Rule Engine", "🧠", status.get("yara", False)),
        ]

        for name, icon, available in engine_rows:
            mod = EngineModule(name, icon, available)
            self._engines_layout.addWidget(mod)

    def update_stats(self, stats: dict) -> None:
        self._stat_total.set_value(str(stats.get("total_scans", 0)))
        self._stat_malware.set_value(str(stats.get("malware_found", 0)))
        self._stat_quarantined.set_value(str(stats.get("files_quarantined", 0)))
        self._stat_last_scan.set_value(str(stats.get("last_scan_date", "N/A")))

    def set_threat_status(self, threats: bool) -> None:
        if threats:
            self._status_card.setObjectName("status_card_danger")
            self._status_title.setText("Threats Found")
            self._status_title.setStyleSheet(f"color: {self._tm.c('danger')}; background: transparent;")
            self._status_sub.setText("System threats isolated. Review the quarantine vault immediately.")
            self._hero_shadow.setColor(QColor(255, 90, 90, 130)) # Danger Red glow
        else:
            self._status_card.setObjectName("status_card_safe")
            self._status_title.setText("System Protected")
            self._status_title.setStyleSheet(f"color: {self._tm.c('safe')}; background: transparent;")
            self._status_sub.setText("All engines are running. No threats detected.")
            self._hero_shadow.setColor(QColor(34, 227, 138, 100)) # Success Green glow

        self._status_card.style().unpolish(self._status_card)
        self._status_card.style().polish(self._status_card)
