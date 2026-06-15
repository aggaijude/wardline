from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont, QColor
from PyQt6.QtWidgets import (
    QFrame, QHBoxLayout, QLabel, QPushButton,
    QSizePolicy, QSpacerItem, QVBoxLayout, QWidget,
    QGraphicsDropShadowEffect
)

from config import APP_NAME, APP_VERSION, SIDEBAR_WIDTH


class SidebarButton(QPushButton):
    def __init__(self, icon: str, text: str, parent=None) -> None:
        super().__init__(f"{icon}   {text}", parent)
        self.setObjectName("sidebar_btn")
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFixedHeight(46)
        self.setFont(QFont("Inter", 12, QFont.Weight.DemiBold))
        self.setToolTip(text)

    def set_active(self, active: bool) -> None:
        self.setProperty("active", "true" if active else "false")
        self.style().unpolish(self)
        self.style().polish(self)


class Sidebar(QWidget):
    page_changed = pyqtSignal(int)

    # PAGE_ITEMS mapped exactly as in the reference image sidebar
    PAGE_ITEMS = [
        ("🏠", "Dashboard"),
        ("📄", "Scan File"),
        ("📂", "Scan Folder"),
        ("🖥️", "System Scan"),
        ("🧪", "Sandbox"),
        ("🔒", "Quarantine"),
        ("📋", "Logs"),
    ]

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("sidebar")
        self.setFixedWidth(SIDEBAR_WIDTH + 44)
        self._buttons: list[SidebarButton] = []
        self._current_index = 0
        self._setup_ui()

    def _setup_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 24, 16, 20)
        layout.setSpacing(6)

        # Reference Brand Logo Layout
        brand_layout = QVBoxLayout()
        brand_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)
        brand_layout.setSpacing(8)

        # Circular shield badge with blue-cyan gradient
        logo_badge = QLabel("🛡️")
        logo_badge.setFont(QFont("Inter", 26))
        logo_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        logo_badge.setFixedSize(56, 56)
        logo_badge.setStyleSheet("""
            QLabel {
                background-color: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #4F8CFF, stop:1 #00D4FF);
                border-radius: 28px;
            }
        """)
        
        brand_layout.addWidget(logo_badge, 0, Qt.AlignmentFlag.AlignCenter)

        name_label = QLabel("Livware")
        name_label.setObjectName("brand_name")
        name_label.setFont(QFont("Inter", 18, QFont.Weight.Bold))
        name_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        brand_layout.addWidget(name_label)

        subtitle = QLabel(f"v{APP_VERSION}")
        subtitle.setObjectName("brand_subtitle")
        subtitle.setFont(QFont("Inter", 11))
        subtitle.setAlignment(Qt.AlignmentFlag.AlignCenter)
        brand_layout.addWidget(subtitle)

        layout.addLayout(brand_layout)
        layout.addSpacing(16)

        sep = QFrame()
        sep.setFrameShape(QFrame.Shape.HLine)
        sep.setFixedHeight(1)
        sep.setStyleSheet("background-color: rgba(255, 255, 255, 0.08);")
        layout.addWidget(sep)
        layout.addSpacing(12)

        # Menu buttons (indices sync chronologically 1-to-1 with widgets stack)
        for i, (index_label, text) in enumerate(self.PAGE_ITEMS):
            btn = SidebarButton(index_label, text)
            btn.clicked.connect(lambda checked, idx=i: self._on_click(idx))
            self._buttons.append(btn)
            layout.addWidget(btn)

        # Settings pinned at bottom
        layout.addSpacerItem(
            QSpacerItem(0, 0, QSizePolicy.Policy.Minimum, QSizePolicy.Policy.Expanding)
        )

        sep2 = QFrame()
        sep2.setFrameShape(QFrame.Shape.HLine)
        sep2.setFixedHeight(1)
        sep2.setStyleSheet("background-color: rgba(255, 255, 255, 0.08);")
        layout.addWidget(sep2)
        layout.addSpacing(8)

        self._settings_btn = SidebarButton("⚙️", "Settings")
        self._settings_btn.clicked.connect(lambda: self._on_click(7))
        self._buttons.append(self._settings_btn)
        layout.addWidget(self._settings_btn)

        self._update_active(0)

    def _on_click(self, index: int) -> None:
        if index != self._current_index:
            self._current_index = index
            self._update_active(index)
            self.page_changed.emit(index)

    def _update_active(self, active_index: int) -> None:
        for i, btn in enumerate(self._buttons):
            btn.set_active(i == active_index)

    def set_page(self, index: int) -> None:
        self._current_index = index
        self._update_active(index)
