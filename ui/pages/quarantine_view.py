from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QFrame, QScrollArea, QSizePolicy,
)

from engine.quarantine import QuarantineManager
from ui.styles import get_theme
from ui.widgets.glass_cards import GlassCard


class QuarantineItemCard(GlassCard):
    restore_clicked = pyqtSignal(str)
    delete_clicked = pyqtSignal(str)

    def __init__(self, item: dict, parent=None) -> None:
        super().__init__(parent)
        self._q_id = item["id"]
        self.setObjectName("result_card")
        self.setStyleSheet("background-color: rgba(20, 30, 60, 0.55); border-radius: 14px; border: 1px solid rgba(79, 140, 255, 0.15);")
        self._tm = get_theme()
        self._setup_ui(item)

    def _setup_ui(self, item: dict) -> None:
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        # Indicator bar
        bar = QFrame()
        bar.setFixedWidth(4)
        bar.setStyleSheet(f"background-color: {self._tm.c('danger')}; border-top-left-radius: 14px; border-bottom-left-radius: 14px;")
        layout.addWidget(bar)

        info_layout = QVBoxLayout()
        info_layout.setContentsMargins(16, 12, 16, 12)
        info_layout.setSpacing(6)

        row1 = QHBoxLayout()
        name_label = QLabel(item.get('original_name', 'Unknown'))
        name_label.setFont(QFont("Inter", 13, QFont.Weight.Bold))
        name_label.setStyleSheet("background: transparent; color: white;")
        row1.addWidget(name_label)
        row1.addStretch()

        badge = QLabel(f"  {item.get('source', 'N/A')}  ")
        badge.setStyleSheet(
            f"background-color: rgba(255, 77, 77, 0.25); color: {self._tm.c('danger')}; border: 1px solid {self._tm.c('danger')}; border-radius: 6px; "
            f"padding: 2px 10px; font-size: 10px; font-weight: 800;"
        )
        row1.addWidget(badge)
        info_layout.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(20)

        reason_label = QLabel(f"Threat: {item.get('reason', 'N/A')}")
        reason_label.setStyleSheet(f"color: {self._tm.c('warning')}; font-size: 11px; font-weight: bold; background: transparent;")
        row2.addWidget(reason_label)

        date_label = QLabel(f"Isolated: {item.get('timestamp', 'N/A')}")
        date_label.setStyleSheet(f"color: {self._tm.c('text_secondary')}; font-size: 11px; background: transparent;")
        row2.addWidget(date_label)

        path_label = QLabel(f"Path: {item.get('original_path', 'N/A')}")
        path_label.setStyleSheet(f"color: {self._tm.c('text_muted')}; font-size: 11px; background: transparent;")
        path_label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        path_label.setWordWrap(True)
        row2.addWidget(path_label)

        row2.addStretch()
        info_layout.addLayout(row2)

        layout.addLayout(info_layout, 1)

        # Action Buttons Layout
        actions = QHBoxLayout()
        actions.setContentsMargins(8, 8, 16, 8)
        actions.setSpacing(10)

        restore_btn = QPushButton("RESTORE")
        restore_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        restore_btn.setFixedHeight(34)
        restore_btn.setFont(QFont("Inter", 10, QFont.Weight.Bold))
        restore_btn.setStyleSheet(
            f"background-color: transparent; color: {self._tm.c('accent')}; border: 1px solid {self._tm.c('accent')}; "
            f"border-radius: 8px; padding: 4px 14px; font-weight: bold;"
        )
        restore_btn.clicked.connect(lambda: self.restore_clicked.emit(self._q_id))
        actions.addWidget(restore_btn)

        delete_btn = QPushButton("DELETE")
        delete_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        delete_btn.setFixedHeight(34)
        delete_btn.setFont(QFont("Inter", 10, QFont.Weight.Bold))
        delete_btn.setStyleSheet(
            f"background-color: {self._tm.c('danger')}; color: #050B18; border: 1px solid {self._tm.c('danger')}; "
            f"border-radius: 8px; padding: 4px 14px; font-weight: bold;"
        )
        delete_btn.clicked.connect(lambda: self.delete_clicked.emit(self._q_id))
        actions.addWidget(delete_btn)

        layout.addLayout(actions)
        self.setMinimumHeight(76)


class QuarantineViewPage(QWidget):
    items_changed = pyqtSignal()

    def __init__(self, quarantine: QuarantineManager, parent=None) -> None:
        super().__init__(parent)
        self._tm = get_theme()
        self._quarantine = quarantine
        self._setup_ui()

    def set_quarantine(self, quarantine: QuarantineManager) -> None:
        """Inject quarantine manager after deferred initialization."""
        self._quarantine = quarantine
        self.refresh()

    def _setup_ui(self) -> None:
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)

        content = QWidget()
        layout = QVBoxLayout(content)
        layout.setContentsMargins(30, 26, 30, 40)
        layout.setSpacing(24)

        # Header Row
        title_row = QHBoxLayout()
        title = QLabel("Quarantine Chamber")
        title.setProperty("class", "heading")
        title_row.addWidget(title)
        title_row.addStretch()

        refresh_btn = QPushButton("REFRESH VAULT")
        refresh_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        refresh_btn.setFixedHeight(40)
        refresh_btn.setFont(QFont("Inter", 11, QFont.Weight.Bold))
        refresh_btn.clicked.connect(self.refresh)
        title_row.addWidget(refresh_btn)

        layout.addLayout(title_row)

        subtitle = QLabel("Manage files isolated by the scan engine. Locked binaries are kept in sandboxed encryption.")
        subtitle.setProperty("class", "caption")
        layout.addWidget(subtitle)

        self._count_label = QLabel("0 threat objects locked")
        self._count_label.setFont(QFont("Inter", 12))
        self._count_label.setStyleSheet("color: #FF4D4D; font-weight: bold;")
        layout.addWidget(self._count_label)

        # Quarantine items table list scroll
        self._scroll_vault = QScrollArea()
        self._scroll_vault.setWidgetResizable(True)
        self._scroll_vault.setFrameShape(QFrame.Shape.NoFrame)
        self._scroll_vault.setMinimumHeight(300)

        self._list_widget = QWidget()
        self._list_layout = QVBoxLayout(self._list_widget)
        self._list_layout.setContentsMargins(0, 0, 0, 0)
        self._list_layout.setSpacing(10)
        self._list_layout.addStretch()

        self._scroll_vault.setWidget(self._list_widget)
        layout.addWidget(self._scroll_vault)

        layout.addStretch()

        scroll.setWidget(content)
        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.addWidget(scroll)

    def refresh(self) -> None:
        while self._list_layout.count():
            child = self._list_layout.takeAt(0)
            if child.widget():
                child.widget().deleteLater()

        if self._quarantine is None:
            return

        items = self._quarantine.get_quarantined()
        self._count_label.setText(f"{len(items)} threat object{'s' if len(items) != 1 else ''} isolated")
        if len(items) > 0:
            self._count_label.setStyleSheet("color: #FF4D4D; font-weight: bold;")
        else:
            self._count_label.setStyleSheet("color: #00FF88; font-weight: bold;")

        if not items:
            self._empty_label = QLabel("No threat objects locked. Your system environment is clear.")
            self._empty_label.setFont(QFont("Inter", 14, QFont.Weight.Bold))
            self._empty_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self._empty_label.setStyleSheet(f"color: {self._tm.c('safe')}; padding: 60px;")
            self._list_layout.addWidget(self._empty_label)
        else:
            for item in items:
                card = QuarantineItemCard(item)
                card.restore_clicked.connect(self._on_restore)
                card.delete_clicked.connect(self._on_delete)
                self._list_layout.addWidget(card)

        self._list_layout.addStretch()

    def _on_restore(self, q_id: str) -> None:
        self._quarantine.restore(q_id)
        self.refresh()
        self.items_changed.emit()

    def _on_delete(self, q_id: str) -> None:
        self._quarantine.delete(q_id)
        self.refresh()
        self.items_changed.emit()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self.refresh()
