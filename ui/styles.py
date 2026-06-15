from __future__ import annotations

import copy
from typing import Optional

# ──────────────────────────── Color Palettes ─────────────────────────

DARK = {
    "bg_primary": "#050508",      # Rich Dark Black Background
    "bg_secondary": "rgba(12, 12, 16, 0.85)",    # Sidebar (translucent dark black)
    "bg_tertiary": "rgba(22, 22, 28, 0.7)",     # Cards (dark black glass)
    "bg_card": "rgba(22, 22, 28, 0.7)",
    "bg_input": "rgba(14, 14, 18, 0.6)",     
    "bg_sidebar": "rgba(12, 12, 16, 0.85)",   
    "text_primary": "#FFFFFF",
    "text_secondary": "#AAB8D6",
    "text_muted": "#5C6B8D",
    "accent": "#4F8CFF",          # Primary Accent
    "accent_hover": "#00D4FF",    # Secondary Accent
    "accent_pressed": "#3A6FD0",
    "border": "rgba(255, 255, 255, 0.09)",  # Borders
    "border_light": "rgba(255, 255, 255, 0.15)",
    "safe": "#22E38A",            # Success
    "safe_bg": "rgba(34, 227, 138, 0.15)",
    "warning": "#FFB020",         # Warning
    "warning_bg": "rgba(255, 176, 32, 0.15)",
    "danger": "#FF5A5A",          # Danger
    "danger_bg": "rgba(255, 90, 90, 0.15)",
    "info": "#4F8CFF",            
    "info_bg": "rgba(79, 140, 255, 0.15)",
    "scrollbar": "rgba(79, 140, 255, 0.2)",
    "scrollbar_hover": "rgba(79, 140, 255, 0.4)",
}

LIGHT = {
    "bg_primary": "#FFFFFF",      # Pure White Background
    "bg_secondary": "rgba(246, 248, 250, 0.9)",  # Sidebar (clean white glass)
    "bg_tertiary": "rgba(255, 255, 255, 0.8)",   # Cards (white glass cards)
    "bg_card": "rgba(255, 255, 255, 0.8)",
    "bg_input": "rgba(240, 242, 245, 0.8)",
    "bg_sidebar": "rgba(246, 248, 250, 0.9)",
    "text_primary": "#1E293B",
    "text_secondary": "#64748B",
    "text_muted": "#94A3B8",
    "accent": "#4F8CFF",          # Primary Accent
    "accent_hover": "#00D4FF",    # Secondary Accent
    "accent_pressed": "#2563EB",
    "border": "rgba(15, 23, 42, 0.08)",           # Borders
    "border_light": "rgba(15, 23, 42, 0.15)",
    "safe": "#22C55E",            # Success
    "safe_bg": "rgba(34, 197, 94, 0.12)",
    "warning": "#F59E0B",         # Warning
    "warning_bg": "rgba(245, 158, 11, 0.12)",
    "danger": "#EF4444",          # Danger
    "danger_bg": "rgba(239, 68, 68, 0.12)",
    "info": "#4F8CFF",            
    "info_bg": "rgba(79, 140, 255, 0.12)",
    "scrollbar": "rgba(79, 140, 255, 0.2)",
    "scrollbar_hover": "rgba(79, 140, 255, 0.4)",
}

# ──────────────────────────── Theme Manager ─────────────────────────

class ThemeManager:
    _instance: Optional["ThemeManager"] = None
    _dark: bool = True

    def __new__(cls) -> "ThemeManager":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._palette = dict(DARK)
        return cls._instance

    @property
    def is_dark(self) -> bool:
        return self._dark

    @property
    def palette(self) -> dict:
        return self._palette

    def set_theme(self, dark: bool) -> None:
        self._dark = dark
        self._palette = dict(DARK if dark else LIGHT)

    def c(self, key: str) -> str:
        return self._palette.get(key, "#000000")

    def status_color(self, status: str) -> str:
        palette = {
            "SAFE": self.c("safe"),
            "WARNING": self.c("warning"),
            "MALWARE": self.c("danger"),
            "SUSPICIOUS": self.c("warning"),
            "ERROR": self.c("text_muted"),
        }
        return palette.get(status, self.c("text_muted"))

    def severity_color(self, severity: str) -> str:
        palette = {
            "low": self.c("info"),
            "medium": self.c("warning"),
            "high": "#FF9100", # Orange
            "critical": self.c("danger"),
        }
        return palette.get(severity, self.c("text_muted"))

    def risk_level_color(self, level: str) -> str:
        palette = {
            "SAFE": self.c("safe"),
            "LOW": self.c("info"),
            "MEDIUM": self.c("warning"),
            "HIGH": "#FF9100",
            "CRITICAL": self.c("danger"),
        }
        return palette.get(level, self.c("text_muted"))


def get_theme() -> ThemeManager:
    return ThemeManager()

# ──────────────────────────── QSS Builder ────────────────────────────

def _build_stylesheet(c: dict) -> str:
    return f"""
QWidget {{
    background-color: transparent;
    color: {c['text_primary']};
    font-family: 'Inter', 'Segoe UI', 'Roboto', sans-serif;
    font-size: 13px;
    border: none;
    outline: none;
}}

QMainWindow, QWidget#main_window_bg {{
    background-color: {c['bg_primary']};
    border-radius: 16px;
}}

/* Custom Title Bar */
QWidget#title_bar {{
    background-color: transparent;
    border-top-left-radius: 16px;
    border-top-right-radius: 16px;
}}

QPushButton#title_bar_btn {{
    background-color: rgba(255, 255, 255, 0.03);
    color: {c['text_secondary']};
    border: 1px solid rgba(255, 255, 255, 0.08);
    border-radius: 8px;
    padding: 4px 10px;
    font-size: 12px;
    font-weight: 600;
}}

QPushButton#title_bar_btn:hover {{
    background-color: rgba(255, 255, 255, 0.08);
    border-color: rgba(255, 255, 255, 0.18);
    color: {c['text_primary']};
}}

QPushButton#window_min_btn,
QPushButton#window_max_btn,
QPushButton#window_close_btn {{
    background-color: transparent;
    color: {c['text_secondary']};
    border: none;
    border-radius: 6px;
    font-size: 14px;
    padding: 0px;
    min-height: 0px;
    min-width: 0px;
}}

QPushButton#window_min_btn:hover,
QPushButton#window_max_btn:hover {{
    background-color: {c['bg_tertiary']};
    color: {c['text_primary']};
}}

QPushButton#window_close_btn:hover {{
    background-color: {c['danger']};
    color: white;
}}

QLabel {{
    background: transparent;
    border: none;
    padding: 0;
}}

QLabel[class="heading"] {{
    font-size: 30px;
    font-weight: 800;
    color: {c['text_primary']};
    letter-spacing: -0.5px;
}}

QLabel[class="subheading"] {{
    font-size: 18px;
    font-weight: 700;
    color: {c['text_primary']};
}}

QLabel[class="caption"] {{
    font-size: 12px;
    color: {c['text_secondary']};
}}

QLabel[class="status-safe"] {{
    color: {c['safe']};
    font-weight: 800;
}}

QLabel[class="status-warning"] {{
    color: {c['warning']};
    font-weight: 800;
}}

QLabel[class="status-danger"] {{
    color: {c['danger']};
    font-weight: 800;
}}

QPushButton {{
    background-color: {c['bg_tertiary']};
    color: {c['text_primary']};
    border: 1px solid {c['border']};
    border-radius: 12px;
    padding: 10px 18px;
    font-size: 14px;
    font-weight: 600;
    min-height: 24px;
}}

QPushButton:hover {{
    background-color: {c['bg_card']};
    border-color: {c['accent']};
}}

QPushButton:pressed {{
    background-color: {c['accent_pressed']};
    color: white;
}}

QPushButton:disabled {{
    background-color: {c['bg_secondary']};
    color: {c['text_muted']};
    border-color: {c['border']};
}}

QPushButton[class="primary"] {{
    background-color: {c['accent']};
    color: #FFFFFF;
    border: 1px solid {c['accent']};
    font-weight: 700;
}}

QPushButton[class="primary"]:hover {{
    background-color: {c['accent_hover']};
    border-color: {c['accent_hover']};
}}

QPushButton[class="danger"] {{
    background-color: transparent;
    color: {c['danger']};
    border: 1px solid {c['danger']};
}}

QPushButton[class="danger"]:hover {{
    background-color: {c['danger_bg']};
    color: {c['danger']};
}}

QPushButton[class="success"] {{
    background-color: {c['safe']};
    color: #FFFFFF;
    border: 1px solid {c['safe']};
    font-weight: 700;
}}

QWidget#sidebar {{
    background-color: {c['bg_sidebar']};
    border-right: 1px solid {c['border']};
    border-bottom-left-radius: 16px;
}}

QFrame#brand_mark {{
    background-color: {c['accent']};
    border-radius: 12px;
}}

QLabel#brand_mark_text {{
    color: #FFFFFF;
    font-size: 20px;
    font-weight: 900;
    letter-spacing: 0;
}}

QLabel#brand_name {{
    color: {c['text_primary']};
    font-size: 20px;
    font-weight: 900;
    letter-spacing: -0.5px;
}}

QLabel#brand_subtitle {{
    color: {c['text_secondary']};
    font-size: 11px;
    font-weight: 500;
}}

QPushButton#sidebar_btn {{
    background: transparent;
    color: {c['text_secondary']};
    border: 1px solid transparent;
    border-radius: 20px; /* Pill Shape */
    padding: 12px 18px;
    text-align: left;
    font-size: 14px;
    font-weight: 600;
    margin: 2px 10px;
}}

QPushButton#sidebar_btn:hover {{
    background-color: {c['bg_tertiary']};
    color: {c['text_primary']};
    border-color: {c['border']};
}}

QPushButton#sidebar_btn[active="true"] {{
    background-color: qlineargradient(x1:0, y1:0, x2:1, y2:0, stop:0 #9F5FEE, stop:1 #4F8CFF);
    color: #FFFFFF;
    border: 1px solid rgba(255, 255, 255, 0.4);
    border-radius: 20px; /* Large glowing pill button */
    font-weight: 700;
}}

QFrame#card,
QFrame#metric_card,
QFrame#engine_row,
QFrame#picker_card,
QFrame#result_card {{
    background-color: {c['bg_card']};
    border: 1px solid {c['border']};
    border-radius: 20px;
}}

QFrame#card:hover,
QFrame#metric_card:hover,
QFrame#engine_row:hover,
QFrame#picker_card:hover,
QFrame#result_card:hover {{
    border-color: {c['accent']};
    background-color: {c['bg_tertiary']};
}}

QFrame#status_card_safe {{
    background-color: {c['bg_card']};
    border: 1px solid {c['border']};
    border-radius: 24px;
}}

QFrame#status_card_danger {{
    background-color: {c['bg_card']};
    border: 1px solid {c['border']};
    border-radius: 24px;
}}

QFrame#hero_panel {{
    background-color: {c['bg_card']};
    border: 1px solid {c['border']};
    border-radius: 24px;
}}

QFrame#section_header {{
    background-color: transparent;
    border-bottom: 2px solid {c['border']};
}}

QLabel#metric_value {{
    color: {c['text_primary']};
    font-size: 32px;
    font-weight: 900;
    letter-spacing: -1px;
}}

QLabel#metric_label {{
    color: {c['text_secondary']};
    font-size: 13px;
    font-weight: 600;
    letter-spacing: 0.5px;
}}

QLabel#pill,
QLabel#mini_badge {{
    background-color: {c['info_bg']};
    color: {c['accent']};
    border: 1px solid {c['border']};
    border-radius: 10px;
    padding: 6px 14px;
    font-size: 12px;
    font-weight: 800;
    text-transform: uppercase;
    letter-spacing: 1px;
}}

QProgressBar {{
    background-color: {c['bg_tertiary']};
    border: 1px solid {c['border']};
    border-radius: 8px;
    text-align: center;
    color: transparent;
    min-height: 16px;
    max-height: 16px;
}}

QProgressBar::chunk {{
    background-color: {c['accent']};
    border-radius: 6px;
}}

QScrollArea {{
    background: transparent;
    border: none;
}}

QScrollArea > QWidget > QWidget {{
    background: transparent;
}}

QScrollBar:vertical {{
    background: transparent;
    width: 10px;
    margin: 4px 2px;
}}

QScrollBar::handle:vertical {{
    background-color: {c['scrollbar']};
    border-radius: 5px;
    min-height: 40px;
}}

QScrollBar::handle:vertical:hover {{
    background-color: {c['accent']};
}}

QScrollBar::add-line:vertical,
QScrollBar::sub-line:vertical {{
    height: 0;
}}

QScrollBar::add-page:vertical,
QScrollBar::sub-page:vertical {{
    background: transparent;
}}

QScrollBar:horizontal {{
    background: transparent;
    height: 10px;
    margin: 2px 4px;
}}

QScrollBar::handle:horizontal {{
    background-color: {c['scrollbar']};
    border-radius: 5px;
    min-width: 40px;
}}

QScrollBar::handle:horizontal:hover {{
    background-color: {c['accent']};
}}

QScrollBar::add-line:horizontal,
QScrollBar::sub-line:horizontal {{
    width: 0;
}}

QPlainTextEdit,
QTextEdit {{
    background-color: {c['bg_input']};
    color: {c['text_primary']};
    border: 1px solid {c['border']};
    border-radius: 16px;
    padding: 16px;
    font-family: 'Cascadia Code', 'Consolas', 'Courier New', monospace;
    font-size: 13px;
    selection-background-color: {c['accent']};
    selection-color: #FFFFFF;
}}

QLineEdit {{
    background-color: {c['bg_input']};
    color: {c['text_primary']};
    border: 1px solid {c['border']};
    border-radius: 10px;
    padding: 0px 12px;
    font-size: 13px;
    selection-background-color: {c['accent']};
    selection-color: #FFFFFF;
}}

QLineEdit:focus {{
    border-color: {c['accent']};
    background-color: {c['bg_card']};
}}

QComboBox {{
    background-color: {c['bg_input']};
    color: {c['text_primary']};
    border: 1px solid {c['border']};
    border-radius: 12px;
    padding: 12px 16px;
    font-size: 14px;
}}

QComboBox:hover {{
    border-color: {c['accent']};
}}

QComboBox::drop-down {{
    border: none;
    width: 36px;
}}

QComboBox QAbstractItemView {{
    background-color: {c['bg_primary']};
    color: {c['text_primary']};
    border: 1px solid {c['border']};
    border-radius: 12px;
    selection-background-color: {c['info_bg']};
    selection-color: {c['accent']};
    padding: 8px;
}}

QToolTip {{
    background-color: {c['bg_card']};
    color: {c['text_primary']};
    border: 1px solid {c['accent']};
    border-radius: 10px;
    padding: 10px 14px;
    font-size: 13px;
}}

QMenu {{
    background-color: {c['bg_primary']};
    color: {c['text_primary']};
    border: 1px solid {c['border']};
    border-radius: 12px;
    padding: 8px;
}}

QMenu::item:selected {{
    background-color: {c['accent']};
    color: #FFFFFF;
    border-radius: 6px;
}}

QTabWidget::pane {{
    border: 1px solid {c['border']};
    border-radius: 16px;
    background-color: transparent;
}}

QTabBar::tab {{
    background-color: {c['bg_tertiary']};
    color: {c['text_secondary']};
    padding: 12px 24px;
    border: 1px solid transparent;
    border-bottom: none;
    border-top-left-radius: 12px;
    border-top-right-radius: 12px;
    margin-right: 6px;
    font-weight: 600;
}}

QTabBar::tab:selected {{
    background-color: {c['bg_card']};
    color: {c['accent']};
    border: 1px solid {c['border']};
    border-bottom: none;
    font-weight: 800;
}}
"""

DARK_THEME = _build_stylesheet(DARK)
LIGHT_THEME = _build_stylesheet(LIGHT)
