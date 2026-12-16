"""Dark and Light mode theme tokens and Qt stylesheets for DecentraEYES."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class ThemePalette:
    is_dark: bool
    bg_root: str
    bg_sidebar: str
    bg_topbar: str
    bg_card: str
    bg_card_alt: str
    bg_input: str
    border: str
    text_primary: str
    text_secondary: str
    text_muted: str
    accent_blue: str
    accent_cyan: str
    accent_green: str
    accent_purple: str
    accent_amber: str
    accent_red: str
    table_header_bg: str
    table_alt_row: str
    nav_selected_bg: str
    nav_hover_bg: str


DARK_THEME = ThemePalette(
    is_dark=True,
    bg_root="#080d16",
    bg_sidebar="#0b1220",
    bg_topbar="#0d1526",
    bg_card="#10192b",
    bg_card_alt="#152238",
    bg_input="#131f33",
    border="#1f2e47",
    text_primary="#edf3ff",
    text_secondary="#b6c6e3",
    text_muted="#798ba8",
    accent_blue="#2f81f7",
    accent_cyan="#22d3ee",
    accent_green="#10b981",
    accent_purple="#8b5cf6",
    accent_amber="#f59e0b",
    accent_red="#ef4444",
    table_header_bg="#142136",
    table_alt_row="#0d1626",
    nav_selected_bg="#175cd3",
    nav_hover_bg="#15233b",
)

LIGHT_THEME = ThemePalette(
    is_dark=False,
    bg_root="#f1f5fa",
    bg_sidebar="#102b55",
    bg_topbar="#ffffff",
    bg_card="#ffffff",
    bg_card_alt="#f7faff",
    bg_input="#f4f7fb",
    border="#d6e0ee",
    text_primary="#142138",
    text_secondary="#334663",
    text_muted="#5d6f8a",
    accent_blue="#174ea6",
    accent_cyan="#087f8c",
    accent_green="#16734b",
    accent_purple="#6d28d9",
    accent_amber="#b45309",
    accent_red="#dc2626",
    table_header_bg="#e8f0fe",
    table_alt_row="#f8fbff",
    nav_selected_bg="#1f6feb",
    nav_hover_bg="#183a70",
)


def get_theme(is_dark: bool = True) -> ThemePalette:
    return DARK_THEME if is_dark else LIGHT_THEME


def build_stylesheet(t: ThemePalette) -> str:
    """Return a complete Qt stylesheet matching the active Dark or Light ThemePalette."""
    return f"""
    QMainWindow, QWidget#MainSurface {{
        background: {t.bg_root};
        color: {t.text_primary};
        font-family: "Segoe UI", "Inter", system-ui, sans-serif;
    }}
    QLabel {{
        color: {t.text_primary};
    }}
    QFrame#SidebarFrame {{
        background: {t.bg_sidebar};
        border-right: 1px solid {t.border};
    }}
    QListWidget#SidebarNav {{
        background: transparent;
        color: #d6e4ff;
        border: none;
        font-size: 13px;
        outline: none;
    }}
    QListWidget#SidebarNav::item {{
        padding: 10px 14px;
        border-radius: 8px;
        margin: 2px 8px;
        color: #c5d6f4;
    }}
    QListWidget#SidebarNav::item:hover {{
        background: {t.nav_hover_bg};
        color: #ffffff;
    }}
    QListWidget#SidebarNav::item:selected {{
        background: {t.nav_selected_bg};
        color: #ffffff;
        font-weight: 700;
    }}
    QFrame#TopBar {{
        background: {t.bg_topbar};
        border-bottom: 1px solid {t.border};
    }}
    QFrame#Card, QGroupBox {{
        background: {t.bg_card};
        border: 1px solid {t.border};
        border-radius: 12px;
        color: {t.text_primary};
    }}
    QGroupBox {{
        margin-top: 10px;
        padding: 12px;
        font-weight: 700;
    }}
    QGroupBox::title {{
        subcontrol-origin: margin;
        left: 12px;
        padding: 0 6px;
        color: {t.accent_cyan};
    }}
    QLineEdit, QComboBox, QTextEdit, QPlainTextEdit {{
        background: {t.bg_input};
        color: {t.text_primary};
        border: 1px solid {t.border};
        border-radius: 8px;
        padding: 6px 10px;
        selection-background-color: {t.accent_blue};
    }}
    QPushButton {{
        background: {t.accent_blue};
        color: #ffffff;
        border: none;
        border-radius: 8px;
        padding: 7px 14px;
        font-weight: 600;
    }}
    QPushButton:hover {{
        background: {t.nav_selected_bg};
    }}
    QPushButton#SecondaryBtn {{
        background: {t.bg_card_alt};
        color: {t.text_primary};
        border: 1px solid {t.border};
    }}
    QPushButton#SecondaryBtn:hover {{
        border-color: {t.accent_blue};
    }}
    QPushButton#DangerBtn {{
        background: {t.accent_red};
        color: #ffffff;
    }}
    QPushButton#DangerBtn:hover {{
        background: #b91c1c;
    }}
    QPushButton#SuccessBtn {{
        background: {t.accent_green};
        color: #ffffff;
    }}
    QTableWidget {{
        background: {t.bg_card};
        color: {t.text_primary};
        border: 1px solid {t.border};
        border-radius: 8px;
        gridline-color: {t.border};
        alternate-background-color: {t.table_alt_row};
        selection-background-color: {t.accent_blue};
        selection-color: #ffffff;
    }}
    QHeaderView::section {{
        background: {t.table_header_bg};
        color: {t.text_secondary};
        font-weight: 700;
        padding: 7px 8px;
        border: none;
        border-bottom: 1px solid {t.border};
    }}
    QTabWidget::pane {{
        border: 1px solid {t.border};
        border-radius: 10px;
        background: {t.bg_card};
    }}
    QTabBar::tab {{
        background: {t.bg_card_alt};
        color: {t.text_secondary};
        padding: 8px 16px;
        border-top-left-radius: 8px;
        border-top-right-radius: 8px;
        margin-right: 4px;
    }}
    QTabBar::tab:selected {{
        background: {t.accent_blue};
        color: #ffffff;
        font-weight: 700;
    }}
    QCheckBox, QRadioButton {{
        color: {t.text_secondary};
        spacing: 6px;
    }}
    QScrollArea {{
        border: none;
        background: transparent;
    }}
    """
