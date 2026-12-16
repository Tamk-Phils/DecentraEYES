"""Qt binding compatibility layer: prefers PySide6, falls back cleanly to PyQt6."""

from __future__ import annotations

try:
    from PySide6 import QtCore, QtGui, QtWidgets
    from PySide6.QtCore import Qt, Signal, Slot

    QT_BINDING = "PySide6"
except ImportError:  # pragma: no cover - fallback when only PyQt6 widgets are installed
    from PyQt6 import QtCore, QtGui, QtWidgets  # type: ignore[no-redef]
    from PyQt6.QtCore import Qt, pyqtSignal as Signal, pyqtSlot as Slot  # type: ignore[no-redef]

    QT_BINDING = "PyQt6"

__all__ = ["QT_BINDING", "Qt", "QtCore", "QtGui", "QtWidgets", "Signal", "Slot"]
