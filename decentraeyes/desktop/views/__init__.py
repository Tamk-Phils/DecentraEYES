"""View modules for the DecentraEYES Desktop Control Centre."""

from __future__ import annotations

from typing import Any

from decentraeyes.desktop.qt_compat import Qt, QtWidgets


def populate_table(
    table: QtWidgets.QTableWidget,
    headers: list[str],
    rows: list[list[Any]],
) -> None:
    """Populate a QTableWidget with read-only cells while preserving active row selection."""
    prev_row = table.currentRow()
    table.setColumnCount(len(headers))
    table.setHorizontalHeaderLabels(headers)
    table.setRowCount(len(rows))
    for r_idx, row in enumerate(rows):
        for c_idx, val in enumerate(row):
            item = QtWidgets.QTableWidgetItem(str(val if val is not None else ""))
            item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
            table.setItem(r_idx, c_idx, item)
    table.resizeColumnsToContents()
    if 0 <= prev_row < len(rows):
        table.selectRow(prev_row)
