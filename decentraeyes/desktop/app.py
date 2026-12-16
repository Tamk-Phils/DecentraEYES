"""Entrypoint for the DecentraEYES PySide6 Desktop Control Centre."""

from __future__ import annotations

import sys

from decentraeyes.common.config import get_settings
from decentraeyes.desktop.client import DesktopApiClient
from decentraeyes.desktop.main_window import DecentraEYESMainWindow
from decentraeyes.desktop.qt_compat import QtWidgets


def main() -> None:
    cfg = get_settings()
    app = QtWidgets.QApplication(sys.argv)
    client = DesktopApiClient(
        backend_url=cfg.backend_url,
        cache_db_path=cfg.desktop_cache_db,
        tls_ca_cert=cfg.tls_ca_cert or None,
    )
    win = DecentraEYESMainWindow(client)
    win.show()
    try:
        sys.exit(app.exec())
    finally:
        client.close()


if __name__ == "__main__":
    main()
