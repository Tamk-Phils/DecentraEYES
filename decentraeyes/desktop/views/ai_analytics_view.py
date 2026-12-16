"""Module 6: AI Analytics & MLOps governance view (separate from confirmed incidents)."""

from __future__ import annotations

from typing import Any, Callable

from decentraeyes.desktop.qt_compat import QtWidgets
from decentraeyes.desktop.views import populate_table


class AIAnalyticsView(QtWidgets.QWidget):
    """Displays ML model provenance, Confusion Matrix, evaluation metrics, prediction stream, and retraining."""

    def __init__(self, on_retrain: Callable[[str, int, int], None]) -> None:
        super().__init__()
        self._on_retrain = on_retrain
        self._build_ui()

    def _build_ui(self) -> None:
        lay = QtWidgets.QVBoxLayout(self)
        lay.setSpacing(10)

        # Model Provenance + Retrain Bar
        top_card = QtWidgets.QFrame()
        top_card.setObjectName("Card")
        t_lay = QtWidgets.QVBoxLayout(top_card)
        self.provenance_lbl = QtWidgets.QLabel(
            "<b>Active Model:</b> Loading... | <b>Note:</b> ML predictions remain unconfirmed until correlated/triaged."
        )
        self.provenance_lbl.setWordWrap(True)
        t_lay.addWidget(self.provenance_lbl)

        ctrl_row = QtWidgets.QHBoxLayout()
        self.dataset_combo = QtWidgets.QComboBox()
        self.dataset_combo.addItems(
            ["synthetic_hybrid_lab", "UNSW-NB15_calibrated", "CICIDS2017_calibrated", "AWID_wireless_calibrated"]
        )
        self.rf_spin = QtWidgets.QSpinBox()
        self.rf_spin.setRange(5, 100)
        self.rf_spin.setValue(25)
        self.if_spin = QtWidgets.QSpinBox()
        self.if_spin.setRange(10, 100)
        self.if_spin.setValue(40)
        retrain_btn = QtWidgets.QPushButton("Retrain ML Models (Admin)")
        retrain_btn.clicked.connect(
            lambda: self._on_retrain(
                self.dataset_combo.currentText(), self.rf_spin.value(), self.if_spin.value()
            )
        )
        ctrl_row.addWidget(QtWidgets.QLabel("Dataset:"))
        ctrl_row.addWidget(self.dataset_combo)
        ctrl_row.addWidget(QtWidgets.QLabel("RF Trees:"))
        ctrl_row.addWidget(self.rf_spin)
        ctrl_row.addWidget(QtWidgets.QLabel("IF Trees:"))
        ctrl_row.addWidget(self.if_spin)
        ctrl_row.addWidget(retrain_btn)
        ctrl_row.addStretch()
        t_lay.addLayout(ctrl_row)
        lay.addWidget(top_card)

        # Evaluation Metrics & Confusion Matrix
        mid_row = QtWidgets.QHBoxLayout()
        eval_card = QtWidgets.QFrame()
        eval_card.setObjectName("Card")
        e_lay = QtWidgets.QVBoxLayout(eval_card)
        e_lay.addWidget(QtWidgets.QLabel("<b>Model Evaluation History (Held-Out Test Split)</b>"))
        self.evals_table = QtWidgets.QTableWidget()
        self.evals_table.setAlternatingRowColors(True)
        e_lay.addWidget(self.evals_table)

        cm_card = QtWidgets.QFrame()
        cm_card.setObjectName("Card")
        cm_card.setFixedWidth(290)
        c_lay = QtWidgets.QVBoxLayout(cm_card)
        c_lay.addWidget(QtWidgets.QLabel("<b>Latest Confusion Matrix</b>"))
        self.cm_label = QtWidgets.QLabel("TN: 0  FP: 0\nFN: 0  TP: 0")
        self.cm_label.setStyleSheet("font-size: 14px; font-weight: 700; padding: 12px;")
        c_lay.addWidget(self.cm_label)
        c_lay.addStretch()

        mid_row.addWidget(eval_card, 2)
        mid_row.addWidget(cm_card, 1)
        lay.addLayout(mid_row)

        # Unconfirmed Prediction Stream
        lay.addWidget(QtWidgets.QLabel("<b>Recent ML Prediction Stream (Unconfirmed Signals — Separate from Incidents)</b>"))
        self.predictions_table = QtWidgets.QTableWidget()
        self.predictions_table.setAlternatingRowColors(True)
        lay.addWidget(self.predictions_table, 1)

    def update_data(
        self,
        ml_status: dict[str, Any],
        evaluations: list[dict[str, Any]],
        predictions: list[dict[str, Any]],
    ) -> None:
        self.provenance_lbl.setText(
            f"<b>Version:</b> {ml_status.get('model_version', 'v1.0.0')} | "
            f"<b>Algorithms:</b> {', '.join(ml_status.get('models', []))} | "
            f"<b>Provenance:</b> {ml_status.get('dataset_provenance', 'N/A')} | "
            f"<b>Trained Samples:</b> {ml_status.get('trained_samples', 0)} | "
            f"<b>Last Trained:</b> {str(ml_status.get('trained_at', ''))[:19]}"
        )
        ev_latest = ml_status.get("last_evaluation", {})
        cm = ev_latest.get("confusion_matrix", [[0, 0], [0, 0]])
        if len(cm) == 2:
            self.cm_label.setText(
                f"Actual Benign:   TN={cm[0][0]}  |  FP={cm[0][1]}\n"
                f"Actual Attack:   FN={cm[1][0]}  |  TP={cm[1][1]}\n\n"
                f"Accuracy: {ev_latest.get('accuracy', 0.0)}  |  F1: {ev_latest.get('f1_score', 0.0)}"
            )

        populate_table(
            self.evals_table,
            ["Evaluated At", "Mode", "Accuracy", "Precision", "Recall", "F1", "FPR"],
            [
                [
                    e["evaluated_at"][:19],
                    e["mode"],
                    e["accuracy"],
                    e["precision"],
                    e["recall"],
                    e["f1_score"],
                    e["false_positive_rate"],
                ]
                for e in evaluations
            ],
        )
        populate_table(
            self.predictions_table,
            ["Time", "Device", "Event Type", "RF Prob", "IF Anomaly", "Flagged"],
            [
                [
                    p["timestamp"][:19],
                    p["device_id"],
                    p["event_type"],
                    p["rf_probability"],
                    p["if_anomaly_score"],
                    "YES" if p["flagged"] else "NO",
                ]
                for p in predictions[:100]
            ],
        )
