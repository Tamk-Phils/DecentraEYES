# Controlled Laboratory Testing Guide

> **Safety Rule**: Execute all simulated attacks strictly inside an isolated, researcher-owned laboratory network. Never target public or third-party systems or networks.

## 1. Automated End-to-End Evaluation

Run the controlled simulation suite comparing `rules_only`, `ml_only`, and `hybrid` detection modes:

```bash
python3 -m decentraeyes.evaluation.simulator
```

Metrics reported: Recall (TPR), False Positive Rate (FPR), Precision, F1-Score, Average Detection Delay (ms), Integrity Rejection Rate, Offline Queue Recovery, and Agent Resource Footprint.

## 2. Two-VM Interactive Testing

- **Local multi-VM simulator**: `python3 run_decentraeyes.py --vm-lab`
- **Real QEMU / VirtualBox VMs (Ubuntu + Windows)**: see [packaging/vm_setup/README_VMS.md](../packaging/vm_setup/README_VMS.md).

## 3. Dataset Training & Evaluation

`decentraeyes/evaluation/datasets.py` supports UNSW-NB15, CICIDS2017, and AWID CSV files via `load_flow_dataset_csv()` and strict train/validation/test splitting via `split_train_val_test()`.
