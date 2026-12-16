# Connecting Your VMware, VirtualBox, or QEMU Virtual Machines (Plain-English Guide)

You can monitor **Windows** and **Ubuntu Linux** virtual machines running in **VMware Workstation / Player**, **VirtualBox**, or **QEMU**.

## Step 1: Start DecentraEYES With Network Access

On this main computer, run:

```bash
python3 run_decentraeyes.py --lan --reset
```

Write down the **Backend API URL** (for example `http://192.168.1.120:8000`) and **Enroll Token** printed in the terminal (or open **Computers & VMs → Connect VMware / Other PCs** inside the app and click **Copy Command**).

## Step 2: Set VMware / VirtualBox Network Mode

1. Open your VM's **Network Adapter Settings** in VMware or VirtualBox.
2. Choose **Bridged (Automatic)** so your VM gets an IP address on your same Wi-Fi/LAN (or **NAT** if connecting from the same host).
   - If using **VMware Bridged**, the VM reaches your main computer at `http://<YOUR_HOST_IP>:8000`.
   - If using **QEMU NAT**, the VM reaches your main computer at `http://10.0.2.2:8000`.

## Step 3: Start Monitoring Inside Each VM

Copy this folder (or install `decentraeyes`) into each VM, then run:

- **Inside your Ubuntu VM**:
  ```bash
  DECENTRAEYES_BACKEND_URL=http://<YOUR_HOST_IP>:8000 \
  python3 -m decentraeyes.agents.endpoint_linux --agent-id ubuntu-vm-01 --enroll-token <ENROLL_TOKEN>
  ```

- **Inside your Windows VM**:
  ```powershell
  $env:DECENTRAEYES_BACKEND_URL = "http://<YOUR_HOST_IP>:8000"
  python -m decentraeyes.agents.endpoint_windows --agent-id win11-vm-01 --enroll-token <ENROLL_TOKEN>
  ```

Within seconds, both VMs appear automatically under **Computers & VMs**, and your **My Network & Devices** tab will also see their IP/MAC addresses when you click **Scan My Network Now**!
