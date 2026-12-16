param(
    [string]$BackendUrl = "http://10.0.2.2:8000",
    [Parameter(Mandatory=$true)][string]$EnrollToken,
    [string]$AgentId = "win11-vm-01"
)

$env:DECENTRAEYES_BACKEND_URL = $BackendUrl
$env:DECENTRAEYES_WATCH_PATHS = "C:\Windows\System32\drivers\etc\hosts"

python -m decentraeyes.agents.endpoint_windows `
  --agent-id $AgentId `
  --enroll-token $EnrollToken `
  --interval 5
