param(
    [string]$HubUrl = "http://127.0.0.1:8000",
    [string]$AgentId = ""
)
$ErrorActionPreference = "Stop"
Write-Host "Installing DecentraEYES package..."
python -m pip install --no-build-isolation --no-deps -e .
if ($AgentId -ne "") {
    python -m decentraeyes.agents.connect --hub $HubUrl --agent-id $AgentId
} else {
    python -m decentraeyes.agents.connect --hub $HubUrl
}
