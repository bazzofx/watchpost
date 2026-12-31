# Run the Watchpost agent. Ctrl+C stops it; Watchpost carries on without it.
#   .\start_agent.ps1          loop
#   .\start_agent.ps1 -Once    one full cycle
param(
    [string]$Watchpost = 'http://127.0.0.1:8080',
    [string]$Ollama = 'http://127.0.0.1:11434',
    [switch]$Once
)
$env:WATCHPOST_URL = $Watchpost
$env:OLLAMA_URL = $Ollama
$arguments = @('-X', 'utf8', (Join-Path $PSScriptRoot 'main.py'))
if ($Once) { $arguments += '--once' }
python @arguments
