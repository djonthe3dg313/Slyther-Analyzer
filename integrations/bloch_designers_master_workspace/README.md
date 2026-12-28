# Designated Bloch Designers — Master Workspace (10 Chains + Remediation CLI)

Unifies all 10 Designated Bloch Designer engines (`BTC`, `ETH`, `XRP`, `SOL`, `BNB`, `SOVPQC`, `LTC`, `DOGE`, `ADA`, `PI`) with the air-gapped Forbidden-Token Remediation CLI (`tools/forbidden_token_remediator.py`) and one-command `run_all.sh` verification runner.

## Quick Start
```bash
chmod +x run_all.sh
./run_all.sh
```

## CLI Remediator Examples
```bash
python3 tools/forbidden_token_remediator.py --self-test
python3 tools/forbidden_token_remediator.py --scan chains
python3 tools/forbidden_token_remediator.py --remediate /path/to/repo --wal audit.db
python3 tools/forbidden_token_remediator.py --verify-wal audit.db
```
