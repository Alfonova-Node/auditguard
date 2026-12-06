#!/bin/bash
# Auto-deploy AuditGuard to Arbitrum Sepolia when Stylus activations resume.
# Logs to /tmp/ag_deploy_cron.log (append).
if [ -f /tmp/ag_deployed.txt ]; then exit 0; fi  # already deployed — silent no-op
{
echo "=== run $(date -u +%FT%TZ) ==="
KEY=$(grep -oE '[0-9a-fA-F]{64}' /tmp/arb_deployer_key.env | head -1)
[ -z "$KEY" ] && { echo "no key staged"; exit 1; }
echo "$KEY" > /tmp/.dep_pk; chmod 600 /tmp/.dep_pk
OUT=$(cd /root/auditguard && cargo stylus deploy -e https://sepolia-rollup.arbitrum.io/rpc --private-key-path /tmp/.dep_pk --no-verify 2>&1)
rm -f /tmp/.dep_pk
echo "$OUT" | tail -6
if echo "$OUT" | grep -qE 'deployed|contract address|0x[0-9a-fA-F]{40}'; then
  if ! echo "$OUT" | grep -q 'paused'; then
    ADDR=$(echo "$OUT" | grep -oE '0x[0-9a-fA-F]{40}' | head -1)
    echo "DEPLOYED: $ADDR" >> /tmp/ag_deployed.txt
    echo "$ADDR" > /tmp/ag_contract_addr.txt
    echo "SUCCESS — disabling self"
    crontab -l 2>/dev/null | grep -v ag_deploy.sh | crontab -
    exit 0
  fi
fi
echo "still blocked"
} >> /tmp/ag_deploy_cron.log 2>&1
