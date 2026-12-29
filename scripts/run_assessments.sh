#!/usr/bin/env bash
# Local quality gate. "live" adds a Prowler scan of the current account.
set -euo pipefail
cd "$(dirname "$0")/.."

MODE="${1:-static}"
OUT_DIR="evidence/raw"

echo "[1/4] Terraform format and validate"
terraform fmt -check -recursive terraform
for stack in terraform/environments/lab terraform/bootstrap; do
  terraform -chdir="${stack}" init -backend=false -input=false >/dev/null
  terraform -chdir="${stack}" validate
done

echo "[2/4] Checkov and Trivy"
checkov -d terraform --framework terraform --quiet --compact
trivy config terraform --severity HIGH,CRITICAL --exit-code 1

echo "[3/4] Unit tests"
python3 -m pytest -q

if [[ "${MODE}" == "live" ]]; then
  echo "[4/4] Prowler (read-only)"
  mkdir -p "${OUT_DIR}"
  prowler aws --region us-east-1 --scan-unused-services --ignore-exit-code-3 \
    --compliance aws_foundational_security_best_practices_aws -M csv html -o "${OUT_DIR}"
else
  echo "[4/4] Skipped Prowler (run: $0 live)"
fi
