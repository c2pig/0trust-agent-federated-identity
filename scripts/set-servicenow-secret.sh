#!/usr/bin/env bash
# Adds the ServiceNow integration user to Secret Manager without the password ever appearing on screen,
# in shell history, in a file, or in chat. The running app picks it up within 5 minutes; no apply or redeploy.
#
#   scripts/set-servicenow-secret.sh [gcp-project-id]
#
# Use a dedicated integration user with only the rest_service and itil roles (never admin).
set -euo pipefail

PROJECT="${1:-$(gcloud config get-value project 2>/dev/null)}"
SECRET="afi-servicenow-integration"
[ -n "$PROJECT" ] || { echo "usage: $0 <gcp-project-id>" >&2; exit 2; }

read -r -p "ServiceNow integration user name: " SN_USER
read -r -s -p "Password for ${SN_USER} (hidden): " SN_PASSWORD; echo
[ -n "$SN_USER" ] && [ -n "$SN_PASSWORD" ] || { echo "user and password are required" >&2; exit 2; }
case "$SN_USER" in admin|*.admin|admin.*) echo "refusing an admin account: create a dedicated integration user" >&2; exit 2;; esac

export SN_USER SN_PASSWORD
node -e 'process.stdout.write(JSON.stringify({ user: process.env.SN_USER, password: process.env.SN_PASSWORD }))' \
  | gcloud secrets versions add "$SECRET" --project "$PROJECT" --data-file=- >/dev/null
unset SN_PASSWORD

echo "Added a new version of ${SECRET} in ${PROJECT}."
echo "Check within 5 minutes: GET /api/agent-federated-identity/status should report \"serviceNow\": \"pdi\"."
echo "Rotate later by running this script again, then disable old versions: gcloud secrets versions list ${SECRET} --project ${PROJECT}"
