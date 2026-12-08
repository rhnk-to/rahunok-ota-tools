# shellcheck shell=bash
# Source only inside the trusted AzureCLI@2 jobs, after ADO has checked the pinned
# caller and blocked queue-time variables. Keep secrets in the environment, not argv.
while IFS= read -r name; do
  case "$name" in
    PATH|HOME|AZURE_CONFIG_DIR|BUILD_BUILDID|SYSTEM_JOBID|SYSTEM_PLANID|SYSTEM_STAGEATTEMPT|SYSTEM_ACCESSTOKEN) ;;
    *) export -n "$name" ;;
  esac
done < <(compgen -e)
unset name
