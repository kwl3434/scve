#!/bin/sh
# checks-passed.sh COMMIT
#
# Succeeds only when every test workflow has passed for COMMIT on main. Nothing
# is published before that: neither an edge version (edge.yml) nor a tag that
# was pushed by hand (release.yml).
#
#   0  all passed
#   1  one failed, was cancelled or cannot be read
#   3  one has not finished, or not started
#
# Runs of pull requests do not count, because they test another commit. When a
# run was repeated, its latest attempt counts. Needs: gh with GH_TOKEN, and
# GITHUB_REPOSITORY.
set -eu
commit=$1
result=0
for workflow in ci.yml distros.yml; do
  state=$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/$workflow/runs?head_sha=$commit&branch=main&per_page=100" \
    --jq '[.workflow_runs[] | select(.event != "pull_request")] | sort_by(.run_number) | last | if . == null then "missing" elif .status != "completed" then "running" else .conclusion end') || state=unreadable
  echo "$workflow: $state"
  case $state in
    success) ;;
    running|missing) [ "$result" = 1 ] || result=3 ;;
    *) result=1 ;;
  esac
done
exit "$result"
