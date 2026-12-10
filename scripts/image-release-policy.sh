#!/usr/bin/env bash
# Candidate tags never move an update channel. Only a current main push may do so.
set -euo pipefail

case "${1:-}" in
  tag)
    if ! [[ "${GITHUB_SHA:-}" =~ ^[a-f0-9]{40}$ &&
            "${GITHUB_RUN_ID:-}" =~ ^[1-9][0-9]{0,19}$ &&
            "${GITHUB_RUN_ATTEMPT:-}" =~ ^[1-9][0-9]{0,9}$ ]]; then
      echo 'Invalid workflow identity.' >&2
      exit 1
    fi
    printf 'tag=sha-%s-%s-%s\n' "$GITHUB_SHA" "$GITHUB_RUN_ID" "$GITHUB_RUN_ATTEMPT" >> "$GITHUB_OUTPUT"
    ;;
  promote)
    # Keep this check in the executable policy as well as the workflow condition.
    if [[ "${GITHUB_EVENT_NAME:-}" != push || "${GITHUB_REF:-}" != refs/heads/main ]]; then
      echo 'Candidate build: update channel unchanged.'
      exit 0
    fi
    if ! [[ "${GITHUB_REPOSITORY:-}" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ &&
            "${GITHUB_SHA:-}" =~ ^[a-f0-9]{40}$ &&
            "${IMAGE_NAME:-}" =~ ^ghcr.io/dreamxwarden01/dreamsso-(sso|account)$ &&
            "${IMAGE_DIGEST:-}" =~ ^sha256:[a-f0-9]{64}$ ]]; then
      echo 'Invalid source or image identity.' >&2
      exit 1
    fi
    head_sha=$(gh api "repos/$GITHUB_REPOSITORY/git/ref/heads/main" --jq '.object.sha')
    if ! [[ "$head_sha" =~ ^[a-f0-9]{40}$ ]]; then
      echo 'Unable to verify current main.' >&2
      exit 1
    fi
    if [[ "$head_sha" != "$GITHUB_SHA" ]]; then
      echo 'Main has advanced; only the candidate image was published.' >> "$GITHUB_STEP_SUMMARY"
      exit 0
    fi
    docker buildx imagetools create --prefer-index=false \
      --tag "$IMAGE_NAME:latest" "$IMAGE_NAME@$IMAGE_DIGEST"
    printf 'Update channel: `%s:latest` → `%s`\n' "$IMAGE_NAME" "$IMAGE_DIGEST" >> "$GITHUB_STEP_SUMMARY"
    ;;
  *) echo 'Expected tag or promote.' >&2; exit 1 ;;
esac
