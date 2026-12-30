#!/usr/bin/env bash
# Copyright (C) 2026 Thijs Eilander
# SPDX-License-Identifier: BSD-2-Clause
#
# ci/tools/notify-discord.sh TEXT -- post TEXT with a link to this workflow run.
#
# Env: DISCORD_BOT_TOKEN and DISCORD_CHANNEL_BUILDS (secrets), GITHUB_SERVER_URL,
# GITHUB_REPOSITORY and GITHUB_RUN_ID. Without a token it does nothing: a fork that
# runs the schedule has none. Exit: 0 sent or no token, else curl's status.
set -euo pipefail

text="${1:?usage: notify-discord.sh TEXT}"
[ -n "${DISCORD_BOT_TOKEN:-}" ] || {
    echo "no DISCORD_BOT_TOKEN, not sent"
    exit 0
}

url="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"
body="$(jq -n --arg content "$GITHUB_REPOSITORY: $text. $url" '{content: $content}')"
# The token goes in on stdin: arguments are visible to every process.
printf 'header = "Authorization: Bot %s"\n' "$DISCORD_BOT_TOKEN" |
    curl -fsS --retry 3 --max-time 60 -K - -o /dev/null \
        -H 'Content-Type: application/json' -d "$body" \
        "https://discord.com/api/v10/channels/${DISCORD_CHANNEL_BUILDS:?}/messages"
