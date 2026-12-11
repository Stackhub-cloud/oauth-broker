#!/usr/bin/env bash
# Copyright 2026 Infranet Technologies, PBC
# Author: Ashish Thakwani
# SPDX-License-Identifier: BUSL-1.1
set -euo pipefail

directory=/etc/stackhub-oauth
destination=$directory/broker.env
if (( EUID != 0 )); then
  printf '%s\n' 'Run with sudo bash setup-credentials.sh.' >&2
  exit 1
fi
if [[ -e $destination || -L $destination ]]; then
  printf '%s already exists; keeping its sealing key.\n' "$destination" >&2
  exit 1
fi

read -rp 'Google Web client ID: ' client_id
read -rsp 'Google Web client secret: ' client_secret
printf '\n'
if [[ ! $client_id =~ ^[0-9]+-[A-Za-z0-9_-]+\.apps\.googleusercontent\.com$ ||
      ! $client_secret =~ ^[A-Za-z0-9_-]+$ ]]; then
  printf '%s\n' 'Expected credentials from a Google Web application client.' >&2
  exit 1
fi

umask 077
install -d -m 0700 "$directory"
temporary=$(mktemp "$directory/.broker-env.XXXXXX")
trap 'rm -f "$temporary"' EXIT
seal_key=$(openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n')
printf 'GOOGLE_CLIENT_ID=%s\nGOOGLE_CLIENT_SECRET=%s\nINBOX_BROKER_SEAL_KEY=%s\n' \
  "$client_id" "$client_secret" "$seal_key" > "$temporary"
ln -T -- "$temporary" "$destination"
printf 'Credentials saved in %s (root only).\n' "$destination"
