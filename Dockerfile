# Copyright 2026 Infranet Technologies, PBC
# Author: Ashish Thakwani
# SPDX-License-Identifier: BUSL-1.1
FROM node:24-alpine@sha256:0b019592717d952c939500c73f855a8441f7b6d0b9ad4b4cdcaf086c7de477c4
WORKDIR /app
COPY --chown=node:node server.mjs .
COPY LICENSE LICENSE-MPL /usr/share/licenses/oauth-broker/
ENV INBOX_BROKER_DROP_USER=node
EXPOSE 8080
CMD ["node", "/app/server.mjs"]
