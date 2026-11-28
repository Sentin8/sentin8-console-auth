# SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
# SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
# SPDX-License-Identifier: Apache-2.0
#
# Runtime image for the console forward-auth front.
#
# The BINARY is built on the host (`make infra-pgadmin` builds it) and mounted
# in, matching the platform's appliance pattern: this crate pins the SDK from
# git, so an in-image build would re-fetch a whole workspace on every tag
# bump. The image carries only the runtime: CA roots and a healthcheck tool.
FROM debian:trixie-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates wget \
 && rm -rf /var/lib/apt/lists/*
USER 1000:1000
EXPOSE 5051
ENTRYPOINT ["/usr/local/bin/sentin8-console-auth"]
