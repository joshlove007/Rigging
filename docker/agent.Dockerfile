# syntax=docker/dockerfile:1
# The agent image (joshlove007/rigging-agent): the small read-only process that holds a host's Docker socket.
#
# It runs as the chiseled image's non-root "app" user. To read the socket, give it the socket's group instead of
# running it as root:
#   docker run --rm -v /var/run/docker.sock:/var/run/docker.sock:ro \
#     --group-add "$(stat -c %g /var/run/docker.sock)" joshlove007/rigging-agent inventory
# (On Docker Desktop the socket belongs to root's group, so that's --group-add 0.)

# Docker Compose, which the agent runs to recreate an app's containers (docs/design-host-control.md A.1): the one static
# binary of Docker's release, pinned, and refused by the build if its checksum differs. Dependabot doesn't see these
# lines: to update, take the new release's two linux checksums.
FROM scratch AS compose-amd64
ADD --checksum=sha256:cf2713394ca63900da5d00e0be12045634cea93a504e1ab2f2ae24eed7f2d359 --chmod=755 \
    https://github.com/docker/compose/releases/download/v5.8.1/docker-compose-linux-x86_64 /docker-compose
FROM scratch AS compose-arm64
ADD --checksum=sha256:e169103deb35aa6633a78eca0a2a0658275d573dd689a33c839c71badfa00cce --chmod=755 \
    https://github.com/docker/compose/releases/download/v5.8.1/docker-compose-linux-aarch64 /docker-compose
FROM compose-${TARGETARCH} AS compose

# The SDK stage runs on the build machine's architecture and cross-publishes for the target.
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:11.0 AS build
ARG TARGETARCH
ARG VCS_REF=unknown
WORKDIR /src

# The state folder, so a new named volume mounted there starts out owned by the agent's user.
RUN mkdir /state-dir

# Project files first, so the restore layer is cached until a dependency changes.
COPY global.json Directory.Build.props Directory.Packages.props .editorconfig ./
COPY src/Rigging.Contracts/Rigging.Contracts.csproj src/Rigging.Contracts/
COPY src/Rigging.Agent/Rigging.Agent.csproj src/Rigging.Agent/
RUN dotnet restore src/Rigging.Agent/Rigging.Agent.csproj -a "$TARGETARCH"

COPY src/Rigging.Contracts/ src/Rigging.Contracts/
COPY src/Rigging.Agent/ src/Rigging.Agent/
RUN dotnet publish src/Rigging.Agent/Rigging.Agent.csproj -c Release -a "$TARGETARCH" --no-restore \
      -o /app -p:UseAppHost=false -p:SourceRevisionId="$VCS_REF"

# Ubuntu chiseled: no shell, no package manager, runs as the non-root "app" user.
FROM mcr.microsoft.com/dotnet/runtime:11.0-resolute-chiseled
WORKDIR /app
COPY --from=build /app ./
COPY --from=compose /docker-compose /usr/local/bin/docker-compose
# The licence and notices go with the binaries (Apache-2.0 section 4).
COPY LICENSE NOTICE ./
COPY --from=build --chown=$APP_UID:$APP_UID --chmod=700 /state-dir /state

ENV DOTNET_gcServer=0
USER $APP_UID

ENTRYPOINT ["dotnet", "rigging-agent.dll"]
