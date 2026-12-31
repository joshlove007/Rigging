# syntax=docker/dockerfile:1
# The agent image (joshlove007/rigging-agent): the small read-only process that holds a host's Docker socket.
#
# It runs as the chiseled image's non-root "app" user. To read the socket, give it the socket's group instead of
# running it as root:
#   docker run --rm -v /var/run/docker.sock:/var/run/docker.sock:ro \
#     --group-add "$(stat -c %g /var/run/docker.sock)" joshlove007/rigging-agent inventory
# (On Docker Desktop the socket belongs to root's group, so that's --group-add 0.)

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
COPY --from=build --chown=$APP_UID:$APP_UID --chmod=700 /state-dir /state

ENV DOTNET_gcServer=0
USER $APP_UID

ENTRYPOINT ["dotnet", "rigging-agent.dll"]
