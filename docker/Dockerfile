# syntax=docker/dockerfile:1
# The control plane image (joshlove007/rigging). The agent has its own image (joshlove007/rigging-agent), built from
# docker/agent.Dockerfile.

# The SDK stage runs on the build machine's architecture and cross-publishes for the target.
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:11.0 AS build
ARG TARGETARCH
ARG VCS_REF=unknown
WORKDIR /src

# Project files first, so the restore layer is cached until a dependency changes.
COPY global.json Directory.Build.props Directory.Packages.props .editorconfig ./
COPY src/Rigging.Contracts/Rigging.Contracts.csproj src/Rigging.Contracts/
COPY src/Rigging.Web/Rigging.Web.csproj src/Rigging.Web/
RUN dotnet restore src/Rigging.Web/Rigging.Web.csproj -a "$TARGETARCH"

COPY src/ src/
RUN dotnet publish src/Rigging.Web/Rigging.Web.csproj -c Release -a "$TARGETARCH" --no-restore \
      -o /app -p:UseAppHost=false -p:SourceRevisionId="$VCS_REF" \
 && mkdir -p /data

# Ubuntu chiseled: no shell, no package manager, runs as the non-root "app" user.
FROM mcr.microsoft.com/dotnet/aspnet:11.0-resolute-chiseled
WORKDIR /app
COPY --from=build /app ./
COPY --from=build --chown=$APP_UID:$APP_UID /data /data

ENV ASPNETCORE_HTTP_PORTS=8080 \
    Rigging__DataPath=/data \
    DOTNET_gcServer=0
EXPOSE 8080
VOLUME ["/data"]
USER $APP_UID

HEALTHCHECK --interval=30s --timeout=6s --start-period=20s --retries=3 \
  CMD ["dotnet", "Rigging.Web.dll", "--healthcheck"]

ENTRYPOINT ["dotnet", "Rigging.Web.dll"]
