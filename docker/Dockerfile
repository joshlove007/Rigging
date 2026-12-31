# syntax=docker/dockerfile:1
# The control plane image (joshlove007/rigging). The agent has its own image (joshlove007/rigging-agent), built from
# docker/agent.Dockerfile.

# The SDK stage runs on the build machine's architecture and cross-publishes for the target.
FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:11.0 AS build
ARG TARGETARCH
ARG VCS_REF=unknown
WORKDIR /src

# The shared OwnWaters library is a git submodule; stop here with the fix if it isn't checked out.
RUN --mount=type=bind,source=external,target=/tmp/external \
    test -d /tmp/external/OwnWaters/src || (echo "Run git submodule update --init" && exit 1)

# Project files first, so the restore layer is cached until a dependency changes.
COPY global.json Directory.Build.props Directory.Packages.props .editorconfig ./
COPY src/Rigging.Contracts/Rigging.Contracts.csproj src/Rigging.Contracts/
COPY src/Rigging.Web/Rigging.Web.csproj src/Rigging.Web/
# The library builds by its own rules and package versions (the nearest Directory files).
COPY external/OwnWaters/Directory.Build.props external/OwnWaters/Directory.Build.targets \
     external/OwnWaters/Directory.Packages.props external/OwnWaters/global.json external/OwnWaters/.editorconfig \
     external/OwnWaters/
COPY external/OwnWaters/src/OwnWaters.UI/OwnWaters.UI.csproj external/OwnWaters/src/OwnWaters.UI/packages.lock.json \
     external/OwnWaters/src/OwnWaters.UI/
RUN dotnet restore src/Rigging.Web/Rigging.Web.csproj -a "$TARGETARCH"

COPY src/ src/
COPY external/OwnWaters/src/ external/OwnWaters/src/
RUN dotnet publish src/Rigging.Web/Rigging.Web.csproj -c Release -a "$TARGETARCH" --no-restore \
      -o /app -p:UseAppHost=false -p:SourceRevisionId="$VCS_REF" \
 && mkdir -p /data

# The native OpenLDAP client library, for AD/LDAP sign-in (as HomePort adds it).
FROM --platform=$BUILDPLATFORM ubuntu:26.04 AS slices
ARG TARGETARCH
ARG BUILDARCH
ARG CHISEL_VERSION=v1.5.1
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
 && base="https://github.com/canonical/chisel/releases/download/${CHISEL_VERSION}/chisel_${CHISEL_VERSION}_linux_${BUILDARCH}.tar.gz" \
 && curl -fsSL -o /tmp/chisel.tgz "$base" && curl -fsSL -o /tmp/chisel.tgz.sha384 "$base.sha384" \
 && cd /tmp && echo "$(cut -d' ' -f1 chisel.tgz.sha384)  chisel.tgz" | sha384sum -c - \
 && tar -xzf /tmp/chisel.tgz -C /usr/local/bin chisel \
 && mkdir /rootfs \
 && chisel cut --arch "$TARGETARCH" --release ubuntu-26.04 --root /rootfs libldap2_libs

# Ubuntu chiseled: no shell, no package manager, runs as the non-root "app" user.
FROM mcr.microsoft.com/dotnet/aspnet:11.0-resolute-chiseled
# Which OwnWaters library commit this image was built with (the submodule pointer), and its release tag if it has one,
# which the System page shows.
ARG LIB_REF=unknown
ARG LIB_TAG=
LABEL io.github.joshlove007.ownwaters.revision="$LIB_REF"
ENV OWNWATERS_LIB_TAG="$LIB_TAG"
COPY --from=slices /rootfs/ /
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
