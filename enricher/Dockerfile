# syntax=docker/dockerfile:1
# Build context: repository root (needs ./data for reference files).
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY enricher/src/PulseGuard.Enricher/PulseGuard.Enricher.csproj enricher/src/PulseGuard.Enricher/
RUN dotnet restore enricher/src/PulseGuard.Enricher/PulseGuard.Enricher.csproj
COPY enricher/src/ enricher/src/
RUN dotnet publish enricher/src/PulseGuard.Enricher/PulseGuard.Enricher.csproj -c Release -o /out --no-restore

# Chiseled (distroless-style) runtime: no shell, no package manager, runs as non-root by default.
FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble-chiseled
WORKDIR /app
COPY --from=build /out ./
COPY data/geoip.csv data/threat_intel.csv data/noise_filters.json ./data/
ENV DATA_DIR=/app/data HTTP_URLS=http://0.0.0.0:8080 DOTNET_gcServer=1
USER $APP_UID
EXPOSE 8080
ENTRYPOINT ["dotnet", "PulseGuard.Enricher.dll"]
