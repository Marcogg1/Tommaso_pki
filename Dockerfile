# Innovalift PKI Service — deploy artifact (spec section 11).
# Multi-stage: SDK build + test-less publish, then a minimal ASP.NET runtime
# image running as a non-root user.

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

COPY Directory.Build.props global.json ./
COPY src/Innovalift.Pki.Core/Innovalift.Pki.Core.csproj src/Innovalift.Pki.Core/
COPY src/Innovalift.Pki.Infrastructure/Innovalift.Pki.Infrastructure.csproj src/Innovalift.Pki.Infrastructure/
COPY src/Innovalift.Pki.Api/Innovalift.Pki.Api.csproj src/Innovalift.Pki.Api/
RUN dotnet restore src/Innovalift.Pki.Api/Innovalift.Pki.Api.csproj

COPY src/ src/
RUN dotnet publish src/Innovalift.Pki.Api/Innovalift.Pki.Api.csproj \
    --configuration Release \
    --no-restore \
    --output /app/publish

# Base image MUST stay non-Alpine: the alpine variants set
# DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=true and ship without ICU, which
# breaks Microsoft.Data.SqlClient's Entra ID authentication
# ("en-us is an invalid culture identifier"). Debian-based aspnet includes ICU.
FROM mcr.microsoft.com/dotnet/aspnet:10.0 AS runtime
WORKDIR /app
COPY --from=build /app/publish .

# Non-root (the aspnet image ships the 'app' user).
USER app
EXPOSE 8080
ENV ASPNETCORE_URLS=http://+:8080

ENTRYPOINT ["dotnet", "Innovalift.Pki.Api.dll"]
