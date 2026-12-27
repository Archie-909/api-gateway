# API Gateway

A reactive API gateway built with Spring Cloud Gateway and Spring Security. It
validates Keycloak-issued JWTs, applies role-based access rules, and forwards
authorized requests to a backend service.

## Architecture

```text
Client -- bearer token --> API Gateway :8000 --> Backend :8080
                                |
                                +-- validates tokens using Keycloak
```

The gateway is an OAuth2 resource server. It does not handle login or issue
tokens; clients obtain access tokens from Keycloak separately.

## Implemented features

- Route matching for `/auth/**`, `/users/**`, `/admin/**`, and `/service/**`.
- JWT signature and issuer validation using Keycloak's public keys.
- Keycloak realm-role mapping from `realm_access.roles` to Spring Security
  authorities, such as `admin` to `ROLE_ADMIN`.
- Authentication required for routed requests; `/admin/**` additionally
  requires the `ADMIN` realm role.
- Integration tests using a local test issuer and generated signing keys.

## Technologies

- Java 17
- Spring Boot
- Spring Cloud Gateway with WebFlux
- Spring Security OAuth2 Resource Server
- Keycloak
- Gradle and JUnit

## Configuration

| Setting | Default |
| --- | --- |
| Gateway port | `8000` |
| Backend URI | `http://localhost:8080` |
| Keycloak issuer URI | `http://localhost:8180/realms/shop` |

Override the issuer URI when needed:

```powershell
$env:KEYCLOAK_ISSUER_URI = "http://localhost:8180/realms/shop"
```

The issuer must be reachable by the gateway and match the token's `iss` claim.
The gateway discovers Keycloak's public keys; it does not need the private
signing key. `JWT_SECRET` is not used.

## Run locally

1. Start Keycloak and configure the realm, client, users, and required realm
   roles. Configure the client for Authorization Code with PKCE and obtain an
   access token through Keycloak.
2. Start the backend on port `8080`.
3. Start the gateway:

   ```powershell
   .\gradlew.bat bootRun
   ```

4. Send a request with an access token:

   ```powershell
   curl.exe -H "Authorization: Bearer <access-token>" http://localhost:8000/users/
   ```

## Security behavior

| Path | Access |
| --- | --- |
| `/admin/**` | Authenticated caller with the `ADMIN` realm role |
| `/auth/**`, `/users/**`, `/service/**` | Authenticated caller |
| `/error`, `/actuator/health` | Permitted by security rules |

Permitting a path does not create an endpoint. In particular, Actuator must be
enabled separately for the health endpoint. Other paths require authentication
but may not have a matching gateway route.

The gateway does not explicitly configure JWT audience validation. Backend
security and protection against direct backend access must be considered
separately.

## Tests

```powershell
.\gradlew.bat test
```

The integration tests cover valid user and admin tokens, insufficient admin
permissions, missing tokens, invalid signatures, incorrect issuers, and expired
tokens. They do not require a running Keycloak instance.

## Planned work

- **Rate limiting:** control request volume.
- **Circuit breaker and fallback:** handle downstream service failures.

These features are planned and are not implemented yet.
