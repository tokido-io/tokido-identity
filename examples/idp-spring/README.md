# Tokido Identity — Example IdP (Spring Boot)

A runnable IdP: discovery, JWKS, machine tokens and user login. Not published to Maven Central — build and run from
source.

## Run

```bash
mvn -pl examples/idp-spring -am spring-boot:run
```

## Try it

Discovery and JWKS:

```bash
curl http://localhost:8080/.well-known/openid-configuration
curl http://localhost:8080/jwks
```

### User login

| Client | Type | Redirect URI |
|---|---|---|
| `demo-spa` | public, PKCE | `http://localhost:9000/callback` |
| `demo-partner` | public, PKCE, asks for consent | `http://localhost:9000/callback` |
| `demo-web` / `demo-web-secret` | confidential, PKCE | `http://localhost:9000/callback` |

The user is `alice` / `password` (DEV ONLY). Open this URL; the challenge belongs to the RFC 7636 example verifier:

```
http://localhost:8080/authorize?client_id=demo-spa&response_type=code&scope=openid%20email&redirect_uri=http://localhost:9000/callback&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256
```

Log in. The browser ends at port 9000, where nothing needs to be listening; copy `code` from the address bar and
exchange it within a minute:

```bash
curl -d grant_type=authorization_code -d client_id=demo-spa -d code=CODE \
  -d redirect_uri=http://localhost:9000/callback \
  -d code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk http://localhost:8080/token
curl -H "Authorization: Bearer ACCESS_TOKEN" http://localhost:8080/userinfo
```

### Client credentials

The example registers a demo confidential client (`ExampleClientConfig`):

| Field | Value |
|-------|-------|
| `client_id` | `demo-client` |
| `client_secret` | `demo-secret` (DEV ONLY — well-known literal) |
| grant | `client_credentials` |
| scopes | `read`, `write` |
| auth methods | `client_secret_basic`, `client_secret_post` |

Request a token with **HTTP Basic** (`client_secret_basic`):

```bash
curl -u demo-client:demo-secret \
  -d grant_type=client_credentials \
  -d scope=read \
  http://localhost:8080/token
```

Or with credentials in the body (`client_secret_post`):

```bash
curl -d grant_type=client_credentials \
  -d client_id=demo-client \
  -d client_secret=demo-secret \
  -d 'scope=read write' \
  http://localhost:8080/token
```

Response (RFC 6749 §5.1), served with `Cache-Control: no-store`:

```json
{"access_token":"eyJ...","token_type":"Bearer","expires_in":3600,"scope":"read"}
```

Decode the access token (a signed JWS) — the payload carries `iss`, `sub`,
`client_id`, `iat`, `exp`, a unique `jti`, `scope`, and `aud`:

```bash
TOKEN=$(curl -s -u demo-client:demo-secret \
  -d grant_type=client_credentials -d scope=read http://localhost:8080/token \
  | sed -E 's/.*"access_token":"([^"]+)".*/\1/')
echo "$TOKEN" | cut -d. -f2 | base64 -d 2>/dev/null | python3 -m json.tool
```

The token is signed with the key published at `/jwks` (matching `kid`), so any
resource server can verify it against this issuer's JWKS.

Bad credentials return `401` with `WWW-Authenticate: Basic` (Basic) or `400`
(post), body `{"error":"invalid_client"}`. Requesting a scope the client is not
allowed returns `{"error":"invalid_scope"}`.

## On PostgreSQL

By default everything is in memory. The `postgres` profile stores clients, users, keys and tokens in a database,
so that logins survive a restart:

```bash
docker run -d -e POSTGRES_PASSWORD=postgres -p 5432:5432 postgres:17-alpine
mvn -pl examples/idp-spring -am spring-boot:run -Dspring-boot.run.profiles=postgres
```

`DB_URL`, `DB_USER`, `DB_PASSWORD` and `TOKIDO_MASTER_KEY` override the defaults.

## Configuration

See the [configuration guide](../../docs/guides/configuration.md).

The committed `dev-*.pem` files are a **dev-only** pinned key for reproducibility.
The demo client secrets and password are **dev-only** literals. Never use either in production.
