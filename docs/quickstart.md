# Quickstart

!!! note "Availability"
    `0.x` releases are staged on Maven Central by hand and may lag behind the GitHub release. If an
    artifact does not resolve, run `mvn install -DskipTests` from a checkout of the matching tag.

## 1. Add the dependencies

```xml
<dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>io.tokido</groupId>
      <artifactId>tokido-identity-bom</artifactId>
      <version>0.2.0</version>
      <type>pom</type>
      <scope>import</scope>
    </dependency>
  </dependencies>
</dependencyManagement>

<dependencies>
  <dependency>
    <groupId>io.tokido</groupId>
    <artifactId>tokido-identity-spring-boot-starter</artifactId>
  </dependency>
  <!-- In-memory stores and an ephemeral key. Development only. -->
  <dependency>
    <groupId>io.tokido</groupId>
    <artifactId>tokido-identity-dev</artifactId>
  </dependency>
</dependencies>
```

## 2. Configure the issuer

```yaml
tokido:
  identity:
    issuer: http://localhost:8080
    dev-keys: true   # ephemeral signing key; never in production
```

## 3. Register a client

```java
@Bean
ClientStore clientStore(SecretHasher hasher) {
    var store = new InMemoryClientStore(hasher);
    store.register("demo-client", "demo-secret",
            Set.of("client_credentials"), Set.of("read"),
            Set.of(ClientAuthenticationMethod.CLIENT_SECRET_BASIC));
    return store;
}
```

## 4. Get a token

```bash
curl -u demo-client:demo-secret -d grant_type=client_credentials -d scope=read \
  http://localhost:8080/token
```

A complete runnable application is in
[`examples/idp-spring`](https://github.com/tokido-io/tokido-identity/tree/main/examples/idp-spring).
