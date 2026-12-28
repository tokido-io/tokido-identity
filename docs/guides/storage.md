# Database storage

`tokido-identity-jdbc` keeps clients, users, grants, consent and keys in your SQL database, shared by all instances of
your application. It is tested on PostgreSQL.

## Set up

Add the module next to the starter and remove `tokido-identity-dev`:

```xml
<dependency>
  <groupId>io.tokido</groupId>
  <artifactId>tokido-identity-jdbc</artifactId>
</dependency>
```

You also need a `DataSource`, e.g. from `spring-boot-starter-jdbc` or `spring-boot-starter-data-jpa`, and a master key.
The master key encrypts the signing and cookie keys in the database; create it with `openssl rand -base64 32` and pass
it like any other secret:

```yaml
tokido:
  identity:
    jdbc:
      master-key: ${TOKIDO_MASTER_KEY}
```

Copy
[`schema.sql`](https://github.com/tokido-io/tokido-identity/blob/main/adapters/tokido-identity-jdbc/src/main/resources/io/tokido/identity/jdbc/schema.sql)
into your Flyway or Liquibase migrations. For development, `tokido.identity.jdbc.create-schema: true` creates missing
tables and columns at startup.

**Upgrading from 0.9**: run the `alter table` statements at the end of `schema.sql` before starting 0.10. Instances
of 0.9 keep working with the new columns, but they ignore the `claims` parameter, lose it when they refresh a token, and
have no `/end_session`. Let clients use these only once every instance runs 0.10.

## Clients and users

```java
@Bean
ApplicationRunner registerApp(JdbcClientStore clients) {
    return args -> clients.save(RegisteredClient.builder("shop")
            .redirectUris("https://shop.example.com/callback")
            .grantTypes("authorization_code")
            .scopes("openid", "email")
            .build());
}
```

`JdbcUserStore` works the same way. If you already have a user table, define your own `UserStore` bean instead; the
other stores stay in place. For a provider without user login, set `tokido.identity.jdbc.users: false`.

## Keys

Keys are created on first use and replaced every 90 days (`tokido.identity.jdbc.rotate-keys-after`). A new key is
published an hour before it is used, and the old one is accepted until everything made with it has expired.

If the master key is lost or leaked, **stop all instances first**; one that still runs would write keys with the old master
key again. Then set a new master key and delete all rows of `tokido_key`. New keys are created at the next
start, so users must log in again and access tokens already issued stop working.

## Cleanup

Expired codes, tokens and revocations are deleted automatically about once an hour.

## Without Spring

Every store takes a `DataSource`:

```java
SecretKey master = new SecretKeySpec(Base64.getDecoder().decode(masterKey), "AES");
builder.clientStore(new JdbcClientStore(dataSource))
        .userStore(new JdbcUserStore(dataSource))
        .grantStore(new JdbcGrantStore(dataSource, clock))
        .consentStore(new JdbcConsentStore(dataSource))
        .keyStore(new JdbcKeyStore(dataSource, master, clock))
        .encryptionKeyStore(new JdbcEncryptionKeyStore(dataSource, master, clock));
```
