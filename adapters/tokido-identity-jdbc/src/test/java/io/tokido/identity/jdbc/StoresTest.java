package io.tokido.identity.jdbc;

import io.tokido.identity.authn.Authentication;
import io.tokido.identity.client.ClientStore;
import io.tokido.identity.client.RegisteredClient;
import io.tokido.identity.consent.Consent;
import io.tokido.identity.consent.ConsentStore;
import io.tokido.identity.grant.AuthorizationCode;
import io.tokido.identity.grant.GrantStore;
import io.tokido.identity.grant.Redemption;
import io.tokido.identity.grant.RefreshToken;
import io.tokido.identity.key.EncryptionKeyStore;
import io.tokido.identity.key.KeyStore;
import io.tokido.identity.key.VerificationKey;
import io.tokido.identity.test.ClientStoreContract;
import io.tokido.identity.test.ConsentStoreContract;
import io.tokido.identity.test.EncryptionKeyStoreContract;
import io.tokido.identity.test.GrantStoreContract;
import io.tokido.identity.test.KeyStoreContract;
import io.tokido.identity.test.UserStoreContract;
import io.tokido.identity.user.User;
import io.tokido.identity.user.UserStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import javax.sql.DataSource;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatIllegalStateException;

/** Everything a database must get right; one subclass per database. */
abstract class StoresTest {

    static final SecretKey MASTER = new SecretKeySpec(new byte[32], "AES");

    /** The database, with the schema in place. */
    abstract DataSource db();

    static final class MovingClock extends Clock {
        Instant now = Instant.parse("2026-06-26T00:00:00Z");

        @Override public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override public Instant instant() {
            return now;
        }
    }

    final MovingClock clock = new MovingClock();

    @BeforeEach
    void emptyTables() {
        for (String table : List.of("client", "user", "code", "refresh_token", "revoked_grant",
                "revoked_access_token", "consent", "key")) {
            new Jdbc(db()).update("delete from tokido_" + table);
        }
    }

    @Nested class Clients extends ClientStoreContract {
        @Override protected ClientStore storeWith(RegisteredClient... clients) {
            JdbcClientStore store = new JdbcClientStore(db());
            List.of(clients).forEach(store::save);
            return store;
        }

        @Test void every_field_survives_and_saving_replaces() {
            JdbcClientStore store = new JdbcClientStore(db());
            RegisteredClient client = RegisteredClient.builder("spa").clientName("Ünï \"app\"")
                    .redirectUris("https://a.example/cb?x=1", "https://b.example/cb")
                    .postLogoutRedirectUris("https://a.example/bye").grantTypes("authorization_code")
                    .scopes("openid", "email").requireConsent(true).build();
            store.save(client);
            assertThat(store.findById("spa")).contains(client);
            RegisteredClient changed = RegisteredClient.builder("spa").build();
            store.save(changed);
            assertThat(store.findById("spa")).contains(changed);
            JdbcConsentStore consents = new JdbcConsentStore(db());
            consents.save(new Consent("s1", "spa", Set.of("openid"), clock.now));
            JdbcGrantStore grants = new JdbcGrantStore(db(), clock);
            grants.saveRefreshToken(new RefreshToken("r-spa", "g", "spa", Set.of(),
                    new Authentication("s1", clock.now, null, Set.of()), clock.now, clock.now.plusSeconds(60)));
            store.delete("spa");
            assertThat(store.findById("spa")).isEmpty();
            assertThat(consents.find("s1", "spa")).isEmpty();
            assertThat(grants.findRefreshToken("r-spa")).isEmpty();
        }
    }

    @Nested class Users extends UserStoreContract {
        @Override protected UserStore storeWith(User... users) {
            JdbcUserStore store = new JdbcUserStore(db());
            List.of(users).forEach(store::save);
            return store;
        }

        @Test void usernames_are_unique_and_users_can_be_deleted() {
            JdbcUserStore store = new JdbcUserStore(db());
            store.save(new User("s1", "alice", null, true, Map.of()));
            assertThatIllegalStateException().isThrownBy(
                    () -> store.save(new User("s2", "alice", null, true, Map.of())));
            store.save(new User("s1", "alice2", null, true, Map.of()));
            assertThat(store.findByUsername("alice")).isEmpty();
            JdbcConsentStore consents = new JdbcConsentStore(db());
            consents.save(new Consent("s1", "c", Set.of("openid"), clock.now));
            JdbcGrantStore grants = new JdbcGrantStore(db(), clock);
            grants.saveRefreshToken(new RefreshToken("r-del", "g", "c", Set.of(),
                    new Authentication("s1", clock.now, null, Set.of()), clock.now, clock.now.plusSeconds(60)));
            store.updateClaims("s1", Map.of("name", "A"));
            assertThat(store.findBySubject("s1")).contains(new User("s1", "alice2", null, true, Map.of("name", "A")));
            store.delete("s1");
            assertThat(grants.findRefreshToken("r-del")).isEmpty();
            assertThat(store.findBySubject("s1")).isEmpty();
            assertThat(consents.find("s1", "c")).isEmpty();
        }
    }

    @Nested class Consents extends ConsentStoreContract {
        @Override protected ConsentStore createConsentStore() {
            return new JdbcConsentStore(db());
        }
    }

    @Nested class Grants extends GrantStoreContract {
        private final Authentication alice = new Authentication("s1", clock.now, null, Set.of());

        @Override protected GrantStore createGrantStore() {
            return new JdbcGrantStore(db(), clock);
        }

        private AuthorizationCode code(String hash) {
            return new AuthorizationCode(hash, "g-" + hash, "c", "https://a.example/cb", Set.of(), null, null, alice,
                    clock.now, clock.now.plusSeconds(60));
        }

        @Test void old_entries_are_deleted_but_revocations_outlive_refresh_tokens() {
            JdbcGrantStore store = new JdbcGrantStore(db(), clock);
            store.saveCode(code("old"));
            store.saveRefreshToken(new RefreshToken("r", "g-r", "c", Set.of(), alice, clock.now,
                    clock.now.plus(Duration.ofDays(30))));
            store.revokeGrant("g-r", clock.now);
            store.revokeGrant("g-old", clock.now);
            store.revokeAccessToken("jti", clock.now.plusSeconds(3600));

            clock.now = clock.now.plus(Duration.ofDays(2));
            store.saveCode(code("new")); // triggers the cleanup
            assertThat(store.redeemCode("old")).isInstanceOf(Redemption.Unknown.class);
            assertThat(store.redeemCode("new")).isInstanceOf(Redemption.Redeemed.class);
            assertThat(store.isAccessTokenRevoked("jti")).isFalse();
            assertThat(store.isGrantRevoked("g-old")).isFalse();
            assertThat(store.isGrantRevoked("g-r")).isTrue();
            assertThat(store.findRefreshToken("r")).isPresent();

            clock.now = clock.now.plus(Duration.ofDays(30));
            store.purge();
            assertThat(store.findRefreshToken("r")).isEmpty();
            assertThat(store.isGrantRevoked("g-r")).isFalse();
        }
    }

    @Nested class SigningKeys extends KeyStoreContract {
        @Override protected KeyStore createKeyStore() {
            return new JdbcKeyStore(db(), MASTER, clock);
        }

        private List<String> published(KeyStore store) {
            return store.verificationKeys().stream().map(VerificationKey::kid).toList();
        }

        @Test void instances_and_restarts_share_the_key() throws Exception {
            try (ExecutorService pool = Executors.newFixedThreadPool(4)) {
                List<Callable<String>> starts = IntStream.range(0, 4)
                        .<Callable<String>>mapToObj(i -> () -> createKeyStore().currentSigningKey().kid()).toList();
                Set<String> kids = new java.util.HashSet<>();
                for (var start : pool.invokeAll(starts)) {
                    kids.add(start.get());
                }
                assertThat(kids).hasSize(1);
            }
        }

        @Test void new_key_is_published_before_use_and_the_old_one_retired_later() {
            KeyStore store = createKeyStore();
            KeyStore other = createKeyStore();
            String first = store.currentSigningKey().kid();
            assertThat(other.currentSigningKey().kid()).isEqualTo(first);

            clock.now = clock.now.plus(Duration.ofDays(90));
            assertThat(store.currentSigningKey().kid()).isEqualTo(first);
            assertThat(published(store)).hasSize(2).isEqualTo(published(other));
            String second = published(store).get(1);

            clock.now = clock.now.plus(Duration.ofHours(1));
            assertThat(store.currentSigningKey().kid()).isEqualTo(second);
            assertThat(published(store)).containsExactly(first, second);

            clock.now = clock.now.plus(Duration.ofDays(1));
            assertThat(published(store)).containsExactly(second);
            assertThat(published(createKeyStore())).containsExactly(second);
        }

        @Test void material_is_encrypted_and_bound_to_the_master_key() {
            String kid = createKeyStore().currentSigningKey().kid();
            byte[] other = new byte[32];
            other[0] = 1;
            assertThatIllegalStateException().isThrownBy(() -> new JdbcKeyStore(db(), new SecretKeySpec(other, "AES"),
                    clock).currentSigningKey()).withMessageContaining("another master key");
            new Jdbc(db()).update("update tokido_key set kid = 'swapped' where kid = ?", kid);
            assertThatIllegalStateException().isThrownBy(() -> createKeyStore().currentSigningKey());
            assertThatIllegalArgumentException().isThrownBy(
                    () -> new JdbcKeyStore(db(), new SecretKeySpec(new byte[16], "AES"), clock));
        }
    }

    @Nested class EncryptionKeys extends EncryptionKeyStoreContract {
        @Override protected EncryptionKeyStore createEncryptionKeyStore() {
            return new JdbcEncryptionKeyStore(db(), MASTER, clock);
        }

        @Test void is_independent_of_the_signing_key() {
            assertThat(createEncryptionKeyStore().currentEncryptionKey())
                    .isEqualTo(createEncryptionKeyStore().currentEncryptionKey());
            new JdbcKeyStore(db(), MASTER, clock).currentSigningKey();
            assertThat(createEncryptionKeyStore().decryptionKeys()).hasSize(1);
        }
    }

    @Test
    void creating_the_schema_again_changes_nothing() {
        new JdbcClientStore(db()).save(RegisteredClient.builder("c").build());
        JdbcSchema.create(db());
        assertThat(new JdbcClientStore(db()).findById("c")).isPresent();
    }
}
