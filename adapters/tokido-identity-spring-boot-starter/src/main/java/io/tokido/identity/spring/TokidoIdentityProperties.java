package io.tokido.identity.spring;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/** Configuration for the Tokido Identity starter. */
@ConfigurationProperties(prefix = "tokido.identity")
public class TokidoIdentityProperties {

    /** Issuer base URL; required. Drives all advertised endpoint URLs. */
    private String issuer;

    /** Opt-in to the ephemeral dev KeyStore. Never enable in production. */
    private boolean devKeys = false;

    /** Access-token lifetime; default one hour. */
    private Duration accessTokenTtl = Duration.ofHours(1);

    /** Access-token audience ({@code aud}); when unset, defaults to the issuer. */
    private String tokenAudience;

    /** ID-token lifetime. */
    private Duration idTokenTtl = Duration.ofMinutes(5);

    /** Authorization-code lifetime. */
    private Duration codeTtl = Duration.ofMinutes(1);

    /** Time the user has to log in. */
    private Duration interactionTtl = Duration.ofMinutes(15);

    /** Absolute lifetime of a login session. */
    private Duration sessionTtl = Duration.ofHours(8);

    /** Whether to register the built-in password login when a UserStore bean exists. */
    private boolean passwordLogin = true;

    /** User claims released by custom scopes, e.g. {@code scope-claims.roles=groups,department}. */
    private Map<String, Set<String>> scopeClaims = new LinkedHashMap<>();

    public Map<String, Set<String>> getScopeClaims() {
        return scopeClaims;
    }

    public void setScopeClaims(Map<String, Set<String>> scopeClaims) {
        this.scopeClaims = scopeClaims;
    }

    public Duration getIdTokenTtl() {
        return idTokenTtl;
    }

    public void setIdTokenTtl(Duration idTokenTtl) {
        this.idTokenTtl = idTokenTtl;
    }

    /** Stores in the application's database; needs {@code tokido-identity-jdbc}. */
    private final Jdbc jdbc = new Jdbc();

    public Jdbc getJdbc() {
        return jdbc;
    }

    /** Settings of the database stores. */
    public static class Jdbc {

        /** 32 bytes in Base64; encrypts the signing and cookie keys in the database. */
        private String masterKey;

        /** Create missing tables at startup. For production, put the DDL into your migrations instead. */
        private boolean createSchema;

        /** Keep users in the database, which enables user login. */
        private boolean users = true;

        /** Age at which signing and cookie keys are replaced. */
        private Duration rotateKeysAfter = Duration.ofDays(90);

        public String getMasterKey() {
            return masterKey;
        }

        public void setMasterKey(String masterKey) {
            this.masterKey = masterKey;
        }

        public boolean isCreateSchema() {
            return createSchema;
        }

        public void setCreateSchema(boolean createSchema) {
            this.createSchema = createSchema;
        }

        public boolean isUsers() {
            return users;
        }

        public void setUsers(boolean users) {
            this.users = users;
        }

        public Duration getRotateKeysAfter() {
            return rotateKeysAfter;
        }

        public void setRotateKeysAfter(Duration rotateKeysAfter) {
            this.rotateKeysAfter = rotateKeysAfter;
        }
    }

    /** How long after a login its refresh tokens work, however often they are used. */
    private Duration refreshTokenTtl = Duration.ofDays(30);

    public Duration getRefreshTokenTtl() {
        return refreshTokenTtl;
    }

    public void setRefreshTokenTtl(Duration refreshTokenTtl) {
        this.refreshTokenTtl = refreshTokenTtl;
    }

    public Duration getCodeTtl() {
        return codeTtl;
    }

    public void setCodeTtl(Duration codeTtl) {
        this.codeTtl = codeTtl;
    }

    public Duration getInteractionTtl() {
        return interactionTtl;
    }

    public void setInteractionTtl(Duration interactionTtl) {
        this.interactionTtl = interactionTtl;
    }

    public Duration getSessionTtl() {
        return sessionTtl;
    }

    public void setSessionTtl(Duration sessionTtl) {
        this.sessionTtl = sessionTtl;
    }

    public boolean isPasswordLogin() {
        return passwordLogin;
    }

    public void setPasswordLogin(boolean passwordLogin) {
        this.passwordLogin = passwordLogin;
    }

    public String getIssuer() {
        return issuer;
    }

    public void setIssuer(String issuer) {
        this.issuer = issuer;
    }

    public boolean isDevKeys() {
        return devKeys;
    }

    public void setDevKeys(boolean devKeys) {
        this.devKeys = devKeys;
    }

    public Duration getAccessTokenTtl() {
        return accessTokenTtl;
    }

    public void setAccessTokenTtl(Duration accessTokenTtl) {
        this.accessTokenTtl = accessTokenTtl;
    }

    public String getTokenAudience() {
        return tokenAudience;
    }

    public void setTokenAudience(String tokenAudience) {
        this.tokenAudience = tokenAudience;
    }
}
