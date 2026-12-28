package io.tokido.identity.engine.util;

import org.apiguardian.api.API;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;

/** SHA-256 helpers in the encodings OAuth and OpenID Connect use. */
@API(status = API.Status.INTERNAL, since = "0.9.0")
public final class Hashes {

    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

    private Hashes() {
    }

    /** base64url(SHA-256(value)): stored form of codes and refresh tokens, and the PKCE S256 transform. */
    public static String sha256(String value) {
        return B64.encodeToString(digest(value));
    }

    /** base64url of the left half of SHA-256: {@code at_hash} for RS256 (OpenID Connect Core §3.1.3.6). */
    public static String leftHalfSha256(String value) {
        return B64.encodeToString(Arrays.copyOf(digest(value), 16));
    }

    /** Constant-time string comparison. */
    public static boolean equal(String a, String b) {
        return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] digest(String value) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
