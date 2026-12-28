package io.tokido.identity.engine.util;

import org.apiguardian.api.API;

import java.security.SecureRandom;
import java.util.Base64;
import java.util.function.Supplier;

/** Supplies unguessable opaque values: 256 random bits, base64url. */
@API(status = API.Status.INTERNAL, since = "0.9.0")
public final class RandomTokens implements Supplier<String> {

    private final SecureRandom random = new SecureRandom();

    @Override
    public String get() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
