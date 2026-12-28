package io.tokido.identity.http;

import org.apiguardian.api.API;

/** The HTTP status codes the protocol layer emits. */
@API(status = API.Status.EXPERIMENTAL, since = "0.1.0")
public enum HttpStatus {
    OK(200), NO_CONTENT(204), SEE_OTHER(303), BAD_REQUEST(400), UNAUTHORIZED(401), FORBIDDEN(403), NOT_FOUND(404),
    METHOD_NOT_ALLOWED(405), NOT_IMPLEMENTED(501), SERVER_ERROR(500);

    private final int code;

    HttpStatus(int code) {
        this.code = code;
    }

    public int code() {
        return code;
    }
}
