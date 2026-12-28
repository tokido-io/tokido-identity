package io.tokido.identity.event;

import org.apiguardian.api.API;

/**
 * Plugin SPI for audit logs, metrics and alerts. Listeners run in registration order on the request thread, so hand
 * slow work to another thread. An exception is logged and does not affect the request or other listeners.
 */
@API(status = API.Status.EXPERIMENTAL, since = "0.6.0")
@FunctionalInterface
public interface EventListener {

    void onEvent(IdentityEvent event);
}
