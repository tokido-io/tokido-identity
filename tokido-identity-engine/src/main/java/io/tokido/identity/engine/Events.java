package io.tokido.identity.engine;

import io.tokido.identity.event.EventListener;
import io.tokido.identity.event.IdentityEvent;
import org.apiguardian.api.API;

import java.util.List;

/** Delivers events to listeners in order; a failing listener affects nobody else. */
@API(status = API.Status.INTERNAL, since = "0.9.0")
public final class Events {

    private static final System.Logger LOG = System.getLogger(Events.class.getName());

    private final List<EventListener> listeners;

    public Events(List<EventListener> listeners) {
        this.listeners = List.copyOf(listeners);
    }

    public void publish(IdentityEvent event) {
        for (EventListener listener : listeners) {
            try {
                listener.onEvent(event);
            } catch (RuntimeException e) {
                LOG.log(System.Logger.Level.WARNING, "event listener failed: " + listener.getClass().getName(), e);
            }
        }
    }
}
