package io.tokido.identity.example;

import io.tokido.identity.event.EventListener;
import io.tokido.identity.event.IdentityEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/** Writes every event to the log. */
@Component
public class AuditLog implements EventListener {

    private static final Logger LOG = LoggerFactory.getLogger("audit");

    @Override
    public void onEvent(IdentityEvent event) {
        LOG.info("{}", event);
    }
}
