package io.tokido.identity.test;

import io.tokido.identity.user.User;
import io.tokido.identity.user.UserStore;

import java.util.List;
import java.util.Optional;

class UserStoreContractSelfTest extends UserStoreContract {

    @Override
    protected UserStore storeWith(User... users) {
        return new UserStore() {
            @Override public Optional<User> findBySubject(String subject) {
                return List.of(users).stream().filter(u -> u.subject().equals(subject)).findFirst();
            }

            @Override public Optional<User> findByUsername(String username) {
                return List.of(users).stream().filter(u -> u.username().equals(username)).findFirst();
            }
        };
    }
}
