package io.tokido.identity.http;

import io.tokido.identity.authn.InteractionView;
import io.tokido.identity.authn.LoginOption;
import org.apiguardian.api.API;

import java.util.List;
import java.util.Map;

/** Plain, accessible, script-free pages for the built-in views. Meant as a starting point. */
@API(status = API.Status.EXPERIMENTAL, since = "0.9.0")
public class DefaultInteractionRenderer implements InteractionRenderer {

    private static final Map<String, String> SCOPE_TEXT = Map.of(
            "openid", "Know who you are",
            "profile", "See your name and profile",
            "email", "See your email address",
            "address", "See your postal address",
            "phone", "See your phone number",
            "offline_access", "Stay connected when you are not using it");

    private static final Map<String, String> ERROR_TEXT = Map.of(
            "invalid_credentials", "The user name or password is not correct.",
            "federation_cancelled", "Sign-in was cancelled.",
            "federation_failed", "Sign-in with the other provider did not work. Please try again.",
            "no_account", "There is no account for you here.");

    @Override
    public String render(InteractionView view) {
        return switch (view.name()) {
            case "login" -> page("Sign in", loginHead(view) + passwordForm(view) + loginOptions(view));
            case "login_options" -> page("Sign in", loginHead(view) + loginOptions(view));
            case "consent" -> page("Allow access", consent(view));
            case "logout" -> page("Sign out", logout(view));
            case "logged_out" -> page("Signed out", "<h1>You are signed out</h1><p>You can close this page.</p>");
            case "error" -> page("Something went wrong", error(view));
            default -> throw new IllegalArgumentException("no page for view '" + view.name()
                    + "'; provide an InteractionRenderer that supports it");
        };
    }

    private static String loginHead(InteractionView view) {
        StringBuilder html = new StringBuilder();
        html.append("<h1>Sign in</h1><p>to continue to <strong>")
                .append(escape(view.client().clientName())).append("</strong></p>");
        if (view.error() != null) {
            html.append("<p class=\"error\" role=\"alert\">")
                    .append(escape(ERROR_TEXT.getOrDefault(view.error(), view.error())))
                    .append("</p>");
        }
        return html.toString();
    }

    private static String passwordForm(InteractionView view) {
        return formStart(view) + """
                <label for="username">User name</label>
                <input id="username" name="username" autocomplete="username" autocapitalize="none" required value="%s">
                <label for="password">Password</label>
                <input id="password" name="password" type="password" autocomplete="current-password" required>
                <button id="login" type="submit">Sign in</button></form>
                """.formatted(escape(view.model().get("username")));
    }

    private static String loginOptions(InteractionView view) {
        StringBuilder html = new StringBuilder();
        for (LoginOption option : view.loginOptions()) {
            html.append(formStart(view)).append("<button class=\"secondary\" type=\"submit\" name=\"")
                    .append(LoginOption.FIELD).append("\" value=\"").append(escape(option.stepId())).append("\">")
                    .append(escape(option.label())).append("</button></form>");
        }
        return html.toString();
    }

    private static String consent(InteractionView view) {
        StringBuilder html = new StringBuilder();
        html.append("<h1>Allow access?</h1><p><strong>").append(escape(view.client().clientName()))
                .append("</strong> asks to:</p><ul>");
        for (Object scope : (List<?>) view.model().get("scopes")) {
            html.append("<li>").append(escape(SCOPE_TEXT.getOrDefault(scope.toString(), scope.toString())))
                    .append("</li>");
        }
        return html.append("</ul><p>You are signed in as <strong>").append(escape(view.model().get("username")))
                .append("</strong>.</p>").append(formStart(view)).append("""
                <button id="allow" type="submit" name="consent" value="allow">Allow</button>
                <button id="deny" class="secondary" type="submit" name="consent" value="deny">Deny</button></form>
                """).toString();
    }

    private static String logout(InteractionView view) {
        return "<h1>Sign out?</h1><p>" + (view.client() == null ? "You are about to sign out here."
                : "<strong>" + escape(view.client().clientName()) + "</strong> asks to sign you out.")
                + " To stay signed in, close this page.</p>" + formStart(view)
                + "<button id=\"logout\" type=\"submit\">Sign out</button></form>";
    }

    private static String error(InteractionView view) {
        return "<h1>Something went wrong</h1><p role=\"alert\">" + escape(view.model().get("description"))
                + "</p><p><code>" + escape(view.error()) + "</code></p>";
    }

    /** Opening form tag with the action and CSRF token. */
    protected static String formStart(InteractionView view) {
        return "<form method=\"post\" action=\"" + escape(view.action()) + "\"><input type=\"hidden\" name=\""
                + InteractionView.CSRF_FIELD + "\" value=\"" + escape(view.csrfToken()) + "\">";
    }

    /** Wrap {@code body} in the page layout. {@code body} is inserted as is. */
    protected static String page(String title, String body) {
        return """
                <!DOCTYPE html>
                <html lang="en"><head><meta charset="utf-8">
                <meta name="viewport" content="width=device-width,initial-scale=1"><title>%s</title>
                <style>
                :root{color-scheme:light dark}
                body{font:16px/1.5 system-ui,sans-serif;margin:0;min-height:100vh;display:grid;place-items:center}
                main{width:min(22rem,100%% - 2rem);padding:2rem 0}
                h1{font-size:1.5rem;margin:0}label{display:block;margin:1rem 0 .25rem}
                input,button{font:inherit;box-sizing:border-box;width:100%%;padding:.6rem;border-radius:.4rem;border:1px solid #888}
                button{margin-top:1.25rem;background:#3949ab;color:#fff;border-color:#3949ab;cursor:pointer}
                button.secondary{margin-top:.75rem;background:transparent;color:inherit;border-color:#888}
                .error{border-left:4px solid #c62828;padding-left:.75rem}
                </style></head><body><main>%s</main></body></html>
                """.formatted(escape(title), body);
    }

    /** Escape for HTML text and quoted attributes; null becomes the empty string. */
    protected static String escape(Object value) {
        if (value == null) {
            return "";
        }
        return value.toString().replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }
}
