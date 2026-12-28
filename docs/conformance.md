# Conformance

Every pull request runs the OpenID Foundation
[conformance suite](https://gitlab.com/openid/conformance-suite), plans `oidcc-basic-certification-test-plan`,
`oidcc-config-certification-test-plan` and `oidcc-rp-initiated-logout-certification-test-plan`, against the example IdP.

Result for 0.10.0 with suite 5.3.6, 47 modules, **no failures and no warnings**:

| Result | Modules | |
|---|---|---|
| Passed | 34 | |
| Review | 12 | Passed, and a person must look at a screenshot (login, error or logout page shown) |
| Skipped | 1 | Request objects are not offered |

The Foundation accepts all three results for certification. **Tokido Identity is not certified yet**; that is the
last step before 1.0.

## Mandatory features

What [OpenID Connect Core §15.1](https://openid.net/specs/openid-connect-core-1_0.html#ImplementationConsiderations)
requires of every provider:

| Feature | Support |
|---|---|
| ID tokens signed with RS256 | Yes |
| `prompt` | `none`, `login` and `consent`; `select_account` shows the login page |
| `display` | Accepted; the pages adapt to the screen by themselves |
| `ui_locales`, `claims_locales` | Accepted. Login steps can read `ui_locales`; the built-in pages are in English |
| `auth_time` | In every ID token |
| `max_age` | Enforced |
| `acr_values` | See [authentication levels](guides/login.md#authentication-levels) |

## Run it yourself

Needs Docker on Linux:

```bash
mvn install -DskipTests
mvn -pl tokido-identity-conformance -Poidf-conformance verify
```

The build fails if any module fails that is not listed in
[`known-gaps.json`](https://github.com/tokido-io/tokido-identity/blob/main/tokido-identity-conformance/src/test/resources/known-gaps.json),
and also if a listed one passes.
