# Conformance

Every pull request runs the OpenID Foundation
[conformance suite](https://gitlab.com/openid/conformance-suite), plan `oidcc-basic-certification-test-plan`, against
the example IdP.

Result for 0.3.0 with suite 5.3.6, 35 modules, **no failures**:

| Result | Modules | |
|---|---|---|
| Passed | 27 | |
| Review | 4 | Passed, and a person must look at a screenshot (login page shown again, error page shown) |
| Warning | 2 | `acr_values` and the `claims` parameter are optional and not supported |
| Skipped | 2 | Request objects and refresh tokens are not offered |

The Foundation accepts all four results for certification. **Tokido Identity is not certified yet**; that is planned
for 1.0.

## Run it yourself

Needs Docker on Linux:

```bash
mvn install -DskipTests
mvn -pl tokido-identity-conformance -Poidf-conformance verify
```

The build fails if any module fails that is not listed in
[`known-gaps.json`](https://github.com/tokido-io/tokido-identity/blob/main/tokido-identity-conformance/src/test/resources/known-gaps.json),
and also if a listed one passes.
