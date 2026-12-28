package io.tokido.identity.example;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

@SpringBootTest
class IdpApplicationTest {

    private MockMvc mvc;

    @BeforeEach
    void setUp(@Autowired WebApplicationContext context) {
        mvc = MockMvcBuilders.webAppContextSetup(context).build();
    }

    @Test
    void discovery_and_jwks_have_stable_kid() throws Exception {
        String kid = com.jayway.jsonpath.JsonPath.read(
                mvc.perform(get("/jwks")).andReturn().getResponse().getContentAsString(),
                "$.keys[0].kid");
        // kid is pinned via the committed PEM, so it is stable and well-known.
        mvc.perform(get("/.well-known/openid-configuration")).andExpect(status().isOk());
        org.assertj.core.api.Assertions.assertThat(kid).isEqualTo("example-dev-key");
    }

    @Test
    void custom_grant_works_like_a_built_in_one() throws Exception {
        String basic = "Basic " + Base64.getEncoder()
                .encodeToString("demo-client:demo-secret".getBytes(StandardCharsets.UTF_8));
        mvc.perform(get("/.well-known/openid-configuration"))
                .andExpect(jsonPath("$.grant_types_supported").value(org.hamcrest.Matchers.hasItem("urn:example:api-key")));
        String token = com.jayway.jsonpath.JsonPath.read(mvc.perform(post("/token").header("Authorization", basic)
                        .param("grant_type", "urn:example:api-key").param("api_key", "demo-api-key"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString(), "$.access_token");
        org.assertj.core.api.Assertions.assertThat(new String(Base64.getUrlDecoder().decode(token.split("[.]")[1]),
                StandardCharsets.UTF_8)).contains("\"sub\":\"customer-42\"");
        mvc.perform(post("/token").header("Authorization", basic).param("grant_type", "urn:example:api-key")
                .param("api_key", "wrong")).andExpect(jsonPath("$.error").value("invalid_grant"));
    }

    @Test
    void demo_client_receives_a_signed_scoped_token() throws Exception {
        String basic = "Basic " + Base64.getEncoder()
                .encodeToString("demo-client:demo-secret".getBytes(StandardCharsets.UTF_8));
        mvc.perform(post("/token")
                        .header("Authorization", basic)
                        .param("grant_type", "client_credentials")
                        .param("scope", "read"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.token_type").value("Bearer"))
                .andExpect(jsonPath("$.scope").value("read"))
                .andExpect(jsonPath("$.access_token").isNotEmpty());
    }
}
