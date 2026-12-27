package com.portfolio.api_gateway;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class KeycloakAuthenticationTests {

    private static final RSAKey SIGNING_KEY;
    private static final RSAKey OTHER_KEY;
    private static final HttpServer ISSUER;
    private static final String ISSUER_URI;

    static {
        try {
            SIGNING_KEY = new RSAKeyGenerator(2048).keyID("test-key").generate();
            OTHER_KEY = new RSAKeyGenerator(2048).keyID("test-key").generate();
            ISSUER = HttpServer.create(new InetSocketAddress("localhost", 0), 0);
            ISSUER_URI = "http://localhost:" + ISSUER.getAddress().getPort() + "/realms/shop";
            ISSUER.createContext("/realms/shop/.well-known/openid-configuration", exchange -> {
                byte[] body = ("{\"issuer\":\"" + ISSUER_URI + "\",\"jwks_uri\":\""
                        + ISSUER_URI + "/certs\"}").getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, body.length);
                try (var response = exchange.getResponseBody()) {
                    response.write(body);
                }
            });
            ISSUER.createContext("/realms/shop/certs", exchange -> {
                byte[] body = ("{\"keys\":[" + SIGNING_KEY.toPublicJWK().toJSONString() + "]}")
                        .getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, body.length);
                try (var response = exchange.getResponseBody()) {
                    response.write(body);
                }
            });
            ISSUER.createContext("/", exchange -> {
                exchange.sendResponseHeaders(200, -1);
                exchange.close();
            });
            ISSUER.start();
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    @Value("${local.server.port}")
    private int port;

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.security.oauth2.resourceserver.jwt.issuer-uri", () -> ISSUER_URI);
        registry.add("spring.cloud.gateway.server.webflux.routes[0].id", () -> "test-backend");
        registry.add("spring.cloud.gateway.server.webflux.routes[0].uri",
                () -> "http://localhost:" + ISSUER.getAddress().getPort());
        registry.add("spring.cloud.gateway.server.webflux.routes[0].predicates[0]",
                () -> "Path=/users/**,/admin/**");
    }

    @AfterAll
    static void stopIssuer() {
        ISSUER.stop(0);
    }

    @Test
    void acceptsValidTokenAndRequiresAdminRole() throws Exception {
        String user = token(SIGNING_KEY, ISSUER_URI, Instant.now().plusSeconds(300), List.of("user"));
        String admin = token(SIGNING_KEY, ISSUER_URI, Instant.now().plusSeconds(300), List.of("admin"));

        assertEquals(200, request("/users/1", user));
        assertEquals(403, request("/admin/users", user));
        assertEquals(200, request("/admin/users", admin));
    }

    @Test
    void rejectsMissingInvalidAndExpiredTokens() throws Exception {
        assertEquals(401, request("/users/1", null));
        assertEquals(401, request("/users/1",
                token(OTHER_KEY, ISSUER_URI, Instant.now().plusSeconds(300), List.of("admin"))));
        assertEquals(401, request("/users/1",
                token(SIGNING_KEY, ISSUER_URI + "/wrong", Instant.now().plusSeconds(300), List.of("admin"))));
        assertEquals(401, request("/users/1",
                token(SIGNING_KEY, ISSUER_URI, Instant.now().minusSeconds(120), List.of("admin"))));
    }

    private int request(String path, String token) throws IOException, InterruptedException {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path)).GET();
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        return HttpClient.newHttpClient().send(request.build(), HttpResponse.BodyHandlers.discarding()).statusCode();
    }

    private static String token(RSAKey key, String issuer, Instant expiresAt, List<String> roles) throws Exception {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(issuer)
                .subject("test-user")
                .issueTime(new Date())
                .expirationTime(Date.from(expiresAt))
                .claim("realm_access", Map.of("roles", roles))
                .build();
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).build(), claims);
        jwt.sign(new RSASSASigner(key));
        return jwt.serialize();
    }
}
