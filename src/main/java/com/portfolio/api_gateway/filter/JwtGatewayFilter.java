package com.portfolio.api_gateway.filter;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.util.List;

@Component
public class JwtGatewayFilter implements GlobalFilter, Ordered {

    private static final List<String> PUBLIC_PATHS = List.of(
            "/auth/register", "/auth/login", "/auth/refresh",
            "/auth/logout", "/auth/token", "/actuator/health");
    private final SecretKey key;

    public JwtGatewayFilter(@Value("${jwt.secret}") String secret) {
        this.key = Keys.hmacShaKeyFor(Decoders.BASE64.decode(secret));
    }
    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
       String path = exchange.getRequest().getURI().getPath();
       if(PUBLIC_PATHS.contains(path)){
           return chain.filter(exchange);
       }
       String header =exchange.getRequest().getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
       if(header ==null || !header.startsWith("Bearer ")){
          return unauthorized(exchange);
       }
       try{
           Jwts.parser().verifyWith(key).build()
                   .parseEncryptedClaims(header.substring(7));
       }catch(Exception e){
           return unauthorized(exchange);
       }
        return chain.filter(exchange);
    }

    private Mono<Void> unauthorized(ServerWebExchange exchange){
        var response =exchange.getResponse();
        response.setStatusCode(HttpStatus.UNAUTHORIZED);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);
        byte[] body ="{\"error\": \"Gateway: missing or invalid token\"}".getBytes(StandardCharsets.UTF_8);
        return response.writeWith(Mono.just(response.bufferFactory().wrap(body)));
    }
    @Override
    public int getOrder() {
        return -1;
    }
}
