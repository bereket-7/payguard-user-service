package com.payguard.user.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.List;
import org.springframework.http.HttpHeaders;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

public class InternalServiceTokenFilter extends OncePerRequestFilter {

    public static final String HEADER = "X-PayGuard-Internal-Token";
    public static final String PRINCIPAL = "internal-service";
    public static final String ROLE = "ROLE_INTERNAL_SERVICE";

    private final String expectedToken;

    public InternalServiceTokenFilter(String expectedToken) {
        this.expectedToken = expectedToken;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (StringUtils.hasText(expectedToken)) {
            String provided = request.getHeader(HEADER);
            if (expectedToken.equals(provided)) {
                SecurityContextHolder.getContext()
                        .setAuthentication(new UsernamePasswordAuthenticationToken(
                                PRINCIPAL,
                                null,
                                List.of(new SimpleGrantedAuthority(ROLE))));
            }
        }
        chain.doFilter(request, response);
    }
}
