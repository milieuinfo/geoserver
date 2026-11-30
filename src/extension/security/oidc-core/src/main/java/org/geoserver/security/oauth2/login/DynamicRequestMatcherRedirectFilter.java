/* (c) 2026 Open Source Geospatial Foundation - all rights reserved
 * This code is licensed under the GPL 2.0 license, available at the root
 * application directory.
 */
package org.geoserver.security.oauth2.login;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.function.Supplier;
import org.springframework.security.web.DefaultRedirectStrategy;
import org.springframework.security.web.RedirectStrategy;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.util.Assert;
import org.springframework.util.StringUtils;
import org.springframework.web.filter.OncePerRequestFilter;

/**
 * Like Spring's {@link org.springframework.security.web.RequestMatcherRedirectFilter}, but the redirect URL is resolved
 * for every matching request. This allows the target to depend on the current request, e.g. when GeoServer's Proxy Base
 * URL is header based ({@code ${X-Forwarded-Proto}://${X-Forwarded-Host}/geoserver}).
 *
 * <p>If the supplier yields no URL, the request is passed on unchanged.
 */
public class DynamicRequestMatcherRedirectFilter extends OncePerRequestFilter {

    private final RedirectStrategy redirectStrategy = new DefaultRedirectStrategy();

    private final RequestMatcher requestMatcher;

    private final Supplier<String> redirectUrl;

    public DynamicRequestMatcherRedirectFilter(RequestMatcher requestMatcher, Supplier<String> redirectUrl) {
        Assert.notNull(requestMatcher, "requestMatcher cannot be null");
        Assert.notNull(redirectUrl, "redirectUrl cannot be null");
        this.requestMatcher = requestMatcher;
        this.redirectUrl = redirectUrl;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain filterChain)
            throws ServletException, IOException {
        if (requestMatcher.matches(request)) {
            String url = redirectUrl.get();
            if (StringUtils.hasText(url)) {
                redirectStrategy.sendRedirect(request, response, url);
                return;
            }
        }
        filterChain.doFilter(request, response);
    }
}
