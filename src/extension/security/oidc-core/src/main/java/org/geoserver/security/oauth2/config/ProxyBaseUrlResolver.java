/* (c) 2026 Open Source Geospatial Foundation - all rights reserved
 * This code is licensed under the GPL 2.0 license, available at the root
 * application directory.
 */
package org.geoserver.security.oauth2.config;

import jakarta.servlet.http.HttpServletRequest;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.geoserver.config.GeoServer;
import org.geoserver.config.SettingsInfo;
import org.geoserver.ows.ProxifyingURLMangler;
import org.geoserver.platform.GeoServerEnvironment;
import org.geoserver.platform.GeoServerExtensions;
import org.geotools.util.logging.Logging;
import org.springframework.util.StringUtils;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;
import org.vfny.geoserver.util.Requests;

/**
 * Resolves GeoServer's Proxy Base URL for the OAuth2/OIDC login filter, following the same rules as
 * {@link ProxifyingURLMangler}:
 *
 * <ul>
 *   <li>the {@code PROXY_BASE_URL} property takes precedence over the (workspace aware) {@code proxyBaseUrl} setting;
 *   <li>environment parametrization is applied when {@code ALLOW_ENV_PARAMETRIZATION} is enabled;
 *   <li>header templates such as {@code ${X-Forwarded-Proto}://${X-Forwarded-Host}/geoserver} are expanded when "Use
 *       headers for Proxy URL" is enabled (setting or {@code PROXY_BASE_URL_HEADERS} property). Several space separated
 *       templates may be given: the first one that fully resolves wins.
 * </ul>
 *
 * <p>Unlike {@link ProxifyingURLMangler}, the header values are read directly from the current request (via
 * {@link RequestContextHolder}) rather than from {@link org.geoserver.ows.HTTPHeadersCollector}: the latter is only
 * populated by the "Spring Delegating Filter", which runs <em>after</em> the security filter chain.
 *
 * <p>A Proxy Base URL whose templates cannot be resolved (no current request, headers missing, or header usage
 * disabled) yields {@code null}, so callers can fall back to the request URL instead of producing an invalid URI.
 */
final class ProxyBaseUrlResolver {

    private static final Logger LOGGER = Logging.getLogger(ProxyBaseUrlResolver.class);

    static final String TEMPLATE_PREFIX = ProxifyingURLMangler.TEMPLATE_PREFIX;
    static final String TEMPLATE_POSTFIX = ProxifyingURLMangler.TEMPLATE_POSTFIX;
    static final String TEMPLATE_SEPARATOR = ProxifyingURLMangler.TEMPLATE_SEPARATOR;

    private static final Map<String, Pattern> FORWARDED_PATTERNS = new LinkedHashMap<>();

    static {
        for (ProxifyingURLMangler.ForwardedComponents comp : ProxifyingURLMangler.ForwardedComponents.values()) {
            String name = comp.asString();
            FORWARDED_PATTERNS.put(name, Pattern.compile("(.*)%s=([^;^ ]+)(.*)".formatted(name)));
        }
    }

    private ProxyBaseUrlResolver() {}

    /**
     * @return the resolved Proxy Base URL (without templates), or {@code null} if none is configured or it cannot be
     *     resolved for the current request
     */
    static String resolve() {
        GeoServer gs = GeoServerExtensions.bean(GeoServer.class);
        String proxyBase = GeoServerExtensions.getProperty(Requests.PROXY_PARAM);
        if (!StringUtils.hasText(proxyBase) && gs != null && gs.getSettings() != null) {
            proxyBase = unwrapToString(gs.getSettings().getProxyBaseUrl());
        }
        if (!StringUtils.hasText(proxyBase)) {
            return null;
        }
        String resolved = resolveEnvParametrization(proxyBase.trim());
        if (!resolved.contains(TEMPLATE_PREFIX)) {
            return resolved;
        }
        if (!isUseHeadersProxyURL(gs)) {
            LOGGER.fine(() -> "Proxy Base URL '" + resolved + "' contains header templates, but 'Use headers for "
                    + "Proxy URL' is disabled; falling back to the request URL.");
            return null;
        }
        HttpServletRequest request = currentRequest();
        if (request == null) {
            return null;
        }
        return expandTemplates(resolved, collectHeaders(request));
    }

    /**
     * Expands the first of the space separated templates in {@code proxyBase} whose variables can all be resolved from
     * {@code variables}. Variable names are matched case-insensitively.
     *
     * @return the expanded URL, or {@code null} if none of the templates resolves completely
     */
    static String expandTemplates(String proxyBase, Map<String, String> variables) {
        for (String template : proxyBase.split(TEMPLATE_SEPARATOR)) {
            if (template.isBlank()) {
                continue;
            }
            String candidate = template;
            for (Map.Entry<String, String> entry : variables.entrySet()) {
                String placeholder = TEMPLATE_PREFIX + entry.getKey() + TEMPLATE_POSTFIX;
                candidate = Pattern.compile(Pattern.quote(placeholder), Pattern.CASE_INSENSITIVE)
                        .matcher(candidate)
                        .replaceAll(Matcher.quoteReplacement(entry.getValue()));
            }
            if (!candidate.contains(TEMPLATE_PREFIX)) {
                return candidate;
            }
        }
        return null;
    }

    /** Collects the proxy related headers of the request, keyed by template variable name (without ${}). */
    static Map<String, String> collectHeaders(HttpServletRequest request) {
        Map<String, String> headers = new LinkedHashMap<>();
        for (ProxifyingURLMangler.Headers h : ProxifyingURLMangler.Headers.values()) {
            String name = h.asString();
            String value = request.getHeader(name);
            if (!StringUtils.hasText(value)) {
                continue;
            }
            if (h == ProxifyingURLMangler.Headers.FORWARDED) {
                FORWARDED_PATTERNS.forEach((comp, pattern) -> {
                    Matcher m = pattern.matcher(value);
                    if (m.matches()) {
                        headers.put(name + "." + comp, m.group(2));
                    }
                });
            } else {
                headers.put(name, value);
            }
        }
        return headers;
    }

    private static boolean isUseHeadersProxyURL(GeoServer gs) {
        String sysProp = GeoServerExtensions.getProperty(Requests.PROXY_HEADER_PARAM);
        if (sysProp != null && "true".equalsIgnoreCase(sysProp.trim())) {
            return true;
        }
        if (gs == null) {
            return false;
        }
        SettingsInfo settings = gs.getSettings();
        Boolean flag = settings != null ? settings.isUseHeadersProxyURL() : null;
        if (flag == null && gs.getGlobal() != null && gs.getGlobal().getSettings() != null) {
            flag = gs.getGlobal().getSettings().isUseHeadersProxyURL();
        }
        return Boolean.TRUE.equals(flag);
    }

    private static String resolveEnvParametrization(String proxyBase) {
        if (!GeoServerEnvironment.allowEnvParametrization()) {
            return proxyBase;
        }
        try {
            GeoServerEnvironment env = GeoServerExtensions.bean(GeoServerEnvironment.class);
            if (env != null) {
                Object resolved = env.resolveValue(proxyBase);
                if (resolved != null) {
                    return resolved.toString();
                }
            }
        } catch (RuntimeException e) {
            LOGGER.log(Level.FINE, "Failed to apply environment parametrization to the Proxy Base URL", e);
        }
        return proxyBase;
    }

    private static HttpServletRequest currentRequest() {
        RequestAttributes attrs = RequestContextHolder.getRequestAttributes();
        return attrs instanceof ServletRequestAttributes sra ? sra.getRequest() : null;
    }

    /**
     * Converts a value to a plain String, unwrapping {@link Optional} if the runtime type is Optional (in GeoServer 3.x
     * {@code SettingsInfo.getProxyBaseUrl()} may return {@code Optional<String>}).
     */
    static String unwrapToString(Object value) {
        if (value == null) {
            return null;
        }
        if (value instanceof Optional<?> opt) {
            return opt.map(Object::toString).orElse(null);
        }
        return value.toString();
    }
}
