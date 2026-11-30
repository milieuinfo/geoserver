/* (c) 2026 Open Source Geospatial Foundation - all rights reserved
 * This code is licensed under the GPL 2.0 license, available at the root
 * application directory.
 */
package org.geoserver.security.oauth2.config;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import java.util.Map;
import org.junit.Test;
import org.springframework.mock.web.MockHttpServletRequest;

public class ProxyBaseUrlResolverTest {

    @Test
    public void testExpandXForwardedHeaders() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("X-Forwarded-Proto", "https");
        request.addHeader("X-Forwarded-Host", "geoserver.example.com");

        String result = ProxyBaseUrlResolver.expandTemplates(
                "${X-Forwarded-Proto}://${X-Forwarded-Host}/geoserver", ProxyBaseUrlResolver.collectHeaders(request));

        assertEquals("https://geoserver.example.com/geoserver", result);
    }

    @Test
    public void testExpandIsCaseInsensitiveAndKeepsPathCase() {
        String result = ProxyBaseUrlResolver.expandTemplates(
                "${x-forwarded-proto}://${X-FORWARDED-HOST}/GeoServer",
                Map.of("X-Forwarded-Proto", "https", "X-Forwarded-Host", "example.com"));

        assertEquals("https://example.com/GeoServer", result);
    }

    @Test
    public void testFirstFullyResolvedTemplateWins() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("Host", "internal:8080");

        String result = ProxyBaseUrlResolver.expandTemplates(
                "${X-Forwarded-Proto}://${X-Forwarded-Host}/geoserver http://${Host}/geoserver",
                ProxyBaseUrlResolver.collectHeaders(request));

        assertEquals("http://internal:8080/geoserver", result);
    }

    @Test
    public void testForwardedHeader() {
        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader("Forwarded", "proto=https;host=gs.example.org");

        String result = ProxyBaseUrlResolver.expandTemplates(
                "${Forwarded.proto}://${Forwarded.host}/geoserver", ProxyBaseUrlResolver.collectHeaders(request));

        assertEquals("https://gs.example.org/geoserver", result);
    }

    @Test
    public void testUnresolvableTemplateYieldsNull() {
        assertNull(ProxyBaseUrlResolver.expandTemplates(
                "${X-Forwarded-Proto}://${X-Forwarded-Host}/geoserver", Map.of("X-Forwarded-Proto", "https")));
    }
}
