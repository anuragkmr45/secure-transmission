package com.securetransmission.client.ui;

import com.fasterxml.jackson.databind.JsonNode;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

final class PayloadReader {
    private static final Pattern SAFE_CODE = Pattern.compile("^[A-Za-z0-9_-]{1,64}$");
    private static final Pattern IDENTIFIER = Pattern.compile("^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$");
    private static final Pattern UUID_PATTERN = Pattern.compile(
            "^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[1-8][0-9A-Fa-f]{3}-" +
                    "[89AaBb][0-9A-Fa-f]{3}-[0-9A-Fa-f]{12}$");
    private static final Pattern DNS_NAME = Pattern.compile(
            "^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)+" +
                    "[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$",
            Pattern.CASE_INSENSITIVE);
    private static final Set<String> ACTIONS = Set.of(
            "signIn",
            "connect",
            "disconnect",
            "selectApplication",
            "wait");

    private PayloadReader() {
    }

    static void requireObject(JsonNode node, String purpose) {
        if (node == null || !node.isObject()) {
            throw new IllegalArgumentException("The " + purpose + " is not an object.");
        }
    }

    static String requiredText(JsonNode node, String name, int maximumLength) {
        var value = node.get(name);
        if (value == null || !value.isTextual() || value.textValue().isBlank() ||
                value.textValue().length() > maximumLength ||
                value.textValue().chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("A required payload string is invalid.");
        }
        return value.textValue();
    }

    static String optionalText(JsonNode node, String name, int maximumLength) {
        var value = node.get(name);
        if (value == null || value.isNull()) {
            return "";
        }
        if (!value.isTextual() || value.textValue().length() > maximumLength ||
                value.textValue().chars().anyMatch(Character::isISOControl)) {
            throw new IllegalArgumentException("An optional payload string is invalid.");
        }
        return value.textValue();
    }

    static boolean requiredBoolean(JsonNode node, String name) {
        var value = node.get(name);
        if (value == null || !value.isBoolean()) {
            throw new IllegalArgumentException("A required payload Boolean is invalid.");
        }
        return value.booleanValue();
    }

    static int requiredInt(JsonNode node, String name) {
        var value = node.get(name);
        if (value == null || !value.isIntegralNumber() || !value.canConvertToInt()) {
            throw new IllegalArgumentException("A required payload integer is invalid.");
        }
        return value.intValue();
    }

    static long requiredPositiveLong(JsonNode node, String name) {
        var value = node.get(name);
        if (value == null || !value.isIntegralNumber() || !value.canConvertToLong() ||
                value.longValue() <= 0) {
            throw new IllegalArgumentException("A required payload generation is invalid.");
        }
        return value.longValue();
    }

    static String requiredSafeCode(JsonNode node, String name) {
        var value = requiredText(node, name, 64);
        if (!SAFE_CODE.matcher(value).matches()) {
            throw new IllegalArgumentException("A payload safe code is invalid.");
        }
        return value;
    }

    static String optionalSafeCode(JsonNode node, String name) {
        var value = optionalText(node, name, 64);
        if (!value.isEmpty() && !SAFE_CODE.matcher(value).matches()) {
            throw new IllegalArgumentException("A payload safe code is invalid.");
        }
        return value;
    }

    static String requiredIdentifier(JsonNode node, String name) {
        var value = requiredText(node, name, 100);
        if (!IDENTIFIER.matcher(value).matches()) {
            throw new IllegalArgumentException("A payload identifier is invalid.");
        }
        return value;
    }

    static String requiredUuid(JsonNode node, String name) {
        var value = requiredText(node, name, 36);
        if (!UUID_PATTERN.matcher(value).matches()) {
            throw new IllegalArgumentException("A payload UUID is invalid.");
        }

        try {
            var normalized = UUID.fromString(value).toString();
            if (!normalized.equalsIgnoreCase(value)) {
                throw new IllegalArgumentException("A payload UUID is invalid.");
            }
            return normalized;
        } catch (IllegalArgumentException exception) {
            throw new IllegalArgumentException("A payload UUID is invalid.", exception);
        }
    }

    static String optionalUuid(JsonNode node, String name) {
        var value = node.get(name);
        return value == null || value.isNull()
                ? ""
                : requiredUuid(node, name);
    }

    static String requiredDnsName(JsonNode node, String name) {
        var value = requiredText(node, name, 253);
        if (!DNS_NAME.matcher(value).matches()) {
            throw new IllegalArgumentException("A payload DNS name is invalid.");
        }
        return value.toLowerCase(java.util.Locale.ROOT);
    }

    static URI requiredHttpsUri(JsonNode node, String name) {
        var value = requiredText(node, name, 2048);
        try {
            var uri = new URI(value);
            if (!uri.isAbsolute() || !"https".equalsIgnoreCase(uri.getScheme()) ||
                    uri.getHost() == null || uri.getUserInfo() != null || uri.getFragment() != null) {
                throw new IllegalArgumentException("A payload HTTPS URI is invalid.");
            }
            return uri;
        } catch (URISyntaxException exception) {
            throw new IllegalArgumentException("A payload HTTPS URI is invalid.", exception);
        }
    }

    static String requiredAction(JsonNode node, String name) {
        var value = requiredText(node, name, 32);
        if (!ACTIONS.contains(value)) {
            throw new IllegalArgumentException("The primary action is invalid.");
        }
        return value;
    }
}
