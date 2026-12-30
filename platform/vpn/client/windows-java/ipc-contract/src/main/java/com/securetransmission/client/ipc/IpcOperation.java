package com.securetransmission.client.ipc;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

public enum IpcOperation {
    GET_STATUS("GetStatus"),
    BEGIN_INTERACTIVE_SIGN_IN("BeginInteractiveSignIn"),
    LIST_APPLICATIONS("ListApplications"),
    CONNECT("Connect"),
    DISCONNECT("Disconnect"),
    SIGN_OUT("SignOut");

    private final String wireName;

    IpcOperation(String wireName) {
        this.wireName = wireName;
    }

    @JsonValue
    public String wireName() {
        return wireName;
    }

    @JsonCreator
    public static IpcOperation fromWireName(String value) {
        for (var operation : values()) {
            if (operation.wireName.equals(value)) {
                return operation;
            }
        }

        throw new IllegalArgumentException("Unknown IPC operation.");
    }
}
