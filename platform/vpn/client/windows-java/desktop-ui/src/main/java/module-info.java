module com.securetransmission.client.ui {
    requires com.fasterxml.jackson.databind;
    requires com.securetransmission.client.ipc;
    requires com.securetransmission.client.windows;
    requires java.desktop;
    requires javafx.controls;
    requires javafx.fxml;

    opens com.securetransmission.client.ui to javafx.fxml, javafx.graphics;
}
