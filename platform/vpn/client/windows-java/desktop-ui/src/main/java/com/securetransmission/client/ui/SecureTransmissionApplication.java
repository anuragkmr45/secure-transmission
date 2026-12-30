package com.securetransmission.client.ui;

import com.securetransmission.client.ipc.SecureTransmissionClient;
import com.securetransmission.client.windows.WindowsNamedPipeTransport;
import com.securetransmission.client.windows.WindowsSession;
import java.io.IOException;
import javafx.application.Application;
import javafx.fxml.FXMLLoader;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.layout.StackPane;
import javafx.stage.Stage;

public final class SecureTransmissionApplication extends Application {
    private SecureTransmissionClient client;
    private MainController controller;

    @Override
    public void start(Stage stage) {
        try {
            var sessionId = WindowsSession.currentSessionId();
            client = new SecureTransmissionClient(new WindowsNamedPipeTransport(sessionId));
            var loader = new FXMLLoader(SecureTransmissionApplication.class.getResource("MainView.fxml"));
            loader.setControllerFactory(type -> {
                if (type == MainController.class) {
                    return new MainController(client);
                }
                throw new IllegalArgumentException("Unexpected JavaFX controller type.");
            });
            Parent root = loader.load();
            controller = loader.getController();
            var scene = new Scene(root, 980, 610);
            scene.getStylesheets().add(
                    SecureTransmissionApplication.class.getResource("application.css").toExternalForm());
            configureStage(stage, scene);
        } catch (IOException | RuntimeException exception) {
            var message = new Label(
                    "Secure Transmission could not initialize its authenticated Windows service channel.");
            message.setWrapText(true);
            message.getStyleClass().add("fatal-message");
            var scene = new Scene(new StackPane(message), 620, 240);
            scene.getStylesheets().add(
                    SecureTransmissionApplication.class.getResource("application.css").toExternalForm());
            configureStage(stage, scene);
        }
    }

    private static void configureStage(Stage stage, Scene scene) {
        stage.setTitle("Secure Transmission");
        stage.setMinWidth(680);
        stage.setMinHeight(500);
        stage.setScene(scene);
        stage.centerOnScreen();
        stage.show();
    }

    @Override
    public void stop() {
        if (controller != null) {
            controller.close();
        }
        if (client != null) {
            client.close();
        }
    }

    public static void main(String[] args) {
        launch(args);
    }
}
