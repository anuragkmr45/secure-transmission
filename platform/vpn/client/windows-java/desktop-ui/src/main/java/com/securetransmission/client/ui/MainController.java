package com.securetransmission.client.ui;

import com.fasterxml.jackson.databind.JsonNode;
import com.securetransmission.client.ipc.IpcOperation;
import com.securetransmission.client.ipc.IpcResponse;
import com.securetransmission.client.ipc.IpcCodec;
import com.securetransmission.client.ipc.SecureTransmissionClient;
import com.securetransmission.client.windows.WindowsNativeException;
import java.awt.Desktop;
import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.util.concurrent.CompletionException;
import java.util.function.Consumer;
import javafx.application.Platform;
import javafx.fxml.FXML;
import javafx.geometry.Pos;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.control.TextArea;
import javafx.scene.control.Tooltip;
import javafx.scene.control.Tab;
import javafx.scene.input.Clipboard;
import javafx.scene.input.ClipboardContent;
import javafx.scene.input.KeyEvent;
import javafx.scene.layout.FlowPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.animation.KeyFrame;
import javafx.animation.Timeline;

public final class MainController implements AutoCloseable {
    private static final Duration SHORT_TIMEOUT = Duration.ofSeconds(5);
    private static final Duration SIGN_IN_TIMEOUT = Duration.ofSeconds(35);
    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(90);
    private static final Duration DISCONNECT_TIMEOUT = Duration.ofSeconds(30);
    private static final Duration SIGN_OUT_TIMEOUT = Duration.ofSeconds(45);

    private final SecureTransmissionClient client;
    private final FirstRunWalkthrough walkthrough =
            new FirstRunWalkthrough();
    private String primaryAction = "wait";
    private String verifiedConnectionState = "";
    private String activeApplicationId = "";
    private int pendingOperations;
    private boolean authenticated;
    private Timeline catalogRefresh;

    @FXML
    private Label statusText;
    @FXML
    private Label protectionBadge;
    @FXML
    private Label hybridPqcBadge;
    @FXML
    private Label capabilityPqcBadge;
    @FXML
    private Button pqcInfoButton;
    @FXML
    private VBox pqcDrawer;
    @FXML
    private Label pqcAlgorithmSummary;
    @FXML
    private Label pqcVerificationSummary;
    @FXML
    private Label pqcCapabilitySummary;
    @FXML
    private Label protectionValue;
    @FXML
    private Label connectionValue;
    @FXML
    private Label authenticationValue;
    @FXML
    private Label activeApplicationValue;
    @FXML
    private Label policyValue;
    @FXML
    private Label safeCodeValue;
    @FXML
    private Label statusDetailsText;
    @FXML
    private Label statusGuidanceText;
    @FXML
    private Label safeCodeHelpText;
    @FXML
    private Label tutorialProtectionState;
    @FXML
    private Label tutorialAuthenticationState;
    @FXML
    private Label tutorialConnectionState;
    @FXML
    private Button primaryActionButton;
    @FXML
    private Button disconnectButton;
    @FXML
    private Button signOutButton;
    @FXML
    private Button refreshButton;
    @FXML
    private ProgressIndicator busyIndicator;
    @FXML
    private FlowPane applicationsPane;
    @FXML
    private Label emptyApplications;
    @FXML
    private Tab applicationsTab;
    @FXML
    private TextArea diagnosticsText;
    @FXML
    private Region walkthroughScrim;
    @FXML
    private VBox walkthroughPane;
    @FXML
    private Label walkthroughProgress;
    @FXML
    private Label walkthroughTitle;
    @FXML
    private Label walkthroughState;
    @FXML
    private Label walkthroughBody;
    @FXML
    private Button walkthroughPreviousButton;
    @FXML
    private Button walkthroughNextButton;

    MainController(SecureTransmissionClient client) {
        this.client = client;
    }

    @FXML
    private void initialize() {
        pqcInfoButton.setTooltip(new Tooltip(
                "How hybrid key exchange, traffic protection, rekeying, and downgrade rejection are verified."));
        pqcInfoButton.setAccessibleText(
                "PQC-grade architecture. Open information drawer.");
        catalogRefresh = new Timeline(new KeyFrame(
                javafx.util.Duration.seconds(15),
                ignored -> {
                    if (pendingOperations == 0) {
                        refreshStatus();
                    }
                }));
        catalogRefresh.setCycleCount(Timeline.INDEFINITE);
        catalogRefresh.play();
        renderWalkthrough();
        Platform.runLater(() -> {
            walkthroughNextButton.requestFocus();
            refreshAll();
        });
    }

    @FXML
    private void walkthroughPrevious() {
        walkthrough.previous();
        renderWalkthrough();
        walkthroughPreviousButton.requestFocus();
    }

    @FXML
    private void walkthroughNext() {
        walkthrough.next();
        renderWalkthrough();
        if (walkthrough.view().visible()) {
            walkthroughNextButton.requestFocus();
        } else {
            primaryActionButton.requestFocus();
        }
    }

    @FXML
    private void skipWalkthrough() {
        walkthrough.skip();
        renderWalkthrough();
        primaryActionButton.requestFocus();
    }

    @FXML
    private void reopenWalkthrough() {
        walkthrough.reopen();
        renderWalkthrough();
        walkthroughNextButton.requestFocus();
    }

    @FXML
    private void walkthroughKeyPressed(KeyEvent event) {
        if (!walkthrough.view().visible()) {
            return;
        }

        switch (event.getCode()) {
            case LEFT -> walkthroughPrevious();
            case RIGHT -> walkthroughNext();
            case ESCAPE -> skipWalkthrough();
            default -> {
                return;
            }
        }
        event.consume();
    }

    private void renderWalkthrough() {
        var view = walkthrough.view();
        walkthroughScrim.setVisible(view.visible());
        walkthroughScrim.setManaged(view.visible());
        walkthroughPane.setVisible(view.visible());
        walkthroughPane.setManaged(view.visible());
        walkthroughProgress.setText(
                "Step " + view.stepNumber() + " of " + view.totalSteps());
        walkthroughTitle.setText(view.title());
        walkthroughState.setText(view.state());
        walkthroughBody.setText(view.body());
        walkthroughPreviousButton.setDisable(!view.previousAvailable());
        walkthroughNextButton.setText(view.finalStep() ? "_Done" : "_Next");
        walkthroughNextButton.setAccessibleText(
                view.finalStep() ? "Finish walkthrough" : "Next walkthrough step");
        walkthroughPane.setAccessibleText(
                view.title() + ". " + view.state() + ". " + view.body());
    }

    @FXML
    private void executePrimaryAction() {
        switch (primaryAction) {
            case "signIn" -> beginSignIn();
            case "connect", "selectApplication" -> showApplications();
            case "disconnect" -> disconnect();
            default -> refreshAll();
        }
    }

    @FXML
    private void disconnect() {
        sendCommand(IpcOperation.DISCONNECT, DISCONNECT_TIMEOUT, ignored -> refreshAll());
    }

    @FXML
    private void signOut() {
        applicationsPane.getChildren().clear();
        emptyApplications.setText("Sign in to view assigned applications");
        emptyApplications.setVisible(true);
        emptyApplications.setManaged(true);
        sendCommand(IpcOperation.SIGN_OUT, SIGN_OUT_TIMEOUT, response -> {
            try {
                var payload = requirePayload(response);
                var portalUri = PayloadReader.requiredHttpsUri(payload, "portalUrl");
                var localTeardown = PayloadReader.requiredBoolean(
                        payload, "localTeardownConfirmed");
                var serverRevoked = PayloadReader.requiredBoolean(
                        payload, "serverSessionRevoked");
                var completionCode = PayloadReader.requiredSafeCode(
                        payload, "completionCode");
                authenticated = false;
                showCodeGuidance(completionCode);
                browse(portalUri);
                statusText.setText(localTeardown && serverRevoked
                        ? "Signed out. Enter your credentials and TOTP in the access portal."
                        : "Local access is protected. Complete sign-in in the access portal.");
                refreshStatus();
            } catch (IllegalArgumentException | IOException exception) {
                showContractFailure("signout_destination_invalid");
            }
        });
    }

    @FXML
    private void togglePqcDrawer() {
        var show = !pqcDrawer.isVisible();
        pqcDrawer.setVisible(show);
        pqcDrawer.setManaged(show);
        pqcInfoButton.setAccessibleText(show
                ? "PQC-grade architecture. Close information drawer."
                : "PQC-grade architecture. Open information drawer.");
    }

    @FXML
    private void closePqcDrawer() {
        pqcDrawer.setVisible(false);
        pqcDrawer.setManaged(false);
        pqcInfoButton.requestFocus();
    }

    @FXML
    private void applicationsTabSelectionChanged() {
        if (applicationsTab != null && applicationsTab.isSelected() && pendingOperations == 0) {
            if (authenticated) {
                refreshApplications();
            } else {
                refreshStatus();
            }
        }
    }

    @FXML
    private void refreshAll() {
        refreshStatus();
    }

    private void showApplications() {
        if (applicationsTab.getTabPane() != null) {
            applicationsTab.getTabPane().getSelectionModel().select(applicationsTab);
        }
        if (authenticated && pendingOperations == 0) {
            refreshApplications();
        }
    }

    @FXML
    private void copyDiagnostics() {
        var content = new ClipboardContent();
        content.putString(diagnosticsText.getText());
        Clipboard.getSystemClipboard().setContent(content);
        statusText.setText("Diagnostic summary copied.");
    }

    private void beginSignIn() {
        sendCommand(IpcOperation.BEGIN_INTERACTIVE_SIGN_IN, SIGN_IN_TIMEOUT, response -> {
            try {
                var uri = PayloadReader.requiredHttpsUri(requirePayload(response), "authorizationUrl");
                browse(uri);
                statusText.setText("Complete sign-in in the system browser.");
            } catch (IllegalArgumentException | IOException exception) {
                showContractFailure("signin_destination_invalid");
            }
        });
    }

    private void refreshStatus() {
        sendCommand(IpcOperation.GET_STATUS, SHORT_TIMEOUT, response -> {
            try {
                var status = ClientStatus.from(requirePayload(response));
                statusText.setText(status.displayStatus());
                primaryAction = status.primaryAction();
                verifiedConnectionState = status.connectionState();
                activeApplicationId = status.activeApplicationId();
                var protectionGuidance = UserGuidance.protection(status.protectionActive());
                var connectionGuidance = UserGuidance.connection(status.connectionState());
                var authenticationGuidance = UserGuidance.authentication(status);
                protectionBadge.setText(status.protectionActive() ? "Protected" : "Action required");
                protectionBadge.getStyleClass().removeAll("badge-protected", "badge-warning");
                protectionBadge.getStyleClass().add(
                        status.protectionActive() ? "badge-protected" : "badge-warning");
                protectionValue.setText(protectionGuidance.label());
                connectionValue.setText(connectionGuidance.label());
                authenticationValue.setText(authenticationGuidance.label());
                statusDetailsText.setText(
                        "Protection: " + protectionGuidance.explanation() + System.lineSeparator() +
                                "VPN: " + connectionGuidance.explanation() + System.lineSeparator() +
                                "Sign-in: " + authenticationGuidance.explanation() +
                                System.lineSeparator() +
                                "Application tunnel: " +
                                (activeApplicationId.isEmpty()
                                        ? "No application is currently connected."
                                        : "Bound to application " + activeApplicationId + "."));
                statusGuidanceText.setText(UserGuidance.nextStep(status));
                updateTutorial(status);
                authenticated = status.authenticationState().equals("Authenticated");
                policyValue.setText(Long.toString(status.policyGeneration()));
                activeApplicationValue.setText(activeApplicationId.isEmpty()
                        ? "None"
                        : activeApplicationId);
                showCodeGuidance(status.authenticationLastFailureCode().isEmpty()
                        ? status.protectionStatusCode()
                        : status.authenticationLastFailureCode());
                primaryActionButton.setText(
                        UserGuidance.primaryActionLabel(primaryAction));
                signOutButton.setDisable(!authenticated || pendingOperations != 0);
                var telemetry = status.connectionSecurity();
                hybridPqcBadge.setVisible(telemetry.hybridPqcConnectionVerified());
                hybridPqcBadge.setManaged(telemetry.hybridPqcConnectionVerified());
                pqcAlgorithmSummary.setText(telemetry.algorithmSummary());
                pqcVerificationSummary.setText(telemetry.hybridPqcConnectionVerified()
                        ? "Hybrid-PQC connection verified: the approved proposal and downgrade rejection are recorded."
                        : "The hybrid connection badge activates only from exact ML-KEM-768 negotiation, the approved proposal, and a positive downgrade-rejection record.");
                updateDiagnostics(status);
                if (authenticated) {
                    refreshApplications();
                } else {
                    clearApplicationsForSignedOutUser();
                }
            } catch (IllegalArgumentException exception) {
                showContractFailure("status_contract_invalid");
            }
        });
    }

    private void refreshApplications() {
        sendCommand(IpcOperation.LIST_APPLICATIONS, SHORT_TIMEOUT, response -> {
            applicationsPane.getChildren().clear();
            try {
                var catalog = ApplicationCatalog.from(requirePayload(response));
                var capability = catalog.pqcCapability();
                capabilityPqcBadge.setVisible(capability.verified());
                capabilityPqcBadge.setManaged(capability.verified());
                pqcCapabilitySummary.setText(capability.verified()
                        ? "Hybrid-PQC capability verified: " +
                                capability.algorithmSummary() +
                                ". Evidence valid until " +
                                capability.validUntil() + "."
                        : capability.algorithmSummary());
                for (var item : catalog.items()) {
                    applicationsPane.getChildren().add(applicationRow(item));
                    if (item.applicationId().equalsIgnoreCase(activeApplicationId)) {
                        activeApplicationValue.setText(
                                item.displayName() + " (" + item.applicationId() + ")");
                    }
                }
                emptyApplications.setVisible(catalog.items().isEmpty());
                emptyApplications.setManaged(catalog.items().isEmpty());
            } catch (IllegalArgumentException exception) {
                emptyApplications.setText("Application catalog unavailable");
                emptyApplications.setVisible(true);
                emptyApplications.setManaged(true);
                showContractFailure("application_catalog_invalid");
            }
        });
    }

    private void clearApplicationsForSignedOutUser() {
        applicationsPane.getChildren().clear();
        capabilityPqcBadge.setVisible(false);
        capabilityPqcBadge.setManaged(false);
        pqcCapabilitySummary.setText(
                "Fresh hash-bound capability evidence is shown after authenticated catalog refresh.");
        emptyApplications.setText("Sign in to view assigned applications");
        emptyApplications.setVisible(true);
        emptyApplications.setManaged(true);
    }

    private VBox applicationRow(ApplicationItem item) {
        var title = new Label(item.displayName());
        title.getStyleClass().add("application-title");
        title.setWrapText(true);
        var host = new Label(item.fqdn());
        host.getStyleClass().add("muted");
        var spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);
        var launchAction = ApplicationLaunchPolicy.decide(
                verifiedConnectionState,
                activeApplicationId,
                item.applicationId());
        var launchEnabled = item.available() &&
                (launchAction == ApplicationLaunchPolicy.Action.OPEN ||
                        launchAction == ApplicationLaunchPolicy.Action.CONNECT_AND_OPEN ||
                        launchAction == ApplicationLaunchPolicy.Action.SWITCH_AND_OPEN);
        var button = new Button(item.available()
                ? ApplicationLaunchPolicy.buttonLabel(launchAction)
                : "Unavailable");
        button.getStyleClass().add(launchEnabled ? "secondary-button" : "disabled-button");
        button.setDisable(!launchEnabled);
        if (launchEnabled) {
            button.setOnAction(ignored -> openApplication(item));
        } else if (!item.available()) {
            button.setTooltip(new Tooltip(UserGuidance.applicationUnavailable(
                    item.unavailableReason(), item.supportCode())));
        } else {
            var guidanceCode = launchAction ==
                    ApplicationLaunchPolicy.Action.WAIT_FOR_CONNECTION_CHANGE
                            ? "connection_change_in_progress"
                            : "connection_status_not_verified";
            button.setTooltip(new Tooltip(UserGuidance.code(guidanceCode).nextStep()));
        }
        var actions = new HBox(10, host, spacer, button);
        actions.setAlignment(Pos.CENTER_LEFT);
        var row = new VBox(8, title, actions);
        if (!launchEnabled) {
            var guidanceText = item.available()
                    ? UserGuidance.code(launchAction ==
                            ApplicationLaunchPolicy.Action.WAIT_FOR_CONNECTION_CHANGE
                                    ? "connection_change_in_progress"
                                    : "connection_status_not_verified").nextStep()
                    : UserGuidance.applicationUnavailable(
                            item.unavailableReason(), item.supportCode());
            var guidance = new Label(guidanceText);
            guidance.setWrapText(true);
            guidance.getStyleClass().add("application-guidance");
            row.getChildren().add(guidance);
        }
        row.getStyleClass().add("application-card");
        return row;
    }

    private void openApplication(ApplicationItem item) {
        switch (ApplicationLaunchPolicy.decide(
                verifiedConnectionState,
                activeApplicationId,
                item.applicationId())) {
            case OPEN -> launchApplication(item);
            case CONNECT_AND_OPEN, SWITCH_AND_OPEN -> {
                var payload = IpcCodec.objectNode();
                ((com.fasterxml.jackson.databind.node.ObjectNode) payload)
                        .put("applicationId", item.applicationId());
                sendCommand(
                        IpcOperation.CONNECT,
                        payload,
                        CONNECT_TIMEOUT,
                        response -> completeApplicationConnection(item, response));
            }
            case WAIT_FOR_CONNECTION_CHANGE -> showIssue("connection_change_in_progress");
            case VERIFY_CONNECTION -> showIssue("connection_status_not_verified");
        }
    }

    private void completeApplicationConnection(
            ApplicationItem item,
            IpcResponse response) {
        try {
            var connection = ApplicationTunnelConnection.from(
                    requirePayload(response)).requireSelectedApplication(
                            item.applicationId());

            verifiedConnectionState = "Connected";
            activeApplicationId = connection.applicationId();
            activeApplicationValue.setText(
                    item.displayName() + " (" + item.applicationId() + ")");
            launchApplication(item);
            refreshStatus();
        } catch (IllegalArgumentException exception) {
            showContractFailure("tunnel_application_binding_invalid");
            clearVerifiedStatus();
        }
    }

    private void launchApplication(ApplicationItem item) {
        try {
            browse(item.launchUri());
            statusText.setText("Opening " + item.displayName() + " in the system browser.");
        } catch (IOException exception) {
            showContractFailure("browser_launch_failed");
        }
    }

    private void updateTutorial(ClientStatus status) {
        var progress = UserGuidance.tutorial(status);
        tutorialProtectionState.setText(progress.protection());
        tutorialAuthenticationState.setText(progress.authentication());
        tutorialConnectionState.setText(progress.connection());
        walkthrough.updateStatus(status);
        renderWalkthrough();
    }

    private void sendCommand(
            IpcOperation operation,
            Duration timeout,
            Consumer<IpcResponse> onSuccess) {
        sendCommand(operation, null, timeout, onSuccess);
    }

    private void sendCommand(
            IpcOperation operation,
            JsonNode payload,
            Duration timeout,
            Consumer<IpcResponse> onSuccess) {
        beginOperation();
        client.send(operation, payload, timeout).whenComplete((response, failure) ->
                Platform.runLater(() -> {
                    try {
                        if (failure != null) {
                            showTransportFailure(failure);
                            return;
                        }
                        if (!response.success()) {
                            showIssue(response.code());
                            return;
                        }
                        onSuccess.accept(response);
                    } finally {
                        endOperation();
                    }
                }));
    }

    private void beginOperation() {
        pendingOperations++;
        busyIndicator.setVisible(true);
        busyIndicator.setManaged(true);
        refreshButton.setDisable(true);
        primaryActionButton.setDisable(true);
        disconnectButton.setDisable(true);
        signOutButton.setDisable(true);
        applicationsPane.setDisable(true);
    }

    private void endOperation() {
        pendingOperations = Math.max(0, pendingOperations - 1);
        var busy = pendingOperations != 0;
        busyIndicator.setVisible(busy);
        busyIndicator.setManaged(busy);
        refreshButton.setDisable(busy);
        primaryActionButton.setDisable(busy);
        disconnectButton.setDisable(busy);
        signOutButton.setDisable(busy || !authenticated);
        applicationsPane.setDisable(busy);
    }

    private void showTransportFailure(Throwable failure) {
        var cause = unwrap(failure);
        var code = cause instanceof WindowsNativeException nativeException
                ? nativeException.safeCode()
                : "ipc_unavailable";
        showIssue(code);
        clearVerifiedStatus();
        diagnosticsText.setText("status=" + code + System.lineSeparator() +
                "pipe=SecureTransmission.VpnClient.v1.<current-session>" + System.lineSeparator() +
                "serverTrust=LocalSystem/session-zero required");
    }

    private void clearVerifiedStatus() {
        primaryAction = "wait";
        verifiedConnectionState = "";
        activeApplicationId = "";
        authenticated = false;
        primaryActionButton.setText("Refresh status");
        protectionBadge.setText("Unavailable");
        protectionBadge.getStyleClass().removeAll("badge-protected", "badge-warning");
        protectionBadge.getStyleClass().add("badge-warning");
        protectionValue.setText("Not verified");
        connectionValue.setText("Not verified");
        authenticationValue.setText("Not verified");
        activeApplicationValue.setText("None");
        policyValue.setText("-");
        hybridPqcBadge.setVisible(false);
        hybridPqcBadge.setManaged(false);
        capabilityPqcBadge.setVisible(false);
        capabilityPqcBadge.setManaged(false);
        tutorialProtectionState.setText("Waiting for verified status");
        tutorialAuthenticationState.setText("Waiting for verified status");
        tutorialConnectionState.setText("Waiting for verified status");
        walkthrough.clearStatus();
        renderWalkthrough();
        applicationsPane.getChildren().clear();
        emptyApplications.setText("Verify status to view approved applications");
        emptyApplications.setVisible(true);
        emptyApplications.setManaged(true);
    }

    private void showContractFailure(String code) {
        showIssue(code);
        if (code.equals("status_contract_invalid")) {
            clearVerifiedStatus();
        }
    }

    private void showIssue(String code) {
        var guidance = UserGuidance.code(code);
        statusText.setText(guidance.explanation());
        statusDetailsText.setText(guidance.explanation());
        statusGuidanceText.setText(guidance.nextStep());
        showCodeGuidance(code);
    }

    private void showCodeGuidance(String code) {
        safeCodeValue.setText(code);
        safeCodeHelpText.setText(UserGuidance.code(code).explanation());
    }

    private void updateDiagnostics(ClientStatus status) {
        diagnosticsText.setText(
                "protection=" + status.protectionStatusCode() + System.lineSeparator() +
                        "connection=" + status.connectionState() + System.lineSeparator() +
                        "authentication=" + status.authenticationState() + System.lineSeparator() +
                        "authenticationFailure=" +
                        (status.authenticationLastFailureCode().isEmpty()
                                ? "none"
                                : status.authenticationLastFailureCode()) +
                        System.lineSeparator() +
                        "activeApplicationId=" +
                        (status.activeApplicationId().isEmpty()
                                ? "none"
                                : status.activeApplicationId()) +
                        System.lineSeparator() +
                        "hybridPqcConnectionVerified=" +
                        status.connectionSecurity().hybridPqcConnectionVerified() +
                        System.lineSeparator() +
                        "policyGeneration=" + status.policyGeneration() + System.lineSeparator() +
                        "serverTrust=LocalSystem/session-zero verified");
    }

    private static JsonNode requirePayload(IpcResponse response) {
        if (response.payload() == null || response.payload().isNull()) {
            throw new IllegalArgumentException("The IPC response payload is missing.");
        }
        return response.payload();
    }

    private static Throwable unwrap(Throwable failure) {
        var current = failure;
        while ((current instanceof CompletionException || current instanceof java.util.concurrent.ExecutionException)
                && current.getCause() != null) {
            current = current.getCause();
        }
        return current;
    }

    private static void browse(URI uri) throws IOException {
        if (!"https".equalsIgnoreCase(uri.getScheme()) || !Desktop.isDesktopSupported() ||
                !Desktop.getDesktop().isSupported(Desktop.Action.BROWSE)) {
            throw new IOException("The system browser is unavailable.");
        }
        Desktop.getDesktop().browse(uri);
    }

    @Override
    public void close() {
        if (catalogRefresh != null) {
            catalogRefresh.stop();
        }
    }
}
