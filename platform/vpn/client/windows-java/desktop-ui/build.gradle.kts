plugins {
    application
    id("org.openjfx.javafxplugin") version "0.1.0"
    id("org.beryx.jlink") version "4.0.2"
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(25))
    }
    modularity.inferModulePath.set(true)
}

dependencies {
    implementation(project(":ipc-contract"))
    implementation(project(":windows-native"))

    testImplementation(platform("org.junit:junit-bom:6.0.0"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

javafx {
    version = "25.0.4"
    modules = listOf("javafx.controls", "javafx.fxml")
}

application {
    mainModule.set("com.securetransmission.client.ui")
    mainClass.set("com.securetransmission.client.ui.SecureTransmissionApplication")
    applicationDefaultJvmArgs = listOf(
        "--enable-native-access=com.securetransmission.client.windows,javafx.graphics"
    )
}

jlink {
    options = listOf(
        "--strip-debug",
        "--compress", "zip-6",
        "--no-header-files",
        "--no-man-pages"
    )
    launcher {
        name = "SecureTransmission.VpnClient.Ui"
        noConsole = true
        jvmArgs = listOf(
            "--enable-native-access=com.securetransmission.client.windows,javafx.graphics"
        )
    }
    jpackage {
        imageName = "SecureTransmission.VpnClient.Ui"
        installerName = "SecureTransmission.VpnClient.Ui"
        appVersion = providers.gradleProperty("secureTransmissionAppVersion")
            .getOrElse("0.2.0")
        vendor = "Secure Transmission"
        skipInstaller = true
        jvmArgs = listOf(
            "--enable-native-access=com.securetransmission.client.windows,javafx.graphics"
        )
    }
}
