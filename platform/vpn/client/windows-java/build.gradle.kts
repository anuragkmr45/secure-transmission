import org.gradle.api.tasks.compile.JavaCompile
import org.gradle.api.tasks.testing.Test

plugins {
    base
}

allprojects {
    group = "com.securetransmission.client"
    version = "0.2.0-SNAPSHOT"

    dependencyLocking {
        lockAllConfigurations()
    }
}

providers.gradleProperty("secureTransmissionBuildRoot").orNull?.let { configuredRoot ->
    val externalRoot = file(configuredRoot)
    layout.buildDirectory.set(externalRoot.resolve("root"))
    subprojects {
        layout.buildDirectory.set(externalRoot.resolve(name))
    }
}

subprojects {
    tasks.withType<JavaCompile>().configureEach {
        options.release.set(25)
        options.encoding = "UTF-8"
        options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
    }

    tasks.withType<Test>().configureEach {
        useJUnitPlatform()
        failFast = true
        // Gradle patches test classes into an unnamed test module; production stays narrowly named.
        jvmArgs("--enable-native-access=ALL-UNNAMED")
        testLogging {
            events("failed", "skipped")
            showExceptions = true
            showCauses = true
            showStackTraces = true
        }
    }
}
