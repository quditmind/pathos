// Governed Code plugin for JetBrains IDEs (IntelliJ Platform).
// Every version is pinned here or in gradle.properties; Gradle verifies the
// SHA-256 of every downloaded artifact against gradle/verification-metadata.xml.

import org.jetbrains.intellij.platform.gradle.IntelliJPlatformType
import org.jetbrains.intellij.platform.gradle.TestFrameworkType
import org.jetbrains.kotlin.gradle.dsl.JvmDefaultMode
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.dsl.KotlinVersion

plugins {
    id("org.jetbrains.kotlin.jvm") version "2.4.21"
    id("org.jetbrains.intellij.platform") version "2.20.1"
}

group = "io.github.quditmind.governedcode"
version = providers.gradleProperty("pluginVersion").get()

repositories {
    mavenCentral()
    intellijPlatform {
        defaultRepositories()
    }
    // Remote-Robot client of the opt-in UI test (uiTest source set) only.
    maven("https://packages.jetbrains.team/maven/p/ij/intellij-dependencies") {
        content { includeGroup("com.intellij.remoterobot") }
    }
}

// UI test against a real IDE (opt-in, scripts/jetbrains-ui-test.sh): drives the
// IDE started by runIdeForUiTests through the Remote-Robot server plugin. Not
// part of `build`.
val uiTest: SourceSet = sourceSets.create("uiTest")

java {
    sourceCompatibility = JavaVersion.VERSION_21
    targetCompatibility = JavaVersion.VERSION_21
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_21)
        // The IDE provides the Kotlin standard library; do not use newer API than 2025.3 bundles.
        apiVersion.set(KotlinVersion.KOTLIN_2_2)
        languageVersion.set(KotlinVersion.KOTLIN_2_2)
        // Java default methods for interfaces: no Kotlin bridges overriding platform
        // interface defaults (flagged as deprecated/experimental API use by the verifier).
        jvmDefault.set(JvmDefaultMode.NO_COMPATIBILITY)
    }
}

val remoteRobotVersion = providers.gradleProperty("remoteRobotVersion").get()

dependencies {
    intellijPlatform {
        intellijIdea(providers.gradleProperty("platformVersion"))
        testFramework(TestFrameworkType.Platform)
    }
    testImplementation("junit:junit:4.13.2")
    testImplementation("org.opentest4j:opentest4j:1.3.0")

    uiTest.implementationConfigurationName(kotlin("stdlib"))
    uiTest.implementationConfigurationName("com.intellij.remoterobot:remote-robot:$remoteRobotVersion")
    uiTest.implementationConfigurationName("com.intellij.remoterobot:remote-fixtures:$remoteRobotVersion")
    uiTest.implementationConfigurationName("junit:junit:4.13.2")
}

intellijPlatform {
    // No settings search index: building it starts a headless IDE.
    buildSearchableOptions = false
    // No forms or Java @NotNull to instrument.
    instrumentCode = false

    pluginConfiguration {
        id = "io.github.quditmind.governedcode"
        name = "Governed Code Security"
        version = providers.gradleProperty("pluginVersion")
        ideaVersion {
            sinceBuild = providers.gradleProperty("pluginSinceBuild")
            untilBuild = providers.gradleProperty("pluginUntilBuild")
        }
    }

    pluginVerification {
        ides {
            current()
            create(IntelliJPlatformType.IntellijIdea, providers.gradleProperty("verifierIdeVersion").get())
        }
    }
}

intellijPlatformTesting {
    runIde {
        // The real IDE with this plugin and the Remote-Robot server (port 8082,
        // loopback only), opening the project given by -PuiTestProject. It needs a
        // display: scripts/jetbrains-ui-test.sh runs it under Xvfb in a container.
        register("runIdeForUiTests") {
            task {
                val project = providers.gradleProperty("uiTestProject")
                argumentProviders += CommandLineArgumentProvider { listOfNotNull(project.orNull) }
                jvmArgumentProviders += CommandLineArgumentProvider {
                    listOf(
                        "-Drobot-server.port=8082",
                        "-Drobot-server.host.public=false",
                        "-Dide.mac.message.dialogs.as.sheets=false",
                        "-Djb.privacy.policy.text=<!--999.999-->",
                        "-Djb.consents.confirmation.enabled=false",
                        "-Didea.trust.all.projects=true",
                        "-Dide.show.tips.on.startup.default.value=false",
                        "-Didea.initially.ask.config=never",
                        "-Dide.newUsersOnboarding=false",
                        "-Dide.experimental.ui=true",
                    )
                }
            }
            plugins {
                robotServerPlugin(remoteRobotVersion)
            }
        }
    }
}

tasks {
    test {
        // Headless IDE for BasePlatformTestCase.
        systemProperty("java.awt.headless", "true")
    }

    register<Test>("uiTest") {
        description = "Drives the IDE started by runIdeForUiTests (scripts/jetbrains-ui-test.sh)."
        group = "verification"
        testClassesDirs = uiTest.output.classesDirs
        classpath = uiTest.runtimeClasspath
        // Never part of `check`/`build`; always runs when asked for.
        outputs.upToDateWhen { false }
        // Gson in the Remote-Robot client reads JDK exception fields.
        jvmArgs("--add-opens", "java.base/java.lang=ALL-UNNAMED")
        systemProperty("governedcode.uitest.robotUrl", providers.gradleProperty("uiTestRobotUrl").getOrElse("http://127.0.0.1:8082"))
        systemProperty("governedcode.uitest.stubPort", providers.gradleProperty("uiTestStubPort").getOrElse("18090"))
        systemProperty("governedcode.uitest.reportDir", layout.buildDirectory.dir("reports/ui-test").get().asFile.absolutePath)
        testLogging {
            events("passed", "failed", "skipped", "standard_out", "standard_error")
            exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
        }
    }
}
