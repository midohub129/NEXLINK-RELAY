plugins {
    kotlin("jvm") version "2.1.20"
    kotlin("plugin.serialization") version "2.1.20"
    application
}

repositories { mavenCentral() }

val ktorVersion = "3.1.3"

dependencies {
    implementation("io.ktor:ktor-server-core-jvm:$ktorVersion")
    implementation("io.ktor:ktor-server-netty-jvm:$ktorVersion")
    implementation("io.ktor:ktor-server-websockets-jvm:$ktorVersion")
    implementation("io.ktor:ktor-server-content-negotiation-jvm:$ktorVersion")
    implementation("io.ktor:ktor-serialization-kotlinx-json-jvm:$ktorVersion")
    implementation("com.zaxxer:HikariCP:6.3.0")
    implementation("org.postgresql:postgresql:42.7.5")
    implementation("org.flywaydb:flyway-core:11.8.2")
    implementation("org.flywaydb:flyway-database-postgresql:11.8.2")
    testImplementation(kotlin("test"))
    testImplementation("org.junit.jupiter:junit-jupiter:5.11.4")
    testImplementation("io.ktor:ktor-server-test-host-jvm:$ktorVersion")
    // Test-only: real Tink keysets and signatures to prove the wire-level contract with Android.
    testImplementation("com.google.crypto.tink:tink:1.18.0")
}

kotlin {
    jvmToolchain(21)
    sourceSets {
        main {
            kotlin.srcDir("app/src/main/kotlin")
            resources.srcDir("app/src/main/resources")
        }
        test {
            kotlin.srcDir("app/src/test/kotlin")
            resources.srcDir("app/src/test/resources")
        }
    }
}

application { mainClass.set("com.nexlink.relay.ApplicationKt") }

tasks.test { useJUnitPlatform() }
