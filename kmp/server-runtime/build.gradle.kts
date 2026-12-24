plugins {
    alias(libs.plugins.kotlin.multiplatform)
    alias(libs.plugins.kotlin.serialization)
    id("maven-publish")
    if (System.getenv("RELAY_ANDROID") == "1") {
        alias(libs.plugins.android.library)
    }
}
kotlin {
    jvm()
    if (System.getenv("RELAY_ANDROID") == "1") {
        androidTarget { publishLibraryVariants("release") }
    }
    iosX64(); iosArm64(); iosSimulatorArm64()
    sourceSets {
        commonMain.dependencies {
            implementation(libs.kotlinx.coroutines.core)
            implementation(libs.kotlinx.serialization.json)
            api(project(":server-api"))
            api("com.cybernhl.relay:envelope:0.2.0-SNAPSHOT")
            api("com.cybernhl.relay:crypto:0.2.0-SNAPSHOT")
            api("com.cybernhl.relay:session:0.2.0-SNAPSHOT")
            api("com.cybernhl.relay:transport:0.2.0-SNAPSHOT")
        }
        commonTest.dependencies { implementation(kotlin("test")) }
    }
}
if (System.getenv("RELAY_ANDROID") == "1") {
    extensions.configure<com.android.build.gradle.LibraryExtension>("android") { namespace = "com.cybernhl.relay.server.runtime"; compileSdk = 34; defaultConfig { minSdk = 24 } }
}
