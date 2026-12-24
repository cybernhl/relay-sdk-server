pluginManagement { repositories { google(); mavenCentral(); gradlePluginPortal() } }
dependencyResolutionManagement { repositories { google(); mavenCentral(); mavenLocal() } }
rootProject.name = "relay-sdk-server"
include(":server-api")
// Runtime/sample need relay-sdk-core: composite build when sibling checkout exists,
// otherwise published artifacts from mavenLocal (RELAY_CORE_PUBLISHED=1).
val coreSibling = file("../../relay-sdk-core/kmp")
if (coreSibling.exists()) {
    includeBuild(coreSibling)
    include(":server-runtime", ":sample", ":spring-boot-starter", ":sample-spring-boot")
} else if (System.getenv("RELAY_CORE_PUBLISHED") == "1") {
    include(":server-runtime", ":sample", ":spring-boot-starter", ":sample-spring-boot")
}
