plugins { kotlin("jvm"); application }
dependencies {
    implementation(project(":server-runtime"))
    implementation(libs.kotlinx.coroutines.core)
}
application { mainClass.set("MainKt") }
