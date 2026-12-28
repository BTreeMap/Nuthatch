plugins {
    kotlin("jvm") version libs.versions.kotlin.get()
    alias(libs.plugins.kotlin.serialization)
    alias(libs.plugins.ksp)
    application
}

val sdk = configurations.create("sdk") { isTransitive = false }
dependencies { sdk("com.bitwarden:sdk-android:${libs.versions.bitwardenSdk.get()}@aar") }
val sdkClasses = tasks.register<Copy>("sdkClasses") {
    from({ zipTree(sdk.singleFile) }) { include("classes.jar") }
    into(layout.buildDirectory.dir("sdk"))
}
val pick = tasks.register<Exec>("pick") {
    val picked = layout.buildDirectory.dir("picked")
    dependsOn(sdkClasses)
    inputs.files("pick.py", fileTree("app") { include("*/src/main/**") }, fileTree("src"), fileTree("system"))
    outputs.dir(picked)
    commandLine("python3", "pick.py", "app", picked.get(), layout.buildDirectory.file("sdk/classes.jar").get(), "src", "system")
}

kotlin {
    sourceSets.main { kotlin.srcDirs("src", "system", pick) }
    compilerOptions { suppressWarnings = true }
}
ksp { arg("room.schemaLocation", "$projectDir/app/app/schemas") }

dependencies {
    implementation(files(layout.buildDirectory.file("sdk/classes.jar")) { builtBy(sdkClasses) })
    implementation(kotlin("reflect"))
    implementation(libs.kotlinx.coroutines.core)
    implementation(libs.kotlinx.collections.immutable)
    implementation(libs.kotlinx.serialization)
    implementation(platform(libs.square.okhttp.bom))
    implementation(libs.square.okhttp)
    implementation(libs.square.okhttp.logging)
    implementation(platform(libs.square.retrofit.bom))
    implementation(libs.square.retrofit)
    implementation(libs.square.retrofit.kotlinx.serialization)
    implementation(libs.androidx.room3.runtime)
    ksp(libs.androidx.room3.compiler)
    implementation("androidx.sqlite:sqlite-bundled")
    implementation("com.google.dagger:hilt-core:${libs.versions.hilt.get()}")
    implementation("net.java.dev.jna:jna:5.19.1")
}

application {
    mainClass = "phone.MainKt"
    applicationDefaultJvmArgs = listOf("-XX:+UseSerialGC")
}
