pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
        // public, but GitHub wants to know who asks
        maven("https://maven.pkg.github.com/bitwarden/sdk") {
            content { includeGroup("com.bitwarden") }
            credentials {
                username = "token"
                password = System.getenv("GITHUB_TOKEN")
            }
        }
    }
    // same versions of Kotlin and of every library as app
    versionCatalogs { create("libs") { from(files("app/gradle/libs.versions.toml")) } }
}
rootProject.name = "phone"
