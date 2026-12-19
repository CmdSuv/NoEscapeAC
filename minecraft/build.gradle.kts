// The engine version has one source of truth: include/noescape/core/version.hpp (also read by CMake).
val versionHeader = rootDir.resolve("../include/noescape/core/version.hpp")
val engineVersion: String = run {
    val text = versionHeader.readText()
    fun part(name: String): String =
        Regex("#define NOESCAPE_VERSION_$name +([0-9]+)").find(text)?.groupValues?.get(1)
            ?: throw GradleException("Could not read NOESCAPE_VERSION_$name from $versionHeader")
    "${part("MAJOR")}.${part("MINOR")}.${part("PATCH")}"
}

subprojects {
    apply(plugin = "java-library")

    group = "io.github.cmdsuv.noescape"
    version = engineVersion

    repositories {
        mavenCentral()
    }

    tasks.withType<JavaCompile>().configureEach {
        options.release.set(21)
        options.encoding = "UTF-8"
        options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
    }

    tasks.withType<Test>().configureEach {
        useJUnitPlatform()
        testLogging {
            events("failed")
            exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
        }
    }
}
