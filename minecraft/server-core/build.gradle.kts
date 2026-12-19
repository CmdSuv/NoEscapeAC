description = "NoEscapeAC Minecraft server-side check engine (platform independent, thread safe)"

dependencies {
    testImplementation(platform("org.junit:junit-bom:5.11.4"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.jar {
    manifest {
        attributes(
            "Implementation-Title" to "noescape-server-core",
            "Implementation-Version" to project.version,
        )
    }
}
