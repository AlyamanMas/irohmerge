allprojects {
    repositories {
        google()
        mavenCentral()
        // bitfire synctools (DAVx5's contacts/calendar mapping), built from source by JitPack.
        maven("https://jitpack.io") {
            content { includeGroup("com.github.bitfireAT") }
        }
    }
}

val newBuildDir: Directory =
    rootProject.layout.buildDirectory
        .dir("../../build")
        .get()
rootProject.layout.buildDirectory.value(newBuildDir)

subprojects {
    val newSubprojectBuildDir: Directory = newBuildDir.dir(project.name)
    project.layout.buildDirectory.value(newSubprojectBuildDir)
}
subprojects {
    project.evaluationDependsOn(":app")
}

// Android lint crashes (NoSuchMethodError in its Javadoc parser) while analysing some
// third-party plugin modules (camera_android_camerax, image_picker_android), which
// breaks release builds. Skip the release lint check for plugins; :app is still linted.
subprojects {
    if (name != "app") {
        tasks.matching { it.name.startsWith("lintVital") }.configureEach { enabled = false }
    }
}

tasks.register<Delete>("clean") {
    delete(rootProject.layout.buildDirectory)
}
