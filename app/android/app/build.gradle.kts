plugins {
    id("com.android.application")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

android {
    namespace = "org.irohmerge.app"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
        // synctools (ical4j) uses java.time APIs not present on older Android versions.
        isCoreLibraryDesugaringEnabled = true
    }

    defaultConfig {
        applicationId = "org.irohmerge.app"
        // You can update the following values to match your application needs.
        // For more information, see: https://flutter.dev/to/review-gradle-config.
        // synctools needs Android 7.
        minSdk = maxOf(24, flutter.minSdkVersion)
        targetSdk = flutter.targetSdkVersion
        // Uses the version code from pubspec.yaml. When using split APKs, 1000 * ABI_VERSION
        // is added automatically by Flutter. (https://developer.android.com/studio/build/configure-apk-splits#configure-APK-versions)
        // You can force using the value of versionCode by specifying the `-P force-version-code-ignoring-abi=true`
        // flag during build.
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    buildTypes {
        release {
            // TODO: Add your own signing config for the release build.
            // Signing with the debug keys for now, so `flutter run --release` works.
            signingConfig = signingConfigs.getByName("debug")
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
    }
}

flutter {
    source = "../.."
}

dependencies {
    // Last commit of bitfireAT/synctools (now part of DAVx5), GPLv3.
    implementation("com.github.bitfireAT:synctools:cb4f75fd5d71c1960c9a59e1b873aea5433bcbeb")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.11.0")
    coreLibraryDesugaring("com.android.tools:desugar_jdk_libs:2.1.5")
}

// Build the Rust core (crates/ffi) for all Android ABIs with cargo-ndk.
val cargoNdk = tasks.register<Exec>("cargoNdk") {
    val repo = rootProject.projectDir.resolve("../..")
    workingDir = repo
    val release = gradle.startParameter.taskNames.any { it.contains("Release", ignoreCase = true) }
    val args = mutableListOf(
        "cargo", "ndk",
        "-t", "arm64-v8a", "-t", "armeabi-v7a", "-t", "x86_64",
        "-P", "24",
        "-o", projectDir.resolve("src/main/jniLibs").absolutePath,
        "build", "-p", "irohmerge-ffi",
    )
    if (release) args += "--release"
    commandLine(args)
    inputs.dir(repo.resolve("crates"))
    inputs.file(repo.resolve("Cargo.lock"))
    outputs.dir(projectDir.resolve("src/main/jniLibs"))
    // Dependencies that are themselves cdylibs (iroh) get copied too; only ours is used.
    doLast {
        projectDir.resolve("src/main/jniLibs").walk()
            .filter { it.isFile && it.name.endsWith(".so") && it.name != "libirohmerge_ffi.so" }
            .forEach { it.delete() }
    }
}
tasks.named("preBuild") { dependsOn(cargoNdk) }
