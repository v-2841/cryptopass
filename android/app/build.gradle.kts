import java.util.Properties

plugins {
    id("com.android.application")
}

// The release key: from local.properties on the developer's computer, from
// environment variables in GitHub Actions. Without a key the release APK is
// built unsigned, so anyone can build the app.
val localProperties = Properties().apply {
    val file = rootProject.file("local.properties")
    if (file.exists()) file.inputStream().use { load(it) }
}

fun releaseKey(property: String, variable: String): String? =
    System.getenv(variable) ?: localProperties.getProperty("cryptopass.$property")

val keystore = releaseKey("keystore", "CRYPTOPASS_KEYSTORE")

android {
    namespace = "dev.cryptopass"
    compileSdk = 37
    ndkVersion = "30.0.16248370"

    defaultConfig {
        applicationId = "dev.cryptopass"
        // Android 14: every protection the app uses is available.
        minSdk = 34
        targetSdk = 37
        versionCode = 1
        versionName = "1.0.0"

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }

    // Only the memory-hard part of scrypt is written in C: the app's Java
    // heap is too small for 512 MiB or 1 GiB.
    externalNativeBuild {
        ndkBuild {
            path = file("src/main/cpp/Android.mk")
        }
    }

    signingConfigs {
        create("release") {
            if (keystore != null) {
                storeFile = rootProject.file(keystore)
                storePassword = releaseKey("storePassword", "CRYPTOPASS_STORE_PASSWORD")
                keyAlias = releaseKey("keyAlias", "CRYPTOPASS_KEY_ALIAS")
                keyPassword = releaseKey("keyPassword", "CRYPTOPASS_KEY_PASSWORD")
            }
        }
    }

    buildTypes {
        release {
            if (keystore != null) signingConfig = signingConfigs.getByName("release")
            // Shrinks the Kotlin standard library; names are kept (see
            // proguard-rules.pro), so the APK stays easy to inspect.
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    // Tests only: nothing of it goes into the app.
    testImplementation("junit:junit:4.13.2")
}

// Unit tests run on the computer, so they load the same C file built for it.
val hostJni = layout.buildDirectory.dir("host-jni")
val buildHostJni = tasks.register<Exec>("buildHostJni") {
    val source = file("src/main/cpp/romix.c")
    val javaHome = System.getProperty("java.home")
    val out = hostJni.get().asFile
    inputs.file(source)
    outputs.dir(out)
    doFirst { out.mkdirs() }
    commandLine(
        "cc", "-O2", "-Wall", "-Wextra", "-Werror", "-shared", "-fPIC",
        "-I$javaHome/include", "-I$javaHome/include/linux",
        "-o", "$out/libcryptopass.so", source.path,
    )
}

tasks.withType<Test>().configureEach {
    // An input, so that a change in the C code runs the tests again.
    inputs.files(buildHostJni)
    systemProperty("java.library.path", hostJni.get().asFile.path)
}
