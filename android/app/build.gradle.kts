import org.gradle.api.GradleException
import java.io.File
import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

val uniffiOutDir = layout.buildDirectory.dir("generated/source/uniffi")
val jniLibsDir = layout.projectDirectory.dir("src/main/jniLibs")
val rustCoreDir = rootProject.layout.projectDirectory.dir("../core")

android {
    namespace = "dev.mxwq.pass"
    compileSdk = 37
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "dev.mxwq.pass"
        minSdk = 28
        targetSdk = 37
        versionCode = 2
        versionName = "0.3.0"

        ndk {
            abiFilters += listOf("arm64-v8a")
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    sourceSets {
        getByName("main") {
            kotlin.directories.add(uniffiOutDir.get().asFile.absolutePath)
        }
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }

    testOptions {
        unitTests.isReturnDefaultValues = true
    }
}

val buildRustCore = tasks.register("buildRustCore") {
    group = "build"
    description = "Builds Rust pass_core for arm64-v8a via cargo-ndk and generates UniFFI Kotlin bindings."

    inputs.file(rustCoreDir.file("Cargo.toml"))
    inputs.file(rustCoreDir.file("Cargo.lock"))
    val bindingsConfig = rootProject.layout.projectDirectory.file("uniffi.toml").asFile
    inputs.file(bindingsConfig)
    inputs.dir(rustCoreDir.dir("src"))
    outputs.dir(uniffiOutDir)
    outputs.file(jniLibsDir.file("arm64-v8a/libpass_core.so"))

    val coreDirFile = rustCoreDir.asFile
    val jniDirFile = jniLibsDir.asFile
    val outDirFile = uniffiOutDir.get().asFile
    val localPropsFile = rootProject.layout.projectDirectory.file("local.properties").asFile
    val ndkVer = android.ndkVersion

    doLast {
        val home = System.getProperty("user.home")
        val existingPath = System.getenv("PATH") ?: ""
        val pathWithCargo = "$home/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:$existingPath"

        val sdkDir = run {
            val fromEnv = System.getenv("ANDROID_HOME") ?: System.getenv("ANDROID_SDK_ROOT")
            if (!fromEnv.isNullOrBlank()) {
                fromEnv
            } else if (localPropsFile.exists()) {
                val props = Properties()
                localPropsFile.inputStream().use { props.load(it) }
                props.getProperty("sdk.dir") ?: "$home/Library/Android/sdk"
            } else {
                "$home/Library/Android/sdk"
            }
        }
        val ndkDir = System.getenv("ANDROID_NDK_HOME")?.takeIf { it.isNotBlank() }
            ?: File(File(sdkDir, "ndk"), ndkVer).absolutePath

        val env = mutableMapOf<String, String>()
        env.putAll(System.getenv())
        env["PATH"] = pathWithCargo
        env["ANDROID_NDK_HOME"] = ndkDir

        jniDirFile.mkdirs()
        outDirFile.mkdirs()

        fun runProc(cmd: List<String>, workDir: File) {
            val pb = ProcessBuilder(cmd)
                .directory(workDir)
                .redirectErrorStream(true)
            pb.environment().putAll(env)
            val proc = pb.start()
            val output = proc.inputStream.bufferedReader().readText()
            val code = proc.waitFor()
            if (code != 0) {
                throw GradleException("Command failed (exit $code): ${cmd.joinToString(" ")}\n$output")
            }
        }

        // 1. Cross-compile libpass_core.so for arm64-v8a via cargo-ndk
        runProc(
            listOf(
                "cargo", "ndk",
                "-t", "arm64-v8a",
                "--platform", "28",
                "-o", jniDirFile.absolutePath,
                "build", "--locked", "--release", "--lib"
            ),
            coreDirFile
        )

        val soFile = File(jniDirFile, "arm64-v8a/libpass_core.so")
        if (!soFile.exists()) {
            throw GradleException("Expected compiled shared library at ${soFile.absolutePath}")
        }

        // 2. Build unstripped host cdylib in isolated bindgen target-dir so uniffi-bindgen
        //    always sees symbol metadata on both macOS and Linux (even with strip = "symbols").
        val bindgenTargetDir = File(coreDirFile, "target/bindgen")
        val osName = System.getProperty("os.name").lowercase()
        val hostLibName = when {
            osName.contains("mac") -> "libpass_core.dylib"
            osName.contains("win") -> "pass_core.dll"
            else -> "libpass_core.so"
        }
        val unstrippedEnv = env.toMutableMap()
        unstrippedEnv["CARGO_PROFILE_RELEASE_STRIP"] = "none"

        fun runProcEnv(cmd: List<String>, workDir: File, customEnv: Map<String, String>) {
            val pb = ProcessBuilder(cmd)
                .directory(workDir)
                .redirectErrorStream(true)
            pb.environment().putAll(customEnv)
            val proc = pb.start()
            val output = proc.inputStream.bufferedReader().readText()
            val code = proc.waitFor()
            if (code != 0) {
                throw GradleException("Command failed (exit $code): ${cmd.joinToString(" ")}\n$output")
            }
        }

        runProcEnv(
            listOf(
                "cargo", "build",
                "--locked", "--release", "--lib",
                "--target-dir", bindgenTargetDir.absolutePath
            ),
            coreDirFile,
            unstrippedEnv
        )
        val hostLibFile = File(bindgenTargetDir, "release/$hostLibName")
        if (!hostLibFile.exists()) {
            throw GradleException("Expected host library at ${hostLibFile.absolutePath}")
        }

        // 3. Generate UniFFI Kotlin bindings and fail closed if output is missing
        runProc(
            listOf(
                "cargo", "run",
                "--locked", "--release",
                "--features", "bindgen",
                "--bin", "uniffi-bindgen",
                "--target-dir", bindgenTargetDir.absolutePath,
                "--",
                "generate",
                "--library", hostLibFile.absolutePath,
                "--language", "kotlin",
                "--config", bindingsConfig.absolutePath,
                "--no-format",
                "--out-dir", outDirFile.absolutePath
            ),
            coreDirFile
        )
        val generatedKt = File(outDirFile, "uniffi/pass_core/pass_core.kt")
        if (!generatedKt.exists()) {
            throw GradleException("uniffi-bindgen did not generate ${generatedKt.absolutePath}")
        }
    }
}

tasks.named("preBuild") {
    dependsOn(buildRustCore)
}

dependencies {
    val composeBom = platform("androidx.compose:compose-bom:2025.02.00")
    implementation(composeBom)

    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.activity:activity-compose:1.10.0")
    implementation("androidx.autofill:autofill:1.3.0")
    implementation("androidx.credentials:credentials:1.5.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.lifecycle:lifecycle-process:2.8.7")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.biometric:biometric:1.1.0")

    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")

    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.1")
    implementation("com.squareup.okhttp3:okhttp:4.12.0")

    // UniFFI Kotlin JNA runtime
    implementation("net.java.dev.jna:jna:5.15.0@aar")

    // Local QR scanner (CameraX + ZXing, zero Play Services dependency)
    implementation("androidx.camera:camera-core:1.4.1")
    implementation("androidx.camera:camera-camera2:1.4.1")
    implementation("androidx.camera:camera-lifecycle:1.4.1")
    implementation("androidx.camera:camera-view:1.4.1")
    implementation("com.google.zxing:core:3.5.3")

    testImplementation("junit:junit:4.13.2")
    testImplementation("com.squareup.okhttp3:mockwebserver:4.12.0")
    testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.10.1")
}
