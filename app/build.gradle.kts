plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

val archives = providers.gradleProperty("steerArchives").orNull
val steerVersion = rootProject.file("steer/VERSION").readText().trim()

android {
    namespace = "org.splify2.steerui"
    compileSdk = 36
    ndkVersion = "27.2.12479018"
    defaultConfig {
        applicationId = "org.splify2.steerui"
        minSdk = 29
        targetSdk = 34
        versionCode = 13
        versionName = "0.9.1"
        buildConfigField("String", "STEER_VERSION", "\"$steerVersion\"")
        ndk { abiFilters += listOf("arm64-v8a", "x86_64") }
        externalNativeBuild {
            cmake {
                arguments += "-DANDROID_SUPPORT_FLEXIBLE_PAGE_SIZES=ON"
                targets += "steerui"
                archives?.let { arguments += "-DSTEER_ARCHIVES=$it" }
            }
        }
    }
    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }
    // Release signing comes from CI secrets only; the keystore is never committed.
    val keystore = System.getenv("STEERUI_KEYSTORE")
    if (keystore != null) {
        signingConfigs {
            create("release") {
                storeFile = file(keystore)
                storePassword = System.getenv("STEERUI_KEYSTORE_PASSWORD")
                keyAlias = System.getenv("STEERUI_KEY_ALIAS") ?: "steerui"
                keyPassword = System.getenv("STEERUI_KEYSTORE_PASSWORD")
            }
        }
        buildTypes.getByName("release").signingConfig = signingConfigs.getByName("release")
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2025.05.01"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended:1.7.8")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.9.0")
    implementation("androidx.lifecycle:lifecycle-viewmodel-ktx:2.9.0")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.10.2")
    val cameraX = "1.4.2"
    implementation("androidx.camera:camera-camera2:$cameraX")
    implementation("androidx.camera:camera-lifecycle:$cameraX")
    implementation("androidx.camera:camera-view:$cameraX")
    implementation("com.google.zxing:core:3.5.3")
    // Same JSON parser for the subscription wire format on Android and the host JVM.
    implementation("com.google.code.gson:gson:2.13.1")
    testImplementation("junit:junit:4.13.2")
}
