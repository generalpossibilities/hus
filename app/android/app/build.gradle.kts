plugins {
    id("com.android.application")
    id("kotlin-android")
    // The Flutter Gradle Plugin must be applied after the Android and Kotlin Gradle plugins.
    id("dev.flutter.flutter-gradle-plugin")
}

android {
    namespace = "org.hus.placeholder.hus_app"
    compileSdk = flutter.compileSdkVersion
    ndkVersion = flutter.ndkVersion

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }

    kotlinOptions {
        jvmTarget = JavaVersion.VERSION_11.toString()
    }

    defaultConfig {
        // PLACEHOLDER: the real application id (and its release key) are
        // still to be chosen; operators' admission policies list the id.
        applicationId = "org.hus.placeholder.hus_app"
        // libhus_sdk.so is built for API 24 (cargo ndk --platform 24).
        minSdk = 24
        // Only the ABIs libhus_sdk.so is built for (scripts/android-build.sh);
        // a 32-bit x86 device would otherwise install an app without it.
        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
        targetSdk = flutter.targetSdkVersion
        versionCode = flutter.versionCode
        versionName = flutter.versionName
    }

    buildTypes {
        release {
            // No release key yet: CI builds debug APKs only. Don't ship a
            // debug-signed build.
            signingConfig = signingConfigs.getByName("debug")
        }
    }
}

flutter {
    source = "../.."
}
