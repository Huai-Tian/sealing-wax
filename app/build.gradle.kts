import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

kotlin {
    compilerOptions {
        jvmTarget.set(JvmTarget.JVM_17)
    }
}

android {
    namespace = "sealing.wax"
    // minor SDK 平台(批次 D 依赖巡检):Compose BOM 2026.11.01 要求
    // compileSdk 37.1;targetSdk 维持 37 不动(编译面升级零运行时行为
    // 变化,目标面升级属用户裁决)
    compileSdk = 37
    compileSdkMinor = 1

    defaultConfig {
        applicationId = "sealing.wax"
        minSdk = 24
        targetSdk = 37
        // 1.1.1(批A'-F'):包格式 v3 密度毫位对+流头 words 声明+多语种
        // 外衣(en/ru 上架,空格显示层/全小写/逐语种标点)+语言包导入
        // 通道(批D')+加载器模糊测试(批E'),详见 README_AGENT 台账
        versionCode = 3
        versionName = "1.1.1"

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
        }
    }

    buildTypes {
        release {
            optimization {
                // DO NOT drop packageScope entirely: on AGP 9.5.1 a bare
                // `enable = true` makes R8 lose the app/library rooting and
                // strips everything except explicit -keep classes (verified:
                // 107 app classes + all of Tink/ZXing in usage.txt).
                //
                // DO NOT add "kotlin.**" to the scope either: it lets R8
                // vertically merge the kotlin stdlib's package-private
                // multi-facade classes (CollectionsKt__*) and AGP 9.1's
                // default repackaging then moves the merged subclass to the
                // root package — public class extending a package-private
                // superclass across packages, IllegalAccessError at first
                // load (real-device startup crash, twice).
                enable = true
                packageScope = setOf("androidx.**", "kotlinx.**")
            }
        }
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    buildFeatures {
        compose = true
    }
    // JVM 单测里 android.jar 的 stub 方法返回默认值而非抛异常
    // (SWX-AUDIT-16 测试基建配套):fsyncDir 的 Os.fsync 在纯 JVM
    // 单测中退化为 no-op(真机不受影响),台账首建路径的断言不因此
    // 误判写失败
    testOptions {
        unitTests.isReturnDefaultValues = true
    }
    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }

    // ABI 分包:assemble 各产出独立 APK + universal 通用包(文件名带 ABI 段,
    // CI 与发布页路径随之改变)。侧载分发无需按 ABI 拆 versionCode——那是
    // Play 上架的要求,届时再加。
    splits {
        abi {
            isEnable = true
            reset()
            include("arm64-v8a", "armeabi-v7a", "x86_64", "x86")
            isUniversalApk = true
        }
    }
}

dependencies {
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.material.icons.extended)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.tink.android)
    implementation(libs.zxing.core)
    debugImplementation(libs.androidx.compose.ui.tooling)
    // 纯 JVM 单元测试(三方七轮首套):直测 internal 文件层逻辑,
    // 不依赖设备与 Android 运行时;跑 gradlew :app:testDebugUnitTest
    testImplementation(libs.junit)
}