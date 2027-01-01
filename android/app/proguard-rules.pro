-keep class org.hush.client.MainActivity { *; }
-keepclasseswithmembernames class * {
    native <methods>;
}
-keep class org.hush.client.MainActivity$Companion { *; }
-keep class org.hush.client.ScreenShareService { *; }
-keep class org.hush.client.ScreenShareNative { *; }
-keep class androidx.core.content.FileProvider { *; }
