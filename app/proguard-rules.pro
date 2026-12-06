# kotlinx.serialization
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.**
-keepclassmembers class **$$serializer { *; }
-keepclasseswithmembers class ua.lars.netguard.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class ua.lars.netguard.**$$serializer { *; }
-keep @kotlinx.serialization.Serializable class ua.lars.netguard.** { *; }

# OkHttp
-dontwarn okhttp3.**
-dontwarn okio.**
