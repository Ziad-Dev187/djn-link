# Djn Link R8 rules: keep manifest entry-point class names + constructors
# (framework instantiates them by name; lifecycle overrides are kept by R8
# via the android.jar hierarchy). Everything else shrinks/obfuscates.
# No reflection on own members anywhere, so narrow keeps are safe.
-keep class com.ziad.djnlink.MainActivity { public <init>(); }
-keep class com.ziad.djnlink.ClipboardSendActivity { public <init>(); }
-keep class com.ziad.djnlink.LinkService { public <init>(); }
-keep class com.ziad.djnlink.ClipboardTileService { public <init>(); }
-keep class com.ziad.djnlink.NotificationMirrorService { public <init>(); }
-keep class com.ziad.djnlink.CameraActivity { public <init>(); }
-keep class com.ziad.djnlink.UpdateProvider { public <init>(); }
-keep class com.ziad.djnlink.R { public <init>(); }
-keep class com.ziad.djnlink.R$* { public <init>(); }
-dontwarn com.google.zxing.**
-renamesourcefileattribute SourceFile

# No log output in release builds, ever (clipboard/notification content
# must not reach logcat through a future debug line).
-assumenosideeffects class android.util.Log {
    public static *** v(...);
    public static *** d(...);
    public static *** i(...);
    public static *** w(...);
    public static *** e(...);
    public static *** wtf(...);
}
