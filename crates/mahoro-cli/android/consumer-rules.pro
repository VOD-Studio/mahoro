-keep class org.mahoro.android.Mahoro { public static native <methods>; }
-keep interface org.mahoro.android.Mahoro$Host { *; }
-keepclassmembers class * implements org.mahoro.android.Mahoro$Host {
    public boolean protect(int);
    public int connectionOwnerUid(int, java.lang.String, int, java.lang.String, int);
    public java.lang.String packageName(int);
}
