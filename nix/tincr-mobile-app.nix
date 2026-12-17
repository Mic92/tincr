{
  lib,
  stdenv,
  gradle,
  jdk17,
  androidenv,
  tincd-android,
  # Emulator runs x86_64 while devices want aarch64.
  abi ? "arm64-v8a",
  # Release: unsigned release APK only, no test APK.
  release ? false,
  versionCode ? 1,
}:
let
  android = import ./android-env.nix { inherit lib androidenv; };
  abiTarget = {
    "arm64-v8a" = "aarch64-linux-android";
    "x86_64" = "x86_64-linux-android";
  };
  tincd = tincd-android.override { target = abiTarget.${abi}; };
in
stdenv.mkDerivation (finalAttrs: {
  pname = "tincr-mobile-app";
  version = "0.1.0";

  # The emulator test reuses the main app's mesh fixtures (../android).
  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../tincr-mobile/app/src
      ../tincr-mobile/app/build.gradle.kts
      ../tincr-mobile/build.gradle.kts
      ../tincr-mobile/settings.gradle.kts
      ../tincr-mobile/gradle.properties
      ../android/app/src/androidTest/assets
    ];
  };
  sourceRoot = "${finalAttrs.src.name}/tincr-mobile";

  nativeBuildInputs = [
    gradle
    jdk17
  ];

  # Own lockfile: androidx.test resolves to versions the main app's
  # (compose-bumped) graph never fetched.
  mitmCache = gradle.fetchDeps {
    pkg = finalAttrs.finalPackage;
    data = ./tincr-mobile-app-deps.json;
  };

  postPatch = ''
    mkdir -p app/src/main/jniLibs/${abi}
    cp ${tincd}/bin/tincd app/src/main/jniLibs/${abi}/libtincd.so
    echo "android.aapt2FromMavenOverride=${android.aapt2}" >> gradle.properties
    sed -i 's/versionCode = 1$/versionCode = ${toString versionCode}/' app/build.gradle.kts
  '';

  preBuild = ''
    export ANDROID_USER_HOME=$TMPDIR/android-user
  '';

  gradleBuildTask =
    if release then
      [ "assembleRelease" ]
    else
      [
        "assembleDebug"
        "assembleDebugAndroidTest"
      ];
  # AGP variant matching breaks the generic nixDownloadDeps task.
  gradleUpdateTask = "assembleDebug assembleDebugAndroidTest";

  env.ANDROID_HOME = android.fullSdkRoot;

  installPhase = ''
    runHook preInstall
  ''
  + (
    if release then
      ''
        install -Dm644 app/build/outputs/apk/release/app-release-unsigned.apk \
          $out/tincr-mobile.apk
      ''
    else
      ''
        install -Dm644 app/build/outputs/apk/debug/app-debug.apk \
          $out/tincr-mobile.apk
        install -Dm644 app/build/outputs/apk/androidTest/debug/app-debug-androidTest.apk \
          $out/tincr-mobile-test.apk
      ''
  )
  + ''
    runHook postInstall
  '';
})
