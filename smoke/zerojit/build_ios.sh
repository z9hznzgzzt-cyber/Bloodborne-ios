#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."
root="$PWD"
smoke="smoke/zerojit"
build="$root/build/zerojit-smoke"
generated="$root/$smoke/fixture"
mkdir -p "$build"

runtime=(src/cpu/aot_dispatcher.c src/cpu/x64_zerojit_interp.c src/cpu/bbcpu_arm64_bridge.c)
xcrun --sdk macosx clang -std=c17 -O2 -fno-fast-math -Wno-comment \
    -DBBIOS_HAS_AOT_SHARDS=1 -DBBIOS_FORCE_AOT_ONLY=1 -I include -I "$generated" \
    "$smoke/HostMain.c" "$smoke/SmokeCPU.c" "${runtime[@]}" "$generated"/*.c \
    -o "$build/host-smoke"
"$build/host-smoke"

xcrun --sdk macosx clang -fobjc-arc -framework Foundation \
    "$smoke/SmokeFile.m" "$smoke/SmokeLog.m" "$smoke/SmokeFileTests.m" -o "$build/file-smoke"
"$build/file-smoke"

xcodegen generate --spec "$smoke/project.yml" --project "$smoke"
xcodebuild -project "$smoke/ZeroJITSmoke.xcodeproj" -scheme ZeroJITSmoke \
    -configuration Release -sdk iphoneos -destination 'generic/platform=iOS' \
    -derivedDataPath "$build/xcode" CODE_SIGNING_ALLOWED=NO \
    CODE_SIGNING_REQUIRED=NO CODE_SIGN_IDENTITY='' build

app="$build/xcode/Build/Products/Release-iphoneos/ZeroJITSmoke.app"
test -s "$app/ZeroJITSmoke"
test -s "$app/default.metallib"
test "$(/usr/libexec/PlistBuddy -c 'Print :UIFileSharingEnabled' "$app/Info.plist")" = true
test "$(/usr/libexec/PlistBuddy -c 'Print :LSSupportsOpeningDocumentsInPlace' "$app/Info.plist")" = true
test "$(/usr/libexec/PlistBuddy -c 'Print :CFBundleDisplayName' "$app/Info.plist")" = Bloodborne
test "$(/usr/libexec/PlistBuddy -c 'Print :MinimumOSVersion' "$app/Info.plist")" = '17.0'
test "$(xcrun lipo -archs "$app/ZeroJITSmoke")" = arm64
stage="$(mktemp -d "$build/package.XXXXXX")"
trap 'rm -rf -- "$stage"' EXIT
mkdir "$stage/Payload"
ditto "$app" "$stage/Payload/ZeroJITSmoke.app"
ipa="$build/Bloodborne-unsigned.ipa"
rm -f -- "$ipa"
(cd "$stage" && zip -q -r "$ipa" Payload)
unzip -tq "$ipa"
printf 'IPA: %s\n' "$ipa"
