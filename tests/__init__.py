
from functools import lru_cache
import subprocess
import sys


@lru_cache(maxsize=None)
def ios_target_flags(version: str) -> tuple[str, ...]:
    target = (f"--target=arm64-apple-ios{version}",)
    if sys.platform != "darwin":
        return target
    sdk = subprocess.check_output(
        ["xcrun", "--sdk", "iphoneos", "--show-sdk-path"], text=True
    ).strip()
    return (*target, "-isysroot", sdk)
