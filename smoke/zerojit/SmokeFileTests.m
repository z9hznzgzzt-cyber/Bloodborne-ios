#import "SmokeFile.h"

static BOOL CheckFile(NSURL *url, NSUInteger length, NSString *expected) {
    NSError *error = nil;
    if (![[NSMutableData dataWithLength:length] writeToURL:url options:NSDataWritingAtomic error:&error]) {
        NSLog(@"Writing test file failed: %@", error);
        return NO;
    }
    unsigned long long byteCount = 0;
    NSString *digest = SmokeReadFile(url, &byteCount, &error);
    if (byteCount == length && [digest isEqualToString:expected]) return YES;
    NSLog(@"Reading %lu bytes failed: size=%llu sha=%@ error=%@", (unsigned long)length, byteCount, digest, error);
    return NO;
}

int main(void) {
    @autoreleasepool {
        NSFileManager *manager = NSFileManager.defaultManager;
        NSURL *folder = [NSURL fileURLWithPath:[NSTemporaryDirectory()
            stringByAppendingPathComponent:NSUUID.UUID.UUIDString] isDirectory:YES];
        if (![manager createDirectoryAtURL:folder withIntermediateDirectories:NO attributes:nil error:NULL]) return 1;

        NSURL *file = [folder URLByAppendingPathComponent:@"sample.bin"];
        BOOL passed = CheckFile(file, 0, @"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
            && CheckFile(file, 512 * 1024 + 1, @"eda6e9fb7e8bed184a10de09683556f9fc1720ffc1af5fa73f4891c7dec70bca");
        NSError *error = nil;
        unsigned long long bytes = 0;
        passed = passed && SmokeReadFile([folder URLByAppendingPathComponent:@"missing.bin"], &bytes, &error) == nil
                        && error != nil;
        [manager removeItemAtURL:folder error:NULL];
        if (!passed) return 1;
        NSLog(@"External file smoke: empty file, multi-block SHA-256 and missing file passed.");
        return 0;
    }
}
