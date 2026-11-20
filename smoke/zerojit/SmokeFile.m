#import "SmokeFile.h"
#import <CommonCrypto/CommonDigest.h>

NSString *SmokeReadFile(NSURL *url, unsigned long long *byteCount, NSError **error) {
    NSFileHandle *handle = [NSFileHandle fileHandleForReadingFromURL:url error:error];
    if (handle == nil) return nil;

    CC_SHA256_CTX hash;
    CC_SHA256_Init(&hash);
    unsigned long long total = 0;
    NSError *readError = nil;
    for (;;) {
        @autoreleasepool {
            NSData *chunk = [handle readDataUpToLength:256 * 1024 error:&readError];
            if (chunk.length == 0) break;
            CC_SHA256_Update(&hash, chunk.bytes, (CC_LONG)chunk.length);
            total += chunk.length;
        }
    }
    [handle closeAndReturnError:NULL];
    if (readError != nil) {
        if (error != NULL) *error = readError;
        return nil;
    }

    unsigned char digest[CC_SHA256_DIGEST_LENGTH];
    CC_SHA256_Final(digest, &hash);
    NSMutableString *hex = [NSMutableString stringWithCapacity:sizeof(digest) * 2];
    for (NSUInteger i = 0; i < sizeof(digest); ++i) {
        [hex appendFormat:@"%02x", (unsigned int)digest[i]];
    }
    *byteCount = total;
    return hex;
}
