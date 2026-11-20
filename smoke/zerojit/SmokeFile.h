#import <Foundation/Foundation.h>

// Returns the hexadecimal SHA-256 after reading the full file.
NSString *SmokeReadFile(NSURL *url, unsigned long long *byteCount, NSError **error);
