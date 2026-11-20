#import "SmokeLog.h"

BOOL SmokeAppendLog(NSURL *url, NSString *event, NSError **error) {
    NSISO8601DateFormatter *formatter = [[NSISO8601DateFormatter alloc] init];
    NSString *timestamp = [formatter stringFromDate:NSDate.date];
    NSString *line = [NSString stringWithFormat:@"%@ | %@\n", timestamp, event];
    NSData *data = [line dataUsingEncoding:NSUTF8StringEncoding];
    if (![NSFileManager.defaultManager fileExistsAtPath:url.path]) {
        return [data writeToURL:url options:NSDataWritingAtomic error:error];
    }

    NSFileHandle *handle = [NSFileHandle fileHandleForWritingToURL:url error:error];
    if (handle == nil) return NO;
    BOOL saved = [handle seekToEndReturningOffset:NULL error:error]
        && [handle writeData:data error:error]
        && [handle synchronizeAndReturnError:error];
    [handle closeAndReturnError:NULL];
    return saved;
}
