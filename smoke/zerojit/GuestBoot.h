#pragma once
#import <Foundation/Foundation.h>

void RunGuestBoot(NSURL *gameRoot, void (^report)(NSString *message));
