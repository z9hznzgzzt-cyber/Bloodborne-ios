#import <UIKit/UIKit.h>
#import <MetalKit/MetalKit.h>
#import <MetalFX/MetalFX.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <simd/simd.h>

#import "SmokeCPU.h"
#import "SmokeFile.h"
#import "SmokeLog.h"

static float halton(NSUInteger index, NSUInteger base) {
    float value = 0;
    for (float factor = 1.0f; index != 0; index /= base) {
        factor /= (float)base;
        value += factor * (float)(index % base);
    }
    return value;
}

static id<MTLTexture> makeTexture(id<MTLDevice> device, MTLPixelFormat format,
                                 NSUInteger width, NSUInteger height, MTLTextureUsage usage) {
    MTLTextureDescriptor *descriptor = [MTLTextureDescriptor texture2DDescriptorWithPixelFormat:format
        width:width height:height mipmapped:NO];
    descriptor.storageMode = MTLStorageModePrivate;
    descriptor.usage = usage;
    return [device newTextureWithDescriptor:descriptor];
}

@interface SmokeViewController : UIViewController <MTKViewDelegate, UIDocumentPickerDelegate>
@end

@implementation SmokeViewController {
    UILabel *_status;
    UILabel *_fileStatus;
    UIButton *_openFile;
    UIButton *_openFolder;
    UIButton *_openLocalFile;
    NSURL *_documentsURL;
    BOOL _selectingFolder;
    NSURL *_logURL;
    NSString *_cpuStatus;
    id<MTLCommandQueue> _queue;
    id<MTLRenderPipelineState> _pipeline;
    id<MTLFXTemporalScaler> _scaler;
    id<MTLTexture> _color, _motion, _depth, _scaled;
    BOOL _inFlight;
    BOOL _presented;
    NSUInteger _frame;
    float _tint;
}

- (void)viewDidLoad {
    [super viewDidLoad];
    _documentsURL = [NSFileManager.defaultManager URLsForDirectory:NSDocumentDirectory
                                                       inDomains:NSUserDomainMask].firstObject;
    _logURL = [_documentsURL URLByAppendingPathComponent:@"Diagnostico.log"];
    [self logEvent:[NSString stringWithFormat:@"App aberto | build=%@ | iOS=%@",
                   [NSBundle.mainBundle objectForInfoDictionaryKey:@"CFBundleVersion"],
                   UIDevice.currentDevice.systemVersion]];
    self.view.backgroundColor = UIColor.systemGroupedBackgroundColor;

    UILabel *title = [self labelWithStyle:UIFontTextStyleLargeTitle color:UIColor.labelColor];
    title.text = @"Bloodborne";
    title.accessibilityTraits |= UIAccessibilityTraitHeader;

    UILabel *subtitle = [self labelWithStyle:UIFontTextStyleBody color:UIColor.secondaryLabelColor];
    subtitle.text = @"Selecione o eboot.bin para verificar a leitura e a integridade do arquivo.";

    _openFile = [self buttonWithTitle:@"Selecionar arquivo .bin" symbol:@"doc.badge.plus"
                              filled:YES action:@selector(openFile:)];
    _openFolder = [self buttonWithTitle:@"Abrir pasta do jogo" symbol:@"folder"
                                filled:NO action:@selector(openFolder:)];
    _openLocalFile = [self buttonWithTitle:@"Ler pasta local" symbol:@"internaldrive"
                                  filled:NO action:@selector(openLocalFile:)];
    _fileStatus = [self labelWithStyle:UIFontTextStyleFootnote color:UIColor.secondaryLabelColor];
    _fileStatus.lineBreakMode = NSLineBreakByCharWrapping;
    _fileStatus.accessibilityIdentifier = @"file-status";

    UILabel *diagnostics = [self labelWithStyle:UIFontTextStyleHeadline color:UIColor.labelColor];
    diagnostics.text = @"Diagnóstico";
    diagnostics.accessibilityTraits |= UIAccessibilityTraitHeader;
    _status = [self labelWithStyle:UIFontTextStyleFootnote color:UIColor.secondaryLabelColor];
    _status.accessibilityIdentifier = @"smoke-status";

    id<MTLDevice> device = MTLCreateSystemDefaultDevice();
    MTKView *metal = [[MTKView alloc] initWithFrame:CGRectZero device:device];
    metal.paused = YES;
    metal.preferredFramesPerSecond = 30;
    metal.colorPixelFormat = MTLPixelFormatBGRA8Unorm;
    metal.framebufferOnly = NO;
    metal.backgroundColor = UIColor.secondarySystemGroupedBackgroundColor;
    metal.layer.cornerRadius = 12.0;
    metal.clipsToBounds = YES;
    [metal.heightAnchor constraintEqualToConstant:112].active = YES;

    UIButton *shareLog = [self buttonWithTitle:@"Compartilhar log" symbol:@"square.and.arrow.up"
                                        filled:NO action:@selector(shareLog:)];
    UIStackView *content = [[UIStackView alloc] initWithArrangedSubviews:@[
        title, subtitle, _openFile, _openFolder, _openLocalFile, _fileStatus,
        diagnostics, _status, metal, shareLog
    ]];
    content.axis = UILayoutConstraintAxisVertical;
    content.spacing = 10.0;
    [content setCustomSpacing:22.0 afterView:subtitle];
    [content setCustomSpacing:22.0 afterView:_fileStatus];
    content.translatesAutoresizingMaskIntoConstraints = NO;

    UIScrollView *scroll = [[UIScrollView alloc] init];
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    [self.view addSubview:scroll];
    [scroll addSubview:content];

    UILayoutGuide *safeArea = self.view.safeAreaLayoutGuide;
    NSLayoutConstraint *preferredWidth = [content.widthAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.widthAnchor
                                                                              constant:-40.0];
    preferredWidth.priority = UILayoutPriorityDefaultHigh;
    [NSLayoutConstraint activateConstraints:@[
        [scroll.leadingAnchor constraintEqualToAnchor:safeArea.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:safeArea.trailingAnchor],
        [scroll.topAnchor constraintEqualToAnchor:safeArea.topAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:safeArea.bottomAnchor],
        [content.centerXAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.centerXAnchor],
        [content.widthAnchor constraintLessThanOrEqualToConstant:520.0],
        [content.widthAnchor constraintLessThanOrEqualToAnchor:scroll.frameLayoutGuide.widthAnchor constant:-40.0],
        [content.leadingAnchor constraintGreaterThanOrEqualToAnchor:scroll.contentLayoutGuide.leadingAnchor],
        [scroll.contentLayoutGuide.widthAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.widthAnchor],
        [content.topAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.topAnchor constant:24.0],
        [content.bottomAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.bottomAnchor constant:-24.0],
        preferredWidth,
    ]];

    unsigned long long result = 0, fallbacks = 0;
    int cpuStatus = smoke_run_cpu(&result, &fallbacks);
    [self logEvent:[NSString stringWithFormat:@"CPU | status=%d | resultado=%llu | interpretador=%llu",
                   cpuStatus, result, fallbacks]];
    if (cpuStatus != 0) {
        _status.text = [NSString stringWithFormat:@"CPU falhou (%d)", cpuStatus];
        return;
    }
    _cpuStatus = [NSString stringWithFormat:@"CPU: %llu · interpretador: %llu passos", result, fallbacks];
    _tint = (float)result / 64.0f;
    if (device == nil || ![MTLFXTemporalScalerDescriptor supportsDevice:device]) {
        [self logEvent:@"MetalFX temporal indisponível"];
        _status.text = [_cpuStatus stringByAppendingString:@"\nMetalFX temporal indisponível neste dispositivo"];
        return;
    }

    _queue = [device newCommandQueue];
    id<MTLLibrary> library = [device newDefaultLibrary];
    MTLRenderPipelineDescriptor *pipeline = [[MTLRenderPipelineDescriptor alloc] init];
    pipeline.vertexFunction = [library newFunctionWithName:@"smoke_vertex"];
    pipeline.fragmentFunction = [library newFunctionWithName:@"smoke_fragment"];
    pipeline.colorAttachments[0].pixelFormat = MTLPixelFormatBGRA8Unorm;
    pipeline.colorAttachments[1].pixelFormat = MTLPixelFormatRG16Float;
    pipeline.depthAttachmentPixelFormat = MTLPixelFormatDepth32Float;
    NSError *error = nil;
    if (_queue && pipeline.vertexFunction && pipeline.fragmentFunction) {
        _pipeline = [device newRenderPipelineStateWithDescriptor:pipeline error:&error];
    }
    if (_pipeline == nil) {
        [self fail:[NSString stringWithFormat:@"Pipeline Metal: %@", error.localizedDescription ?: @"indisponível"]
             view:metal];
        return;
    }
    _status.text = [_cpuStatus stringByAppendingString:@"\nAguardando apresentação do MetalFX…"];
    [self logEvent:@"Metal preparado; aguardando o primeiro quadro"];
    metal.delegate = self;
    metal.paused = NO;
}

- (UILabel *)labelWithStyle:(UIFontTextStyle)style color:(UIColor *)color {
    UILabel *label = [[UILabel alloc] init];
    label.font = [UIFont preferredFontForTextStyle:style];
    label.adjustsFontForContentSizeCategory = YES;
    label.textColor = color;
    label.numberOfLines = 0;
    return label;
}

- (UIButton *)buttonWithTitle:(NSString *)title symbol:(NSString *)symbol filled:(BOOL)filled action:(SEL)action {
    UIButton *button = [UIButton buttonWithType:UIButtonTypeSystem];
    UIButtonConfiguration *appearance = filled ? [UIButtonConfiguration filledButtonConfiguration]
                                                : [UIButtonConfiguration tintedButtonConfiguration];
    appearance.title = title;
    appearance.titleLineBreakMode = NSLineBreakByWordWrapping;
    appearance.image = [UIImage systemImageNamed:symbol];
    appearance.imagePadding = 10.0;
    appearance.buttonSize = UIButtonConfigurationSizeLarge;
    button.configuration = appearance;
    [button.heightAnchor constraintGreaterThanOrEqualToConstant:44.0].active = YES;
    [button addTarget:self action:action forControlEvents:UIControlEventTouchUpInside];
    return button;
}

- (void)logEvent:(NSString *)event {
    NSError *error = nil;
    if (_logURL == nil || !SmokeAppendLog(_logURL, event, &error)) {
        NSLog(@"Falha ao gravar diagnóstico: %@", error);
    }
}

- (void)shareLog:(UIButton *)sender {
    if (_logURL == nil || ![NSFileManager.defaultManager fileExistsAtPath:_logURL.path]) {
        UIAlertController *alert = [UIAlertController alertControllerWithTitle:@"Log indisponível"
            message:@"O app ainda não conseguiu salvar o diagnóstico." preferredStyle:UIAlertControllerStyleAlert];
        [alert addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
        [self presentViewController:alert animated:YES completion:nil];
        return;
    }
    UIActivityViewController *share = [[UIActivityViewController alloc] initWithActivityItems:@[_logURL]
                                                                       applicationActivities:nil];
    share.popoverPresentationController.sourceView = sender;
    share.popoverPresentationController.sourceRect = sender.bounds;
    [self presentViewController:share animated:YES completion:nil];
}

- (void)didReceiveMemoryWarning {
    [super didReceiveMemoryWarning];
    [self logEvent:@"iOS sinalizou pressão de memória"];
}

- (void)presentPickerForFolder:(BOOL)folder {
    _selectingFolder = folder;
    NSArray<UTType *> *contentTypes = @[UTTypeFolder];
    if (!folder) {
        UTType *binaryType = [UTType typeWithFilenameExtension:@"bin" conformingToType:UTTypeData];
        // Some providers advertise .bin files as generic data.
        contentTypes = binaryType ? @[binaryType, UTTypeData] : @[UTTypeData];
    }
    UIDocumentPickerViewController *picker =
        [[UIDocumentPickerViewController alloc] initForOpeningContentTypes:contentTypes asCopy:!folder];
    picker.delegate = self;
    [self logEvent:folder ? @"Seletor de pastas aberto" : @"Seletor de arquivos aberto"];
    [self presentViewController:picker animated:YES completion:nil];
}

- (void)openFile:(UIButton *)sender {
    (void)sender;
    [self presentPickerForFolder:NO];
}

- (void)openFolder:(UIButton *)sender {
    (void)sender;
    [self presentPickerForFolder:YES];
}

- (void)openLocalFile:(UIButton *)sender {
    (void)sender;
    if (_documentsURL != nil) {
        for (NSString *relativePath in @[@"game/eboot.bin", @"eboot.bin"]) {
            NSURL *fileURL = [_documentsURL URLByAppendingPathComponent:relativePath];
            BOOL isDirectory = NO;
            if ([NSFileManager.defaultManager fileExistsAtPath:fileURL.path isDirectory:&isDirectory] && !isDirectory) {
                [self readFile:fileURL scope:nil];
                return;
            }
        }
    }
    _fileStatus.text = @"Coloque eboot.bin ou a pasta game em Arquivos → No Meu iPhone → Bloodborne.";
    [self logEvent:@"Pasta local: eboot.bin ausente em Documents/game e Documents"];
}

- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
    (void)controller;
    [self logEvent:_selectingFolder ? @"Seletor de pastas cancelado" : @"Seletor de arquivos cancelado"];
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    (void)controller;
    NSURL *url = urls.firstObject;
    if (url == nil) return;

    NSURL *fileURL = _selectingFolder ? [url URLByAppendingPathComponent:@"eboot.bin" isDirectory:NO] : url;
    if (!_selectingFolder && [fileURL.pathExtension caseInsensitiveCompare:@"bin"] != NSOrderedSame) {
        _fileStatus.text = @"Selecione um arquivo com a extensão .bin.";
        [self logEvent:@"Seletor: extensão diferente de .bin"];
        return;
    }
    [self readFile:fileURL scope:_selectingFolder ? url : nil];
}

- (void)readFile:(NSURL *)fileURL scope:(NSURL *)scope {
    _openFile.enabled = NO;
    _openFolder.enabled = NO;
    _openLocalFile.enabled = NO;
    _fileStatus.text = @"Lendo arquivo…";
    [self logEvent:scope ? @"Leitura pelo seletor iniciada" : @"Leitura da pasta local iniciada"];
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        BOOL accessed = [scope startAccessingSecurityScopedResource];
        NSError *coordinationError = nil;
        __block NSError *readError = nil;
        __block NSString *digest = nil;
        __block unsigned long long count = 0;
        NSFileCoordinator *coordinator = [[NSFileCoordinator alloc] initWithFilePresenter:nil];
        [coordinator coordinateReadingItemAtURL:fileURL options:0 error:&coordinationError byAccessor:^(NSURL *readURL) {
            NSError *accessorError = nil;
            unsigned long long bytesRead = 0;
            digest = SmokeReadFile(readURL, &bytesRead, &accessorError);
            readError = accessorError;
            count = bytesRead;
        }];
        if (accessed) [scope stopAccessingSecurityScopedResource];

        NSError *failure = coordinationError ?: readError;
        BOOL success = digest != nil && failure == nil;
        NSString *event = success
            ? [NSString stringWithFormat:@"Leitura concluída | bytes=%llu", count]
            : [NSString stringWithFormat:@"Falha na leitura | dominio=%@ | codigo=%ld",
                                         failure.domain ?: @"indisponível", (long)failure.code];
        NSString *status = success
            ? [NSString stringWithFormat:@"%@\nLeitura concluída: %llu bytes\nSHA-256: %@",
                                         fileURL.lastPathComponent, count, digest]
            : [NSString stringWithFormat:@"Falha ao ler %@: %@",
                                         fileURL.lastPathComponent, failure.localizedDescription ?: @"arquivo indisponível"];
        dispatch_async(dispatch_get_main_queue(), ^{
            [self logEvent:event];
            self->_fileStatus.text = status;
            self->_openFile.enabled = YES;
            self->_openFolder.enabled = YES;
            self->_openLocalFile.enabled = YES;
        });
    });
}

- (void)fail:(NSString *)reason view:(MTKView *)view {
    view.paused = YES;
    [self logEvent:[@"Falha gráfica | " stringByAppendingString:reason]];
    _status.text = [NSString stringWithFormat:@"%@\n%@", _cpuStatus, reason];
}

- (BOOL)configureForDrawable:(id<MTLTexture>)texture device:(id<MTLDevice>)device {
    if (_scaler && _scaled.width == texture.width && _scaled.height == texture.height) return YES;
    MTLFXTemporalScalerDescriptor *d = [[MTLFXTemporalScalerDescriptor alloc] init];
    d.outputWidth = texture.width;
    d.outputHeight = texture.height;
    d.inputWidth = (texture.width + 1) / 2;
    d.inputHeight = (texture.height + 1) / 2;
    d.colorTextureFormat = MTLPixelFormatBGRA8Unorm;
    d.outputTextureFormat = texture.pixelFormat;
    d.depthTextureFormat = MTLPixelFormatDepth32Float;
    d.motionTextureFormat = MTLPixelFormatRG16Float;
    d.autoExposureEnabled = YES;
    _scaler = [d newTemporalScalerWithDevice:device];
    if (_scaler == nil) return NO;

    _color = makeTexture(device, d.colorTextureFormat, d.inputWidth, d.inputHeight,
                         _scaler.colorTextureUsage | MTLTextureUsageRenderTarget);
    _motion = makeTexture(device, d.motionTextureFormat, d.inputWidth, d.inputHeight,
                          _scaler.motionTextureUsage | MTLTextureUsageRenderTarget);
    _depth = makeTexture(device, d.depthTextureFormat, d.inputWidth, d.inputHeight,
                         _scaler.depthTextureUsage | MTLTextureUsageRenderTarget);
    _scaled = makeTexture(device, d.outputTextureFormat, d.outputWidth, d.outputHeight,
                          _scaler.outputTextureUsage);
    _scaler.colorTexture = _color;
    _scaler.motionTexture = _motion;
    _scaler.depthTexture = _depth;
    _scaler.outputTexture = _scaled;
    _scaler.inputContentWidth = d.inputWidth;
    _scaler.inputContentHeight = d.inputHeight;
    _scaler.preExposure = 1.0f;
    _scaler.motionVectorScaleX = 1.0f;
    _scaler.motionVectorScaleY = 1.0f;
    _frame = 0;
    return _color && _motion && _depth && _scaled;
}

- (void)mtkView:(MTKView *)view drawableSizeWillChange:(CGSize)size {
    (void)view;
    (void)size; // Recreate the scaler from the next drawable's actual pixel dimensions.
}

- (void)drawInMTKView:(MTKView *)view {
    if (_inFlight) return;
    id<CAMetalDrawable> drawable = view.currentDrawable;
    if (drawable == nil || drawable.texture.width < 2 || drawable.texture.height < 2) return;
    if (![self configureForDrawable:drawable.texture device:view.device]) {
        [self fail:@"Falha ao criar as texturas ou o scaler temporal" view:view];
        return;
    }

    id<MTLCommandBuffer> commands = [_queue commandBuffer];
    MTLRenderPassDescriptor *pass = [MTLRenderPassDescriptor renderPassDescriptor];
    pass.colorAttachments[0].texture = _color;
    pass.colorAttachments[0].loadAction = MTLLoadActionDontCare;
    pass.colorAttachments[0].storeAction = MTLStoreActionStore;
    pass.colorAttachments[1].texture = _motion;
    pass.colorAttachments[1].loadAction = MTLLoadActionDontCare;
    pass.colorAttachments[1].storeAction = MTLStoreActionStore;
    pass.depthAttachment.texture = _depth;
    pass.depthAttachment.loadAction = MTLLoadActionClear;
    pass.depthAttachment.storeAction = MTLStoreActionStore;
    pass.depthAttachment.clearDepth = 1.0;
    id<MTLRenderCommandEncoder> render = [commands renderCommandEncoderWithDescriptor:pass];
    if (render == nil) {
        [self fail:@"Falha ao abrir o encoder Metal" view:view];
        return;
    }
    NSUInteger sample = _frame % 8 + 1;
    vector_float4 frame = {halton(sample, 2) - 0.5f, halton(sample, 3) - 0.5f, _tint, 0};
    [render setRenderPipelineState:_pipeline];
    [render setFragmentBytes:&frame length:sizeof(frame) atIndex:0];
    [render drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
    [render endEncoding];

    _scaler.jitterOffsetX = frame.x;
    _scaler.jitterOffsetY = frame.y;
    _scaler.reset = _frame == 0;
    [_scaler encodeToCommandBuffer:commands];
    id<MTLBlitCommandEncoder> blit = [commands blitCommandEncoder];
    if (blit == nil) {
        [self fail:@"Falha ao abrir o encoder de cópia" view:view];
        return;
    }
    [blit copyFromTexture:_scaled sourceSlice:0 sourceLevel:0 sourceOrigin:MTLOriginMake(0, 0, 0)
                sourceSize:MTLSizeMake(_scaled.width, _scaled.height, 1) toTexture:drawable.texture
          destinationSlice:0 destinationLevel:0 destinationOrigin:MTLOriginMake(0, 0, 0)];
    [blit endEncoding];
    if (!_presented) {
        [drawable addPresentedHandler:^(id<MTLDrawable> presented) {
            if (presented.presentedTime <= 0) return;
            dispatch_async(dispatch_get_main_queue(), ^{
                if (view.paused || self->_presented) return;
                self->_presented = YES;
                [self logEvent:@"MetalFX temporal: quadro apresentado"];
                self->_status.text = [self->_cpuStatus stringByAppendingString:@"\nMetalFX temporal: quadro apresentado"];
            });
        }];
    }
    _inFlight = YES;
    ++_frame;
    [commands addCompletedHandler:^(id<MTLCommandBuffer> completed) {
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_inFlight = NO;
            if (completed.status != MTLCommandBufferStatusCompleted) {
                [self fail:completed.error.localizedDescription ?: @"Falha na fila Metal" view:view];
            }
        });
    }];
    [commands presentDrawable:drawable];
    [commands commit];
}
@end

@interface SmokeAppDelegate : UIResponder <UIApplicationDelegate>
@property(nonatomic, strong) UIWindow *window;
@end

@implementation SmokeAppDelegate
- (BOOL)application:(UIApplication *)application didFinishLaunchingWithOptions:(NSDictionary *)options {
    (void)application;
    (void)options;
    self.window = [[UIWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    self.window.rootViewController = [[SmokeViewController alloc] init];
    [self.window makeKeyAndVisible];
    return YES;
}
@end

int main(int argc, char *argv[]) {
    @autoreleasepool {
        return UIApplicationMain(argc, argv, nil, NSStringFromClass(SmokeAppDelegate.class));
    }
}
