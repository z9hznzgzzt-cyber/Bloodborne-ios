#import <UIKit/UIKit.h>
#import <MetalKit/MetalKit.h>
#import <GameController/GameController.h>
#import <UniformTypeIdentifiers/UniformTypeIdentifiers.h>
#import <simd/simd.h>
#import <math.h>

#import "GuestBoot.h"
#import "SmokeFile.h"
#import "SmokeLog.h"

@interface SmokeViewController : UIViewController <MTKViewDelegate, UIDocumentPickerDelegate>
@end

@implementation SmokeViewController {
    UILabel *_status;
    UILabel *_fileStatus;
    UIButton *_openFile;
    UIButton *_openFolder;
    UIButton *_openLocalFile;
    UIButton *_bootGame;
    BOOL _bootAttempted;
    NSURL *_documentsURL;
    BOOL _selectingFolder;
    NSURL *_logURL;
    NSString *_cpuStatus;
    id<MTLCommandQueue> _queue;
    id<MTLRenderPipelineState> _pipeline;
    BOOL _inFlight;
    BOOL _presented;
    UILabel *_controllerStatus;
    GCController *_diagnosticController;
    NSMutableSet<NSString *> *_pressedPhysicalButtons;
    BOOL _leftTriggerActive;
    BOOL _rightTriggerActive;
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
    subtitle.text = @"Use Ler pasta local após copiar a pasta game. Para testar só o binário, selecione eboot.bin.";

    _openFile = [self buttonWithTitle:@"Selecionar arquivo .bin" symbol:@"doc.badge.plus"
                              filled:YES action:@selector(openFile:)];
    _openFolder = [self buttonWithTitle:@"Abrir pasta do jogo" symbol:@"folder"
                                filled:NO action:@selector(openFolder:)];
    _openLocalFile = [self buttonWithTitle:@"Ler pasta local" symbol:@"internaldrive"
                                  filled:NO action:@selector(openLocalFile:)];
    _bootGame = [self buttonWithTitle:@"Testar inicialização do jogo" symbol:@"play.fill"
                               filled:YES action:@selector(bootGame:)];
    _bootGame.enabled = NO;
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
    metal.autoResizeDrawable = NO;
    metal.drawableSize = CGSizeMake(1280, 720);
    metal.backgroundColor = UIColor.secondarySystemGroupedBackgroundColor;
    metal.layer.cornerRadius = 12.0;
    metal.clipsToBounds = YES;
    [metal.heightAnchor constraintEqualToAnchor:metal.widthAnchor multiplier:9.0 / 16.0].active = YES;

    _controllerStatus = [self labelWithStyle:UIFontTextStyleFootnote color:UIColor.secondaryLabelColor];
    _controllerStatus.text = @"Conecte um controle para testar os comandos.";
    _controllerStatus.accessibilityIdentifier = @"controller-status";

    UIButton *shareLog = [self buttonWithTitle:@"Compartilhar log" symbol:@"square.and.arrow.up"
                                        filled:NO action:@selector(shareLog:)];
    UIStackView *content = [[UIStackView alloc] initWithArrangedSubviews:@[
        title, subtitle, _openFile, _openFolder, _openLocalFile, _bootGame, _fileStatus,
        diagnostics, _status, metal, _controllerStatus, shareLog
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

    _cpuStatus = @"Runtime Orbis Zero-JIT disponível";
    _tint = 42.0f / 64.0f;
    if (device == nil) {
        [self fail:@"Metal indisponível neste dispositivo" view:metal];
        return;
    }

    _queue = [device newCommandQueue];
    id<MTLLibrary> library = [device newDefaultLibrary];
    MTLRenderPipelineDescriptor *pipeline = [[MTLRenderPipelineDescriptor alloc] init];
    pipeline.vertexFunction = [library newFunctionWithName:@"smoke_vertex"];
    pipeline.fragmentFunction = [library newFunctionWithName:@"smoke_fragment"];
    pipeline.colorAttachments[0].pixelFormat = MTLPixelFormatBGRA8Unorm;
    NSError *error = nil;
    if (_queue && pipeline.vertexFunction && pipeline.fragmentFunction) {
        _pipeline = [device newRenderPipelineStateWithDescriptor:pipeline error:&error];
    }
    if (_pipeline == nil) {
        [self fail:[NSString stringWithFormat:@"Pipeline Metal: %@", error.localizedDescription ?: @"indisponível"]
             view:metal];
        return;
    }
    _status.text = [_cpuStatus stringByAppendingString:@"\nAguardando o primeiro quadro em 720p…"];
    [self logEvent:@"Metal preparado | 1280 x 720 | limite: 30 FPS | MetalFX desligado"];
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
    NSURL *game = [_documentsURL URLByAppendingPathComponent:@"game" isDirectory:YES];
    if ([NSFileManager.defaultManager fileExistsAtPath:game.path]) {
        [self verifyURL:game folder:YES external:NO];
        return;
    }
    NSURL *binary = [_documentsURL URLByAppendingPathComponent:@"eboot.bin" isDirectory:NO];
    if ([NSFileManager.defaultManager isReadableFileAtPath:binary.path]) {
        [self verifyURL:binary folder:NO external:NO];
        return;
    }
    _fileStatus.text = @"Coloque a pasta game em Arquivos → No Meu iPhone → Bloodborne.";
    [self logEvent:@"Pasta local ausente | Documents/game"];
}

- (void)documentPickerWasCancelled:(UIDocumentPickerViewController *)controller {
    (void)controller;
    [self logEvent:_selectingFolder ? @"Seletor de pastas cancelado" : @"Seletor de arquivos cancelado"];
}

- (void)documentPicker:(UIDocumentPickerViewController *)controller didPickDocumentsAtURLs:(NSArray<NSURL *> *)urls {
    (void)controller;
    NSURL *url = urls.firstObject;
    if (url == nil) return;

    if (!_selectingFolder && [url.pathExtension caseInsensitiveCompare:@"bin"] != NSOrderedSame) {
        _fileStatus.text = @"Selecione um arquivo com a extensão .bin.";
        [self logEvent:@"Seletor: extensão diferente de .bin"];
        return;
    }
    [self verifyURL:url folder:_selectingFolder external:YES];
}

- (void)verifyURL:(NSURL *)url folder:(BOOL)folder external:(BOOL)external {
    _openFile.enabled = NO;
    _openFolder.enabled = NO;
    _openLocalFile.enabled = NO;
    _bootGame.enabled = NO;
    _fileStatus.text = folder ? @"Verificando a pasta…" : @"Lendo arquivo…";
    NSString *location = external ? url.lastPathComponent : [@"Documents/" stringByAppendingString:url.lastPathComponent];
    [self logEvent:[NSString stringWithFormat:@"%@ | %@", folder ? @"Verificação da pasta" : @"Leitura do binário", location]];

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        BOOL scoped = external && [url startAccessingSecurityScopedResource];
        NSError *coordinationError = nil;
        __block NSError *readError = nil;
        __block NSString *digest = nil;
        __block unsigned long long count = 0;
        NSMutableArray<NSString *> *missing = [NSMutableArray array];
        NSFileManager *files = NSFileManager.defaultManager;
        NSFileCoordinator *coordinator = [[NSFileCoordinator alloc] initWithFilePresenter:nil];
        [coordinator coordinateReadingItemAtURL:url options:0 error:&coordinationError byAccessor:^(NSURL *readURL) {
            NSURL *binary = readURL;
            if (folder) {
                binary = [readURL URLByAppendingPathComponent:@"eboot.bin" isDirectory:NO];
                BOOL isDirectory = NO;
                if (![files fileExistsAtPath:binary.path isDirectory:&isDirectory] ||
                    isDirectory || ![files isReadableFileAtPath:binary.path]) {
                    [missing addObject:@"eboot.bin"];
                }
                for (NSString *name in @[@"dvdroot_ps4", @"sce_module", @"sce_sys"]) {
                    NSURL *child = [readURL URLByAppendingPathComponent:name isDirectory:YES];
                    if (![files fileExistsAtPath:child.path isDirectory:&isDirectory] ||
                        !isDirectory || ![files isReadableFileAtPath:child.path]) {
                        [missing addObject:name];
                    }
                }
            }
            if (missing.count == 0) {
                unsigned long long bytesRead = 0;
                NSError *error = nil;
                digest = SmokeReadFile(binary, &bytesRead, &error);
                readError = error;
                count = bytesRead;
            }
        }];
        if (scoped) [url stopAccessingSecurityScopedResource];

        NSError *failure = coordinationError ?: readError;
        NSString *event;
        NSString *status;
        if (missing.count != 0) {
            NSString *list = [missing componentsJoinedByString:@", "];
            event = [@"Pasta incompleta | ausente ou inacessível: " stringByAppendingString:list];
            status = [@"Itens ausentes ou inacessíveis: " stringByAppendingString:list];
        } else if (digest == nil || failure != nil || count == 0) {
            event = [NSString stringWithFormat:@"Falha na leitura | dominio=%@ | codigo=%ld",
                     failure.domain ?: @"indisponível", (long)failure.code];
            status = [NSString stringWithFormat:@"Falha ao ler %@: %@", location,
                      failure.localizedDescription ?: @"arquivo vazio ou indisponível"];
        } else {
            event = [NSString stringWithFormat:@"%@ | bytes=%llu",
                     folder ? @"Estrutura da pasta validada" : @"Leitura concluída", count];
            status = [NSString stringWithFormat:@"%@\n%@\nLeitura concluída: %llu bytes\nSHA-256: %@",
                      location, folder ? @"Estrutura da pasta validada" : @"Binário verificado", count, digest];
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            [self logEvent:event];
            self->_fileStatus.text = status;
            self->_openFile.enabled = YES;
            self->_openFolder.enabled = YES;
            self->_openLocalFile.enabled = YES;
            self->_bootGame.enabled = !self->_bootAttempted && folder && !external && missing.count == 0 &&
                                      digest != nil && failure == nil && count > 0;
        });
    });
}

- (void)bootGame:(UIButton *)sender {
    (void)sender;
    if (_bootAttempted) return;
    _bootAttempted = YES;
    NSURL *game = [_documentsURL URLByAppendingPathComponent:@"game" isDirectory:YES];
    _bootGame.enabled = NO;
    _openLocalFile.enabled = NO;
    _openFolder.enabled = NO;
    _openFile.enabled = NO;
    _fileStatus.text = @"Inicializando o runtime…";
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
        RunGuestBoot(game, ^(NSString *message) {
            dispatch_async(dispatch_get_main_queue(), ^{
                [self logEvent:message];
                self->_fileStatus.text = message;
            });
        });
        dispatch_async(dispatch_get_main_queue(), ^{
            self->_openLocalFile.enabled = YES;
            self->_openFolder.enabled = YES;
            self->_openFile.enabled = YES;
        });
    });
}

- (void)fail:(NSString *)reason view:(MTKView *)view {
    view.paused = YES;
    [self logEvent:[@"Falha gráfica | " stringByAppendingString:reason]];
    _status.text = [NSString stringWithFormat:@"%@\n%@", _cpuStatus, reason];
}

- (void)mtkView:(MTKView *)view drawableSizeWillChange:(CGSize)size {
    (void)view;
    (void)size;
}

- (vector_float2)readController {
    GCController *controller = nil;
    for (GCController *candidate in GCController.controllers) {
        if (candidate.extendedGamepad != nil) {
            controller = candidate;
            break;
        }
    }
    GCExtendedGamepad *pad = controller.extendedGamepad;
    NSString *name = controller == nil ? nil : (controller.vendorName ?: @"Controle");
    NSDictionary<NSString *, GCControllerButtonInput *> *physical = controller.physicalInputProfile.buttons;
    if (controller != _diagnosticController) {
        _diagnosticController = controller;
        _pressedPhysicalButtons = [NSMutableSet set];
        _leftTriggerActive = NO;
        _rightTriggerActive = NO;
        [self logEvent:name ? [@"Controle conectado: " stringByAppendingString:name] : @"Controle desconectado"];
        if (controller) {
            NSArray *keys = [physical.allKeys sortedArrayUsingSelector:@selector(compare:)];
            [self logEvent:[@"Botões do perfil físico: " stringByAppendingString:[keys componentsJoinedByString:@", "]]];
        }
    }
    if (pad == nil) {
        _controllerStatus.text = @"Conecte um controle para testar os comandos.";
        return (vector_float2){0.0f, 0.0f};
    }

    NSMutableArray<NSString *> *buttons = [NSMutableArray array];
    NSArray<GCControllerButtonInput *> *inputs = @[
        pad.buttonA, pad.buttonB, pad.buttonX, pad.buttonY, pad.leftShoulder,
        pad.rightShoulder, pad.dpad.up, pad.dpad.down, pad.dpad.left, pad.dpad.right, pad.buttonMenu
    ];
    NSArray<NSString *> *names = @[@"A", @"B", @"X", @"Y", @"L1", @"R1", @"↑", @"↓", @"←", @"→", @"Menu"];
    for (NSUInteger index = 0; index < inputs.count; ++index) {
        if (inputs[index].isPressed) [buttons addObject:names[index]];
    }
    if (pad.leftThumbstickButton.isPressed) [buttons addObject:@"L3"];
    if (pad.rightThumbstickButton.isPressed) [buttons addObject:@"R3"];
    if (pad.buttonOptions.isPressed) [buttons addObject:@"Opções"];

    GCControllerButtonInput *physicalLeft = physical[GCInputLeftTrigger];
    GCControllerButtonInput *physicalRight = physical[GCInputRightTrigger];
    BOOL leftPressed = pad.leftTrigger.isPressed || physicalLeft.isPressed;
    BOOL rightPressed = pad.rightTrigger.isPressed || physicalRight.isPressed;
    float leftValue = fmaxf(pad.leftTrigger.value, physicalLeft.value);
    float rightValue = fmaxf(pad.rightTrigger.value, physicalRight.value);
    BOOL leftActive = leftPressed || leftValue > 0.05f;
    BOOL rightActive = rightPressed || rightValue > 0.05f;
    if (leftActive) [buttons addObject:@"L2"];
    if (rightActive) [buttons addObject:@"R2"];

    if (leftActive && !_leftTriggerActive) {
        [self logEvent:[NSString stringWithFormat:@"L2 | padrão=%.3f | físico=%.3f",
                        pad.leftTrigger.value, physicalLeft.value]];
    }
    if (rightActive && !_rightTriggerActive) {
        [self logEvent:[NSString stringWithFormat:@"R2 | padrão=%.3f | físico=%.3f",
                        pad.rightTrigger.value, physicalRight.value]];
    }
    _leftTriggerActive = leftActive;
    _rightTriggerActive = rightActive;

    for (NSString *key in physical) {
        GCControllerButtonInput *input = physical[key];
        if (input.isPressed) {
            if (![_pressedPhysicalButtons containsObject:key]) {
                [_pressedPhysicalButtons addObject:key];
                [self logEvent:[NSString stringWithFormat:@"Botão físico | %@ | valor=%.3f", key, input.value]];
            }
        } else {
            [_pressedPhysicalButtons removeObject:key];
        }
    }

    float x = pad.leftThumbstick.xAxis.value;
    float y = pad.leftThumbstick.yAxis.value;
    NSString *status = [NSString stringWithFormat:
        @"%@ · %@\nEsquerdo %.2f / %.2f · Direito %.2f / %.2f\nL2 %.2f · R2 %.2f",
        name, buttons.count ? [buttons componentsJoinedByString:@" · "] : @"Nenhum botão pressionado",
        x, y, pad.rightThumbstick.xAxis.value, pad.rightThumbstick.yAxis.value,
        leftPressed && leftValue == 0.0f ? 1.0f : leftValue,
        rightPressed && rightValue == 0.0f ? 1.0f : rightValue];
    if (![_controllerStatus.text isEqualToString:status]) _controllerStatus.text = status;
    return (vector_float2){x, y};
}

- (void)drawInMTKView:(MTKView *)view {
    if (_inFlight) return;
    vector_float2 stick = [self readController];
    MTLRenderPassDescriptor *pass = view.currentRenderPassDescriptor;
    id<CAMetalDrawable> drawable = view.currentDrawable;
    if (pass == nil || drawable == nil) return;

    id<MTLCommandBuffer> commands = [_queue commandBuffer];
    id<MTLRenderCommandEncoder> render = [commands renderCommandEncoderWithDescriptor:pass];
    if (render == nil) {
        [self fail:@"Falha ao abrir o encoder Metal" view:view];
        return;
    }
    vector_float4 frame = {stick.x * 160.0f, -stick.y * 90.0f, _tint, 0.0f};
    [render setRenderPipelineState:_pipeline];
    [render setFragmentBytes:&frame length:sizeof(frame) atIndex:0];
    [render drawPrimitives:MTLPrimitiveTypeTriangle vertexStart:0 vertexCount:3];
    [render endEncoding];

    if (!_presented) {
        [drawable addPresentedHandler:^(id<MTLDrawable> presented) {
            if (presented.presentedTime <= 0) return;
            dispatch_async(dispatch_get_main_queue(), ^{
                if (view.paused || self->_presented) return;
                self->_presented = YES;
                [self logEvent:@"Metal: quadro 720p apresentado"];
                self->_status.text = [self->_cpuStatus stringByAppendingString:@"\n720p · limite de 30 FPS · MetalFX desligado"];
            });
        }];
    }
    _inFlight = YES;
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
